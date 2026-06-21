#!/usr/bin/env python3
"""PhonoTrace web dashboard. Try it with:  python app.py --demo"""
import csv
import hmac
import io
import json
import logging
import os
import secrets
import threading
import time
from functools import wraps

from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from flask_socketio import SocketIO

import core

log = logging.getLogger("phonotrace")
CSV_FIELDS = ("id", "kind", "state", "start", "answered", "end", "duration", "end_reason",
              "caller_ip", "caller_uri", "caller_user_agent", "caller_location", "callee_ip",
              "callee_uri", "callee_user_agent", "callee_location", "signalling", "encryption",
              "codecs", "packets", "loss_pct", "jitter_ms", "score", "level", "reasons", "masked")


def csv_safe(value) -> str:
    """Stop a crafted SIP header from running as a formula when opened in Excel."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def flat(rec: dict) -> dict:
    row = {k: rec.get(k) for k in CSV_FIELDS}
    for side in ("caller", "callee"):
        p = rec[side]
        row.update({f"{side}_ip": p["ip"], f"{side}_uri": p["uri"],
                    f"{side}_user_agent": p["user_agent"],
                    f"{side}_location": p["location"]["label"]})
    m = rec["media"]
    row.update(codecs=" ".join(m["codecs"]), packets=m["packets"], loss_pct=m["loss_pct"],
               jitter_ms=m["jitter_ms"], reasons="; ".join(r["title"] for r in rec["reasons"]))
    return {k: csv_safe(v) for k, v in row.items()}


def create_app(trace: core.Session, access_code: str, port: int = 5000):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", MAX_CONTENT_LENGTH=64 * 1024)
    socketio = SocketIO(app, async_mode="threading")
    failures: list[float] = []
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    @app.before_request
    def only_local_names():
        if not app.testing and request.host not in hosts:   # blocks DNS rebinding
            return "Unknown host", 400

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def signed_in(view):
        @wraps(view)
        def inner(*args, **kwargs):
            if not session.get("operator"):
                if request.path.startswith("/api/"):
                    return jsonify(error="Sign in first"), 401
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return inner

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = ""
        if request.method == "POST":
            now = time.time()
            failures[:] = [t for t in failures if now - t < 60]
            operator = request.form.get("operator", "").strip()[:80]
            code = request.form.get("code", "").strip()
            if len(failures) >= 5:
                error = "Too many wrong codes. Wait a minute and try again."
            elif not operator:
                error = "Enter your name or badge number."
            elif hmac.compare_digest(code.encode(), access_code.encode()):
                session["operator"] = operator
                trace.audit("signed in", "", operator)
                return redirect(url_for("index"))
            else:
                failures.append(now)
                trace.audit("sign-in refused", "wrong access code", operator)
                error = "That access code isn't right. It's shown where PhonoTrace was started."
        return render_template("login.html", error=error), 401 if error else 200

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @signed_in
    def index():
        return render_template("index.html", operator=session["operator"])

    @app.get("/api/state")
    @signed_in
    def state():
        return jsonify(trace.snapshot())

    @app.post("/api/calls/<call_id>/reveal")
    @signed_in
    def reveal(call_id):
        body = request.get_json(silent=True)
        reason = str(body.get("reason", "") if isinstance(body, dict) else "").strip()[:500]
        if len(reason) < 5:
            return jsonify(error="Give a reason. It goes in the audit log."), 400
        rec = trace.reveal(call_id, session["operator"], reason)
        return jsonify(rec) if rec else (jsonify(error="Call not found"), 404)

    @app.get("/api/export.<fmt>")
    @signed_in
    def export(fmt):
        if fmt not in ("csv", "json"):
            return jsonify(error="Use csv or json"), 404
        calls = trace.export(session["operator"])
        if fmt == "json":
            body, kind = json.dumps(calls, indent=2), "application/json"
        else:
            out = io.StringIO()
            writer = csv.DictWriter(out, CSV_FIELDS)
            writer.writeheader()
            writer.writerows(map(flat, calls))
            body, kind = out.getvalue(), "text/csv"
        return Response(body, mimetype=kind, headers={
            "Content-Disposition": f"attachment; filename=phonotrace-calls.{fmt}"})

    @app.get("/api/audit")
    @signed_in
    def audit():
        intact, entries = trace.store.verify_audit()
        return jsonify(intact=intact, entries=entries, log=trace.store.audit_log())

    @socketio.on("connect")
    def connect():
        if not session.get("operator"):
            return False
        socketio.emit("state", trace.snapshot(), to=request.sid)

    def broadcast():
        while True:
            time.sleep(1)
            try:
                socketio.emit("state", trace.snapshot())
            except Exception:
                log.exception("Dashboard update failed")

    app.start_broadcast = lambda: threading.Thread(target=broadcast, daemon=True).start()
    return app, socketio


def main():
    ap = core.build_parser("PhonoTrace web dashboard")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    trace = core.open_session(args)
    code = os.environ.get("PHONOTRACE_ACCESS_CODE") or secrets.token_urlsafe(9)
    app, socketio = create_app(trace, code, args.port)
    trace.start()
    app.start_broadcast()
    print(f"\n  {trace.description} (case {trace.auth.case_id})")
    print(f"  Dashboard:    http://127.0.0.1:{args.port}")
    print("  Access code:  " + ("(from PHONOTRACE_ACCESS_CODE)"
                                if os.environ.get("PHONOTRACE_ACCESS_CODE") else code))
    print("  Press Ctrl+C to stop\n", flush=True)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    try:
        # Local only. For remote use, put it behind a TLS proxy or an SSH tunnel.
        socketio.run(app, host="127.0.0.1", port=args.port, allow_unsafe_werkzeug=True)
    except KeyboardInterrupt:
        pass
    finally:
        trace.stop()


if __name__ == "__main__":
    main()
