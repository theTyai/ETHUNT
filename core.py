#!/usr/bin/env python3
"""Shared startup for the web dashboard (app.py) and terminal view (main.py)."""
import argparse
import logging
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from phonotrace import capture, config, intel
from phonotrace.alerts import Dispatcher
from phonotrace.engine import Engine
from phonotrace.privacy import Authorisation, AuthorisationError, Masker, load_key
from phonotrace.simulator import Simulator
from phonotrace.storage import Store

log = logging.getLogger("phonotrace")


def build_parser(description: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=description)
    source = ap.add_mutually_exclusive_group()
    source.add_argument("--demo", action="store_true", help="simulated traffic, no capture")
    source.add_argument("--pcap", type=Path, metavar="FILE", help="analyse a capture file")
    source.add_argument("--live", metavar="IFACE",
                        help="capture from an interface (name, number, or 'all')")
    source.add_argument("--list-interfaces", action="store_true")
    ap.add_argument("--speed", type=float, default=None,
                    help="replay speed: 1 = real time (demo default), 0 = instant (pcap default)")
    ap.add_argument("--case-id", help="case or investigation reference")
    ap.add_argument("--authority", help="warrant or order that permits this capture")
    ap.add_argument("--operator", help="your name or badge number")
    ap.add_argument("--expires", help="when the authority ends, e.g. 2026-12-31")
    ap.add_argument("--target", action="append", default=[], metavar="IP",
                    help="only analyse traffic to or from this IP or range (repeatable)")
    ap.add_argument("--config", type=Path, help="settings file (default: config.json)")
    return ap


def _ask(args) -> None:
    """No source given: ask, the way PhonoTrace always has."""
    ifaces = capture.interfaces()
    print("Available interfaces:")
    for i, (name, text) in enumerate(ifaces):
        print(f"  {i}: {text or name}")
    choice = input("\nInterface number, 'all', or 'demo' for simulated traffic: ").strip()
    if choice.lower() == "demo":
        args.demo = True
        return
    args.live = choice
    print("\nLive capture needs a legal basis. It is written to the audit log.")
    for field, question in (("case_id", "Case reference"), ("authority", "Warrant / order"),
                            ("operator", "Your name or badge number"),
                            ("expires", "Authority ends (YYYY-MM-DD)")):
        if not getattr(args, field):
            setattr(args, field, input(f"{question}: ").strip())


def _interface(choice: str):
    ifaces = [name for name, _ in capture.interfaces()]
    if choice.lower() == "all":
        return ifaces
    if choice.isdigit() and int(choice) < len(ifaces):
        return ifaces[int(choice)]
    if choice in ifaces:
        return choice
    raise SystemExit(f"No interface called '{choice}'. Try --list-interfaces.")


class Session:
    """One authorised run: a packet source, the engine, and everything it writes."""

    def __init__(self, args):
        self.cfg = config.load(args.config)
        self.mode = "demo" if args.demo else "replay" if args.pcap else "live"
        self.auth = Authorisation.from_args(
            "DEMO" if args.demo else args.case_id or ("REPLAY" if args.pcap else ""),
            "Simulated traffic" if args.demo else args.authority, args.operator, args.expires,
            args.target, live=self.mode == "live")
        if not self.auth.valid():
            raise AuthorisationError("The authorisation has expired")
        demo = self.mode == "demo"
        data = config.ROOT / "data"
        lists = [config.resolve(self.cfg["watchlist"])]
        if demo:
            lists.append(data / "demo_watchlist.json")
        self.key = load_key(config.ROOT / ".phonotrace.key")
        self.masker = Masker(self.key, self.cfg["privacy"]["mask_below_score"])
        # Demo records stay in memory, so they never mix with case data.
        self.store = Store(":memory:" if demo else config.resolve(self.cfg["database"]),
                           self.key, self.auth.case_id)
        intact, entries = self.store.verify_audit()
        if not intact:
            log.critical("AUDIT LOG HAS BEEN ALTERED at entry %d", entries)
            print(f"WARNING: the audit log has been altered at entry {entries}.", file=sys.stderr)
        self.dispatcher = Dispatcher(self.cfg["alerts"], self.auth.case_id)
        self.alert_listeners = []
        self.watchlist = intel.Watchlist(*lists)
        self.engine = Engine(
            self.cfg, self.watchlist,
            intel.Geo(config.resolve(self.cfg["geoip_database"]), self.cfg["site"],
                      data / "demo_geo.json" if demo else None),
            self.auth.targets, on_alert=self._on_alert,
            on_call_end=lambda c: self.store.save_call(self.engine.call_record(c)))
        if demo:
            packets = Simulator().standard().packets
            self.source = capture.Replay(self.engine, packets,
                                         1.0 if args.speed is None else args.speed, rebase=True)
        elif self.mode == "replay":
            if not args.pcap.is_file():
                raise SystemExit(f"File not found: {args.pcap}")
            self.source = capture.Replay(self.engine, capture.read_pcap(args.pcap),
                                         args.speed or 0)
        else:
            self.source = capture.Live(self.engine, _interface(args.live),
                                       self.cfg["capture_filter"], self.auth.valid)
        self.description = {"demo": "Simulated traffic",
                            "replay": f"Capture file {args.pcap.name}" if args.pcap else "",
                            "live": f"Live capture on {args.live}"}[self.mode]
        self._stop = threading.Event()

    def _on_alert(self, alert: dict) -> None:
        self.store.save_alert(alert)
        if self.mode != "demo":
            self.dispatcher.send(alert)
        for listener in self.alert_listeners:
            listener(alert)

    def audit(self, action: str, detail: str = "", operator: str = "") -> None:
        self.store.audit(operator or self.auth.operator or "local user", action, detail)

    def start(self) -> None:
        a = self.auth
        self.audit("session started", f"{self.description}; case {a.case_id}; authority "
                   f"{a.authority or 'not given'}; targets {', '.join(a.targets) or 'any'}")
        self.source.start()
        threading.Thread(target=self._retention, daemon=True, name="retention").start()

    def _retention(self) -> None:
        p = self.cfg["privacy"]
        while True:
            n = self.store.purge(p["retention_days_unflagged"], p["retention_days_flagged"],
                                 self.cfg["alert_threshold"])
            if n:
                self.audit("records deleted", f"{n} past retention", "system")
            if self._stop.wait(3600):
                return

    def stop(self) -> None:
        self._stop.set()
        self.source.stop()
        self.audit("session stopped")

    # ------------------------------------------------------------- output
    def snapshot(self) -> dict:
        """Engine state with uninvolved people masked. The only view the UIs get."""
        s = self.engine.snapshot()
        s["active"] = [self.masker.call(c) for c in s["active"]]
        s["recent"] = [self.masker.call(c) for c in s["recent"]]
        s["entities"] = [self.masker.entity(e) for e in s["entities"]]
        s["session"] = {**self.auth.as_dict(), "mode": self.mode, "source": self.description,
                        "state": self.source.state}
        return s

    def reveal(self, call_id: str, operator: str, reason: str) -> dict | None:
        with self.engine.lock:
            live = self.engine.calls.get(call_id)
            rec = self.engine.call_record(live) if live else None
        rec = rec or self.store.call(call_id)
        if rec:
            self.audit("identity revealed", f"call {call_id}; reason: {reason}", operator)
            return {**rec, "masked": False, "revealed": True}
        return None

    def export(self, operator: str) -> list[dict]:
        calls = [self.masker.call(c) for c in self.store.calls()]
        self.audit("records exported", f"{len(calls)} calls", operator)
        return calls


def open_session(args) -> Session:
    handler = RotatingFileHandler(config.ROOT / "phonotrace.log", maxBytes=2_000_000,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    if args.list_interfaces:
        for i, (name, text) in enumerate(capture.interfaces()):
            print(f"{i}: {text}  [{name}]")
        raise SystemExit
    if not (args.demo or args.pcap or args.live):
        _ask(args)
    try:
        return Session(args)
    except (AuthorisationError, ValueError, FileNotFoundError) as exc:
        raise SystemExit(f"Cannot start: {exc}") from None
