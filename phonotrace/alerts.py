"""Alert delivery by webhook and email. Both are off until set in config.json."""
from __future__ import annotations

import json
import logging
import os
import queue
import smtplib
import ssl
import threading
import urllib.request
from datetime import datetime
from email.message import EmailMessage

log = logging.getLogger("phonotrace")
LEVELS = ("low", "medium", "high", "critical")


class Dispatcher:
    """Sends in the background so a slow mail server never delays packet analysis."""

    def __init__(self, cfg: dict, case_id: str):
        self.url = cfg["webhook_url"]
        self.mail = cfg["email"]
        if cfg["min_level"] not in LEVELS:
            raise ValueError(f"alerts.min_level must be one of {', '.join(LEVELS)}")
        if self.url and not self.url.startswith(("https://", "http://127.0.0.1",
                                                 "http://localhost")):
            raise ValueError("alerts.webhook_url must use https")
        self.min = LEVELS.index(cfg["min_level"])
        self.case_id = case_id
        self.queue: queue.Queue = queue.Queue(maxsize=1000)
        self.enabled = bool(self.url or (self.mail["smtp_host"] and self.mail["recipients"]))
        if self.enabled:
            threading.Thread(target=self._run, daemon=True, name="alerts").start()

    def send(self, alert: dict) -> None:
        if self.enabled and LEVELS.index(alert["level"]) >= self.min:
            try:
                self.queue.put_nowait(alert)
            except queue.Full:
                log.error("Alert queue full: delivery of %s skipped", alert["id"])

    def _run(self) -> None:
        while True:
            alert = self.queue.get()
            for channel, active in ((self._webhook, self.url),
                                    (self._email, self.mail["smtp_host"])):
                if active:
                    try:
                        channel(alert)
                    except Exception as exc:
                        log.error("Alert %s not delivered: %s", alert["id"], exc)
            self.queue.task_done()

    def _webhook(self, alert: dict) -> None:
        body = json.dumps({"case_id": self.case_id, **alert}).encode()
        req = urllib.request.Request(self.url, body, {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10):
            pass

    def _email(self, alert: dict) -> None:
        m, msg = self.mail, EmailMessage()
        msg["Subject"] = f"[PhonoTrace] {alert['level'].upper()}: {alert['title']}"
        msg["From"], msg["To"] = m["sender"], ", ".join(m["recipients"])
        when = datetime.fromtimestamp(alert["ts"]).isoformat(" ", "seconds")
        msg.set_content(f"{alert['title']}\n{alert['detail']}\n\nParty: {alert['entity']}\n"
                        f"Risk score: {alert['score']}\nTime: {when}\nCase: {self.case_id}\n\n"
                        "This is an automated lead and needs human review.")
        with smtplib.SMTP(m["smtp_host"], m["smtp_port"], timeout=15) as s:
            s.starttls(context=ssl.create_default_context())
            if m["username"]:
                s.login(m["username"], os.environ.get("PHONOTRACE_SMTP_PASSWORD", ""))
            s.send_message(msg)
