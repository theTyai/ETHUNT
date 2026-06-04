"""Legal authorisation, identity masking, and the key behind both the masks and audit log."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path


class AuthorisationError(ValueError):
    pass


@dataclass
class Authorisation:
    """The legal basis for a session. Live capture cannot start without a complete one."""
    case_id: str
    authority: str              # e.g. the warrant or order reference
    operator: str
    expires: datetime | None    # local time
    targets: list = field(default_factory=list)

    @classmethod
    def from_args(cls, case_id, authority, operator, expires, targets, live: bool):
        when = None
        if expires:
            try:
                when = datetime.fromisoformat(expires)
            except ValueError:
                raise AuthorisationError("--expires must look like 2026-12-31 or "
                                         "2026-12-31T18:00") from None
            if len(expires) <= 10:                   # a date means the end of that day
                when += timedelta(days=1)
            if when.tzinfo:
                when = when.astimezone().replace(tzinfo=None)
        for t in targets:
            try:
                ipaddress.ip_network(t, strict=False)
            except ValueError:
                raise AuthorisationError(f"--target {t} is not an IP address or range") from None
        auth = cls((case_id or "").strip(), (authority or "").strip(),
                   (operator or "").strip(), when, list(targets))
        if live:
            missing = [flag for flag, value in (
                ("--case-id", auth.case_id), ("--authority", auth.authority),
                ("--operator", auth.operator), ("--expires", auth.expires)) if not value]
            if missing:
                raise AuthorisationError("Live capture needs a legal basis. Missing: "
                                         + ", ".join(missing))
            if not auth.valid():
                raise AuthorisationError("The authorisation has expired")
        return auth

    def valid(self) -> bool:
        return self.expires is None or datetime.now() < self.expires

    def as_dict(self) -> dict:
        return {"case_id": self.case_id, "authority": self.authority, "operator": self.operator,
                "expires": self.expires.isoformat(timespec="minutes") if self.expires else "",
                "targets": self.targets}


def load_key(path: Path) -> bytes:
    if path.exists():
        key = path.read_bytes()
        if len(key) != 32:
            raise ValueError(f"{path} is damaged (expected 32 bytes)")
        return key
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


class Masker:
    """Replaces the identities of people who are not under suspicion with stable codes.

    The same address always gets the same code, so patterns stay visible while the
    person does not. Reversing one takes an audited reveal.
    """

    def __init__(self, key: bytes, below_score: int):
        self.key, self.below = key, below_score

    def code(self, value: str) -> str:
        digest = hmac.new(self.key, b"mask:" + value.encode(), hashlib.sha256).hexdigest()
        return "ID-" + digest[:10]

    def call(self, rec: dict) -> dict:
        """Mask a call record unless the call itself is flagged."""
        if rec["score"] >= self.below:
            return {**rec, "masked": False}
        rec = {**rec, "masked": True, "public_ips": [self.code(i) for i in rec["public_ips"]],
               "reasons": [{**r, "detail": ""} for r in rec["reasons"]]}
        for side in ("caller", "callee"):
            p = rec[side]
            rec[side] = {
                "ip": self.code(p["ip"]), "uri": self.code(p["uri"]) if p["uri"] else "",
                "user_agent": p["user_agent"],
                "location": self._coarse(p["location"])}
        return rec

    @staticmethod
    def _coarse(place: dict) -> dict:
        """Country and a 5-degree grid point: enough for a map, not enough for a person."""
        lat, lon = (None if v is None else 5 * round(v / 5) for v in (place["lat"], place["lon"]))
        return {"label": place["country"] or "Unknown", "country": place["country"],
                "lat": lat, "lon": lon}

    def entity(self, rec: dict) -> dict:
        if rec["score"] >= self.below:
            return {**rec, "masked": False}
        return {**rec, "masked": True, "key": self.code(rec["key"]), "ip": self.code(rec["ip"]),
                "uris": [self.code(u) for u in rec["uris"]],
                "reasons": [{**r, "detail": ""} for r in rec["reasons"]],
                "location": self._coarse(rec["location"])}
