"""Settings. Defaults live here; config.json overrides any of them."""
from __future__ import annotations

import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "geoip_database": "GeoLite2-City.mmdb",
    "database": "phonotrace.db",
    "watchlist": "data/watchlist.json",
    "capture_filter": "udp or (tcp and (port 5060 or port 5061 or port 3478 or port 5349))",
    # Where this sensor sits. Used to place private addresses on the map.
    "site": {"name": "", "country": "", "lat": None, "lon": None},
    # Your own PBX / SIP proxies. Calls through these are judged per SIP user, not per IP.
    "trusted_infrastructure": [],
    "timeouts": {
        "media_idle_seconds": 15,
        "ringing_seconds": 180,
        "flow_idle_seconds": 30,
    },
    "detection": {
        "min_rtp_packets": 8,
        "opaque_voice": True,
        "opaque_min_seconds": 8,
        "short_call_seconds": 10,
        "one_ring_seconds": 6,
        "window_seconds": 600,
        "short_call_burst": 5,
        "one_ring_burst": 5,
        "call_burst": 15,
        "fan_out_callees": 10,
        "sip_probe_burst": 20,
        # Countries that raise the score slightly. Never enough for an alert alone.
        # Default: FATF "call for action" jurisdictions; review against your own policy.
        "high_risk_countries": ["KP", "IR", "MM"],
    },
    # How much each reason adds. Combined as 1 - product(1 - w), so it never passes 100.
    "weights": {
        "WATCHLIST_IP": 0.75,
        "WATCHLIST_URI": 0.75,
        "WATCHLIST_USER_AGENT": 0.60,
        "ANONYMIZER": 0.40,
        "SHORT_CALL_BURST": 0.45,
        "ONE_RING_BURST": 0.55,
        "CALL_BURST": 0.35,
        "FAN_OUT": 0.40,
        "SIP_PROBE": 0.65,
        "HIDDEN_SIGNALLING": 0.25,
        "HIGH_RISK_REGION": 0.15,
    },
    "alert_threshold": 30,
    "alert_cooldown_seconds": 300,
    "privacy": {
        "mask_below_score": 30,
        "retention_days_unflagged": 7,
        "retention_days_flagged": 90,
    },
    "alerts": {
        "webhook_url": "",
        "email": {"smtp_host": "", "smtp_port": 587, "username": "", "sender": "",
                  "recipients": []},
        "min_level": "high",
    },
}


def _merge(base: dict, extra: dict, path: str = "") -> None:
    for key, value in extra.items():
        if key not in base:
            raise ValueError(f"Unknown setting in config.json: {path}{key}")
        if isinstance(base[key], dict):
            _merge(base[key], value, f"{path}{key}.")
        else:
            base[key] = value


def load(path: str | Path | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    file = Path(path) if path else ROOT / "config.json"
    if file.exists():
        _merge(cfg, json.loads(file.read_text(encoding="utf-8")))
    elif path:
        raise FileNotFoundError(file)
    return cfg


def resolve(name: str) -> Path:
    p = Path(name)
    return p if p.is_absolute() else ROOT / p
