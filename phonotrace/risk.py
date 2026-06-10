"""Anomaly rules and explainable risk scores.

Every point of a score comes from a named reason with a sentence behind it. A score
is a lead for an investigator to check, never proof.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

TITLES = {
    "WATCHLIST_IP": "Watchlisted IP address",
    "WATCHLIST_URI": "Watchlisted SIP identity",
    "WATCHLIST_USER_AGENT": "Known attack tool",
    "ANONYMIZER": "Anonymising network",
    "SHORT_CALL_BURST": "Many short calls",
    "ONE_RING_BURST": "One-ring call pattern",
    "CALL_BURST": "Unusually many calls",
    "FAN_OUT": "Calling many different numbers",
    "SIP_PROBE": "SIP scanning",
    "HIDDEN_SIGNALLING": "Call with hidden signalling",
    "HIGH_RISK_REGION": "High-risk region",
}
# Behaviour can stop; a watchlist entry stays until it is removed.
BEHAVIOUR = {"SHORT_CALL_BURST", "ONE_RING_BURST", "CALL_BURST", "FAN_OUT", "SIP_PROBE"}


def level(score: int) -> str:
    return "critical" if score >= 85 else "high" if score >= 60 else "medium" if score >= 30 \
        else "low"


def combine(weights) -> int:
    left = 1.0
    for w in weights:
        left *= 1 - w
    return round(100 * (1 - left))


@dataclass
class Entity:
    """One party: an IP address, or a SIP user behind trusted infrastructure."""
    key: str
    ip: str
    first_seen: float
    last_seen: float
    uris: set = field(default_factory=set)
    user_agents: set = field(default_factory=set)
    calls_made: int = 0
    calls_received: int = 0
    talk_seconds: float = 0.0
    reasons: dict = field(default_factory=dict)        # rule -> {"detail", "ts"}
    outgoing: deque = field(default_factory=lambda: deque(maxlen=2000))  # (ts, callee)
    shorts: deque = field(default_factory=lambda: deque(maxlen=500))
    one_rings: deque = field(default_factory=lambda: deque(maxlen=500))
    probes: deque = field(default_factory=lambda: deque(maxlen=2000))


class Rules:
    def __init__(self, cfg: dict, watchlist, geo):
        self.d = cfg["detection"]
        self.weights = cfg["weights"]
        self.watchlist = watchlist
        self.geo = geo

    def score(self, *reason_sets) -> int:
        rules = {r for s in reason_sets for r in s}
        return combine(self.weights[r] for r in rules)

    # ---- facts about a party
    def identity(self, ip: str, uri: str = "", ua: str = "") -> dict:
        found = {}
        hit = self.watchlist.match_ip(ip)
        if hit:
            from .intel import ANONYMIZERS
            anon = hit.get("category", "").lower() in ANONYMIZERS
            found["ANONYMIZER" if anon else "WATCHLIST_IP"] = (
                f"{ip} is listed as {hit.get('label', 'suspicious')}"
                f" (source: {hit.get('source', 'not given')})")
        hit = self.watchlist.match_uri(uri) if uri else None
        if hit:
            found["WATCHLIST_URI"] = (f"{uri} is listed as {hit.get('label', 'suspicious')}"
                                      f" (source: {hit.get('source', 'not given')})")
        hit = self.watchlist.match_user_agent(ua)
        if hit:
            found["WATCHLIST_USER_AGENT"] = (f'User agent "{ua}" matches'
                                             f" {hit.get('label', hit['value'])}")
        place = self.geo.lookup(ip)
        if place["country"] in self.d["high_risk_countries"]:
            found["HIGH_RISK_REGION"] = f"{ip} is located in {place['label']}"
        return found

    # ---- behaviour over a sliding window
    def _recent(self, events: deque, now: float) -> int:
        cutoff = now - self.d["window_seconds"]
        while events and (events[0][0] if isinstance(events[0], tuple) else events[0]) < cutoff:
            events.popleft()
        return len(events)

    def behaviour(self, e: Entity, now: float) -> dict:
        d, found = self.d, {}
        mins = round(d["window_seconds"] / 60)
        n = self._recent(e.shorts, now)
        if n >= d["short_call_burst"]:
            found["SHORT_CALL_BURST"] = (f"{n} answered calls under {d['short_call_seconds']} s"
                                         f" in {mins} min")
        n = self._recent(e.one_rings, now)
        if n >= d["one_ring_burst"]:
            found["ONE_RING_BURST"] = (f"{n} calls dropped within {d['one_ring_seconds']} s of"
                                       f" ringing in {mins} min")
        n = self._recent(e.outgoing, now)
        if n >= d["call_burst"]:
            found["CALL_BURST"] = f"{n} calls placed in {mins} min"
        callees = len({c for _, c in e.outgoing})
        if callees >= d["fan_out_callees"]:
            found["FAN_OUT"] = f"{callees} different destinations in {mins} min"
        n = self._recent(e.probes, now)
        if n >= d["sip_probe_burst"]:
            found["SIP_PROBE"] = f"{n} failed or probing SIP requests in {mins} min"
        return found
