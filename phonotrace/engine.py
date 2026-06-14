"""Correlates packets into calls, scores them, and raises alerts.

The clock is the packet timestamp, so a live capture, a paced replay and a
full-speed replay of the same traffic all give the same result.
"""
from __future__ import annotations

import ipaddress
import itertools
import logging
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field

from . import protocols as proto
from .flows import Flow, Packet
from .risk import BEHAVIOUR, TITLES, Entity, Rules, level

log = logging.getLogger("phonotrace")

MAX_FLOWS = 50_000
MAX_ENTITIES = 50_000
LIVE = ("dialing", "ringing", "active")


@dataclass
class Call:
    id: str
    kind: str                       # SIP, MEDIA (no readable signalling), OPAQUE (timing only)
    state: str                      # dialing, ringing, active, ended, failed, missed
    caller_ip: str
    callee_ip: str
    start: float
    sip_call_id: str = ""
    caller_uri: str = ""
    callee_uri: str = ""
    caller_ua: str = ""
    callee_ua: str = ""
    answered: float | None = None
    end: float | None = None
    end_reason: str = ""
    signalling: str = "not seen"
    encryption: str = "unknown"
    codecs: dict = field(default_factory=dict)      # pt -> (name, clock) from SDP
    media_kinds: set = field(default_factory=set)
    flows: list = field(default_factory=list)
    public_ips: set = field(default_factory=set)    # NAT-mapped addresses from STUN
    reasons: dict = field(default_factory=dict)     # rule -> detail
    score: int = 0
    last_media: float = 0.0

    @property
    def live(self) -> bool:
        return self.state in LIVE

    def duration(self, now: float) -> float:
        if self.answered is None:
            return 0.0
        return max(0.0, (now if self.end is None else self.end) - self.answered)


class Engine:
    def __init__(self, cfg: dict, watchlist, geo, targets=(), on_alert=None, on_call_end=None):
        self.cfg = cfg
        self.d = cfg["detection"]
        self.t = cfg["timeouts"]
        self.rules = Rules(cfg, watchlist, geo)
        self.watchlist, self.geo = watchlist, geo
        self.targets = [ipaddress.ip_network(t, strict=False) for t in targets]
        self.trusted = [ipaddress.ip_network(t, strict=False)
                        for t in cfg["trusted_infrastructure"]]
        self.on_alert = on_alert or (lambda a: None)
        self.on_call_end = on_call_end or (lambda c: None)
        self.lock = threading.RLock()
        self.now = 0.0
        self.started = 0.0
        self.flows: dict = {}
        self.calls: dict[str, Call] = {}              # live calls by id
        self.sip_calls: dict[str, Call] = {}          # by SIP Call-ID (kept briefly after end)
        self.media_index: dict = {}                   # (ip, port) from SDP -> Call
        self.tls_signalling: dict = {}                # client ip -> {"server", "sni", "ts"}
        self.entities: dict[str, Entity] = {}
        self.recent_calls: deque = deque(maxlen=500)
        self.alerts: deque = deque(maxlen=500)
        self.timeline: deque = deque(maxlen=600)      # (second, live calls, flagged live calls)
        self._cooldown: dict = {}
        self._next_tick = 0.0
        self.stats = {"packets": 0, "bytes": 0, "out_of_scope": 0, "sip": 0, "calls": 0,
                      "alerts": 0, "dropped_flows": 0}

    # ------------------------------------------------------------- input
    def in_scope(self, pkt: Packet) -> bool:
        if not self.targets:
            return True
        ends = ipaddress.ip_address(pkt.src), ipaddress.ip_address(pkt.dst)
        return any(ip in net for ip in ends for net in self.targets)

    def process(self, pkt: Packet) -> None:
        with self.lock:
            if not self.in_scope(pkt):       # outside the authorisation: never inspected
                self.stats["out_of_scope"] += 1
                return
            if not self.started:
                self.started = pkt.ts
            self.now = max(self.now, pkt.ts)
            self.stats["packets"] += 1
            self.stats["bytes"] += pkt.size
            if self.now >= self._next_tick:
                self.tick(self.now)
            if not pkt.payload:
                return
            if proto.is_sip(pkt.payload):
                sip = proto.parse_sip(pkt.payload)
                if sip:
                    self.stats["sip"] += 1
                    self._sip(sip, pkt)
                    return
            if pkt.transport == "tcp":
                self._tcp(pkt)
            else:
                self._udp(pkt)

    def _tcp(self, pkt: Packet) -> None:
        known = self.tls_signalling.get(pkt.src)
        if known and known["server"] == pkt.dst:
            known["ts"] = pkt.ts
        hello = proto.parse_client_hello(pkt.payload)
        if hello and (pkt.dport in (5061, 5349) or "sip" in hello.alpn):
            self.tls_signalling[pkt.src] = {"server": pkt.dst, "sni": hello.sni,
                                            "version": hello.version, "ts": pkt.ts}

    def _udp(self, pkt: Packet) -> None:
        if ipaddress.ip_address(pkt.dst).is_multicast:
            return
        key = Flow.key(pkt)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= MAX_FLOWS:
                self.stats["dropped_flows"] += 1
                return
            flow = self.flows[key] = Flow(pkt)
        confirmed = flow.update(pkt, self.d["min_rtp_packets"],
                                self.d["opaque_min_seconds"] if self.d["opaque_voice"] else None)
        if confirmed:
            self._media_started(flow)
        elif flow.call and flow.media:
            flow.call.last_media = flow.media_last

    # --------------------------------------------------------------- SIP
    def _sip(self, m: proto.Sip, pkt: Packet) -> None:
        call = self.sip_calls.get(m.call_id)
        if m.is_request:
            if m.method in ("REGISTER", "OPTIONS", "INVITE") and not call:
                self._watch_agent(pkt.src, m, pkt.ts)
            if m.method == "OPTIONS" or (m.method == "REGISTER" and self._bad_agent(m)):
                self._probe(pkt.src, pkt.ts)
            if m.method == "INVITE" and call is None:
                call = self._new_sip_call(m, pkt)
            elif call and call.live and m.method == "BYE":
                self._end(call, pkt.ts, "hung up")
            elif call and call.live and m.method == "CANCEL" and call.state != "active":
                self._end(call, pkt.ts, "cancelled by caller", "missed")
        elif call and call.live and m.method == "INVITE":
            if m.user_agent and not call.callee_ua:
                call.callee_ua = m.user_agent
            if m.status in (180, 183) and call.state == "dialing":
                call.state = "ringing"
            elif 200 <= m.status < 300 and call.state != "active":
                call.state, call.answered = "active", pkt.ts
                self._assess(call)
            elif m.status >= 300 and m.status not in (401, 407) and call.state != "active":
                reason = {486: "busy", 603: "declined", 487: "cancelled by caller",
                          404: "number not found", 480: "unavailable"}.get(
                              m.status, f"rejected ({m.status})")
                if m.status in (403, 404, 484):
                    self._probe(call.caller_ip, pkt.ts)
                self._end(call, pkt.ts, reason, "missed" if m.status == 487 else "failed")
        elif m.method == "REGISTER" and m.status in (403, 404):
            self._probe(pkt.dst, pkt.ts)
        if call and m.media:
            self._sdp(call, m)

    def _new_sip_call(self, m: proto.Sip, pkt: Packet) -> Call:
        call = self._add_call(Call(
            id="", kind="SIP", state="dialing", caller_ip=pkt.src, callee_ip=pkt.dst,
            start=pkt.ts, sip_call_id=m.call_id, caller_uri=m.from_uri, callee_uri=m.to_uri,
            caller_ua=m.user_agent, signalling="SIP over " + pkt.transport.upper()))
        self.sip_calls[m.call_id] = call
        return call

    def _sdp(self, call: Call, m: proto.Sip) -> None:
        for media in m.media:
            self.media_index[(media.ip, media.port)] = call
            call.codecs.update(media.codecs)
            call.media_kinds.add(media.kind)
            if media.keying != "none":
                call.encryption = f"SRTP ({media.keying} keys)"
            elif call.encryption == "unknown":
                call.encryption = "none"
            # The same port may have been carrying a call that is already over.
            for flow in self.flows.values():
                if flow.media and flow.call and not flow.call.live \
                        and (media.ip, media.port) in (flow.a, flow.b):
                    flow.call = call
                    call.flows.append(flow)

    def _bad_agent(self, m: proto.Sip) -> bool:
        return self.watchlist.match_user_agent(m.user_agent) is not None

    def _watch_agent(self, ip: str, m: proto.Sip, ts: float) -> None:
        e = self._entity(ip, m.from_uri, ts)
        if m.user_agent:
            e.user_agents.add(m.user_agent)
        for rule, detail in self.rules.identity(ip, m.from_uri, m.user_agent).items():
            self._flag(e, rule, detail, ts)

    def _probe(self, ip: str, ts: float) -> None:
        e = self._entity(ip, "", ts)
        e.probes.append(ts)
        self._behaviour(e, ts)

    # ------------------------------------------------------------- media
    def _media_started(self, flow: Flow) -> None:
        call = self.media_index.get(flow.a) or self.media_index.get(flow.b)
        if call is None:
            pair = {flow.a[0], flow.b[0]}
            for c in self.calls.values():
                same = {c.caller_ip, c.callee_ip} == pair
                if same and ((c.kind == "SIP" and not c.flows and not c.media_kinds) or
                             (c.kind != "SIP" and abs(flow.media_start - c.answered) < 10)):
                    call = c
                    break
        if call is None:
            call = self._media_only_call(flow)
        flow.call = call
        call.flows.append(flow)
        call.last_media = flow.media_last
        call.public_ips.update(ip for ip, _ in flow.mapped.values())
        if "DTLS" in flow.kinds:
            call.encryption = "SRTP (DTLS keys)"
        if call.live:
            self._assess(call)

    def _media_only_call(self, flow: Flow) -> Call:
        caller, callee = flow.a[0], flow.b[0]
        tls = self.tls_signalling.get(caller) or self.tls_signalling.get(callee)
        if tls and flow.first_seen - tls["ts"] < 7200:
            signalling = f"encrypted SIP to {tls['sni'] or tls['server']} ({tls['version']})"
        elif flow.kinds & {"STUN", "DTLS"}:
            signalling = "WebRTC setup (" + " + ".join(
                k for k in ("STUN", "TURN", "DTLS") if k in flow.kinds) + ")"
        else:
            signalling = "not seen"
        encryption = "unknown"
        if flow.media == "OPAQUE":
            encryption = "fully encrypted"
        elif "STUN" in flow.kinds:
            encryption = "SRTP (keys not seen)"
        call = Call(
            id="", kind="OPAQUE" if flow.media == "OPAQUE" else "MEDIA", state="active",
            caller_ip=caller, callee_ip=callee, start=flow.first_seen,
            answered=flow.media_start, signalling=signalling, encryption=encryption,
            caller_ua=flow.software)
        # If capture began mid-call, missing signalling proves nothing.
        if signalling == "not seen" and flow.first_seen - self.started > 5 and not (
                ipaddress.ip_address(caller).is_private
                and ipaddress.ip_address(callee).is_private):
            call.reasons["HIDDEN_SIGNALLING"] = (
                "Voice traffic to an outside address with no call setup visible")
        return self._add_call(call)

    # ------------------------------------------------------------- calls
    def _add_call(self, call: Call) -> Call:
        call.id = uuid.uuid4().hex[:10]
        self.calls[call.id] = call
        self.stats["calls"] += 1
        caller = self._entity(call.caller_ip, call.caller_uri, call.start)
        callee = self._entity(call.callee_ip, call.callee_uri, call.start)
        caller.calls_made += 1
        callee.calls_received += 1
        caller.outgoing.append((call.start, call.callee_uri or call.callee_ip))
        self._behaviour(caller, call.start)
        self._assess(call)
        return call

    def _end(self, call: Call, ts: float, reason: str, state: str = "ended") -> None:
        call.state, call.end, call.end_reason = state, ts, reason
        self.calls.pop(call.id, None)
        caller = self._entity(call.caller_ip, call.caller_uri, ts)
        if call.answered is not None:
            talk = call.duration(ts)
            for e in (caller, self._entity(call.callee_ip, call.callee_uri, ts)):
                e.talk_seconds += talk
            if talk < self.d["short_call_seconds"]:
                caller.shorts.append(ts)
        elif state == "missed" and ts - call.start <= self.d["one_ring_seconds"]:
            caller.one_rings.append(ts)
        self._behaviour(caller, ts)
        self._assess(call)
        self.recent_calls.appendleft(call)
        self.on_call_end(call)

    def _entity(self, ip: str, uri: str, ts: float) -> Entity:
        addr = ipaddress.ip_address(ip)
        key = uri if uri and any(addr in n for n in self.trusted) else ip
        e = self.entities.get(key)
        if e is None:
            if len(self.entities) >= MAX_ENTITIES:
                quiet = [k for k, v in self.entities.items() if not v.reasons]
                for k in quiet[:MAX_ENTITIES // 10] or [next(iter(self.entities))]:
                    del self.entities[k]
            e = self.entities[key] = Entity(key, ip, ts, ts)
        e.last_seen = max(e.last_seen, ts)
        if uri and len(e.uris) < 50:
            e.uris.add(uri)
        return e

    # -------------------------------------------------------- risk, alerts
    def _assess(self, call: Call) -> None:
        """Collect every reason that applies to this call and update its score."""
        ts = call.end or self.now
        for ip, uri, ua in ((call.caller_ip, call.caller_uri, call.caller_ua),
                            (call.callee_ip, call.callee_uri, call.callee_ua)):
            e = self._entity(ip, uri, ts)
            if ua and len(e.user_agents) < 20:
                e.user_agents.add(ua)
            for rule, detail in self.rules.identity(ip, uri, ua).items():
                call.reasons[rule] = detail
                self._flag(e, rule, detail, ts, call)
        for ip in call.public_ips:      # real address behind a NAT, learned from STUN
            for rule, detail in self.rules.identity(ip).items():
                call.reasons.setdefault(rule, detail)
        caller = self._entity(call.caller_ip, call.caller_uri, ts)
        for rule in BEHAVIOUR & caller.reasons.keys():
            call.reasons[rule] = caller.reasons[rule]["detail"]
        call.score = self.rules.score(call.reasons)
        if "HIDDEN_SIGNALLING" in call.reasons:
            self._alert("HIDDEN_SIGNALLING", call.reasons["HIDDEN_SIGNALLING"], call.score,
                        caller, ts, call)

    def _behaviour(self, e: Entity, ts: float) -> None:
        for rule, detail in self.rules.behaviour(e, ts).items():
            self._flag(e, rule, detail, ts)

    def _flag(self, e: Entity, rule: str, detail: str, ts: float, call: Call | None = None):
        new = rule not in e.reasons
        e.reasons[rule] = {"detail": detail, "ts": ts}
        if new and rule in BEHAVIOUR:
            # A pattern is made of earlier calls, so flag those too.
            since = ts - self.d["window_seconds"]
            for c in self.recent_calls:
                if c.end >= since and rule not in c.reasons \
                        and self._entity(c.caller_ip, c.caller_uri, c.end) is e:
                    c.reasons[rule] = detail
                    c.score = self.rules.score(c.reasons)
                    self.on_call_end(c)
        self._alert(rule, detail, self.rules.score(e.reasons), e, ts, call)

    def _alert(self, rule, detail, score, e: Entity, ts, call) -> None:
        if score < self.cfg["alert_threshold"]:
            return
        last = self._cooldown.get((rule, e.key))
        if last is not None and ts - last < self.cfg["alert_cooldown_seconds"]:
            return
        self._cooldown[(rule, e.key)] = ts
        alert = {"id": uuid.uuid4().hex[:10], "ts": ts, "rule": rule, "title": TITLES[rule],
                 "detail": detail, "score": score, "level": level(score), "entity": e.key,
                 "call_id": call.id if call else ""}
        self.alerts.appendleft(alert)
        self.stats["alerts"] += 1
        log.warning("%s alert: %s", alert["level"].upper(), alert["title"])
        self.on_alert(alert)

    def entity_score(self, e: Entity) -> int:
        return self.rules.score(e.reasons)

    # ------------------------------------------------------- housekeeping
    def tick(self, now: float) -> None:
        """Expire idle flows and calls. Runs once per second of traffic time."""
        with self.lock:
            self.now = max(self.now, now)
            self._next_tick = self.now + 1
            idle = self.t["media_idle_seconds"]
            for call in list(self.calls.values()):
                if call.state != "active":
                    if self.now - call.start > self.t["ringing_seconds"]:
                        self._end(call, self.now, "no answer", "missed")
                elif call.last_media:
                    # A SIP call may be on hold, so give it longer before calling it over.
                    if self.now - call.last_media > (idle * 4 if call.kind == "SIP" else idle):
                        self._end(call, call.last_media, "media stopped")
                elif self.now - call.answered > 4 * 3600:
                    self._end(call, self.now, "no hang-up seen")
            for key in [k for k, f in self.flows.items()
                        if self.now - f.last_seen > self.t["flow_idle_seconds"]]:
                del self.flows[key]
            old = self.now - 30
            for cid in [k for k, c in self.sip_calls.items() if c.end and c.end < old]:
                del self.sip_calls[cid]
            for ep in [k for k, c in self.media_index.items() if c.end and c.end < old]:
                del self.media_index[ep]
            for ip in [k for k, v in self.tls_signalling.items() if self.now - v["ts"] > 7200]:
                del self.tls_signalling[ip]
            stale = self.now - 6 * self.d["window_seconds"]
            for e in self.entities.values():
                for rule in [r for r in BEHAVIOUR & e.reasons.keys()
                             if e.reasons[r]["ts"] < stale]:
                    del e.reasons[rule]
            for k in [k for k, ts in self._cooldown.items()
                      if self.now - ts > self.cfg["alert_cooldown_seconds"]]:
                del self._cooldown[k]
            self.watchlist.reload_if_changed()
            flagged = sum(c.score >= self.cfg["alert_threshold"] for c in self.calls.values())
            self.timeline.append((int(self.now), len(self.calls), flagged))

    def finish(self) -> None:
        """End of input: close whatever is still open."""
        with self.lock:
            for call in list(self.calls.values()):
                state = "ended" if call.answered is not None else "missed"
                self._end(call, call.last_media or self.now, "capture ended", state)

    # -------------------------------------------------------------- output
    def media_stats(self, call: Call) -> dict:
        streams = [s for f in call.flows for s in f.best_streams()]
        dirs = [d for f in call.flows for d in f.dirs]
        names = []
        for s in streams:
            name = call.codecs.get(s.pt, proto.STATIC_PT.get(s.pt, (f"dynamic {s.pt}",)))[0]
            if name not in names:
                names.append(name)
        expected = sum(s.expected for s in streams)
        received = sum(min(s.received, s.expected) for s in streams)
        gaps = sorted(itertools.chain.from_iterable(d.gaps for d in dirs))
        return {
            "packets": sum(d.packets for d in dirs), "bytes": sum(d.bytes for d in dirs),
            "codecs": names, "loss_pct": round(100 * (1 - received / expected), 2)
            if expected > 0 else None,
            "jitter_ms": round(max((s.jitter_ms for s in streams), default=0), 1)
            if streams else None,
            "packet_interval_ms": round(gaps[len(gaps) // 2], 1) if gaps else None,
        }

    def call_record(self, c: Call) -> dict:
        def party(ip, uri, ua):
            return {"ip": ip, "uri": uri, "user_agent": ua, "location": self.geo.lookup(ip)}
        return {
            "id": c.id, "kind": c.kind, "state": c.state, "start": c.start,
            "answered": c.answered, "end": c.end, "duration": round(c.duration(self.now), 2),
            "end_reason": c.end_reason,
            "caller": party(c.caller_ip, c.caller_uri, c.caller_ua),
            "callee": party(c.callee_ip, c.callee_uri, c.callee_ua),
            "public_ips": sorted(c.public_ips), "signalling": c.signalling,
            "encryption": c.encryption,
            "short_call": c.end is not None and c.answered is not None
            and c.duration(self.now) < self.d["short_call_seconds"],
            "media": self.media_stats(c), "score": c.score, "level": level(c.score),
            "reasons": [{"rule": r, "title": TITLES[r], "detail": d,
                         "points": round(100 * self.cfg["weights"][r])}
                        for r, d in c.reasons.items()],
        }

    def entity_record(self, e: Entity) -> dict:
        score = self.entity_score(e)
        return {
            "key": e.key, "ip": e.ip, "uris": sorted(e.uris)[:10], "uri_count": len(e.uris),
            "user_agents": sorted(e.user_agents)[:5], "location": self.geo.lookup(e.ip),
            "calls_made": e.calls_made, "calls_received": e.calls_received,
            "talk_seconds": round(e.talk_seconds, 1), "first_seen": e.first_seen,
            "last_seen": e.last_seen, "score": score, "level": level(score),
            "reasons": [{"rule": r, "title": TITLES[r], "detail": v["detail"],
                         "points": round(100 * self.cfg["weights"][r])}
                        for r, v in e.reasons.items()],
        }

    def snapshot(self) -> dict:
        with self.lock:
            live = sorted(self.calls.values(), key=lambda c: (-c.score, -c.start))
            flagged = [e for e in self.entities.values() if e.reasons]
            flagged.sort(key=lambda e: (-self.entity_score(e), -e.last_seen))
            return {
                "now": self.now, "stats": dict(self.stats),
                "active": [self.call_record(c) for c in live[:200]],
                "active_total": len(live),
                "recent": [self.call_record(c) for c in itertools.islice(self.recent_calls, 150)],
                "entities": [self.entity_record(e) for e in flagged[:50]],
                "alerts": list(itertools.islice(self.alerts, 60)),
                "timeline": list(self.timeline)[-300:],
            }
