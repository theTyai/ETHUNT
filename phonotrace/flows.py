"""Per-flow statistics: RTP confirmation, media quality, and timing analysis.

Nothing here keeps a payload. A flow stores counters, header fields, and the last
few packet sizes and gaps.
"""
from __future__ import annotations

import struct
from collections import deque
from dataclasses import dataclass, field
from statistics import median

from . import protocols as proto

MAX_SSRC = 16
QUIC_VERSIONS = (b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf")
# Voice codecs send one frame per packet interval. Game ticks (50, 33, 16.7 ms) don't fit.
VOICE_PTIME_MS = (10, 20, 30, 40, 60)


@dataclass
class Packet:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    transport: str     # "udp" or "tcp"
    payload: bytes     # inspected once, then dropped
    size: int          # payload length on the wire


@dataclass
class RtpStream:
    """One SSRC in one direction. Loss and jitter follow RFC 3550."""
    pt: int
    clock: int
    base_seq: int
    max_seq: int
    cycles: int = 0
    received: int = 1
    in_order: int = 1
    jitter: float = 0.0
    first_ts: float = 0.0
    last_ts: float = 0.0
    last_transit: float | None = None

    def update(self, r: proto.Rtp, ts: float) -> None:
        delta = (r.seq - self.max_seq) & 0xFFFF
        if delta < 3000:
            if r.seq < self.max_seq:
                self.cycles += 65536
            self.max_seq = r.seq
            if 0 < delta <= 20:
                self.in_order += 1
        elif delta < 65436:          # a jump no real stream makes
            self.in_order = max(1, self.in_order - 4)
        self.received += 1
        self.last_ts = ts
        if r.pt == self.pt and self.clock:
            transit = ts * self.clock - r.ts
            if self.last_transit is not None:
                d = abs(transit - self.last_transit)
                if d < self.clock:   # ignore talk-spurt jumps and timestamp wrap
                    self.jitter += (d - self.jitter) / 16
            self.last_transit = transit

    @property
    def expected(self) -> int:
        return self.cycles + self.max_seq - self.base_seq + 1

    @property
    def loss(self) -> float:
        return max(0.0, 1 - self.received / self.expected) if self.expected > 0 else 0.0

    @property
    def jitter_ms(self) -> float:
        return self.jitter / self.clock * 1000 if self.clock else 0.0


@dataclass
class Direction:
    packets: int = 0
    bytes: int = 0
    last_ts: float = 0.0
    gaps: deque = field(default_factory=lambda: deque(maxlen=150))    # ms
    sizes: deque = field(default_factory=lambda: deque(maxlen=150))
    streams: dict = field(default_factory=dict)                       # ssrc -> RtpStream

    def add(self, ts: float, size: int) -> None:
        if self.packets:
            self.gaps.append((ts - self.last_ts) * 1000)
        self.sizes.append(size)
        self.packets += 1
        self.bytes += size
        self.last_ts = ts


class Flow:
    """A UDP 5-tuple. ``a`` is whoever sent the first packet."""

    def __init__(self, pkt: Packet):
        self.a = (pkt.src, pkt.sport)
        self.b = (pkt.dst, pkt.dport)
        self.first_seen = self.last_seen = pkt.ts
        self.dirs = (Direction(), Direction())
        self.kinds: set[str] = set()       # STUN, TURN, DTLS, RTCP, QUIC
        self.media = ""                    # "", "RTP" or "OPAQUE" once confirmed
        self.media_start = 0.0
        self.media_last = 0.0
        self.mapped: dict[str, tuple] = {}  # inside ip -> (public ip, port), from STUN
        self.software = ""
        self.sni = ""
        self.call = None

    @staticmethod
    def key(pkt: Packet):
        a, b = (pkt.src, pkt.sport), (pkt.dst, pkt.dport)
        return (a, b) if a <= b else (b, a)

    def update(self, pkt: Packet, min_rtp: int, opaque_seconds: float | None) -> bool:
        """Account for one packet. True when the flow has just been confirmed as media."""
        self.last_seen = pkt.ts
        d = self.dirs[0 if (pkt.src, pkt.sport) == self.a else 1]
        p = pkt.payload

        # TURN ChannelData wraps the real packet in a 4-byte header.
        if ("STUN" in self.kinds and len(p) > 4 and 0x40 <= p[0] <= 0x4F
                and 0 <= len(p) - 4 - struct.unpack("!H", p[2:4])[0] <= 3):
            self.kinds.add("TURN")
            p = p[4:]

        stun = proto.parse_stun(p)
        if stun:
            self._stun(stun, pkt)
            return False
        if proto.is_dtls(p):
            self.kinds.add("DTLS")
            hello = proto.parse_client_hello(p, dtls=True)
            if hello and hello.sni:
                self.sni = hello.sni
            return False
        if proto.is_rtcp(p):
            self.kinds.add("RTCP")
            return False
        if len(p) > 6 and p[0] & 0xC0 == 0xC0 and (p[1:5] in QUIC_VERSIONS or p[1:4] == b"\xff\0\0"
                                                   or p[1:3] in (b"Q0", b"T0")):
            self.kinds.add("QUIC")

        d.add(pkt.ts, pkt.size)
        rtp = proto.parse_rtp(p)
        if rtp:
            stream = self._rtp(d, rtp, pkt.ts)
            if self.media == "RTP":
                self.media_last = pkt.ts
            elif stream and stream.in_order >= min_rtp and self._plausible(d):
                was_opaque = self.media == "OPAQUE"
                self.media, self.media_last = "RTP", pkt.ts
                if not was_opaque:
                    self.media_start = stream.first_ts
                    return True
            return False
        if self.media:
            self.media_last = pkt.ts
        elif opaque_seconds is not None and d.packets % 25 == 0 and self._sounds_like_voice(
                opaque_seconds):
            self.media, self.media_start, self.media_last = "OPAQUE", self.first_seen, pkt.ts
            return True
        return False

    def _stun(self, s: proto.Stun, pkt: Packet) -> None:
        self.kinds.add("STUN")
        if s.method in ("allocate", "channel-bind", "create-permission", "send", "data"):
            self.kinds.add("TURN")
        if s.software:
            self.software = s.software
        if s.cls == "success" and s.mapped and s.mapped[0] != pkt.dst:
            self.mapped[pkt.dst] = s.mapped

    @staticmethod
    def _rtp(d: Direction, r: proto.Rtp, ts: float) -> RtpStream | None:
        stream = d.streams.get(r.ssrc)
        if stream:
            stream.update(r, ts)
            return stream
        if len(d.streams) >= MAX_SSRC:   # random data: forget the weakest candidate
            weakest = min(d.streams, key=lambda k: d.streams[k].in_order)
            if d.streams[weakest].in_order > 3:
                return None
            del d.streams[weakest]
        clock = proto.STATIC_PT.get(r.pt, ("", 48000))[1]
        d.streams[r.ssrc] = RtpStream(r.pt, clock, r.seq, r.seq, first_ts=ts, last_ts=ts)
        return None

    def _plausible(self, d: Direction) -> bool:
        # Most of the direction must be explained by its RTP streams.
        explained = sum(s.received for s in d.streams.values() if s.in_order > 3)
        return explained >= 0.5 * d.packets

    def _sounds_like_voice(self, min_seconds: float) -> bool:
        """Timing-only detection for media whose headers are hidden (VPN, custom crypto).

        Voice is two steady streams of small packets, one per codec frame.
        """
        if "QUIC" in self.kinds or self.last_seen - self.first_seen < min_seconds:
            return False
        if 53 in (self.a[1], self.b[1]) or self.a[1] == self.b[1] == 123:   # DNS tunnel, NTP
            return False
        for d in self.dirs:
            if len(d.gaps) < 100:
                return False
            gap = median(d.gaps)
            if min(abs(gap - f) for f in VOICE_PTIME_MS) > max(1.0, 0.06 * gap):
                return False
            steady = sum(0.5 * gap <= g <= 1.5 * gap for g in d.gaps) / len(d.gaps)
            if steady < 0.7 or not 30 <= median(d.sizes) <= 400:
                return False
            if sorted(d.sizes)[int(len(d.sizes) * 0.95)] > 700:
                return False
        return True

    def best_streams(self) -> list[RtpStream]:
        return [s for d in self.dirs for s in d.streams.values() if s.in_order >= 5]
