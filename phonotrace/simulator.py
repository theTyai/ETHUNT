"""Synthetic VoIP traffic with known answers.

All addresses are private or from the documentation ranges (RFC 5737), so no real
host is ever portrayed as suspicious. Media payloads are random bytes.
"""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field

from .flows import Packet

PBX = "192.0.2.10"               # normal VoIP provider
BLACKLISTED = "203.0.113.66"     # in data/demo_watchlist.json
TOR_RELAY = "203.0.113.200"      # in data/demo_watchlist.json
SCANNER = "198.51.100.99"
ROBOCALLER = "10.20.0.77"
ONE_RINGER = "10.20.0.88"


@dataclass
class Truth:
    """What a perfect detector would report."""
    calls: list = field(default_factory=list)     # {"a", "b", "start", "end", "kind"}
    alerts: set = field(default_factory=set)      # {(rule, ip)}


class Simulator:
    def __init__(self, seed: int = 7, start: float = 1_700_000_000.0):
        self.rng = random.Random(seed)
        self.t0 = start
        self.packets: list[Packet] = []
        self.truth = Truth()
        self._port = 20000

    # ------------------------------------------------------------ helpers
    def _bytes(self, n: int) -> bytes:
        return self.rng.getrandbits(8 * n).to_bytes(n, "big") if n else b""

    def _ports(self) -> int:
        self._port += 2
        return self._port

    def _send(self, t, src, dst, payload, transport="udp"):
        self.packets.append(Packet(self.t0 + t, src[0], src[1], dst[0], dst[1], transport,
                                   payload, len(payload)))

    def _sip(self, t, src, dst, first, call_id, frm, to, cseq, ua="", sdp="", tag="",
             agent_header="User-Agent"):
        head = [first, f"Via: SIP/2.0/UDP {src[0]}:{src[1]};branch=z9hG4bK{self.rng.random()}",
                f"From: <{frm}>;tag=a1", f"To: <{to}>" + (f";tag={tag}" if tag else ""),
                f"Call-ID: {call_id}", f"CSeq: {cseq}"]
        if ua:
            head.append(f"{agent_header}: {ua}")
        if sdp:
            head.append("Content-Type: application/sdp")
        head.append(f"Content-Length: {len(sdp)}")
        self._send(t, src, dst, ("\r\n".join(head) + "\r\n\r\n" + sdp).encode())

    def _sdp(self, ip, port, srtp):
        key = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:DEMOKEYDEMOKEYDEMOKEY\r\n" if srtp else ""
        return (f"v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n"
                f"m=audio {port} RTP/{'SAVP' if srtp else 'AVP'} 0\r\n"
                f"a=rtpmap:0 PCMU/8000\r\n{key}")

    def _voice(self, t, length, a, b, size=160, pt=0, step=160, loss=0.0, ptime=0.02,
               wrap=lambda s: s, header=True):
        """Two directions of media with 1-2 ms of network jitter."""
        for src, dst in ((a, b), (b, a)):
            ssrc, seq, ts = self.rng.getrandbits(32), self.rng.getrandbits(16), 0
            off = self.rng.uniform(0, ptime)
            for i in range(int(length / ptime)):
                if self.rng.random() >= loss:
                    n = size + (self.rng.randint(-15, 15) if pt >= 96 or not header else 0)
                    head = struct.pack("!BBHII", 0x80, pt, (seq + i) & 0xFFFF,
                                       (ts + i * step) & 0xFFFFFFFF, ssrc) if header else b""
                    first = b"\x04\0\0\0" if not header else b""   # WireGuard data message
                    self._send(t + off + i * ptime + abs(self.rng.gauss(0, 0.001)), src, dst,
                               wrap(head + first + self._bytes(n)))

    # ---------------------------------------------------------- scenarios
    def sip_call(self, t, caller, callee, frm, to, talk, ring=2.0, ua="Linphone/5.2",
                 srtp=False, outcome="answered", callee_ua="Asterisk PBX 20.5"):
        a, b, cid = (caller, 5060), (callee, 5060), f"{self.rng.getrandbits(64):x}@{caller}"
        ap, bp = self._ports(), self._ports()
        args = dict(call_id=cid, frm=frm, to=to)
        self._sip(t, a, b, f"INVITE {to} SIP/2.0", cseq="1 INVITE", ua=ua,
                  sdp=self._sdp(caller, ap, srtp), **args)
        self._sip(t + .05, b, a, "SIP/2.0 100 Trying", cseq="1 INVITE", **args)
        self._sip(t + .2, b, a, "SIP/2.0 180 Ringing", cseq="1 INVITE", tag="b", **args)
        if outcome == "cancelled":
            self._sip(t + ring, a, b, f"CANCEL {to} SIP/2.0", cseq="1 CANCEL", **args)
            self._sip(t + ring + .02, b, a, "SIP/2.0 487 Request Terminated", cseq="1 INVITE",
                      tag="b", **args)
            return
        up = t + ring
        self._sip(up, b, a, "SIP/2.0 200 OK", cseq="1 INVITE", tag="b", ua=callee_ua,
                  agent_header="Server", sdp=self._sdp(callee, bp, srtp), **args)
        self._sip(up + .03, a, b, f"ACK {to} SIP/2.0", cseq="1 ACK", tag="b", **args)
        self._voice(up + .05, talk - .1, (caller, ap), (callee, bp),
                    loss=self.rng.choice((0, 0, .01)))
        self._sip(up + talk, a, b, f"BYE {to} SIP/2.0", cseq="2 BYE", tag="b", **args)
        self._sip(up + talk + .03, b, a, "SIP/2.0 200 OK", cseq="2 BYE", tag="b", **args)
        self._truth_call(caller, callee, up, up + talk, "SIP")

    def _truth_call(self, a, b, start, end, kind):
        self.truth.calls.append({"a": a, "b": b, "start": self.t0 + start,
                                 "end": self.t0 + end, "kind": kind})

    def webrtc_call(self, t, a_ip, b_ip, talk):
        """STUN check, DTLS handshake, then SRTP: no readable signalling at all."""
        a, b, tx = (a_ip, self._ports()), (b_ip, self._ports()), self._bytes(12)
        self._send(t, a, b, struct.pack("!HH", 1, 0) + b"\x21\x12\xa4\x42" + tx)
        public = bytes(x ^ y for x, y in zip(bytes([198, 51, 100, 20]), b"\x21\x12\xa4\x42"))
        attr = struct.pack("!HHBBH", 0x20, 8, 0, 1, 40000 ^ 0x2112) + public
        self._send(t + .03, b, a, struct.pack("!HH", 0x101, len(attr)) + b"\x21\x12\xa4\x42"
                   + tx + attr)
        for i, (s, d) in enumerate(((a, b), (b, a), (a, b), (b, a))):
            body = self._bytes(120)
            self._send(t + .1 + i * .04, s, d,
                       b"\x16\xfe\xfd" + bytes(8) + struct.pack("!H", len(body)) + body)
        self._voice(t + .4, talk, a, b, size=80, pt=111, step=960)
        self._truth_call(a_ip, b_ip, t + .4, t + .4 + talk, "MEDIA")

    def vpn_voice(self, t, a_ip, b_ip, talk):
        """Voice inside an encrypted tunnel: only sizes and timing are visible."""
        self._voice(t, talk, (a_ip, self._ports()), (b_ip, 51820), size=130, header=False)
        self._truth_call(a_ip, b_ip, t, t + talk, "OPAQUE")

    def scan(self, t, ip, target, n):
        for i in range(n):
            self._sip(t + i * .15, (ip, 5071), (target, 5060), f"OPTIONS sip:{100+i}@{target} "
                      "SIP/2.0", f"scan{i}", f"sip:{100+i}@{target}", f"sip:{100+i}@{target}",
                      "1 OPTIONS", ua="friendly-scanner")

    # ---- traffic that must NOT be reported as calls
    def dns(self, t, ip, n):
        for i in range(n):
            src, tid = (ip, 40000 + i), self._bytes(2)
            self._send(t + i * .7, src, ("192.0.2.53", 53), tid + b"\x01\0" + self._bytes(30))
            self._send(t + i * .7 + .02, ("192.0.2.53", 53), src, tid + b"\x81\x80"
                       + self._bytes(90))

    def quic_download(self, t, ip, seconds):
        a, b = (ip, 50555), ("192.0.2.80", 443)
        self._send(t, a, b, b"\xc3\0\0\0\x01" + self._bytes(1195))
        for i in range(int(seconds * 60)):
            self._send(t + .1 + i / 60, b, a, b"\x45" + self._bytes(1199))
            if i % 2 == 0:
                self._send(t + .11 + i / 60, a, b, b"\x45" + self._bytes(35))

    def game(self, t, ip, seconds):
        """Online game: small two-way packets at 64 updates per second."""
        a, b = (ip, 27005), ("192.0.2.90", 27015)
        for s, d, off in ((a, b, 0), (b, a, .005)):
            for i in range(int(seconds * 64)):
                self._send(t + off + i / 64 + abs(self.rng.gauss(0, .001)), s, d,
                           self._bytes(self.rng.randint(60, 160)))

    def random_udp(self, t, ip, n):
        """Bytes that start like RTP but are not a stream."""
        for i in range(n):
            self._send(t + i * .02, (ip, 6000), ("192.0.2.91", 6001),
                       b"\x80" + self._bytes(170))

    # --------------------------------------------------------- full script
    def standard(self) -> "Simulator":
        """About three minutes covering every detection rule plus innocent traffic."""
        r = self.rng
        for i in range(10):                                     # ordinary calls
            self.sip_call(1 + i * 14, f"10.20.0.{11 + i}", PBX, f"sip:user{i}@example.org",
                          f"sip:desk{i}@example.net", r.uniform(25, 60), srtp=i % 3 == 0)
        self.webrtc_call(12, "10.20.0.31", "192.0.2.120", 40)
        self.webrtc_call(70, "10.20.0.32", "192.0.2.121", 55)
        self.dns(2, "10.20.0.41", 200)
        self.quic_download(15, "10.20.0.42", 40)
        self.game(20, "10.20.0.43", 60)
        self.random_udp(30, "10.20.0.44", 600)

        self.vpn_voice(25, "10.20.0.51", "192.0.2.150", 45)     # voice hidden in a tunnel
        self.sip_call(35, "10.20.0.52", BLACKLISTED, "sip:kiran@example.org",
                      "sip:drop@bad.example", 50, srtp=True)
        self.truth.alerts |= {("WATCHLIST_IP", BLACKLISTED), ("WATCHLIST_URI", BLACKLISTED)}
        self.webrtc_call(60, "10.20.0.53", TOR_RELAY, 45)
        self.truth.alerts.add(("ANONYMIZER", TOR_RELAY))
        for i in range(12):                                     # robocaller
            self.sip_call(50 + i * 9, ROBOCALLER, PBX, "sip:promo@example.org",
                          f"sip:{r.randrange(10**9, 10**10)}@example.net", r.uniform(3, 6), 1.0)
        self.truth.alerts |= {("SHORT_CALL_BURST", ROBOCALLER), ("FAN_OUT", ROBOCALLER)}
        for i in range(9):                                      # one-ring scam
            self.sip_call(80 + i * 6, ONE_RINGER, PBX, "sip:ring@example.org",
                          f"sip:{r.randrange(10**9, 10**10)}@example.net", 0, 1.5,
                          outcome="cancelled")
        self.truth.alerts.add(("ONE_RING_BURST", ONE_RINGER))
        self.scan(100, SCANNER, "10.20.0.5", 60)
        self.truth.alerts |= {("SIP_PROBE", SCANNER), ("WATCHLIST_USER_AGENT", SCANNER)}
        self.packets.sort(key=lambda p: p.ts)
        return self

    def write_pcap(self, path) -> None:
        """Write a standard Ethernet capture that Wireshark can open."""
        import ipaddress
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for p in self.packets:
                udp = struct.pack("!HHHH", p.sport, p.dport, 8 + len(p.payload), 0) + p.payload
                ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                                 ipaddress.IPv4Address(p.src).packed,
                                 ipaddress.IPv4Address(p.dst).packed)
                total = sum(struct.unpack("!10H", ip))
                total = (total & 0xFFFF) + (total >> 16)
                total = ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF
                frame = bytes(12) + b"\x08\x00" + ip[:10] + struct.pack("!H", total) + ip[12:] + udp
                f.write(struct.pack("<IIII", int(p.ts), int(p.ts % 1 * 1e6), len(frame),
                                    len(frame)) + frame)
