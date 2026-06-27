#!/usr/bin/env python3
"""Make a real capture safe to share for testing.

  python tools/anonymize_pcap.py real.pcap safe.pcap

Keeps timing, sizes and protocol headers; removes who and what:
  - every address becomes a made-up one (consistent within the file, not reversible:
    the key is random and thrown away)
  - media, DTLS and unrecognised payloads become zeros after their header
  - SIP is rebuilt from metadata only, with user names replaced and keys, bodies and
    unknown headers dropped
Traffic that is not UDP, and anything not IPv4, is left out.
"""
import argparse
import hashlib
import hmac
import ipaddress
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from phonotrace import capture, protocols as proto      # noqa: E402
from phonotrace.simulator import Simulator              # noqa: E402

KEY = secrets.token_bytes(32)


def digest(text: str) -> int:
    return int.from_bytes(hmac.new(KEY, text.encode(), hashlib.sha256).digest()[:4], "big")


def ip(addr: str) -> str:
    private = ipaddress.ip_address(addr).is_private
    base, bits = ("10.0.0.0", 24) if private else ("198.18.0.0", 17)   # RFC 2544 test range
    return str(ipaddress.ip_address(int(ipaddress.ip_address(base)) + digest(addr) % 2 ** bits))


def user(uri: str) -> str:
    return f"sip:user{digest(uri) % 10**8:08d}@example.invalid"


def sip(m: proto.Sip) -> bytes:
    first = f"{m.method} {user(m.to_uri)} SIP/2.0" if m.is_request else f"SIP/2.0 {m.status} -"
    sdp = ""
    for s in m.media:
        try:
            host = ip(s.ip)
        except ValueError:               # host name instead of an address
            continue
        sdp += f"m={s.kind} {s.port} RTP/AVP {' '.join(map(str, s.codecs))}\r\nc=IN IP4 {host}\r\n"
        sdp += "".join(f"a=rtpmap:{pt} {n}/{c}\r\n" for pt, (n, c) in s.codecs.items())
        sdp += {"DTLS": "a=fingerprint:removed\r\n", "SDES": "a=crypto:removed\r\n",
                "ZRTP": "a=zrtp-hash:removed\r\n"}.get(s.keying, "")
    head = [first, f"From: <{user(m.from_uri)}>",
            f"To: <{user(m.to_uri)}>" + (";tag=x" if m.to_tag else ""),
            f"Call-ID: {digest(m.call_id):08x}", f"CSeq: 1 {m.method}"]
    if m.user_agent:
        head.append(f"User-Agent: {m.user_agent}")
    if sdp:
        head.append("Content-Type: application/sdp")
    return ("\r\n".join(head) + "\r\n\r\n" + sdp).encode()


def scrub(p) -> bytes | None:
    data = p.payload
    if proto.is_sip(data):
        m = proto.parse_sip(data)
        return sip(m) if m else None
    if proto.is_stun(data):
        # Header only: STUN attributes carry addresses and user names.
        return data[:2] + b"\0\0" + data[4:20]
    keep = 13 if proto.is_dtls(data) else 12 if proto.parse_rtp(data) else 4
    return data[:keep] + bytes(max(0, len(data) - keep))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    if args.output.exists():
        raise SystemExit(f"{args.output} already exists")
    out, skipped = Simulator(), 0
    for p in capture.read_pcap(args.source):
        if p.transport != "udp" or ":" in p.src:
            skipped += 1
            continue
        payload = scrub(p)
        if payload is None:
            skipped += 1
            continue
        p.src, p.dst, p.payload = ip(p.src), ip(p.dst), payload
        out.packets.append(p)
    out.write_pcap(args.output)
    print(f"Wrote {len(out.packets)} packets; left out {skipped}.")


if __name__ == "__main__":
    main()
