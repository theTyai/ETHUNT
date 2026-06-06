"""Packet inspection for VoIP protocols.

Privacy boundary: every function here takes raw bytes and returns *metadata only*.
No payload, message body, key or credential is ever returned, so nothing downstream
can store one. In particular the parsers discard:
  - RTP/SRTP payload (only the 12-byte header is read)
  - SIP MESSAGE/INFO bodies, and Authorization headers
  - SDES keys in SDP ``a=crypto`` lines (only "SDES was offered" is kept)
  - DTMF digits (RFC 4733 events are never decoded)
"""
from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass, field

STUN_MAGIC = b"\x21\x12\xa4\x42"

# RFC 3551 static payload types: number -> (codec, clock rate)
STATIC_PT = {
    0: ("PCMU", 8000), 3: ("GSM", 8000), 4: ("G723", 8000), 8: ("PCMA", 8000),
    9: ("G722", 8000), 10: ("L16", 44100), 11: ("L16", 44100), 13: ("CN", 8000),
    15: ("G728", 8000), 18: ("G729", 8000), 26: ("JPEG", 90000), 31: ("H261", 90000),
    32: ("MPV", 90000), 33: ("MP2T", 90000), 34: ("H263", 90000),
}

SIP_METHODS = (
    "INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK", "SUBSCRIBE",
    "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE",
)
_SIP_START = tuple(m.encode() + b" " for m in SIP_METHODS) + (b"SIP/2.0 ",)
MAX_FIELD = 256  # attacker-controlled strings are capped before they go anywhere


# ---------------------------------------------------------------- STUN / TURN
@dataclass
class Stun:
    method: str            # binding, allocate, send, data, ...
    cls: str               # request, indication, success, error
    software: str = ""
    mapped: tuple | None = None   # (ip, port) as seen from outside the NAT
    relayed: tuple | None = None  # TURN relay address


_STUN_METHODS = {1: "binding", 3: "allocate", 4: "refresh", 6: "send", 7: "data",
                 8: "create-permission", 9: "channel-bind"}
_STUN_CLASSES = {0: "request", 1: "indication", 2: "success", 3: "error"}


def is_stun(p: bytes) -> bool:
    # RFC 5389: top two bits zero, magic cookie, length a multiple of 4.
    return len(p) >= 20 and p[0] & 0xC0 == 0 and p[4:8] == STUN_MAGIC and p[3] & 3 == 0


def _xor_address(val: bytes, txid: bytes):
    if len(val) < 8:
        return None
    port = struct.unpack("!H", val[2:4])[0] ^ 0x2112
    key = STUN_MAGIC + txid
    if val[1] == 1:
        raw = bytes(a ^ b for a, b in zip(val[4:8], key))
    elif val[1] == 2 and len(val) >= 20:
        raw = bytes(a ^ b for a, b in zip(val[4:20], key))
    else:
        return None
    return str(ipaddress.ip_address(raw)), port


def parse_stun(p: bytes) -> Stun | None:
    if not is_stun(p):
        return None
    mtype, length = struct.unpack("!HH", p[:4])
    method = (mtype & 0x000F) | ((mtype & 0x00E0) >> 1) | ((mtype & 0x3E00) >> 2)
    cls = ((mtype & 0x0010) >> 4) | ((mtype & 0x0100) >> 7)
    out = Stun(_STUN_METHODS.get(method, f"0x{method:x}"), _STUN_CLASSES[cls])
    off, end = 20, min(20 + length, len(p))
    while off + 4 <= end:
        atype, alen = struct.unpack("!HH", p[off:off + 4])
        val = p[off + 4:off + 4 + alen]
        if len(val) < alen:
            break
        if atype == 0x0020:
            out.mapped = _xor_address(val, p[8:20])
        elif atype == 0x0016:
            out.relayed = _xor_address(val, p[8:20])
        elif atype == 0x8022:
            out.software = val.decode("utf-8", "replace").strip("\0 ")[:MAX_FIELD]
        off += 4 + alen + (-alen % 4)
    return out


# ------------------------------------------------------------------ DTLS / TLS
@dataclass
class TlsHello:
    version: str
    sni: str = ""
    alpn: tuple = ()


_TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
                 0xFEFF: "DTLS 1.0", 0xFEFD: "DTLS 1.2", 0xFEFC: "DTLS 1.3"}


def is_dtls(p: bytes) -> bool:
    # RFC 7983 demux range, plus a sane version and record length.
    return (len(p) >= 13 and 20 <= p[0] <= 26 and p[1:3] in (b"\xfe\xff", b"\xfe\xfd")
            and struct.unpack("!H", p[11:13])[0] <= 16640)


def parse_client_hello(p: bytes, dtls: bool = False) -> TlsHello | None:
    """Read version, server name and ALPN from an unencrypted (D)TLS ClientHello."""
    try:
        if dtls:
            if p[0] != 22 or p[13] != 1:
                return None
            body = p[25:]            # 13 record + 12 handshake header
        else:
            if p[0] != 22 or p[1] != 3 or p[5] != 1:
                return None
            body = p[9:]             # 5 record + 4 handshake header
        version = struct.unpack("!H", body[:2])[0]
        off = 34
        off += 1 + body[off]                                   # session id
        if dtls:
            off += 1 + body[off]                               # cookie
        off += 2 + struct.unpack("!H", body[off:off + 2])[0]   # cipher suites
        off += 1 + body[off]                                   # compression
        hello = TlsHello(_TLS_VERSIONS.get(version, hex(version)))
        if off + 2 > len(body):
            return hello
        end = min(len(body), off + 2 + struct.unpack("!H", body[off:off + 2])[0])
        off += 2
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", body[off:off + 4])
            ext = body[off + 4:off + 4 + elen]
            if etype == 0 and len(ext) > 5:
                n = struct.unpack("!H", ext[3:5])[0]
                hello.sni = ext[5:5 + n].decode("ascii", "replace")[:MAX_FIELD]
            elif etype == 16 and len(ext) > 2:
                names, i = [], 2
                while i < len(ext):
                    names.append(ext[i + 1:i + 1 + ext[i]].decode("ascii", "replace"))
                    i += 1 + ext[i]
                hello.alpn = tuple(names[:8])
            elif etype == 43 and 0x0304 in struct.unpack(
                    f"!{(len(ext) - 1) // 2}H", ext[1:1 + (len(ext) - 1) // 2 * 2]):
                hello.version = "TLS 1.3"
            off += 4 + elen
        return hello
    except (IndexError, struct.error):
        return None


# ------------------------------------------------------------------ RTP / RTCP
@dataclass
class Rtp:
    pt: int
    seq: int
    ts: int
    ssrc: int
    marker: bool


def is_rtcp(p: bytes) -> bool:
    if len(p) < 8 or p[0] >> 6 != 2 or not 200 <= p[1] <= 207:
        return False
    return (struct.unpack("!H", p[2:4])[0] + 1) * 4 <= len(p)


def parse_rtp(p: bytes) -> Rtp | None:
    """Header fields if the packet *could* be RTP. One packet proves nothing:
    flows.py only confirms RTP once a stream behaves like one."""
    if len(p) < 13 or p[0] >> 6 != 2 or 192 <= p[1] <= 223:
        return None
    header = 12 + 4 * (p[0] & 0x0F)
    pt = p[1] & 0x7F
    if len(p) < header or 64 <= pt <= 95:   # collides with RTCP / unassigned (RFC 3551)
        return None
    seq, ts, ssrc = struct.unpack("!HII", p[2:12])
    return Rtp(pt, seq, ts, ssrc, bool(p[1] & 0x80))


# ------------------------------------------------------------------- SIP / SDP
@dataclass
class SdpMedia:
    kind: str                 # audio, video
    ip: str
    port: int
    codecs: dict = field(default_factory=dict)   # pt -> (name, clock)
    keying: str = "none"      # none, SDES, DTLS, ZRTP


@dataclass
class Sip:
    is_request: bool
    method: str               # for responses, the method from CSeq
    status: int = 0
    call_id: str = ""
    from_uri: str = ""
    to_uri: str = ""
    to_tag: bool = False
    user_agent: str = ""      # User-Agent, or Server on responses
    contact_host: str = ""
    media: list = field(default_factory=list)


_COMPACT = {"i": "call-id", "f": "from", "t": "to", "m": "contact", "c": "content-type",
            "l": "content-length", "v": "via"}
_URI = re.compile(r"(sips?|tel):([^\s;>?,\"<]+)", re.I)
_WANTED = {"call-id", "from", "to", "cseq", "user-agent", "server", "contact", "content-type"}


def is_sip(p: bytes) -> bool:
    return p.startswith(_SIP_START)


def _uri(value: str) -> str:
    m = _URI.search(value)
    if not m:
        return ""
    # Drop a password if one is embedded (sip:user:secret@host).
    body = re.sub(r"^([^:@]*):[^@]*@", r"\1@", m.group(2))
    return f"{m.group(1).lower()}:{body}"[:MAX_FIELD]


def _host(uri: str) -> str:
    host = uri.split(":", 1)[-1].rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]")[0]
    return host.split(":")[0]


def parse_sdp(body: str) -> list[SdpMedia]:
    media: list[SdpMedia] = []
    session_ip, session_key = "", "none"
    for line in body.splitlines():
        kind, _, value = line.strip().partition("=")
        cur = media[-1] if media else None
        if kind == "c":
            parts = value.split()
            if len(parts) == 3:
                ip = parts[2].split("/")[0]
                if cur:
                    cur.ip = ip
                else:
                    session_ip = ip
        elif kind == "m":
            parts = value.split()
            if len(parts) < 4 or not parts[1].split("/")[0].isdigit():
                continue
            m = SdpMedia(parts[0][:16], session_ip, int(parts[1].split("/")[0]),
                         keying=session_key)
            for pt in parts[3:]:
                if pt.isdigit() and int(pt) in STATIC_PT:
                    m.codecs[int(pt)] = STATIC_PT[int(pt)]
            media.append(m)
        elif kind == "a":
            key = None
            if value.startswith("rtpmap:") and cur:
                got = re.match(r"rtpmap:(\d+) ([\w.\-]+)/(\d+)", value)
                if got:
                    cur.codecs[int(got[1])] = (got[2][:24], int(got[3]))
            elif value.startswith("crypto:"):
                key = "SDES"          # the key itself is deliberately dropped here
            elif value.startswith("fingerprint:"):
                key = "DTLS"
            elif value.startswith("zrtp-hash:"):
                key = "ZRTP"
            if key and cur:
                cur.keying = key
            elif key:
                session_key = key
    return [m for m in media if m.port and m.ip]


def parse_sip(p: bytes) -> Sip | None:
    if not is_sip(p):
        return None
    head, _, body = p.partition(b"\r\n\r\n")
    lines = head.decode("utf-8", "replace").split("\r\n")
    # Unfold continuation lines, then keep only the headers we need.
    hdr: dict[str, str] = {}
    name = ""
    for line in lines[1:]:
        if line[:1] in (" ", "\t"):
            if name in hdr:
                hdr[name] += " " + line.strip()
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        name = _COMPACT.get(name, name)
        if name in _WANTED and name not in hdr:
            hdr[name] = value.strip()
    first = lines[0].split(" ", 2)
    if first[0] == "SIP/2.0":
        if len(first) < 2 or not first[1].isdigit():
            return None
        cseq = hdr.get("cseq", "").split()
        method = cseq[1].upper() if len(cseq) > 1 else ""
        msg = Sip(False, method if method in SIP_METHODS else "", int(first[1]))
    else:
        if len(first) < 3 or not first[2].startswith("SIP/2.0"):
            return None
        msg = Sip(True, first[0])
    msg.call_id = hdr.get("call-id", "")[:MAX_FIELD]
    if not msg.call_id:
        return None
    msg.from_uri = _uri(hdr.get("from", ""))
    msg.to_uri = _uri(hdr.get("to", ""))
    msg.to_tag = ";tag=" in hdr.get("to", "").lower()
    msg.user_agent = (hdr.get("user-agent") or hdr.get("server") or "")[:MAX_FIELD]
    msg.contact_host = _host(_uri(hdr.get("contact", ""))) if "contact" in hdr else ""
    # Only SDP is ever looked at; any other body (e.g. a text MESSAGE) is ignored.
    if "application/sdp" in hdr.get("content-type", "").lower():
        msg.media = parse_sdp(body.decode("utf-8", "replace"))
    return msg
