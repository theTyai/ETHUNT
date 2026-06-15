"""Packet sources: live interface or capture file. Both feed Engine.process."""
from __future__ import annotations

import contextlib
import ipaddress
import logging
import struct
import threading
import time

from .flows import Packet

log = logging.getLogger("phonotrace")

# pcap link types
ETHERNET, NULL, RAW, SLL, LOOP, SLL2 = 1, 0, 101, 113, 108, 276


def decode(link: int, data: bytes, ts: float) -> Packet | None:
    """Link layer + IPv4/IPv6 + UDP/TCP, straight from bytes. None if not IP/UDP/TCP."""
    try:
        if link == ETHERNET:
            off, etype = 14, data[12:14]
            while etype in (b"\x81\x00", b"\x88\xa8"):
                etype = data[off + 2:off + 4]
                off += 4
            if etype not in (b"\x08\x00", b"\x86\xdd"):
                return None
        elif link in (RAW, 12, 14, 228, 229):
            off = 0
        elif link == SLL:
            off = 16
        elif link == SLL2:
            off = 20
        elif link in (NULL, LOOP):
            off = 4
        else:
            return None
        version = data[off] >> 4
        if version == 4:
            ihl = (data[off] & 0x0F) * 4
            total, _, frag = struct.unpack("!HHH", data[off + 2:off + 8])
            if frag & 0x1FFF:
                return None                       # later fragment: no ports in it
            nh = data[off + 9]
            src = str(ipaddress.IPv4Address(data[off + 12:off + 16]))
            dst = str(ipaddress.IPv4Address(data[off + 16:off + 20]))
            end = off + total if total else len(data)
            off += ihl
        elif version == 6:
            plen, nh = struct.unpack("!HB", data[off + 4:off + 7])
            src = str(ipaddress.IPv6Address(data[off + 8:off + 24]))
            dst = str(ipaddress.IPv6Address(data[off + 24:off + 40]))
            off += 40
            end = off + plen if plen else len(data)
            while nh in (0, 43, 44, 60):
                if nh == 44:
                    if struct.unpack("!H", data[off + 2:off + 4])[0] & 0xFFF8:
                        return None
                    nh, off = data[off], off + 8
                else:
                    nh, off = data[off], off + 8 + data[off + 1] * 8
        else:
            return None
        sport, dport = struct.unpack("!HH", data[off:off + 4])
        if nh == 17:
            size = struct.unpack("!H", data[off + 4:off + 6])[0] - 8
            return Packet(ts, src, sport, dst, dport, "udp", data[off + 8:min(end, len(data))],
                          max(0, size))
        if nh == 6:
            off += (data[off + 12] >> 4) * 4
            return Packet(ts, src, sport, dst, dport, "tcp", data[off:end], max(0, end - off))
    except (IndexError, struct.error, ValueError):
        pass
    return None


def read_pcap(path):
    """Yield Packets from a .pcap or .pcapng file."""
    from scapy.utils import RawPcapNgReader, RawPcapReader
    with contextlib.closing(RawPcapReader(str(path))) as reader:
        ng = isinstance(reader, RawPcapNgReader)
        frac = 1e9 if getattr(reader, "nano", False) else 1e6
        for data, meta in reader:
            if ng:
                if meta.tshigh is None:
                    continue
                ts, link = ((meta.tshigh << 32) + meta.tslow) / meta.tsresol, meta.linktype
            else:
                ts, link = meta.sec + meta.usec / frac, reader.linktype
            pkt = decode(link, data, ts)
            if pkt:
                yield pkt


class Replay(threading.Thread):
    """Feeds packets at a chosen speed (0 = as fast as possible)."""

    def __init__(self, engine, packets, speed: float = 1.0, rebase: bool = False):
        super().__init__(daemon=True, name="replay")
        self.engine, self.packets, self.speed, self.rebase = engine, packets, speed, rebase
        self.stop_event = threading.Event()
        self.state = "running"

    def run(self) -> None:
        wall = first = None
        try:
            for pkt in self.packets:
                if self.stop_event.is_set():
                    break
                if first is None:
                    first, wall = pkt.ts, time.time()
                elapsed = pkt.ts - first
                if self.speed:
                    delay = wall + elapsed / self.speed - time.time()
                    if delay > 0.002 and self.stop_event.wait(delay):
                        break
                if self.rebase:
                    pkt.ts = wall + elapsed
                self.engine.process(pkt)
            self.engine.finish()
            self.state = "finished"
        except Exception:
            log.exception("Replay stopped")
            self.state = "failed"

    def stop(self) -> None:
        self.stop_event.set()


class Live:
    """Passive capture with scapy (needs Npcap on Windows, root on Linux/macOS)."""

    def __init__(self, engine, iface, bpf: str, may_continue):
        self.engine, self.iface, self.bpf, self.may_continue = engine, iface, bpf, may_continue
        self.stop_event = threading.Event()
        self.state = "starting"

    def start(self) -> None:
        from scapy.all import AsyncSniffer
        self.sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf, prn=self._packet,
                                    store=False, promisc=True)
        self.sniffer.start()
        threading.Thread(target=self._clock, daemon=True, name="clock").start()

    def _packet(self, pkt) -> None:
        if self.stop_event.is_set():
            return
        link = {"Ether": ETHERNET, "CookedLinux": SLL, "CookedLinuxV2": SLL2, "IP": RAW,
                "IPv6": RAW, "Loopback": NULL}.get(type(pkt).__name__)
        if link is not None:
            decoded = decode(link, pkt.original, float(pkt.time))
            if decoded:
                self.engine.process(decoded)

    def _clock(self) -> None:
        # Calls must also time out when no packets arrive.
        while not self.stop_event.wait(1):
            if not self.sniffer.thread.is_alive():
                exc = getattr(self.sniffer, "exception", None)
                self.state = f"failed: {exc}" if exc else "failed"
                log.error("Capture stopped: %s", exc)
                return
            self.state = "running"
            if not self.may_continue():
                log.error("Authorisation expired: capture stopped")
                self.stop()
                self.state = "stopped: authorisation expired"
                return
            self.engine.tick(time.time())

    def stop(self) -> None:
        self.stop_event.set()
        self.state = "stopped"
        try:
            self.sniffer.stop(join=False)
        except Exception as exc:      # scapy raises if the thread already ended
            log.debug("sniffer.stop: %s", exc)
        self.engine.finish()


def interfaces() -> list[tuple[str, str]]:
    """(name to capture on, description) for every interface."""
    from scapy.all import conf
    out = []
    for i in conf.ifaces.values():
        text = " ".join(x for x in (getattr(i, "description", ""), getattr(i, "ip", "")) if x)
        out.append((i.network_name, text or i.name))
    return out
