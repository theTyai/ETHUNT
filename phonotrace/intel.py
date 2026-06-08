"""Watchlists and geolocation."""
from __future__ import annotations

import ipaddress
import json
import logging
from functools import lru_cache
from pathlib import Path

import geoip2.database
import geoip2.errors

log = logging.getLogger("phonotrace")

ANONYMIZERS = {"tor", "vpn", "proxy", "hidden-service"}


class Watchlist:
    """Known-bad IPs/CIDRs, SIP URIs/domains and user agents, reloaded when the file changes.

    {"ips": [{"value": "203.0.113.0/24", "label": "...", "category": "fraud", "source": "..."}],
     "uris": [{"value": "sip:x@y" or "domain.example", ...}],
     "user_agents": [{"value": "friendly-scanner", ...}]}   # case-insensitive substring
    """

    def __init__(self, *paths: Path):
        self.paths = [Path(p) for p in paths]
        self._mtimes: list = []
        self.hosts: dict = {}
        self.networks: list = []
        self.uris: dict = {}
        self.user_agents: list = []
        self.reload_if_changed()

    def _stat(self) -> list:
        return [p.stat().st_mtime_ns if p.exists() else None for p in self.paths]

    def reload_if_changed(self) -> bool:
        mtimes = self._stat()
        if mtimes == self._mtimes:
            return False
        try:
            self._load()
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            # A typo must not silently empty the list: keep the previous one.
            if not self._mtimes:
                raise ValueError(f"Cannot read watchlist: {exc}") from exc
            log.error("Watchlist not reloaded, keeping previous version: %s", exc)
            self._mtimes = mtimes
            return False
        self._mtimes = mtimes
        self.match_ip.cache_clear()
        return True

    def _load(self) -> None:
        hosts, networks, uris, agents = {}, [], {}, []
        for path in self.paths:
            if not path.exists():
                log.warning("Watchlist %s not found", path)
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            for e in data.get("ips", []):
                net = ipaddress.ip_network(e["value"], strict=False)
                if net.num_addresses == 1:
                    hosts[net.network_address] = e
                else:
                    networks.append((net, e))
            for e in data.get("uris", []):
                uris[e["value"].lower()] = e
            for e in data.get("user_agents", []):
                if len(e["value"]) < 3:
                    raise ValueError("user agent entries need at least 3 characters")
                agents.append((e["value"].lower(), e))
        self.hosts, self.networks, self.uris, self.user_agents = hosts, networks, uris, agents

    @lru_cache(maxsize=8192)
    def match_ip(self, ip: str) -> dict | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr in self.hosts:
            return self.hosts[addr]
        return next((e for net, e in self.networks if addr in net), None)

    def match_uri(self, uri: str) -> dict | None:
        uri = uri.lower()
        return self.uris.get(uri) or self.uris.get(uri.rsplit("@", 1)[-1].split(":")[0])

    def match_user_agent(self, ua: str) -> dict | None:
        ua = ua.lower()
        return next((e for needle, e in self.user_agents if needle in ua), None) if ua else None

    def __len__(self) -> int:
        return len(self.hosts) + len(self.networks) + len(self.uris) + len(self.user_agents)


class Geo:
    def __init__(self, database: Path, site: dict | None = None, overrides: Path | None = None):
        self.site = site or {}
        self.overrides = []
        if overrides:
            for e in json.loads(Path(overrides).read_text(encoding="utf-8")):
                self.overrides.append((ipaddress.ip_network(e["network"]), e))
        self.reader = None
        try:
            self.reader = geoip2.database.Reader(str(database))
        except FileNotFoundError:
            log.warning("%s not found: locations will be blank", database)

    @lru_cache(maxsize=8192)
    def lookup(self, ip: str) -> dict:
        """{"label", "country", "lat", "lon"}; lat/lon are None when unknown."""
        blank = {"label": "Unknown", "country": "", "lat": None, "lon": None}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return blank
        for net, e in self.overrides:
            if addr in net:
                return {"label": e["label"], "country": e["country"], "lat": e["lat"],
                        "lon": e["lon"]}
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            s = self.site
            name = f"Local network, {s['name']}" if s.get("name") else "Local network"
            return {"label": name, "country": s.get("country", ""), "lat": s.get("lat"),
                    "lon": s.get("lon")}
        if not self.reader:
            return blank
        try:
            r = self.reader.city(ip)
        except (geoip2.errors.AddressNotFoundError, ValueError):
            return blank
        place = ", ".join(x for x in (r.city.name, r.country.name) if x) or "Unknown"
        return {"label": place, "country": r.country.iso_code or "",
                "lat": r.location.latitude, "lon": r.location.longitude}
