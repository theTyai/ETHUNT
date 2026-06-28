#!/usr/bin/env python3
"""Add IPs from a plain-text list (one IP or CIDR per line) to the watchlist.

  python tools/import_watchlist.py tor-exits.txt --category tor --label "Tor exit" --source "torproject.org 2026-12"

Running captures pick up the change within a second. Importing again with the same
--source replaces that source's earlier entries.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path

ap = argparse.ArgumentParser(description=__doc__,
                             formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("list", type=Path)
ap.add_argument("--category", required=True,
                help="tor, vpn, proxy, hidden-service, fraud, scanner, ...")
ap.add_argument("--label", required=True)
ap.add_argument("--source", required=True, help="where the list came from, and when")
ap.add_argument("--watchlist", type=Path,
                default=Path(__file__).resolve().parent.parent / "data" / "watchlist.json")
args = ap.parse_args()

new, bad = {}, []
for line in args.list.read_text(encoding="utf-8").splitlines():
    value = line.split("#")[0].split(";")[0].split(",")[0].strip()
    if not value:
        continue
    try:
        new[str(ipaddress.ip_network(value, strict=False))] = None
    except ValueError:
        bad.append(value)
if not new:
    raise SystemExit("No IP addresses found; the watchlist was not changed.")
data = json.loads(args.watchlist.read_text(encoding="utf-8"))
kept = [e for e in data["ips"] if e.get("source") != args.source]
data["ips"] = kept + [{"value": v, "label": args.label, "category": args.category,
                       "source": args.source} for v in new]
tmp = args.watchlist.with_suffix(".tmp")
tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
os.replace(tmp, args.watchlist)
print(f"{len(new)} entries now listed from '{args.source}'.")
if bad:
    print(f"Skipped {len(bad)} lines that are not IPs, e.g. {bad[0]!r}")
