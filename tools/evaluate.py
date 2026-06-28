#!/usr/bin/env python3
"""Measure detection accuracy.

  python tools/evaluate.py                      synthetic traffic with known answers
  python tools/evaluate.py --captures DIR       list the calls found in a folder of captures
  ... --captures DIR --labels FILE              and score them against {"file.pcap": true/false}
                                                (true = contains a VoIP call)
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from phonotrace import capture, config, intel      # noqa: E402
from phonotrace.engine import Engine               # noqa: E402
from phonotrace.simulator import Simulator         # noqa: E402

DATA = config.ROOT / "data"


def make_engine(demo: bool) -> Engine:
    cfg = config.load()
    lists = [DATA / "watchlist.json"] + ([DATA / "demo_watchlist.json"] if demo else [])
    return Engine(cfg, intel.Watchlist(*lists),
                  intel.Geo(config.resolve(cfg["geoip_database"]), cfg["site"],
                            DATA / "demo_geo.json" if demo else None))


def score_simulation(seed: int) -> dict:
    sim = Simulator(seed).standard()
    engine = make_engine(demo=True)
    for p in sim.packets:
        engine.process(p)
    engine.finish()
    found = [c for c in engine.recent_calls if c.answered is not None]
    errors, unmatched = [], list(found)
    for t in sim.truth.calls:
        hit = next((c for c in unmatched if {c.caller_ip, c.callee_ip} == {t["a"], t["b"]}
                    and c.kind == t["kind"] and abs(c.answered - t["start"]) < 3), None)
        if hit:
            unmatched.remove(hit)
            errors.append((abs(hit.answered - t["start"]), abs(hit.end - t["end"])))
    alerts = {(a["rule"], a["entity"]) for a in engine.alerts}
    return {"truth": len(sim.truth.calls), "found": len(found), "matched": len(errors),
            "false_calls": [(c.kind, c.caller_ip, c.callee_ip) for c in unmatched],
            "worst_start": max(e[0] for e in errors), "worst_end": max(e[1] for e in errors),
            "alerts_expected": len(sim.truth.alerts),
            "alerts_missed": sorted(sim.truth.alerts - alerts),
            "alerts_extra": sorted(alerts - sim.truth.alerts), "packets": len(sim.packets)}


def simulated(runs: int) -> bool:
    rows = [score_simulation(seed) for seed in range(1, runs + 1)]
    truth, found, matched = (sum(r[k] for r in rows) for k in ("truth", "found", "matched"))
    expected = sum(r["alerts_expected"] for r in rows)
    missed = sum(len(r["alerts_missed"]) for r in rows)
    extra = sum(len(r["alerts_extra"]) for r in rows)
    print(f"Simulated runs         {runs} ({sum(r['packets'] for r in rows):,} packets)")
    print(f"Calls found            {matched} of {truth}")
    print(f"False calls            {found - matched}")
    print(f"Worst start / end gap  {max(r['worst_start'] for r in rows):.2f} s / "
          f"{max(r['worst_end'] for r in rows):.2f} s")
    print(f"Alerts found           {expected - missed} of {expected}")
    print(f"Unexpected alerts      {extra}")
    for r in rows:
        for key in ("false_calls", "alerts_missed", "alerts_extra"):
            if r[key]:
                print(f"  {key}: {r[key]}")
    return matched == truth == found and not missed and not extra


def captures(folder: Path, labels: Path | None) -> bool:
    labels = json.loads(labels.read_text()) if labels else {}
    tally = {(a, b): [] for a in (True, False) for b in (True, False)}
    packets, begin = 0, time.time()
    for f in sorted(folder.glob("*.pcap*")):
        engine = make_engine(demo=False)
        try:
            for p in capture.read_pcap(f):
                engine.process(p)
        except Exception as exc:       # damaged or unsupported file
            print(f"{f.name}: unreadable ({exc})")
            continue
        engine.finish()
        packets += engine.stats["packets"]
        n = sum(c.answered is not None or c.kind == "SIP" for c in engine.recent_calls)
        if f.name in labels:
            tally[(labels[f.name], n > 0)].append(f.name)
        elif n:
            print(f"{f.name}: {n} call(s)")
    print(f"Analysed {packets:,} packets in {time.time() - begin:.1f} s")
    if labels:
        print(f"Files with a call:     {len(tally[True, True])} found, "
              f"{len(tally[True, False])} missed {tally[True, False]}")
        print(f"Files without a call:  {len(tally[False, False])} correct, "
              f"{len(tally[False, True])} false {tally[False, True]}")
    return True


if __name__ == "__main__":
    logging.getLogger("phonotrace").setLevel(logging.CRITICAL)
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--captures", type=Path)
    ap.add_argument("--labels", type=Path)
    ap.add_argument("--runs", type=int, default=3)
    args = ap.parse_args()
    ok = captures(args.captures, args.labels) if args.captures else simulated(args.runs)
    sys.exit(0 if ok else 1)
