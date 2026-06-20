#!/usr/bin/env python3
"""PhonoTrace terminal view. Try it with:  python main.py --demo"""
import time
from datetime import datetime

from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

import core

STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "dim"}


def clock(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m}:{s:02d}"


def risk(rec: dict) -> Text:
    return Text(f"{rec['score']} {rec['level']}", style=STYLE[rec["level"]])


def party(p: dict) -> str:
    # escape(): SIP fields come from the network and must not act as rich markup
    who = p["ip"] if not p["uri"] or p["uri"].startswith("ID-") else f"{p['uri']}\n{p['ip']}"
    return escape(f"{who} ({p['location']['label']})")


def render(s: dict) -> Group:
    info, st = s["session"], s["stats"]
    head = Text(f"Case {info['case_id']}  |  {info['source']} ({info['state']})  |  "
                f"{st['packets']:,} packets  |  {st['calls']} calls  |  {st['alerts']} alerts")
    calls = Table(title="Calls in progress", expand=True)
    for name in ("Caller", "Callee", "State", "Signalling", "Encryption"):
        calls.add_column(name)
    calls.add_column("Time", justify="right")
    calls.add_column("Risk")
    for c in s["active"][:12]:
        calls.add_row(party(c["caller"]), party(c["callee"]), c["state"], escape(c["signalling"]),
                      c["encryption"], clock(c["duration"]), risk(c))
    people = Table(title="Suspicious parties", expand=True)
    for name in ("Party", "Location", "Calls out / in", "Why", "Risk"):
        people.add_column(name)
    for e in s["entities"][:8]:
        people.add_row(escape(e["key"]), e["location"]["label"],
                       f"{e['calls_made']} / {e['calls_received']}",
                       ", ".join(r["title"] for r in e["reasons"]), risk(e))
    lines = Text()
    for a in s["alerts"][:10]:
        lines.append(datetime.fromtimestamp(a["ts"]).strftime("%H:%M:%S  "), "dim")
        lines.append(f"{a['level']:<9}", STYLE[a["level"]])
        lines.append(f"{a['title']}: {a['detail']}\n")
    return Group(head, calls, people, Panel(lines or Text("No alerts yet"), title="Alerts"))


def main():
    args = core.build_parser("PhonoTrace terminal view").parse_args()
    trace = core.open_session(args)
    console = Console()
    trace.start()
    try:
        with Live(render(trace.snapshot()), console=console, refresh_per_second=2) as live:
            while True:
                time.sleep(1)
                snap = trace.snapshot()
                live.update(render(snap))
                if snap["session"]["state"].startswith(("finished", "failed", "stopped")):
                    break
        console.print(f"Analysis {snap['session']['state']}", markup=False)
    except KeyboardInterrupt:
        console.print("Stopped.")
    finally:
        trace.stop()


if __name__ == "__main__":
    main()
