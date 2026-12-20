"""The whole rule-based pipeline in one command.

    python -m soc run data/samples/OpenSSH_2k.log --year 2024

Ingest -> detect -> correlate, then a printed summary. No AI and no network:
the AI steps are separate commands (``python -m soc.llm``, ``python -m soc.rag``)
because they can cost money.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from dotenv import load_dotenv

from soc.correlate import CORRELATE_CONFIG, correlate
from soc.correlate.incidents import Incident
from soc.db import connect, count_by_event_type
from soc.detect import detect
from soc.detect.config import RULE_NUMBERS
from soc.ingest import load_events, parse_csv, parse_syslog

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def default_year() -> int:
    """SOC_LOG_YEAR from the environment / .env, else this year (classic syslog has no year)."""
    try:
        return int(os.getenv("SOC_LOG_YEAR", ""))
    except ValueError:
        return date.today().year


def main(argv: list[str] | None = None) -> int:
    """Run the pipeline described by the arguments and print what it found."""
    load_dotenv()
    parser = argparse.ArgumentParser(
        prog="python -m soc", description="Run the whole rule-based pipeline on a log file.")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="ingest + detect + correlate on one log file")
    run.add_argument("path", help="log file (.csv is read as CSV, anything else as syslog)")
    run.add_argument("--year", type=int, default=None,
                     help="year of the first syslog line (default: SOC_LOG_YEAR, else this year)")
    run.add_argument("--tz", default="UTC", help="time zone for timestamps without one")
    run.add_argument("--db", default="data/soc.db", help="SQLite file to write (default: %(default)s)")
    run.add_argument("--window-hours", type=float, default=CORRELATE_CONFIG["window_hours"],
                     help="an incident holds alerts starting this soon after its first one "
                          "(default: %(default)s)")
    run.add_argument("--show", type=int, default=5, help="how many top incidents to print")
    run.add_argument("--quiet", action="store_true", help="only print the summary, no progress lines")
    args = parser.parse_args(argv)

    if args.window_hours < 0:
        parser.error("--window-hours must be 0 or more")
    if not Path(args.path).is_file():
        print(f"No such log file: {args.path}", file=sys.stderr)
        return 1
    if args.year is None:
        args.year = default_year()
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO,
                        format="%(levelname)s %(message)s")

    def step(message: str) -> None:
        if not args.quiet:
            print(message)

    step(f"[1/3] Reading {args.path} ...")
    if args.path.lower().endswith(".csv"):
        events = parse_csv(args.path, default_tz=args.tz)
    else:
        events = parse_syslog(args.path, year=args.year, default_tz=args.tz)

    conn = connect(args.db)
    try:
        added = load_events(conn, events)
        step(f"[2/3] Running the detection rules on {args.db} ...")
        alerts = detect(conn)
        step(f"[3/3] Grouping {len(alerts)} alerts into incidents ...")
        incidents = correlate(conn, window_hours=args.window_hours)
        event_counts = count_by_event_type(conn)
    finally:
        conn.close()

    print(_summary(args, events_parsed=len(events), added=added,
                   alert_rules=[alert.rule for alert in alerts],
                   incidents=incidents, event_counts=event_counts))
    return 0


def _summary(args, events_parsed: int, added: int, alert_rules: list[str],
             incidents: list[Incident], event_counts: dict[str, int]) -> str:
    """The printed report: events, alerts per rule, incidents per severity, worst incidents."""
    rule_counts = Counter(alert_rules)
    severity_counts = Counter(incident.severity for incident in incidents)
    lines = ["", f"Pipeline finished: {Path(args.path).name} -> {args.db}", "",
             f"Events: {events_parsed} parsed, {added} new rows"
             f" ({events_parsed - added} already stored)"]
    for event_type, count in event_counts.items():
        lines.append(f"  {event_type:<20} {count}")
    lines += ["", f"Alerts: {len(alert_rules)}"]
    for rule, number in sorted(RULE_NUMBERS.items(), key=lambda item: item[1]):
        lines.append(f"  {number + '.':<4}{rule:<28} {rule_counts.get(rule, 0)}")
    noise = sum(1 for incident in incidents if incident.noise)
    lines += ["", f"Incidents: {len(incidents)}"]
    for severity in SEVERITY_ORDER:
        lines.append(f"  {severity:<9} {severity_counts.get(severity, 0)}")
    lines.append(f"  background noise (only failed root logins): {noise}")

    worst = sorted((inc for inc in incidents if not inc.noise),
                   key=lambda inc: (-inc.score, inc.start_time))[: args.show]
    if worst:
        lines += ["", f"Worst {len(worst)}:"]
        for incident in worst:
            lines.append(f"  #{incident.id} [{incident.severity} {incident.score}] "
                         f"{incident.start_time} {incident.title} "
                         f"({len(incident.alert_ids)} alerts, {len(incident.evidence)} lines)")
    lines += ["", "Next (the AI steps cost money without --dry-run or --backend fake):",
              f"  python -m soc.llm {args.db} --dry-run",
              f"  python -m soc.rag index {args.db} && python -m soc.rag ask {args.db} \"what happened?\""
              " --backend fake",
              f"  python -m soc.ui {args.db}    # the desktop app"]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
