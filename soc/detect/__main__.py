"""Command line: run detection rules on a database and print alert counts.

    python -m soc.detect data/soc.db
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from soc.db import connect
from soc.detect import RULES, detect
from soc.detect.config import RULE_NUMBERS


def main(argv: list[str] | None = None) -> int:
    """Run all rules, save alerts, print a summary."""
    parser = argparse.ArgumentParser(description="Run detection rules and save alerts.")
    parser.add_argument("db", help="SQLite database created by python -m soc.ingest")
    parser.add_argument("--show", type=int, default=5, help="how many example alerts to print")
    args = parser.parse_args(argv)

    if not Path(args.db).is_file():
        print(f"No database at {args.db}. Load logs first with python -m soc.ingest.", file=sys.stderr)
        return 1

    conn = connect(args.db)
    try:
        alerts = detect(conn)
    finally:
        conn.close()

    counts = Counter(alert.rule for alert in alerts)
    print(f"{len(alerts)} alerts saved to {args.db}")
    for rule in RULES:
        print(f"  {RULE_NUMBERS[rule] + '.':<4}{rule:<28} {counts.get(rule, 0)}")
    for alert in alerts[: args.show]:
        print(f"- [{alert.severity}] {alert.rule} ({alert.mitre}) {alert.window_start}: "
              f"{alert.description} ({alert.evidence[0].source_file} lines {_short(alert.line_nos)})")
    return 0


def _short(numbers: list[int], limit: int = 8) -> str:
    """Show a long list of line numbers as '1, 2, 3, ... (+40 more)'."""
    shown = ", ".join(str(n) for n in numbers[:limit])
    extra = len(numbers) - limit
    return shown + (f", ... (+{extra} more)" if extra > 0 else "")


if __name__ == "__main__":
    sys.exit(main())
