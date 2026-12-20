"""Command line: group saved alerts into incidents and print a summary.

    python -m soc.correlate data/soc.db
    python -m soc.correlate data/soc.db --window-hours 12
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from soc.correlate import CORRELATE_CONFIG, correlate
from soc.db import connect

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def main(argv: list[str] | None = None) -> int:
    """Build incidents from alerts, save them, print counts and the top incidents."""
    parser = argparse.ArgumentParser(description="Group alerts into incidents and save them.")
    parser.add_argument("db", help="SQLite database after python -m soc.detect")
    parser.add_argument("--window-hours", type=float, default=CORRELATE_CONFIG["window_hours"],
                        help="an incident holds alerts starting this soon after its first one "
                             "(default: %(default)s)")
    parser.add_argument("--show", type=int, default=5, help="how many top incidents to print")
    args = parser.parse_args(argv)

    if args.window_hours < 0:
        parser.error("--window-hours must be 0 or more")
    if not Path(args.db).is_file():
        print(f"No database at {args.db}. Load logs first with python -m soc.ingest.", file=sys.stderr)
        return 1

    conn = connect(args.db)
    try:
        alert_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if alert_count == 0:
            print("No alerts in the database. Run python -m soc.detect first.", file=sys.stderr)
            return 1
        incidents = correlate(conn, window_hours=args.window_hours)
    finally:
        conn.close()

    counts = Counter(incident.severity for incident in incidents)
    print(f"{len(incidents)} incidents from {alert_count} alerts saved to {args.db}")
    for severity in SEVERITY_ORDER:
        print(f"  {severity:<9} {counts.get(severity, 0)}")
    print(f"  background noise (only failed root logins): {sum(inc.noise for inc in incidents)}")
    print(f"  got the volume bump: {sum(1 for inc in incidents if inc.volume_bump)} "
          f"(+2 for 10,000+ attempts: {sum(1 for inc in incidents if inc.volume_bump >= 2)})")
    worst = sorted((inc for inc in incidents if not inc.noise), key=lambda inc: (-inc.score, inc.start_time))
    for incident in worst[: args.show]:
        print(f"- #{incident.id} [{incident.severity} {incident.score}] {incident.start_time} "
              f"{incident.title} ({_plural(len(incident.alert_ids), 'alert')}, "
              f"{_plural(len(incident.evidence), 'line')})")
    return 0


def _plural(count: int, word: str) -> str:
    """'1 alert', '3 alerts'."""
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


if __name__ == "__main__":
    sys.exit(main())
