"""Command line: load a log file into SQLite and print event counts.

    python -m soc.ingest data/samples/OpenSSH_2k.log --year 2024 --db data/soc.db
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import date

from dotenv import load_dotenv

from soc.db import connect, count_by_event_type
from soc.ingest import load_events, parse_csv, parse_syslog


def main(argv: list[str] | None = None) -> int:
    """Parse the arguments, load the file, print a summary."""
    load_dotenv()
    parser = argparse.ArgumentParser(description="Load a .log or .csv file into the events table.")
    parser.add_argument("path", help="log file (.csv is read as CSV, anything else as syslog)")
    parser.add_argument("--year", type=int, default=int(os.getenv("SOC_LOG_YEAR") or date.today().year),
                        help="year of the first syslog line (syslog lines have no year)")
    parser.add_argument("--tz", default="UTC", help="time zone for timestamps without one")
    parser.add_argument("--db", default=os.getenv("SOC_DB_PATH") or "data/soc.db", help="SQLite file")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if args.path.lower().endswith(".csv"):
        events = parse_csv(args.path, default_tz=args.tz)
    else:
        events = parse_syslog(args.path, year=args.year, default_tz=args.tz)

    conn = connect(args.db)
    added = load_events(conn, events)
    print(f"Parsed {len(events)} events, added {added} new rows to {args.db}")
    for event_type, count in count_by_event_type(conn).items():
        print(f"  {event_type:<20} {count}")
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
