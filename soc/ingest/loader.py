"""Save parsed events into SQLite."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable

from soc.ingest.events import EVENT_TYPES, Event

COLUMNS = ("timestamp", "host", "src_ip", "dst_ip", "user", "event_type", "raw", "line_no", "source_file")

# Parameterized: values are passed separately, never pasted into the SQL text.
# ON CONFLICT ... DO NOTHING skips rows whose (source_file, line_no) is already
# stored. (We avoid INSERT OR IGNORE: it would also silently drop rows that
# break other rules, such as a NULL raw.)
INSERT_SQL = (
    f"INSERT INTO events ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in COLUMNS)}) "
    "ON CONFLICT (source_file, line_no) DO NOTHING"
)


def load_events(conn: sqlite3.Connection, events: Iterable[Event]) -> int:
    """Insert events in one transaction and return how many new rows were added.

    Duplicates (same source_file and line_no) are skipped. If any event is
    invalid, nothing is saved.
    """
    rows = [_to_row(event) for event in events]  # validate everything before writing
    before = conn.total_changes
    with conn:  # commits on success, rolls back on any error
        conn.executemany(INSERT_SQL, rows)
    return conn.total_changes - before


def _to_row(event: Event) -> tuple:
    """Check an event and turn it into a tuple in COLUMNS order."""
    if event.event_type not in EVENT_TYPES:
        raise ValueError(f"Unknown event_type {event.event_type!r} at line {event.line_no}")
    if not isinstance(event.line_no, int) or event.line_no < 1:
        raise ValueError(f"line_no must be a positive integer, got {event.line_no!r}")
    if not event.source_file:
        raise ValueError(f"source_file is empty at line {event.line_no}")
    return tuple(getattr(event, name) for name in COLUMNS)
