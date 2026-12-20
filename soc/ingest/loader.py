"""Save parsed events into SQLite."""

from __future__ import annotations

import hashlib
import logging
import sqlite3
from collections.abc import Iterable

from soc.ingest.events import EVENT_TYPES, Event

log = logging.getLogger(__name__)

COLUMNS = ("timestamp", "host", "src_ip", "dst_ip", "user", "event_type", "raw", "line_no", "source_file",
           "repeat_count", "pid", "raw_hash")

# Parameterized: values are passed separately, never pasted into the SQL text.
# ON CONFLICT ... DO NOTHING skips rows whose (source_file, line_no, raw_hash)
# is already stored. (We avoid INSERT OR IGNORE: it would also silently drop rows that
# break other rules, such as a NULL raw.)
INSERT_SQL = (
    f"INSERT INTO events ({', '.join(COLUMNS)}) "
    f"VALUES ({', '.join('?' for _ in COLUMNS)}) "
    "ON CONFLICT (source_file, line_no, raw_hash) DO NOTHING"
)


def load_events(conn: sqlite3.Connection, events: Iterable[Event]) -> int:
    """Insert events in one transaction and return how many new rows were added.

    Duplicates (same source_file, line_no and raw text) are skipped, and a
    warning says how many. If any event is invalid, nothing is saved.
    """
    rows = [_to_row(event) for event in events]  # validate everything before writing
    before = conn.total_changes
    with conn:  # commits on success, rolls back on any error
        conn.executemany(INSERT_SQL, rows)
    added = conn.total_changes - before
    skipped = len(rows) - added
    if skipped:
        log.warning("%d of %d events were already stored and were skipped", skipped, len(rows))
    return added


def _to_row(event: Event) -> tuple:
    """Check an event and turn it into a tuple in COLUMNS order."""
    if event.event_type not in EVENT_TYPES:
        raise ValueError(f"Unknown event_type {event.event_type!r} at line {event.line_no}")
    if not isinstance(event.line_no, int) or event.line_no < 1:
        raise ValueError(f"line_no must be a positive integer, got {event.line_no!r}")
    if not isinstance(event.repeat_count, int) or event.repeat_count < 1:
        raise ValueError(f"repeat_count must be a positive integer, got {event.repeat_count!r}")
    if not event.source_file:
        raise ValueError(f"source_file is empty at line {event.line_no}")
    values = [getattr(event, name) for name in COLUMNS if name != "raw_hash"]
    return (*values, raw_hash(event.raw))


def raw_hash(raw: str | None) -> str | None:
    """A short fingerprint of the raw text (None stays None so NOT NULL catches it)."""
    if raw is None:
        return None
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:16]
