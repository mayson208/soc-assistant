"""SQLite setup for the SOC assistant.

Every log event is stored in one table, ``events``. All queries use
``?`` placeholders (parameterized SQL), never string formatting.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    timestamp   TEXT,              -- ISO 8601 UTC, e.g. 2024-12-10T06:55:46.000Z; NULL if unknown
    host        TEXT,
    src_ip      TEXT,
    dst_ip      TEXT,
    user        TEXT,
    event_type  TEXT NOT NULL,     -- auth_fail, auth_success, invalid_user, preauth_disconnect, other, unparsed
    raw         TEXT NOT NULL,     -- the original log text, unchanged
    line_no     INTEGER NOT NULL,  -- physical line where the entry starts (1-based)
    source_file TEXT NOT NULL,
    UNIQUE (source_file, line_no)  -- loading the same file twice adds no duplicates
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events (src_ip);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events (event_type);
"""


def connect(path: str | Path = ":memory:") -> sqlite3.Connection:
    """Open (or create) a SQLite database and make sure the tables exist."""
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    init_db(conn)
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Create the tables and indexes if they are missing."""
    conn.executescript(SCHEMA)
    conn.commit()


def count_by_event_type(conn: sqlite3.Connection) -> dict[str, int]:
    """Return {event_type: number of rows}, largest first."""
    rows = conn.execute(
        "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type ORDER BY n DESC"
    ).fetchall()
    return {row[0]: row[1] for row in rows}
