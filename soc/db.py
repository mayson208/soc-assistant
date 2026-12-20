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
    source_file TEXT NOT NULL,     -- file name, or path relative to the data folder
    raw_hash    TEXT NOT NULL,     -- short SHA-256 of raw
    -- Loading the same file twice adds no duplicates. raw_hash is part of the key
    -- so a rotated/rewritten file with the same name still gets its new lines stored.
    UNIQUE (source_file, line_no, raw_hash)
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events (src_ip);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON events (event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY,
    rule         TEXT NOT NULL,     -- e.g. ssh_brute_force
    mitre        TEXT NOT NULL,     -- MITRE ATT&CK technique id(s)
    severity     TEXT NOT NULL,     -- low, medium or high
    src_ip       TEXT,
    user         TEXT,
    window_start TEXT NOT NULL,     -- ISO 8601 UTC, first evidence event
    window_end   TEXT NOT NULL,     -- ISO 8601 UTC, last evidence event
    event_count  INTEGER NOT NULL,
    line_nos     TEXT NOT NULL,     -- JSON list of evidence line numbers
    event_ids    TEXT NOT NULL,     -- JSON list of evidence events.id (unique across files)
    description  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts (src_ip);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL,
    group_key   TEXT NOT NULL,     -- what the alerts were grouped on, e.g. ip:203.0.113.5 or user:root
    severity    TEXT NOT NULL,     -- low, medium, high or critical
    score       INTEGER NOT NULL,  -- 1-10, see soc/correlate/config.py
    start_time  TEXT NOT NULL,     -- ISO 8601 UTC, earliest alert window_start
    end_time    TEXT NOT NULL,     -- ISO 8601 UTC, latest alert window_end
    src_ips     TEXT NOT NULL,     -- JSON list
    users       TEXT NOT NULL,     -- JSON list
    rules       TEXT NOT NULL,     -- JSON list of rule names
    mitre       TEXT NOT NULL,     -- JSON list of MITRE ATT&CK ids
    alert_ids   TEXT NOT NULL,     -- JSON list of alerts.id
    line_nos    TEXT NOT NULL,     -- JSON list of evidence line numbers
    event_ids   TEXT NOT NULL      -- JSON list of evidence events.id (unique across files)
);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);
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
    """Create the tables and indexes if they are missing.

    Raises RuntimeError for a database made by an older version of this app.
    """
    conn.executescript(SCHEMA)
    conn.commit()
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    if "raw_hash" not in columns:
        raise RuntimeError(
            "This database was made by an older version (no raw_hash column). "
            "Delete it and load the logs again."
        )


def count_by_event_type(conn: sqlite3.Connection) -> dict[str, int]:
    """Return {event_type: number of rows}, largest first."""
    rows = conn.execute(
        "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type ORDER BY n DESC"
    ).fetchall()
    return {row[0]: row[1] for row in rows}
