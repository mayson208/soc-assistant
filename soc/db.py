"""SQLite setup for the SOC assistant.

Every log event is stored in one table, ``events``. All queries use
``?`` placeholders (parameterized SQL), never string formatting.
"""

from __future__ import annotations

import logging
import sqlite3
from pathlib import Path

log = logging.getLogger(__name__)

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
    repeat_count INTEGER NOT NULL DEFAULT 1,  -- N for "message repeated N times", else 1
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
    severity     TEXT NOT NULL,     -- low, medium, high or critical
    src_ip       TEXT,
    user         TEXT,
    window_start TEXT NOT NULL,     -- ISO 8601 UTC, first evidence event
    window_end   TEXT NOT NULL,     -- ISO 8601 UTC, last evidence event
    event_count  INTEGER NOT NULL,  -- evidence log lines
    attempt_count INTEGER NOT NULL, -- events those lines stand for (adds up repeat_count)
    evidence     TEXT NOT NULL,     -- JSON list of {"event_id", "source_file", "line_no"}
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
    evidence    TEXT NOT NULL      -- JSON list of {"event_id", "source_file", "line_no"}
);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents (severity);

CREATE TABLE IF NOT EXISTS summaries (
    id          INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL UNIQUE,  -- incidents.id (summaries are deleted when incidents are rebuilt)
    status      TEXT NOT NULL,     -- valid, or invalid (failed checks twice; text not stored)
    model       TEXT NOT NULL,     -- e.g. anthropic:claude-sonnet-5-5 or fake
    title       TEXT,              -- the fields below are NULL when status = invalid
    summary     TEXT,
    severity_explanation TEXT,
    next_steps  TEXT,              -- JSON list of strings
    claims      TEXT,              -- JSON list of {"text", "event_ids"}
    cited_event_ids TEXT NOT NULL, -- JSON list of every cited events.id
    errors      TEXT NOT NULL,     -- JSON list of reasons the last answer was rejected
    attempts    INTEGER NOT NULL,  -- model calls made (1 or 2)
    shown_lines INTEGER NOT NULL,  -- evidence lines put in the prompt
    total_lines INTEGER NOT NULL,  -- evidence lines in the incident
    raw_response TEXT,             -- the last reply as received, for debugging
    created_at  TEXT NOT NULL      -- ISO 8601 UTC
);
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
    # alerts and incidents are rebuilt by soc.detect / soc.correlate, so an
    # old layout is simply dropped and created again.
    for table in ("alerts", "incidents"):
        if _columns(conn, table) and "evidence" not in _columns(conn, table):
            conn.execute(f"DROP TABLE {table}")  # table name is a constant, not user input
    events_before = _columns(conn, "events")
    if events_before and "raw_hash" not in events_before:
        raise RuntimeError(
            "This database was made by an older version (no raw_hash column). "
            "Delete it and load the logs again."
        )
    if events_before and "repeat_count" not in events_before:
        _add_repeat_count(conn)
    conn.executescript(SCHEMA)
    conn.commit()


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of a table (empty if the table does not exist)."""
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _add_repeat_count(conn: sqlite3.Connection) -> None:
    """Upgrade an older events table: add repeat_count and fill it from the raw text."""
    from soc.ingest.classify import extract_repeat_count  # local import avoids a cycle

    log.warning("Adding repeat_count to an older database. Reload the logs to also get "
                "IPs joined from sshd sessions.")
    with conn:
        conn.execute("ALTER TABLE events ADD COLUMN repeat_count INTEGER NOT NULL DEFAULT 1")
        rows = conn.execute("SELECT id, raw FROM events WHERE raw LIKE '%message repeated%'").fetchall()
        conn.executemany("UPDATE events SET repeat_count = ? WHERE id = ?",
                         [(extract_repeat_count(raw), event_id) for event_id, raw in rows])


def count_by_event_type(conn: sqlite3.Connection) -> dict[str, int]:
    """Return {event_type: number of rows}, largest first."""
    rows = conn.execute(
        "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type ORDER BY n DESC"
    ).fetchall()
    return {row[0]: row[1] for row in rows}
