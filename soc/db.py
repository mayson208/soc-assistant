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
    event_type  TEXT NOT NULL,     -- auth_fail, auth_success, invalid_user, preauth_disconnect,
                                   -- max_auth_exceeded, other, unparsed
    raw         TEXT NOT NULL,     -- the original log text, unchanged
    line_no     INTEGER NOT NULL,  -- physical line where the entry starts (1-based)
    source_file TEXT NOT NULL,     -- file name, or path relative to the data folder
    repeat_count INTEGER NOT NULL DEFAULT 1,  -- N for "message repeated N times", else 1
    pid         INTEGER,           -- sshd process id from "sshd[24227]:", or NULL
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
    description  TEXT NOT NULL,
    n_fail       INTEGER,           -- rule 3 only: failed logins before the success (NULL for other rules)
    first_seen_user_ip INTEGER      -- rule 3 only: 1 if this user never logged in from this IP before, else 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts (rule);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts (src_ip);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY,   -- changes every time correlation runs
    incident_key TEXT UNIQUE NOT NULL, -- stable: sha1 hex of group_key + start_time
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
    evidence    TEXT NOT NULL,     -- JSON list of {"event_id", "source_file", "line_no"}
    attempt_count INTEGER NOT NULL DEFAULT 0,  -- failed logins + invalid users in the evidence
    volume_bump INTEGER NOT NULL DEFAULT 0,    -- points added for volume: 0, 1 (1,000+ attempts or 50+ users) or 2 (10,000+ attempts)
    noise       INTEGER NOT NULL DEFAULT 0,    -- 1 = background noise (only failed root logins)
    related_incidents TEXT NOT NULL DEFAULT '[]', -- JSON list of incident_key (user incidents -> IP incidents)
    no_success_observed INTEGER NOT NULL DEFAULT 0  -- 1 = no successful login in the evidence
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
    # alerts and incidents are rebuilt by soc.detect / soc.correlate, so an
    # old layout is simply dropped and created again.
    for table, newest_column in (("alerts", "first_seen_user_ip"), ("incidents", "no_success_observed")):
        if _columns(conn, table) and newest_column not in _columns(conn, table):
            conn.execute(f"DROP TABLE {table}")  # table name is a constant, not user input
    events_before = _columns(conn, "events")
    if events_before and "raw_hash" not in events_before:
        raise RuntimeError(
            "This database was made by an older version (no raw_hash column). "
            "Delete it and load the logs again."
        )
    if events_before and "repeat_count" not in events_before:
        _add_repeat_count(conn)
    if events_before and "pid" not in events_before:
        _add_pid_and_max_auth(conn)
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


def _add_pid_and_max_auth(conn: sqlite3.Connection) -> None:
    """Upgrade an older events table: add pid and mark "Too many authentication failures" lines."""
    from soc.ingest.syslog import extract_pid  # local import avoids a cycle

    log.warning("Adding pid and max_auth_exceeded to an older database.")
    with conn:
        conn.execute("ALTER TABLE events ADD COLUMN pid INTEGER")
        rows = conn.execute("SELECT id, raw FROM events").fetchall()
        conn.executemany("UPDATE events SET pid = ? WHERE id = ?",
                         [(extract_pid(raw.partition("\n")[0]), event_id) for event_id, raw in rows])
        conn.execute("UPDATE events SET event_type = 'max_auth_exceeded' "
                     "WHERE event_type IN ('preauth_disconnect', 'other') "
                     "AND raw LIKE '%Too many authentication failures%'")


def count_by_event_type(conn: sqlite3.Connection) -> dict[str, int]:
    """Return {event_type: number of rows}, largest first."""
    rows = conn.execute(
        "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type ORDER BY n DESC"
    ).fetchall()
    return {row[0]: row[1] for row in rows}
