"""The Alert shape, plus reading events from and saving alerts to SQLite."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from typing import NamedTuple

import pandas as pd

EVENT_COLUMNS = "id, timestamp, src_ip, user, event_type, line_no, source_file, repeat_count, pid"

ALERT_COLUMNS = ("rule", "mitre", "severity", "src_ip", "user", "window_start", "window_end",
                 "event_count", "attempt_count", "evidence", "description", "n_fail", "first_seen_user_ip")

SEVERITIES = ("low", "medium", "high", "critical")


class Evidence(NamedTuple):
    """One log line behind an alert. event_id is unique; file + line is what a person reads."""

    event_id: int
    source_file: str
    line_no: int


@dataclass
class Alert:
    """One detection: which rule fired, on whom, when, and the evidence lines."""

    rule: str
    mitre: str
    severity: str  # low, medium, high or critical
    src_ip: str | None
    user: str | None
    window_start: str  # ISO 8601 UTC of the first evidence event
    window_end: str    # ISO 8601 UTC of the last evidence event
    evidence: list[Evidence] = field(default_factory=list)
    attempt_count: int = 0  # events the evidence lines stand for (adds up repeat_count)
    description: str = ""
    id: int | None = None  # alerts.id once saved to the database
    # Rule 3 only (None for other rules):
    n_fail: int | None = None                 # failed logins before the success (repeat_count added up)
    first_seen_user_ip: bool | None = None    # True if this user never logged in from this IP before

    @property
    def event_count(self) -> int:
        """How many log lines are evidence for this alert."""
        return len(self.evidence)

    @property
    def event_ids(self) -> list[int]:
        """The events.id of every evidence line."""
        return [item.event_id for item in self.evidence]

    @property
    def line_nos(self) -> list[int]:
        """Just the line numbers (handy in tests; cite ``evidence``, which has the file too)."""
        return [item.line_no for item in self.evidence]


def events_frame(conn: sqlite3.Connection) -> pd.DataFrame:
    """Read all events with a timestamp into a DataFrame.

    Adds ``t``: the time as seconds since 1970, which makes window maths simple.
    Unparsed lines (no timestamp) are left out because rules need a time.
    """
    df = pd.read_sql_query(
        f"SELECT {EVENT_COLUMNS} FROM events WHERE timestamp IS NOT NULL", conn
    )
    return add_time_column(df)


def add_time_column(df: pd.DataFrame) -> pd.DataFrame:
    """Add the ``t`` column (seconds since 1970, UTC) from ``timestamp``.

    Also adds ``repeat_count`` = 1 and ``pid`` = None if the frame has no such columns.
    """
    df = df.copy()
    when = pd.to_datetime(df["timestamp"], format="ISO8601", utc=True)
    df["t"] = (when - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()
    if "repeat_count" not in df.columns:
        df["repeat_count"] = 1
    if "pid" not in df.columns:
        df["pid"] = None
    return df


def make_alert(rule: str, mitre: str, severity: str, rows: pd.DataFrame,
               src_ip: str | None, user: str | None, description: str) -> Alert:
    """Build an Alert from its evidence rows."""
    if severity not in SEVERITIES:
        raise ValueError(f"Unknown severity {severity!r} for rule {rule}")
    rows = rows.sort_values(["t", "source_file", "line_no"])
    return Alert(
        rule=rule,
        mitre=mitre,
        severity=severity,
        src_ip=src_ip,
        user=user,
        window_start=rows["timestamp"].iloc[0],
        window_end=rows["timestamp"].iloc[-1],
        evidence=[Evidence(int(i), str(f), int(n))
                  for i, f, n in zip(rows["id"], rows["source_file"], rows["line_no"])],
        attempt_count=int(rows["repeat_count"].sum()),
        description=description,
    )


def save_alerts(conn: sqlite3.Connection, alerts: list[Alert]) -> int:
    """Replace all stored alerts with these ones, in one transaction.

    Detection always re-runs over every event, so replacing (not appending)
    is what keeps re-runs from creating duplicate alerts. Old incidents are
    deleted too, because they point at alert ids that no longer exist
    (run ``python -m soc.correlate`` again to rebuild them).
    """
    rows = [_to_row(alert) for alert in alerts]
    placeholders = ", ".join("?" for _ in ALERT_COLUMNS)
    with conn:
        conn.execute("DELETE FROM incidents")
        conn.execute("DELETE FROM alerts")
        conn.executemany(
            f"INSERT INTO alerts ({', '.join(ALERT_COLUMNS)}) VALUES ({placeholders})", rows
        )
    return len(rows)


def evidence_to_json(evidence: list[Evidence]) -> str:
    """Evidence as JSON: [{"event_id": 7, "source_file": "x.log", "line_no": 12}, ...]."""
    # Compact separators: the full log has hundreds of thousands of evidence items.
    return json.dumps([item._asdict() for item in evidence], separators=(",", ":"))


def evidence_from_json(text: str) -> list[Evidence]:
    """The reverse of evidence_to_json."""
    return [Evidence(**item) for item in json.loads(text)]


def _to_row(alert: Alert) -> tuple:
    """Turn an Alert into a tuple in ALERT_COLUMNS order (lists become JSON)."""
    return (
        alert.rule, alert.mitre, alert.severity, alert.src_ip, alert.user,
        alert.window_start, alert.window_end, alert.event_count, alert.attempt_count,
        evidence_to_json(alert.evidence), alert.description, alert.n_fail,
        None if alert.first_seen_user_ip is None else int(alert.first_seen_user_ip),
    )


def load_alerts(conn: sqlite3.Connection) -> list[Alert]:
    """Read every saved alert back from the database, oldest first."""
    rows = conn.execute(
        "SELECT id, rule, mitre, severity, src_ip, user, window_start, window_end, "
        "attempt_count, evidence, description, n_fail, first_seen_user_ip "
        "FROM alerts ORDER BY window_start, id"
    ).fetchall()
    alerts = []
    for (alert_id, rule, mitre, severity, src_ip, user, start, end,
         attempts, evidence, description, n_fail, first_seen) in rows:
        alerts.append(Alert(
            id=alert_id, rule=rule, mitre=mitre, severity=severity, src_ip=src_ip, user=user,
            window_start=start, window_end=end, evidence=evidence_from_json(evidence),
            attempt_count=attempts, description=description, n_fail=n_fail,
            first_seen_user_ip=None if first_seen is None else bool(first_seen),
        ))
    return alerts
