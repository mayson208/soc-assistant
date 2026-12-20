"""The Alert shape, plus reading events from and saving alerts to SQLite."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field

import pandas as pd

EVENT_COLUMNS = "id, timestamp, src_ip, user, event_type, line_no, source_file"

ALERT_COLUMNS = ("rule", "mitre", "severity", "src_ip", "user", "window_start", "window_end",
                 "event_count", "line_nos", "event_ids", "description")


@dataclass
class Alert:
    """One detection: which rule fired, on whom, when, and the evidence lines."""

    rule: str
    mitre: str
    severity: str
    src_ip: str | None
    user: str | None
    window_start: str  # ISO 8601 UTC of the first evidence event
    window_end: str    # ISO 8601 UTC of the last evidence event
    line_nos: list[int] = field(default_factory=list)
    event_ids: list[int] = field(default_factory=list)
    description: str = ""
    id: int | None = None  # alerts.id once saved to the database

    @property
    def event_count(self) -> int:
        """How many events are evidence for this alert."""
        return len(self.event_ids)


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
    """Add the ``t`` column (seconds since 1970, UTC) from ``timestamp``."""
    df = df.copy()
    when = pd.to_datetime(df["timestamp"], format="ISO8601", utc=True)
    df["t"] = (when - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()
    return df


def make_alert(rule: str, mitre: str, severity: str, rows: pd.DataFrame,
               src_ip: str | None, user: str | None, description: str) -> Alert:
    """Build an Alert from its evidence rows."""
    rows = rows.sort_values(["t", "line_no"])
    return Alert(
        rule=rule,
        mitre=mitre,
        severity=severity,
        src_ip=src_ip,
        user=user,
        window_start=rows["timestamp"].iloc[0],
        window_end=rows["timestamp"].iloc[-1],
        line_nos=[int(n) for n in rows["line_no"]],
        event_ids=[int(n) for n in rows["id"]],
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


def _to_row(alert: Alert) -> tuple:
    """Turn an Alert into a tuple in ALERT_COLUMNS order (lists become JSON)."""
    return (
        alert.rule, alert.mitre, alert.severity, alert.src_ip, alert.user,
        alert.window_start, alert.window_end, alert.event_count,
        json.dumps(alert.line_nos), json.dumps(alert.event_ids), alert.description,
    )


def load_alerts(conn: sqlite3.Connection) -> list[Alert]:
    """Read every saved alert back from the database, oldest first."""
    rows = conn.execute(
        "SELECT id, rule, mitre, severity, src_ip, user, window_start, window_end, "
        "line_nos, event_ids, description FROM alerts ORDER BY window_start, id"
    ).fetchall()
    alerts = []
    for (alert_id, rule, mitre, severity, src_ip, user, start, end,
         line_nos, event_ids, description) in rows:
        alerts.append(Alert(
            id=alert_id, rule=rule, mitre=mitre, severity=severity, src_ip=src_ip, user=user,
            window_start=start, window_end=end, line_nos=json.loads(line_nos),
            event_ids=json.loads(event_ids), description=description,
        ))
    return alerts
