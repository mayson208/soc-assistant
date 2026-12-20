"""Correlation: group related alerts into incidents with a severity score. No AI."""

from __future__ import annotations

import sqlite3

from soc.correlate.config import CORRELATE_CONFIG
from soc.correlate.incidents import (
    Incident, build_incidents, evidence_lookup, group_alerts, load_incidents, make_incident_key,
    max_auth_lines, save_incidents, severity_score,
)
from soc.detect.alerts import load_alerts

__all__ = ["CORRELATE_CONFIG", "Incident", "build_incidents", "correlate", "group_alerts",
           "load_incidents", "make_incident_key", "save_incidents", "severity_score"]


def correlate(conn: sqlite3.Connection, **overrides) -> list[Incident]:
    """Group the saved alerts into incidents and save them. Returns the incidents.

    Any setting in CORRELATE_CONFIG can be changed for this run, e.g.
    ``correlate(conn, window_hours=12)``.
    """
    unknown = set(overrides) - set(CORRELATE_CONFIG)
    if unknown:
        raise ValueError(f"Unknown correlation setting(s): {', '.join(sorted(unknown))}")
    config = {**CORRELATE_CONFIG, **overrides}
    incidents = build_incidents(load_alerts(conn), evidence_lookup(conn), config, max_auth_lines(conn))
    save_incidents(conn, incidents)
    return incidents
