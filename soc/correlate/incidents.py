"""Group alerts into incidents, score them, and save them to SQLite. No AI.

How grouping works:

1. Every alert gets a group key: ``ip:<src_ip>``, or ``user:<name>`` for
   rule 6 (distributed attack on one user), which has many IPs by design.
2. Within one key, alerts are sorted by start time. An alert joins the
   current incident if it starts no later than ``gap_minutes`` after the
   incident's latest end (so overlapping alerts always join). Otherwise it
   starts a new incident.

Rule-6 incidents are not chained into IP incidents. If they were, one
popular user name (like root) would pull hundreds of unrelated IPs into a
single huge incident. The IPs involved are still listed in ``src_ips``.
"""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from soc.correlate.config import CORRELATE_CONFIG
from soc.detect.alerts import Alert
from soc.detect.config import RULES_CONFIG
from soc.detect.rules import RULES

# Short readable names for titles, in rule-number order.
RULE_LABELS: dict[str, str] = {
    "ssh_brute_force": "brute force",
    "password_spraying": "password spraying",
    "success_after_failures": "login success after failures",
    "invalid_user_enumeration": "user enumeration",
    "root_login_attempt": "root login attempts",
    "distributed_attack_on_user": "distributed attack",
    "preauth_disconnect_flood": "pre-login disconnect flood",
}

INCIDENT_COLUMNS = ("title", "group_key", "severity", "score", "start_time", "end_time",
                    "src_ips", "users", "rules", "mitre", "alert_ids", "line_nos", "event_ids")

# events.id -> (src_ip, user), used to list every IP and user in the evidence.
EvidenceLookup = dict[int, tuple[str | None, str | None]]


@dataclass
class Incident:
    """Related alerts about one attacker (IP) or one target (user)."""

    title: str
    group_key: str
    severity: str  # low, medium, high or critical
    score: int     # 1-10
    start_time: str
    end_time: str
    src_ips: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    alert_ids: list[int] = field(default_factory=list)
    line_nos: list[int] = field(default_factory=list)
    event_ids: list[int] = field(default_factory=list)
    id: int | None = None  # incidents.id once saved


# ---------- grouping ----------

def _seconds(timestamp: str) -> float:
    """ISO 8601 text -> seconds since 1970."""
    return datetime.fromisoformat(timestamp).timestamp()


def group_key(alert: Alert, config: dict | None = None) -> str:
    """Which incident 'bucket' an alert belongs to: ip:<ip> or user:<name>."""
    config = config or CORRELATE_CONFIG
    if alert.rule in config["group_by_user_rules"] and alert.user:
        return f"user:{alert.user}"
    if alert.src_ip:
        return f"ip:{alert.src_ip}"
    if alert.user:
        return f"user:{alert.user}"
    return f"alert:{alert.id}"  # nothing to group on: an incident of its own


def group_alerts(alerts: list[Alert], config: dict | None = None) -> list[tuple[str, list[Alert]]]:
    """Split alerts into groups that become incidents. Returns (group_key, alerts) pairs."""
    config = config or CORRELATE_CONFIG
    gap = config["gap_minutes"] * 60

    by_key: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        by_key[group_key(alert, config)].append(alert)

    groups: list[tuple[str, list[Alert]]] = []
    for key, items in by_key.items():
        items = sorted(items, key=lambda a: (a.window_start, a.window_end, a.id or 0))
        current = [items[0]]
        current_end = _seconds(items[0].window_end)
        for alert in items[1:]:
            if _seconds(alert.window_start) - current_end <= gap:
                current.append(alert)
                current_end = max(current_end, _seconds(alert.window_end))
            else:
                groups.append((key, current))
                current = [alert]
                current_end = _seconds(alert.window_end)
        groups.append((key, current))
    return groups


# ---------- scoring ----------

def is_critical(alert: Alert, config: dict | None = None) -> bool:
    """True for rule 3 (success after failures) and for any successful root login."""
    config = config or CORRELATE_CONFIG
    if alert.rule in config["critical_rules"]:
        return True
    root_success_mitre = RULES_CONFIG["root_login_attempt"]["success_mitre"]
    return alert.rule == "root_login_attempt" and alert.mitre == root_success_mitre


def severity_score(alerts: list[Alert], config: dict | None = None) -> tuple[int, str]:
    """Score an incident 1-10 and label it. See soc/correlate/config.py for the formula."""
    config = config or CORRELATE_CONFIG
    if any(is_critical(alert, config) for alert in alerts):
        score = 10
    else:
        base = max(config["severity_points"][alert.severity] for alert in alerts)
        extra_rules = len({alert.rule for alert in alerts}) - 1
        bonus = min(extra_rules * config["extra_rule_bonus"], config["max_bonus"])
        score = min(base + bonus, config["max_non_critical_score"])
    for lowest, label in config["labels"]:
        if score >= lowest:
            return score, label
    return score, config["labels"][-1][1]


# ---------- building incidents ----------

def _rule_order(rule: str) -> int:
    """Position of a rule in the official numbering (unknown rules go last)."""
    names = list(RULES)
    return names.index(rule) if rule in names else len(names)


def make_title(key: str, rules: list[str], src_ips: list[str], alerts: list[Alert],
               config: dict | None = None) -> str:
    """A one-line, readable incident title."""
    labels = []
    for rule in rules:
        if rule == "root_login_attempt" and any(is_critical(a, config) for a in alerts
                                                if a.rule == rule):
            labels.append("successful root login")
        else:
            labels.append(RULE_LABELS.get(rule, rule))
    text = labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]
    text = text[0].upper() + text[1:]

    kind, _, value = key.partition(":")
    if kind == "user":
        ips = f"{len(src_ips)} IPs" if len(src_ips) != 1 else src_ips[0]
        return f"{text} on user {value} from {ips}"
    if kind == "ip":
        return f"{text} from {value}"
    return text


def build_incident(key: str, alerts: list[Alert], lookup: EvidenceLookup | None = None,
                   config: dict | None = None) -> Incident:
    """Combine one group of alerts into an Incident."""
    lookup = lookup or {}
    event_ids = sorted({eid for alert in alerts for eid in alert.event_ids})

    src_ips = {alert.src_ip for alert in alerts if alert.src_ip}
    users = {alert.user for alert in alerts if alert.user}
    for event_id in event_ids:
        ip, user = lookup.get(event_id, (None, None))
        if ip:
            src_ips.add(ip)
        if user:
            users.add(user)

    rules = sorted({alert.rule for alert in alerts}, key=_rule_order)
    mitre = sorted({part.strip() for alert in alerts for part in alert.mitre.split(",") if part.strip()})
    score, severity = severity_score(alerts, config)
    return Incident(
        title=make_title(key, rules, sorted(src_ips), alerts, config),
        group_key=key,
        severity=severity,
        score=score,
        start_time=min(alert.window_start for alert in alerts),
        end_time=max(alert.window_end for alert in alerts),
        src_ips=sorted(src_ips),
        users=sorted(users),
        rules=rules,
        mitre=mitre,
        alert_ids=sorted(alert.id for alert in alerts if alert.id is not None),
        line_nos=sorted({n for alert in alerts for n in alert.line_nos}),
        event_ids=event_ids,
    )


def build_incidents(alerts: list[Alert], lookup: EvidenceLookup | None = None,
                    config: dict | None = None) -> list[Incident]:
    """Group alerts and build all incidents, oldest first."""
    incidents = [build_incident(key, group, lookup, config)
                 for key, group in group_alerts(alerts, config)]
    return sorted(incidents, key=lambda inc: (inc.start_time, inc.group_key))


# ---------- database ----------

def evidence_lookup(conn: sqlite3.Connection) -> EvidenceLookup:
    """Map every evidence event id of every saved alert to its (src_ip, user)."""
    rows = conn.execute(
        "SELECT id, src_ip, user FROM events WHERE id IN "
        "(SELECT DISTINCT CAST(j.value AS INTEGER) FROM alerts, json_each(alerts.event_ids) AS j)"
    ).fetchall()
    return {row[0]: (row[1], row[2]) for row in rows}


def save_incidents(conn: sqlite3.Connection, incidents: list[Incident]) -> int:
    """Replace all stored incidents with these ones, in one transaction. Sets each incident's id."""
    placeholders = ", ".join("?" for _ in INCIDENT_COLUMNS)
    sql = f"INSERT INTO incidents ({', '.join(INCIDENT_COLUMNS)}) VALUES ({placeholders})"
    with conn:
        conn.execute("DELETE FROM incidents")
        for incident in incidents:
            cursor = conn.execute(sql, _to_row(incident))
            incident.id = cursor.lastrowid
    return len(incidents)


def load_incidents(conn: sqlite3.Connection) -> list[Incident]:
    """Read saved incidents back, oldest first."""
    rows = conn.execute(
        f"SELECT id, {', '.join(INCIDENT_COLUMNS)} FROM incidents ORDER BY start_time, id"
    ).fetchall()
    incidents = []
    for row in rows:
        values = dict(zip(("id",) + INCIDENT_COLUMNS, tuple(row)))
        for name in ("src_ips", "users", "rules", "mitre", "alert_ids", "line_nos", "event_ids"):
            values[name] = json.loads(values[name])
        incidents.append(Incident(**values))
    return incidents


def _to_row(incident: Incident) -> tuple:
    """Turn an Incident into a tuple in INCIDENT_COLUMNS order (lists become JSON)."""
    return (
        incident.title, incident.group_key, incident.severity, incident.score,
        incident.start_time, incident.end_time,
        json.dumps(incident.src_ips), json.dumps(incident.users), json.dumps(incident.rules),
        json.dumps(incident.mitre), json.dumps(incident.alert_ids),
        json.dumps(incident.line_nos), json.dumps(incident.event_ids),
    )
