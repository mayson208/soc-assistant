"""Group alerts into incidents, score them, and save them to SQLite. No AI.

How grouping works:

1. Every alert gets a group key: ``ip:<src_ip>``, or ``user:<name>`` for
   rule 6 (distributed attack on one user), which has many IPs by design.
2. Within one key, alerts are sorted by start time. An alert joins the
   current incident if it starts within ``window_hours`` (default 24) of the
   incident's first alert. Otherwise it starts a new incident.

Rule-6 incidents are not merged into IP incidents. If they were, one
popular user name (like root) would pull hundreds of unrelated IPs into a
single huge incident. Instead, ``related_incidents`` lists the IP incidents
of their source IPs that overlap in time.

"Too many authentication failures" lines (event_type max_auth_exceeded) are
never counted by any rule. They are attached to the IP incident they fall in
(same IP, between its start and end) so they can be cited as evidence.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import NamedTuple

from soc.correlate.config import CORRELATE_CONFIG
from soc.detect.alerts import Alert, Evidence, evidence_from_json, evidence_to_json
from soc.detect.rules import RULES

# Short readable names for titles, in rule-number order.
RULE_LABELS: dict[str, str] = {
    "ssh_brute_force": "brute force",
    "password_spraying": "password spraying",
    "success_after_failures": "login success after failures",
    "invalid_user_enumeration": "user enumeration",
    "root_login_success": "successful root login",
    "root_login_attempt": "failed root logins",
    "distributed_attack_on_user": "distributed attack",
    "preauth_disconnect_flood": "pre-login disconnect flood",
}

INCIDENT_COLUMNS = ("incident_key", "title", "group_key", "severity", "score", "start_time", "end_time",
                    "src_ips", "users", "rules", "mitre", "alert_ids", "evidence", "attempt_count",
                    "volume_bump", "noise", "related_incidents", "no_success_observed")

# Event types that count as one failed login attempt each (times repeat_count) for the volume bump.
# Only their user names count toward the 50-user bump (not max_auth_exceeded lines).
ATTEMPT_TYPES = ("auth_fail", "invalid_user")

# Rules whose evidence always includes a successful login.
SUCCESS_RULES = ("success_after_failures", "root_login_success")


class EventInfo(NamedTuple):
    """What correlation needs to know about one evidence event."""

    src_ip: str | None
    user: str | None
    event_type: str = "other"
    repeat_count: int = 1
    pid: int | None = None   # sshd process id: one SSH connection


def count_attempts(infos) -> tuple[int, int, set[str]]:
    """Count failed login attempts without counting the same attempt twice.

    sshd logs a guess at a name that does not exist as *two* lines on one connection:
    "Invalid user bob from ..." and then "Failed password for invalid user bob from ...".
    Adding both doubled the count (incident #3 said 26 attempts where 18 passwords failed).
    So a connection (``pid``) that has a failed password counts only its ``auth_fail``
    lines; its "Invalid user" lines are evidence of the same guesses. An "Invalid user"
    line whose connection never reached a password prompt still counts as one attempt.

    Returns (failed_passwords, invalid_user_probes, users named in either).
    """
    infos = list(infos)
    pids_with_failures = {info.pid for info in infos if info.event_type == "auth_fail" and info.pid is not None}
    failed = probes = 0
    users: set[str] = set()
    for info in infos:
        if info.event_type == "auth_fail":
            failed += info.repeat_count
        elif info.event_type == "invalid_user":
            if info.pid is not None and info.pid in pids_with_failures:
                continue  # the same guess, already counted as a failed password
            probes += info.repeat_count
        else:
            continue
        if info.user:
            users.add(info.user)
    return failed, probes, users


# events.id -> EventInfo
EvidenceLookup = dict[int, EventInfo]

# src_ip -> sorted [(seconds, Evidence, user)] of max_auth_exceeded lines
MaxAuthLines = dict[str, list[tuple[float, Evidence, str | None]]]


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
    evidence: list[Evidence] = field(default_factory=list)  # every log line, oldest file/line first
    attempt_count: int = 0      # failed logins + invalid users in the evidence (repeat_count added up)
    volume_bump: int = 0        # points added for volume: 0, 1 (1,000+ attempts or 50+ users) or 2 (10,000+)
    noise: bool = False         # only failed root logins: background noise
    related_incidents: list[str] = field(default_factory=list)  # incident_keys (user -> IP incidents)
    no_success_observed: bool = False  # True when no successful login (auth_success) is in the evidence
    incident_key: str = ""      # stable across re-runs: sha1 hex of group_key + start_time
    id: int | None = None       # incidents.id once saved (changes on every re-run)

    @property
    def event_ids(self) -> list[int]:
        """The events.id of every evidence line."""
        return [item.event_id for item in self.evidence]


def make_incident_key(group_key: str, start_time: str) -> str:
    """The stable incident key: sha1 hex of group_key + start_time (e.g. 'ip:1.2.3.4' + '2024-...Z')."""
    return hashlib.sha1((group_key + start_time).encode("utf-8")).hexdigest()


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
    # Nothing to group on: an incident of its own, named after something unique.
    if alert.id is not None:
        return f"alert:{alert.id}"
    if alert.evidence:
        return f"event:{alert.evidence[0].event_id}"
    return f"object:{id(alert)}"


def group_alerts(alerts: list[Alert], config: dict | None = None) -> list[tuple[str, list[Alert]]]:
    """Split alerts into groups that become incidents. Returns (group_key, alerts) pairs."""
    config = config or CORRELATE_CONFIG
    window = config["window_hours"] * 3600

    by_key: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        by_key[group_key(alert, config)].append(alert)

    groups: list[tuple[str, list[Alert]]] = []
    for key, items in by_key.items():
        items = sorted(items, key=lambda a: (a.window_start, a.window_end, a.id or 0))
        current = [items[0]]
        current_start = _seconds(items[0].window_start)
        for alert in items[1:]:
            if _seconds(alert.window_start) - current_start <= window:
                current.append(alert)
            else:
                groups.append((key, current))
                current = [alert]
                current_start = _seconds(alert.window_start)
        groups.append((key, current))
    return groups


# ---------- scoring ----------

def is_critical(alert: Alert) -> bool:
    """True for critical alerts: rule 5a (root logged in) and rule 3b (a known attacker logged in)."""
    return alert.severity == "critical"


def _points(alert: Alert, config: dict) -> int:
    """Points for one alert's severity. Unknown severities are a clear error."""
    points = config["severity_points"]
    if alert.severity not in points:
        raise ValueError(f"Unknown severity {alert.severity!r} on {alert.rule} alert "
                         f"(expected one of: {', '.join(points)})")
    return points[alert.severity]


def severity_score(alerts: list[Alert], config: dict | None = None,
                   attempts: int = 0, distinct_users: int = 0) -> tuple[int, str, bool]:
    """Score an incident 1-10. Returns (score, label, volume_bump_points).

    See soc/correlate/config.py for the formula.
    """
    config = config or CORRELATE_CONFIG
    base = max(_points(alert, config) for alert in alerts)  # also checks every severity
    volume = 0
    if any(is_critical(alert) for alert in alerts):
        score = 10
    else:
        independent = {alert.rule for alert in alerts} - set(config["context_rules"])
        bonus = min(max(len(independent) - 1, 0) * config["extra_rule_bonus"], config["max_bonus"])
        if attempts >= config["volume_big_attempts"]:
            volume = config["volume_big_bump"]
        elif attempts >= config["volume_min_attempts"] or distinct_users >= config["volume_min_users"]:
            volume = config["volume_bump"]
        score = min(base + bonus + volume, config["max_non_critical_score"])
    for lowest, label in config["labels"]:
        if score >= lowest:
            return score, label, volume
    return score, config["labels"][-1][1], volume


# ---------- building incidents ----------

def _rule_order(rule: str) -> int:
    """Position of a rule in the official numbering (unknown rules go last)."""
    names = list(RULES)
    return names.index(rule) if rule in names else len(names)


def make_title(key: str, rules: list[str], src_ips: list[str]) -> str:
    """A one-line, readable incident title."""
    labels = [RULE_LABELS.get(rule, rule) for rule in rules]
    text = labels[0] if len(labels) == 1 else ", ".join(labels[:-1]) + " and " + labels[-1]
    text = text[0].upper() + text[1:]

    kind, _, value = key.partition(":")
    if kind == "user":
        ips = f"{len(src_ips)} IPs" if len(src_ips) != 1 else src_ips[0]
        return f"{text} on user {value} from {ips}"
    if kind == "ip":
        return f"{text} from {value}"
    return text


def _max_auth_in(key: str, start: str, end: str,
                 max_auth: MaxAuthLines) -> list[tuple[float, Evidence, str | None]]:
    """The max_auth_exceeded lines of an IP incident's IP between its start and end."""
    kind, _, ip = key.partition(":")
    lines = max_auth.get(ip, []) if kind == "ip" else []
    if not lines:
        return []
    times = [t for t, _, _ in lines]
    first = bisect.bisect_left(times, _seconds(start))
    last = bisect.bisect_right(times, _seconds(end))
    return lines[first:last]


def build_incident(key: str, alerts: list[Alert], lookup: EvidenceLookup | None = None,
                   config: dict | None = None, max_auth: MaxAuthLines | None = None) -> Incident:
    """Combine one group of alerts into an Incident."""
    config = config or CORRELATE_CONFIG
    lookup = lookup or {}
    start = min(alert.window_start for alert in alerts)
    end = max(alert.window_end for alert in alerts)

    items = {item for alert in alerts for item in alert.evidence}
    src_ips = {alert.src_ip for alert in alerts if alert.src_ip}
    users = {alert.user for alert in alerts if alert.user}
    success_seen = any(alert.rule in SUCCESS_RULES for alert in alerts)
    infos = []
    for item in items:
        info = lookup.get(item.event_id)
        if info is None:
            continue
        infos.append(info)
        if info.src_ip:
            src_ips.add(info.src_ip)
        if info.user:
            users.add(info.user)
        if info.event_type == "auth_success":
            success_seen = True
    # Failed passwords plus probes that never reached a password: each attempt counted once.
    failed, probes, attempt_users = count_attempts(infos)
    attempts = failed + probes

    mitre = {part.strip() for alert in alerts for part in alert.mitre.split(",") if part.strip()}
    # "Too many authentication failures" lines: citable evidence, never counted (weight 0).
    for _, item, user in _max_auth_in(key, start, end, max_auth or {}):
        items.add(item)
        mitre.add(config["max_auth_mitre"])
        if user:
            users.add(user)

    rules = sorted({alert.rule for alert in alerts}, key=_rule_order)
    score, severity, volume = severity_score(alerts, config, attempts, len(attempt_users))
    return Incident(
        incident_key=make_incident_key(key, start),
        title=make_title(key, rules, sorted(src_ips)),
        group_key=key,
        severity=severity,
        score=score,
        start_time=start,
        end_time=end,
        src_ips=sorted(src_ips),
        users=sorted(users),
        rules=rules,
        mitre=sorted(mitre),
        alert_ids=sorted(alert.id for alert in alerts if alert.id is not None),
        evidence=sorted(items, key=lambda item: (item.source_file, item.line_no, item.event_id)),
        attempt_count=attempts,
        volume_bump=volume,
        noise=all(rule in config["noise_rules"] for rule in rules),
        no_success_observed=not success_seen,
    )


def link_related(incidents: list[Incident]) -> None:
    """Give each user incident the keys of the IP incidents for its IPs that overlap it in time."""
    by_ip: dict[str, list[Incident]] = defaultdict(list)
    for incident in incidents:
        kind, _, ip = incident.group_key.partition(":")
        if kind == "ip":
            by_ip[ip].append(incident)
    for incident in incidents:
        if not incident.group_key.startswith("user:"):
            continue
        incident.related_incidents = sorted({
            other.incident_key
            for ip in incident.src_ips for other in by_ip.get(ip, [])
            if other.start_time <= incident.end_time and incident.start_time <= other.end_time
        })


def build_incidents(alerts: list[Alert], lookup: EvidenceLookup | None = None,
                    config: dict | None = None, max_auth: MaxAuthLines | None = None) -> list[Incident]:
    """Group alerts and build all incidents, oldest first."""
    incidents = [build_incident(key, group, lookup, config, max_auth)
                 for key, group in group_alerts(alerts, config)]
    link_related(incidents)
    return sorted(incidents, key=lambda inc: (inc.start_time, inc.group_key))


# ---------- database ----------

def evidence_lookup(conn: sqlite3.Connection) -> EvidenceLookup:
    """Map every evidence event id of every saved alert to its EventInfo."""
    rows = conn.execute(
        "SELECT id, src_ip, user, event_type, repeat_count, pid FROM events WHERE id IN "
        "(SELECT DISTINCT json_extract(j.value, '$.event_id') FROM alerts, json_each(alerts.evidence) AS j)"
    ).fetchall()
    return {row[0]: EventInfo(row[1], row[2], row[3], row[4], row[5]) for row in rows}


def max_auth_lines(conn: sqlite3.Connection) -> MaxAuthLines:
    """All "Too many authentication failures" lines that have an IP, grouped by IP and sorted by time."""
    rows = conn.execute(
        "SELECT id, source_file, line_no, timestamp, src_ip, user FROM events "
        "WHERE event_type = 'max_auth_exceeded' AND src_ip IS NOT NULL AND timestamp IS NOT NULL"
    ).fetchall()
    found: MaxAuthLines = defaultdict(list)
    for event_id, source_file, line_no, timestamp, ip, user in rows:
        found[ip].append((_seconds(timestamp), Evidence(event_id, source_file, line_no), user))
    for lines in found.values():
        lines.sort(key=lambda line: (line[0], line[1].source_file, line[1].line_no))
    return dict(found)


def save_incidents(conn: sqlite3.Connection, incidents: list[Incident]) -> int:
    """Replace all stored incidents with these ones, in one transaction. Sets each incident's id.

    AI summaries (soc/llm) are keyed on incident_key, so they survive this.
    """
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
        for name in ("src_ips", "users", "rules", "mitre", "alert_ids", "related_incidents"):
            values[name] = json.loads(values[name])
        values["evidence"] = evidence_from_json(values["evidence"])
        values["volume_bump"] = int(values["volume_bump"])
        values["noise"] = bool(values["noise"])
        values["no_success_observed"] = bool(values["no_success_observed"])
        incidents.append(Incident(**values))
    return incidents


def _to_row(incident: Incident) -> tuple:
    """Turn an Incident into a tuple in INCIDENT_COLUMNS order (lists become JSON)."""
    return (
        incident.incident_key or make_incident_key(incident.group_key, incident.start_time),
        incident.title, incident.group_key, incident.severity, incident.score,
        incident.start_time, incident.end_time,
        json.dumps(incident.src_ips), json.dumps(incident.users), json.dumps(incident.rules),
        json.dumps(incident.mitre), json.dumps(incident.alert_ids),
        evidence_to_json(incident.evidence), incident.attempt_count,
        int(incident.volume_bump), int(incident.noise), json.dumps(incident.related_incidents),
        int(incident.no_success_observed),
    )
