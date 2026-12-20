"""Correlation tests: grouping alerts into incidents, scoring, saving, and the CLI."""

from __future__ import annotations

import pandas as pd
import pytest

from soc.correlate import CORRELATE_CONFIG, build_incidents, correlate, load_incidents, severity_score
from soc.correlate.__main__ import main as correlate_main
from soc.correlate.incidents import group_alerts, group_key
from soc.db import connect
from soc.detect import Alert, detect
from soc.ingest import load_events, parse_syslog
from tests.conftest import FIXTURES

START = pd.Timestamp("2024-12-10T10:00:00Z")

# Default MITRE id and severity per rule, as the detection rules produce them.
RULE_DEFAULTS = {
    "ssh_brute_force": ("T1110.001", "medium"),
    "password_spraying": ("T1110.003", "medium"),
    "success_after_failures": ("T1110, T1078", "high"),
    "invalid_user_enumeration": ("T1110.001", "medium"),
    "root_login_attempt": ("T1110.001", "medium"),
    "distributed_attack_on_user": ("T1110.001", "medium"),
    "preauth_disconnect_flood": ("T1046", "low"),
}

_next_id = iter(range(1, 10_000))


def at(minutes: float) -> str:
    """ISO time ``minutes`` after 10:00."""
    return (START + pd.Timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def alert(rule: str, start: float, end: float, ip: str | None = "203.0.113.1",
          user: str | None = None, lines: list[int] | None = None, **overrides) -> Alert:
    """Build an Alert from minutes after 10:00. Gets a unique id."""
    mitre, severity = RULE_DEFAULTS[rule]
    number = next(_next_id)
    fields = dict(rule=rule, mitre=mitre, severity=severity, src_ip=ip, user=user,
                  window_start=at(start), window_end=at(end), line_nos=lines or [number],
                  event_ids=[number], id=number)
    fields.update(overrides)
    return Alert(**fields)


def root_success(minute: float, ip: str | None = "203.0.113.1") -> Alert:
    """A rule-5 'successful root login' alert."""
    return alert("root_login_attempt", minute, minute, ip=ip, user="root",
                 mitre="T1078.003", severity="high")


# ---------- grouping ----------

def test_brute_force_spraying_and_enumeration_from_one_ip_are_one_incident():
    alerts = [
        alert("invalid_user_enumeration", 0, 4, lines=[1, 2, 3]),
        alert("ssh_brute_force", 5, 8, lines=[10, 11, 12]),
        alert("password_spraying", 5, 9, lines=[10, 12, 13]),
    ]
    (incident,) = build_incidents(alerts)
    assert incident.rules == ["ssh_brute_force", "password_spraying", "invalid_user_enumeration"]
    assert incident.mitre == ["T1110.001", "T1110.003"]
    assert incident.src_ips == ["203.0.113.1"]
    assert incident.start_time == at(0)
    assert incident.end_time == at(9)
    assert incident.line_nos == [1, 2, 3, 10, 11, 12, 13]  # union, no repeats
    assert incident.alert_ids == sorted(a.id for a in alerts)
    assert incident.title == "Brute force, password spraying and user enumeration from 203.0.113.1"


def test_gap_of_exactly_30_min_joins_but_31_min_splits():
    joined = [alert("ssh_brute_force", 0, 5), alert("password_spraying", 35, 40)]
    assert len(build_incidents(joined)) == 1
    split = [alert("ssh_brute_force", 0, 5), alert("password_spraying", 36, 40)]
    assert len(build_incidents(split)) == 2


def test_chain_of_alerts_joins_through_the_latest_end():
    # A long alert (0-60) keeps the incident open: an alert at 80 is 20 min after its end.
    alerts = [alert("ssh_brute_force", 0, 60), alert("password_spraying", 10, 12),
              alert("invalid_user_enumeration", 80, 85)]
    (incident,) = build_incidents(alerts)
    assert len(incident.alert_ids) == 3


def test_gap_is_configurable():
    alerts = [alert("ssh_brute_force", 0, 5), alert("password_spraying", 20, 25)]
    assert len(build_incidents(alerts)) == 1
    assert len(build_incidents(alerts, config={**CORRELATE_CONFIG, "gap_minutes": 10})) == 2


def test_different_ips_are_different_incidents():
    alerts = [alert("ssh_brute_force", 0, 5, ip="203.0.113.1"),
              alert("ssh_brute_force", 0, 5, ip="203.0.113.2")]
    incidents = build_incidents(alerts)
    assert sorted(inc.group_key for inc in incidents) == ["ip:203.0.113.1", "ip:203.0.113.2"]


def test_rule_6_groups_by_user_and_does_not_chain_into_ip_incidents():
    alerts = [
        alert("distributed_attack_on_user", 0, 20, ip=None, user="admin"),
        alert("distributed_attack_on_user", 15, 40, ip=None, user="admin"),
        alert("ssh_brute_force", 0, 5, ip="203.0.113.1", user="admin"),
    ]
    assert group_key(alerts[0]) == "user:admin"
    groups = dict(group_alerts(alerts))
    assert len(groups["user:admin"]) == 2
    assert len(groups["ip:203.0.113.1"]) == 1


def test_rule_6_incident_lists_every_ip_from_the_evidence():
    distributed = alert("distributed_attack_on_user", 0, 20, ip=None, user="admin",
                        event_ids=[1, 2, 3])
    lookup = {1: ("203.0.113.1", "admin"), 2: ("203.0.113.2", "admin"), 3: ("203.0.113.3", "admin")}
    (incident,) = build_incidents([distributed], lookup)
    assert incident.src_ips == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    assert incident.users == ["admin"]
    assert incident.title == "Distributed attack on user admin from 3 IPs"


def test_alert_with_no_ip_and_no_user_is_its_own_incident():
    lonely = alert("preauth_disconnect_flood", 0, 5, ip=None, user=None)
    other = alert("preauth_disconnect_flood", 0, 5, ip=None, user=None)
    assert len(build_incidents([lonely, other])) == 2


def test_no_alerts_gives_no_incidents():
    assert build_incidents([]) == []


# ---------- severity score ----------

@pytest.mark.parametrize("rules, expected", [
    (["preauth_disconnect_flood"], (2, "low")),
    (["ssh_brute_force"], (4, "medium")),
    (["ssh_brute_force", "preauth_disconnect_flood"], (5, "medium")),
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration"], (6, "medium")),
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration", "root_login_attempt"],
     (7, "high")),
    # The bonus is capped at +3: five medium/low rules still score 7.
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration", "root_login_attempt",
      "preauth_disconnect_flood"], (7, "high")),
])
def test_severity_score(rules, expected):
    assert severity_score([alert(rule, 0, 5) for rule in rules]) == expected


def test_same_rule_twice_gets_no_bonus():
    assert severity_score([alert("ssh_brute_force", 0, 5), alert("ssh_brute_force", 10, 15)]) == (4, "medium")


def test_success_after_failures_is_critical():
    alerts = [alert("ssh_brute_force", 0, 5), alert("success_after_failures", 0, 6)]
    assert severity_score(alerts) == (10, "critical")


def test_successful_root_login_is_critical_but_failed_root_logins_are_not():
    assert severity_score([root_success(0)]) == (10, "critical")
    assert severity_score([alert("root_login_attempt", 0, 5, user="root")]) == (4, "medium")
    (incident,) = build_incidents([root_success(0)])
    assert incident.title == "Successful root login from 203.0.113.1"


def test_root_success_without_ip_groups_by_user():
    (incident,) = build_incidents([root_success(0, ip=None)])
    assert incident.group_key == "user:root"
    assert incident.severity == "critical"


# ---------- database and end to end ----------

def _detect_fixture(conn, name: str) -> None:
    load_events(conn, parse_syslog(FIXTURES / name, year=2024))
    detect(conn)


def test_multi_stage_fixture_end_to_end(conn):
    _detect_fixture(conn, "multi_stage_attack.log")
    incidents = correlate(conn)
    by_start = {(inc.group_key, inc.start_time): inc for inc in incidents}
    assert len(incidents) == 3

    main = by_start[("ip:203.0.113.77", "2024-12-10T10:00:00.000Z")]
    assert main.rules == ["ssh_brute_force", "password_spraying", "invalid_user_enumeration"]
    assert (main.score, main.severity) == (6, "medium")
    assert main.end_time == "2024-12-10T10:06:50.000Z"
    assert main.line_nos == list(range(1, 7)) + list(range(17, 29))
    assert main.users == ["admin", "alice", "bob", "carol", "dave", "erin",
                          "ftpuser", "guest", "oracle", "pi", "test", "ubuntu"]
    assert len(main.alert_ids) == 3

    # The same IP returning 3 hours later is a separate incident.
    later = by_start[("ip:203.0.113.77", "2024-12-10T13:00:00.000Z")]
    assert later.rules == ["ssh_brute_force"]
    assert later.line_nos == list(range(29, 39))

    # A different attacker active at the same time stays separate.
    other = by_start[("ip:198.51.100.30", "2024-12-10T10:02:00.000Z")]
    assert other.line_nos == list(range(7, 17))


def test_attack_scenario_root_success_is_critical(conn):
    _detect_fixture(conn, "attack_scenario.log")
    incidents = {inc.group_key: inc for inc in correlate(conn)}
    assert set(incidents) == {"ip:203.0.113.50", "ip:198.51.100.20"}
    root = incidents["ip:203.0.113.50"]
    assert (root.score, root.severity) == (10, "critical")
    assert root.rules == ["success_after_failures", "root_login_attempt"]
    assert root.mitre == ["T1078", "T1078.003", "T1110", "T1110.001"]
    assert root.line_nos == [1, 2, 3, 4, 5, 6, 7]
    spray = incidents["ip:198.51.100.20"]
    assert (spray.score, spray.severity) == (5, "medium")


def test_saved_incidents_round_trip_and_rerun_replaces(conn):
    _detect_fixture(conn, "multi_stage_attack.log")
    first = correlate(conn)
    second = correlate(conn)
    assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 3
    assert load_incidents(conn) == sorted(second, key=lambda inc: (inc.start_time, inc.id))
    assert [inc.title for inc in first] == [inc.title for inc in second]
    # Every alert ends up in exactly one incident.
    alert_ids = [aid for inc in second for aid in inc.alert_ids]
    total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert sorted(alert_ids) == sorted(set(alert_ids)) and len(alert_ids) == total_alerts


def test_rerunning_detection_clears_stale_incidents(conn):
    _detect_fixture(conn, "multi_stage_attack.log")
    correlate(conn)
    detect(conn)  # alert ids change, so old incidents must go
    assert conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0


def test_correlate_rejects_unknown_setting(conn):
    with pytest.raises(ValueError, match="gap_minute"):
        correlate(conn, gap_minute=10)


# ---------- command line ----------

def test_cli_prints_counts_by_severity(tmp_path, capsys):
    db = tmp_path / "soc.db"
    conn = connect(db)
    _detect_fixture(conn, "attack_scenario.log")
    conn.close()

    assert correlate_main([str(db)]) == 0
    out = capsys.readouterr().out
    assert "2 incidents from" in out
    assert "critical  1" in out
    assert "medium    1" in out
    assert "[critical 10]" in out


def test_cli_gap_option(tmp_path, capsys):
    db = tmp_path / "soc.db"
    conn = connect(db)
    _detect_fixture(conn, "multi_stage_attack.log")
    conn.close()
    # With a 1-minute gap the enumeration (ends 10:00:50) and the brute force (starts 10:05) split.
    assert correlate_main([str(db), "--gap-minutes", "1"]) == 0
    assert "4 incidents from" in capsys.readouterr().out


def test_cli_missing_database_or_no_alerts(tmp_path, capsys):
    assert correlate_main([str(tmp_path / "nope.db")]) == 1
    assert "No database" in capsys.readouterr().err

    db = tmp_path / "empty.db"
    connect(db).close()
    assert correlate_main([str(db)]) == 1
    assert "Run python -m soc.detect first" in capsys.readouterr().err
