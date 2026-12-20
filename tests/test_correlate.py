"""Correlation tests: grouping alerts into incidents, scoring, saving, and the CLI."""

from __future__ import annotations

import pandas as pd
import pytest

from soc.correlate import CORRELATE_CONFIG, build_incidents, correlate, load_incidents, severity_score
from soc.correlate.__main__ import main as correlate_main
from soc.correlate.incidents import EventInfo, group_alerts, group_key
from soc.db import connect
from soc.detect import Alert, Evidence, detect
from soc.ingest import load_events, parse_syslog
from tests.conftest import FIXTURES

START = pd.Timestamp("2024-12-10T10:00:00Z")

# Default MITRE id and severity per rule, as the detection rules produce them.
RULE_DEFAULTS = {
    "ssh_brute_force": ("T1110.001", "medium"),
    "password_spraying": ("T1110.003", "medium"),
    "success_after_failures": ("T1110, T1078", "high"),
    "invalid_user_enumeration": ("T1110.001", "medium"),
    "root_login_success": ("T1078.003", "critical"),
    "root_login_attempt": ("T1110.001", "low"),
    "distributed_attack_on_user": ("T1110.001", "medium"),
    "preauth_disconnect_flood": ("T1595", "low"),
}

_next_id = iter(range(1, 10_000))


def at(minutes: float) -> str:
    """ISO time ``minutes`` after 10:00."""
    return (START + pd.Timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def lines(*numbers: int) -> list[Evidence]:
    """Evidence for these lines of test.log (the event id is the line number)."""
    return [Evidence(n, "test.log", n) for n in numbers]


def alert(rule: str, start: float, end: float, ip: str | None = "203.0.113.1",
          user: str | None = None, evidence: list[Evidence] | None = None, **overrides) -> Alert:
    """Build an Alert from minutes after 10:00. Gets a unique id."""
    mitre, severity = RULE_DEFAULTS[rule]
    number = next(_next_id)
    fields = dict(rule=rule, mitre=mitre, severity=severity, src_ip=ip, user=user,
                  window_start=at(start), window_end=at(end),
                  evidence=evidence or lines(1000 + number), id=number)
    fields.update(overrides)
    return Alert(**fields)


def root_success(minute: float, ip: str | None = "203.0.113.1") -> Alert:
    """A rule-5a 'successful root login' alert."""
    return alert("root_login_success", minute, minute, ip=ip, user="root")


def line_nos(incident) -> list[int]:
    """The line numbers of an incident's evidence."""
    return [item.line_no for item in incident.evidence]


# ---------- grouping ----------

def test_brute_force_spraying_and_enumeration_from_one_ip_are_one_incident():
    alerts = [
        alert("invalid_user_enumeration", 0, 4, evidence=lines(1, 2, 3)),
        alert("ssh_brute_force", 5, 8, evidence=lines(10, 11, 12)),
        alert("password_spraying", 5, 9, evidence=lines(10, 12, 13)),
    ]
    (incident,) = build_incidents(alerts)
    assert incident.rules == ["ssh_brute_force", "password_spraying", "invalid_user_enumeration"]
    assert incident.mitre == ["T1110.001", "T1110.003"]
    assert incident.src_ips == ["203.0.113.1"]
    assert incident.start_time == at(0)
    assert incident.end_time == at(9)
    assert line_nos(incident) == [1, 2, 3, 10, 11, 12, 13]  # union, no repeats
    assert {item.source_file for item in incident.evidence} == {"test.log"}
    assert incident.alert_ids == sorted(a.id for a in alerts)
    assert incident.title == "Brute force, password spraying and user enumeration from 203.0.113.1"


DAY = 24 * 60  # minutes


def test_alert_starting_exactly_24h_after_the_first_joins_but_one_minute_later_splits():
    joined = [alert("ssh_brute_force", 0, 5), alert("password_spraying", DAY, DAY + 5)]
    assert len(build_incidents(joined)) == 1
    split = [alert("ssh_brute_force", 0, 5), alert("password_spraying", DAY + 1, DAY + 5)]
    assert len(build_incidents(split)) == 2


def test_window_is_counted_from_the_first_alert_not_chained():
    # Alerts at 0 h, 20 h and 34 h: the third is only 14 h after the second,
    # but 34 h after the incident's first alert, so it starts a new incident.
    hour = 60
    alerts = [alert("ssh_brute_force", 0, 5), alert("ssh_brute_force", 20 * hour, 20 * hour + 5),
              alert("ssh_brute_force", 34 * hour, 34 * hour + 5)]
    assert [len(inc.alert_ids) for inc in build_incidents(alerts)] == [2, 1]


def test_window_is_configurable():
    alerts = [alert("ssh_brute_force", 0, 5), alert("password_spraying", 120, 125)]
    assert len(build_incidents(alerts)) == 1
    assert len(build_incidents(alerts, config={**CORRELATE_CONFIG, "window_hours": 1})) == 2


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
                        evidence=lines(1, 2, 3))
    lookup = {n: EventInfo(f"203.0.113.{n}", "admin", "auth_fail") for n in (1, 2, 3)}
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

def score(alerts, attempts: int = 0, users: int = 0) -> tuple[int, str]:
    """(score, label) without the volume flag."""
    return severity_score(alerts, attempts=attempts, distinct_users=users)[:2]


@pytest.mark.parametrize("rules, expected", [
    (["preauth_disconnect_flood"], (2, "low")),
    (["root_login_attempt"], (2, "low")),
    (["ssh_brute_force"], (4, "medium")),
    # Context rules (5b, 7) add nothing to the bonus.
    (["ssh_brute_force", "preauth_disconnect_flood"], (4, "medium")),
    (["ssh_brute_force", "root_login_attempt", "preauth_disconnect_flood"], (4, "medium")),
    (["ssh_brute_force", "password_spraying"], (5, "medium")),
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration"], (6, "medium")),
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration", "root_login_attempt",
      "preauth_disconnect_flood"], (6, "medium")),
    # The bonus is capped at +2: 4 independent rules still get +2.
    (["ssh_brute_force", "password_spraying", "invalid_user_enumeration", "distributed_attack_on_user"],
     (6, "medium")),
    (["success_after_failures"], (8, "high")),  # rule 3a
    (["success_after_failures", "ssh_brute_force"], (9, "high")),
])
def test_severity_score(rules, expected):
    assert score([alert(rule, 0, 5) for rule in rules]) == expected


def test_same_rule_twice_gets_no_bonus():
    assert score([alert("ssh_brute_force", 0, 5), alert("ssh_brute_force", 10, 15)]) == (4, "medium")


@pytest.mark.parametrize("attempts, users, bumped", [
    (999, 49, False), (1000, 0, True), (0, 50, True),
])
def test_volume_bump_at_1000_attempts_or_50_users(attempts, users, bumped):
    result = severity_score([alert("ssh_brute_force", 0, 5)], attempts=attempts, distinct_users=users)
    assert result == ((5, "medium", True) if bumped else (4, "medium", False))


def test_brute_force_alone_never_reaches_high():
    assert score([alert("ssh_brute_force", 0, 5)], attempts=50_000, users=500) == (6, "medium")
    three = [alert(r, 0, 5) for r in ("ssh_brute_force", "password_spraying", "invalid_user_enumeration")]
    assert score(three, attempts=1000) == (7, "high")


def test_volume_bump_is_2_from_10000_failed_attempts():
    brute = [alert("ssh_brute_force", 0, 5)]
    assert score(brute, attempts=999) == (4, "medium")
    assert score(brute, attempts=1000) == (5, "medium")
    assert score(brute, attempts=9_999, users=500) == (5, "medium")  # 50+ users is still +1
    assert score(brute, attempts=10_000) == (6, "medium")
    assert severity_score(brute, attempts=10_000)[2] == 2  # the bump size is reported
    three = [alert(r, 0, 5) for r in ("ssh_brute_force", "password_spraying", "invalid_user_enumeration")]
    assert score(three, attempts=10_000) == (8, "high")


def test_only_critical_alerts_make_an_incident_critical():
    rule_3b = alert("success_after_failures", 0, 6, severity="critical")
    assert score([alert("ssh_brute_force", 0, 5), rule_3b]) == (10, "critical")
    assert score([root_success(0)]) == (10, "critical")
    assert score([alert("success_after_failures", 0, 6)]) == (8, "high")  # rule 3a


def test_unknown_severity_is_a_clear_error():
    with pytest.raises(ValueError, match="Unknown severity 'urgent'"):
        severity_score([alert("ssh_brute_force", 0, 5, severity="urgent")])


def test_successful_root_login_title():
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
    assert line_nos(main) == list(range(1, 7)) + list(range(17, 29))
    assert {item.source_file for item in main.evidence} == {"multi_stage_attack.log"}
    assert main.users == ["admin", "alice", "bob", "carol", "dave", "erin",
                          "ftpuser", "guest", "oracle", "pi", "test", "ubuntu"]
    assert len(main.alert_ids) == 3

    # The same IP returning 27 hours later is a separate incident.
    later = by_start[("ip:203.0.113.77", "2024-12-11T13:00:00.000Z")]
    assert later.rules == ["ssh_brute_force"]
    assert line_nos(later) == list(range(29, 39))

    # A different attacker active at the same time stays separate.
    other = by_start[("ip:198.51.100.30", "2024-12-10T10:02:00.000Z")]
    assert line_nos(other) == list(range(7, 17))


def test_attack_scenario_root_success_is_critical(conn):
    _detect_fixture(conn, "attack_scenario.log")
    incidents = {inc.group_key: inc for inc in correlate(conn)}
    assert set(incidents) == {"ip:203.0.113.50", "ip:198.51.100.20"}
    root = incidents["ip:203.0.113.50"]
    assert (root.score, root.severity) == (10, "critical")
    assert root.rules == ["success_after_failures", "root_login_success", "root_login_attempt"]
    assert root.mitre == ["T1078", "T1078.003", "T1110", "T1110.001"]
    assert line_nos(root) == [1, 2, 3, 4, 5, 6, 7]
    assert root.title == ("Login success after failures, successful root login and failed root logins "
                          "from 203.0.113.50")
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


def test_cli_window_option(tmp_path, capsys):
    db = tmp_path / "soc.db"
    conn = connect(db)
    _detect_fixture(conn, "multi_stage_attack.log")
    conn.close()
    # With a 3-minute window the enumeration (starts 10:00) and the brute force (starts 10:05) split.
    assert correlate_main([str(db), "--window-hours", "0.05"]) == 0
    assert "4 incidents from" in capsys.readouterr().out


def test_cli_missing_database_or_no_alerts(tmp_path, capsys):
    assert correlate_main([str(tmp_path / "nope.db")]) == 1
    assert "No database" in capsys.readouterr().err

    db = tmp_path / "empty.db"
    connect(db).close()
    assert correlate_main([str(db)]) == 1
    assert "Run python -m soc.detect first" in capsys.readouterr().err
