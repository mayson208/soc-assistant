"""Detection rule tests. Each rule has a 'fires' and a 'does not fire' case."""

from __future__ import annotations

import copy
import json

import pandas as pd
import pytest

from soc.db import connect
from soc.detect import RULES_CONFIG, detect, run_all_rules, save_alerts
from soc.detect.__main__ import main as detect_main
from soc.detect.alerts import add_time_column
from soc.detect.rules import (
    distributed_attack_on_user, invalid_user_enumeration, password_spraying,
    preauth_disconnect_flood, root_login_attempt, root_login_success, ssh_brute_force,
    success_after_failures,
)
from soc.ingest import load_events, parse_syslog
from tests.conftest import FIXTURES

START = pd.Timestamp("2024-12-10T10:00:00Z")


def events(*rows: tuple) -> pd.DataFrame:
    """Build an events DataFrame from (seconds_after_start, event_type, src_ip, user) tuples.

    An optional 5th value is the repeat_count (default 1). Seconds may have
    milliseconds. line_no is simply the position in the list (1, 2, 3, ...).
    """
    records = []
    for i, (seconds, event_type, ip, user, *repeat) in enumerate(rows, start=1):
        when = START + pd.Timedelta(seconds=seconds)
        stamp = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
        records.append({
            "id": i, "timestamp": stamp, "src_ip": ip, "user": user,
            "event_type": event_type, "line_no": i, "source_file": "test.log",
            "repeat_count": repeat[0] if repeat else 1,
        })
    return add_time_column(pd.DataFrame(records))


def fails(n: int, ip: str = "203.0.113.1", user: str = "admin", every: int = 10, start: int = 0) -> list[tuple]:
    """n failed logins from one IP, one every ``every`` seconds."""
    return [(start + i * every, "auth_fail", ip, user) for i in range(n)]


def cfg(rule: str) -> dict:
    """The default settings for a rule."""
    return RULES_CONFIG[rule]


# ---------- Rule 1: brute force ----------

def test_brute_force_fires_at_10_fails_in_5_min():
    (alert,) = ssh_brute_force(events(*fails(10, every=30)), cfg("ssh_brute_force"))
    assert alert.rule == "ssh_brute_force"
    assert alert.mitre == "T1110.001"
    assert alert.src_ip == "203.0.113.1"
    assert alert.user == "admin"
    assert alert.line_nos == list(range(1, 11))
    assert alert.window_start == "2024-12-10T10:00:00.000Z"
    assert alert.window_end == "2024-12-10T10:04:30.000Z"


@pytest.mark.parametrize("rows", [
    fails(9),                      # one short of the threshold
    fails(10, every=40),           # 10 fails, but spread over 6 min
    fails(5, ip="203.0.113.1") + fails(5, ip="203.0.113.2"),  # split across two IPs
])
def test_brute_force_does_not_fire(rows):
    assert ssh_brute_force(events(*rows), cfg("ssh_brute_force")) == []


def test_overlapping_windows_merge_into_one_alert():
    # 60 failures, one every 10 s (10 minutes of attack): many 5-min windows, one alert.
    (alert,) = ssh_brute_force(events(*fails(60)), cfg("ssh_brute_force"))
    assert alert.event_count == 60
    # Two bursts an hour apart are two separate alerts.
    rows = fails(10) + fails(10, start=3600)
    assert len(ssh_brute_force(events(*rows), cfg("ssh_brute_force"))) == 2


# ---------- Rule 2: password spraying ----------

def test_spraying_fires_at_5_users():
    rows = [(i * 60, "auth_fail", "203.0.113.1", f"user{i}") for i in range(5)]
    (alert,) = password_spraying(events(*rows), cfg("password_spraying"))
    assert alert.mitre == "T1110.003"
    assert alert.user is None  # several users, so no single user
    assert alert.event_count == 5


def test_spraying_does_not_fire_on_4_users_or_slow_spray():
    four_users = [(i * 10, "auth_fail", "203.0.113.1", f"user{i % 4}") for i in range(20)]
    assert password_spraying(events(*four_users), cfg("password_spraying")) == []
    slow = [(i * 180, "auth_fail", "203.0.113.1", f"user{i}") for i in range(5)]  # 12 min
    assert password_spraying(events(*slow), cfg("password_spraying")) == []


# ---------- Rule 3: success after failures ----------

def test_success_after_failures_fires():
    rows = fails(5, user="bob") + [(120, "auth_success", "203.0.113.1", "bob")]
    (alert,) = success_after_failures(events(*rows), cfg("success_after_failures"))
    assert alert.severity == "high"
    assert alert.mitre == "T1110, T1078"
    assert alert.user == "bob"
    assert alert.line_nos == [1, 2, 3, 4, 5, 6]  # the failures and the success line
    assert alert.window_end == "2024-12-10T10:02:00.000Z"


@pytest.mark.parametrize("rows", [
    fails(4) + [(60, "auth_success", "203.0.113.1", "admin")],             # only 4 failures
    fails(5) + [(11 * 60 + 40, "auth_success", "203.0.113.1", "admin")],   # failures > 10 min earlier
    fails(5) + [(60, "auth_success", "198.51.100.9", "admin")],            # success from another IP
    [(0, "auth_success", "203.0.113.1", "admin")] + fails(5, start=10),    # failures come after
])
def test_success_after_failures_does_not_fire(rows):
    assert success_after_failures(events(*rows), cfg("success_after_failures")) == []


# ---------- Rule 4: invalid-user enumeration ----------

def test_enumeration_fires_at_5_invalid_names():
    rows = [(i * 30, "invalid_user", "203.0.113.1", name) for i, name in enumerate("abcde")]
    (alert,) = invalid_user_enumeration(events(*rows), cfg("invalid_user_enumeration"))
    assert alert.src_ip == "203.0.113.1"
    assert alert.event_count == 5


def test_enumeration_does_not_fire_on_repeated_names():
    rows = [(i * 10, "invalid_user", "203.0.113.1", "abcd"[i % 4]) for i in range(30)]
    assert invalid_user_enumeration(events(*rows), cfg("invalid_user_enumeration")) == []


# ---------- Rule 5a / 5b: root logins ----------

def test_root_success_rule_5a_fires_on_any_root_success():
    rows = [(3600, "auth_success", "198.51.100.9", "root")]
    (success,) = root_login_success(events(*rows), cfg("root_login_success"))
    assert (success.rule, success.mitre, success.severity, success.line_nos) == (
        "root_login_success", "T1078.003", "critical", [1])
    assert root_login_success(events((0, "auth_success", "198.51.100.9", "alice")),
                              cfg("root_login_success")) == []


def test_root_successes_merge_per_ip_within_60_min():
    rows = [(m * 60, "auth_success", "198.51.100.9", "root") for m in (0, 20, 60)]  # 3 in 60 min
    rows += [(130 * 60, "auth_success", "198.51.100.9", "root")]                     # later: new alert
    rows += [(0, "auth_success", "198.51.100.10", "root"), (0, "auth_success", None, "root")]
    alerts = root_login_success(events(*rows), cfg("root_login_success"))
    by_ip = sorted((a.src_ip or "", a.line_nos) for a in alerts)
    assert by_ip == [("", [6]), ("198.51.100.10", [5]), ("198.51.100.9", [1, 2, 3]), ("198.51.100.9", [4])]
    assert {a.description for a in alerts if a.src_ip is None} == {"1 successful root login from an unknown IP"}


def test_failed_root_logins_rule_5b_fires_at_5():
    (burst,) = root_login_attempt(events(*fails(5, user="root")), cfg("root_login_attempt"))
    assert (burst.rule, burst.mitre, burst.severity, burst.event_count) == (
        "root_login_attempt", "T1110.001", "low", 5)


def test_failed_root_logins_rule_5b_does_not_fire_on_4_or_other_users():
    rows = fails(4, user="root") + fails(10, user="admin", start=60)
    assert root_login_attempt(events(*rows), cfg("root_login_attempt")) == []


# ---------- Rule 6: distributed attack on one user ----------

def test_distributed_attack_fires_at_5_ips_on_one_user():
    rows = [(i * 300, "auth_fail", f"203.0.113.{i}", "admin") for i in range(5)]  # 20 min
    (alert,) = distributed_attack_on_user(events(*rows), cfg("distributed_attack_on_user"))
    assert alert.user == "admin"
    assert alert.src_ip is None  # several IPs
    assert alert.event_count == 5


def test_distributed_attack_does_not_fire_on_4_ips_or_over_30_min():
    four = [(i * 60, "auth_fail", f"203.0.113.{i % 4}", "admin") for i in range(12)]
    assert distributed_attack_on_user(events(*four), cfg("distributed_attack_on_user")) == []
    slow = [(i * 600, "auth_fail", f"203.0.113.{i}", "admin") for i in range(5)]  # 40 min
    assert distributed_attack_on_user(events(*slow), cfg("distributed_attack_on_user")) == []


# ---------- Rule 7: pre-auth disconnect flood ----------

def test_preauth_flood_fires_at_20_and_not_at_19():
    flood = [(i * 10, "preauth_disconnect", "203.0.113.1", None) for i in range(20)]
    (alert,) = preauth_disconnect_flood(events(*flood), cfg("preauth_disconnect_flood"))
    assert (alert.mitre, alert.severity, alert.event_count) == ("T1595", "low", 20)
    assert preauth_disconnect_flood(events(*flood[:19]), cfg("preauth_disconnect_flood")) == []


# ---------- config, storage, CLI ----------

def test_thresholds_come_from_config():
    rows = fails(3)
    assert run_all_rules(events(*rows)) == []
    config = copy.deepcopy(RULES_CONFIG)
    config["ssh_brute_force"]["threshold"] = 3
    assert [a.rule for a in run_all_rules(events(*rows), config)] == ["ssh_brute_force"]


def test_events_without_ip_or_user_are_ignored():
    rows = [(i, "auth_fail", None, None) for i in range(50)]
    assert run_all_rules(events(*rows)) == []


def test_save_alerts_replaces_previous_run(conn):
    path = FIXTURES / "attack_scenario.log"
    load_events(conn, parse_syslog(path, year=2024))
    first = detect(conn)
    second = detect(conn)  # running again must not duplicate alerts
    assert len(first) == len(second)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == len(second)

    row = conn.execute("SELECT evidence, event_count FROM alerts WHERE rule = 'success_after_failures'").fetchone()
    evidence = json.loads(row["evidence"])
    assert [item["line_no"] for item in evidence] == [1, 2, 3, 4, 5, 6, 7]
    assert {item["source_file"] for item in evidence} == {"attack_scenario.log"}
    assert sorted(item["event_id"] for item in evidence) == [1, 2, 3, 4, 5, 6, 7]
    assert row["event_count"] == 7
    assert save_alerts(conn, []) == 0
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0


def test_fixture_scenario_end_to_end_via_cli(tmp_path, capsys):
    db = tmp_path / "soc.db"
    conn = connect(db)
    load_events(conn, parse_syslog(FIXTURES / "attack_scenario.log", year=2024))
    conn.close()

    assert detect_main([str(db)]) == 0
    out = capsys.readouterr().out
    assert "5 alerts saved" in out
    assert "5a. root_login_success" in out

    conn = connect(db)
    found = conn.execute("SELECT rule, src_ip, severity FROM alerts ORDER BY rule, severity").fetchall()
    conn.close()
    assert [tuple(r) for r in found] == [
        ("password_spraying", "198.51.100.20", "medium"),
        ("root_login_attempt", "203.0.113.50", "low"),         # 6 failed root logins (5b)
        ("root_login_success", "203.0.113.50", "critical"),    # the root success (5a)
        ("ssh_brute_force", "198.51.100.20", "medium"),
        ("success_after_failures", "203.0.113.50", "high"),
    ]  # the normal login from 192.0.2.10 raised nothing


def test_cli_missing_database(tmp_path, capsys):
    assert detect_main([str(tmp_path / "nope.db")]) == 1
    assert "No database" in capsys.readouterr().err
