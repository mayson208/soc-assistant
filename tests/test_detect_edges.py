"""Detection tests for window edges, repeat_count, the 60-minute alert cap and rule 3's two branches."""

from __future__ import annotations

import copy

import pytest

from soc.detect import RULES_CONFIG, detect, run_all_rules
from soc.detect.rules import password_spraying, ssh_brute_force, success_after_failures
from soc.ingest import load_events, parse_syslog
from tests.conftest import FIXTURES
from tests.test_detect import cfg, events, fails

IP = "203.0.113.1"


# ---------- inclusive window edges ----------

@pytest.mark.parametrize("last_second, fires", [(300.0, True), (300.001, False)])
def test_brute_force_window_edge_is_exactly_5_minutes(last_second, fires):
    rows = [(0, "auth_fail", IP, "admin")] * 9 + [(last_second, "auth_fail", IP, "admin")]
    assert bool(ssh_brute_force(events(*rows), cfg("ssh_brute_force"))) is fires


@pytest.mark.parametrize("success_second, fires", [(600.0, True), (600.001, False)])
def test_success_after_failures_looks_back_exactly_10_minutes(success_second, fires):
    rows = [(0, "auth_fail", IP, "bob")] + fails(4, user="bob", start=1) + [
        (success_second, "auth_success", IP, "bob")]
    assert bool(success_after_failures(events(*rows), cfg("success_after_failures"))) is fires


def test_same_second_failure_counts_only_if_earlier_in_the_file():
    # 4 failures, then a success and a 5th failure in the same second.
    before = fails(4, user="bob") + [(60, "auth_fail", IP, "bob"), (60, "auth_success", IP, "bob")]
    after = fails(4, user="bob") + [(60, "auth_success", IP, "bob"), (60, "auth_fail", IP, "bob")]
    assert len(success_after_failures(events(*before), cfg("success_after_failures"))) == 1
    assert success_after_failures(events(*after), cfg("success_after_failures")) == []


# ---------- repeat_count ----------

def test_repeated_message_counts_n_times_for_count_rules():
    rows = [(0, "auth_fail", IP, "root", 5), (20, "auth_fail", IP, "root", 5)]
    (alert,) = ssh_brute_force(events(*rows), cfg("ssh_brute_force"))
    assert (alert.event_count, alert.attempt_count) == (2, 10)
    assert alert.description.startswith("10 failed logins")
    assert ssh_brute_force(events(*rows[:1]), cfg("ssh_brute_force")) == []


def test_repeated_message_does_not_add_distinct_users():
    rows = [(i, "auth_fail", IP, user, 5) for i, user in enumerate("abcd")]  # 4 users, 20 attempts
    assert password_spraying(events(*rows), cfg("password_spraying")) == []


def test_repeated_failures_count_for_rule_3():
    rows = [(0, "auth_fail", IP, "bob", 5), (30, "auth_success", IP, "bob")]
    (alert,) = success_after_failures(events(*rows), cfg("success_after_failures"))
    assert "after 5 failed logins" in alert.description


# ---------- 60-minute cap on one alert ----------

def test_long_attack_is_split_into_alerts_of_at_most_60_min():
    rows = fails(901, every=10)  # one failure every 10 s for 150 min
    alerts = ssh_brute_force(events(*rows), cfg("ssh_brute_force"))
    assert len(alerts) == 3
    spans = [(a.window_start, a.window_end) for a in alerts]
    assert spans[0] == ("2024-12-10T10:00:00.000Z", "2024-12-10T11:00:00.000Z")
    assert spans[1][0] == "2024-12-10T11:00:10.000Z"
    # Every line is evidence for exactly one alert.
    lines = [n for a in alerts for n in a.line_nos]
    assert sorted(lines) == list(range(1, 902))


def test_alert_cap_is_configurable():
    config = copy.deepcopy(RULES_CONFIG["ssh_brute_force"])
    config["max_alert_minutes"] = 30
    alerts = ssh_brute_force(events(*fails(901, every=10)), config)
    assert len(alerts) == 5


def test_cap_does_not_start_an_alert_below_the_threshold():
    # 10 failures fill the first alert to its 60-min limit; 5 more right after are too few on their own.
    rows = fails(10, every=400) + fails(5, start=3601, every=1)
    alerts = ssh_brute_force(events(*rows), {**cfg("ssh_brute_force"), "window_minutes": 60})
    assert [a.event_count for a in alerts] == [10]


# ---------- rule 3, branch b: success from an IP that fired rule 1, 2 or 4 ----------

def test_rule_3b_fires_on_success_within_24h_of_a_brute_force_alert():
    rows = fails(10) + [(20 * 3600, "auth_success", IP, "admin")]
    alerts = [a for a in run_all_rules(events(*rows)) if a.rule == "success_after_failures"]
    (alert,) = alerts
    assert alert.severity == "critical"  # 3b: a known attacker got in
    assert alert.line_nos == [11]
    assert alert.n_fail == 10            # the IP's failures in the 24 h before the success
    assert alert.first_seen_user_ip is True
    assert "fired rule 1 (ssh_brute_force)" in alert.description


@pytest.mark.parametrize("rows", [
    fails(10) + [(25 * 3600, "auth_success", IP, "admin")],                # more than 24 h later
    fails(10) + [(3600, "auth_success", "198.51.100.9", "admin")],         # another IP
    [(0, "auth_success", IP, "admin")] + fails(10, start=60),             # success came first
])
def test_rule_3b_does_not_fire(rows):
    assert [a for a in run_all_rules(events(*rows)) if a.rule == "success_after_failures"] == []


def test_success_already_caught_by_3a_is_not_reported_again_by_3b():
    rows = fails(10) + [(120, "auth_success", IP, "admin")]
    (alert,) = [a for a in run_all_rules(events(*rows)) if a.rule == "success_after_failures"]
    assert "after 10 failed logins" in alert.description


def test_success_branches_fixture_fires_both_branches(conn):
    load_events(conn, parse_syslog(FIXTURES / "success_branches.log", year=2024))
    alerts = {a.src_ip: a for a in detect(conn) if a.rule == "success_after_failures"}
    assert set(alerts) == {"203.0.113.60", "198.51.100.61"}

    recent = alerts["203.0.113.60"]  # branch a
    assert recent.line_nos == [8, 9, 10, 11, 12, 13]
    assert recent.description.startswith("Login succeeded for deploy from 203.0.113.60 after 5 failed")

    prior = alerts["198.51.100.61"]  # branch b
    assert prior.line_nos == [14]
    assert "fired rule 1 (ssh_brute_force)" in prior.description
    assert prior.window_start == "2024-12-10T20:00:00.000Z"
