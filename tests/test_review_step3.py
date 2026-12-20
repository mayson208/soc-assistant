"""Tests for the step 3 review changes: max_auth_exceeded, context rules, noise,
related incidents, stable incident keys, rule 5b PIDs and rule 3 details."""

from __future__ import annotations

import hashlib
import json

import pandas as pd

from soc.correlate import build_incidents, correlate, load_incidents, make_incident_key
from soc.detect import detect, run_all_rules
from soc.detect.rules import root_login_attempt, ssh_brute_force, success_after_failures
from soc.ingest import load_events, parse_syslog
from tests.conftest import FIXTURES
from tests.test_correlate import alert, at, lines
from tests.test_detect import cfg, events, fails

IP = "203.0.113.1"


def log_lines(*rows: tuple[str, int, str]) -> str:
    """Syslog text from (time 'HH:MM:SS', sshd pid, message) tuples, all on Dec 10."""
    return "".join(f"Dec 10 {time} bastion sshd[{pid}]: {message}\n" for time, pid, message in rows)


def fail(time: str, pid: int, user: str = "admin", ip: str = IP) -> tuple[str, int, str]:
    return (time, pid, f"Failed password for {user} from {ip} port {40000 + pid} ssh2")


def too_many(time: str, pid: int, user: str = "admin") -> tuple[str, int, str]:
    return (time, pid, f"Disconnecting: Too many authentication failures for {user} [preauth]")


# ---------- 1. max_auth_exceeded ----------

def test_max_auth_lines_are_not_counted_by_any_rule(conn, write_file):
    # 9 failures + 1 "Too many" line from the same session: not 10 failures.
    text = log_lines(*[fail(f"10:00:{i:02d}", 100 + i) for i in range(9)], too_many("10:00:09", 108))
    events_ = parse_syslog(write_file(text), year=2024)
    assert events_[-1].event_type == "max_auth_exceeded"
    assert events_[-1].src_ip == IP  # joined through sshd[108]
    load_events(conn, events_)
    assert detect(conn) == []


def test_max_auth_lines_are_attached_to_the_ip_incident_as_evidence(conn, write_file):
    text = log_lines(
        *[fail(f"10:00:{i * 5:02d}", 100 + i) for i in range(10)],  # lines 1-10: brute force
        too_many("10:00:45", 109),                                   # line 11: inside the incident
        fail("11:00:00", 300, ip="198.51.100.2"),                    # line 12: other IP, no alert
        too_many("11:00:01", 300),                                   # line 13: other IP
        fail("12:00:00", 400),                                       # line 14: our IP, after the end
        too_many("12:00:01", 400),                                   # line 15: our IP, after the end
    )
    load_events(conn, parse_syslog(write_file(text), year=2024))
    detect(conn)
    (incident,) = correlate(conn)
    assert [item.line_no for item in incident.evidence] == list(range(1, 12))
    assert incident.attempt_count == 10  # the "Too many" line has weight 0
    assert "T1110.001" in incident.mitre
    assert incident.rules == ["ssh_brute_force"]


# ---------- 2/3. context rules, noise, r5b joining an IP incident ----------

def test_failed_root_logins_alone_are_low_noise():
    (incident,) = build_incidents([alert("root_login_attempt", 0, 5, user="root")])
    assert (incident.severity, incident.noise) == ("low", True)


def test_failed_root_logins_join_the_ip_incident_as_context():
    alerts = [alert("ssh_brute_force", 0, 5), alert("root_login_attempt", 60, 65, user="root")]
    (incident,) = build_incidents(alerts)
    assert incident.rules == ["ssh_brute_force", "root_login_attempt"]
    assert (incident.score, incident.noise) == (4, False)  # no bonus for the context rule


def test_preauth_flood_alone_is_low_but_not_noise():
    (incident,) = build_incidents([alert("preauth_disconnect_flood", 0, 5)])
    assert (incident.severity, incident.noise) == ("low", False)


def test_noise_and_volume_flags_are_saved(conn):
    _load_fixture(conn, "attack_scenario.log")
    correlate(conn)
    rows = conn.execute("SELECT group_key, noise, volume_bump FROM incidents ORDER BY group_key").fetchall()
    assert [tuple(r) for r in rows] == [("ip:198.51.100.20", 0, 0), ("ip:203.0.113.50", 0, 0)]


# ---------- 3. rule 5b needs 2+ sshd PIDs ----------

def _with_pids(rows: list[tuple], pids: list[int | None]) -> pd.DataFrame:
    df = events(*rows)
    df["pid"] = pids
    return df


def test_rule_5b_needs_two_different_pids():
    rows = fails(6, user="root")
    one_pid = _with_pids(rows, [7] * 6)
    two_pids = _with_pids(rows, [7, 7, 7, 7, 7, 8])
    assert root_login_attempt(one_pid, cfg("root_login_attempt")) == []
    (alert_,) = root_login_attempt(two_pids, cfg("root_login_attempt"))
    assert alert_.event_count == 6


def test_rule_5b_skips_the_pid_check_when_no_pid_is_known():
    rows = fails(5, user="root")
    assert len(root_login_attempt(_with_pids(rows, [None] * 5), cfg("root_login_attempt"))) == 1


def test_other_count_rules_ignore_pids():
    assert len(ssh_brute_force(_with_pids(fails(10), [7] * 10), cfg("ssh_brute_force"))) == 1


# ---------- 4. rule 3 details ----------

def test_rule_3b_exact_24h_edge():
    # The brute-force alert ends at 90 s. A success exactly 24 h later fires; 1 s more does not.
    day = 24 * 3600
    on_edge = fails(10) + [(90 + day, "auth_success", IP, "admin")]
    past_edge = fails(10) + [(90 + day + 1, "auth_success", IP, "admin")]
    found = [a for a in run_all_rules(events(*on_edge)) if a.rule == "success_after_failures"]
    assert [a.severity for a in found] == ["critical"]
    assert [a for a in run_all_rules(events(*past_edge)) if a.rule == "success_after_failures"] == []


def test_rule_3a_n_fail_counts_failures_not_the_success():
    # Like the curi hit: 1 + 2 (repeated) + 1 + 1 failures, then a login.
    rows = [(0, "auth_fail", IP, "curi"), (60, "auth_fail", IP, "curi", 2),
            (80, "auth_fail", IP, "curi"), (90, "auth_fail", IP, "curi"), (120, "auth_success", IP, "curi")]
    (found,) = success_after_failures(events(*rows), cfg("success_after_failures"))
    assert (found.n_fail, found.attempt_count, found.severity) == (5, 6, "high")


def test_first_seen_user_ip():
    first = fails(5, user="bob") + [(60, "auth_success", IP, "bob")]
    (found,) = success_after_failures(events(*first), cfg("success_after_failures"))
    assert found.first_seen_user_ip is True
    seen_before = [(-3600, "auth_success", IP, "bob")] + first
    (found,) = success_after_failures(events(*seen_before), cfg("success_after_failures"))
    assert found.first_seen_user_ip is False
    other_user = [(-3600, "auth_success", IP, "alice")] + first
    (found,) = success_after_failures(events(*other_user), cfg("success_after_failures"))
    assert found.first_seen_user_ip is True


def test_success_branches_fixture_scores_3a_high_and_3b_critical(conn):
    _load_fixture(conn, "success_branches.log")
    incidents = {inc.group_key: inc for inc in correlate(conn)}
    assert (incidents["ip:203.0.113.60"].score, incidents["ip:203.0.113.60"].severity) == (8, "high")
    assert (incidents["ip:198.51.100.61"].score, incidents["ip:198.51.100.61"].severity) == (10, "critical")
    rows = conn.execute("SELECT src_ip, severity, n_fail, first_seen_user_ip FROM alerts "
                        "WHERE rule = 'success_after_failures' ORDER BY src_ip").fetchall()
    assert [tuple(r) for r in rows] == [("198.51.100.61", "critical", 10, 1), ("203.0.113.60", "high", 5, 1)]
    other = conn.execute("SELECT n_fail, first_seen_user_ip FROM alerts WHERE rule = 'ssh_brute_force'").fetchone()
    assert tuple(other) == (None, None)


# ---------- 5. related incidents ----------

def test_user_incident_lists_overlapping_ip_incidents_without_merging():
    distributed = alert("distributed_attack_on_user", 0, 30, ip=None, user="root",
                        evidence=lines(1, 2))
    near = alert("ssh_brute_force", 10, 20, ip="203.0.113.1", evidence=lines(1, 5))
    far = alert("ssh_brute_force", 3000, 3010, ip="203.0.113.2", evidence=lines(9))
    unrelated = alert("ssh_brute_force", 10, 20, ip="203.0.113.9", evidence=lines(7))
    lookup = {1: _info("203.0.113.1"), 2: _info("203.0.113.2")}
    incidents = {inc.group_key: inc for inc in build_incidents([distributed, near, far, unrelated], lookup)}
    assert len(incidents) == 4  # nothing merged
    user = incidents["user:root"]
    assert user.src_ips == ["203.0.113.1", "203.0.113.2"]
    assert user.related_incidents == [incidents["ip:203.0.113.1"].incident_key]  # 203.0.113.2 is days later
    assert incidents["ip:203.0.113.1"].related_incidents == []


def _info(ip: str):
    from soc.correlate.incidents import EventInfo
    return EventInfo(ip, "root", "auth_fail", 1)


# ---------- stable incident key ----------

def test_incident_key_is_sha1_of_group_key_and_start_time():
    (incident,) = build_incidents([alert("ssh_brute_force", 0, 5)])
    expected = hashlib.sha1(f"ip:203.0.113.1{at(0)}".encode()).hexdigest()
    assert incident.incident_key == make_incident_key("ip:203.0.113.1", at(0)) == expected


def test_incident_key_survives_new_data_while_ids_shift(conn, write_file):
    _load_fixture(conn, "multi_stage_attack.log")
    before = {inc.incident_key: inc.id for inc in correlate(conn)}
    # An earlier attack from a new IP is loaded: ids shift, keys stay.
    load_events(conn, parse_syslog(write_file(log_lines(
        *[fail(f"09:00:{i * 5:02d}", 900 + i, ip="192.0.2.99") for i in range(10)]), "early.log"), year=2024))
    detect(conn)
    after = {inc.incident_key: inc.id for inc in correlate(conn)}
    assert set(before) < set(after)
    assert any(before[key] != after[key] for key in before)
    stored = [inc.incident_key for inc in load_incidents(conn)]
    assert len(stored) == len(set(stored)) == 4


def test_incident_key_column_is_unique(conn):
    columns = {row[1]: row for row in conn.execute("PRAGMA table_info(incidents)")}
    assert columns["incident_key"][3] == 1  # NOT NULL
    indexes = [row for row in conn.execute("PRAGMA index_list(incidents)") if row[2] == 1]
    unique_columns = {conn.execute(f"PRAGMA index_info({row[1]})").fetchone()[2] for row in indexes}
    assert "incident_key" in unique_columns


def _load_fixture(conn, name: str) -> None:
    load_events(conn, parse_syslog(FIXTURES / name, year=2024))
    detect(conn)


def test_round_trip_keeps_new_fields(conn):
    _load_fixture(conn, "success_branches.log")
    saved = correlate(conn)
    assert load_incidents(conn) == sorted(saved, key=lambda inc: (inc.start_time, inc.id))
    assert json.loads(conn.execute("SELECT related_incidents FROM incidents LIMIT 1").fetchone()[0]) == []


# ---------- final step 3 changes ----------

def test_volume_users_count_only_failed_and_invalid_user_lines():
    from soc.correlate.incidents import EventInfo
    # 49 users in failed logins + 5 more names only in max_auth / success lines: no bump.
    evidence = lines(*range(1, 55))
    lookup = {n: EventInfo(IP, f"user{n}", "auth_fail") for n in range(1, 50)}
    lookup.update({n: EventInfo(IP, f"user{n}", "max_auth_exceeded") for n in range(50, 55)})
    (incident,) = build_incidents([alert("password_spraying", 0, 5, evidence=evidence)], lookup)
    assert len(incident.users) == 54
    assert (incident.volume_bump, incident.score) == (False, 4)
    lookup[50] = EventInfo(IP, "user50", "invalid_user")  # the 50th attempted user
    (incident,) = build_incidents([alert("password_spraying", 0, 5, evidence=evidence)], lookup)
    assert (incident.volume_bump, incident.score) == (True, 5)


def test_no_success_observed_flag(conn):
    _load_fixture(conn, "success_branches.log")
    incidents = {inc.group_key: inc for inc in correlate(conn)}
    assert incidents["ip:203.0.113.60"].no_success_observed is False   # rule 3a: a login succeeded
    assert incidents["ip:198.51.100.61"].no_success_observed is False  # rule 3b
    stored = dict(conn.execute("SELECT group_key, no_success_observed FROM incidents").fetchall())
    assert stored == {"ip:203.0.113.60": 0, "ip:198.51.100.61": 0}


def test_no_success_observed_is_stated_in_the_prompt(conn):
    from soc.llm.prompts import NO_SUCCESS_NOTE, prompt_for_incident

    _load_fixture(conn, "multi_stage_attack.log")
    correlate(conn)
    _load_fixture(conn, "success_branches.log")  # adds events and re-runs detection
    by_key = {inc.group_key: inc for inc in correlate(conn)}

    failed_only = by_key["ip:198.51.100.30"]
    assert failed_only.no_success_observed is True
    prompt = prompt_for_incident(conn, failed_only)
    assert "No successful login was observed" in prompt.user
    assert NO_SUCCESS_NOTE in prompt.user
    assert '"no_success_observed": true' in prompt.user
    assert "Never call it\n  a breach, compromise, break-in or account takeover" in prompt.system

    got_in = prompt_for_incident(conn, by_key["ip:203.0.113.60"])
    assert "No successful login was observed" not in got_in.user
    assert '"no_success_observed": false' in got_in.user
