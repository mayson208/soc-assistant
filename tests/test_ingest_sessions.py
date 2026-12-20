"""Ingest tests for repeat_count, the reset-by-peer pattern, sshd session IPs and database upgrades."""

from __future__ import annotations

import sqlite3

import pytest

from soc.db import connect
from soc.ingest import load_events, parse_csv, parse_syslog
from soc.ingest.classify import classify_message, extract_repeat_count
from tests.conftest import make_event

REPEATED = ("Dec 10 07:13:56 LabSZ sshd[24227]: message repeated 5 times: "
            "[ Failed password for root from 5.36.59.76 port 42393 ssh2]")


# ---------- repeat_count ----------

@pytest.mark.parametrize("message, count", [
    ("message repeated 5 times: [ Failed password for root from 1.2.3.4 port 1 ssh2]", 5),
    ("message repeated 2 times: [ Failed password for x from 1.2.3.4 port 1 ssh2]", 2),
    ("Failed password for root from 1.2.3.4 port 1 ssh2", 1),
    ("message repeated 0 times: [ odd ]", 1),
])
def test_extract_repeat_count(message, count):
    assert extract_repeat_count(message) == count


def test_repeated_line_is_one_row_with_repeat_count(conn, write_file):
    (event,) = parse_syslog(write_file(REPEATED + "\n"), year=2024)
    assert (event.event_type, event.user, event.src_ip, event.repeat_count) == (
        "auth_fail", "root", "5.36.59.76", 5)
    assert load_events(conn, [event]) == 1
    assert conn.execute("SELECT COUNT(*), SUM(repeat_count) FROM events").fetchone()[:] == (1, 5)


def test_csv_repeat_count_column_or_message(write_file):
    path = write_file("timestamp,src_ip,message,repeat_count\n"
                      "2024-01-01T00:00:00Z,1.2.3.4,Failed password for a from 1.2.3.4 port 1 ssh2,3\n"
                      "2024-01-01T00:00:01Z,1.2.3.4,message repeated 4 times: [ Failed password ],\n"
                      "2024-01-01T00:00:02Z,1.2.3.4,Failed password for a from 1.2.3.4 port 1 ssh2,abc\n",
                      "repeat.csv")
    assert [e.repeat_count for e in parse_csv(path)] == [3, 4, 1]


@pytest.mark.parametrize("bad", [0, -1, "5", None])
def test_loader_rejects_bad_repeat_count(conn, bad):
    with pytest.raises(ValueError, match="repeat_count"):
        load_events(conn, [make_event(repeat_count=bad)])


# ---------- reset by peer counts as a pre-login disconnect ----------

def test_read_from_socket_reset_is_preauth_disconnect():
    assert classify_message("fatal: Read from socket failed: Connection reset by peer [preauth]") \
        == "preauth_disconnect"
    # Without [preauth] it happened after login, so it is not counted.
    assert classify_message("fatal: Read from socket failed: Connection reset by peer") == "other"


# ---------- IP from the same sshd process ----------

def test_ip_is_joined_from_earlier_line_of_same_sshd_process(write_file):
    text = (
        "Dec 10 11:19:00 LabSZ sshd[26521]: Connection from 203.0.113.9 port 4000\n"
        "Dec 10 11:19:04 LabSZ sshd[26521]: fatal: Read from socket failed: Connection reset by peer [preauth]\n"
        "Dec 10 11:19:05 LabSZ sshd[26999]: fatal: Read from socket failed: Connection reset by peer [preauth]\n"
        "Dec 10 11:19:06 OtherHost sshd[26521]: Disconnecting: Too many authentication failures for root [preauth]\n"
        "Dec 10 11:40:00 LabSZ sshd[26521]: fatal: Read from socket failed: Connection reset by peer [preauth]\n"
    )
    joined, other_pid, other_host, too_late = parse_syslog(write_file(text), year=2024)[1:]
    assert (joined.src_ip, joined.event_type) == ("203.0.113.9", "preauth_disconnect")
    assert "203.0.113.9" not in joined.raw  # the raw text is never changed
    assert other_pid.src_ip is None
    assert other_host.src_ip is None
    assert too_late.src_ip is None  # 21 min later: the PID may belong to someone else by now


def test_line_with_its_own_ip_keeps_it(write_file):
    text = ("Dec 10 11:19:00 LabSZ sshd[1]: Connection from 203.0.113.9 port 4000\n"
            "Dec 10 11:19:01 LabSZ sshd[1]: Failed password for a from 198.51.100.1 port 1 ssh2\n")
    assert parse_syslog(write_file(text), year=2024)[1].src_ip == "198.51.100.1"


# ---------- upgrading older databases ----------

def test_old_events_table_gets_repeat_count_filled_from_raw(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp TEXT, host TEXT, src_ip TEXT, dst_ip TEXT,
            user TEXT, event_type TEXT NOT NULL, raw TEXT NOT NULL, line_no INTEGER NOT NULL,
            source_file TEXT NOT NULL, raw_hash TEXT NOT NULL, UNIQUE (source_file, line_no, raw_hash));
        CREATE TABLE alerts (id INTEGER PRIMARY KEY, rule TEXT, line_nos TEXT);
        INSERT INTO alerts (rule, line_nos) VALUES ('ssh_brute_force', '[1]');
    """)
    old.execute("INSERT INTO events (event_type, raw, line_no, source_file, raw_hash) VALUES (?, ?, ?, ?, ?)",
                ("auth_fail", REPEATED, 1, "old.log", "x"))
    old.execute("INSERT INTO events (event_type, raw, line_no, source_file, raw_hash) VALUES (?, ?, ?, ?, ?)",
                ("other", "plain line", 2, "old.log", "y"))
    old.execute("INSERT INTO events (event_type, raw, line_no, source_file, raw_hash) VALUES (?, ?, ?, ?, ?)",
                ("preauth_disconnect", "Dec 10 07:13:56 LabSZ sshd[24227]: Disconnecting: Too many "
                 "authentication failures for root [preauth]", 3, "old.log", "z"))
    old.commit()
    old.close()

    conn = connect(path)
    rows = conn.execute("SELECT repeat_count, pid, event_type FROM events ORDER BY line_no").fetchall()
    assert [tuple(r) for r in rows] == [(5, 24227, "auth_fail"), (1, None, "other"),
                                        (1, 24227, "max_auth_exceeded")]
    # The old alerts layout is replaced (alerts are rebuilt by detection anyway).
    columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
    assert "evidence" in columns and "line_nos" not in columns
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    conn.close()


def test_pid_is_read_from_the_sshd_tag(write_file):
    text = REPEATED + "\n" + "<38>1 2024-12-10T06:55:46Z LabSZ sshd 24200 - - Failed password for a from 1.2.3.4 port 1 ssh2\n"
    repeated, rfc5424 = parse_syslog(write_file(text), year=2024)
    assert repeated.pid == 24227
    assert rfc5424.pid is None  # RFC 5424 keeps the PID in its own field; not used yet
