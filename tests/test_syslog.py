"""Syslog parsing tests (cases 7-16)."""

from __future__ import annotations

import pytest

from soc.ingest import parse_syslog
from soc.ingest.classify import classify_message
from tests.conftest import FIXTURES


# 7
def test_rfc3164_fields_from_fixture():
    events = parse_syslog(FIXTURES / "sshd_sample.log", year=2024)
    assert [e.line_no for e in events] == [1, 2, 3, 4, 5]
    assert [e.event_type for e in events] == [
        "invalid_user", "auth_fail", "auth_success", "preauth_disconnect", "other",
    ]

    invalid, failed, accepted, disconnect, other = events
    assert invalid.timestamp == "2024-12-31T23:59:58.000Z"
    assert (invalid.host, invalid.src_ip, invalid.user) == ("bastion", "203.0.113.5", "admin")
    assert failed.user == "admin"
    assert accepted.timestamp == "2025-01-01T00:00:05.000Z"  # Dec -> Jan rolls the year
    assert (accepted.src_ip, accepted.user) == ("2001:db8::10", "alice")
    assert disconnect.src_ip == "198.51.100.7"
    assert all(e.dst_ip is None for e in events)  # sshd logs have no destination IP
    assert other.raw == "Jan  1 00:00:10 bastion sshd[103]: Server listening on 0.0.0.0 port 22."


# 8
@pytest.mark.parametrize("message, expected", [
    ("Failed password for root from 203.0.113.1 port 22 ssh2", "auth_fail"),
    ("Failed password for invalid user bob from 203.0.113.1 port 22 ssh2", "auth_fail"),
    ("message repeated 5 times: [ Failed password for root from 203.0.113.1 port 22 ssh2]", "auth_fail"),
    ("Accepted password for fztu from 203.0.113.1 port 49116 ssh2", "auth_success"),
    ("Accepted publickey for alice from 203.0.113.1 port 22 ssh2: RSA SHA256:x", "auth_success"),
    ("Invalid user webmaster from 203.0.113.1", "invalid_user"),
    ("Received disconnect from 203.0.113.1: 11: Bye Bye [preauth]", "preauth_disconnect"),
    ("Connection closed by 203.0.113.1 [preauth]", "preauth_disconnect"),
    ("Disconnecting: Too many authentication failures for root [preauth]", "preauth_disconnect"),
    ("input_userauth_request: invalid user bob [preauth]", "other"),  # [preauth] but no disconnect
    ("fatal: Write failed: Connection reset by peer [preauth]", "other"),
    ("pam_unix(sshd:auth): check pass; user unknown", "other"),
])
def test_event_type_classification(message, expected):
    assert classify_message(message) == expected


# 9
def test_rfc3164_with_priority_and_padded_day(write_file):
    path = write_file("<38>Dec  1 09:05:03 host-a sshd[7]: Invalid user  from 203.0.113.8\n")
    (event,) = parse_syslog(path, year=2023)
    assert event.timestamp == "2023-12-01T09:05:03.000Z"
    assert event.host == "host-a"
    assert event.event_type == "invalid_user"
    assert event.user is None  # empty user name becomes None, not ""
    assert event.src_ip == "203.0.113.8"


# 10
def test_rfc5424_lines(write_file):
    path = write_file(
        "<38>1 2024-12-10T06:55:46.123Z LabSZ sshd 24200 - - Failed password for root from 203.0.113.1 port 22 ssh2\n"
        '<38>1 2024-12-10T08:00:00+02:00 LabSZ sshd 24201 ID47 [meta seq="1"][x a="\\]"] Invalid user eve from 203.0.113.2\n'
        "<38>1 2024-12-10T06:00:00Z LabSZ sshd - - -\n"
    )
    first, second, third = parse_syslog(path, year=1999)  # year is ignored: RFC 5424 has its own
    assert first.timestamp == "2024-12-10T06:55:46.123Z"
    assert (first.event_type, first.user, first.src_ip) == ("auth_fail", "root", "203.0.113.1")
    assert second.timestamp == "2024-12-10T06:00:00.000Z"  # +02:00 converted to UTC
    assert (second.event_type, second.user) == ("invalid_user", "eve")
    assert third.event_type == "other"  # a header with no message is still a valid entry


# 11
def test_malformed_lines_kept_as_unparsed(write_file):
    bad_lines = [
        "complete garbage",
        "Foo 10 06:55:46 host sshd[1]: bad month",
        "Dec 10 25:61:00 host sshd[1]: bad time",
        "Feb 30 10:00:00 host sshd[1]: bad day",
        "<38>1 not-a-date host sshd - - - msg",
        "Dec 10",
    ]
    good = "Dec 10 06:55:46 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2"
    path = write_file("\n".join(bad_lines + [good]) + "\n")

    events = parse_syslog(path, year=2024)
    assert len(events) == 7  # nothing is dropped
    for line_no, (event, text) in enumerate(zip(events, bad_lines), start=1):
        assert event.event_type == "unparsed"
        assert event.line_no == line_no
        assert event.raw == text
        assert event.timestamp is None
    assert events[-1].event_type == "auth_fail"
    assert events[-1].line_no == 7


# 12
def test_continuation_and_blank_lines_keep_physical_line_numbers(write_file):
    path = write_file(
        "\n"
        "Dec 10 06:55:46 host app[1]: Traceback (most recent call last):\n"
        "  File \"x.py\", line 1\n"
        "\tValueError: boom\n"
        "\n"
        "Dec 10 06:55:47 host sshd[2]: Failed password for root from 203.0.113.1 port 22 ssh2\n"
    )
    first, second = parse_syslog(path, year=2024)
    assert first.line_no == 2  # where the entry starts
    assert first.raw.count("\n") == 2  # both continuation lines are attached
    assert second.line_no == 6


# 13
def test_year_rolls_over_from_december_to_january(write_file):
    path = write_file(
        "Dec 31 23:59:59 h sshd[1]: a\n"
        "garbage line between\n"
        "Jan  1 00:00:00 h sshd[1]: b\n"
        "Feb  1 00:00:00 h sshd[1]: c\n"
        "Jan 31 00:00:00 h sshd[1]: d\n"  # small step back (out of order): no new year
    )
    events = [e for e in parse_syslog(path, year=2024) if e.event_type != "unparsed"]
    assert [e.timestamp[:10] for e in events] == ["2024-12-31", "2025-01-01", "2025-02-01", "2025-01-31"]


# 14
def test_naive_times_use_default_tz(write_file):
    path = write_file(
        "Jan 15 12:00:00 h sshd[1]: winter\n"
        "Jul 15 12:00:00 h sshd[1]: summer\n"
        "2024-07-15T12:00:00Z h sshd[1]: has its own zone\n"
    )
    assert [e.timestamp for e in parse_syslog(path, year=2024)] == [
        "2024-01-15T12:00:00.000Z", "2024-07-15T12:00:00.000Z", "2024-07-15T12:00:00.000Z",
    ]
    assert [e.timestamp for e in parse_syslog(path, year=2024, default_tz="America/New_York")] == [
        "2024-01-15T17:00:00.000Z",  # EST = UTC-5
        "2024-07-15T16:00:00.000Z",  # EDT = UTC-4
        "2024-07-15T12:00:00.000Z",  # explicit Z wins over default_tz
    ]
    with pytest.raises(ValueError, match="time zone"):
        parse_syslog(path, year=2024, default_tz="Mars/Olympus_Mons")


# 15
def test_crlf_bom_and_invalid_utf8(write_file):
    path = write_file(
        b"\xef\xbb\xbfDec 10 06:55:46 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2\r\n"
        b"Dec 10 06:55:47 h sshd[1]: Invalid user \xff\xfe from 203.0.113.2\r\n"
    )
    first, second = parse_syslog(path, year=2024)
    assert first.timestamp == "2024-12-10T06:55:46.000Z"  # BOM did not break the first line
    assert not first.raw.endswith("\r")
    assert second.event_type == "invalid_user"
    assert "\ufffd" in second.raw  # bad bytes kept visibly, not crashed on
    assert second.line_no == 2


# 16
def test_empty_and_missing_files(write_file, tmp_path):
    assert parse_syslog(write_file(""), year=2024) == []
    assert parse_syslog(write_file("\n\n  \n", "blank.log"), year=2024) == []
    with pytest.raises(FileNotFoundError):
        parse_syslog(tmp_path / "nope.log", year=2024)
