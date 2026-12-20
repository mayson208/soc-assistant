"""CSV parsing tests (cases 1-6)."""

from __future__ import annotations

import pytest

from soc.ingest import parse_csv
from tests.conftest import FIXTURES


# 1
def test_csv_maps_columns_and_converts_to_utc():
    events = parse_csv(FIXTURES / "events.csv")
    assert len(events) == 2

    first, second = events
    assert first.timestamp == "2024-03-01T10:00:00.000Z"
    assert (first.host, first.src_ip, first.dst_ip, first.user) == ("web01", "203.0.113.9", "10.0.0.5", "bob")
    assert first.event_type == "auth_fail"
    assert first.line_no == 2  # line 1 is the header
    assert first.source_file == "events.csv"  # file name only, no absolute path

    # +02:00 offset is converted to UTC; empty event_type is worked out from the text.
    assert second.timestamp == "2024-03-01T10:30:00.000Z"
    assert second.event_type == "auth_success"
    assert second.dst_ip is None
    assert second.line_no == 3


# 2
def test_csv_missing_values_become_none(write_file):
    path = write_file("timestamp,src_ip,dst_ip,user,host,raw\n"
                      "2024-01-01T00:00:00Z,nan,NaN,,null,something happened\n", "missing.csv")
    (event,) = parse_csv(path)
    assert event.src_ip is None
    assert event.dst_ip is None
    assert event.user is None
    assert event.host is None
    assert event.event_type == "other"


# 3
def test_csv_multiline_quoted_field_uses_start_line(write_file):
    path = write_file(
        "timestamp,user,raw\n"
        '2024-01-01T00:00:00Z,bob,"first line, with comma\nsecond line"\n'
        "2024-01-01T00:00:01Z,carol,next row\n",
        "multi.csv",
    )
    first, second = parse_csv(path)
    assert first.line_no == 2
    assert first.raw == "first line, with comma\nsecond line"
    assert second.line_no == 4  # the quoted field used lines 2 and 3


# 4
def test_csv_bad_timestamp_and_wrong_field_count_are_unparsed(write_file):
    path = write_file(
        "timestamp,user,raw\n"
        "not-a-date,bob,hello\n"
        ",carol,no time\n"
        "2024-01-01T00:00:00Z,dave\n"           # too few fields
        "2024-01-01T00:00:00Z,erin,ok\n",
        "bad.csv",
    )
    events = parse_csv(path)
    assert [e.event_type for e in events] == ["unparsed", "unparsed", "unparsed", "other"]
    assert [e.line_no for e in events] == [2, 3, 4, 5]
    assert events[0].timestamp is None
    assert events[2].raw == "2024-01-01T00:00:00Z,dave"  # original text is kept


# 5
def test_csv_empty_and_header_only_return_no_events(write_file):
    assert parse_csv(write_file("", "empty.csv")) == []
    assert parse_csv(write_file("timestamp,user\n", "header.csv")) == []
    assert parse_csv(write_file("timestamp,user\n\n\n", "blank_rows.csv")) == []


# 6
def test_csv_bad_input_raises(write_file, tmp_path):
    with pytest.raises(ValueError, match="timestamp"):
        parse_csv(write_file("name,age\nbob,3\n", "no_ts.csv"))
    with pytest.raises(FileNotFoundError):
        parse_csv(tmp_path / "does_not_exist.csv")
