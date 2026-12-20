"""Edge cases from the qa-reviewer's review of steps 0-1."""

from __future__ import annotations

import csv
import importlib.util
import io
import logging
import sqlite3
import tarfile
from pathlib import Path

import pytest

from soc.db import connect, init_db
from soc.ingest import csv_reader, events as events_module, load_events, parse_csv, parse_syslog

ROOT = Path(__file__).resolve().parent.parent
GOOD = "Dec 10 06:55:46 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2"


# ---------- must-fix 1: extreme years ----------

def test_out_of_range_timestamps_become_unparsed(write_file):
    path = write_file(
        "0001-01-01T00:00:00+01:00 h sshd[1]: too early\n"
        "<38>1 9999-12-31T23:59:59-01:00 h sshd 1 - - too late\n"
        f"{GOOD}\n"
    )
    events = parse_syslog(path, year=2024)
    assert [e.event_type for e in events] == ["unparsed", "unparsed", "auth_fail"]

    csv_path = write_file("timestamp,raw\n0001-01-01T00:00:00+01:00,x\n2024-01-01T00:00:00Z,y\n", "years.csv")
    assert [e.event_type for e in parse_csv(csv_path)] == ["unparsed", "other"]


# ---------- must-fix 2: huge and broken CSV fields ----------

def test_csv_field_over_128kb_is_read(write_file):
    big = "A" * 200_000
    path = write_file(f"timestamp,raw\n2024-01-01T00:00:00Z,{big}\n", "big.csv")
    (event,) = parse_csv(path)
    assert event.raw == big
    assert csv.field_size_limit() == 131072  # global setting restored afterwards


def test_csv_unreadable_row_is_unparsed_and_parsing_continues(write_file, monkeypatch):
    monkeypatch.setattr(csv_reader, "MAX_FIELD_SIZE", 1000)
    path = write_file(f"timestamp,raw\n2024-01-01T00:00:00Z,{'B' * 2000}\n2024-01-01T00:00:01Z,ok\n", "err.csv")
    first, second = parse_csv(path)
    assert (first.event_type, first.line_no) == ("unparsed", 2)
    assert first.raw.endswith("B" * 100)
    assert (second.event_type, second.raw, second.line_no) == ("other", "ok", 3)


def test_csv_unclosed_quote_is_unparsed_not_other(write_file):
    path = write_file('timestamp,raw\n2024-01-01T00:00:00Z,"never closed\n2024-01-01T00:00:01Z,next\n', "q.csv")
    (event,) = parse_csv(path)
    assert event.event_type == "unparsed"
    assert "next" in event.raw  # the swallowed text is kept, not lost


# ---------- must-fix 3: rotated files ----------

def test_rewritten_file_with_same_name_keeps_new_lines(conn, write_file, caplog):
    path = write_file(GOOD + "\n", "auth.log")
    assert load_events(conn, parse_syslog(path, year=2024)) == 1

    with caplog.at_level(logging.WARNING):
        assert load_events(conn, parse_syslog(path, year=2024)) == 0
    assert "1 of 1 events were already stored" in caplog.text

    write_file("Dec 11 07:00:00 h sshd[2]: Invalid user eve from 203.0.113.9\n", "auth.log")  # rotated
    assert load_events(conn, parse_syslog(path, year=2024)) == 1
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


def test_old_database_without_raw_hash_gives_clear_error():
    conn = sqlite3.connect(":memory:")
    conn.execute(  # the step-1 schema, before raw_hash existed
        "CREATE TABLE events (id INTEGER PRIMARY KEY, timestamp TEXT, host TEXT, src_ip TEXT, dst_ip TEXT, "
        "user TEXT, event_type TEXT NOT NULL, raw TEXT NOT NULL, line_no INTEGER NOT NULL, "
        "source_file TEXT NOT NULL, UNIQUE (source_file, line_no))"
    )
    with pytest.raises(RuntimeError, match="older version"):
        init_db(conn)


# ---------- source_file without personal paths ----------

def test_source_file_has_no_absolute_path(write_file, tmp_path, monkeypatch):
    (event,) = parse_syslog(write_file(GOOD + "\n", "auth.log"), year=2024)
    assert event.source_file == "auth.log"

    monkeypatch.setattr(events_module, "DATA_DIR", tmp_path)
    (tmp_path / "samples").mkdir()
    inside = tmp_path / "samples" / "auth.log"
    inside.write_text(GOOD + "\n", encoding="utf-8")
    (event,) = parse_syslog(inside, year=2024)
    assert event.source_file == "samples/auth.log"


# ---------- time zones and sorting ----------

@pytest.mark.parametrize("stamp, expected", [
    ("2024-12-10T12:00:00+05:30", "2024-12-10T06:30:00.000Z"),
    ("2024-12-10T12:00:00-08:00", "2024-12-10T20:00:00.000Z"),
    ("2024-12-31T20:00:00-08:00", "2025-01-01T04:00:00.000Z"),  # crosses into the next year
])
def test_offsets_convert_to_utc(write_file, stamp, expected):
    (event,) = parse_syslog(write_file(f"{stamp} h sshd[1]: x\n"), year=2024)
    assert event.timestamp == expected
    (row,) = parse_csv(write_file(f"timestamp,raw\n{stamp},x\n", "o.csv"))
    assert row.timestamp == expected


def test_dst_ambiguous_and_missing_times_are_deterministic(write_file):
    path = write_file(
        "Mar 10 02:30:00 h sshd[1]: never happens (clocks go forward)\n"
        "Nov  3 01:30:00 h sshd[1]: happens twice (clocks go back)\n"
    )
    gap, ambiguous = parse_syslog(path, year=2024, default_tz="America/New_York")
    assert gap.timestamp == "2024-03-10T07:30:00.000Z"        # read with the old offset (EST, UTC-5)
    assert ambiguous.timestamp == "2024-11-03T05:30:00.000Z"  # the first 01:30 (EDT, UTC-4)


def test_text_sort_matches_time_order(write_file):
    path = write_file(
        "2024-12-10T10:00:00.5+00:00 h s: a\n"
        "2024-12-10T10:00:00+00:00 h s: b\n"
        "2024-12-10T15:00:00+05:30 h s: c\n"   # 09:30 UTC
        "2024-12-10T02:00:00-08:00 h s: d\n"   # 10:00 UTC
        "0999-01-01T00:00:00Z h s: e\n"         # 3-digit year still sorts first
    )
    stamps = [e.timestamp for e in parse_syslog(path, year=2024)]
    assert sorted(stamps) == [
        "0999-01-01T00:00:00.000Z", "2024-12-10T09:30:00.000Z", "2024-12-10T10:00:00.000Z",
        "2024-12-10T10:00:00.000Z", "2024-12-10T10:00:00.500Z",
    ]


# ---------- raw text, long lines, CSV headers ----------

def test_raw_round_trips_exactly_through_sqlite(conn, write_file):
    line = "Dec 10 06:55:46 h sshd[1]: Invalid user  ünï\tcode  from 203.0.113.1   "
    csv_raw = "  padded raw  "
    load_events(conn, parse_syslog(write_file(line + "\n"), year=2024))
    load_events(conn, parse_csv(write_file(f'timestamp,raw\n2024-01-01T00:00:00Z,"{csv_raw}"\n', "r.csv")))
    stored = [r[0] for r in conn.execute("SELECT raw FROM events ORDER BY source_file DESC")]
    assert stored == [line, csv_raw]


def test_very_long_syslog_line(write_file):
    long_msg = "x" * 1_000_000
    (event,) = parse_syslog(write_file(f"Dec 10 06:55:46 h sshd[1]: {long_msg}\n"), year=2024)
    assert event.event_type == "other"
    assert len(event.raw) > 1_000_000


def test_csv_header_reordered_extra_and_upper_case_with_bom(write_file):
    path = write_file(
        "\ufeffUSER, Extra ,Source_IP,TIMESTAMP\r\nnone,ignored,203.0.113.7,2024-01-01T00:00:00Z\r\n", "h.csv"
    )
    (event,) = parse_csv(path)
    assert (event.user, event.src_ip, event.timestamp) == ("none", "203.0.113.7", "2024-01-01T00:00:00.000Z")


def test_blank_csv_rows_are_counted(write_file, caplog):
    path = write_file("timestamp,raw\n,\n2024-01-01T00:00:00Z,x\n\n", "b.csv")
    with caplog.at_level(logging.INFO):
        assert len(parse_csv(path)) == 1
    assert "2 blank rows skipped" in caplog.text


def test_blank_line_ends_a_syslog_entry(write_file):
    path = write_file(f"{GOOD}\n\n  indented after blank\n")
    first, second = parse_syslog(path, year=2024)
    assert first.raw == GOOD
    assert (second.event_type, second.line_no) == ("unparsed", 3)


# ---------- safe tar extraction ----------

def _load_download_script():
    spec = importlib.util.spec_from_file_location("download_data", ROOT / "scripts" / "download_data.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_tar(path: Path, member: tarfile.TarInfo, data: bytes = b"") -> Path:
    with tarfile.open(path, "w:gz") as tar:
        tar.addfile(member, io.BytesIO(data) if data else None)
    return path


def test_safe_extract_refuses_path_escape_and_symlinks(tmp_path):
    download = _load_download_script()
    out = tmp_path / "out"

    escape = tarfile.TarInfo("../evil.txt")
    escape.size = 4
    with pytest.raises(ValueError, match="Unsafe path"):
        download.safe_extract(_make_tar(tmp_path / "a.tar.gz", escape, b"evil"), out)

    link = tarfile.TarInfo("link")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    with pytest.raises(ValueError, match="non-regular"):
        download.safe_extract(_make_tar(tmp_path / "b.tar.gz", link), out)
    assert not (tmp_path / "evil.txt").exists()

    good = tarfile.TarInfo("SSH.log")
    good.size = 3
    download.safe_extract(_make_tar(tmp_path / "c.tar.gz", good, b"log"), out)
    assert (out / "SSH.log").read_bytes() == b"log"


def test_connect_creates_both_tables(tmp_path):
    conn = connect(tmp_path / "x.db")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"events", "alerts"} <= tables
