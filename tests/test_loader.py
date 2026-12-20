"""SQLite loading tests (cases 17-21)."""

from __future__ import annotations

import sqlite3
import time

import pytest

from soc.ingest import load_events, parse_csv, parse_syslog
from tests.conftest import make_event


# 17
def test_load_stores_nulls_not_nan(conn, write_file):
    path = write_file("timestamp,src_ip,dst_ip,user,host,raw\n"
                      "2024-01-01T00:00:00Z,nan,,NaN,null,hello\n", "nulls.csv")
    assert load_events(conn, parse_csv(path)) == 1

    row = conn.execute("SELECT src_ip, dst_ip, user, host FROM events").fetchone()
    assert tuple(row) == (None, None, None, None)
    nan_rows = conn.execute(
        "SELECT COUNT(*) FROM events WHERE ? IN (LOWER(src_ip), LOWER(dst_ip), LOWER(user), LOWER(host))",
        ("nan",),
    ).fetchone()[0]
    assert nan_rows == 0


# 18
def test_loading_twice_does_not_duplicate(conn, write_file):
    path = write_file("Dec 10 06:55:46 h sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2\n"
                      "Dec 10 06:55:47 h sshd[1]: Invalid user bob from 203.0.113.2\n")
    events = parse_syslog(path, year=2024)
    assert load_events(conn, events) == 2
    assert load_events(conn, events) == 0
    assert load_events(conn, parse_syslog(path, year=2024)) == 0
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2


# 19
def test_sql_injection_text_is_stored_verbatim(conn):
    nasty = "x'); DROP TABLE events; --"
    load_events(conn, [make_event(user=nasty, raw=nasty, source_file=nasty)])

    row = conn.execute("SELECT user, raw, source_file FROM events").fetchone()
    assert tuple(row) == (nasty, nasty, nasty)
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    assert "events" in tables


# 20
def test_bad_event_rolls_back_whole_load(conn):
    # Caught before writing: unknown event_type.
    with pytest.raises(ValueError):
        load_events(conn, [make_event(1), make_event(2, event_type="bogus")])
    # Caught by SQLite mid-insert: raw is NOT NULL. Row 1 was already inserted, then undone.
    with pytest.raises(sqlite3.IntegrityError):
        load_events(conn, [make_event(1), make_event(2, raw=None)])
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0


# 21
@pytest.mark.slow
def test_100k_lines_parse_and_load(conn, tmp_path):
    path = tmp_path / "big.log"
    templates = [
        "Dec 10 {t} LabSZ sshd[{n}]: Failed password for root from 203.0.113.{ip} port {n} ssh2",
        "Dec 10 {t} LabSZ sshd[{n}]: Invalid user u{n} from 198.51.100.{ip}",
        "Dec 10 {t} LabSZ sshd[{n}]: Received disconnect from 198.51.100.{ip}: 11: Bye Bye [preauth]",
        "Dec 10 {t} LabSZ sshd[{n}]: pam_unix(sshd:session): session closed for user root",
    ]
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for n in range(100_000):
            t = f"{n // 3600 % 24:02d}:{n // 60 % 60:02d}:{n % 60:02d}"
            fh.write(templates[n % 4].format(t=t, n=n, ip=n % 250) + "\n")

    start = time.perf_counter()
    events = parse_syslog(path, year=2024)
    added = load_events(conn, events)
    elapsed = time.perf_counter() - start

    assert len(events) == added == 100_000
    assert events[-1].line_no == 100_000
    counts = dict(conn.execute("SELECT event_type, COUNT(*) FROM events GROUP BY event_type").fetchall())
    assert counts == {"auth_fail": 25_000, "invalid_user": 25_000, "preauth_disconnect": 25_000, "other": 25_000}
    assert elapsed < 60, f"100k lines took {elapsed:.1f}s"
