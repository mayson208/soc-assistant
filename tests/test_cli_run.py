"""Tests for the one-command pipeline: python -m soc run <log>."""

from __future__ import annotations

import sqlite3

import pytest

from soc.__main__ import main
from tests.conftest import FIXTURES


def run(argv, capsys):
    """Run the CLI and return (exit code, printed text)."""
    code = main(argv)
    return code, capsys.readouterr().out


def test_run_does_ingest_detect_and_correlate(tmp_path, capsys):
    db = tmp_path / "soc.db"
    code, out = run(["run", str(FIXTURES / "attack_scenario.log"), "--year", "2024", "--db", str(db)], capsys)

    assert code == 0
    assert db.is_file()
    conn = sqlite3.connect(db)
    try:
        events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    finally:
        conn.close()
    assert events > 0 and alerts > 0 and incidents > 0
    assert "Pipeline finished" in out
    assert f"Alerts: {alerts}" in out
    assert f"Incidents: {incidents}" in out
    assert "ssh_brute_force" in out


def test_run_prints_event_counts_and_next_steps(tmp_path, capsys):
    db = tmp_path / "soc.db"
    _, out = run(["run", str(FIXTURES / "sshd_sample.log"), "--year", "2024", "--db", str(db)], capsys)

    assert "Events:" in out
    assert "auth_fail" in out
    assert "python -m soc.llm" in out and "python -m soc.ui" in out


def test_run_twice_adds_no_duplicates(tmp_path, capsys):
    db = tmp_path / "soc.db"
    run(["run", str(FIXTURES / "attack_scenario.log"), "--year", "2024", "--db", str(db)], capsys)
    _, out = run(["run", str(FIXTURES / "attack_scenario.log"), "--year", "2024", "--db", str(db)], capsys)

    assert "0 new rows" in out


def test_run_quiet_skips_progress_lines(tmp_path, capsys):
    db = tmp_path / "soc.db"
    _, out = run(["run", str(FIXTURES / "sshd_sample.log"), "--year", "2024", "--db", str(db), "--quiet"], capsys)

    assert "[1/3]" not in out
    assert "Pipeline finished" in out


def test_run_on_csv(tmp_path, capsys):
    db = tmp_path / "soc.db"
    code, out = run(["run", str(FIXTURES / "events.csv"), "--db", str(db)], capsys)

    assert code == 0
    assert "Pipeline finished" in out


def test_missing_file_is_an_error_not_a_traceback(tmp_path, capsys):
    code = main(["run", str(tmp_path / "nope.log"), "--db", str(tmp_path / "soc.db")])

    assert code == 1
    assert "No such log file" in capsys.readouterr().err


def test_negative_window_hours_is_rejected(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main(["run", str(FIXTURES / "sshd_sample.log"), "--db", str(tmp_path / "soc.db"),
              "--window-hours", "-1"])


def test_year_falls_back_to_the_environment(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("SOC_LOG_YEAR", "2024")
    db = tmp_path / "soc.db"
    run(["run", str(FIXTURES / "sshd_sample.log"), "--db", str(db)], capsys)

    conn = sqlite3.connect(db)
    try:
        first = conn.execute("SELECT MIN(timestamp) FROM events WHERE timestamp IS NOT NULL").fetchone()[0]
    finally:
        conn.close()
    assert first.startswith("2024-")
