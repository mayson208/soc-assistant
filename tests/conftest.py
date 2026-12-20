"""Shared test helpers. Tests never touch the network or a real AI API."""

from __future__ import annotations

from pathlib import Path

import pytest

from soc.db import connect
from soc.ingest import Event

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def conn():
    """A fresh in-memory database with the events table."""
    connection = connect(":memory:")
    yield connection
    connection.close()


@pytest.fixture
def write_file(tmp_path):
    """Write text (or bytes) to a temp file and return its path."""

    def _write(content: str | bytes, name: str = "test.log") -> Path:
        path = tmp_path / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8", newline="")
        return path

    return _write


def make_event(line_no: int = 1, **overrides) -> Event:
    """Build a valid Event; override any field with keyword arguments."""
    fields = dict(
        timestamp="2024-12-10T06:55:46.000Z", src_ip="203.0.113.5", dst_ip=None,
        user="root", event_type="auth_fail", raw=f"line {line_no}",
        line_no=line_no, source_file="test.log", host="bastion",
    )
    fields.update(overrides)
    return Event(**fields)
