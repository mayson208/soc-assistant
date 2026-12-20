"""Parse CSV log exports into Event objects.

The CSV needs a header row with at least a ``timestamp`` column. Other
recognised columns: host, src_ip, dst_ip, user, event_type, raw, message
(plus a few common aliases, see COLUMN_ALIASES). Unknown columns are ignored.

Rules:
  - line_no is the physical line where the row starts (a quoted field may span lines).
  - Empty cells and markers like "nan" or "null" become None (SQL NULL).
  - Invalid IP addresses become None.
  - A row with a missing/bad timestamp, the wrong number of fields, or broken
    CSV quoting is kept with event_type "unparsed".
  - The raw column is stored exactly as written (not stripped).
"""

from __future__ import annotations

import csv
import logging
from pathlib import Path

from soc.ingest.classify import classify_message, extract_ip, extract_repeat_count, extract_user
from soc.ingest.events import (
    EVENT_TYPES, Event, clean_ip, clean_value, get_tz, parse_iso_timestamp, source_name, unparsed_event,
)

log = logging.getLogger(__name__)

# Largest single CSV field we accept (Python's default is only 128 KB).
MAX_FIELD_SIZE = 64 * 1024 * 1024

# Header name (lower-case) -> our column name.
COLUMN_ALIASES = {
    "timestamp": "timestamp", "time": "timestamp", "datetime": "timestamp",
    "host": "host", "hostname": "host",
    "src_ip": "src_ip", "source_ip": "src_ip", "src": "src_ip",
    "dst_ip": "dst_ip", "dest_ip": "dst_ip", "destination_ip": "dst_ip", "dst": "dst_ip",
    "user": "user", "username": "user",
    "event_type": "event_type",
    "raw": "raw",
    "message": "message", "msg": "message",
    "repeat_count": "repeat_count", "count": "repeat_count",
    "pid": "pid",
}


class _LineRecorder:
    """Wrap a file so we can see the exact text of each CSV row."""

    def __init__(self, fh) -> None:
        self.fh = fh
        self.lines: list[str] = []

    def __iter__(self):
        return self

    def __next__(self) -> str:
        line = next(self.fh)
        self.lines.append(line)
        return line

    def take(self) -> str:
        """Return the text read since the last call, without the final newline."""
        text = "".join(self.lines).rstrip("\r\n")
        self.lines.clear()
        return text


def parse_csv(path: str | Path, default_tz: str = "UTC") -> list[Event]:
    """Read a CSV log file and return one Event per data row.

    Raises FileNotFoundError if the file is missing and ValueError if the
    header has no timestamp column.
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"No such CSV file: {path}")
    tz = get_tz(default_tz)
    source = source_name(path)

    old_limit = csv.field_size_limit(MAX_FIELD_SIZE)
    try:
        events, blank = _read_rows(path, source, tz)
    finally:
        csv.field_size_limit(old_limit)  # don't change the setting for other code

    unparsed = sum(1 for e in events if e.event_type == "unparsed")
    log.info("%s: %d rows, %d unparsed, %d blank rows skipped", path.name, len(events), unparsed, blank)
    return events


def _read_rows(path: Path, source: str, tz) -> tuple[list[Event], int]:
    """Parse every data row. Returns (events, number of blank rows skipped)."""
    events: list[Event] = []
    blank = 0
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        recorder = _LineRecorder(fh)
        # strict=True turns broken quoting into an error we can mark as unparsed.
        reader = csv.reader(recorder, strict=True)
        try:
            header = next(reader, None)
        except csv.Error as exc:
            raise ValueError(f"Cannot read CSV header: {exc}") from exc
        recorder.take()
        if header is None:
            return [], 0  # empty file
        columns = _map_header(header)

        last_line = reader.line_num
        while True:
            try:
                row = next(reader)
                error = None
            except StopIteration:
                break
            except csv.Error as exc:
                row, error = None, exc
            start_line = last_line + 1
            last_line = reader.line_num
            text = recorder.take()

            if error is not None:
                log.warning("%s line %d: unreadable CSV row (%s)", path.name, start_line, error)
                events.append(unparsed_event(text, start_line, source))
            elif not any(cell.strip() for cell in row):
                blank += 1
            else:
                events.append(_row_to_event(row, columns, text, start_line, source, tz))
    return events, blank


def _map_header(header: list[str]) -> list[str | None]:
    """Turn header names into our column names (None for unknown columns)."""
    columns = [COLUMN_ALIASES.get(name.strip().lower()) for name in header]
    if "timestamp" not in columns:
        raise ValueError(f"CSV header has no timestamp column: {header}")
    return columns


def _row_to_event(row: list[str], columns: list[str | None], text: str,
                  line_no: int, source: str, tz) -> Event:
    """Build an Event from one CSV row."""
    values: dict[str, str | None] = {}
    raw_cell: str | None = None
    for name, cell in zip(columns, row):
        if name and name not in values:
            values[name] = clean_value(cell)
            if name == "raw":
                raw_cell = cell

    # Keep the raw column exactly as written; fall back to the whole CSV row.
    raw = raw_cell if raw_cell and raw_cell.strip() else text
    message = values.get("message") or values.get("raw") or ""
    ts_text = values.get("timestamp")
    timestamp = parse_iso_timestamp(ts_text, tz) if ts_text else None

    event_type = values.get("event_type")
    if event_type not in EVENT_TYPES:
        event_type = classify_message(message)
    if timestamp is None or len(row) != len(columns):
        event_type = "unparsed"

    return Event(
        timestamp=timestamp,
        src_ip=clean_ip(values.get("src_ip")) or extract_ip(message),
        dst_ip=clean_ip(values.get("dst_ip")),
        user=values.get("user") or extract_user(message),
        event_type=event_type,
        raw=raw,
        line_no=line_no,
        source_file=source,
        host=values.get("host"),
        repeat_count=_repeat_count(values.get("repeat_count"), message),
        pid=int(values["pid"]) if (values.get("pid") or "").isdigit() else None,
    )


def _repeat_count(cell: str | None, message: str) -> int:
    """The repeat_count column if it holds a whole number >= 1, else read it from the message."""
    if cell is not None and cell.isdigit() and int(cell) >= 1:
        return int(cell)
    return extract_repeat_count(message)
