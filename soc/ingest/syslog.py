"""Parse syslog files (OpenSSH style) into Event objects.

Supported line formats:
  RFC 3164: "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for ..."
            (optionally starting with a priority like "<38>")
  RFC 5424: "<38>1 2024-12-10T06:55:46.123Z LabSZ sshd 24200 - - Failed password ..."
  ISO:      "2024-12-10T06:55:46+00:00 LabSZ sshd[24200]: Failed password ..."

Rules:
  - line_no is the physical line where an entry starts (1-based).
  - A line starting with a space or tab continues the previous entry.
  - Blank lines are skipped (and counted in the log message).
  - Lines that cannot be read become event_type "unparsed"; nothing is dropped.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, tzinfo
from pathlib import Path

from soc.ingest.classify import classify_message, extract_ip, extract_user
from soc.ingest.events import Event, get_tz, parse_iso_timestamp, to_utc_iso

log = logging.getLogger(__name__)

MONTHS = {name: i for i, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1
)}

# "<PRI>" is optional. Day may be space-padded ("Dec  1").
RFC3164_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<mon>[A-Z][a-z]{2}) +(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<msg>.*)$"
)

# <PRI>VERSION TIMESTAMP HOST APP PROCID MSGID STRUCTURED-DATA [MSG]
RFC5424_RE = re.compile(
    r"^<\d{1,3}>\d{1,2} (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<procid>\S+) (?P<msgid>\S+) "
    r"(?P<sd>-|(?:\[(?:[^\]\\]|\\.)*\])+)(?: (?P<msg>.*))?$"
)

# Modern rsyslog default: ISO timestamp, host, then the message.
ISO_RE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+) (?P<host>\S+) (?P<msg>.*)$")

# If the month jumps backwards by this much (e.g. Dec -> Jan), a new year started.
_ROLLOVER_GAP = 6


class _YearTracker:
    """Work out the year for RFC 3164 lines, which have none.

    Starts at the configured year and adds one when the month jumps far
    backwards (December -> January).
    """

    def __init__(self, year: int) -> None:
        self.year = year
        self.last_month: int | None = None

    def year_for(self, month: int) -> int:
        """Return the year a line in ``month`` belongs to (does not change state)."""
        if self.last_month is not None and self.last_month - month >= _ROLLOVER_GAP:
            return self.year + 1
        return self.year

    def remember(self, month: int) -> None:
        """Record a successfully parsed line so the next one can detect a rollover."""
        self.year = self.year_for(month)
        self.last_month = month


def parse_syslog(path: str | Path, year: int, default_tz: str = "UTC") -> list[Event]:
    """Read a syslog file and return one Event per log entry.

    Args:
        path: the log file to read.
        year: the year of the first RFC 3164 line (those lines have no year).
        default_tz: time zone for timestamps that have none (default UTC).
    """
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"No such log file: {path}")
    tz = get_tz(default_tz)
    source = _source_name(path)
    years = _YearTracker(year)

    events: list[Event] = []
    blank = 0
    for line_no, raw in _read_entries(path):
        if raw is None:
            blank += 1
            continue
        events.append(_parse_entry(raw, line_no, source, years, tz))

    unparsed = sum(1 for e in events if e.event_type == "unparsed")
    log.info("%s: %d entries, %d unparsed, %d blank lines skipped", path.name, len(events), unparsed, blank)
    return events


def _source_name(path: Path) -> str:
    """The value stored in source_file: the absolute path with forward slashes."""
    return path.resolve().as_posix()


def _read_entries(path: Path):
    """Yield (start_line_no, entry_text) for each entry in the file.

    Continuation lines (starting with whitespace) are joined to the entry
    before them with a newline. Blank lines yield (line_no, None).
    """
    current_no: int | None = None
    current_lines: list[str] = []

    # utf-8-sig drops a byte-order mark; errors="replace" keeps bad bytes visible as '?'.
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as fh:
        for line_no, line in enumerate(fh, start=1):
            line = line.rstrip("\r\n")
            if not line.strip():
                yield line_no, None
                continue
            if line[0] in " \t" and current_lines:
                current_lines.append(line)
                continue
            if current_lines:
                yield current_no, "\n".join(current_lines)
            current_no, current_lines = line_no, [line]
    if current_lines:
        yield current_no, "\n".join(current_lines)


def _parse_entry(raw: str, line_no: int, source: str, years: _YearTracker, tz: tzinfo) -> Event:
    """Turn one entry's text into an Event (event_type 'unparsed' if unreadable)."""
    first_line, _, rest = raw.partition("\n")
    parsed = _parse_header(first_line, years, tz)
    if parsed is None:
        return _unparsed(raw, line_no, source)

    timestamp, host, msg = parsed
    if rest:
        msg = msg + "\n" + rest
    return Event(
        timestamp=timestamp,
        src_ip=extract_ip(msg),
        dst_ip=None,  # sshd logs do not record the destination address
        user=extract_user(msg),
        event_type=classify_message(msg),
        raw=raw,
        line_no=line_no,
        source_file=source,
        host=host,
    )


def _parse_header(line: str, years: _YearTracker, tz: tzinfo) -> tuple[str, str, str] | None:
    """Return (utc_timestamp, host, message) for a line, or None if unreadable."""
    match = RFC5424_RE.match(line)
    if match:
        ts = parse_iso_timestamp(match["ts"], tz)
        return (ts, match["host"], match["msg"] or "") if ts else None

    match = ISO_RE.match(line)
    if match:
        ts = parse_iso_timestamp(match["ts"], tz)
        return (ts, match["host"], match["msg"]) if ts else None

    match = RFC3164_RE.match(line)
    if match:
        ts = _rfc3164_timestamp(match["mon"], match["day"], match["time"], years, tz)
        return (ts, match["host"], match["msg"]) if ts else None

    return None


def _rfc3164_timestamp(mon: str, day: str, time: str, years: _YearTracker, tz: tzinfo) -> str | None:
    """Build a UTC ISO timestamp from 'Dec', '10', '06:55:46'. None if invalid."""
    month = MONTHS.get(mon)
    if month is None:
        return None
    hour, minute, second = (int(part) for part in time.split(":"))
    try:
        dt = datetime(years.year_for(month), month, int(day), hour, minute, second)
    except ValueError:
        return None  # e.g. "Feb 30" or "25:61:00"
    years.remember(month)  # only valid lines move the year forward
    return to_utc_iso(dt, tz)


def _unparsed(raw: str, line_no: int, source: str) -> Event:
    """An Event for a line we could not read. The raw text is kept."""
    return Event(
        timestamp=None, src_ip=None, dst_ip=None, user=None,
        event_type="unparsed", raw=raw, line_no=line_no, source_file=source, host=None,
    )
