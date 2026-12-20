"""The common event shape and small helpers shared by every parser."""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from datetime import datetime, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo

# The project's data folder. Files inside it are named relative to it.
DATA_DIR = Path(__file__).resolve().parents[2] / "data"

# Every event_type the ingest step can produce.
EVENT_TYPES = (
    "auth_fail",
    "auth_success",
    "invalid_user",
    "preauth_disconnect",
    "max_auth_exceeded",
    "other",
    "unparsed",
)

# Text values that mean "no value" in CSV files (compared lower-case).
# Kept short on purpose: a user really named "none" must stay "none".
MISSING_VALUES = {"", "nan", "null"}


@dataclass
class Event:
    """One log entry in the common shape stored in SQLite."""

    timestamp: str | None  # ISO 8601 UTC, or None if unknown
    src_ip: str | None
    dst_ip: str | None
    user: str | None
    event_type: str
    raw: str
    line_no: int
    source_file: str
    host: str | None = None
    # How many times sshd says this line happened ("message repeated 5 times: [...]").
    repeat_count: int = 1
    # sshd process id from "sshd[24227]:", or None. One SSH connection = one process.
    pid: int | None = None

    def to_dict(self) -> dict:
        """Return the event as a plain dict (handy for SQL and tests)."""
        return asdict(self)


def get_tz(name: str) -> tzinfo:
    """Turn a time zone name like 'UTC' or 'America/New_York' into a tzinfo.

    Raises ValueError for unknown names.
    """
    if name.upper() in ("UTC", "Z"):
        return timezone.utc
    try:
        return ZoneInfo(name)
    except Exception as exc:  # ZoneInfoNotFoundError, or a malformed key
        raise ValueError(f"Unknown time zone: {name!r}") from exc


def to_utc_iso(dt: datetime, default_tz: tzinfo = timezone.utc) -> str | None:
    """Convert a datetime to an ISO 8601 UTC string with millisecond precision.

    Naive datetimes (no time zone) are assumed to be in ``default_tz``.
    The fixed format keeps timestamps sortable as plain text.
    Returns None if the time cannot be shown in UTC (e.g. year 1 at +01:00).
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    try:
        dt = dt.astimezone(timezone.utc)
    except OverflowError:
        return None
    # isoformat always writes a 4-digit year (strftime does not on Windows).
    return dt.replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"


def parse_iso_timestamp(text: str, default_tz: tzinfo = timezone.utc) -> str | None:
    """Parse an ISO 8601 style timestamp and return it as UTC ISO text.

    Accepts '2024-12-10T06:55:46Z', '2024-12-10 06:55:46', offsets like '+02:00'.
    Returns None if the text is not a valid timestamp.
    """
    try:
        dt = datetime.fromisoformat(text.strip())
    except ValueError:
        return None
    return to_utc_iso(dt, default_tz)


def source_name(path: Path) -> str:
    """The name stored in source_file and shown in citations.

    Files inside the project's data folder get a path relative to it
    (e.g. 'samples/OpenSSH_2k.log'); other files get just their file name.
    Absolute paths are avoided so no user name or folder layout leaks out.
    """
    full = path.resolve()
    if full.is_relative_to(DATA_DIR):
        return full.relative_to(DATA_DIR).as_posix()
    return full.name


def unparsed_event(raw: str, line_no: int, source: str) -> Event:
    """An Event for an entry we could not read. The raw text is kept."""
    return Event(
        timestamp=None, src_ip=None, dst_ip=None, user=None,
        event_type="unparsed", raw=raw, line_no=line_no, source_file=source, host=None,
    )


def clean_value(value: str | None) -> str | None:
    """Strip whitespace and turn 'missing' markers (empty, 'nan', ...) into None."""
    if value is None:
        return None
    value = value.strip()
    if value.lower() in MISSING_VALUES:
        return None
    return value


def clean_ip(value: str | None) -> str | None:
    """Return a normalised IP address string, or None if it is not a valid IP."""
    value = clean_value(value)
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None
