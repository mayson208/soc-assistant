"""The common event shape and small helpers shared by every parser."""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from datetime import datetime, timezone, tzinfo
from zoneinfo import ZoneInfo

# Every event_type the ingest step can produce.
EVENT_TYPES = (
    "auth_fail",
    "auth_success",
    "invalid_user",
    "preauth_disconnect",
    "other",
    "unparsed",
)

# Text values that mean "no value" in CSV files (compared lower-case).
MISSING_VALUES = {"", "nan", "null", "none", "n/a"}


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


def to_utc_iso(dt: datetime, default_tz: tzinfo = timezone.utc) -> str:
    """Convert a datetime to an ISO 8601 UTC string with millisecond precision.

    Naive datetimes (no time zone) are assumed to be in ``default_tz``.
    The fixed format keeps timestamps sortable as plain text.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=default_tz)
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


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
