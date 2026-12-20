"""Split the events table into small "chunks" of related log lines for search.

Three kinds of chunk. One event can be in more than one chunk.

- ``session``: one sshd connection, i.e. the lines of one ``sshd[PID]`` on one host.
  PIDs get reused, so a gap of more than 10 minutes starts a new chunk.
- ``ip_window``: everything one source IP did in a short time window (lines at
  most 10 minutes apart, at most 60 minutes in total). Brute force shows up as
  many tiny sessions; this kind shows the whole burst.
- ``host_window``: lines with neither a PID nor an IP (rare), per host and
  time window, so that no event is left out of the search.

Every chunk keeps the ``event_ids`` of its lines, so answers can cite them.
A chunk has at most ``MAX_CHUNK_LINES`` lines; a longer run is split.

Each chunk also gets a short text for the embedding model. IPs and numbers are
replaced with ``<ip>`` and ``<n>``: exact IP lookups are done with SQL filters
(much more reliable than embeddings), and without them thousands of look-alike
brute-force chunks share one text, which makes indexing far faster.
"""

from __future__ import annotations

import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, NamedTuple

SESSION_GAP_SECONDS = 10 * 60   # same PID after a longer pause = a new connection (PID reused)
IP_GAP_SECONDS = 10 * 60        # an IP's lines further apart than this start a new window
IP_MAX_SPAN_SECONDS = 60 * 60   # one ip_window covers at most this long
HOST_GAP_SECONDS = 10 * 60
MAX_CHUNK_LINES = 40            # longer runs are split into several chunks
MAX_TEXT_MESSAGES = 8           # distinct messages put in a chunk's embedding text
MAX_TEXT_USERS = 8
MAX_TEXT_CHARS = 1000

KIND_LABELS = {
    "session": "One SSH connection (one sshd process)",
    "ip_window": "Everything one source IP did in a short time window",
    "host_window": "Log lines with no IP or process id on one host",
}

# "Dec 10 06:55:46 LabSZ sshd[24200]: " at the start of a syslog line
_SYSLOG_PREFIX = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+[^\s:]+:\s*")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_NUMBER = re.compile(r"\b\d+\b")


class EventRow(NamedTuple):
    """The columns of one event that chunking needs."""

    id: int
    timestamp: str | None
    host: str | None
    pid: int | None
    src_ip: str | None
    user: str | None
    event_type: str
    raw: str
    source_file: str


EVENT_COLUMNS = ", ".join(EventRow._fields)


@dataclass
class Chunk:
    """A group of related log lines, searched as one unit."""

    kind: str                      # session, ip_window or host_window
    key: str                       # what it was grouped on, e.g. "LabSZ sshd[24200]" or "ip:1.2.3.4"
    start_time: str | None
    end_time: str | None
    event_ids: list[int] = field(default_factory=list)
    src_ips: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    event_types: dict[str, int] = field(default_factory=dict)
    text: str = ""                 # what the embedding model reads
    id: int | None = None          # rag_chunks.id once saved


def _seconds(timestamp: str | None) -> float | None:
    if not timestamp:
        return None
    try:
        return datetime.fromisoformat(timestamp).timestamp()
    except ValueError:
        return None


def message_template(raw: str) -> str:
    """The log message without its syslog prefix, with IPs and numbers replaced."""
    first_line = raw.partition("\n")[0]
    message = _SYSLOG_PREFIX.sub("", first_line, count=1)
    message = _IPV4.sub("<ip>", message)
    return _NUMBER.sub("<n>", message).strip()


def _unique(values: Iterable) -> list:
    """Values in first-seen order, no repeats, no None."""
    return list(dict.fromkeys(v for v in values if v is not None))


def chunk_text(kind: str, rows: list[EventRow]) -> str:
    """The short description of a chunk that gets embedded."""
    types = Counter(row.event_type for row in rows)
    users = [user for user, _ in Counter(row.user for row in rows if row.user).most_common()]
    messages = [msg for msg, _ in Counter(message_template(row.raw) for row in rows).most_common(MAX_TEXT_MESSAGES)]
    user_text = ", ".join(users[:MAX_TEXT_USERS]) or "none"
    if len(users) > MAX_TEXT_USERS:
        user_text += f" and {len(users) - MAX_TEXT_USERS} more"
    text = (f"{KIND_LABELS[kind]}. Users: {user_text}. "
            f"Event types: {', '.join(t for t, _ in types.most_common())}. "
            f"Messages: {' | '.join(messages)}")
    return text[:MAX_TEXT_CHARS]


def _make_chunk(kind: str, key: str, rows: list[EventRow]) -> Chunk:
    times = [row.timestamp for row in rows if row.timestamp]
    return Chunk(
        kind=kind, key=key,
        start_time=min(times) if times else None, end_time=max(times) if times else None,
        event_ids=[row.id for row in rows],
        src_ips=sorted(_unique(row.src_ip for row in rows)),
        users=sorted(_unique(row.user for row in rows)),
        event_types=dict(Counter(row.event_type for row in rows).most_common()),
        text=chunk_text(kind, rows),
    )


def _runs(rows: Iterable[EventRow], kind: str, key_of, gap: float, max_span: float | None) -> list[Chunk]:
    """Group rows by ``key_of(row)`` into runs split on time gaps, span and size."""
    open_runs: dict[str, tuple[list[EventRow], float | None, float | None]] = {}
    chunks: list[Chunk] = []
    for row in rows:
        key = key_of(row)
        if key is None:
            continue
        now = _seconds(row.timestamp)
        if key in open_runs:
            lines, first, last = open_runs[key]
            too_late = now is not None and last is not None and now - last > gap
            too_long = (max_span is not None and now is not None and first is not None
                        and now - first > max_span)
            if too_late or too_long or len(lines) >= MAX_CHUNK_LINES:
                chunks.append(_make_chunk(kind, key, lines))
                del open_runs[key]
        if key in open_runs:
            lines, first, last = open_runs[key]
            lines.append(row)
            open_runs[key] = (lines, first if first is not None else now, now if now is not None else last)
        else:
            open_runs[key] = ([row], now, now)
    chunks.extend(_make_chunk(kind, key, lines) for key, (lines, _, _) in open_runs.items())
    return chunks


def build_chunks(rows: list[EventRow]) -> list[Chunk]:
    """Make session, ip_window and host_window chunks from events (in file order)."""
    rows = sorted(rows, key=lambda row: row.id)
    sessions = _runs(rows, "session",
                     lambda r: f"{r.source_file}|{r.host or '?'} sshd[{r.pid}]" if r.pid is not None else None,
                     SESSION_GAP_SECONDS, None)
    windows = _runs(rows, "ip_window", lambda r: f"ip:{r.src_ip}" if r.src_ip else None,
                    IP_GAP_SECONDS, IP_MAX_SPAN_SECONDS)
    orphans = _runs(rows, "host_window",
                    lambda r: f"{r.source_file}|host:{r.host or '?'}" if r.pid is None and not r.src_ip else None,
                    HOST_GAP_SECONDS, IP_MAX_SPAN_SECONDS)
    chunks = sessions + windows + orphans
    chunks.sort(key=lambda c: (c.start_time or "", c.event_ids[0], c.kind))
    return chunks


def load_event_rows(conn: sqlite3.Connection) -> list[EventRow]:
    """Every event, in id (file) order."""
    return [EventRow(*row) for row in conn.execute(f"SELECT {EVENT_COLUMNS} FROM events ORDER BY id")]
