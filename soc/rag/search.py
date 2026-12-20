"""Find the log lines and incidents that answer a question.

Two kinds of search work together:

1. **Exact filters** (SQL): IP addresses, user names, dates and event types found
   in the question (or given on the command line). "What did 1.2.3.4 do?" must
   find every line of 1.2.3.4, and an embedding cannot promise that. Code also
   computes exact facts for the filtered lines (counts per event type, first and
   last time seen, users, successful logins), so the model never has to count.
2. **Meaning** (embeddings): the chunks that match the filters (or all chunks, if
   the question has no filters) are ranked by how similar their text is to the
   question, and the best few are shown.

Matching incidents (from rule-based detection) are added so the answer can say
what the rules already found.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass, field, replace

import numpy as np

from soc.llm.prompts import EvidenceLine, select_lines
from soc.rag.embed import Embedder
from soc.rag.index import RagIndex

TOP_CHUNKS = 8             # chunks shown per question
PER_TEXT = 2               # at most this many shown chunks share one embedding text (look-alikes)
MAX_LINES = 60             # most log lines shown to the model
MAX_SUCCESS_LINES = 10     # successful logins always shown (up to this many)
MAX_INCIDENTS = 5
MAX_LISTED = 20            # users / IPs listed in the facts

EVENT_TYPES = ("auth_fail", "auth_success", "invalid_user", "preauth_disconnect", "max_auth_exceeded",
               "other", "unparsed")

# Words in a question that mean an event type.
TYPE_KEYWORDS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b(success(ful(ly)?)?|succeed(ed)?|accepted|got in|broke in)\b", re.I), "auth_success"),
    (re.compile(r"\b(invalid|non-?existent|unknown) users?\b", re.I), "invalid_user"),
    (re.compile(r"\bfail(ed|ure|ures|s)?\b.{0,20}\b(password|passwords|log ?in|logins|log-?ins|auth\w*)\b",
                re.I), "auth_fail"),
    (re.compile(r"\btoo many authentication failures\b", re.I), "max_auth_exceeded"),
]

# "log in" means a successful login only when nothing in the question says it failed.
_WEAK_SUCCESS = re.compile(r"\blog(ged)? ?(in|on)\b", re.I)

_DATE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
# A lookahead, so matches can overlap: "as user root" finds both "user" and "root".
_USER_AFTER_WORD = re.compile(r"(?=\b(?:user(?:name)?|account|login|as|for)\s+[\"'`]?([A-Za-z0-9._@$-]+))", re.I)
_QUOTED = re.compile(r"[\"'`]([A-Za-z0-9._@$-]{1,64})[\"'`]")
_TOKEN = re.compile(r"[^\s,;!?()\[\]{}<>\"'`]+")
# Words that follow "user" in normal English and are never treated as a user name.
_NOT_USERS = {"names", "name", "accounts", "account", "logged", "log", "login", "logins", "did", "do", "does",
              "was", "were", "is", "are", "has", "have", "had", "from", "with", "that", "which", "who", "the",
              "a", "an", "and", "or", "to", "in", "on", "at", "of", "for", "by", "tried", "attempts", "ever",
              "this", "it", "any", "all", "many", "much", "long", "well", "example", "each", "every",
              "user", "users", "me", "be", "two", "one", "you", "we", "them", "there", "what", "now"}


@dataclass
class Filters:
    """Exact filters for a search. Empty lists / None mean "any"."""

    ips: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    since: str | None = None        # ISO 8601 UTC, inclusive
    until: str | None = None        # ISO 8601 UTC, inclusive
    event_types: list[str] = field(default_factory=list)

    def has_entity(self) -> bool:
        """True if the filters name an IP, a user or a time range."""
        return bool(self.ips or self.users or self.since or self.until)

    def is_empty(self) -> bool:
        return not (self.has_entity() or self.event_types)

    def without_types(self) -> "Filters":
        return replace(self, event_types=[])

    def describe(self) -> dict:
        return {key: value for key, value in (("ips", self.ips), ("users", self.users), ("since", self.since),
                                              ("until", self.until), ("event_types", self.event_types)) if value}

    def where(self) -> tuple[str, list]:
        """SQL WHERE clause (always parameterized) and its parameters."""
        parts, params = [], []
        for column, values in (("src_ip", self.ips), ("user", self.users), ("event_type", self.event_types)):
            if values:
                parts.append(f"{column} IN ({', '.join('?' for _ in values)})")
                params += list(values)
        if self.since:
            parts.append("timestamp >= ?")
            params.append(self.since)
        if self.until:
            parts.append("timestamp <= ?")
            params.append(self.until)
        return (" AND ".join(parts) or "1=1"), params


def find_ips(text: str) -> list[str]:
    """Valid IPv4/IPv6 addresses written in ``text`` (normalized, no repeats)."""
    found = []
    for token in _TOKEN.findall(text):
        token = token.strip(".:")
        if not any(ch.isdigit() for ch in token) or ("." not in token and ":" not in token):
            continue
        try:
            found.append(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return list(dict.fromkeys(found))


def _known_user(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM events WHERE user = ? LIMIT 1", (name,)).fetchone() is not None


def find_users(conn: sqlite3.Connection, text: str) -> list[str]:
    """User names written as ``user X``, ``as X``, ``for X`` or in quotes, that exist in the events."""
    # Quoted names are taken as written; unquoted ones skip ordinary English words.
    candidates = [(name, False) for name in _USER_AFTER_WORD.findall(text)]
    candidates += [(name, True) for name in _QUOTED.findall(text)]
    users = []
    for name, quoted in candidates:
        name = name.rstrip(".")
        if (not quoted and name.lower() in _NOT_USERS) or find_ips(name):
            continue
        if _known_user(conn, name):
            users.append(name)
    return list(dict.fromkeys(users))


def find_dates(text: str) -> tuple[str | None, str | None]:
    """A day range from ISO dates in the text: one date = that whole day, two or more = first to last."""
    days = sorted(set(_DATE.findall(text)))
    if not days:
        return None, None
    return f"{days[0]}T00:00:00.000Z", f"{days[-1]}T23:59:59.999Z"


def find_event_types(text: str) -> list[str]:
    """Event types named in the text, by keyword or by their exact name."""
    types = [event_type for pattern, event_type in TYPE_KEYWORDS if pattern.search(text)]
    if _WEAK_SUCCESS.search(text) and "auth_fail" not in types and "auth_success" not in types:
        types.insert(0, "auth_success")
    types += [event_type for event_type in EVENT_TYPES if re.search(rf"\b{event_type}\b", text)]
    return list(dict.fromkeys(types))


def parse_question(conn: sqlite3.Connection, question: str) -> Filters:
    """Exact filters written in a question."""
    since, until = find_dates(question)
    return Filters(ips=find_ips(question), users=find_users(conn, question), since=since, until=until,
                   event_types=find_event_types(question))


def merge_filters(found: Filters, given: Filters | None) -> Filters:
    """Filters given on the command line win; lists are combined."""
    if given is None:
        return found
    return Filters(
        ips=list(dict.fromkeys(given.ips + found.ips)),
        users=list(dict.fromkeys(given.users + found.users)),
        since=given.since or found.since, until=given.until or found.until,
        event_types=list(dict.fromkeys(given.event_types + found.event_types)),
    )


# ---------- exact facts (SQL) ----------

def compute_facts(conn: sqlite3.Connection, filters: Filters) -> dict:
    """Exact numbers for every event matching ``filters``. Code counts; the model only reads."""
    where, params = filters.where()
    by_type = {row[0]: {"lines": row[1], "events_counting_repeats": row[2]} for row in conn.execute(
        f"SELECT event_type, COUNT(*), SUM(repeat_count) FROM events WHERE {where} "
        "GROUP BY event_type ORDER BY COUNT(*) DESC", params)}
    first, last = conn.execute(f"SELECT MIN(timestamp), MAX(timestamp) FROM events WHERE {where}", params).fetchone()
    users = conn.execute(f"SELECT user, COUNT(*) FROM events WHERE {where} AND user IS NOT NULL "
                         "GROUP BY user ORDER BY COUNT(*) DESC, user LIMIT ?", params + [MAX_LISTED]).fetchall()
    n_users = conn.execute(f"SELECT COUNT(DISTINCT user) FROM events WHERE {where}", params).fetchone()[0]
    ips = conn.execute(f"SELECT src_ip, COUNT(*) FROM events WHERE {where} AND src_ip IS NOT NULL "
                       "GROUP BY src_ip ORDER BY COUNT(*) DESC, src_ip LIMIT ?", params + [MAX_LISTED]).fetchall()
    n_ips = conn.execute(f"SELECT COUNT(DISTINCT src_ip) FROM events WHERE {where}", params).fetchone()[0]
    successes = conn.execute(
        f"SELECT id, timestamp, user, src_ip FROM events WHERE {where} AND event_type = 'auth_success' "
        "ORDER BY id LIMIT ?", params + [MAX_SUCCESS_LINES]).fetchall()
    n_success = by_type.get("auth_success", {}).get("lines", 0)
    return {
        "filters": filters.describe(),
        "matching_log_lines": sum(v["lines"] for v in by_type.values()),
        "by_event_type": by_type,
        "first_seen_utc": first,
        "last_seen_utc": last,
        "users": {"top": [{"user": u, "lines": n} for u, n in users], "distinct": n_users},
        "source_ips": {"top": [{"ip": ip, "lines": n} for ip, n in ips], "distinct": n_ips},
        "successful_logins": {
            "total": n_success,
            "listed": [{"event_id": i, "time_utc": t, "user": u, "src_ip": ip} for i, t, u, ip in successes],
        },
    }


# ---------- chunks ----------

@dataclass
class ChunkHit:
    id: int
    kind: str
    start_time: str | None
    end_time: str | None
    src_ips: list[str]
    users: list[str]
    event_types: dict
    event_ids: list[int]
    score: float
    look_alikes: int  # candidate chunks with the same embedding text (same pattern)

    def describe(self) -> dict:
        return {"chunk": self.id, "kind": self.kind, "start_utc": self.start_time, "end_utc": self.end_time,
                "src_ips": self.src_ips[:5], "users": self.users[:10], "lines": len(self.event_ids),
                "event_types": self.event_types, "similarity": round(self.score, 3),
                "same_pattern_chunks": self.look_alikes}


def candidate_chunks(conn: sqlite3.Connection, filters: Filters) -> list[tuple[int, int, str | None]]:
    """(chunk id, vec_row, start_time) of chunks holding at least one matching event (all chunks if no filters)."""
    if filters.is_empty():
        return conn.execute("SELECT id, vec_row, start_time FROM rag_chunks").fetchall()
    where, params = filters.where()
    return conn.execute(
        "SELECT c.id, c.vec_row, c.start_time FROM rag_chunks c WHERE c.id IN ("
        f" SELECT ce.chunk_id FROM rag_chunk_events ce JOIN events e ON e.id = ce.event_id WHERE {where})",
        params).fetchall()


def rank_chunks(candidates: list[tuple[int, int, str | None]], scores: np.ndarray, top: int = TOP_CHUNKS,
                per_text: int = PER_TEXT) -> list[tuple[int, float, int]]:
    """Best chunks first: (chunk id, score, look-alikes). Ties go to the earlier chunk.

    At most ``per_text`` chunks with the same text are taken, so one common
    pattern (say, 10,000 identical brute-force connections) cannot fill every slot.
    """
    same_text = Counter(vec_row for _, vec_row, _ in candidates)
    ordered = sorted(candidates, key=lambda c: (-float(scores[c[1]]), c[2] or "", c[0]))
    taken: list[tuple[int, float, int]] = []
    per_row: Counter = Counter()
    for chunk_id, vec_row, _ in ordered:
        if per_row[vec_row] >= per_text:
            continue
        per_row[vec_row] += 1
        taken.append((chunk_id, float(scores[vec_row]), same_text[vec_row]))
        if len(taken) >= top:
            break
    return taken


def load_chunk_hits(conn: sqlite3.Connection, ranked: list[tuple[int, float, int]]) -> list[ChunkHit]:
    hits = []
    for chunk_id, score, look_alikes in ranked:
        row = conn.execute("SELECT id, kind, start_time, end_time, src_ips, users, event_types, event_ids "
                           "FROM rag_chunks WHERE id = ?", (chunk_id,)).fetchone()
        hits.append(ChunkHit(row[0], row[1], row[2], row[3], json.loads(row[4]), json.loads(row[5]),
                             json.loads(row[6]), json.loads(row[7]), score, look_alikes))
    return hits


def drop_repeats(hits: list[ChunkHit], top: int, n_ranked: int) -> list[ChunkHit]:
    """Skip chunks whose lines are all in chunks already taken (a session and its IP window often match).

    Of the first ``n_ranked`` hits (ranked by similarity) the first ``top`` new ones are kept; every
    hit after those (added because it holds a successful login) is kept unless its lines are already shown.
    """
    kept: list[ChunkHit] = []
    seen: set[int] = set()
    ranked_slots = 0
    for position, hit in enumerate(hits):
        if set(hit.event_ids) <= seen:
            continue
        forced = position >= n_ranked
        if not forced and ranked_slots >= top:
            continue
        ranked_slots += 0 if forced else 1
        kept.append(hit)
        seen.update(hit.event_ids)
    return kept


def chunks_with_events(conn: sqlite3.Connection, event_ids: list[int]) -> list[int]:
    """Session chunks (else any chunk) holding these events, one per event."""
    found = []
    for event_id in event_ids:
        row = conn.execute(
            "SELECT c.id FROM rag_chunk_events ce JOIN rag_chunks c ON c.id = ce.chunk_id "
            "WHERE ce.event_id = ? ORDER BY c.kind = 'session' DESC, c.id LIMIT 1", (event_id,)).fetchone()
        if row:
            found.append(row[0])
    return found


# ---------- evidence lines and incidents ----------

def load_lines(conn: sqlite3.Connection, event_ids: list[int]) -> list[EvidenceLine]:
    """Evidence lines for these events, in id (file) order."""
    ids = sorted(set(event_ids))
    lines = []
    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        lines += [EvidenceLine(*row) for row in conn.execute(
            "SELECT id, source_file, line_no, timestamp, event_type, raw, repeat_count FROM events "
            f"WHERE id IN ({', '.join('?' for _ in chunk)}) ORDER BY id", chunk)]
    return lines


def _has_incidents_table(conn: sqlite3.Connection) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone() is not None


def matching_incidents(conn: sqlite3.Connection, filters: Filters, hits: list[ChunkHit]) -> tuple[list[dict], int]:
    """Incidents about the filtered IPs/users/times, or (with no filters) about the shown chunks' IPs.

    Returns (up to MAX_INCIDENTS incidents, worst first; how many matched in total).
    """
    if not _has_incidents_table(conn):
        return [], 0
    rows = conn.execute("SELECT id, title, severity, score, start_time, end_time, src_ips, users, rules, "
                        "noise FROM incidents").fetchall()
    hit_ips = {ip for hit in hits for ip in hit.src_ips}
    hit_times = [(hit.start_time, hit.end_time) for hit in hits if hit.start_time]
    matched = []
    for row in rows:
        inc_id, title, severity, score, start, end, src_ips, users, rules, noise = row
        src_ips, users, rules = json.loads(src_ips), json.loads(users), json.loads(rules)
        if filters.has_entity():
            if filters.ips and not set(filters.ips) & set(src_ips):
                continue
            if filters.users and not set(filters.users) & set(users):
                continue
            if filters.since and end < filters.since:
                continue
            if filters.until and start > filters.until:
                continue
        else:
            if not hit_ips & set(src_ips):
                continue
            if not any(s <= end and start <= e for s, e in hit_times):
                continue
        matched.append({"incident_id": inc_id, "title": title, "severity": severity, "score": score,
                        "start_utc": start, "end_utc": end, "rules": rules, "noise": bool(noise),
                        "src_ips": src_ips[:5], "src_ip_count": len(src_ips),
                        "users": users[:10], "user_count": len(users)})
    matched.sort(key=lambda inc: (-inc["score"], inc["start_utc"], inc["incident_id"]))
    return matched[:MAX_INCIDENTS], len(matched)


# ---------- the whole search ----------

@dataclass
class Retrieval:
    """Everything found for one question."""

    question: str
    filters: Filters
    facts: dict | None                       # exact SQL facts (None when the question has no filters)
    chunks: list[ChunkHit]
    lines: list[EvidenceLine]                # lines shown to the model
    candidate_lines: int                     # lines in the chosen chunks before the cap
    candidate_chunks: int
    incidents: list[dict]
    incidents_total: int
    notes: list[str] = field(default_factory=list)

    @property
    def shown_ids(self) -> list[int]:
        return [line.event_id for line in self.lines]

    @property
    def incident_ids(self) -> list[int]:
        return [inc["incident_id"] for inc in self.incidents]


def retrieve(index: RagIndex, embedder: Embedder, question: str, filters: Filters | None = None,
             top: int = TOP_CHUNKS, max_lines: int = MAX_LINES) -> Retrieval:
    """Search the index for ``question``. ``filters`` (e.g. from the command line) add to those in the question."""
    conn = index.conn
    filters = merge_filters(parse_question(conn, question), filters)
    notes: list[str] = []

    candidates = candidate_chunks(conn, filters)
    if not candidates and filters.event_types and filters.has_entity():
        notes.append(f"No lines of type {', '.join(filters.event_types)} match the other filters, "
                     "so the event-type filter was dropped.")
        filters = filters.without_types()
        candidates = candidate_chunks(conn, filters)

    facts = None
    if not filters.is_empty():
        facts = compute_facts(conn, filters.without_types() if filters.has_entity() else filters)

    hits: list[ChunkHit] = []
    if candidates and len(index.vectors):
        query = embedder.embed([question])[0]
        scores = index.vectors @ query
        ranked = rank_chunks(candidates, scores, top * 3)  # extra, since repeats are dropped below
        n_ranked = len(ranked)
        # Successful logins matter most: make sure their chunks are shown.
        if facts:
            success_ids = [s["event_id"] for s in facts["successful_logins"]["listed"]]
            have = {chunk_id for chunk_id, _, _ in ranked}
            for chunk_id in chunks_with_events(conn, success_ids):
                if chunk_id not in have:
                    vec_row = conn.execute("SELECT vec_row FROM rag_chunks WHERE id = ?", (chunk_id,)).fetchone()[0]
                    ranked.append((chunk_id, float(scores[vec_row]), 1))
                    have.add(chunk_id)
        hits = drop_repeats(load_chunk_hits(conn, ranked), top, n_ranked)

    event_ids = [event_id for hit in hits for event_id in hit.event_ids]
    if facts:
        event_ids += [s["event_id"] for s in facts["successful_logins"]["listed"]]
    all_lines = load_lines(conn, event_ids)
    shown = select_lines(all_lines, max_lines)
    incidents, incidents_total = matching_incidents(conn, filters, hits)
    return Retrieval(question, filters, facts, hits, shown, len(all_lines), len(candidates), incidents,
                     incidents_total, notes)
