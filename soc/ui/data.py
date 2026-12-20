"""Everything the desktop app reads or runs, without any Qt code.

Keeping this part free of Qt makes it easy to test and lets the window code
stay short: the window only calls these functions (often in a background
thread) and shows the results.

All SQL is parameterized. Each thread opens its own SQLite connection,
because a connection may only be used by the thread that made it.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable

from soc.correlate import correlate, load_incidents
from soc.correlate.incidents import Incident
from soc.db import connect
from soc.detect import detect
from soc.detect.config import RULE_NUMBERS
from soc.ingest import load_events, parse_csv, parse_syslog
from soc.rag import RagIndexError, build_index, load_index, make_embedder, vectors_path_for

Progress = Callable[[int, str], None]  # (percent 0-100, message)
BUSY = -1  # progress "percent" for a step of unknown length (the window shows a moving bar)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
EVIDENCE_DISPLAY_LIMIT = 300  # evidence lines shown per incident (cited lines are always added)
CONTEXT_LINES = 5             # lines shown before and after a log line that is in no incident

# Short names for the incident table ("1 brute force, 2 spraying").
RULE_SHORT_NAMES = {
    "ssh_brute_force": "brute force",
    "password_spraying": "spraying",
    "success_after_failures": "login after failures",
    "invalid_user_enumeration": "user enumeration",
    "root_login_success": "root login",
    "root_login_attempt": "failed root logins",
    "distributed_attack_on_user": "distributed attack",
    "preauth_disconnect_flood": "disconnect flood",
}


def default_year() -> int:
    """SOC_LOG_YEAR from the environment, else this year (classic syslog has no year)."""
    try:
        return int(os.getenv("SOC_LOG_YEAR", ""))
    except ValueError:
        return date.today().year


def default_embedder() -> str:
    """SOC_EMBEDDER from the environment, else the real local model used by soc.rag."""
    from soc.rag.embed import DEFAULT_EMBEDDER

    return os.getenv("SOC_EMBEDDER") or DEFAULT_EMBEDDER


def db_path_for_log(log_path: str | Path, data_dir: str | Path) -> Path:
    """Each loaded log gets its own database: ``<data_dir>/<log name>-<8 hex>.db``.

    The hex part comes from the file's full path, so ``a/auth.log``, ``b/auth.log``
    and ``auth.csv`` never share a database.
    """
    path = Path(log_path).resolve()
    tag = hashlib.sha1(str(path).lower().encode("utf-8")).hexdigest()[:8]
    return Path(data_dir) / f"{path.stem}-{tag}.db"


# ---------- the pipeline: ingest -> detect -> correlate -> search index ----------

@dataclass
class PipelineResult:
    db_path: Path
    parsed: int
    added: int
    alerts: int
    incidents: int


def run_pipeline(log_path: str | Path, db_path: str | Path, year: int, embedder_name: str,
                 progress: Progress = lambda percent, message: None) -> PipelineResult:
    """Load a .log or .csv file and run every step on it. Safe to call again on the same file."""
    log_path, db_path = Path(log_path), Path(db_path)
    if not log_path.is_file():
        raise FileNotFoundError(f"No such file: {log_path}")

    progress(5, f"Reading {log_path.name} ...")
    if log_path.suffix.lower() == ".csv":
        events = parse_csv(log_path)
    else:
        events = parse_syslog(log_path, year=year)

    conn = connect(db_path)
    try:
        progress(25, f"Saving {len(events):,} events ...")
        added = load_events(conn, events)
        progress(40, "Running the detection rules ...")
        alerts = detect(conn)
        progress(55, "Grouping alerts into incidents ...")
        incidents = correlate(conn)
        progress(BUSY, "Building the log search index (the first run may download the model) ...")
        build_index(conn, make_embedder(embedder_name), vectors_path_for(db_path))
    finally:
        conn.close()
    progress(100, "Done")
    return PipelineResult(db_path, len(events), added, len(alerts), len(incidents))


def ensure_index(conn: sqlite3.Connection, db_path: str | Path, embedder_name: str,
                 progress: Progress = lambda percent, message: None):
    """Load the search index for this database, building it first if it is missing or out of date."""
    vectors = vectors_path_for(db_path)
    try:
        index = load_index(conn, vectors)
        if not index.stale_reason():
            return index
    except RagIndexError:
        pass
    progress(BUSY, "Building the log search index ...")
    build_index(conn, make_embedder(embedder_name), vectors)
    return load_index(conn, vectors)


# ---------- incidents for the table ----------

def sort_key(incident: Incident) -> tuple:
    """Worst first: score, then severity label, then earliest."""
    return (-incident.score, SEVERITY_ORDER.get(incident.severity, 9), incident.start_time, incident.id or 0)


def split_incidents(incidents: list[Incident]) -> tuple[list[Incident], list[Incident]]:
    """(real incidents, background noise), each sorted worst first."""
    real = sorted((inc for inc in incidents if not inc.noise), key=sort_key)
    noise = sorted((inc for inc in incidents if inc.noise), key=sort_key)
    return real, noise


def who(incident: Incident) -> str:
    """The 'Source IP / user' cell."""
    if incident.group_key.startswith("user:"):
        user = incident.group_key.partition(":")[2]
        return f"user {user} · {len(incident.src_ips)} IPs"
    ip = incident.src_ips[0] if incident.src_ips else incident.group_key.partition(":")[2]
    if len(incident.users) == 1:
        return f"{ip} · {incident.users[0]}"
    if incident.users:
        return f"{ip} · {len(incident.users)} users"
    return ip


def rules_text(rules: list[str]) -> str:
    """'1 brute force, 2 spraying'."""
    return ", ".join(f"{RULE_NUMBERS.get(rule, '?')} {RULE_SHORT_NAMES.get(rule, rule)}" for rule in rules)


def rule_numbers(rules: list[str]) -> str:
    """'1, 2, 4, 5b' (the table column; the names are in the tooltip and the detail pane)."""
    return ", ".join(RULE_NUMBERS.get(rule, "?") for rule in rules)


def short_time(timestamp: str | None) -> str:
    """'2024-12-10T07:27:52.000Z' -> '2024-12-10 07:27:52'."""
    if not timestamp:
        return "?"
    return timestamp.replace("T", " ").split(".")[0].rstrip("Z")


# ---------- details of one incident ----------

@dataclass
class LogLine:
    event_id: int
    source_file: str
    line_no: int
    timestamp: str | None
    event_type: str
    raw: str
    src_ip: str | None = None
    user: str | None = None

    @property
    def location(self) -> str:
        return f"{self.source_file}:{self.line_no}"


_LINE_SQL = "SELECT id, source_file, line_no, timestamp, event_type, raw, src_ip, user FROM events"


def load_lines(conn: sqlite3.Connection, event_ids) -> list[LogLine]:
    """Log lines by events.id, in file order."""
    ids = sorted(set(event_ids))
    lines: list[LogLine] = []
    for start in range(0, len(ids), 500):
        part = ids[start:start + 500]
        placeholders = ", ".join("?" for _ in part)
        lines += [LogLine(*row) for row in conn.execute(f"{_LINE_SQL} WHERE id IN ({placeholders})", part)]
    return sorted(lines, key=lambda line: (line.source_file, line.line_no, line.event_id))


def context_lines(conn: sqlite3.Connection, event_id: int, around: int = CONTEXT_LINES) -> list[LogLine]:
    """A log line plus its neighbours in the same file (for lines that are in no incident)."""
    row = conn.execute("SELECT source_file, line_no FROM events WHERE id = ?", (event_id,)).fetchone()
    if row is None:
        return []
    source_file, line_no = row[0], row[1]
    rows = conn.execute(f"{_LINE_SQL} WHERE source_file = ? AND line_no BETWEEN ? AND ? ORDER BY line_no",
                        (source_file, line_no - around, line_no + around)).fetchall()
    return [LogLine(*r) for r in rows]


@dataclass
class RuleRollup:
    """What one rule contributed to an incident."""

    rule: str
    number: str
    severity: str
    mitre: str
    alerts: int = 0
    lines: int = 0
    attempts: int = 0
    first: str = ""
    last: str = ""


def rule_rollup(conn: sqlite3.Connection, incident: Incident) -> list[RuleRollup]:
    """One row per rule: how many alerts, lines and attempts, and when."""
    by_rule: OrderedDict[str, RuleRollup] = OrderedDict()
    ids = list(incident.alert_ids)
    for start in range(0, len(ids), 500):
        part = ids[start:start + 500]
        placeholders = ", ".join("?" for _ in part)
        rows = conn.execute(
            "SELECT rule, severity, mitre, event_count, attempt_count, window_start, window_end "
            f"FROM alerts WHERE id IN ({placeholders}) ORDER BY window_start", part).fetchall()
        for rule, severity, mitre, lines, attempts, first, last in rows:
            item = by_rule.setdefault(rule, RuleRollup(rule, RULE_NUMBERS.get(rule, "?"), severity, mitre,
                                                       first=first, last=last))
            item.alerts += 1
            item.lines += lines
            item.attempts += attempts
            item.first = min(item.first, first)
            item.last = max(item.last, last)
            if SEVERITY_ORDER.get(severity, 9) < SEVERITY_ORDER.get(item.severity, 9):
                item.severity = severity
    return sorted(by_rule.values(), key=lambda r: (SEVERITY_ORDER.get(r.severity, 9), r.number))


def load_saved_summary(conn: sqlite3.Connection, incident: Incident) -> dict | None:
    """The saved AI summary for an incident, or None (never calls a model)."""
    from soc.llm.summaries import load_summary

    return load_summary(conn, incident)


def cited_ids(summary: dict | None) -> list[int]:
    """Every event id a saved summary cites."""
    if not summary or summary.get("status") != "valid":
        return []
    return [int(i) for i in summary.get("cited_event_ids") or []]


@dataclass
class IncidentDetail:
    """Everything the detail pane shows for one incident."""

    incident: Incident
    rollup: list[RuleRollup]
    lines: list[LogLine]                 # evidence lines to show (capped, plus cited ones)
    total_lines: int
    summary: dict | None
    extra_lines: list[LogLine] = field(default_factory=list)  # cited lines that are not evidence


def incident_detail(conn: sqlite3.Connection, incident: Incident, also_show: int | None = None,
                    limit: int = EVIDENCE_DISPLAY_LIMIT) -> IncidentDetail:
    """Load the detail of one incident. ``also_show`` is an event id to include even past the cap."""
    summary = load_saved_summary(conn, incident)
    evidence_ids = incident.event_ids
    evidence_set = set(evidence_ids)
    wanted = set(evidence_ids[:limit])
    cited = set(cited_ids(summary))
    if also_show is not None:
        cited.add(also_show)
    wanted |= cited & evidence_set
    extra = cited - evidence_set
    return IncidentDetail(incident, rule_rollup(conn, incident), load_lines(conn, wanted), len(evidence_ids),
                          summary, load_lines(conn, extra) if extra else [])


def find_incident_for_event(incidents: list[Incident], event_id: int, prefer: int | None = None,
                            cache: dict | None = None) -> Incident | None:
    """The incident whose evidence holds this line: ``prefer`` (an incident id) if it does, else the worst."""
    cache = {} if cache is None else cache

    def holds(incident: Incident) -> bool:
        if incident.id not in cache:
            cache[incident.id] = set(incident.event_ids)
        return event_id in cache[incident.id]

    if prefer is not None:
        for incident in incidents:
            if incident.id == prefer and holds(incident):
                return incident
    for incident in sorted(incidents, key=sort_key):
        if holds(incident):
            return incident
    return None


# ---------- background jobs that call a model ----------

def summarize_job(db_path: str | Path, key: str, client,
                  progress: Progress = lambda percent, message: None) -> object:
    """Summarize one incident (by incident_key) in this thread. Returns the SummaryResult."""
    from soc.llm.summaries import summarize_incident

    progress(BUSY, f"Asking {client.name} to explain the incident ...")
    conn = connect(db_path)
    try:
        incident = next((inc for inc in load_incidents(conn) if inc.incident_key == key), None)
        if incident is None:
            raise LookupError("That incident no longer exists. Reload the log.")
        return summarize_incident(conn, incident, client)
    finally:
        conn.close()


def ask_job(db_path: str | Path, question: str, client, embedder_name: str, embedders: dict,
            progress: Progress = lambda percent, message: None):
    """Answer a question about the logs in this thread. Returns the soc.rag AskResult."""
    from soc.rag import ask

    conn = connect(db_path)
    try:
        progress(10, "Searching the logs ...")
        index = ensure_index(conn, db_path, embedder_name, progress)
        name = index.embedder_name
        if name not in embedders:  # loading a real model takes seconds, so keep it
            embedders[name] = make_embedder(name)
        progress(BUSY, "Asking the model ...")
        return ask(index, embedders[name], question, client)
    finally:
        conn.close()


def open_database(db_path: str | Path) -> tuple[sqlite3.Connection, list[Incident]]:
    """Open a database made by the pipeline (or the command line) and read its incidents."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"No such database: {path}")
    conn = connect(path)
    return conn, load_incidents(conn)
