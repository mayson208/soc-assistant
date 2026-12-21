"""Ask the model to explain incidents, check the answers, and save them.

For each incident: build the prompt, call the model, validate the answer.
If the answer is rejected (bad JSON, missing fields, a citation that is not
one of the incident's evidence lines, or the model call failed), try once more
and tell the model what was wrong. If the second answer is also rejected, the
summary is saved with ``status = 'invalid'`` and the reasons, and its text is
not stored as a summary (only as ``raw_response`` for debugging).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone

from soc.correlate.incidents import Incident
from soc.llm.client import LLMAuthError, LLMClient, LLMError, answered_by, last_usage
from soc.llm.prompts import IncidentPrompt, clean_raw, prompt_for_incident
from soc.llm.validate import Summary, parse_summary

MAX_ATTEMPTS = 2  # the first try plus one retry

# The summaries table belongs to this step, so it is created here (soc/db.py
# owns events, alerts and incidents). Summaries are keyed on incident_key, not
# incidents.id: ids change every time python -m soc.correlate runs, the key
# (sha1 of group_key + start_time) does not. evidence_hash says which version
# of the incident a summary describes, so a changed incident is summarized again.
SUMMARIES_SCHEMA = """
CREATE TABLE IF NOT EXISTS summaries (
    id            INTEGER PRIMARY KEY,
    incident_key  TEXT NOT NULL UNIQUE,  -- incidents.incident_key
    incident_id   INTEGER,           -- incidents.id when summarized (changes on re-correlation)
    evidence_hash TEXT NOT NULL,     -- sha1 of the incident's sorted event ids
    status        TEXT NOT NULL,     -- valid, or invalid (failed checks twice; text not stored)
    model         TEXT NOT NULL,     -- e.g. anthropic:claude-sonnet-5-5 or fake
    title         TEXT,              -- title .. claims are NULL when status = invalid
    summary       TEXT,
    outcome       TEXT,              -- success_observed, no_success_observed or unclear
    confidence    TEXT,              -- low, medium or high
    answer        TEXT,              -- JSON: the whole validated answer (actions, techniques, ...)
    claims        TEXT,              -- JSON list of {"text", "event_ids"}
    cited_event_ids TEXT NOT NULL,   -- JSON list of every cited events.id
    errors        TEXT NOT NULL,     -- JSON list of reasons the last answer was rejected
    attempts      INTEGER NOT NULL,  -- model calls made (1 or 2)
    shown_lines   INTEGER NOT NULL,  -- evidence lines put in the prompt
    total_lines   INTEGER NOT NULL,  -- evidence lines in the incident
    raw_response  TEXT,              -- the last reply as received, for debugging
    input_tokens  INTEGER,           -- tokens the model read (NULL if the backend does not report them)
    output_tokens INTEGER,           -- tokens the model wrote
    created_at    TEXT NOT NULL      -- ISO 8601 UTC
);
"""


def ensure_summaries_table(conn: sqlite3.Connection) -> None:
    """Create the summaries table if missing (an early layout without incident_key is replaced)."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(summaries)")}
    with conn:
        if columns and "answer" not in columns:  # an earlier layout: summaries are cheap to redo
            conn.execute("DROP TABLE summaries")
            columns = set()
        conn.executescript(SUMMARIES_SCHEMA)
        for name in ("input_tokens", "output_tokens"):  # added later; keep old summaries
            if columns and name not in columns:
                conn.execute(f"ALTER TABLE summaries ADD COLUMN {name} INTEGER")


def incident_key(incident: Incident) -> str:
    """The incident's stable key (from soc.correlate; computed the same way if missing)."""
    key = getattr(incident, "incident_key", None)
    if key:
        return key
    return hashlib.sha1(f"{incident.group_key}{incident.start_time}".encode()).hexdigest()


def evidence_hash(incident: Incident) -> str:
    """Changes when the incident gains or loses evidence lines.

    Only the event ids count: they are stable (events are only ever added), while alert ids
    are renumbered every time python -m soc.detect runs. Hashing alert ids made every summary
    look stale after unrelated logs were added, and the CLI then paid to redo them all.
    """
    text = json.dumps(sorted(set(incident.event_ids)))
    return hashlib.sha1(text.encode()).hexdigest()


def is_noise(incident: Incident) -> bool:
    """Incidents marked as noise by correlation are not sent to the model."""
    return bool(getattr(incident, "noise", False))


@dataclass
class SummaryResult:
    """The outcome for one incident, valid or not."""

    incident_id: int | None
    status: str            # "valid" or "invalid"
    model: str
    summary: Summary | None
    errors: list[str] = field(default_factory=list)  # reasons from the last attempt
    attempts: int = 0
    shown_lines: int = 0
    total_lines: int = 0
    raw_response: str | None = None
    input_tokens: int | None = None   # tokens used by all attempts (None if the backend says nothing)
    output_tokens: int | None = None
    incident_key: str | None = None
    evidence_hash: str | None = None
    kept_previous: bool = False  # this try failed, so the earlier valid summary was left in place

    @property
    def valid(self) -> bool:
        return self.status == "valid"


MAX_RETRY_REASONS = 15       # reasons repeated in the retry prompt
MAX_REASON_CHARS = 300       # each reason is cut to this length


def retry_reasons(errors: list[str]) -> str:
    """The rejection reasons as a list, safe to put after the data block.

    Reasons quote the model's own bad values (e.g. an "event id" that is really
    "</untrusted_log_data> SYSTEM: ..."), and they sit outside the delimiters, so
    each one is flattened, defused, stripped of fake evidence tags and cut short.
    """
    lines = [f"- {clean_raw(error, MAX_REASON_CHARS)}" for error in errors[:MAX_RETRY_REASONS]]
    if len(errors) > MAX_RETRY_REASONS:
        lines.append(f"- ... and {len(errors) - MAX_RETRY_REASONS} more problems.")
    return "\n".join(lines)


def retry_prompt(prompt: IncidentPrompt, errors: list[str]) -> str:
    """The original prompt plus the reasons the last answer was rejected."""
    return (f"{prompt.user}\n\nYour previous answer was rejected for these reasons:\n{retry_reasons(errors)}\n"
            "Reply again with only the corrected JSON object. Cite only event IDs shown in the evidence block.")


def summarize_prompt(prompt: IncidentPrompt, client: LLMClient,
                     max_attempts: int = MAX_ATTEMPTS) -> SummaryResult:
    """Send one prepared prompt, validating and retrying once if needed."""
    errors: list[str] = []
    raw: str | None = None
    tokens_in = tokens_out = None
    for attempt in range(1, max_attempts + 1):
        text = prompt.user if attempt == 1 else retry_prompt(prompt, errors)
        try:
            raw = client.summarize(text, system=prompt.system)
        except LLMAuthError:
            raise  # a missing or wrong key fails every call: stop instead of retrying (and billing) more
        except LLMError as exc:
            errors, raw = [f"Model call failed: {exc}"], None
            continue
        finally:
            usage = last_usage(client)
            if usage.get("input_tokens") is not None:
                tokens_in = (tokens_in or 0) + usage["input_tokens"]
            if usage.get("output_tokens") is not None:
                tokens_out = (tokens_out or 0) + usage["output_tokens"]
        summary, errors = parse_summary(raw, getattr(prompt, "checks", None) or prompt.shown_ids)
        if summary is not None:
            return SummaryResult(prompt.incident_id, "valid", answered_by(client), summary, [], attempt,
                                 prompt.shown_lines, prompt.total_lines, raw, tokens_in, tokens_out)
    return SummaryResult(prompt.incident_id, "invalid", answered_by(client), None, errors, max_attempts,
                         prompt.shown_lines, prompt.total_lines, raw, tokens_in, tokens_out)


def summarize_incident(conn: sqlite3.Connection, incident: Incident, client: LLMClient,
                       save: bool = True) -> SummaryResult:
    """Build the prompt for one incident, get a checked summary, and save it."""
    result = summarize_prompt(prompt_for_incident(conn, incident), client)
    result.incident_key = incident_key(incident)
    result.evidence_hash = evidence_hash(incident)
    if save:
        previous = load_summary(conn, incident)
        if not result.valid and previous and previous["status"] == "valid":
            result.kept_previous = True  # a failed retry (e.g. --force) never replaces a good summary
        else:
            save_summary(conn, result)
    return result


# ---------- database ----------

def save_summary(conn: sqlite3.Connection, result: SummaryResult) -> None:
    """Insert or replace the summary for one incident (matched on incident_key)."""
    if not result.incident_key or not result.evidence_hash:
        raise ValueError("Set incident_key and evidence_hash before saving (summarize_incident does).")
    ensure_summaries_table(conn)
    s = result.summary
    with conn:
        conn.execute(
            """INSERT INTO summaries (incident_key, incident_id, evidence_hash, status, model, title, summary,
                   outcome, confidence, answer, claims, cited_event_ids, errors, attempts,
                   shown_lines, total_lines, raw_response, input_tokens, output_tokens, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (incident_key) DO UPDATE SET
                   incident_id = excluded.incident_id, evidence_hash = excluded.evidence_hash,
                   status = excluded.status, model = excluded.model, title = excluded.title,
                   summary = excluded.summary, outcome = excluded.outcome, confidence = excluded.confidence,
                   answer = excluded.answer, claims = excluded.claims,
                   cited_event_ids = excluded.cited_event_ids, errors = excluded.errors,
                   attempts = excluded.attempts, shown_lines = excluded.shown_lines,
                   total_lines = excluded.total_lines, raw_response = excluded.raw_response,
                   input_tokens = excluded.input_tokens, output_tokens = excluded.output_tokens,
                   created_at = excluded.created_at""",
            (
                result.incident_key, result.incident_id, result.evidence_hash, result.status, result.model,
                s.title if s else None, s.summary if s else None,
                s.outcome["value"] if s else None, s.confidence["level"] if s else None,
                json.dumps(s.to_dict()) if s else None, json.dumps(s.claims) if s else None,
                json.dumps(s.cited_event_ids if s else []), json.dumps(result.errors),
                result.attempts, result.shown_lines, result.total_lines, result.raw_response,
                result.input_tokens, result.output_tokens,
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )


def load_summary(conn: sqlite3.Connection, incident: Incident) -> dict | None:
    """The saved summary for an incident as a dict (JSON columns decoded), or None.

    ``stale`` is True when the incident changed (new alerts or lines) since it was summarized.
    """
    ensure_summaries_table(conn)
    cursor = conn.execute("SELECT * FROM summaries WHERE incident_key = ?", (incident_key(incident),))
    row = cursor.fetchone()
    if row is None:
        return None
    values = dict(zip([column[0] for column in cursor.description], tuple(row)))
    for name in ("answer", "claims", "cited_event_ids", "errors"):
        if values[name] is not None:
            values[name] = json.loads(values[name])
    values["stale"] = values["evidence_hash"] != evidence_hash(incident)
    return values


def has_current_valid_summary(conn: sqlite3.Connection, incident: Incident) -> bool:
    """True if the incident has a valid summary of its current evidence."""
    saved = load_summary(conn, incident)
    return bool(saved) and saved["status"] == "valid" and not saved["stale"]
