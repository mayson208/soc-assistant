"""Check the model's answer before anything is saved or shown.

An incident summary is valid only if:

- it is one JSON object (a single ```json fence around it is tolerated);
- it has every required key with the right type and is not empty
  (title at most 100 characters, 1-3 data gaps, known priorities and levels);
- every cited event ID (claims, outcome, attack techniques, or ``[E123]`` tags
  in any text) is one of the lines shown to the model for this incident;
- its outcome matches the incident's metadata, and a "success_observed"
  outcome cites a shown successful-login line;
- every attack technique id is one of the incident's MITRE ids;
- containment is "now" only when a login succeeded or the severity is high or critical;
- every IP address or user name it names appears in the metadata or the shown lines.

Anything else is rejected with a list of plain-English reasons. The helpers
``load_json_object``, ``check_claims`` and ``check_inline_tags`` are shared with
the log-search answers in ``soc.rag``.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field

TEXT_KEYS = ("title", "summary", "severity_explanation")
MAX_TITLE_CHARS = 100
MAX_TEXT_CHARS = 4000
OUTCOMES = ("success_observed", "no_success_observed", "unclear")
PRIORITIES = ("now", "today", "later")
CONFIDENCE_LEVELS = ("low", "medium", "high")
ACTION_KEYS = ("containment", "investigation", "hardening")
FALSE_POSITIVE_KEYS = ("likely_benign_explanation", "evidence_for", "evidence_against", "how_to_confirm")
MAX_DATA_GAPS = 3

_FENCE = re.compile(r"^```(?:json)?\s*\n(.*)\n```$", re.DOTALL | re.IGNORECASE)
# Citations written in prose. Besides the exact "[E123]" these catch "[e123]", "[E 123]",
# "[E10, E999]" / "[E10, 999]" (every number in the brackets) and a bare "E123".
_BRACKET_CITE = re.compile(r"\[\s*[Ee]\s*\d+(?:\s*[,;]\s*(?:[Ee]\s*)?\d+)*\s*\]")
_BARE_CITE = re.compile(r"(?<![\w\[\-./:])E(\d+)\b(?![\-./:]\w)")
_DIGITS = re.compile(r"\d+")
_IP_CANDIDATE = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:]|\.\d)")
# "user alice", "username 'bob'", "account carol"
_USER_CANDIDATE = re.compile(r"\b(?:user(?:name)?|account)\s+([\"'`\u201c]?)([A-Za-z0-9._@-]+)\1?", re.IGNORECASE)
_NAME_LIKE = re.compile(r"[0-9_@.-]")
_TOKEN = re.compile(r"[A-Za-z0-9._@-]+")
# Ordinary words that can follow "user"/"account" in a sentence, and generic system accounts.
_NOT_A_NAME = {
    "a", "an", "and", "any", "are", "as", "at", "attempts", "attempt", "be", "behavior", "behaviour", "but",
    "by", "can", "could", "credentials", "did", "does", "enumeration", "existed", "exists", "for", "from",
    "had", "has", "have", "if", "in", "is", "it", "its", "list", "lists", "lockout", "lockouts", "logged",
    "login", "logins", "logs", "may", "might", "name", "names", "never", "no", "not", "of", "on", "or",
    "password", "passwords", "policy", "policies", "should", "that", "the", "their", "these", "this", "those",
    "to", "tried", "was", "were", "which", "who", "whose", "will", "with", "would", "root",
}


@dataclass
class AnswerChecks:
    """What one incident's answer is checked against (made by soc.llm.prompts.build_prompt)."""

    shown_ids: set[int] = field(default_factory=set)    # event IDs shown in the prompt
    success_ids: set[int] = field(default_factory=set)  # shown successful-login lines
    outcome: str | None = None                          # metadata outcome
    mitre_ids: set[str] = field(default_factory=set)
    severity: str = "low"
    known_text: str = ""  # metadata + shown raw lines: any IP or user name named must appear here


@dataclass
class Summary:
    """A validated AI summary of one incident."""

    title: str
    summary: str
    outcome: dict                      # {"value": ..., "event_ids": [...]}
    severity_explanation: str
    attack_techniques: list[dict]      # {"id", "name", "why", "event_ids"}
    containment: list[dict]            # {"action", "why", "priority"}
    investigation: list[dict]
    hardening: list[dict]
    false_positive_check: dict
    confidence: dict                   # {"level", "reason"}
    data_gaps: list[str]
    claims: list[dict] = field(default_factory=list)  # {"text": str, "event_ids": [int, ...]}

    @property
    def cited_event_ids(self) -> list[int]:
        """Every event ID cited anywhere in the answer, sorted, no repeats."""
        ids = {event_id for claim in self.claims for event_id in claim["event_ids"]}
        ids.update(self.outcome.get("event_ids", []))
        ids.update(event_id for tech in self.attack_techniques for event_id in tech["event_ids"])
        return sorted(ids)

    def to_dict(self) -> dict:
        return asdict(self)


def _strip_fence(text: str) -> str:
    text = text.strip()
    match = _FENCE.match(text)
    return match.group(1).strip() if match else text


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def load_json_object(text: str) -> tuple[dict | None, list[str]]:
    """Parse ``text`` as one JSON object (a single ```json fence is tolerated)."""
    try:
        data = json.loads(_strip_fence(text))
    except json.JSONDecodeError as exc:
        return None, [f"Not valid JSON ({exc.msg} at line {exc.lineno} column {exc.colno})."]
    if not isinstance(data, dict):
        return None, ["The answer must be one JSON object."]
    return data, []


def check_claims(claims, allowed: set[int], errors: list[str], *, required: bool = True,
                 scope: str = "incident") -> list:
    """Check a "claims" list: each claim has text and cites only allowed event IDs.

    Adds reasons to ``errors`` and returns the claims as a list (empty if not a list).
    With ``required`` the list must not be empty. ``scope`` names what the lines were shown for.
    """
    if not isinstance(claims, list) or (required and not claims):
        errors.append('"claims" must be a non-empty list.' if required else '"claims" must be a list.')
        return []
    for number, claim in enumerate(claims, start=1):
        if not isinstance(claim, dict):
            errors.append(f"Claim {number} must be an object with \"text\" and \"event_ids\".")
            continue
        if not isinstance(claim.get("text"), str) or not claim["text"].strip():
            errors.append(f'Claim {number} needs a non-empty "text".')
        ids = claim.get("event_ids")
        if not isinstance(ids, list) or not ids:
            errors.append(f'Claim {number} must cite at least one event ID in "event_ids".')
            continue
        for event_id in ids:
            if not _is_int(event_id):
                errors.append(f"Claim {number} cites {event_id!r}; event IDs must be plain numbers.")
            elif event_id not in allowed:
                errors.append(f"Claim {number} cites event {event_id}, which is not an evidence line "
                              f"shown for this {scope}.")
    return claims


def inline_citations(text: str) -> list[int]:
    """Event ids cited in prose, in any of the forms the model might write (see _BRACKET_CITE)."""
    ids = [int(number) for match in _BRACKET_CITE.finditer(text) for number in _DIGITS.findall(match.group())]
    ids += [int(number) for number in _BARE_CITE.findall(_BRACKET_CITE.sub(" ", text))]
    return ids


def check_inline_tags(texts: list, allowed: set[int], errors: list[str], scope: str = "incident") -> None:
    """Event ids cited inside any text ([E123], [e123], [E 123], [E1, E2], E123) must be shown lines."""
    for text_value in texts:
        if isinstance(text_value, str):
            for event_id in dict.fromkeys(inline_citations(text_value)):
                if event_id not in allowed:
                    errors.append(f"The text cites [E{event_id}], which is not an evidence line shown "
                                  f"for this {scope}.")


def _text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _check_ids(ids, allowed: set[int], errors: list[str], where: str, required: bool = True) -> list[int]:
    """A list of event IDs that must all be shown lines."""
    if not isinstance(ids, list) or (required and not ids):
        errors.append(f"{where} must cite at least one event ID in \"event_ids\".")
        return []
    for event_id in ids:
        if not _is_int(event_id):
            errors.append(f"{where} cites {event_id!r}; event IDs must be plain numbers.")
        elif event_id not in allowed:
            errors.append(f"{where} cites event {event_id}, which is not an evidence line shown for this incident.")
    return [event_id for event_id in ids if _is_int(event_id)]


def _check_outcome(value, checks: AnswerChecks, errors: list[str]) -> None:
    if not isinstance(value, dict) or value.get("value") not in OUTCOMES:
        errors.append(f'"outcome" must be an object with "value" one of {", ".join(OUTCOMES)} and "event_ids".')
        return
    ids = _check_ids(value.get("event_ids", []), checks.shown_ids, errors, '"outcome"', required=False)
    if checks.outcome and value["value"] != checks.outcome:
        errors.append(f'"outcome" is {value["value"]!r} but the incident metadata says {checks.outcome!r}.')
    if value["value"] == "success_observed" and not set(ids) & checks.success_ids:
        errors.append('"outcome" success_observed must cite a shown successful-login line.')


def _check_techniques(value, checks: AnswerChecks, errors: list[str], check_ids: bool = True) -> None:
    """Every technique must be well formed and cite shown lines.

    With ``check_ids`` its id must be one of the incident's MITRE ids, and an incident
    with no MITRE ids must have an empty list. Without it (a plain set of shown IDs
    was given, so the MITRE ids are unknown) only the shape and citations are checked.
    """
    if not isinstance(value, list):
        errors.append('"attack_techniques" must be a list.')
        return
    if check_ids and checks.mitre_ids and not value:
        errors.append('"attack_techniques" must be a non-empty list.')
        return
    if check_ids and not checks.mitre_ids and value:
        errors.append('"attack_techniques" must be empty: this incident has no MITRE ATT&CK ids.')
        return
    for number, tech in enumerate(value, start=1):
        where = f"Attack technique {number}"
        if not isinstance(tech, dict):
            errors.append(f"{where} must be an object.")
            continue
        if not isinstance(tech.get("id"), str) or not tech["id"].strip():
            errors.append(f'{where} needs a non-empty "id".')
        elif check_ids and tech["id"] not in checks.mitre_ids:
            errors.append(f"{where} has id {tech.get('id')!r}, which is not in this incident's mitre_attack "
                          f"({', '.join(sorted(checks.mitre_ids)) or 'none'}).")
        for key in ("name", "why"):
            if not _text(tech.get(key)):
                errors.append(f'{where} needs a non-empty "{key}".')
        _check_ids(tech.get("event_ids"), checks.shown_ids, errors, where)


def _check_actions(data: dict, checks: AnswerChecks, errors: list[str]) -> None:
    now_allowed = checks.outcome == "success_observed" or checks.severity in ("high", "critical")
    for key in ACTION_KEYS:
        items = data.get(key)
        if not isinstance(items, list) or (key != "hardening" and not items):
            errors.append(f'"{key}" must be a {"" if key == "hardening" else "non-empty "}list of actions.')
            continue
        for number, item in enumerate(items, start=1):
            where = f"{key.capitalize()} action {number}"
            if not isinstance(item, dict) or not _text(item.get("action")) or not _text(item.get("why")):
                errors.append(f'{where} needs a non-empty "action" and "why".')
                continue
            if item.get("priority") not in PRIORITIES:
                errors.append(f'{where} has priority {item.get("priority")!r}; use one of {", ".join(PRIORITIES)}.')
            elif key == "containment" and item["priority"] == "now" and not now_allowed:
                errors.append(f'{where} is "now", but no login succeeded and the severity is {checks.severity}; '
                              'use "today" or "later".')


def _check_names(texts: list[str], checks: AnswerChecks, errors: list[str]) -> None:
    """Every IP or user name in the answer must appear in the metadata or the shown lines."""
    check_names(texts, checks.known_text, errors)


def check_names(texts: list[str], known_text: str, errors: list[str]) -> None:
    """Shared by incident summaries and log-search answers: no invented IPs or user names."""
    known_tokens = set(_TOKEN.findall(known_text))
    known_lower = {token.lower() for token in known_tokens}
    known_ips = set()  # exact IPs, so 203.0.113.5 is not "known" just because 203.0.113.50 is
    for candidate in _IP_CANDIDATE.findall(known_text):
        try:
            known_ips.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    for text in texts:
        for candidate in _IP_CANDIDATE.findall(text):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue  # times like 17:26:55 are not IPs
            if str(ipaddress.ip_address(candidate)) not in known_ips:
                errors.append(f"The text names IP {candidate}, which is not in the metadata or the shown lines.")
        for quote, name in _USER_CANDIDATE.findall(text):
            name = name.rstrip(".,;:-")
            # Quoted names are always checked (the prompt asks for user "alice"). An unquoted word
            # after "user" is checked only if it looks like a user name, not an English word.
            if not name or (not quote and (name.lower() in _NOT_A_NAME or not _NAME_LIKE.search(name))):
                continue
            if name not in known_tokens and name.lower() not in known_lower:
                errors.append(f'The text names user "{name}", which is not in the metadata or the shown lines.')


def _all_texts(data: dict) -> list[str]:
    """Every free-text string in an answer (for citation tags and names)."""
    found: list[str] = []

    def walk(value) -> None:
        if isinstance(value, str):
            found.append(value)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key not in ("id", "value", "priority", "level"):
                    walk(item)

    walk(data)
    return found


def parse_summary(text: str, checks: AnswerChecks | set[int] | list[int]) -> tuple[Summary | None, list[str]]:
    """Parse and check one incident answer. Returns (Summary, []) or (None, [reasons]).

    ``checks`` is the prompt's AnswerChecks (a plain set of shown IDs also works,
    with no outcome, MITRE or name checks).
    """
    if not isinstance(checks, AnswerChecks):
        checks = AnswerChecks(shown_ids=set(checks), known_text="")
        name_check = False
    else:
        name_check = True
    allowed = set(checks.shown_ids)
    data, errors = load_json_object(text)
    if data is None:
        return None, errors

    for key in TEXT_KEYS:
        value = data.get(key)
        if not _text(value):
            errors.append(f'"{key}" must be a non-empty string.')
        elif len(value) > MAX_TEXT_CHARS:
            errors.append(f'"{key}" is too long ({len(value)} characters).')
    if isinstance(data.get("title"), str) and len(data["title"]) > MAX_TITLE_CHARS:
        errors.append(f'"title" is too long ({len(data["title"])} characters, max {MAX_TITLE_CHARS}).')

    _check_outcome(data.get("outcome"), checks, errors)
    _check_techniques(data.get("attack_techniques"), checks, errors, check_ids=name_check)
    _check_actions(data, checks, errors)

    fp = data.get("false_positive_check")
    if not isinstance(fp, dict) or not all(_text(fp.get(key)) for key in FALSE_POSITIVE_KEYS):
        errors.append(f'"false_positive_check" must have non-empty {", ".join(FALSE_POSITIVE_KEYS)}.')
    confidence = data.get("confidence")
    if (not isinstance(confidence, dict) or confidence.get("level") not in CONFIDENCE_LEVELS
            or not _text(confidence.get("reason"))):
        errors.append(f'"confidence" needs "level" ({", ".join(CONFIDENCE_LEVELS)}) and a non-empty "reason".')
    gaps = data.get("data_gaps")
    if (not isinstance(gaps, list) or not 1 <= len(gaps) <= MAX_DATA_GAPS
            or not all(_text(gap) for gap in gaps)):
        errors.append(f'"data_gaps" must list 1 to {MAX_DATA_GAPS} non-empty strings.')

    claims = check_claims(data.get("claims"), allowed, errors)
    texts = _all_texts({key: value for key, value in data.items() if key != "claims"})
    texts += [c.get("text") for c in claims if isinstance(c, dict)]
    check_inline_tags(texts, allowed, errors)
    if name_check:
        _check_names([t for t in texts if isinstance(t, str)], checks, errors)

    if errors:
        return None, errors

    def actions(key: str) -> list[dict]:
        return [{"action": item["action"].strip(), "why": item["why"].strip(), "priority": item["priority"]}
                for item in data[key]]

    return Summary(
        title=data["title"].strip(),
        summary=data["summary"].strip(),
        outcome={"value": data["outcome"]["value"], "event_ids": list(data["outcome"].get("event_ids", []))},
        severity_explanation=data["severity_explanation"].strip(),
        attack_techniques=[{"id": t["id"], "name": t["name"].strip(), "why": t["why"].strip(),
                            "event_ids": list(t["event_ids"])} for t in data.get("attack_techniques", [])],
        containment=actions("containment"),
        investigation=actions("investigation"),
        hardening=actions("hardening"),
        false_positive_check={key: fp[key].strip() for key in FALSE_POSITIVE_KEYS},
        confidence={"level": confidence["level"], "reason": confidence["reason"].strip()},
        data_gaps=[gap.strip() for gap in gaps],
        claims=[{"text": c["text"].strip(), "event_ids": list(c["event_ids"])} for c in claims],
    ), []
