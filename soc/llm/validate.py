"""Check the model's answer before anything is saved or shown.

An answer is valid only if:

- it is one JSON object (a single ```json fence around it is tolerated);
- it has every required key with the right type and is not empty;
- every claim cites at least one event ID, and every cited ID is one of the
  evidence lines shown to the model for this incident. Tags like ``[E123]``
  written inside the text are checked too.

Anything else is rejected with a list of plain-English reasons.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

TEXT_KEYS = ("title", "summary", "severity_explanation")
MAX_TITLE_CHARS = 200
MAX_TEXT_CHARS = 4000

_FENCE = re.compile(r"^```(?:json)?\s*\n(.*)\n```$", re.DOTALL | re.IGNORECASE)
_INLINE_TAG = re.compile(r"\[E(\d+)\]")


@dataclass
class Summary:
    """A validated AI summary of one incident."""

    title: str
    summary: str
    severity_explanation: str
    next_steps: list[str]
    claims: list[dict] = field(default_factory=list)  # {"text": str, "event_ids": [int, ...]}

    @property
    def cited_event_ids(self) -> list[int]:
        """Every event ID cited by any claim, sorted, no repeats."""
        return sorted({event_id for claim in self.claims for event_id in claim["event_ids"]})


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


def check_inline_tags(texts: list, allowed: set[int], errors: list[str], scope: str = "incident") -> None:
    """[E123] tags written inside any text must also point at shown evidence."""
    for text_value in texts:
        if isinstance(text_value, str):
            for tag in _INLINE_TAG.findall(text_value):
                if int(tag) not in allowed:
                    errors.append(f"The text cites [E{tag}], which is not an evidence line shown "
                                  f"for this {scope}.")


def parse_summary(text: str, allowed_ids: set[int] | list[int]) -> tuple[Summary | None, list[str]]:
    """Parse and check one answer. Returns (Summary, []) or (None, [reasons])."""
    allowed = set(allowed_ids)
    data, errors = load_json_object(text)
    if data is None:
        return None, errors

    for key in TEXT_KEYS:
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f'"{key}" must be a non-empty string.')
        elif len(value) > MAX_TEXT_CHARS:
            errors.append(f'"{key}" is too long ({len(value)} characters).')
    if isinstance(data.get("title"), str) and len(data["title"]) > MAX_TITLE_CHARS:
        errors.append(f'"title" is too long ({len(data["title"])} characters, max {MAX_TITLE_CHARS}).')

    steps = data.get("next_steps")
    if not isinstance(steps, list) or not steps or not all(isinstance(s, str) and s.strip() for s in steps):
        errors.append('"next_steps" must be a non-empty list of non-empty strings.')

    claims = check_claims(data.get("claims"), allowed, errors)

    texts = [data.get(key) for key in TEXT_KEYS]
    texts += steps if isinstance(steps, list) else []
    texts += [c.get("text") for c in claims if isinstance(c, dict)]
    check_inline_tags(texts, allowed, errors)

    if errors:
        return None, errors
    return Summary(
        title=data["title"].strip(),
        summary=data["summary"].strip(),
        severity_explanation=data["severity_explanation"].strip(),
        next_steps=[step.strip() for step in steps],
        claims=[{"text": c["text"].strip(), "event_ids": list(c["event_ids"])} for c in claims],
    ), []
