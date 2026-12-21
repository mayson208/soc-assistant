"""AI model clients behind one small interface: ``summarize(prompt) -> text``.

Backends:

- ``AnthropicLLM``: Claude through the official ``anthropic`` SDK. Costs money.
- ``FakeLLM``: canned answers for tests and demos. Never touches the network.
- An Ollama (local model) backend can be added later: write a class with the
  same ``summarize`` method and add it to ``make_client``.

Settings come from the environment or ``.env``:

    SOC_LLM_BACKEND    anthropic (default) or fake
    SOC_LLM_MODEL      Claude model id (default claude-sonnet-5-5)
    ANTHROPIC_API_KEY  your API key (never commit it)
"""

from __future__ import annotations

import os
import re
from typing import Callable, Protocol

DEFAULT_MODEL = "claude-sonnet-5-5"
DEFAULT_BACKEND = "anthropic"


class LLMError(RuntimeError):
    """The model could not give an answer (network, auth, refusal, empty reply...)."""


class LLMAuthError(LLMError):
    """The API key is missing or wrong. Retrying cannot help, so callers stop instead."""


DEFAULT_TIMEOUT_SECONDS = 120.0  # per request; the SDK default (600 s) is far too long for one summary
DEFAULT_MAX_RETRIES = 2          # SDK retries for connection errors, 429 and 5xx (with backoff)


MISSING_KEY_MESSAGE = ("No Anthropic API key found. Put ANTHROPIC_API_KEY=... in .env (see .env.example), "
                       "or use --dry-run or --backend fake to try it for free.")


def has_api_credentials() -> bool:
    """True if the environment holds a non-empty ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN."""
    return any((os.getenv(name) or "").strip() for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"))


class LLMClient(Protocol):
    """Anything that can turn a prompt into text."""

    name: str  # e.g. "anthropic:claude-sonnet-5-5" or "fake", saved with each summary

    def summarize(self, prompt: str, *, system: str | None = None) -> str:
        """Send ``prompt`` (and the trusted ``system`` instructions) and return the reply text."""
        ...


class AnthropicLLM:
    """Claude via the Anthropic API.

    The system prompt carries our instructions; the user message carries the
    incident data (including untrusted log text inside delimiters). Keeping
    them apart is part of the prompt-injection defence.
    """

    def __init__(self, model: str | None = None, api_key: str | None = None,
                 max_tokens: int = 4000, client=None, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self.model = model or os.getenv("SOC_LLM_MODEL") or DEFAULT_MODEL
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.name = f"anthropic:{self.model}"
        # The model that really answered the last request. With server-side fallback it can
        # differ from the one asked for, so summaries save this one.
        self.last_name: str | None = None
        # Tokens the last request used, so a run can report what it cost.
        self.last_usage: dict | None = None
        if client is None:
            # Without a key the SDK only fails on the first request, with a TypeError and a
            # stack trace. Check up front so the user gets one clear sentence instead.
            if not (api_key or "").strip() and not has_api_credentials():
                raise LLMAuthError(MISSING_KEY_MESSAGE)
            import anthropic  # imported here so tests and --dry-run never need it

            # With no api_key the SDK reads ANTHROPIC_API_KEY (or ANTHROPIC_AUTH_TOKEN).
            options = dict(timeout=timeout, max_retries=DEFAULT_MAX_RETRIES)
            client = anthropic.Anthropic(api_key=api_key, **options) if api_key else anthropic.Anthropic(**options)
        self._client = client

    def summarize(self, prompt: str, *, system: str | None = None) -> str:
        import anthropic

        self.last_name = None
        self.last_usage = None
        request = dict(
            model=self.model,
            max_tokens=self.max_tokens,
            messages=[{"role": "user", "content": prompt}],
            # Security logs can trip a safety classifier. If the model declines,
            # the API re-runs the request on a fallback model it picks itself.
            betas=["server-side-fallback-2026-07-01"],
            extra_body={"fallbacks": "default"},
        )
        if system:
            request["system"] = system
        try:
            response = self._client.beta.messages.create(**request)
        except anthropic.AuthenticationError as exc:
            raise LLMAuthError("The Anthropic API key is missing or wrong. Set ANTHROPIC_API_KEY in .env.") from exc
        except anthropic.PermissionDeniedError as exc:
            raise LLMAuthError(f"The Anthropic API key may not use this model or feature: {exc.message}") from exc
        except anthropic.APITimeoutError as exc:
            raise LLMError(f"The Anthropic API did not answer within {self.timeout:.0f} seconds.") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Rate limited by the Anthropic API, even after retries. Try again later.") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the Anthropic API. Check the internet connection.") from exc
        except TypeError as exc:
            # The SDK raises TypeError("Could not resolve authentication method...") when no key reaches it.
            if "authentication" in str(exc).lower():
                raise LLMAuthError(MISSING_KEY_MESSAGE) from exc
            raise
        except anthropic.AnthropicError as exc:
            raise LLMError(f"Anthropic API error: {exc}") from exc

        if response.stop_reason == "refusal":
            raise LLMError("The model declined to answer (refusal).")
        if response.stop_reason == "max_tokens":
            raise LLMError(f"The reply was cut off at max_tokens={self.max_tokens}.")
        usage = getattr(response, "usage", None)
        if usage is not None:
            self.last_usage = {"input_tokens": getattr(usage, "input_tokens", None),
                               "output_tokens": getattr(usage, "output_tokens", None)}
        answered_by = getattr(response, "model", None)
        self.last_name = f"anthropic:{answered_by}" if isinstance(answered_by, str) and answered_by else self.name
        text = "".join(block.text for block in response.content if block.type == "text")
        if not text.strip():
            raise LLMError("The model returned no text.")
        return text


def answered_by(client) -> str:
    """Name of the model that gave the last answer (falls back to the one asked for)."""
    return getattr(client, "last_name", None) or client.name


def last_usage(client) -> dict:
    """Tokens the client's last call used: {"input_tokens": n, "output_tokens": n} or {} if unknown."""
    usage = getattr(client, "last_usage", None)
    return dict(usage) if isinstance(usage, dict) else {}


class FakeLLM:
    """A pretend model for tests. Never calls a network.

    ``responses`` can be:

    - a list of strings: returned in order, one per call (an error if it runs out);
    - a function ``(prompt) -> str``;
    - ``None``: a valid answer citing the first evidence line in the prompt.

    Every prompt it receives is kept in ``self.prompts`` so tests can inspect it.
    """

    name = "fake"

    def __init__(self, responses: list[str] | Callable[[str], str] | None = None):
        self._responses = responses
        self._calls = 0
        self.prompts: list[str] = []
        self.systems: list[str | None] = []

    @property
    def calls(self) -> int:
        """How many times summarize was called."""
        return self._calls

    def summarize(self, prompt: str, *, system: str | None = None) -> str:
        self.prompts.append(prompt)
        self.systems.append(system)
        self._calls += 1
        if self._responses is None:
            return _default_fake_answer(prompt)
        if callable(self._responses):
            return self._responses(prompt)
        if self._calls > len(self._responses):
            raise LLMError("FakeLLM has no more canned responses.")
        return self._responses[self._calls - 1]


def _default_fake_answer(prompt: str) -> str:
    """A well-formed answer built from the prompt, citing the first [E<id>] tag in it.

    It has the keys of both answer shapes (incident summary and log-search answer);
    each validator ignores the keys it does not use. For incident prompts it copies
    the outcome and MITRE ids from the metadata, so the answer passes every check.
    """
    import json

    match = re.search(r"\[E(\d+)\]", prompt)
    cited = [int(match.group(1))] if match else []
    outcome = re.search(r'"outcome": "(success_observed|no_success_observed)"', prompt)
    outcome = outcome.group(1) if outcome else "unclear"
    success = re.search(r"\[E(\d+)\][^\n]* Accepted \w+ for ", prompt)
    outcome_ids = [int(success.group(1))] if outcome == "success_observed" and success else []
    mitre = re.search(r'"mitre_attack": \[([^\]]*)\]', prompt)
    mitre_ids = re.findall(r'"(T[\d.]+)"', mitre.group(1)) if mitre else []
    action = {"action": "Run with a real backend to get a real summary.", "why": "FakeLLM output.",
              "priority": "today"}
    return json.dumps({
        "title": "Fake summary",
        "summary": "FakeLLM output for testing. No real model was called.",
        "outcome": {"value": outcome, "event_ids": outcome_ids},
        "severity_explanation": "Not assessed (FakeLLM).",
        "attack_techniques": [{"id": tid, "name": tid, "why": "FakeLLM output.", "event_ids": cited}
                              for tid in mitre_ids],
        "containment": [action],
        "investigation": [action],
        "hardening": [],
        "false_positive_check": {key: "Not assessed (FakeLLM)." for key in
                                 ("likely_benign_explanation", "evidence_for", "evidence_against",
                                  "how_to_confirm")},
        "confidence": {"level": "low", "reason": "FakeLLM output."},
        "data_gaps": ["FakeLLM does not read the logs."],
        "claims": [{"text": "The first evidence line is part of this incident.", "event_ids": cited}],
        "answer": "FakeLLM output for testing. No real model was called.",
        "found": bool(cited),
    })


BACKENDS = ("anthropic", "fake")


def make_client(backend: str | None = None, model: str | None = None) -> LLMClient:
    """Build the client named by ``backend`` (or SOC_LLM_BACKEND, default anthropic)."""
    backend = (backend or os.getenv("SOC_LLM_BACKEND") or DEFAULT_BACKEND).lower()
    if backend == "anthropic":
        return AnthropicLLM(model=model)
    if backend == "fake":
        return FakeLLM()
    # Room for later: if backend == "ollama": return OllamaLLM(model=model)
    raise ValueError(f"Unknown LLM backend {backend!r}. Choose one of: {', '.join(BACKENDS)}")
