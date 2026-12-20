"""AI incident summaries: explain each incident in plain English, citing its log lines.

Rules find the attacks; the AI only explains them. Every answer is checked:
it must be valid JSON and may only cite evidence lines of its own incident.
"""

from soc.llm.client import AnthropicLLM, FakeLLM, LLMClient, LLMError, make_client
from soc.llm.prompts import IncidentPrompt, build_prompt, prompt_for_incident
from soc.llm.summaries import (
    SummaryResult, ensure_summaries_table, has_current_valid_summary, incident_key, is_noise, load_summary,
    save_summary, summarize_incident, summarize_prompt,
)
from soc.llm.validate import Summary, parse_summary

__all__ = ["AnthropicLLM", "FakeLLM", "IncidentPrompt", "LLMClient", "LLMError", "Summary",
           "SummaryResult", "build_prompt", "ensure_summaries_table", "has_current_valid_summary",
           "incident_key", "is_noise", "load_summary", "make_client", "parse_summary",
           "prompt_for_incident", "save_summary", "summarize_incident", "summarize_prompt"]
