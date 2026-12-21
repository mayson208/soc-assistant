"""Command line: write AI summaries for saved incidents.

    python -m soc.llm data/soc.db --dry-run            # print the prompts, call nothing
    python -m soc.llm data/soc.db --incident 3         # one incident
    python -m soc.llm data/soc.db --limit 10           # the 10 worst incidents without a summary
    python -m soc.llm data/soc.db --backend fake       # pretend model, for trying it out free

Calling a real model costs money, so by default only the 5 worst incidents
that have no valid summary of their current evidence are sent. Incidents that
correlation marked as noise are skipped. Exit code 2 means at least one
summary failed its checks twice and was saved as invalid.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from dotenv import load_dotenv

from soc.correlate import load_incidents
from soc.db import connect
from soc.llm.client import BACKENDS, LLMAuthError, LLMError, make_client
from soc.llm.prompts import prompt_for_incident, terminal_safe
from soc.llm.summaries import has_current_valid_summary, is_noise, summarize_incident

DEFAULT_LIMIT = 5


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Explain incidents in plain English with an AI model.")
    parser.add_argument("db", help="SQLite database after python -m soc.correlate")
    parser.add_argument("--incident", type=int, help="summarize only this incident id")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT,
                        help="most incidents to summarize, worst first (default: %(default)s)")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the prompts that would be sent; call no model, save nothing")
    parser.add_argument("--force", action="store_true",
                        help="redo incidents that already have a valid summary (and allow a noise incident with --incident)")
    parser.add_argument("--backend", choices=BACKENDS, help="model backend (default: SOC_LLM_BACKEND or anthropic)")
    parser.add_argument("--model", help="model id (default: SOC_LLM_MODEL or claude-sonnet-5-5)")
    args = parser.parse_args(argv)

    if args.limit < 1:
        parser.error("--limit must be 1 or more")
    if not Path(args.db).is_file():
        print(f"No database at {args.db}. Load logs first with python -m soc.ingest.", file=sys.stderr)
        return 1

    conn = connect(args.db)
    try:
        incidents = load_incidents(conn)
        if not incidents:
            print("No incidents in the database. Run python -m soc.correlate first.", file=sys.stderr)
            return 1
        if args.incident is not None:
            chosen = [inc for inc in incidents if inc.id == args.incident]
            if not chosen:
                print(f"No incident with id {args.incident}.", file=sys.stderr)
                return 1
            if is_noise(chosen[0]) and not args.force:
                print(f"Incident {args.incident} is marked as noise and is not summarized (use --force).")
                return 0
        else:
            todo = [inc for inc in incidents if not is_noise(inc)]
            if not (args.force or args.dry_run):
                todo = [inc for inc in todo if not has_current_valid_summary(conn, inc)]
            todo.sort(key=lambda inc: (-inc.score, inc.start_time, inc.id))
            chosen = todo[: args.limit]
            if not chosen:
                print("Nothing to summarize: every incident is noise or already has a valid summary "
                      "(use --force to redo).")
                return 0

        if args.dry_run:
            return _print_prompts(conn, chosen)

        try:
            client = make_client(args.backend, args.model)
        except (ValueError, LLMError) as exc:
            print(exc, file=sys.stderr)
            return 1
        print(f"Summarizing {len(chosen)} incident(s) with {client.name}")
        invalid = 0
        tokens_in = tokens_out = 0
        for incident in chosen:
            try:
                result = summarize_incident(conn, incident, client)
            except LLMAuthError as exc:  # the same for every incident: stop now, nothing is saved
                print(f"Stopped: {exc}", file=sys.stderr)
                return 1
            tokens_in += result.input_tokens or 0
            tokens_out += result.output_tokens or 0
            lines = f"{result.shown_lines}/{result.total_lines} lines"
            if result.valid:
                print(f"- #{incident.id} [{incident.severity}] valid ({result.attempts} call(s), {lines}, "
                      f"{result.model}): {terminal_safe(result.summary.title)}")
            else:
                invalid += 1
                kept = " (kept the earlier valid summary)" if result.kept_previous else ""
                print(f"- #{incident.id} [{incident.severity}] INVALID after {result.attempts} calls{kept}: "
                      f"{terminal_safe('; '.join(result.errors))}")
        if tokens_in or tokens_out:
            print(f"Tokens: {tokens_in:,} in, {tokens_out:,} out (saved per summary in the summaries table).")
        print(f"{len(chosen) - invalid} valid, {invalid} invalid. Saved to {args.db} (table summaries).")
        return 2 if invalid else 0
    finally:
        conn.close()


def _print_prompts(conn, incidents) -> int:
    """Print the system prompt once, then each incident's prompt."""
    first = True
    for incident in incidents:
        prompt = prompt_for_incident(conn, incident)
        if first:
            print("===== SYSTEM PROMPT (same for every incident) =====")
            print(prompt.system)
            first = False
        print(f"\n===== INCIDENT #{incident.id} [{incident.severity} {incident.score}] "
              f"{prompt.shown_lines - prompt.context_lines} of {prompt.total_lines} evidence lines shown "
              f"+ {prompt.context_lines} context, {prompt.omitted_lines} omitted, "
              f"~{len(prompt.system) + len(prompt.user)} characters =====")
        print(terminal_safe(prompt.user))
    return 0


if __name__ == "__main__":
    sys.exit(main())
