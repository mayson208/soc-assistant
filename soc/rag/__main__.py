"""Command line: build the search index, then ask questions about the logs.

    python -m soc.rag index data/soc.db                       # chunk + embed every event (local, free)
    python -m soc.rag ask data/soc.db "What did 1.2.3.4 do?" --dry-run   # show the prompt, call nothing
    python -m soc.rag ask data/soc.db "Who logged in as root?"           # ask the AI (costs money)
    python -m soc.rag ask data/soc.db "..." --backend fake               # pretend model, free

Embedding runs on this computer (sentence-transformers, CPU); the first index
run downloads the model (~90 MB). Only ``ask`` without ``--dry-run`` calls an AI
model, and it sends the shown log lines to it. Exit code 2 means the answer
failed its checks twice.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

from soc.db import connect
from soc.llm.client import BACKENDS, LLMError, make_client
from soc.rag.ask import AskResult, ask
from soc.rag.embed import DEFAULT_EMBEDDER, make_embedder
from soc.rag.index import RagIndexError, build_index, load_index, vectors_path_for
from soc.rag.search import EVENT_TYPES, Filters, find_dates, find_ips


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(prog="python -m soc.rag", description="Search the logs and ask questions.")
    commands = parser.add_subparsers(dest="command", required=True)

    index_cmd = commands.add_parser("index", help="build (or rebuild) the search index")
    index_cmd.add_argument("db", help="SQLite database after python -m soc.ingest")
    index_cmd.add_argument("--embedder", default=DEFAULT_EMBEDDER,
                           help="st:<sentence-transformers model> or hash (tests only) (default: %(default)s)")
    index_cmd.add_argument("--batch-size", type=int, default=128)
    index_cmd.add_argument("--vectors", help="vectors file (default: next to the database, <name>.rag.npz)")

    ask_cmd = commands.add_parser("ask", help="answer a question about the logs")
    ask_cmd.add_argument("db")
    ask_cmd.add_argument("question")
    ask_cmd.add_argument("--dry-run", action="store_true", help="print the prompt; call no model")
    ask_cmd.add_argument("--ip", action="append", default=[], help="only lines from this source IP (repeatable)")
    ask_cmd.add_argument("--user", action="append", default=[], help="only lines for this user (repeatable)")
    ask_cmd.add_argument("--since", help="only lines at or after this time (ISO 8601, e.g. 2024-12-20 or "
                                         "2024-12-20T17:00:00Z)")
    ask_cmd.add_argument("--until", help="only lines at or before this time (ISO 8601)")
    ask_cmd.add_argument("--type", action="append", default=[], choices=EVENT_TYPES, dest="types",
                         help="only lines of this event type (repeatable)")
    ask_cmd.add_argument("--backend", choices=BACKENDS, help="model backend (default: SOC_LLM_BACKEND or anthropic)")
    ask_cmd.add_argument("--model", help="model id (default: SOC_LLM_MODEL or claude-sonnet-5-5)")
    ask_cmd.add_argument("--vectors", help="vectors file (default: next to the database)")
    args = parser.parse_args(argv)

    if not Path(args.db).is_file():
        print(f"No database at {args.db}. Load logs first with python -m soc.ingest.", file=sys.stderr)
        return 1
    vectors = Path(args.vectors) if args.vectors else vectors_path_for(args.db)
    conn = connect(args.db)
    try:
        if args.command == "index":
            return _index(conn, args, vectors)
        return _ask(conn, args, vectors, parser)
    finally:
        conn.close()


def _index(conn, args, vectors: Path) -> int:
    try:
        embedder = make_embedder(args.embedder, batch_size=args.batch_size)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"Indexing {args.db} with {embedder.name} ...")
    started = time.perf_counter()
    _, stats = build_index(conn, embedder, vectors)
    kinds = ", ".join(f"{n:,} {kind}" for kind, n in sorted(stats.chunks_by_kind.items()))
    print(f"{stats.events:,} events -> {stats.chunks:,} chunks ({kinds}), {stats.distinct_texts:,} distinct texts embedded.")
    print(f"Time: chunking {stats.seconds_chunking:.1f}s, embedding {stats.seconds_embedding:.1f}s, "
          f"saving {stats.seconds_saving:.1f}s, total {time.perf_counter() - started:.1f}s.")
    print(f"Saved chunk tables in {args.db} and vectors in {vectors}.")
    return 0


def _day_or_time(value: str | None, end: bool) -> str | None:
    """2024-12-20 -> start or end of that day; a full time is kept as given."""
    if value is None:
        return None
    if len(value) == 10:
        since, until = find_dates(value)
        if since is None:
            raise ValueError(f"Not a date: {value!r}")
        return until if end else since
    return value


def _ask(conn, args, vectors: Path, parser) -> int:
    bad_ips = [ip for ip in args.ip if find_ips(ip) != [ip]]
    if bad_ips:
        parser.error(f"not a valid IP address: {', '.join(bad_ips)}")
    try:
        filters = Filters(ips=args.ip, users=args.user, since=_day_or_time(args.since, False),
                          until=_day_or_time(args.until, True), event_types=args.types)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        index = load_index(conn, vectors)
    except RagIndexError as exc:
        print(exc, file=sys.stderr)
        return 1
    stale = index.stale_reason()
    if stale:
        print(f"Warning: {stale}.", file=sys.stderr)
    embedder = make_embedder(index.embedder_name)

    client = None
    if not args.dry_run:
        try:
            client = make_client(args.backend, args.model)
        except (ValueError, LLMError) as exc:
            print(exc, file=sys.stderr)
            return 1
    try:
        result = ask(index, embedder, args.question, client, filters, dry_run=args.dry_run)
    except ValueError as exc:
        parser.error(str(exc))
    return _print_result(result)


def _print_result(result: AskResult) -> int:
    r = result.retrieval
    print(f"Filters: {r.filters.describe() or 'none (search by meaning only)'}")
    for note in r.notes:
        print(f"Note: {note}")
    print(f"Found {r.candidate_chunks:,} matching chunks; showing {len(r.chunks)} chunks, "
          f"{len(r.lines)} of {r.candidate_lines} lines; {r.incidents_total} matching incident(s).")
    if result.status == "no_data":
        print(result.answer.answer)
        return 0
    if result.status == "dry_run":
        print(f"\n===== SYSTEM PROMPT =====\n{result.prompt.system}")
        print(f"\n===== USER PROMPT (~{len(result.prompt.system) + len(result.prompt.user):,} characters) =====")
        print(result.prompt.user)
        return 0
    if not result.valid:
        print(f"INVALID answer after {result.attempts} call(s) to {result.model}: {'; '.join(result.errors)}")
        return 2
    answer = result.answer
    lines = {line.event_id: line for line in r.lines}
    print(f"\nAnswer ({result.model}, {result.attempts} call(s)):\n{answer.answer}")
    if answer.claims:
        print("\nEvidence:")
        for claim in answer.claims:
            print(f"- {claim['text']}")
            for event_id in claim["event_ids"]:
                line = lines[event_id]
                print(f"    [E{event_id}] {line.source_file}:{line.line_no} {line.raw.splitlines()[0]}")
    if answer.incident_ids:
        by_id = {inc["incident_id"]: inc for inc in r.incidents}
        print("\nIncidents:")
        for inc_id in answer.incident_ids:
            inc = by_id[inc_id]
            print(f"- #{inc_id} [{inc['severity']} {inc['score']}] {inc['title']}")
    if answer.next_steps:
        print("\nNext steps:")
        for step in answer.next_steps:
            print(f"- {step}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
