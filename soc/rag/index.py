"""Build and load the search index.

Where things live:

- In the SQLite database (tables owned by this step, rebuilt by every index run):
  ``rag_chunks`` (one row per chunk, with its event ids), ``rag_chunk_events``
  (event id -> chunk id, for exact IP / user / time lookups), ``rag_texts``
  (the distinct embedding texts) and ``rag_meta`` (model name, when built, ...).
- In a numpy file next to the database (``data/soc.db`` -> ``data/soc.rag.npz``,
  gitignored): one vector per distinct chunk text. Many chunks share a text, so
  ``rag_chunks.vec_row`` points at their shared vector.

No FAISS needed: the full OpenSSH log has ~5,700 distinct texts, and comparing a
question with all of them is one small matrix product.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from soc.rag.chunks import (
    HOST_GAP_SECONDS, IP_GAP_SECONDS, IP_MAX_SPAN_SECONDS, MAX_CHUNK_LINES, SESSION_GAP_SECONDS, Chunk,
    build_chunks, load_event_rows,
)
from soc.rag.embed import Embedder

RAG_SCHEMA = """
CREATE TABLE IF NOT EXISTS rag_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rag_chunks (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,      -- session, ip_window or host_window
    key         TEXT NOT NULL,      -- what the lines were grouped on
    start_time  TEXT,               -- ISO 8601 UTC of the first line
    end_time    TEXT,
    src_ips     TEXT NOT NULL,      -- JSON list
    users       TEXT NOT NULL,      -- JSON list
    event_types TEXT NOT NULL,      -- JSON {event_type: lines}
    event_ids   TEXT NOT NULL,      -- JSON list of events.id, file order
    n_lines     INTEGER NOT NULL,
    vec_row     INTEGER NOT NULL    -- row of this chunk's text in the vectors file / rag_texts
);
CREATE TABLE IF NOT EXISTS rag_chunk_events (
    event_id INTEGER NOT NULL,
    chunk_id INTEGER NOT NULL,
    PRIMARY KEY (event_id, chunk_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rag_texts (
    vec_row INTEGER PRIMARY KEY,
    text    TEXT NOT NULL
);
"""


class RagIndexError(RuntimeError):
    """The search index is missing, from another database, or built with another model."""


def vectors_path_for(db_path: str | Path) -> Path:
    """``data/soc.db`` -> ``data/soc.rag.npz``."""
    return Path(db_path).with_suffix(".rag.npz")


def ensure_rag_tables(conn: sqlite3.Connection) -> None:
    with conn:
        conn.executescript(RAG_SCHEMA)


def _events_fingerprint(conn: sqlite3.Connection) -> dict:
    count, max_id = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM events").fetchone()
    return {"events_count": count, "events_max_id": max_id}


@dataclass
class RagIndex:
    """The loaded index: chunk tables live in ``conn``, vectors in memory."""

    conn: sqlite3.Connection
    vectors: np.ndarray            # (distinct texts, dim), rows of length 1
    meta: dict = field(default_factory=dict)

    @property
    def embedder_name(self) -> str:
        return self.meta["embedder"]

    def stale_reason(self) -> str | None:
        """Why the index no longer matches the events table, or None if it does."""
        now = _events_fingerprint(self.conn)
        if now["events_count"] != self.meta.get("events_count") or now["events_max_id"] != self.meta.get("events_max_id"):
            return (f"the events table changed since indexing ({self.meta.get('events_count')} -> "
                    f"{now['events_count']} events); run python -m soc.rag index again")
        return None


@dataclass
class BuildStats:
    chunks: int = 0
    chunks_by_kind: dict = field(default_factory=dict)
    distinct_texts: int = 0
    events: int = 0
    seconds_chunking: float = 0.0
    seconds_embedding: float = 0.0
    seconds_saving: float = 0.0

    @property
    def seconds_total(self) -> float:
        return self.seconds_chunking + self.seconds_embedding + self.seconds_saving


def build_index(conn: sqlite3.Connection, embedder: Embedder, vectors_path: str | Path | None = None,
                ) -> tuple[RagIndex, BuildStats]:
    """Chunk every event, embed the chunk texts, and save the index (replacing any old one).

    ``vectors_path=None`` keeps the vectors in memory only (tests, ``:memory:`` databases).
    """
    stats = BuildStats()
    started = time.perf_counter()
    rows = load_event_rows(conn)
    chunks = build_chunks(rows)
    stats.events, stats.chunks = len(rows), len(chunks)
    for chunk in chunks:
        stats.chunks_by_kind[chunk.kind] = stats.chunks_by_kind.get(chunk.kind, 0) + 1
    texts = list(dict.fromkeys(chunk.text for chunk in chunks))  # distinct, first-seen order
    row_of = {text: row for row, text in enumerate(texts)}
    stats.distinct_texts = len(texts)
    stats.seconds_chunking = time.perf_counter() - started

    started = time.perf_counter()
    vectors = embedder.embed(texts) if texts else np.zeros((0, embedder.dim), dtype=np.float32)
    stats.seconds_embedding = time.perf_counter() - started

    started = time.perf_counter()
    meta = {
        "index_id": uuid.uuid4().hex,
        "embedder": embedder.name,
        "dim": int(vectors.shape[1]) if vectors.ndim == 2 else embedder.dim,
        "chunks": len(chunks),
        "vectors": len(texts),
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "settings": {"session_gap_s": SESSION_GAP_SECONDS, "ip_gap_s": IP_GAP_SECONDS,
                     "ip_max_span_s": IP_MAX_SPAN_SECONDS, "host_gap_s": HOST_GAP_SECONDS,
                     "max_chunk_lines": MAX_CHUNK_LINES},
        **_events_fingerprint(conn),
    }
    if vectors_path is not None:
        _save_vectors(Path(vectors_path), vectors, meta["index_id"])
    _save_tables(conn, chunks, texts, row_of, meta)
    stats.seconds_saving = time.perf_counter() - started
    return RagIndex(conn, vectors, meta), stats


def _save_vectors(path: Path, vectors: np.ndarray, index_id: str) -> None:
    """Write the vectors file atomically (a half-written file never replaces a good one)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as handle:
        np.savez(handle, vectors=vectors.astype(np.float32), index_id=np.array(index_id))
    os.replace(tmp, path)


def _save_tables(conn: sqlite3.Connection, chunks: list[Chunk], texts: list[str], row_of: dict[str, int],
                 meta: dict) -> None:
    ensure_rag_tables(conn)
    with conn:
        for table in ("rag_chunk_events", "rag_chunks", "rag_texts", "rag_meta"):
            conn.execute(f"DELETE FROM {table}")  # table names are constants
        conn.executemany("INSERT INTO rag_texts (vec_row, text) VALUES (?, ?)", list(enumerate(texts)))
        for chunk_id, chunk in enumerate(chunks, start=1):
            chunk.id = chunk_id
        conn.executemany(
            "INSERT INTO rag_chunks (id, kind, key, start_time, end_time, src_ips, users, event_types, "
            "event_ids, n_lines, vec_row) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ((c.id, c.kind, c.key, c.start_time, c.end_time, json.dumps(c.src_ips), json.dumps(c.users),
              json.dumps(c.event_types), json.dumps(c.event_ids), len(c.event_ids), row_of[c.text])
             for c in chunks),
        )
        conn.executemany("INSERT OR IGNORE INTO rag_chunk_events (event_id, chunk_id) VALUES (?, ?)",
                         ((event_id, c.id) for c in chunks for event_id in c.event_ids))
        conn.executemany("INSERT INTO rag_meta (key, value) VALUES (?, ?)",
                         [(key, json.dumps(value)) for key, value in meta.items()])


def load_meta(conn: sqlite3.Connection) -> dict:
    """The saved index settings, or {} if there is no index."""
    ensure_rag_tables(conn)
    return {key: json.loads(value) for key, value in conn.execute("SELECT key, value FROM rag_meta")}


def load_index(conn: sqlite3.Connection, vectors_path: str | Path) -> RagIndex:
    """Load the index for this database. Raises RagIndexError if it is missing or does not match."""
    meta = load_meta(conn)
    path = Path(vectors_path)
    if not meta:
        raise RagIndexError("No search index in this database. Run: python -m soc.rag index <db>")
    if not path.is_file():
        raise RagIndexError(f"The vectors file {path} is missing. Run: python -m soc.rag index <db>")
    with np.load(path) as data:
        vectors, index_id = data["vectors"], str(data["index_id"])
    if index_id != meta["index_id"]:
        raise RagIndexError(f"{path} belongs to a different index build. Run: python -m soc.rag index <db>")
    if len(vectors) != meta["vectors"]:
        raise RagIndexError(f"{path} has {len(vectors)} vectors, expected {meta['vectors']}. Re-run the index.")
    return RagIndex(conn, vectors, meta)
