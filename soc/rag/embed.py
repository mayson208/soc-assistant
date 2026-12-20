"""Turn text into vectors ("embeddings") so similar text gives similar vectors.

Two embedders share one small interface, ``embed(texts) -> array``:

- ``SentenceTransformerEmbedder``: a real model (default all-MiniLM-L6-v2, 384
  numbers per text) that runs locally on the CPU. The first run downloads the
  model (~90 MB) from Hugging Face; after that it works offline. Log text never
  leaves the machine.
- ``HashEmbedder``: a tiny pretend model for tests. It hashes words into a
  fixed-size vector, so texts that share words are close. No download, no network.

Every vector is normalized to length 1, so a dot product is the cosine similarity.
"""

from __future__ import annotations

import hashlib
import re
from typing import Protocol

import numpy as np

DEFAULT_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
DEFAULT_EMBEDDER = f"st:{DEFAULT_MODEL}"
HASH_DIM = 256

_WORD = re.compile(r"[a-z0-9_]+")


class Embedder(Protocol):
    """Anything that turns texts into normalized float32 vectors."""

    name: str  # saved with the index, e.g. "st:sentence-transformers/all-MiniLM-L6-v2" or "hash:256"
    dim: int

    def embed(self, texts: list[str]) -> np.ndarray:
        """Return an array of shape (len(texts), dim), each row of length 1."""
        ...


def _normalize(vectors: np.ndarray) -> np.ndarray:
    vectors = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(vectors, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return vectors / norms


class SentenceTransformerEmbedder:
    """A sentence-transformers model on the CPU. Loaded the first time it is used."""

    def __init__(self, model: str = DEFAULT_MODEL, batch_size: int = 128, max_seq_length: int = 128):
        self.model_name = model
        self.name = f"st:{model}"
        self.batch_size = batch_size
        self.max_seq_length = max_seq_length
        self._model = None
        self._dim: int | None = None

    def _load(self):
        if self._model is None:
            # Imported here so tests and the hash embedder never need torch.
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(self.model_name, device="cpu")
            # Chunk texts are short; a shorter limit makes CPU embedding much faster.
            self._model.max_seq_length = self.max_seq_length
            # Renamed in sentence-transformers 6; the old name warns (FutureWarning).
            get_dim = getattr(self._model, "get_embedding_dimension", None)
            if get_dim is None:
                get_dim = self._model.get_sentence_embedding_dimension
            self._dim = get_dim()
        return self._model

    @property
    def dim(self) -> int:
        self._load()
        return self._dim

    def embed(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, self.dim), dtype=np.float32)
        vectors = self._load().encode(list(texts), batch_size=self.batch_size, convert_to_numpy=True,
                                      normalize_embeddings=True, show_progress_bar=False)
        return _normalize(vectors)


class HashEmbedder:
    """Pretend embedder for tests: hashed bag of words. Deterministic, instant, offline."""

    def __init__(self, dim: int = HASH_DIM):
        self.dim = dim
        self.name = f"hash:{dim}"

    def embed(self, texts: list[str]) -> np.ndarray:
        vectors = np.zeros((len(texts), self.dim), dtype=np.float32)
        for row, text in enumerate(texts):
            for word in _WORD.findall(text.lower()):
                digest = hashlib.md5(word.encode()).digest()
                vectors[row, int.from_bytes(digest[:4], "little") % self.dim] += 1.0
        return _normalize(vectors)


def make_embedder(name: str | None = None, batch_size: int = 128) -> Embedder:
    """Build an embedder from its saved name: ``st:<model>``, ``hash`` or ``hash:<dim>``."""
    name = name or DEFAULT_EMBEDDER
    kind, _, arg = name.partition(":")
    if kind == "st":
        return SentenceTransformerEmbedder(arg or DEFAULT_MODEL, batch_size=batch_size)
    if kind == "hash":
        return HashEmbedder(int(arg) if arg else HASH_DIM)
    raise ValueError(f"Unknown embedder {name!r}. Use st:<model name> or hash.")
