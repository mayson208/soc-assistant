"""Log search (RAG): ask questions about the logs and get answers that cite exact lines.

Exact filters (IP, user, date, event type) find the right lines; embeddings rank
them by meaning; the AI only explains what was found, and its citations are checked.
"""

from soc.rag.ask import AskResult, Answer, RagPrompt, ask, build_rag_prompt, parse_answer
from soc.rag.chunks import Chunk, build_chunks
from soc.rag.embed import Embedder, HashEmbedder, SentenceTransformerEmbedder, make_embedder
from soc.rag.index import RagIndex, RagIndexError, build_index, load_index, vectors_path_for
from soc.rag.search import Filters, Retrieval, parse_question, retrieve

__all__ = ["Answer", "AskResult", "Chunk", "Embedder", "Filters", "HashEmbedder", "RagIndex", "RagIndexError",
           "RagPrompt", "Retrieval", "SentenceTransformerEmbedder", "ask", "build_chunks", "build_index",
           "build_rag_prompt", "load_index", "make_embedder", "parse_answer", "parse_question", "retrieve",
           "vectors_path_for"]
