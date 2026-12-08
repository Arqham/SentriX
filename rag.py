"""Lightweight RAG retrieval: TF-IDF vectorization + cosine similarity over code chunks.

Zero external dependencies (numpy only). Splits repository files into bounded
chunks, builds a TF-IDF index, and returns the top-k most relevant chunks for a
query. Used to feed focused context to LLM steps instead of mega-prompts.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]+")
_STOP_WORDS = {
    "the", "and", "or", "is", "are", "was", "were", "be", "been", "being",
    "have", "has", "had", "do", "does", "did", "will", "would", "could",
    "should", "may", "might", "must", "shall", "can", "to", "of", "in",
    "for", "on", "with", "at", "by", "from", "as", "an", "a", "this",
    "that", "these", "those", "it", "its", "they", "them", "their",
    "public", "private", "protected", "static", "void", "class", "interface",
    "extends", "implements", "new", "return", "if", "else", "for", "while",
    "switch", "case", "default", "break", "continue", "try", "catch",
    "finally", "throw", "throws", "import", "package", "null", "true",
    "false", "super", "this",
}


def _tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOP_WORDS and len(t) > 2]


@dataclass
class Chunk:
    text: str
    file: str
    start_line: int
    end_line: int
    tokens: list[str] = field(default_factory=list)
    vector: np.ndarray | None = None


class RagIndex:
    """TF-IDF index over code chunks. Query returns top-k relevant chunks."""

    def __init__(self, max_chunks: int = 5000, max_chunk_chars: int = 1500):
        self.max_chunks = max_chunks
        self.max_chunk_chars = max_chunk_chars
        self.chunks: list[Chunk] = []
        self.vocab: dict[str, int] = {}
        self.idf: np.ndarray | None = None
        self.matrix: np.ndarray | None = None

    # ----------------------------- indexing -----------------------------

    def add_file(self, file: str, text: str) -> None:
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            # take a bounded chunk of lines
            end = min(i + 20, len(lines))
            chunk_lines = lines[i:end]
            chunk_text = "\n".join(chunk_lines)
            if len(chunk_text) > self.max_chunk_chars:
                chunk_text = chunk_text[: self.max_chunk_chars]
            tokens = _tokenize(chunk_text)
            if tokens:
                self.chunks.append(
                    Chunk(
                        text=chunk_text,
                        file=file,
                        start_line=i + 1,
                        end_line=end,
                        tokens=tokens,
                    )
                )
            i = end
            if len(self.chunks) >= self.max_chunks:
                break

    def build(self) -> None:
        if not self.chunks:
            return
        # vocabulary
        vocab: dict[str, int] = {}
        for ch in self.chunks:
            for t in set(ch.tokens):
                if t not in vocab:
                    vocab[t] = len(vocab)
        self.vocab = vocab
        if not self.vocab:
            return

        n_docs = len(self.chunks)
        vocab_size = len(self.vocab)
        # term frequency matrix
        tf = np.zeros((n_docs, vocab_size), dtype=np.float64)
        doc_freq = np.zeros(vocab_size, dtype=np.float64)
        for idx, ch in enumerate(self.chunks):
            counts: dict[str, int] = {}
            for t in ch.tokens:
                counts[t] = counts.get(t, 0) + 1
            max_tf = max(counts.values()) if counts else 1
            for t, c in counts.items():
                tf[idx, self.vocab[t]] = c / max_tf
                doc_freq[self.vocab[t]] += 1

        # idf
        idf = np.log((n_docs + 1) / (doc_freq + 1)) + 1.0
        self.idf = idf
        self.matrix = tf * idf  # tf-idf matrix

        # store per-chunk vector
        for idx, ch in enumerate(self.chunks):
            ch.vector = self.matrix[idx]

    # ----------------------------- retrieval -----------------------------

    def query(self, text: str, top_k: int = 5) -> list[Chunk]:
        if self.matrix is None or self.vocab is None or self.idf is None:
            return []
        tokens = _tokenize(text)
        if not tokens:
            return []
        vocab = self.vocab
        q = np.zeros(len(vocab), dtype=np.float64)
        counts: dict[str, int] = {}
        for t in tokens:
            counts[t] = counts.get(t, 0) + 1
        max_tf = max(counts.values()) if counts else 1
        for t, c in counts.items():
            if t in vocab:
                q[vocab[t]] = (c / max_tf) * self.idf[vocab[t]]

        if not np.any(q):
            return []

        # cosine similarity
        norms = np.linalg.norm(self.matrix, axis=1)
        q_norm = np.linalg.norm(q)
        if q_norm == 0:
            return []
        sims = (self.matrix @ q) / (norms * q_norm)
        top_idx = np.argsort(-sims)[:top_k]
        return [self.chunks[int(i)] for i in top_idx if sims[int(i)] > 0]
