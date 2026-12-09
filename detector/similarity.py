"""Exact character n-gram Jaccard similarity between large sets of short texts.

MinHash would estimate the same quantity. With tens of thousands of short
messages the exact value is affordable, and an exact value is what a leakage
proof needs: "no training message has Jaccard >= t with any test message" is
then a statement about the data, not about a sketch.

Texts become binary n-gram incidence rows. |A n B| for every pair in a block is
one sparse matrix product; Jaccard follows from the row sizes. Blocks keep the
dense intermediate bounded.
"""

from __future__ import annotations

from typing import Sequence

import numpy as np
import scipy.sparse as sp
from sklearn.feature_extraction.text import CountVectorizer

from .textnorm import shingle_text

NGRAM = 5


def fit_vectorizer(texts: Sequence[str], n: int = NGRAM) -> CountVectorizer:
    vectorizer = CountVectorizer(analyzer="char", ngram_range=(n, n), binary=True, lowercase=False, dtype=np.float32)
    vectorizer.fit([shingle_text(t, n) for t in texts])
    return vectorizer


def incidence(vectorizer: CountVectorizer, texts: Sequence[str], n: int = NGRAM) -> sp.csr_matrix:
    """Binary rows over the fitted vocabulary, plus one out-of-vocabulary count.

    N-grams unseen at fit time are still part of a text's shingle set, so they
    must count towards its size or Jaccard would be overstated. ``sizes`` below
    therefore comes from the true shingle set, not from the matrix row.
    """

    return vectorizer.transform([shingle_text(t, n) for t in texts]).tocsr()


def shingle_sizes(texts: Sequence[str], n: int = NGRAM) -> np.ndarray:
    sizes = np.empty(len(texts), dtype=np.float32)
    for index, text in enumerate(texts):
        padded = shingle_text(text, n)
        sizes[index] = len({padded[i : i + n] for i in range(len(padded) - n + 1)})
    return sizes


def pairs_above(
    left: sp.csr_matrix,
    left_sizes: np.ndarray,
    right: sp.csr_matrix,
    right_sizes: np.ndarray,
    threshold: float,
    *,
    block: int = 256,
    symmetric: bool = False,
) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return ``(i, j, jaccard)`` arrays for every pair with Jaccard >= ``threshold``.

    With ``symmetric=True`` the two operands are the same matrix and only pairs
    with ``i < j`` are produced.
    """

    right_t = right.T.tocsr()
    out_i: list[np.ndarray] = []
    out_j: list[np.ndarray] = []
    out_v: list[np.ndarray] = []
    columns = np.arange(right.shape[0])[None, :]
    for start in range(0, left.shape[0], block):
        stop = min(start + block, left.shape[0])
        inter = (left[start:stop] @ right_t).toarray()
        union = left_sizes[start:stop, None] + right_sizes[None, :] - inter
        with np.errstate(divide="ignore", invalid="ignore"):
            jac = np.where(union > 0, inter / union, 0.0).astype(np.float32)
        if symmetric:
            # keep the strict upper triangle of the global matrix
            jac[columns <= np.arange(start, stop)[:, None]] = 0.0
        hit_rows, hit_cols = np.nonzero(jac >= threshold)
        out_i.append((hit_rows + start).astype(np.int64))
        out_j.append(hit_cols.astype(np.int64))
        out_v.append(jac[hit_rows, hit_cols])
    if not out_i:
        return np.empty(0, np.int64), np.empty(0, np.int64), np.empty(0, np.float32)
    return np.concatenate(out_i), np.concatenate(out_j), np.concatenate(out_v)


def max_similarity(
    left: sp.csr_matrix,
    left_sizes: np.ndarray,
    right: sp.csr_matrix,
    right_sizes: np.ndarray,
    *,
    block: int = 512,
    exclude_self: bool = False,
) -> tuple[np.ndarray, np.ndarray]:
    """For every left row, the highest Jaccard to any right row and its index."""

    best = np.zeros(left.shape[0], dtype=np.float32)
    arg = np.full(left.shape[0], -1, dtype=np.int64)
    right_t = right.T.tocsr()
    for start in range(0, left.shape[0], block):
        stop = min(start + block, left.shape[0])
        inter = (left[start:stop] @ right_t).toarray()
        union = left_sizes[start:stop, None] + right_sizes[None, :] - inter
        with np.errstate(divide="ignore", invalid="ignore"):
            jac = np.where(union > 0, inter / union, 0.0)
        if exclude_self:
            jac[np.arange(stop - start), np.arange(start, stop)] = -1.0
        if right.shape[0]:
            arg[start:stop] = jac.argmax(axis=1)
            best[start:stop] = jac.max(axis=1)
    return best, arg


class UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        parent = self.parent
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:
            parent[x], x = root, parent[x]
        return root

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # deterministic: the smaller index becomes the root
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb
