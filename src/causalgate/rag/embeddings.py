"""Embedding providers.

* ``HashingEmbedder`` (default): deterministic feature-hashing of word unigrams, bigrams and character trigrams
  into a 384-d L2-normalised vector. No model download, fully reproducible. It captures lexical and
  morphological similarity, NOT deep semantics - benchmark reports always state which embedder was used.
* ``FastEmbedEmbedder`` (optional extra ``[fastembed]``): ONNX ``BAAI/bge-small-en-v1.5`` via FastEmbed when the
  model can be downloaded or is present in the local cache.
"""

from __future__ import annotations

import hashlib
import logging
import math
import re
from collections import defaultdict
from functools import lru_cache
from itertools import pairwise
from typing import Protocol

import numpy as np

log = logging.getLogger(__name__)

DIM = 384
_WORD = re.compile(r"[a-z0-9]+")
_STOP = frozenset(
    "a an the and or of to in on for is are was were be been it its this that with as at by from can could "
    "do does did i you we they he she my our your their me us them what which who how when where why will would "
    "should may might must shall have has had not no yes if then than so such".split()
)


def _stem(w: str) -> str:
    for suf in ("ingly", "edly", "ing", "ies", "ied", "ed", "es", "s", "ly"):
        if len(w) > len(suf) + 2 and w.endswith(suf):
            return w[: -len(suf)] + ("y" if suf in ("ies", "ied") else "")
    return w


def tokenize(text: str) -> list[str]:
    return [_stem(w) for w in _WORD.findall(text.lower()) if w not in _STOP]


def _bucket(feature: str) -> tuple[int, float]:
    h = hashlib.blake2b(feature.encode(), digest_size=8).digest()
    idx = int.from_bytes(h[:4], "little") % DIM
    sign = 1.0 if h[4] & 1 else -1.0
    return idx, sign


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, text: str) -> np.ndarray: ...

    def embed_many(self, texts: list[str]) -> np.ndarray: ...


class HashingEmbedder:
    name = "hashing-v1-384"
    dim = DIM

    @lru_cache(maxsize=8192)  # noqa: B019 - instance is a long-lived singleton
    def _cached(self, text: str) -> bytes:
        toks = tokenize(text)
        feats: dict[str, float] = defaultdict(float)
        for t in toks:
            feats[f"w:{t}"] += 1.0
            if len(t) >= 4:
                padded = f"#{t}#"
                for i in range(len(padded) - 2):
                    feats[f"c:{padded[i : i + 3]}"] += 0.25
        for a, b in pairwise(toks):
            feats[f"b:{a}_{b}"] += 0.75
        vec = np.zeros(DIM, dtype=np.float32)
        for f, c in feats.items():
            idx, sign = _bucket(f)
            vec[idx] += sign * (1.0 + math.log(c)) if c >= 1 else sign * c
        norm = float(np.linalg.norm(vec))
        if norm > 0:
            vec /= norm
        return vec.tobytes()

    def embed(self, text: str) -> np.ndarray:
        return np.frombuffer(self._cached(text), dtype=np.float32)

    def embed_many(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros((0, DIM), dtype=np.float32)
        return np.vstack([self.embed(t) for t in texts])


class FastEmbedEmbedder:  # pragma: no cover - requires the optional extra and a model download
    dim = DIM

    def __init__(self, model: str):
        from fastembed import TextEmbedding

        self._model = TextEmbedding(model_name=model)
        self.name = f"fastembed:{model}"

    def embed(self, text: str) -> np.ndarray:
        return self.embed_many([text])[0]

    def embed_many(self, texts: list[str]) -> np.ndarray:
        arr = np.array(list(self._model.embed(texts)), dtype=np.float32)
        norms = np.linalg.norm(arr, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return arr / norms


def build_embedder(kind: str, model: str) -> Embedder:
    if kind == "fastembed":
        try:
            return FastEmbedEmbedder(model)
        except Exception as e:  # pragma: no cover
            log.warning("FastEmbed unavailable (%s); falling back to the hashing embedder", type(e).__name__)
    return HashingEmbedder()
