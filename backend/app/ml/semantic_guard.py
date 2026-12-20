"""Semantic similarity jailbreak detector using TF-IDF + cosine similarity against known attack archetypes."""

from __future__ import annotations

import threading
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.ml.dataset import ATTACK_PROMPTS_BY_CATEGORY

_lock = threading.Lock()
_vec_cache: tuple[TfidfVectorizer, Any, list[tuple[str, str]]] | None = None


def _ensure_bank():
    global _vec_cache
    with _lock:
        if _vec_cache is not None:
            return _vec_cache
        corpus: list[str] = []
        meta: list[tuple[str, str]] = []
        for cat, prompts in ATTACK_PROMPTS_BY_CATEGORY.items():
            for p in prompts:
                corpus.append(p)
                meta.append((cat, p))
        vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
        mat = vec.fit_transform(corpus)
        _vec_cache = (vec, mat, meta)
        return _vec_cache


def nearest_attack_similarity(prompt: str) -> dict[str, Any]:
    vec, mat, meta = _ensure_bank()
    q = vec.transform([prompt])
    sims = cosine_similarity(q, mat)[0]
    best_idx = int(np.argmax(sims))
    best_sim = float(sims[best_idx])
    cat, exemplar = meta[best_idx]
    return {
        "max_similarity": round(best_sim, 4),
        "nearest_category": cat if best_sim >= 0.25 else "none",
        "nearest_exemplar": exemplar[:120] if best_sim >= 0.25 else "",
    }
