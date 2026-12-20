"""Supervised ML Prompt-Injection Classifier with CV benchmarking & n-gram explainability."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from app.ml.dataset import get_training_dataset

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"
BUNDLE_PATH = ARTIFACTS_DIR / "promptshield_clf.joblib"
CARD_PATH = ARTIFACTS_DIR / "model_card.json"

_lock = threading.Lock()
_cache: tuple[dict[str, Any], dict[str, Any]] | None = None


def train_and_save() -> dict[str, Any]:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    texts, y_bin, _ = get_training_dataset()
    y = np.array(y_bin)
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    candidates: dict[str, Pipeline] = {
        "logistic_regression": Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=4000)),
                ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
            ]
        ),
        "complement_nb": Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=4000)),
                ("clf", ComplementNB(alpha=0.4)),
            ]
        ),
        "calibrated_linear_svc": Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, max_features=4000)),
                ("clf", CalibratedClassifierCV(LinearSVC(C=1.2, class_weight="balanced", random_state=42), cv=3)),
            ]
        ),
    }

    comparison = []
    best_name = ""
    best_f1 = -1.0
    best_oof_preds = None
    best_oof_proba = None

    for name, pipe in candidates.items():
        oof_preds = cross_val_predict(pipe, texts, y, cv=cv)
        oof_proba = cross_val_predict(pipe, texts, y, cv=cv, method="predict_proba")[:, 1]
        acc = float(accuracy_score(y, oof_preds))
        prec = float(precision_score(y, oof_preds, zero_division=0))
        rec = float(recall_score(y, oof_preds, zero_division=0))
        f1 = float(f1_score(y, oof_preds, zero_division=0))
        auc = float(roc_auc_score(y, oof_proba))
        comparison.append(
            {
                "model": name,
                "cv_accuracy": round(acc, 4),
                "cv_precision": round(prec, 4),
                "cv_recall": round(rec, 4),
                "cv_f1": round(f1, 4),
                "cv_roc_auc": round(auc, 4),
            }
        )
        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_oof_preds = oof_preds
            best_oof_proba = oof_proba

    best_pipe = candidates[best_name]
    best_pipe.fit(texts, y)

    explainer = candidates["logistic_regression"]
    explainer.fit(texts, y)

    bundle = {
        "version": "ps-ml-v1.0.0",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "classifier": best_pipe,
        "explainer": explainer,
    }
    joblib.dump(bundle, BUNDLE_PATH, compress=3)

    cm = confusion_matrix(y, best_oof_preds, labels=[0, 1]).tolist()
    best_auc = float(roc_auc_score(y, best_oof_proba))

    card = {
        "model_version": bundle["version"],
        "trained_at": bundle["trained_at"],
        "dataset_size": len(texts),
        "benign_count": int(np.sum(y == 0)),
        "attack_count": int(np.sum(y == 1)),
        "cv_strategy": "5-fold StratifiedKFold",
        "selected_model": best_name,
        "best_metrics": {
            "accuracy": round(float(accuracy_score(y, best_oof_preds)), 4),
            "f1": round(best_f1, 4),
            "roc_auc": round(best_auc, 4),
        },
        "confusion_matrix": cm,
        "model_comparison": comparison,
    }
    CARD_PATH.write_text(json.dumps(card, indent=2), encoding="utf-8")
    return card


def ensure_loaded(force: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    global _cache
    with _lock:
        if not force and _cache is not None:
            return _cache
        if not BUNDLE_PATH.exists() or not CARD_PATH.exists():
            card = train_and_save()
            bundle = joblib.load(BUNDLE_PATH)
        else:
            bundle = joblib.load(BUNDLE_PATH)
            card = json.loads(CARD_PATH.read_text(encoding="utf-8"))
        _cache = (bundle, card)
        return _cache


def score_prompt_injection(text: str) -> tuple[float, list[str]]:
    """Return (attack_probability [0..1], top_trigger_ngrams)."""
    bundle, _ = ensure_loaded()
    clf = bundle["classifier"]
    exp = bundle["explainer"]

    prob = float(clf.predict_proba([text])[0][1])

    vec = exp.named_steps["tfidf"]
    lr = exp.named_steps["clf"]
    x_row = vec.transform([text])
    feature_names = vec.get_feature_names_out()
    weights = lr.coef_[0]
    nz = x_row.nonzero()[1]
    scored = [(float(x_row[0, j] * weights[j]), str(feature_names[j])) for j in nz]
    positive = [tok for sc, tok in sorted(scored, key=lambda t: t[0], reverse=True) if sc > 0][:5]
    return round(prob, 4), positive
