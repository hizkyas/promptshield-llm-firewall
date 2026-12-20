# ADR 0001: Multi-Stage Defense Pipeline (De-Obfuscation → Rules → ML → Semantic Guard → DLP)

- **Status:** Accepted
- **Date:** 2026-12-20

## Context
Single-layer regex filters are bypassed by Base64 or zero-width Unicode obfuscation, while standalone ML classifiers can miss deterministic secret patterns (`sk-`, `AKIA`) or custom compliance terms.

## Decision
Execute a deterministic-first, layered pipeline (`app/services/firewall.py`):
1. Strip zero-width characters and decode embedded Base64 segments before inspection.
2. Run OWASP LLM01–LLM07 rule patterns and custom tenant blocked terms.
3. Score with a cross-validated TF-IDF + Logistic Regression / LinearSVC classifier (`app/ml/classifier.py`).
4. Cross-check cosine similarity against a curated jailbreak vector bank (`app/ml/semantic_guard.py`).
5. Apply inbound/outbound DLP scrubbing and per-request canary token leak detection.

## Consequences
- Sub-10ms inspection overhead with zero external API dependencies.
- High recall on obfuscated attacks with full rule + n-gram explainability.
