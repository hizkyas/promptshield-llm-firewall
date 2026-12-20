# ADR 0003: SHA-256 Hashed API Keys & OpenAI-Compatible Drop-In Proxy

- **Status:** Accepted
- **Date:** 2026-12-20

## Context
Enterprise teams want to adopt PromptShield by changing a single `base_url` + `api_key` in existing OpenAI SDK clients without rewriting application code.

## Decision
Expose `/v1/chat/completions` (`app/api/openai_compat.py`) accepting `X-API-Key` or `Authorization: Bearer ps_live_...`, storing only the `SHA-256` digest and short prefix in `api_keys` alongside per-key sliding-window RPM rate limits.

## Consequences
- Raw API keys are never persisted in the database; compromised DB dumps cannot impersonate active gateways.
