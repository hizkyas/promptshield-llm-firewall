# ADR 0002: Rolling-Buffer SSE Stream Inspection for Canary & Secret Aborts

- **Status:** Accepted
- **Date:** 2026-12-20

## Context
Buffering an entire LLM response before DLP inspection breaks streaming UX, while checking individual tokens misses multi-token secrets (`ps_canary_...` or `sk-proj-...`).

## Decision
Maintain a rolling buffer across emitted SSE tokens in `app/services/rag_scanner.py` and `/v1/chat/completions` (`stream=True`), evaluating `evaluate_outbound` incrementally and aborting the stream immediately if a canary token is detected.

## Consequences
- Preserves low time-to-first-token streaming while preventing system-prompt canary exfiltration mid-stream.
