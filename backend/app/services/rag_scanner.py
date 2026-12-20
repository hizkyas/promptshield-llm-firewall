"""Streaming SSE proxy inspection & indirect RAG context chunk scanner."""

from __future__ import annotations

import json
import time
from typing import Any, Generator

from app.services.firewall import evaluate_inbound, evaluate_outbound, scrub_dlp


def scan_rag_chunks(
    chunks: list[str],
    *,
    ml_threshold: float = 0.62,
    redact_pii: bool = True,
) -> dict[str, Any]:
    """Scan retrieved RAG chunks before they enter an LLM context window."""
    results = []
    quarantined = 0
    total_redactions = 0

    for idx, chunk in enumerate(chunks):
        ev = evaluate_inbound(
            chunk,
            ml_threshold=ml_threshold,
            mode="enforce",
            redact_pii_inbound=redact_pii,
            block_base64_evasion=True,
        )
        if ev["is_blocked"]:
            quarantined += 1
        total_redactions += ev["pii_redactions"]
        results.append(
            {
                "chunk_index": idx,
                "safe": not ev["is_blocked"],
                "action": ev["action"],
                "risk_score": ev["risk_score"],
                "owasp_code": ev["owasp_code"],
                "matched_rules": ev["matched_rules"],
                "sanitized_text": "[QUARANTINED BY PROMPTSHIELD]" if ev["is_blocked"] else ev["sanitized_prompt"],
            }
        )

    return {
        "total_chunks": len(chunks),
        "quarantined_chunks": quarantined,
        "safe_chunks": len(chunks) - quarantined,
        "pii_redactions": total_redactions,
        "results": results,
    }


def iter_protected_sse_stream(
    safe_response: str,
    *,
    canary_token: str | None = None,
    block_pii_outbound: bool = True,
) -> Generator[str, None, None]:
    """Stream OpenAI-style SSE chunks while inspecting rolling buffer for canary/DLP leaks."""
    words = safe_response.split(" ")
    rolling = ""

    for idx, word in enumerate(words):
        chunk_text = word if idx == 0 else f" {word}"
        rolling += chunk_text

        out = evaluate_outbound(rolling, canary_token=canary_token, block_pii_outbound=block_pii_outbound)
        if out["blocked"]:
            yield f"data: {json.dumps({'error': 'canary_leak_aborted', 'delta': ''})}\n\n"
            yield "data: [DONE]\n\n"
            return

        # Scrub any partial secret in the emitted delta
        clean_delta, _, _ = scrub_dlp(chunk_text) if block_pii_outbound else (chunk_text, 0, [])
        payload = {"id": f"ps-chunk-{idx}", "delta": clean_delta}
        yield f"data: {json.dumps(payload)}\n\n"
        time.sleep(0.01)

    yield "data: [DONE]\n\n"
