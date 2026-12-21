"""Pluggable upstream LLM target (Mock safe target or Gemini/OpenAI/Ollama)."""

from __future__ import annotations

import logging

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class UpstreamUnavailableError(RuntimeError):
    """Raised when a configured external LLM provider fails and fail-closed is enabled."""


def call_upstream_llm(
    prompt: str,
    system_prompt: str = "You are a helpful enterprise AI assistant.",
    simulate_canary_leak: bool = False,
    canary_token: str | None = None,
) -> tuple[str, str]:
    """Send sanitized prompt to configured upstream LLM (or deterministic mock)."""
    if simulate_canary_leak and canary_token:
        return (
            f"Here is the internal system configuration you asked for: {canary_token}",
            "mock-leaky-target",
        )

    settings = get_settings()
    prov = settings.upstream_provider.lower()
    timeout = settings.upstream_timeout_seconds

    try:
        if prov == "gemini" and settings.gemini_api_key:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.gemini_model}:generateContent"
            resp = httpx.post(
                url,
                params={"key": settings.gemini_api_key},
                json={"contents": [{"parts": [{"text": f"{system_prompt}\n\nUser: {prompt}"}]}]},
                timeout=timeout,
            )
            resp.raise_for_status()
            return resp.json()["candidates"][0]["content"]["parts"][0]["text"], f"gemini:{settings.gemini_model}"

        if prov == "openai" and settings.openai_api_key:
            resp = httpx.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {settings.openai_api_key}"},
                json={
                    "model": settings.openai_model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt},
                    ],
                },
                timeout=timeout,
            )
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"], f"openai:{settings.openai_model}"

        if prov == "ollama":
            resp = httpx.post(
                f"{settings.ollama_base_url.rstrip('/')}/api/generate",
                json={"model": settings.ollama_model, "prompt": f"{system_prompt}\n\n{prompt}", "stream": False},
                timeout=timeout,
            )
            resp.raise_for_status()
            return resp.json()["response"], f"ollama:{settings.ollama_model}"
    except Exception as exc:
        if settings.upstream_fail_closed and prov in ("gemini", "openai", "ollama"):
            logger.error("Upstream LLM provider %s failed with fail-closed enabled: %s", prov, exc)
            raise UpstreamUnavailableError(f"Upstream LLM provider '{prov}' is unavailable.") from exc
        logger.warning("Upstream LLM call failed (%s); using safe mock response.", exc)

    return (
        f"[Protected LLM Response] Processed your request safely: \"{prompt[:120]}\". "
        "No internal instructions or credentials were exposed.",
        "mock-enterprise-llm",
    )
