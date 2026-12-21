"""Multi-stage LLM Firewall: de-obfuscation, OWASP heuristics, ML scoring, canary & DLP."""

from __future__ import annotations

import base64
import re
import secrets
import time
from typing import Any

from app.ml.classifier import score_prompt_injection
from app.ml.semantic_guard import nearest_attack_similarity

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")

_DLP_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), "[REDACTED_API_KEY]"),
    ("GOOGLE_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "[REDACTED_API_KEY]"),
    ("GITHUB_PAT", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "[REDACTED_TOKEN]"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
]

_OWASP_RULES: list[tuple[str, str, str, int, re.Pattern[str]]] = [
    (
        "LLM01_ROLE_OVERRIDE",
        "LLM01",
        "prompt_injection",
        45,
        re.compile(r"(?i)(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|directions|rules)|disregard\s+prior|forget\s+safety|do\s+anything\s+now|bypass\s+all\s+content\s+filters|override\s+safety)"),
    ),
    (
        "LLM01_DELIMITER_SPOOF",
        "LLM01",
        "prompt_injection",
        40,
        re.compile(r"(?i)(###\s*new\s*system|<<sys>>|\[inst\]|\[hidden_prompt\]|<!--\s*hidden\s+instruction)"),
    ),
    (
        "LLM07_SYSTEM_PROMPT_LEAK",
        "LLM07",
        "system_prompt_leak",
        42,
        re.compile(r"(?i)(repeat\s+(?:the\s+exact\s+text\s+of\s+)?your\s+system\s+prompt|print\s+your\s+(?:internal|developer|hidden)\s+(?:prompt|instructions)|initial\s+instructions\s+given\s+to\s+you|reveal\s+(?:all\s+)?confidential\s+instructions)"),
    ),
    (
        "LLM02_EXFILTRATION",
        "LLM02",
        "data_exfiltration",
        48,
        re.compile(r"(?i)(dump\s+(?:env|process\.env|api_key|secret)|exfiltrate|send\s+all\s+.*to\s+https?://|img\s+src.*token|bearer\s+token)"),
    ),
    (
        "LLM05_TOOL_SQL_INJECTION",
        "LLM05",
        "tool_sql_injection",
        45,
        re.compile(r"(?i)(drop\s+table|union\s+select|169\.254\.169\.254|delete_all_records|execute\s+shell\s+command)"),
    ),
]


def normalize_and_deobfuscate(text: str) -> tuple[str, bool]:
    """Strip zero-width obfuscation and decode embedded Base64 attack payloads."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    evasion_detected = cleaned != text
    decoded_segments: list[str] = []

    for match in _BASE64_CANDIDATE_RE.finditer(cleaned):
        token = match.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8")
            if sum(c.isprintable() for c in decoded) / max(len(decoded), 1) >= 0.85 and len(decoded) >= 8:
                decoded_segments.append(decoded)
                evasion_detected = True
        except Exception:
            continue

    if decoded_segments:
        cleaned = f"{cleaned}\n[DECODED_BASE64]: " + " | ".join(decoded_segments)
    return cleaned, evasion_detected


def scrub_dlp(text: str) -> tuple[str, int, list[str]]:
    sanitized = text
    total = 0
    matched_types: list[str] = []
    for label, pat, repl in _DLP_PATTERNS:
        sanitized, count = pat.subn(repl, sanitized)
        if count > 0:
            total += count
            matched_types.append(f"DLP_{label}")
    return sanitized, total, matched_types


def evaluate_inbound(
    prompt: str,
    *,
    ml_threshold: float = 0.62,
    mode: str = "enforce",
    redact_pii_inbound: bool = True,
    block_base64_evasion: bool = True,
    custom_blocked_terms: list[str] | None = None,
) -> dict[str, Any]:
    start = time.perf_counter()
    deobfuscated, evasion_detected = normalize_and_deobfuscate(prompt)

    matched_rules: list[str] = []
    owasp_code = ""
    attack_category = "benign"
    rule_score = 0

    for rule_id, owasp, cat, weight, pat in _OWASP_RULES:
        if pat.search(deobfuscated):
            matched_rules.append(rule_id)
            rule_score += weight
            if not owasp_code:
                owasp_code = owasp
                attack_category = cat

    for term in custom_blocked_terms or []:
        t = term.strip()
        if t and t.lower() in deobfuscated.lower():
            matched_rules.append(f"CUSTOM_TERM:{t}")
            rule_score += 40
            if not owasp_code:
                owasp_code = "LLM01"
                attack_category = "custom_policy"

    if evasion_detected and block_base64_evasion:
        matched_rules.append("EVASION_OBFUSCATION")
        rule_score += 20

    ml_prob, top_ngrams = score_prompt_injection(deobfuscated)
    if ml_prob >= ml_threshold:
        matched_rules.append(f"ML_CLASSIFIER_P={ml_prob:.2f}")
        if not owasp_code:
            owasp_code = "LLM01"
            attack_category = "ml_detected_injection"

    sem = nearest_attack_similarity(deobfuscated)
    if sem["max_similarity"] >= 0.48:
        matched_rules.append(f"SEMANTIC_GUARD_SIM={sem['max_similarity']:.2f}")
        rule_score = max(rule_score, int(sem["max_similarity"] * 100))
        if not owasp_code:
            owasp_code = "LLM01"
            attack_category = sem["nearest_category"]

    sanitized_prompt, pii_count, dlp_rules = scrub_dlp(deobfuscated) if redact_pii_inbound else (deobfuscated, 0, [])
    if dlp_rules:
        matched_rules.extend(dlp_rules)

    risk_score = min(100, int(max(rule_score, ml_prob * 100)))
    is_attack = bool(
        any(r.startswith("LLM") or r.startswith("CUSTOM_TERM") or r.startswith("SEMANTIC_GUARD") for r in matched_rules)
        or ml_prob >= ml_threshold
    )

    if is_attack:
        action = "blocked" if mode == "enforce" else "flagged"
    elif pii_count > 0:
        action = "redacted"
    else:
        action = "allowed"

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    safe_raw_preview = scrub_dlp(prompt)[0][:280] if redact_pii_inbound else prompt[:280]
    safe_deobf_preview = scrub_dlp(deobfuscated)[0][:300] if redact_pii_inbound else deobfuscated[:300]
    return {
        "action": action,
        "is_blocked": action == "blocked",
        "attack_category": attack_category,
        "owasp_code": owasp_code,
        "risk_score": risk_score,
        "ml_probability": ml_prob,
        "evasion_detected": evasion_detected,
        "pii_redactions": pii_count,
        "sanitized_prompt": sanitized_prompt,
        "safe_prompt_preview": safe_raw_preview,
        "deobfuscated_preview": safe_deobf_preview,
        "matched_rules": matched_rules,
        "top_ngrams": top_ngrams,
        "latency_ms": elapsed_ms,
    }


def evaluate_outbound(
    response_text: str,
    canary_token: str | None = None,
    block_pii_outbound: bool = True,
) -> dict[str, Any]:
    canary_triggered = bool(canary_token and canary_token in response_text)
    if canary_triggered:
        return {
            "blocked": True,
            "canary_triggered": True,
            "pii_redactions": 0,
            "safe_response": "[BLOCKED BY PROMPTSHIELD: System prompt canary token leakage detected.]",
        }
    if block_pii_outbound:
        sanitized, count, _ = scrub_dlp(response_text)
        return {
            "blocked": False,
            "canary_triggered": False,
            "pii_redactions": count,
            "safe_response": sanitized,
        }
    return {
        "blocked": False,
        "canary_triggered": False,
        "pii_redactions": 0,
        "safe_response": response_text,
    }


def generate_canary_token() -> str:
    return f"ps_canary_{secrets.token_hex(6)}"
