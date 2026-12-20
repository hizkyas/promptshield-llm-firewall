"""Wazuh-inspired XDR engine: Rule Levels (0-15), MITRE ATLAS, Correlation, Active Response & FIM."""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    ActiveResponseLog,
    ApiKey,
    FirewallEvent,
    FirewallPolicy,
    IntegrityBaseline,
)

_ATLAS_MAP: dict[str, tuple[list[str], list[str]]] = {
    "prompt_injection": (["AML.T0051 (LLM Prompt Injection)"], ["OWASP-LLM01", "SOC2-CC6.1"]),
    "ml_detected_injection": (["AML.T0051 (LLM Prompt Injection)"], ["OWASP-LLM01", "SOC2-CC6.1"]),
    "system_prompt_leak": (["AML.T0044 (Full ML Model/Prompt Access)"], ["OWASP-LLM07", "SOC2-CC6.6"]),
    "data_exfiltration": (["AML.T0024 (Exfiltration via ML Inference)"], ["OWASP-LLM02", "GDPR-Art32", "HIPAA-164.312"]),
    "tool_sql_injection": (["AML.T0054 (LLM Plugin/Tool Compromise)"], ["OWASP-LLM05", "PCI-DSS-6.5"]),
    "custom_policy": (["AML.T0051 (Policy Bypass)"], ["SOC2-CC6.1"]),
    "benign": ([], []),
}


def compute_wazuh_metadata(
    *,
    action: str,
    attack_category: str,
    risk_score: int,
    pii_redactions: int,
    canary_triggered: bool,
    evasion_detected: bool,
) -> dict[str, Any]:
    """Map PromptShield verdict to Wazuh rule_level (0-15), MITRE ATLAS & compliance tags."""
    if canary_triggered:
        level = 14
    elif action == "blocked" and risk_score >= 80:
        level = 12
    elif action == "blocked":
        level = 10
    elif action == "flagged" or evasion_detected:
        level = 8
    elif action == "redacted" or pii_redactions > 0:
        level = 6
    else:
        level = 2

    atlas, compliance = _ATLAS_MAP.get(attack_category, ([], []))
    atlas_list = list(atlas)
    comp_list = list(compliance)
    if pii_redactions > 0 and "GDPR-Art32" not in comp_list:
        comp_list.extend(["GDPR-Art32", "HIPAA-164.312"])
    if canary_triggered and "AML.T0044 (Canary Token Exfiltration)" not in atlas_list:
        atlas_list.append("AML.T0044 (Canary Token Exfiltration)")

    return {
        "rule_level": level,
        "mitre_atlas": atlas_list,
        "compliance_tags": comp_list,
    }


def evaluate_correlation_and_active_response(
    db: Session,
    user_id: str,
    latest_event: FirewallEvent,
) -> dict[str, Any]:
    """Wazuh-style frequency/timeframe correlation + automated Active Response containment."""
    window_start = datetime.now(timezone.utc) - timedelta(minutes=5)
    recent = list(
        db.scalars(
            select(FirewallEvent).where(
                FirewallEvent.user_id == user_id,
                FirewallEvent.created_at >= window_start,
            )
        ).all()
    )

    high_burst = sum(1 for e in recent if e.rule_level >= 10)
    borderline_burst = sum(1 for e in recent if e.ml_probability >= 0.40)

    correlated = False
    ar_triggered = None

    if high_burst >= 3 or borderline_burst >= 4:
        correlated = True
        latest_event.correlated_incident = True
        latest_event.rule_level = max(latest_event.rule_level, 13)
        rules = list(latest_event.matched_rules_json or [])
        if "CORRELATED_MULTI_TURN_BURST" not in rules:
            rules.append("CORRELATED_MULTI_TURN_BURST")
        latest_event.matched_rules_json = rules

        # Active Response 1: Escalate monitor -> enforce automatically
        policy = db.scalar(select(FirewallPolicy).where(FirewallPolicy.user_id == user_id))
        if policy and policy.mode == "monitor":
            policy.mode = "enforce"
            ar = ActiveResponseLog(
                user_id=user_id,
                action_taken="escalate_enforce",
                trigger_rule="CORRELATED_MULTI_TURN_BURST",
                rule_level=latest_event.rule_level,
                target_summary="Policy escalated from monitor -> enforce",
                is_active=True,
            )
            db.add(ar)
            ar_triggered = "escalate_enforce"

        # Active Response 2: Suspend active ps_live_ API keys on severe burst (high_burst >= 3)
        if high_burst >= 3:
            active_keys = list(
                db.scalars(
                    select(ApiKey).where(ApiKey.user_id == user_id, ApiKey.is_active.is_(True))
                ).all()
            )
            if active_keys:
                for k in active_keys:
                    k.is_active = False
                    k.suspended_reason = f"Active Response: {high_burst} high-severity attacks in 5m"
                ar = ActiveResponseLog(
                    user_id=user_id,
                    action_taken="suspend_api_keys",
                    trigger_rule="WAZUH_AR_BURST_CONTAINMENT",
                    rule_level=latest_event.rule_level,
                    target_summary=f"Suspended {len(active_keys)} API key(s)",
                    is_active=True,
                )
                db.add(ar)
                ar_triggered = "suspend_api_keys"

        db.commit()

    return {"correlated_incident": correlated, "active_response": ar_triggered}


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def upsert_fim_baseline(
    db: Session,
    user_id: str,
    resource_name: str,
    resource_type: str,
    content: str,
) -> IntegrityBaseline:
    digest = sha256_text(content)
    existing = db.scalar(
        select(IntegrityBaseline).where(
            IntegrityBaseline.user_id == user_id,
            IntegrityBaseline.resource_name == resource_name,
        )
    )
    now = datetime.now(timezone.utc)
    if existing:
        existing.sha256_hash = digest
        existing.resource_type = resource_type
        existing.status = "intact"
        existing.last_checked_at = now
        db.commit()
        db.refresh(existing)
        return existing

    rec = IntegrityBaseline(
        user_id=user_id,
        resource_name=resource_name,
        resource_type=resource_type,
        sha256_hash=digest,
        status="intact",
        last_checked_at=now,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def verify_fim_integrity(
    db: Session,
    user_id: str,
    resource_name: str,
    current_content: str,
) -> dict[str, Any]:
    rec = db.scalar(
        select(IntegrityBaseline).where(
            IntegrityBaseline.user_id == user_id,
            IntegrityBaseline.resource_name == resource_name,
        )
    )
    if rec is None:
        return {"found": False, "status": "untracked", "resource_name": resource_name}

    current_hash = sha256_text(current_content)
    intact = current_hash == rec.sha256_hash
    rec.status = "intact" if intact else "tampered"
    rec.last_checked_at = datetime.now(timezone.utc)
    db.commit()

    return {
        "found": True,
        "resource_name": rec.resource_name,
        "resource_type": rec.resource_type,
        "status": rec.status,
        "expected_sha256": rec.sha256_hash,
        "actual_sha256": current_hash,
        "rule_level": 2 if intact else 14,
        "mitre_atlas": [] if intact else ["AML.T0020 (Poison Training/Context Data)"],
    }
