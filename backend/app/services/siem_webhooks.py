"""SIEM (CEF / JSONL) formatter and HMAC-SHA256 signed outbound webhook alerts."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)


def format_cef_event(ev: Any) -> str:
    """Format a FirewallEvent in ArcSight Common Event Format (CEF)."""
    severity = 9 if ev.risk_score >= 70 else 6 if ev.risk_score >= 40 else 3
    safe_name = (ev.attack_category or "benign").replace("|", "\\|")
    rules = ",".join(ev.matched_rules_json or [])
    ext = (
        f"act={ev.action} cs1={ev.owasp_code or 'NONE'} cs1Label=OWASP "
        f"cn1={ev.risk_score} cn1Label=RiskScore cs2={rules} cs2Label=MatchedRules"
    )
    return f"CEF:0|PromptShield|LLMFirewall|1.1.0|{ev.action}|{safe_name}|{severity}|{ext}"


def sign_webhook(secret: str, raw: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def dispatch_security_alert(db: Session, user_id: str, event_type: str, payload: dict[str, Any]) -> int:
    from app.db.models import WebhookTarget

    targets = list(
        db.scalars(
            select(WebhookTarget).where(WebhookTarget.user_id == user_id, WebhookTarget.is_active.is_(True))
        ).all()
    )
    if not targets:
        return 0
    raw = json.dumps({"event": event_type, "timestamp": datetime.now(timezone.utc).isoformat(), "data": payload}).encode("utf-8")
    sent = 0
    for t in targets:
        try:
            resp = httpx.post(
                t.url,
                content=raw,
                headers={"Content-Type": "application/json", "X-PromptShield-Signature": sign_webhook(t.secret, raw)},
                timeout=3.0,
            )
            if 200 <= resp.status_code < 300:
                sent += 1
        except Exception as exc:
            logger.warning("Webhook %s failed: %s", t.url, exc)
    return sent
