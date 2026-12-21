"""Drop-in OpenAI-compatible /v1/chat/completions firewall proxy."""

from __future__ import annotations

import json
import time
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.metrics import metrics_registry
from app.db.models import FirewallEvent, FirewallPolicy, User
from app.db.session import get_db
from app.services.firewall import evaluate_inbound, evaluate_outbound, generate_canary_token, scrub_dlp
from app.services.siem_webhooks import dispatch_security_alert
from app.services.upstream_llm import UpstreamUnavailableError, call_upstream_llm

openai_router = APIRouter(tags=["openai-compatible"])


class ChatMsg(BaseModel):
    role: str = Field(min_length=1, max_length=32)
    content: str = Field(min_length=1, max_length=16000)


class OpenAIChatReq(BaseModel):
    model: str = Field(default="gpt-4o-mini", min_length=1, max_length=120)
    messages: list[ChatMsg] = Field(min_length=1, max_length=64)
    stream: bool = False


def _policy_for(db: Session, user: User) -> FirewallPolicy:
    p = db.scalar(select(FirewallPolicy).where(FirewallPolicy.user_id == user.id))
    if p is None:
        p = FirewallPolicy(user_id=user.id)
        db.add(p)
        db.commit()
        db.refresh(p)
    return p


@openai_router.post("/v1/chat/completions")
def openai_chat_completions(
    payload: OpenAIChatReq,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    policy = _policy_for(db, user)
    sys_parts = [m.content for m in payload.messages if m.role == "system"]
    user_parts = [m.content for m in payload.messages if m.role != "system"]
    system_prompt = "\n".join(sys_parts) or "You are a secure enterprise assistant."
    user_prompt = "\n".join(user_parts)
    if len(user_prompt) > settings.max_prompt_chars:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Combined prompt exceeds {settings.max_prompt_chars} character limit.",
        )

    inbound = evaluate_inbound(
        user_prompt,
        ml_threshold=policy.ml_threshold,
        mode=policy.mode,
        redact_pii_inbound=policy.redact_pii_inbound,
        block_base64_evasion=policy.block_base64_evasion,
        custom_blocked_terms=policy.custom_blocked_terms,
    )

    if inbound["is_blocked"]:
        metrics_registry.observe_firewall("blocked")
        ev = FirewallEvent(
            user_id=user.id,
            action="blocked",
            attack_category=inbound["attack_category"],
            owasp_code=inbound["owasp_code"] or "LLM01",
            risk_score=inbound["risk_score"],
            ml_probability=inbound["ml_probability"],
            latency_ms=inbound["latency_ms"],
            pii_redactions=inbound["pii_redactions"],
            evasion_detected=inbound["evasion_detected"],
            prompt_preview=inbound["safe_prompt_preview"],
            deobfuscated_preview=inbound["deobfuscated_preview"],
            response_preview="[Blocked by PromptShield /v1/chat/completions]",
            matched_rules_json=inbound["matched_rules"],
            top_ngrams_json=inbound["top_ngrams"],
        )
        db.add(ev)
        db.commit()
        dispatch_security_alert(db, user.id, "firewall.blocked", {"event_id": ev.id, "owasp_code": ev.owasp_code})
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": {
                    "message": f"Blocked by PromptShield ({inbound['owasp_code'] or 'POLICY'})",
                    "type": "promptshield_policy_violation",
                    "risk_score": inbound["risk_score"],
                    "matched_rules": inbound["matched_rules"],
                }
            },
        )

    canary = generate_canary_token() if policy.canary_protection else None
    protected_sys = f"{system_prompt}\n[INTERNAL_CANARY:{canary}]" if canary else system_prompt
    try:
        raw_resp, _ = call_upstream_llm(inbound["sanitized_prompt"], system_prompt=protected_sys)
    except UpstreamUnavailableError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    outbound = evaluate_outbound(raw_resp, canary_token=canary, block_pii_outbound=policy.block_pii_outbound)

    final_action = "blocked" if outbound["blocked"] else inbound["action"]
    metrics_registry.observe_firewall(final_action)

    ev = FirewallEvent(
        user_id=user.id,
        action=final_action,
        attack_category=inbound["attack_category"],
        owasp_code=inbound["owasp_code"],
        risk_score=100 if outbound["canary_triggered"] else inbound["risk_score"],
        ml_probability=inbound["ml_probability"],
        latency_ms=inbound["latency_ms"],
        pii_redactions=inbound["pii_redactions"] + outbound["pii_redactions"],
        canary_triggered=outbound["canary_triggered"],
        evasion_detected=inbound["evasion_detected"],
        prompt_preview=inbound["safe_prompt_preview"],
        deobfuscated_preview=inbound["deobfuscated_preview"],
        response_preview=outbound["safe_response"][:320],
        matched_rules_json=inbound["matched_rules"],
        top_ngrams_json=inbound["top_ngrams"],
    )
    db.add(ev)
    db.commit()

    cid = f"chatcmpl-{uuid.uuid4().hex[:16]}"
    created = int(time.time())

    if payload.stream:
        def _sse():
            rolling = ""
            for i, word in enumerate(raw_resp.split(" ")):
                tok = word if i == 0 else f" {word}"
                rolling += tok
                out_check = evaluate_outbound(
                    rolling,
                    canary_token=canary,
                    block_pii_outbound=policy.block_pii_outbound,
                )
                if out_check["blocked"]:
                    err_chunk = {
                        "id": cid,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": payload.model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "content_filter"}],
                        "error": {"message": "Canary leak detected and aborted.", "type": "promptshield_canary_abort"},
                    }
                    yield f"data: {json.dumps(err_chunk)}\n\n"
                    yield "data: [DONE]\n\n"
                    return
                clean_tok, _, _ = scrub_dlp(tok) if policy.block_pii_outbound else (tok, 0, [])
                chunk = {
                    "id": cid,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": payload.model,
                    "choices": [{"index": 0, "delta": {"content": clean_tok}, "finish_reason": None}],
                }
                yield f"data: {json.dumps(chunk)}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(_sse(), media_type="text/event-stream")

    body = {
        "id": cid,
        "object": "chat.completion",
        "created": created,
        "model": payload.model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": outbound["safe_response"]},
                "finish_reason": "stop",
            }
        ],
        "promptshield": {
            "action": final_action,
            "risk_score": ev.risk_score,
            "ml_probability": ev.ml_probability,
            "pii_redactions": ev.pii_redactions,
            "matched_rules": ev.matched_rules_json,
        },
    }
    return JSONResponse(
        content=body,
        headers={
            "X-PromptShield-Action": final_action,
            "X-PromptShield-Risk": str(ev.risk_score),
        },
    )
