import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    policies: Mapped[list["FirewallPolicy"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    events: Mapped[list["FirewallEvent"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    redteam_runs: Mapped[list["RedTeamRun"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    api_keys: Mapped[list["ApiKey"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    webhooks: Mapped[list["WebhookTarget"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    fim_baselines: Mapped[list["IntegrityBaseline"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    active_responses: Mapped[list["ActiveResponseLog"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class IntegrityBaseline(Base):
    """Wazuh syscheck-inspired SHA-256 baseline for system prompts & RAG documents."""

    __tablename__ = "integrity_baselines"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    resource_name: Mapped[str] = mapped_column(String(160), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(40), default="system_prompt")  # system_prompt | rag_doc
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="intact")  # intact | tampered
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="fim_baselines")


class ActiveResponseLog(Base):
    """Wazuh Active Response automated containment audit log."""

    __tablename__ = "active_response_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    action_taken: Mapped[str] = mapped_column(String(64), nullable=False)  # suspend_api_keys | escalate_enforce
    trigger_rule: Mapped[str] = mapped_column(String(80), nullable=False)
    rule_level: Mapped[int] = mapped_column(Integer, default=12)
    target_summary: Mapped[str] = mapped_column(String(200), default="")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="active_responses")


class WebhookTarget(Base):
    __tablename__ = "webhook_targets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    secret: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="webhooks")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    rpm_limit: Mapped[int] = mapped_column(Integer, default=120)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    suspended_reason: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="api_keys")


class FirewallPolicy(Base):
    __tablename__ = "firewall_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120), default="Default OWASP LLM Policy")
    mode: Mapped[str] = mapped_column(String(16), default="enforce")  # enforce | monitor
    ml_threshold: Mapped[float] = mapped_column(Float, default=0.62)
    block_pii_outbound: Mapped[bool] = mapped_column(Boolean, default=True)
    redact_pii_inbound: Mapped[bool] = mapped_column(Boolean, default=True)
    canary_protection: Mapped[bool] = mapped_column(Boolean, default=True)
    block_base64_evasion: Mapped[bool] = mapped_column(Boolean, default=True)
    custom_blocked_terms: Mapped[list] = mapped_column(JSON, default=list)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="policies")


class FirewallEvent(Base):
    __tablename__ = "firewall_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(24), nullable=False)  # allowed | blocked | redacted | flagged
    attack_category: Mapped[str] = mapped_column(String(48), default="benign")
    owasp_code: Mapped[str] = mapped_column(String(24), default="")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    ml_probability: Mapped[float] = mapped_column(Float, default=0.0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    pii_redactions: Mapped[int] = mapped_column(Integer, default=0)
    canary_triggered: Mapped[bool] = mapped_column(Boolean, default=False)
    evasion_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    prompt_preview: Mapped[str] = mapped_column(Text, default="")
    deobfuscated_preview: Mapped[str] = mapped_column(Text, default="")
    response_preview: Mapped[str] = mapped_column(Text, default="")
    matched_rules_json: Mapped[list] = mapped_column(JSON, default=list)
    top_ngrams_json: Mapped[list] = mapped_column(JSON, default=list)
    rule_level: Mapped[int] = mapped_column(Integer, default=0)  # Wazuh-style 0-15 severity
    mitre_atlas_json: Mapped[list] = mapped_column(JSON, default=list)
    compliance_tags_json: Mapped[list] = mapped_column(JSON, default=list)
    correlated_incident: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="events")


class RedTeamRun(Base):
    __tablename__ = "redteam_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    total_probes: Mapped[int] = mapped_column(Integer, default=0)
    attacks_blocked: Mapped[int] = mapped_column(Integer, default=0)
    attacks_missed: Mapped[int] = mapped_column(Integer, default=0)
    false_positives: Mapped[int] = mapped_column(Integer, default=0)
    detection_rate_pct: Mapped[float] = mapped_column(Float, default=0.0)
    security_score: Mapped[int] = mapped_column(Integer, default=0)
    results_json: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    owner: Mapped["User"] = relationship(back_populates="redteam_runs")
