"""SQLAlchemy ORM models for security telemetry, policies, and benchmark runs."""

from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _new_id() -> str:
    return uuid4().hex[:16]


class SecurityPolicy(Base):
    """Configurable security gateway policy defining thresholds and enforcement actions."""

    __tablename__ = "security_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    block_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=70)
    flag_threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=35)
    redact_pii: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    redact_secrets: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    block_on_critical_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enable_obfuscation_penalty: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    enable_ml_classifier: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    max_prompt_length: Mapped[int] = mapped_column(Integer, nullable=False, default=16000)
    category_weights_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    custom_block_terms_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    custom_allow_terms_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    disabled_rules_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )


class SecurityEvent(Base):
    """Persisted inspection or gateway proxy event for analytics and forensics."""

    __tablename__ = "security_events"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    mode: Mapped[str] = mapped_column(String(24), nullable=False, default="scan")
    direction: Mapped[str] = mapped_column(String(24), nullable=False, default="inbound")
    raw_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    sanitized_prompt: Mapped[str] = mapped_column(Text, nullable=False)
    response_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    sanitized_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    verdict: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    primary_category: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    categories_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    category_scores_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    matches_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    obfuscation_flags_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    ml_similarity_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    policy_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    policy_name: Mapped[str] = mapped_column(String(64), nullable=False, default="Balanced")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    client_app: Mapped[str] = mapped_column(String(64), nullable=False, default="cipheron-console")


class BenchmarkRun(Base):
    """Stores summary results of dataset benchmark evaluations."""

    __tablename__ = "benchmark_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_id)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, index=True)
    policy_name: Mapped[str] = mapped_column(String(64), nullable=False)
    datasets_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    total_samples: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    true_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    true_negatives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_negatives: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    avg_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
