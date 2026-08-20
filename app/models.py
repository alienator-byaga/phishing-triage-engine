"""Core database schema.

Design notes:
- UUID primary keys (safe to expose in API responses, no sequential-ID leakage
  across tenants).
- `tenant_id` is present on every tenant-scoped table and indexed; in production
  this is additionally enforced with Postgres Row-Level Security policies so a
  bug in application-layer filtering can't leak one tenant's data to another.
- `extracted_indicators` / raw vendor responses are stored as JSONB rather than
  normalized columns, since threat-intel payload shapes vary by vendor and
  evolve independently of this schema.
- Full email bodies are NOT stored by default (see README §3.1.6) — only
  derived, non-reversible-to-full-content fields.
"""
import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class MailProvider(str, enum.Enum):
    MICROSOFT_365 = "microsoft_365"
    GOOGLE_WORKSPACE = "google_workspace"


class IngestionSource(str, enum.Enum):
    BACKGROUND_SCAN = "background_scan"
    EMPLOYEE_REPORT = "employee_report"


class Verdict(str, enum.Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK_PHISHING = "HIGH_RISK_PHISHING"


class RecommendedAction(str, enum.Enum):
    NONE = "NONE"
    MOVE_TO_JUNK = "MOVE_TO_JUNK"
    QUARANTINE_AND_PURGE = "QUARANTINE_AND_PURGE"


class AnalysisStatus(str, enum.Enum):
    PENDING = "pending"
    SCANNING = "scanning"
    SCORED = "scored"
    ACTION_TAKEN = "action_taken"
    FAILED = "failed"


class IndicatorType(str, enum.Enum):
    URL = "url"
    DOMAIN = "domain"
    FILE_HASH = "file_hash"
    SENDER_ADDRESS = "sender_address"
    SENDER_IP = "sender_ip"


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = _uuid_pk()
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    mail_provider: Mapped[MailProvider] = mapped_column(Enum(MailProvider), nullable=False)

    # Per-tenant app registration, not a single shared mega-privileged app
    # (see README §3.1.5). Actual secret values live in a secrets manager;
    # this column stores only the reference/identifier.
    graph_tenant_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    graph_app_registration_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    google_workspace_customer_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    auto_remediation_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    quarantine_only_mode: Mapped[bool] = mapped_column(
        Boolean, default=True, doc="If true, high-risk tier quarantines instead of hard-deleting."
    )
    threshold_suspicious: Mapped[int] = mapped_column(Integer, default=40)
    threshold_malicious: Mapped[int] = mapped_column(Integer, default=75)

    api_key_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    email_analyses: Mapped[list["EmailAnalysis"]] = relationship(back_populates="tenant")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="tenant")

    __table_args__ = (Index("ix_tenants_mail_provider", "mail_provider"),)


class EmailAnalysis(Base):
    __tablename__ = "email_analyses"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)

    internet_message_id: Mapped[str] = mapped_column(String(998), nullable=False)  # RFC 5322 max header length
    subject: Mapped[str | None] = mapped_column(String(998), nullable=True)
    sender_address: Mapped[str | None] = mapped_column(String(320), nullable=True)
    sender_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    recipient_mailbox_id: Mapped[str | None] = mapped_column(
        String(255), nullable=True, doc="Provider-native mailbox/message identifier for the FIRST copy seen."
    )

    ingestion_source: Mapped[IngestionSource] = mapped_column(Enum(IngestionSource), nullable=False)
    reporting_employee_email: Mapped[str | None] = mapped_column(String(320), nullable=True)

    status: Mapped[AnalysisStatus] = mapped_column(
        Enum(AnalysisStatus), nullable=False, default=AnalysisStatus.PENDING
    )

    # --- Header authenticity ---
    spf_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dkim_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    dmarc_result: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sender_domain_age_days: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # --- Aggregated scan payload fed to / returned from the LLM agent ---
    raw_scan_results: Mapped[dict] = mapped_column(JSONB, default=dict)

    # --- LLM verdict ---
    phishing_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verdict: Mapped[Verdict | None] = mapped_column(Enum(Verdict), nullable=True)
    threat_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[float | None] = mapped_column(nullable=True)
    false_positive_risk: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommended_action: Mapped[RecommendedAction | None] = mapped_column(
        Enum(RecommendedAction), nullable=True
    )

    action_taken_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    tenant_wide_purge_triggered: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    tenant: Mapped["Tenant"] = relationship(back_populates="email_analyses")
    indicators: Mapped[list["ThreatIndicator"]] = relationship(back_populates="email_analysis")

    __table_args__ = (
        # Idempotency: never process the same message twice for the same tenant.
        Index("ux_tenant_message", "tenant_id", "internet_message_id", unique=True),
        Index("ix_email_analyses_status", "status"),
        Index("ix_email_analyses_verdict", "verdict"),
        Index("ix_email_analyses_created_at", "created_at"),
    )


class ThreatIndicator(Base):
    """Normalized, cross-tenant-shareable indicators of compromise (IOCs).

    IOCs (a malicious URL or file hash) are not customer-confidential, so this
    table intentionally supports a *global* lookup by (type, value) in addition
    to per-analysis association — this is what powers the shared threat-intel
    cache described in README §3.2.
    """

    __tablename__ = "threat_indicators"

    id: Mapped[uuid.UUID] = _uuid_pk()
    email_analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("email_analyses.id", ondelete="CASCADE"), nullable=True
    )

    indicator_type: Mapped[IndicatorType] = mapped_column(Enum(IndicatorType), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False)

    is_malicious: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    vendor_source: Mapped[str | None] = mapped_column(String(64), nullable=True)  # e.g. "virustotal"
    vendor_verdict_raw: Mapped[dict] = mapped_column(JSONB, default=dict)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_checked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    cache_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    email_analysis: Mapped["EmailAnalysis"] = relationship(back_populates="indicators")

    __table_args__ = (
        Index("ux_indicator_type_value", "indicator_type", "normalized_value", unique=True),
        Index("ix_indicators_malicious", "is_malicious"),
    )


class AuditLog(Base):
    """Immutable audit trail — every remediation action, every purge, every
    notification is logged here for customer-facing audit export and SOC 2."""

    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = _uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    email_analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("email_analyses.id", ondelete="SET NULL"), nullable=True
    )

    event_type: Mapped[str] = mapped_column(String(64), nullable=False)  # e.g. "purge_executed"
    actor: Mapped[str] = mapped_column(String(255), nullable=False)  # "system" | employee email | admin id
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)

    mailboxes_affected: Mapped[int] = mapped_column(Integer, default=0)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    tenant: Mapped["Tenant"] = relationship(back_populates="audit_logs")

    __table_args__ = (
        Index("ix_audit_logs_tenant_created", "tenant_id", "created_at"),
        Index("ix_audit_logs_event_type", "event_type"),
    )
