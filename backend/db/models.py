"""
VerifyFix Relational Schema (Phase A — Core Scan Tables).

Uses ``JSON().with_variant(JSONB(), "postgresql")`` so models use native
PostgreSQL JSONB in production while remaining runnable on SQLite in tests.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.engine import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """Application user (supports local password auth now and GitHub OAuth later)."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    email: Mapped[Optional[str]] = mapped_column(String(320), nullable=True, unique=True, index=True)
    password_hash: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)

    # Ready for GitHub OAuth 2.0 (Phase B2)
    github_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, unique=True, index=True)
    github_login: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    name: Mapped[str] = mapped_column(String(255), nullable=False, default="VerifyFix User")
    avatar_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    integrations: Mapped[List["UserIntegration"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )
    refresh_tokens: Mapped[List["RefreshToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="raise"
    )


class UserIntegration(Base):
    """Encrypted external provider credentials (e.g. GitHub PAT or OAuth token)."""

    __tablename__ = "user_integrations"
    __table_args__ = (
        UniqueConstraint("user_id", "provider", name="uq_user_integration_provider"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="github")
    auth_method: Mapped[str] = mapped_column(String(32), nullable=False, default="pat")  # 'pat' | 'oauth'
    encrypted_access_token: Mapped[str] = mapped_column(Text, nullable=False)
    token_last4: Mapped[str] = mapped_column(String(8), nullable=False, default="")
    scopes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    user: Mapped["User"] = relationship(back_populates="integrations")


class RefreshToken(Base):
    """Hashed refresh tokens enabling rotation and server-side revocation."""

    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    user: Mapped["User"] = relationship(back_populates="refresh_tokens")


class Scan(Base):
    """Top-level vulnerability scan record."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    repo_owner: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_name: Mapped[str] = mapped_column(String(255), nullable=False)
    branch_name: Mapped[str] = mapped_column(String(255), nullable=False, default="main")

    execution_step: Mapped[str] = mapped_column(String(64), nullable=False, default="INITIALIZED")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="running", index=True)
    completed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    target_diff: Mapped[str] = mapped_column(Text, nullable=False, default="")
    file_tree: Mapped[str] = mapped_column(Text, nullable=False, default="")
    analyzed_context_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")

    summary: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False, default=dict)
    rag_context: Mapped[Dict[str, str]] = mapped_column(JSONType, nullable=False, default=dict)
    logs: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    started_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    completed_at: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    files: Mapped[List["ScanFile"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="selectin"
    )
    findings: Mapped[List["Finding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="selectin"
    )
    events: Mapped[List["ScanEvent"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", lazy="raise"
    )


class ScanFile(Base):
    """Ingested changed/dependency source files stored separately from Scan rows."""

    __tablename__ = "scan_files"
    __table_args__ = (
        UniqueConstraint("scan_id", "file_path", "file_kind", name="uq_scan_file_path_kind"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    file_kind: Mapped[str] = mapped_column(String(32), nullable=False)  # 'changed' | 'dependency'
    language: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")

    scan: Mapped["Scan"] = relationship(back_populates="files")


class Finding(Base):
    """Normalized vulnerability candidate, verdict, and remediation item."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scan_stage", "scan_id", "stage"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fixture_key: Mapped[Optional[str]] = mapped_column(String(512), nullable=True, index=True)

    cwe_id: Mapped[str] = mapped_column(String(64), nullable=False, default="UNKNOWN")
    title: Mapped[str] = mapped_column(String(512), nullable=False, default="Unknown Vulnerability")
    language: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False, default="unknown")
    function_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    line_start: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    line_end: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    line_range: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # 'discovered' | 'pruned' | 'confirmed' | 'secure' | 'inconclusive' | 'harness_error'
    stage: Mapped[str] = mapped_column(String(32), nullable=False, default="discovered")
    severity: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    confidence: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    source_to_sink_trace: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    suspect_code: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    root_cause: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    execution_proof: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    patch_diff: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    defense_in_depth: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    harness_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    retry_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Preserve extra agent metadata cleanly across schema evolutions
    extra_metadata: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False, default=dict)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    scan: Mapped["Scan"] = relationship(back_populates="findings")


class ScanEvent(Base):
    """Ordered SSE events persisted for replay and Last-Event-ID reconnect."""

    __tablename__ = "scan_events"
    __table_args__ = (
        UniqueConstraint("scan_id", "seq", name="uq_scan_event_seq"),
        Index("ix_scan_events_scan_seq", "scan_id", "seq"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["Scan"] = relationship(back_populates="events")
