"""Initial VerifyFix PostgreSQL schema (scans, scan_files, findings, scan_events).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-27
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("user_id", sa.String(length=64), nullable=True),
        sa.Column("repo_owner", sa.String(length=255), nullable=False),
        sa.Column("repo_name", sa.String(length=255), nullable=False),
        sa.Column("branch_name", sa.String(length=255), nullable=False, server_default="main"),
        sa.Column("execution_step", sa.String(length=64), nullable=False, server_default="INITIALIZED"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="running"),
        sa.Column("completed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("retry_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("target_diff", sa.Text(), nullable=False, server_default=""),
        sa.Column("file_tree", sa.Text(), nullable=False, server_default=""),
        sa.Column("analyzed_context_summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("summary", JSONType, nullable=False),
        sa.Column("rag_context", JSONType, nullable=False),
        sa.Column("logs", JSONType, nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.String(length=64), nullable=True),
        sa.Column("completed_at", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scans_user_id", "scans", ["user_id"])
    op.create_index("ix_scans_status", "scans", ["status"])

    op.create_table(
        "scan_files",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(length=64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("file_path", sa.String(length=1024), nullable=False),
        sa.Column("file_kind", sa.String(length=32), nullable=False),
        sa.Column("language", sa.String(length=32), nullable=True),
        sa.Column("content", sa.Text(), nullable=False, server_default=""),
        sa.UniqueConstraint("scan_id", "file_path", "file_kind", name="uq_scan_file_path_kind"),
    )
    op.create_index("ix_scan_files_scan_id", "scan_files", ["scan_id"])

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("scan_id", sa.String(length=64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("fixture_key", sa.String(length=512), nullable=True),
        sa.Column("cwe_id", sa.String(length=64), nullable=False, server_default="UNKNOWN"),
        sa.Column("title", sa.String(length=512), nullable=False, server_default="Unknown Vulnerability"),
        sa.Column("language", sa.String(length=32), nullable=True),
        sa.Column("file_path", sa.String(length=1024), nullable=False, server_default="unknown"),
        sa.Column("function_name", sa.String(length=255), nullable=True),
        sa.Column("line_start", sa.Integer(), nullable=True),
        sa.Column("line_end", sa.Integer(), nullable=True),
        sa.Column("line_range", sa.String(length=64), nullable=True),
        sa.Column("stage", sa.String(length=32), nullable=False, server_default="discovered"),
        sa.Column("severity", sa.String(length=64), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=True),
        sa.Column("source_to_sink_trace", sa.Text(), nullable=True),
        sa.Column("suspect_code", sa.Text(), nullable=True),
        sa.Column("root_cause", sa.Text(), nullable=True),
        sa.Column("execution_proof", sa.Text(), nullable=True),
        sa.Column("patch_diff", sa.Text(), nullable=True),
        sa.Column("defense_in_depth", JSONType, nullable=False),
        sa.Column("harness_error", sa.Text(), nullable=True),
        sa.Column("retry_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("extra_metadata", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"])
    op.create_index("ix_findings_fixture_key", "findings", ["fixture_key"])
    op.create_index("ix_findings_scan_stage", "findings", ["scan_id", "stage"])

    op.create_table(
        "scan_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("scan_id", sa.String(length=64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("payload", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("scan_id", "seq", name="uq_scan_event_seq"),
    )
    op.create_index("ix_scan_events_scan_id", "scan_events", ["scan_id"])
    op.create_index("ix_scan_events_scan_seq", "scan_events", ["scan_id", "seq"])


def downgrade() -> None:
    op.drop_index("ix_scan_events_scan_seq", table_name="scan_events")
    op.drop_index("ix_scan_events_scan_id", table_name="scan_events")
    op.drop_table("scan_events")

    op.drop_index("ix_findings_scan_stage", table_name="findings")
    op.drop_index("ix_findings_fixture_key", table_name="findings")
    op.drop_table("findings")

    op.drop_index("ix_scan_files_scan_id", table_name="scan_files")
    op.drop_table("scan_files")

    op.drop_index("ix_scans_status", table_name="scans")
    op.drop_index("ix_scans_user_id", table_name="scans")
    op.drop_table("scans")
