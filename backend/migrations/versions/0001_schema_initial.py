"""schema initial

Revision ID: 0001
Revises:
Create Date: 2026-12-02 09:45:57.956760

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "projects",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("default_ref", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    op.create_table(
        "api_tokens",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(length=100), nullable=False),
        sa.Column("token_sha256", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=10), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("scope <> 'ingest' OR project_id IS NOT NULL", name="ingest_has_project"),
        sa.CheckConstraint("scope IN ('ingest', 'read')", name="scope_valid"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_sha256"),
    )
    op.create_table(
        "scans",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("report_sha256", sa.String(length=64), nullable=False),
        sa.Column("ref", sa.String(length=255), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=True),
        sa.Column("event", sa.String(length=50), nullable=True),
        sa.Column("run_id", sa.String(length=30), nullable=True),
        sa.Column("run_attempt", sa.String(length=10), nullable=True),
        sa.Column("decision", sa.String(length=10), nullable=False),
        sa.Column("generator", sa.String(length=50), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("blocking", sa.Integer(), nullable=False),
        sa.Column("warning", sa.Integer(), nullable=False),
        sa.Column("accepted", sa.Integer(), nullable=False),
        sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("expired_exceptions", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("unused_exceptions", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.CheckConstraint("decision IN ('pass', 'warn', 'fail')", name="decision_valid"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "report_sha256", name="scans_report_unique"),
    )
    op.create_index("scans_project_ref_time", "scans", ["project_id", "ref", "generated_at"], unique=False)
    op.create_table(
        "findings",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("tool", sa.String(length=30), nullable=False),
        sa.Column("category", sa.String(length=10), nullable=False),
        sa.Column("rule_id", sa.String(length=300), nullable=False),
        sa.Column("severity", sa.SmallInteger(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("file", sa.Text(), nullable=True),
        sa.Column("line", sa.Integer(), nullable=True),
        sa.Column("package", sa.Text(), nullable=True),
        sa.Column("installed_version", sa.Text(), nullable=True),
        sa.Column("fixed_version", sa.Text(), nullable=True),
        sa.Column("cve", sa.String(length=50), nullable=True),
        sa.Column("cwe", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("confidence", sa.String(length=20), nullable=True),
        sa.Column("references", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("action", sa.String(length=10), nullable=False),
        sa.Column("matched_rules", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("exception", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("extra", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint("action IN ('none', 'warn', 'block')", name="action_valid"),
        sa.CheckConstraint("severity BETWEEN 0 AND 4", name="severity_valid"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id", "fingerprint", name="findings_scan_fingerprint"),
    )
    op.create_index("findings_fingerprint", "findings", ["fingerprint"], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("findings_fingerprint", table_name="findings")
    op.drop_table("findings")
    op.drop_index("scans_project_ref_time", table_name="scans")
    op.drop_table("scans")
    op.drop_table("api_tokens")
    op.drop_table("projects")
