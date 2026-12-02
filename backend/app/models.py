"""Schéma relationnel. Toute modification passe par une migration Alembic."""

from __future__ import annotations

import datetime as dt
import enum
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Severity(enum.IntEnum):
    """Même échelle que secgate ; stockée en entier pour trier et filtrer (>=)."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Scope(enum.StrEnum):
    INGEST = "ingest"  # envoyer les scans d'un seul projet
    READ = "read"  # lire tous les projets (tableau de bord)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)  # ex. Nakou03/devsecops-demo-app
    default_ref: Mapped[str] = mapped_column(String(255), default="refs/heads/main")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scans: Mapped[list[Scan]] = relationship(back_populates="project", cascade="all, delete-orphan")


class ApiToken(Base):
    """Jeton d'accès. Seule son empreinte SHA-256 est stockée : une fuite de la base
    ne donne pas de jeton utilisable."""

    __tablename__ = "api_tokens"
    __table_args__ = (
        CheckConstraint("scope IN ('ingest', 'read')", name="scope_valid"),
        CheckConstraint("scope <> 'ingest' OR project_id IS NOT NULL", name="ingest_has_project"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str] = mapped_column(String(100))
    token_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    scope: Mapped[str] = mapped_column(String(10))
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))

    project: Mapped[Project | None] = relationship()


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        # Renvoyer deux fois le même rapport ne crée pas de doublon.
        UniqueConstraint("project_id", "report_sha256", name="scans_report_unique"),
        CheckConstraint("decision IN ('pass', 'warn', 'fail')", name="decision_valid"),
        Index("scans_project_ref_time", "project_id", "ref", "generated_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    report_sha256: Mapped[str] = mapped_column(String(64))
    ref: Mapped[str | None] = mapped_column(String(255))
    commit_sha: Mapped[str | None] = mapped_column(String(64))
    event: Mapped[str | None] = mapped_column(String(50))
    run_id: Mapped[str | None] = mapped_column(String(30))
    run_attempt: Mapped[str | None] = mapped_column(String(10))
    decision: Mapped[str] = mapped_column(String(10))
    generator: Mapped[str] = mapped_column(String(50))
    generated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))
    received_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    total: Mapped[int]
    blocking: Mapped[int]
    warning: Mapped[int]
    accepted: Mapped[int]
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB)
    expired_exceptions: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    unused_exceptions: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)

    project: Mapped[Project] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="findings_scan_fingerprint"),
        CheckConstraint("severity BETWEEN 0 AND 4", name="severity_valid"),
        CheckConstraint("action IN ('none', 'warn', 'block')", name="action_valid"),
        Index("findings_fingerprint", "fingerprint"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(30))
    category: Mapped[str] = mapped_column(String(10))
    rule_id: Mapped[str] = mapped_column(String(300))
    severity: Mapped[int] = mapped_column(SmallInteger)
    title: Mapped[str] = mapped_column(Text)
    description: Mapped[str] = mapped_column(Text, default="")
    file: Mapped[str | None] = mapped_column(Text)
    line: Mapped[int | None]
    package: Mapped[str | None] = mapped_column(Text)
    installed_version: Mapped[str | None] = mapped_column(Text)
    fixed_version: Mapped[str | None] = mapped_column(Text)
    cve: Mapped[str | None] = mapped_column(String(50))
    cwe: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    confidence: Mapped[str | None] = mapped_column(String(20))
    references: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    action: Mapped[str] = mapped_column(String(10))
    matched_rules: Mapped[list[str]] = mapped_column(ARRAY(Text), default=list)
    exception: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    extra: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="findings")
