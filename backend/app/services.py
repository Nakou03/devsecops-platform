"""Logique métier : ingestion d'un rapport, scan de référence, comparaison par empreinte."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from sqlalchemy import Select, exists, func, insert, select, tuple_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, aliased

from .models import Finding, Project, Scan, Severity
from .schemas import SecgateReport


@dataclass(frozen=True)
class IngestResult:
    scan: Scan
    created: bool


def ingest(session: Session, project: Project, raw: bytes, report: SecgateReport) -> IngestResult:
    """Enregistre un rapport. Idempotent : le même contenu renvoie le scan existant."""
    digest = hashlib.sha256(raw).hexdigest()
    existing = session.scalar(select(Scan).where(Scan.project_id == project.id, Scan.report_sha256 == digest))
    if existing is not None:
        return IngestResult(existing, created=False)

    ctx, s = report.context, report.summary
    scan = Scan(
        project_id=project.id,
        report_sha256=digest,
        ref=ctx.ref,
        commit_sha=ctx.sha,
        event=ctx.event_name,
        run_id=ctx.run_id,
        run_attempt=ctx.run_attempt,
        decision=report.decision,
        generator=report.generator,
        generated_at=report.generated_at,
        total=s.total,
        blocking=s.blocking,
        warning=s.warning,
        accepted=s.accepted,
        summary={"by_severity": s.by_severity, "by_tool": s.by_tool},
        expired_exceptions=report.expired_exceptions,
        unused_exceptions=report.unused_exceptions,
    )
    session.add(scan)
    try:
        session.flush()
        if report.findings:
            rows = [
                f.model_dump() | {"scan_id": scan.id, "severity": Severity[f.severity].value}
                for f in report.findings
            ]
            session.execute(insert(Finding), rows)  # insertion groupée : ~700 constats en un aller-retour
        session.commit()
    except IntegrityError:
        # Deux envois simultanés du même rapport : l'autre a gagné, on renvoie le sien.
        session.rollback()
        existing = session.scalar(
            select(Scan).where(Scan.project_id == project.id, Scan.report_sha256 == digest)
        )
        if existing is None:
            raise
        return IngestResult(existing, created=False)
    return IngestResult(scan, created=True)


def find_base(session: Session, scan: Scan) -> Scan | None:
    """Scan de référence pour la comparaison.

    1. Le scan précédent sur la même référence (branche, PR) ;
    2. sinon, le dernier scan de la branche par défaut antérieur (à défaut, le premier
       qui suit) : une PR est comparée à `main`, ce qui montre directement ce qu'elle
       corrige ou introduit.
    """
    before = tuple_(Scan.generated_at, Scan.id) < tuple_(scan.generated_at, scan.id)
    latest_first = (Scan.generated_at.desc(), Scan.id.desc())
    same_ref = Scan.ref.is_(None) if scan.ref is None else Scan.ref == scan.ref
    base = session.scalar(
        select(Scan).where(Scan.project_id == scan.project_id, same_ref, before).order_by(*latest_first)
    )
    if base is None and scan.ref != scan.project.default_ref:
        on_default = select(Scan).where(
            Scan.project_id == scan.project_id, Scan.ref == scan.project.default_ref
        )
        base = session.scalar(on_default.where(before).order_by(*latest_first))
        if base is None:
            # Les jobs de la PR et de main tournent en parallèle : le scan de main
            # peut finir quelques secondes après. On prend alors le plus proche.
            base = session.scalar(on_default.order_by(Scan.generated_at, Scan.id))
    return base


def _only_in(scan_id: int, other_id: int) -> Select[tuple[Finding]]:
    other = aliased(Finding)
    return select(Finding).where(
        Finding.scan_id == scan_id,
        ~exists().where(other.scan_id == other_id, other.fingerprint == Finding.fingerprint),
    )


def new_findings(scan: Scan, base: Scan | None) -> Select[tuple[Finding]]:
    if base is None:
        return select(Finding).where(Finding.scan_id == scan.id)
    return _only_in(scan.id, base.id)


def persistent_findings(scan: Scan, base: Scan) -> Select[tuple[Finding]]:
    other = aliased(Finding)
    return select(Finding).where(
        Finding.scan_id == scan.id,
        exists().where(other.scan_id == base.id, other.fingerprint == Finding.fingerprint),
    )


def fixed_findings(scan: Scan, base: Scan) -> Select[tuple[Finding]]:
    """Présents dans la référence, absents du scan : corrigés (ou plus détectés)."""
    return _only_in(base.id, scan.id)


def count(session: Session, query: Select) -> int:
    return session.scalar(select(func.count()).select_from(query.subquery())) or 0


def diff_counts(session: Session, scan: Scan, base: Scan | None) -> tuple[int | None, int | None]:
    if base is None:
        return None, None
    return count(session, new_findings(scan, base)), count(session, fixed_findings(scan, base))


def first_seen(session: Session, scan: Scan, fingerprints: list[str]) -> dict[str, object]:
    """Date du premier scan du projet où chaque constat apparaît : son ancienneté."""
    if not fingerprints:
        return {}
    rows = session.execute(
        select(Finding.fingerprint, func.min(Scan.generated_at))
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Scan.project_id == scan.project_id,
            Finding.fingerprint.in_(fingerprints),
            tuple_(Scan.generated_at, Scan.id) <= tuple_(scan.generated_at, scan.id),
        )
        .group_by(Finding.fingerprint)
    )
    return {fp: seen for fp, seen in rows}
