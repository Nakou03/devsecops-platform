"""Routes de l'API (préfixe /api/v1)."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import ValidationError
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import services
from .config import get_settings
from .db import get_session
from .models import Finding, Project, Scan, Severity
from .schemas import (
    CategoryName,
    DiffOut,
    FindingOut,
    FindingPage,
    IngestOut,
    ProjectOut,
    ScanDetailOut,
    ScanOut,
    SecgateReport,
    SeverityName,
    TrendPoint,
    severity_name,
)
from .security import Principal, require_ingest, require_read

router = APIRouter(prefix="/api/v1")
DbSession = Annotated[Session, Depends(get_session)]
Reader = Annotated[Principal, Depends(require_read)]
Ingester = Annotated[Principal, Depends(require_ingest)]
DIFF_LIMIT = 1000


# --- Conversion -----------------------------------------------------------------


def scan_out(scan: Scan, model: type[ScanOut] = ScanOut, **extra) -> ScanOut:
    run_url = None
    if scan.run_id and scan.project.name.count("/") == 1:
        run_url = f"https://github.com/{scan.project.name}/actions/runs/{scan.run_id}"
    return model.model_validate(
        {
            **{c: getattr(scan, c) for c in ScanOut.model_fields if hasattr(scan, c)},
            "run_url": run_url,
            "by_severity": scan.summary.get("by_severity", {}),
            "by_tool": scan.summary.get("by_tool", {}),
            **extra,
        }
    )


def finding_out(f: Finding, **extra) -> FindingOut:
    data = {c: getattr(f, c) for c in FindingOut.model_fields if hasattr(f, c)}
    return FindingOut.model_validate(data | {"severity": severity_name(f.severity)} | extra)


def _get_scan(session: Session, scan_id: int) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan introuvable")
    return scan


def _get_base(session: Session, scan: Scan, base_id: int | None) -> Scan | None:
    if base_id is None:
        return services.find_base(session, scan)
    base = _get_scan(session, base_id)
    if base.project_id != scan.project_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "la référence doit appartenir au même projet")
    return base


# --- Ingestion ------------------------------------------------------------------


async def _read_body(request: Request) -> bytes:
    """Lit le corps en refusant tout dépassement, même sans Content-Length."""
    limit = get_settings().max_body_bytes
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "rapport trop volumineux")
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "rapport trop volumineux")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post(
    "/scans",
    response_model=IngestOut,
    status_code=status.HTTP_201_CREATED,
    responses={200: {"description": "rapport déjà reçu"}, 413: {}, 415: {}, 422: {}},
)
async def ingest_scan(request: Request, response: Response, principal: Ingester, session: DbSession):
    """Enregistre un `secgate.json`. Le projet est celui du jeton."""
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "application/json attendu")
    raw = await _read_body(request)
    try:
        report = SecgateReport.model_validate_json(raw)
    except ValidationError as exc:
        # Erreurs sans les valeurs reçues : un rapport peut contenir des données sensibles.
        errors = [{"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()[:20]]
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, errors) from None
    if len(report.findings) > get_settings().max_findings_per_scan:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "trop de constats dans le rapport")

    # Accès base synchrone : exécuté hors de la boucle d'événements.
    return await run_in_threadpool(_store, session, principal, raw, report, response)


def _store(
    session: Session, principal: Principal, raw: bytes, report: SecgateReport, response: Response
) -> IngestOut:
    project = session.get(Project, principal.project_id)
    if project is None:  # pragma: no cover - garanti par la clé étrangère du jeton
        raise HTTPException(status.HTTP_403_FORBIDDEN, "projet inconnu")
    result = services.ingest(session, project, raw, report)
    if not result.created:
        response.status_code = status.HTTP_200_OK
    base = services.find_base(session, result.scan)
    new_count, fixed_count = services.diff_counts(session, result.scan, base)
    return IngestOut(
        scan_id=result.scan.id,
        project_id=project.id,
        created=result.created,
        base_scan_id=base.id if base else None,
        new_count=new_count,
        fixed_count=fixed_count,
    )


# --- Lecture --------------------------------------------------------------------


def project_out(session: Session, p: Project) -> ProjectOut:
    latest = session.scalar(
        select(Scan)
        .where(Scan.project_id == p.id)
        .order_by(Scan.generated_at.desc(), Scan.id.desc())
        .limit(1)
    )
    n = session.scalar(select(func.count()).where(Scan.project_id == p.id)) or 0
    return ProjectOut(
        id=p.id,
        name=p.name,
        default_ref=p.default_ref,
        created_at=p.created_at,
        scan_count=n,
        latest_scan=scan_out(latest) if latest else None,
    )


@router.get("/projects", response_model=list[ProjectOut])
def list_projects(_: Reader, session: DbSession):
    return [project_out(session, p) for p in session.scalars(select(Project).order_by(Project.name))]


def _get_project(session: Session, project_id: int) -> Project:
    project = session.get(Project, project_id)
    if project is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "projet introuvable")
    return project


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: int, _: Reader, session: DbSession):
    return project_out(session, _get_project(session, project_id))


@router.get("/projects/{project_id}/refs", response_model=list[str])
def list_refs(project_id: int, _: Reader, session: DbSession):
    _get_project(session, project_id)
    rows = session.scalars(
        select(Scan.ref).where(Scan.project_id == project_id, Scan.ref.is_not(None)).distinct()
    )
    return sorted(rows)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def list_scans(
    project_id: int,
    _: Reader,
    session: DbSession,
    ref: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    _get_project(session, project_id)
    q = select(Scan).where(Scan.project_id == project_id)
    if ref is not None:
        q = q.where(Scan.ref == ref)
    q = q.order_by(Scan.generated_at.desc(), Scan.id.desc()).limit(limit).offset(offset)
    return [scan_out(s) for s in session.scalars(q)]


@router.get("/projects/{project_id}/trend", response_model=list[TrendPoint])
def trend(
    project_id: int,
    _: Reader,
    session: DbSession,
    ref: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
):
    """Évolution des constats sur une branche (par défaut, celle du projet)."""
    project = _get_project(session, project_id)
    q = (
        select(Scan)
        .where(Scan.project_id == project_id, Scan.ref == (ref or project.default_ref))
        .order_by(Scan.generated_at.desc(), Scan.id.desc())
        .limit(limit)
    )
    scans = list(reversed(session.scalars(q).all()))
    return [
        TrendPoint(
            scan_id=s.id,
            generated_at=s.generated_at,
            commit_sha=s.commit_sha,
            decision=s.decision,
            total=s.total,
            blocking=s.blocking,
            warning=s.warning,
            by_severity=s.summary.get("by_severity", {}),
        )
        for s in scans
    ]


@router.get("/scans/{scan_id}", response_model=ScanDetailOut)
def get_scan(scan_id: int, _: Reader, session: DbSession, base: int | None = None):
    scan = _get_scan(session, scan_id)
    base_scan = _get_base(session, scan, base)
    new_count, fixed_count = services.diff_counts(session, scan, base_scan)
    return scan_out(
        scan,
        ScanDetailOut,
        expired_exceptions=scan.expired_exceptions,
        unused_exceptions=scan.unused_exceptions,
        base_scan_id=base_scan.id if base_scan else None,
        new_count=new_count,
        fixed_count=fixed_count,
    )


def _filtered(
    q: Select[tuple[Finding]],
    min_severity: SeverityName | None,
    tool: str | None,
    category: CategoryName | None,
    action: str | None,
) -> Select[tuple[Finding]]:
    if min_severity:
        q = q.where(Finding.severity >= Severity[min_severity].value)
    if tool:
        q = q.where(Finding.tool == tool)
    if category:
        q = q.where(Finding.category == category)
    if action:
        q = q.where(Finding.action == action)
    return q


@router.get("/scans/{scan_id}/findings", response_model=FindingPage)
def list_findings(
    scan_id: int,
    _: Reader,
    session: DbSession,
    status_: Annotated[Literal["new", "persistent"] | None, Query(alias="status")] = None,
    base: int | None = None,
    min_severity: SeverityName | None = None,
    tool: Annotated[str | None, Query(max_length=30)] = None,
    category: CategoryName | None = None,
    action: Literal["none", "warn", "block"] | None = None,
    grouped: bool = False,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    """Constats d'un scan, les plus graves d'abord ; `status` filtre par rapport à la référence.

    `grouped` masque les constats Semgrep déjà signalés par une autre règle au même
    endroit (`extra.duplicate_of`) : le constat principal les liste dans
    `extra.also_reported_by`. Il est ignoré avec `status`, pour ne jamais masquer un
    constat nouveau derrière un constat déjà présent.
    """
    scan = _get_scan(session, scan_id)
    base_scan = _get_base(session, scan, base)
    if status_ == "new":
        q = services.new_findings(scan, base_scan)
    elif status_ == "persistent":
        if base_scan is None:
            return FindingPage(total=0, limit=limit, offset=offset, items=[])
        q = services.persistent_findings(scan, base_scan)
    else:
        q = select(Finding).where(Finding.scan_id == scan.id)
    q = _filtered(q, min_severity, tool, category, action)
    if grouped and status_ is None:
        q = q.where(~Finding.extra.has_key("duplicate_of"))
    total = services.count(session, q)

    order = (Finding.severity.desc(), Finding.fixed_version.is_(None), Finding.tool, Finding.id)
    page = session.scalars(q.order_by(*order).limit(limit).offset(offset)).all()

    seen = services.first_seen(session, scan, [f.fingerprint for f in page])
    in_base: set[str] = set()
    if base_scan is not None and page:
        in_base = set(
            session.scalars(
                select(Finding.fingerprint).where(
                    Finding.scan_id == base_scan.id,
                    Finding.fingerprint.in_([f.fingerprint for f in page]),
                )
            )
        )
    items = [
        finding_out(
            f,
            first_seen_at=seen.get(f.fingerprint),
            status="persistent" if f.fingerprint in in_base else "new",
        )
        for f in page
    ]
    return FindingPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/scans/{scan_id}/diff", response_model=DiffOut)
def diff(scan_id: int, _: Reader, session: DbSession, base: int | None = None):
    """Nouveaux, corrigés et persistants par rapport à la référence."""
    scan = _get_scan(session, scan_id)
    base_scan = _get_base(session, scan, base)
    order = (Finding.severity.desc(), Finding.id)
    new_q = services.new_findings(scan, base_scan)
    new = session.scalars(new_q.order_by(*order).limit(DIFF_LIMIT)).all()
    new_count = services.count(session, new_q)
    if base_scan is None:
        fixed, fixed_count, persistent = [], 0, 0
    else:
        fixed_q = services.fixed_findings(scan, base_scan)
        fixed = session.scalars(fixed_q.order_by(*order).limit(DIFF_LIMIT)).all()
        fixed_count = services.count(session, fixed_q)
        persistent = services.count(session, services.persistent_findings(scan, base_scan))
    return DiffOut(
        scan_id=scan.id,
        base_scan_id=base_scan.id if base_scan else None,
        new_count=new_count,
        fixed_count=fixed_count,
        persistent_count=persistent,
        new=[finding_out(f, status="new") for f in new],
        fixed=[finding_out(f) for f in fixed],
        truncated=new_count > DIFF_LIMIT or fixed_count > DIFF_LIMIT,
    )
