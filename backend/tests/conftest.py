"""Les tests tournent sur un vrai PostgreSQL (JSONB, tableaux, contraintes).

    docker run -d --rm -e POSTGRES_PASSWORD=test -e POSTGRES_DB=devsecops \
        -p 127.0.0.1:55432:5432 postgres:18
    DEVSECOPS_TEST_DATABASE_URL=postgresql+psycopg://postgres:test@127.0.0.1:55432/devsecops pytest

La base est entièrement effacée : ne jamais pointer vers une base réelle.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
from pathlib import Path

import pytest

URL = os.environ.get("DEVSECOPS_TEST_DATABASE_URL")
if not URL:
    pytest.exit("DEVSECOPS_TEST_DATABASE_URL non définie (voir tests/conftest.py)", returncode=2)
os.environ["DEVSECOPS_DATABASE_URL"] = URL

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from secgate.cli import main as secgate_main  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.admin import create_token  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.db import get_engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Scope  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]
SECGATE_FIXTURES = BACKEND.parent / "tests" / "fixtures"
PROJECT = "Nakou03/devsecops-demo-app"


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """Schéma créé par les migrations, comme en production (pas par create_all)."""
    cfg = Config(str(BACKEND / "alembic.ini"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield


@pytest.fixture(autouse=True)
def _clean():
    yield
    with get_engine().begin() as conn:
        conn.execute(text("TRUNCATE projects, api_tokens, scans, findings RESTART IDENTITY CASCADE"))
    get_settings.cache_clear()


@pytest.fixture
def client():
    get_settings.cache_clear()
    with TestClient(create_app()) as c:
        yield c


def _token(scope: Scope, project: str | None = None) -> str:
    with Session(get_engine()) as session:
        _, token = create_token(session, scope, "test", project, None)
    return token


@pytest.fixture
def ingest_token() -> str:
    return _token(Scope.INGEST, PROJECT)


@pytest.fixture
def read_token() -> str:
    return _token(Scope.READ)


@pytest.fixture
def make_token():
    return _token


@pytest.fixture(scope="session")
def secgate_report(tmp_path_factory) -> dict:
    """Rapport produit par le vrai secgate sur ses rapports de test : le contrat
    entre secgate et l'API est vérifié à chaque exécution."""
    out = tmp_path_factory.mktemp("secgate") / "secgate.json"
    args = ["evaluate", "--output-json", str(out), "--today", "2026-12-01"]
    for name in ("semgrep", "trivy-fs", "trivy-image", "gitleaks", "checkov"):
        args += ["-r", str(SECGATE_FIXTURES / f"{name}.json")]
    assert secgate_main(args) == 1  # les rapports de test contiennent des bloquants
    report = json.loads(out.read_text())
    report["context"] = {
        "repository": PROJECT,
        "sha": "a" * 40,
        "ref": "refs/heads/main",
        "event_name": "push",
        "run_id": "123",
        "run_attempt": "1",
    }
    return report


def rebuild(report: dict, findings: list[dict], **context) -> dict:
    """Copie cohérente d'un rapport avec d'autres constats (résumé et décision recalculés)."""
    r = copy.deepcopy(report)
    r["findings"] = copy.deepcopy(findings)
    actions = [f["action"] for f in findings]
    by_sev: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_tool[f["tool"]] = by_tool.get(f["tool"], 0) + 1
    r["summary"] = {
        "total": len(findings),
        "blocking": actions.count("block"),
        "warning": actions.count("warn"),
        "accepted": 0,
        "by_severity": by_sev,
        "by_tool": by_tool,
    }
    r["decision"] = "fail" if "block" in actions else "warn" if "warn" in actions else "pass"
    r["context"] = r["context"] | context
    return r


def at(minutes: int) -> str:
    return (dt.datetime(2026, 12, 1, 12, tzinfo=dt.UTC) + dt.timedelta(minutes=minutes)).isoformat()


def post(client: TestClient, token: str, report: dict, **headers):
    return client.post(
        "/api/v1/scans",
        content=json.dumps(report),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", **headers},
    )
