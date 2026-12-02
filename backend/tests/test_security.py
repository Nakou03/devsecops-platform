import pytest
from conftest import post
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.admin import main as admin_main
from app.db import get_engine
from app.models import ApiToken, Scan, Scope
from app.security import hash_token


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_ingest_requires_token(client, secgate_report):
    r = client.post("/api/v1/scans", json=secgate_report)
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_unknown_token(client, secgate_report):
    assert post(client, "dso_inconnu", secgate_report).status_code == 401
    assert post(client, "sans-prefixe", secgate_report).status_code == 401


def test_read_token_cannot_ingest(client, read_token, secgate_report):
    assert post(client, read_token, secgate_report).status_code == 403


def test_ingest_token_cannot_read(client, ingest_token):
    assert client.get("/api/v1/projects", headers=auth(ingest_token)).status_code == 403


def test_read_requires_token_by_default(client):
    assert client.get("/api/v1/projects").status_code == 401


def test_anonymous_read_when_enabled(client, monkeypatch):
    monkeypatch.setenv("DEVSECOPS_ALLOW_ANONYMOUS_READ", "true")
    from app.config import get_settings

    get_settings.cache_clear()
    assert client.get("/api/v1/projects").status_code == 200


def test_project_comes_from_token_not_report(client, make_token, read_token, secgate_report):
    """Un jeton du projet A ne peut pas écrire dans le projet B, même en le nommant."""
    other = make_token(Scope.INGEST, "attaquant/autre-depot")
    report = secgate_report | {
        "context": secgate_report["context"] | {"repository": "Nakou03/devsecops-demo-app"}
    }
    scan_id = post(client, other, report).json()["scan_id"]
    projects = {p["id"]: p["name"] for p in client.get("/api/v1/projects", headers=auth(read_token)).json()}
    with Session(get_engine()) as s:
        assert projects[s.get(Scan, scan_id).project_id] == "attaquant/autre-depot"


def test_revoked_token(client, ingest_token, secgate_report, capsys):
    with Session(get_engine()) as s:
        token_id = s.scalar(select(ApiToken.id).where(ApiToken.token_sha256 == hash_token(ingest_token)))
    assert admin_main(["revoke-token", str(token_id)]) == 0
    assert post(client, ingest_token, secgate_report).status_code == 401


def test_only_hash_is_stored(ingest_token):
    with Session(get_engine()) as s:
        stored = s.scalars(select(ApiToken.token_sha256)).all()
    assert ingest_token not in stored and hash_token(ingest_token) in stored


def test_last_used_is_recorded(client, read_token):
    client.get("/api/v1/projects", headers=auth(read_token))
    with Session(get_engine()) as s:
        assert s.scalar(select(ApiToken.last_used_at)) is not None


def test_security_headers(client, read_token):
    r = client.get("/api/v1/projects", headers=auth(read_token))
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_docs_disabled_by_default(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_cors_only_for_configured_origins(monkeypatch, read_token):
    monkeypatch.setenv("DEVSECOPS_CORS_ORIGINS", '["http://localhost:5173"]')
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import create_app

    get_settings.cache_clear()
    with TestClient(create_app()) as c:
        ok = c.get("/api/v1/projects", headers=auth(read_token) | {"Origin": "http://localhost:5173"})
        bad = c.get("/api/v1/projects", headers=auth(read_token) | {"Origin": "https://evil.example"})
    assert ok.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "access-control-allow-origin" not in bad.headers


def test_healthz(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_admin_cli(capsys):
    assert admin_main(["create-token", "--scope", "ingest", "--project", "a/b", "--label", "ci"]) == 0
    token = capsys.readouterr().out.strip()
    assert token.startswith("dso_") and len(token) > 40
    assert admin_main(["list-tokens"]) == 0
    out = capsys.readouterr().out
    assert "a/b" in out and token not in out
    assert admin_main(["revoke-token", "999"]) == 1


def test_admin_rejects_inconsistent_scope():
    with pytest.raises(SystemExit):
        admin_main(["create-token", "--scope", "ingest", "--label", "x"])
    with pytest.raises(SystemExit):
        admin_main(["create-token", "--scope", "read", "--project", "a/b", "--label", "x"])
