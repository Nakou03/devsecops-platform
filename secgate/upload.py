"""Envoi de secgate.json à l'API de la plateforme (historique, comparaison de scans).

Le jeton est lu dans SECGATE_API_TOKEN, jamais en argument : un argument est
visible par tous les utilisateurs de la machine (ps) et dans les journaux de CI.
"""

from __future__ import annotations

import json
import os
import subprocess  # noqa: S404 - git, chemin et arguments maîtrisés
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

TOKEN_ENV = "SECGATE_API_TOKEN"  # noqa: S105 - nom de variable, pas un secret
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


class UploadError(Exception):
    pass


def check_url(url: str) -> str:
    """HTTPS obligatoire, sauf vers la machine locale : le jeton circule dans l'en-tête."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
        return url.rstrip("/")
    raise UploadError(f"URL refusée ({url}) : HTTPS obligatoire hors de la machine locale")


def _git(source_root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "-C", str(source_root), *args],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def fill_context(report: dict[str, Any], source_root: Path | None) -> dict[str, Any]:
    """Hors CI, le contexte est vide : on le complète avec l'état du dépôt local."""
    ctx = dict(report.get("context") or {})
    if source_root is not None:
        if not ctx.get("sha"):
            ctx["sha"] = _git(source_root, "rev-parse", "HEAD")
        if not ctx.get("ref"):
            ctx["ref"] = _git(source_root, "symbolic-ref", "-q", "HEAD")
        if not ctx.get("event_name"):
            ctx["event_name"] = "local"
    return report | {"context": ctx}


def upload(report_path: Path, url: str, source_root: Path | None = None, timeout: float = 30) -> dict:
    token = os.environ.get(TOKEN_ENV)
    if not token:
        raise UploadError(f"variable {TOKEN_ENV} non définie")
    endpoint = check_url(url) + "/api/v1/scans"
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UploadError(f"{report_path} : lecture impossible ({exc})") from None
    body = json.dumps(fill_context(report, source_root)).encode()
    request = urllib.request.Request(  # noqa: S310 - schéma vérifié par check_url
        endpoint,
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # noqa: S310
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read(2000).decode(errors="replace")
        raise UploadError(f"refusé par l'API ({exc.code}) : {detail}") from None
    except (urllib.error.URLError, TimeoutError) as exc:
        raise UploadError(f"API injoignable : {exc}") from None
