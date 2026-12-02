"""Parseurs de rapports : un module par outil, même interface pour tous.

Chaque module expose `TOOL`, `matches(report) -> bool` et
`parse(report, source_root) -> list[Finding]`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import Finding, deduplicate_fingerprints
from . import checkov, gitleaks, semgrep, trivy

PARSERS = {m.TOOL: m for m in (semgrep, trivy, gitleaks, checkov)}


class ReportError(Exception):
    """Rapport illisible ou d'un format non reconnu."""


def detect_tool(report: Any) -> str:
    for name, module in PARSERS.items():
        if module.matches(report):
            return name
    raise ReportError("format de rapport non reconnu (attendu : semgrep, trivy, gitleaks ou checkov)")


def load_report(path: Path, tool: str | None = None, source_root: Path | None = None) -> list[Finding]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"{path} : lecture impossible ({exc})") from exc

    tool = tool or detect_tool(report)
    if tool not in PARSERS:
        raise ReportError(f"outil inconnu : {tool}")
    if not PARSERS[tool].matches(report):
        raise ReportError(f"{path} n'est pas un rapport {tool} valide")
    try:
        return deduplicate_fingerprints(PARSERS[tool].parse(report, source_root))
    except (KeyError, TypeError, ValueError) as exc:
        raise ReportError(f"{path} : rapport {tool} mal formé ({exc!r})") from exc
