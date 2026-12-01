"""Parseur du rapport JSON de Semgrep (`semgrep scan --json-output`)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..models import Category, Finding, Severity, make_fingerprint

TOOL = "semgrep"

# Semgrep note ERROR / WARNING / INFO. Les règles récentes peuvent aussi
# utiliser directement CRITICAL / HIGH / MEDIUM / LOW.
SEVERITY_MAP = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

# Les règles Semgrep sur ces langages relèvent de la configuration (IaC),
# pas de l'analyse du code applicatif.
IAC_PREFIXES = {"dockerfile", "terraform", "hcl", "yaml", "kubernetes", "docker-compose"}

CWE_RE = re.compile(r"CWE-\d+")


def matches(report: Any) -> bool:
    return isinstance(report, dict) and "results" in report and "paths" in report


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [value] if isinstance(value, str) else [str(v) for v in value]


def _category(rule_id: str) -> Category:
    segments = rule_id.split(".")[:3]
    return Category.IAC if IAC_PREFIXES.intersection(segments) else Category.SAST


def _code_snippet(source_root: Path | None, path: str, start: int, end: int) -> str | None:
    """Contenu normalisé des lignes concernées, pour une empreinte robuste aux
    décalages de lignes. Semgrep ne le fournit plus sans compte connecté."""
    if source_root is None:
        return None
    try:
        lines = (source_root / path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    snippet = lines[start - 1 : end]
    return " ".join(" ".join(line.split()) for line in snippet) or None


def parse(report: dict[str, Any], source_root: Path | None = None) -> list[Finding]:
    findings = []
    for r in report.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule_id = r["check_id"]
        path = r["path"]
        start = r.get("start", {}).get("line")
        end = r.get("end", {}).get("line", start)
        severity = SEVERITY_MAP.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM)
        cwe = tuple(sorted({m for c in _as_list(meta.get("cwe")) for m in CWE_RE.findall(c)}))

        snippet = _code_snippet(source_root, path, start, end) if start else None
        # Sans le code source, on retombe sur le numéro de ligne (moins stable).
        location = snippet if snippet is not None else f"line:{start}"

        findings.append(
            Finding(
                tool=TOOL,
                category=_category(rule_id),
                rule_id=rule_id,
                severity=severity,
                title=rule_id.rsplit(".", 1)[-1],
                description=extra.get("message", ""),
                file=path,
                line=start,
                cwe=cwe,
                confidence=(meta.get("confidence") or None),
                references=tuple(_as_list(meta.get("references"))),
                extra={"owasp": _as_list(meta.get("owasp"))},
                fingerprint=make_fingerprint(TOOL, rule_id, path, location),
            )
        )
    return findings
