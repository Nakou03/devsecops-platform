"""Parseur du rapport JSON de Checkov (`-o json`).

Selon le nombre de frameworks analysés, Checkov produit un objet ou une liste
d'objets ; sans aucun fichier analysable, il produit un simple résumé.
"""

from __future__ import annotations

import functools
import tomllib
from pathlib import Path
from typing import Any

from ..models import Category, Finding, Severity, make_fingerprint

TOOL = "checkov"
SEVERITY_FILE = Path(__file__).resolve().parents[2] / "config" / "checkov-severity.toml"
SUMMARY_KEYS = {"passed", "failed", "parsing_errors", "checkov_version"}


@functools.cache
def severity_table(path: Path = SEVERITY_FILE) -> tuple[Severity, dict[str, Severity]]:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    checks = {check: Severity.parse(sev) for check, sev in data.get("checks", {}).items()}
    return Severity.parse(data.get("default", "LOW")), checks


def _is_framework_report(item: Any) -> bool:
    return isinstance(item, dict) and "check_type" in item and "results" in item


def matches(report: Any) -> bool:
    if isinstance(report, list):
        return bool(report) and all(_is_framework_report(x) for x in report)
    return _is_framework_report(report) or (isinstance(report, dict) and SUMMARY_KEYS <= report.keys())


def _severity(check: dict[str, Any]) -> Severity:
    default, table = severity_table()
    if check.get("severity"):  # fourni par Checkov avec un compte Prisma Cloud
        return Severity.parse(check["severity"])
    return table.get(check["check_id"], default)


def parse(report: dict[str, Any] | list[dict[str, Any]], source_root: Path | None = None) -> list[Finding]:
    frameworks = [r for r in (report if isinstance(report, list) else [report]) if "check_type" in r]
    findings = []
    for fw in frameworks:
        check_type = fw["check_type"]
        for c in fw["results"].get("failed_checks", []):
            file = c["file_path"].lstrip("/")
            line_range = c.get("file_line_range") or [None]
            refs = (c["guideline"],) if c.get("guideline") else ()
            findings.append(
                Finding(
                    tool=TOOL,
                    category=Category.IAC,
                    rule_id=c["check_id"],
                    severity=_severity(c),
                    title=c.get("check_name") or c["check_id"],
                    description=c.get("description") or c.get("check_name") or "",
                    file=file,
                    line=line_range[0] or None,
                    references=refs,
                    extra={"framework": check_type, "resource": c.get("resource")},
                    # La ressource (ex. aws_s3_bucket.demo) identifie le constat
                    # indépendamment de sa position dans le fichier.
                    fingerprint=make_fingerprint(TOOL, c["check_id"], file, c.get("resource")),
                )
            )
        # Un fichier illisible n'est pas analysé : on le signale au lieu de l'ignorer.
        errors = fw.get("summary", {}).get("parsing_errors", 0)
        if errors:
            findings.append(
                Finding(
                    tool=TOOL,
                    category=Category.IAC,
                    rule_id="checkov-parsing-error",
                    severity=Severity.MEDIUM,
                    title=f"{errors} fichier(s) {check_type} non analysable(s)",
                    description=(
                        "Checkov n'a pas pu lire certains fichiers : ils n'ont pas été contrôlés. "
                        "Vérifier leur syntaxe."
                    ),
                    extra={"framework": check_type, "count": errors},
                    fingerprint=make_fingerprint(TOOL, "parsing-error", check_type),
                )
            )
    return findings
