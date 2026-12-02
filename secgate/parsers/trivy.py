"""Parseur du rapport JSON de Trivy (`trivy fs` et `trivy image`, `--format json`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import Category, Finding, Severity, make_fingerprint

TOOL = "trivy"

# UNKNOWN : la base n'a pas encore de score. Par prudence on ne l'écrase pas en
# INFO, on le traite comme MEDIUM pour qu'il reste visible.
SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.MEDIUM,
}


# Clé ajoutée par scan.sh au rapport d'une image : le Dockerfile dont elle est
# construite. Trivy ne connaît que le tag, identique d'un projet à l'autre.
ORIGIN_KEY = "x-devsecops"
# L'image du Dockerfile racine garde l'empreinte d'avant la prise en charge de
# plusieurs images : l'historique des projets à une seule image reste comparable.
DEFAULT_DOCKERFILE = "Dockerfile"


def image_origin(report: dict[str, Any]) -> str | None:
    origin = report.get(ORIGIN_KEY)
    dockerfile = origin.get("dockerfile") if isinstance(origin, dict) else None
    if dockerfile is not None and not (isinstance(dockerfile, str) and dockerfile.strip()):
        raise ValueError(f"{ORIGIN_KEY}.dockerfile invalide")
    return dockerfile


def matches(report: Any) -> bool:
    # Trivy omet la clé "Results" quand il ne trouve rien : on ne s'appuie pas dessus.
    return isinstance(report, dict) and "SchemaVersion" in report and "ArtifactName" in report


def parse(report: dict[str, Any], source_root: Path | None = None) -> list[Finding]:
    is_image = report.get("ArtifactType") == "container_image"
    category = Category.IMAGE if is_image else Category.SCA
    dockerfile = image_origin(report) if is_image else None
    findings = []
    for result in report.get("Results") or []:
        target = result.get("Target", "")
        # Pour une image, la cible contient le tag (qui change à chaque build) :
        # on identifie plutôt la couche de paquets (ex. os-pkgs/debian).
        # Avec plusieurs images, le Dockerfile distingue deux images de même base.
        location = f"{result.get('Class')}/{result.get('Type')}" if is_image else target
        if dockerfile and dockerfile != DEFAULT_DOCKERFILE:
            location = f"{dockerfile}#{location}"
        for v in result.get("Vulnerabilities") or []:
            vuln_id = v["VulnerabilityID"]
            refs = [v["PrimaryURL"]] if v.get("PrimaryURL") else []
            findings.append(
                Finding(
                    tool=TOOL,
                    category=category,
                    rule_id=vuln_id,
                    severity=SEVERITY_MAP.get(v.get("Severity", "UNKNOWN"), Severity.MEDIUM),
                    title=v.get("Title") or vuln_id,
                    description=v.get("Description", ""),
                    file=None if is_image else target,
                    package=v.get("PkgName"),
                    installed_version=v.get("InstalledVersion"),
                    fixed_version=v.get("FixedVersion") or None,
                    cve=vuln_id if vuln_id.startswith("CVE-") else None,
                    cwe=tuple(v.get("CweIDs") or ()),
                    references=tuple(refs),
                    extra={"target": target, "status": v.get("Status")}
                    | ({"image": dockerfile} if dockerfile else {}),
                    fingerprint=make_fingerprint(
                        TOOL,
                        category.value,
                        location,
                        v.get("PkgName"),
                        v.get("InstalledVersion"),
                        vuln_id,
                    ),
                )
            )
    return findings
