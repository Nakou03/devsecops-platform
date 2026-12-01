"""Parseur du rapport JSON de Gitleaks (`--report-format json`, lancé avec `--redact`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..models import Category, Finding, Severity, make_fingerprint

TOOL = "gitleaks"


def matches(report: Any) -> bool:
    return isinstance(report, list) and all(isinstance(x, dict) and "RuleID" in x for x in report)


def parse(report: list[dict[str, Any]], source_root: Path | None = None) -> list[Finding]:
    findings = []
    for leak in report:
        rule_id = leak["RuleID"]
        commit = leak.get("Commit") or None
        # On ne conserve ni le secret, ni l'auteur, ni son e-mail : un rapport de
        # sécurité ne doit pas devenir lui-même une fuite de données.
        findings.append(
            Finding(
                tool=TOOL,
                category=Category.SECRET,
                rule_id=rule_id,
                # Un secret exposé est exploitable immédiatement : sévérité maximale.
                severity=Severity.CRITICAL,
                title=leak.get("Description") or rule_id,
                description=(
                    "Secret potentiel détecté. Le considérer comme compromis : le révoquer, "
                    "le retirer du code et le stocker dans un gestionnaire de secrets."
                ),
                file=leak.get("File"),
                line=leak.get("StartLine"),
                extra={"commit": commit, "gitleaks_fingerprint": leak.get("Fingerprint")},
                # En mode git, le commit identifie la fuite de façon stable ; en
                # mode dossier, on retombe sur la ligne.
                fingerprint=make_fingerprint(
                    TOOL, rule_id, leak.get("File"), commit or f"line:{leak.get('StartLine')}"
                ),
            )
        )
    return findings
