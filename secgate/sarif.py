"""Fusion de rapports SARIF d'un même outil.

L'onglet Security de GitHub refuse un envoi qui contient plusieurs analyses
(`runs`) du même outil dans une même catégorie. Avec plusieurs images, Trivy
produit un SARIF par image : on les réunit en une seule analyse.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


class SarifError(Exception):
    """SARIF illisible, vide ou d'outils différents."""


def _load(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SarifError(f"{path} : lecture impossible ({exc})") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise SarifError(f"{path} : pas un rapport SARIF")
    return doc


def _driver(run: Any) -> dict[str, Any]:
    try:
        driver = run["tool"]["driver"]
        if isinstance(driver, dict) and isinstance(driver.get("name"), str):
            return driver
    except (KeyError, TypeError):
        pass
    raise SarifError("analyse SARIF sans outil (runs[].tool.driver.name)")


def merge(docs: list[dict[str, Any]]) -> dict[str, Any]:
    """Une seule analyse : résultats concaténés, règles dédoublonnées par identifiant."""
    runs = [run for doc in docs for run in doc["runs"]]
    if not runs:
        raise SarifError("aucune analyse à fusionner")
    names = {_driver(run)["name"] for run in runs}
    if len(names) > 1:
        raise SarifError(f"outils différents : {', '.join(sorted(names))}")

    merged = copy.deepcopy(runs[0])
    rules: dict[str, Any] = {}
    results: list[Any] = []
    for run in runs:
        for rule in _driver(run).get("rules") or []:
            rules.setdefault(rule.get("id"), rule)
        for result in run.get("results") or []:
            result = dict(result)
            # ruleIndex désigne une position dans les règles de l'analyse d'origine :
            # faux après fusion. ruleId suffit.
            result.pop("ruleIndex", None)
            results.append(result)
    merged["tool"]["driver"]["rules"] = list(rules.values())
    merged["results"] = results
    return {k: v for k, v in docs[0].items() if k != "runs"} | {"runs": [merged]}


def merge_files(paths: list[Path], output: Path) -> int:
    doc = merge([_load(p) for p in paths])
    output.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return len(doc["runs"][0]["results"])
