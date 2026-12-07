"""Restitution : JSON (pour le futur backend), Markdown (résumé CI), annotations GitHub."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Any

from . import __version__
from .grouping import Group, group_results, primaries
from .models import Severity
from .policy import Action, Decision, Evaluation, FindingResult

ICONS = {Decision.PASS: "✅", Decision.WARN: "⚠️", Decision.FAIL: "❌"}
LABELS = {Decision.PASS: "SUCCÈS", Decision.WARN: "AVERTISSEMENT", Decision.FAIL: "ÉCHEC"}
SEVERITIES = list(reversed(Severity))  # CRITICAL -> INFO


def _location(f) -> str:
    if f.package:
        loc = f"{f.package} {f.installed_version or ''}".strip()
        return f"{loc} ({f.extra['image']})" if f.extra.get("image") else loc
    if f.file:
        return f"{f.file}:{f.line}" if f.line else f.file
    return "-"


def to_json(ev: Evaluation, context: dict[str, Any]) -> dict[str, Any]:
    groups = group_results(ev.results)

    def item(r: FindingResult) -> dict[str, Any]:
        d = r.finding.to_dict()
        g = groups.get(r.finding.fingerprint)
        if g is not None:
            # Dans `extra` : le contrat du rapport (schema_version 1) ne change pas.
            if g.primary == r.finding.fingerprint:
                d["extra"] = {**d["extra"], "also_reported_by": list(g.others)}
            else:
                d["extra"] = {**d["extra"], "duplicate_of": g.primary}
        d["action"] = r.action.name.lower()
        d["matched_rules"] = r.matched_rules
        d["exception"] = (
            None
            if r.exception is None
            else {
                "owner": r.exception.owner,
                "justification": r.exception.justification,
                "expires": r.exception.expires.isoformat(),
                "ticket": r.exception.ticket,
            }
        )
        return d

    return {
        "schema_version": 1,
        "generator": f"secgate {__version__}",
        "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "context": context,
        "decision": ev.decision.value,
        "summary": {
            "total": len(ev.results),
            "blocking": len(ev.by_action(Action.BLOCK)),
            "warning": len(ev.by_action(Action.WARN)),
            "accepted": len(ev.accepted),
            "distinct": len(primaries(ev.results, groups)),
            "by_severity": dict(Counter(r.finding.severity.name for r in ev.results)),
            "by_tool": dict(Counter(r.finding.tool for r in ev.results)),
        },
        "expired_exceptions": [e.describe() for e in ev.expired_exceptions],
        "unused_exceptions": [e.describe() for e in ev.unused_exceptions],
        "findings": [item(r) for r in ev.results],
    }


def _rule_cell(r: FindingResult, groups: dict[str, Group]) -> str:
    f = r.finding
    title = f.title.replace("|", "\\|")[:80]
    cell = f"`{f.rule_id}`<br>{title}"
    g = groups.get(f.fingerprint)
    if g is not None and g.others:
        cell += f"<br>+ {len(g.others)} autre(s) règle(s) au même endroit"
    return cell


def _table(results: list[FindingResult], limit: int, groups: dict[str, Group]) -> list[str]:
    # Les plus graves d'abord ; à sévérité égale, ceux qu'on peut corriger tout de suite.
    results = primaries(results, groups)
    rows = sorted(results, key=lambda r: (-r.finding.severity, not r.finding.fix_available))
    lines = [
        "| Sévérité | Outil | Règle | Emplacement | Règle de politique |",
        "|---|---|---|---|---|",
    ]
    for r in rows[:limit]:
        f = r.finding
        lines.append(
            f"| {f.severity.name} | {f.tool} | {_rule_cell(r, groups)} "
            f"| `{_location(f)}` | {', '.join(r.matched_rules)} |"
        )
    if len(rows) > limit:
        lines.append(f"\n… et {len(rows) - limit} autre(s), voir le rapport JSON.")
    return lines


def to_markdown(ev: Evaluation, limit: int = 25) -> str:
    out = [f"## {ICONS[ev.decision]} DevSecOps : {LABELS[ev.decision]}", ""]

    tools = sorted({r.finding.tool for r in ev.results})
    out += ["| Outil | " + " | ".join(s.name for s in SEVERITIES) + " |", "|---|" + "---|" * len(SEVERITIES)]
    for tool in tools:
        c = Counter(r.finding.severity for r in ev.results if r.finding.tool == tool)
        out.append(f"| {tool} | " + " | ".join(str(c.get(s, 0)) for s in SEVERITIES) + " |")
    if not tools:
        out.append("| (aucun constat) |" + " |" * len(SEVERITIES))

    groups = group_results(ev.results)
    blocking, warning = ev.by_action(Action.BLOCK), ev.by_action(Action.WARN)
    out += [
        "",
        f"**{len(blocking)}** bloquant(s), **{len(warning)}** avertissement(s), "
        f"**{len(ev.accepted)}** accepté(s) par exception, sur {len(ev.results)} constat(s).",
    ]
    distinct = len(primaries(ev.results, groups))
    if distinct < len(ev.results):
        out += [
            "",
            f"Plusieurs règles Semgrep signalent parfois le même endroit : les tableaux "
            f"les regroupent ({distinct} emplacement(s) distinct(s)).",
        ]

    if blocking:
        out += ["", "### Constats bloquants", ""] + _table(blocking, limit, groups)
    if warning:
        out += ["", "<details><summary>Avertissements</summary>", ""]
        out += _table(warning, limit, groups) + ["", "</details>"]
    if ev.accepted:
        out += ["", "### Exceptions appliquées", ""]
        out += [
            f"- `{r.finding.rule_id}` ({_location(r.finding)}) : {r.exception.justification} "
            f"(responsable : {r.exception.owner}, expire le {r.exception.expires})"
            for r in ev.accepted
        ]
    if ev.expired_exceptions:
        out += ["", "### ⚠️ Exceptions expirées (à revoir)", ""]
        out += [f"- {e.describe()}" for e in ev.expired_exceptions]
    return "\n".join(out) + "\n"


def _escape(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def github_annotations(ev: Evaluation, per_level: int = 10) -> list[str]:
    """Commandes de workflow GitHub affichant les constats directement sur le code.

    Seuls les constats rattachés à un fichier sont annotés : sans fichier (paquets
    d'une image), GitHub rattacherait l'annotation au workflow, ce qui induit en
    erreur. GitHub n'affiche que 10 annotations par niveau et par étape : on
    garde les plus graves, le résumé contient la liste complète.
    """
    groups = group_results(ev.results)
    lines = []
    for action, level in ((Action.BLOCK, "error"), (Action.WARN, "warning")):
        located = [r for r in primaries(ev.by_action(action), groups) if r.finding.file]
        located.sort(key=lambda r: -r.finding.severity)
        for r in located[:per_level]:
            f = r.finding
            props = [f"file={f.file}"]
            if f.line:
                props.append(f"line={f.line}")
            title = _escape(f"{f.tool}: {f.rule_id}").replace(",", "%2C").replace(":", "%3A")
            props.append(f"title={title}")
            msg = f"[{f.severity.name}] {f.title} ({_location(f)})"
            if (g := groups.get(f.fingerprint)) is not None and g.others:
                msg += f" ; aussi signalé par : {', '.join(g.others)}"
            lines.append(f"::{level} {','.join(props)}::{_escape(msg)}")
    return lines
