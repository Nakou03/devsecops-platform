"""Regroupement des constats Semgrep signalés par plusieurs règles au même endroit.

Plusieurs règles Semgrep décrivent souvent un seul problème : une injection SQL
peut être signalée par cinq règles sur la même ligne. Chaque constat est gardé
(la politique, les exceptions et l'historique restent par règle), mais un seul
est mis en avant : les autres pointent vers lui (`duplicate_of`).

On ne regroupe que des constats qui ont le même sort (même action, même exception
ou absence d'exception) : un regroupement ne cache jamais un constat bloquant
derrière un constat accepté ou un simple avertissement.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .policy import CONFIDENCE_LEVELS, FindingResult

GROUPED_TOOLS = {"semgrep"}


@dataclass(frozen=True)
class Group:
    """Place d'un constat dans son groupe."""

    primary: str  # empreinte du constat mis en avant
    others: tuple[str, ...] = ()  # règles des autres constats (pour le constat principal)


def _key(r: FindingResult) -> tuple | None:
    f = r.finding
    if f.tool not in GROUPED_TOOLS or not f.file or not f.line:
        return None
    return (f.tool, f.category, f.file, f.line, r.action, id(r.exception) if r.exception else None)


def _rank(r: FindingResult) -> tuple:
    f = r.finding
    confidence = CONFIDENCE_LEVELS.get((f.confidence or "").upper(), -1)
    return (-f.severity, -confidence, f.rule_id, f.fingerprint)


def group_results(results: list[FindingResult]) -> dict[str, Group]:
    """Empreinte → groupe, pour les seuls constats qui ont des doublons."""
    buckets: dict[tuple, list[FindingResult]] = defaultdict(list)
    for r in results:
        key = _key(r)
        if key is not None:
            buckets[key].append(r)

    groups: dict[str, Group] = {}
    for members in buckets.values():
        if len(members) < 2:
            continue
        members.sort(key=_rank)
        head, rest = members[0], members[1:]
        primary = head.finding.fingerprint
        groups[primary] = Group(primary, tuple(r.finding.rule_id for r in rest))
        for r in rest:
            groups[r.finding.fingerprint] = Group(primary)
    return groups


def primaries(results: list[FindingResult], groups: dict[str, Group]) -> list[FindingResult]:
    """Constats à afficher : ceux sans doublon et le constat principal de chaque groupe."""
    return [
        r
        for r in results
        if (g := groups.get(r.finding.fingerprint)) is None or g.primary == r.finding.fingerprint
    ]
