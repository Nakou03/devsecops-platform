"""Modèle commun de constat, partagé par tous les parseurs."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field, replace
from typing import Any


class Severity(enum.IntEnum):
    """Échelle de sévérité interne, ordonnée pour permettre les comparaisons."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(f"sévérité inconnue : {value!r}") from None


class Category(enum.StrEnum):
    SAST = "sast"
    SCA = "sca"
    SECRET = "secret"  # noqa: S105 (nom de catégorie, pas un secret)
    IMAGE = "image"
    IAC = "iac"


@dataclass(frozen=True)
class Finding:
    """Un constat normalisé, indépendant de l'outil qui l'a produit."""

    tool: str
    category: Category
    rule_id: str
    severity: Severity
    title: str
    description: str = ""
    file: str | None = None
    line: int | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    cve: str | None = None
    cwe: tuple[str, ...] = ()
    confidence: str | None = None
    references: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)
    fingerprint: str = ""

    @property
    def fix_available(self) -> bool:
        return bool(self.fixed_version)

    def with_fingerprint(self, fingerprint: str) -> Finding:
        return replace(self, fingerprint=fingerprint)

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "tool": self.tool,
            "category": self.category.value,
            "rule_id": self.rule_id,
            "severity": self.severity.name,
            "title": self.title,
            "description": self.description,
            "file": self.file,
            "line": self.line,
            "package": self.package,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "cve": self.cve,
            "cwe": list(self.cwe),
            "confidence": self.confidence,
            "references": list(self.references),
            "extra": self.extra,
        }


def make_fingerprint(*parts: object) -> str:
    """Empreinte stable d'un constat, calculée à partir de ses éléments d'identité.

    Les éléments choisis par chaque parseur ne doivent pas dépendre du numéro de
    run, du tag d'image ou de la position exacte d'une ligne, pour qu'un même
    problème garde la même empreinte d'un scan à l'autre.
    """
    raw = "\x1f".join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def deduplicate_fingerprints(findings: list[Finding]) -> list[Finding]:
    """Rend les empreintes uniques quand un même motif apparaît plusieurs fois.

    Deux occurrences identiques (même règle, même fichier, même contenu) reçoivent
    un suffixe d'occurrence, dans l'ordre du rapport.
    """
    seen: dict[str, int] = {}
    result = []
    for f in findings:
        n = seen.get(f.fingerprint, 0)
        seen[f.fingerprint] = n + 1
        result.append(f if n == 0 else f.with_fingerprint(make_fingerprint(f.fingerprint, n)))
    return result
