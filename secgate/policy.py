"""Politiques de sécurité (policy-as-code) et exceptions justifiées.

Les deux fichiers sont en TOML, lu par la bibliothèque standard (tomllib) :
la porte de contrôle n'a ainsi aucune dépendance tierce à installer en CI.
"""

from __future__ import annotations

import datetime as dt
import enum
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .models import Category, Finding, Severity

CONFIDENCE_LEVELS = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


class PolicyError(Exception):
    """Fichier de politique ou d'exceptions invalide."""


class Action(enum.IntEnum):
    NONE = 0
    WARN = 1
    BLOCK = 2


@dataclass(frozen=True)
class Rule:
    id: str
    action: Action
    description: str = ""
    min_severity: Severity = Severity.INFO
    categories: frozenset[Category] = frozenset()
    fix_available: bool | None = None
    min_confidence: str | None = None

    def matches(self, f: Finding) -> bool:
        if f.severity < self.min_severity:
            return False
        if self.categories and f.category not in self.categories:
            return False
        if self.fix_available is not None and f.fix_available != self.fix_available:
            return False
        if self.min_confidence is not None:
            # Un outil qui ne donne pas de confiance (Trivy, Gitleaks) n'est pas filtré.
            if f.confidence is not None and (
                CONFIDENCE_LEVELS.get(f.confidence.upper(), 0) < CONFIDENCE_LEVELS[self.min_confidence]
            ):
                return False
        return True


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    max_exception_days: int = 90


@dataclass(frozen=True)
class SecurityException:
    """Acceptation temporaire et tracée d'un risque."""

    justification: str
    owner: str
    expires: dt.date
    fingerprint: str | None = None
    rule_id: str | None = None
    package: str | None = None
    file: str | None = None
    ticket: str | None = None

    def matches(self, f: Finding) -> bool:
        if self.fingerprint is not None:
            return f.fingerprint == self.fingerprint
        return (
            f.rule_id == self.rule_id
            and (self.package is None or f.package == self.package)
            and (self.file is None or f.file == self.file)
        )

    def is_active(self, today: dt.date) -> bool:
        return today <= self.expires

    def describe(self) -> str:
        target = self.fingerprint or " ".join(x for x in (self.rule_id, self.package, self.file) if x)
        return f"{target} (responsable : {self.owner}, expire le {self.expires.isoformat()})"


def _load_toml(path: Path) -> dict:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"{path} : {exc}") from exc


def load_policy(path: Path) -> Policy:
    data = _load_toml(path)
    if data.get("version") != 1:
        raise PolicyError(f"{path} : 'version = 1' attendu")
    rules = []
    for i, raw in enumerate(data.get("rules", [])):
        where = f"{path} règle n°{i + 1}"
        try:
            action = Action[raw["action"].upper()]
            if action is Action.NONE:
                raise KeyError("action")
            confidence = raw.get("min_confidence")
            if confidence is not None and confidence.upper() not in CONFIDENCE_LEVELS:
                raise PolicyError(f"{where} : min_confidence invalide ({confidence})")
            rules.append(
                Rule(
                    id=raw["id"],
                    action=action,
                    description=raw.get("description", ""),
                    min_severity=Severity.parse(raw.get("min_severity", "INFO")),
                    categories=frozenset(Category(c) for c in raw.get("categories", [])),
                    fix_available=raw.get("fix_available"),
                    min_confidence=confidence.upper() if confidence else None,
                )
            )
        except KeyError as exc:
            raise PolicyError(f"{where} : champ manquant ou invalide {exc}") from exc
        except ValueError as exc:
            raise PolicyError(f"{where} : {exc}") from exc
    if not rules:
        raise PolicyError(f"{path} : aucune règle définie")
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise PolicyError(f"{path} : identifiants de règles en double")
    return Policy(rules=tuple(rules), max_exception_days=int(data.get("max_exception_days", 90)))


def load_exceptions(path: Path, policy: Policy, today: dt.date) -> list[SecurityException]:
    """Charge les exceptions et refuse celles qui ne sont pas correctement justifiées."""
    data = _load_toml(path)
    result = []
    for i, raw in enumerate(data.get("exceptions", [])):
        where = f"{path} exception n°{i + 1}"
        for required in ("justification", "owner", "expires"):
            if not str(raw.get(required, "")).strip():
                raise PolicyError(f"{where} : le champ '{required}' est obligatoire")
        if bool(raw.get("fingerprint")) == bool(raw.get("rule_id")):
            raise PolicyError(f"{where} : indiquer soit 'fingerprint', soit 'rule_id'")
        expires = raw["expires"]
        if not isinstance(expires, dt.date) or isinstance(expires, dt.datetime):
            raise PolicyError(f"{where} : 'expires' doit être une date TOML (ex. 2026-12-31)")
        if (expires - today).days > policy.max_exception_days:
            raise PolicyError(
                f"{where} : expiration trop lointaine (maximum {policy.max_exception_days} jours)"
            )
        result.append(
            SecurityException(
                justification=raw["justification"].strip(),
                owner=raw["owner"].strip(),
                expires=expires,
                fingerprint=raw.get("fingerprint"),
                rule_id=raw.get("rule_id"),
                package=raw.get("package"),
                file=raw.get("file"),
                ticket=raw.get("ticket"),
            )
        )
    return result


@dataclass
class FindingResult:
    finding: Finding
    action: Action
    matched_rules: list[str] = field(default_factory=list)
    exception: SecurityException | None = None


class Decision(enum.StrEnum):
    PASS = "pass"  # noqa: S105 (décision, pas un mot de passe)
    WARN = "warn"
    FAIL = "fail"


@dataclass
class Evaluation:
    decision: Decision
    results: list[FindingResult]
    expired_exceptions: list[SecurityException]
    unused_exceptions: list[SecurityException]

    def by_action(self, action: Action) -> list[FindingResult]:
        return [r for r in self.results if r.action is action and r.exception is None]

    @property
    def accepted(self) -> list[FindingResult]:
        return [r for r in self.results if r.exception is not None]


def evaluate(
    findings: list[Finding],
    policy: Policy,
    exceptions: list[SecurityException] = (),
    today: dt.date | None = None,
) -> Evaluation:
    """Applique la politique : l'action la plus forte parmi les règles qui
    correspondent l'emporte ; une exception active neutralise le constat."""
    today = today or dt.date.today()
    active = [e for e in exceptions if e.is_active(today)]
    expired = [e for e in exceptions if not e.is_active(today)]
    used: set[int] = set()

    results = []
    for f in findings:
        matched = [r for r in policy.rules if r.matches(f)]
        action = max((r.action for r in matched), default=Action.NONE)
        exc = next((e for e in active if e.matches(f)), None)
        if exc is not None:
            used.add(id(exc))
        results.append(FindingResult(f, action, [r.id for r in matched], exc))

    effective = [r.action for r in results if r.exception is None]
    if Action.BLOCK in effective:
        decision = Decision.FAIL
    elif Action.WARN in effective or expired:
        # Une exception expirée doit être revue : on le signale sans bloquer
        # (le constat sous-jacent, lui, est de nouveau évalué normalement).
        decision = Decision.WARN
    else:
        decision = Decision.PASS
    unused = [e for e in active if id(e) not in used]
    return Evaluation(decision, results, expired, unused)
