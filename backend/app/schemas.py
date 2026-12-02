"""Contrats d'entrée et de sortie de l'API.

L'entrée est le `secgate.json` produit par `secgate evaluate --output-json`
(schema_version 1). Tout ce qui ne respecte pas ce contrat est refusé (422) :
l'API ne stocke jamais un rapport partiellement compris.
"""

from __future__ import annotations

import datetime as dt
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .models import Severity

Text = Annotated[str, StringConstraints(max_length=20_000)]
Short = Annotated[str, StringConstraints(max_length=300)]
SeverityName = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
ActionName = Literal["none", "warn", "block"]
DecisionName = Literal["pass", "warn", "fail"]
CategoryName = Literal["sast", "sca", "secret", "image", "iac"]


def _aware(value: dt.datetime) -> dt.datetime:
    if value.tzinfo is None:
        raise ValueError("la date doit préciser son fuseau horaire")
    return value


class _In(BaseModel):
    # Champs inconnus ignorés : un secgate plus récent qui ajoute un champ reste accepté.
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


class ReportContext(_In):
    repository: Annotated[str, StringConstraints(max_length=200)] | None = None
    sha: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{7,64}$")] | None = None
    ref: Annotated[str, StringConstraints(max_length=255)] | None = None
    event_name: Annotated[str, StringConstraints(max_length=50)] | None = None
    run_id: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,30}$")] | None = None
    run_attempt: Annotated[str, StringConstraints(pattern=r"^[0-9]{1,10}$")] | None = None


class ReportSummary(_In):
    total: int = Field(ge=0)
    blocking: int = Field(ge=0)
    warning: int = Field(ge=0)
    accepted: int = Field(ge=0)
    by_severity: dict[SeverityName, int] = Field(default_factory=dict)
    by_tool: dict[Annotated[str, StringConstraints(max_length=30)], int] = Field(default_factory=dict)


class FindingIn(_In):
    fingerprint: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{16,64}$")]
    tool: Annotated[str, StringConstraints(max_length=30, min_length=1)]
    category: CategoryName
    rule_id: Annotated[str, StringConstraints(max_length=300, min_length=1)]
    severity: SeverityName
    title: Text
    description: Text = ""
    file: Annotated[str, StringConstraints(max_length=2000)] | None = None
    line: int | None = Field(default=None, ge=0)
    package: Short | None = None
    installed_version: Short | None = None
    fixed_version: Short | None = None
    cve: Annotated[str, StringConstraints(max_length=50)] | None = None
    cwe: list[Annotated[str, StringConstraints(max_length=20)]] = Field(default_factory=list, max_length=50)
    confidence: Annotated[str, StringConstraints(max_length=20)] | None = None
    references: list[Annotated[str, StringConstraints(max_length=2000)]] = Field(
        default_factory=list, max_length=100
    )
    extra: dict[str, Any] = Field(default_factory=dict)
    action: ActionName
    matched_rules: list[Short] = Field(default_factory=list, max_length=50)
    exception: dict[str, Any] | None = None


class SecgateReport(_In):
    schema_version: Literal[1]
    generator: Annotated[str, StringConstraints(max_length=50)]
    generated_at: Annotated[dt.datetime, AfterValidator(_aware)]
    context: ReportContext = Field(default_factory=ReportContext)
    decision: DecisionName
    summary: ReportSummary
    expired_exceptions: list[Text] = Field(default_factory=list, max_length=1000)
    unused_exceptions: list[Text] = Field(default_factory=list, max_length=1000)
    findings: list[FindingIn]

    @model_validator(mode="after")
    def _consistent(self) -> SecgateReport:
        """Un rapport incohérent est le signe d'une erreur ou d'une falsification."""
        actions = [f.action for f in self.findings]
        s = self.summary
        if (s.total, s.blocking, s.warning) != (len(actions), actions.count("block"), actions.count("warn")):
            raise ValueError("le résumé ne correspond pas aux constats")
        if (self.decision == "fail") != (s.blocking > 0):
            raise ValueError("la décision ne correspond pas aux constats bloquants")
        if len({f.fingerprint for f in self.findings}) != len(self.findings):
            raise ValueError("empreintes en double dans le rapport")
        return self


# --- Sorties -------------------------------------------------------------------


class _Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ScanOut(_Out):
    id: int
    project_id: int
    ref: str | None
    commit_sha: str | None
    event: str | None
    run_id: str | None
    run_attempt: str | None
    run_url: str | None = None
    decision: DecisionName
    generator: str
    generated_at: dt.datetime
    received_at: dt.datetime
    total: int
    blocking: int
    warning: int
    accepted: int
    by_severity: dict[str, int]
    by_tool: dict[str, int]


class ScanDetailOut(ScanOut):
    expired_exceptions: list[str]
    unused_exceptions: list[str]
    base_scan_id: int | None
    new_count: int | None
    fixed_count: int | None


class ProjectOut(_Out):
    id: int
    name: str
    default_ref: str
    created_at: dt.datetime
    scan_count: int
    latest_scan: ScanOut | None


class FindingOut(_Out):
    fingerprint: str
    tool: str
    category: str
    rule_id: str
    severity: SeverityName
    title: str
    description: str
    file: str | None
    line: int | None
    package: str | None
    installed_version: str | None
    fixed_version: str | None
    cve: str | None
    cwe: list[str]
    confidence: str | None
    references: list[str]
    action: ActionName
    matched_rules: list[str]
    exception: dict[str, Any] | None
    extra: dict[str, Any]
    first_seen_at: dt.datetime | None = None
    status: Literal["new", "persistent"] | None = None


class FindingPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingOut]


class DiffOut(BaseModel):
    scan_id: int
    base_scan_id: int | None
    new_count: int
    fixed_count: int
    persistent_count: int
    new: list[FindingOut]
    fixed: list[FindingOut]
    truncated: bool


class TrendPoint(BaseModel):
    scan_id: int
    generated_at: dt.datetime
    commit_sha: str | None
    decision: DecisionName
    total: int
    blocking: int
    warning: int
    by_severity: dict[str, int]


class IngestOut(BaseModel):
    scan_id: int
    project_id: int
    created: bool
    base_scan_id: int | None
    new_count: int | None
    fixed_count: int | None


def severity_name(value: int) -> SeverityName:
    return Severity(value).name  # type: ignore[return-value]
