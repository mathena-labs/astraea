"""Shared data types. Reports never carry raw secret values."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from astraea.redact import Vault


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(StrEnum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_WEIGHT: dict[Severity, int] = {
    Severity.CRITICAL: 100,
    Severity.HIGH: 80,
    Severity.MEDIUM: 50,
    Severity.LOW: 25,
    Severity.INFO: 10,
}


def parse_severity(value: str) -> Severity | None:
    """Return a threshold, or None when the gate is disabled (`none`)."""
    text = value.strip().lower()
    if text in {"none", "off", "never"}:
        return None
    try:
        return Severity(text)
    except ValueError as exc:
        allowed = ", ".join([item.value for item in Severity] + ["none"])
        raise ValueError(f"unknown severity {value!r}; expected one of: {allowed}") from exc


def meets_threshold(severity: Severity, threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


def cap_severity(severity: Severity, ceiling: Severity) -> Severity:
    if SEVERITY_RANK[severity] > SEVERITY_RANK[ceiling]:
        return ceiling
    return severity


class Finding(BaseModel):
    """One normalized scanner result. Secret material is a fingerprint only."""

    fingerprint: str = ""
    source: str
    sources: list[str] = Field(default_factory=list)
    rule_id: str
    title: str
    message: str = ""
    severity: Severity
    original_severity: Severity
    path: str
    start_line: int | None = None
    end_line: int | None = None
    snippet: str = ""
    secret_fingerprint: str | None = None
    secret_kind: str | None = None
    sample_value: bool = False
    strong_sample: bool = False
    package: str | None = None
    advisory: str | None = None
    cwe: list[str] = Field(default_factory=list)
    cvss: float | None = None
    fix_version: str | None = None
    confidence: str | None = None
    impact: str | None = None
    direct: bool | None = None
    dev_dependency: bool | None = None
    exploitability: float = 0.5
    rank: float = 0.0
    verdict: Verdict = Verdict.NEEDS_REVIEW
    verdict_reason: str = ""
    explanation: str = ""
    fix: str = ""
    duplicate_count: int = 1
    inputs: list[str] = Field(default_factory=list)
    llm_used: bool = False


class Diagnostic(BaseModel):
    path: str
    message: str


class Report(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    version: str
    inputs: list[str] = Field(default_factory=list)
    raw_count: int = 0
    findings: list[Finding] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)
    fail_on: str = "high"
    failed: bool = False
    advisor: str | None = None
    vault: Vault = Field(default_factory=Vault, exclude=True, repr=False)

    def counts(self) -> dict[str, int]:
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def verdict_counts(self) -> dict[str, int]:
        counts = {verdict.value: 0 for verdict in Verdict}
        for finding in self.findings:
            counts[finding.verdict.value] += 1
        return counts
