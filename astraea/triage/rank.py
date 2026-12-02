"""Rank by post-triage severity and a 0.05–0.99 exploitability score."""

from __future__ import annotations

from astraea.models import SEVERITY_RANK, SEVERITY_WEIGHT, Finding, Severity
from astraea.paths import is_example_path, is_test_path


def rank_findings(findings: list[Finding]) -> None:
    for finding in findings:
        finding.exploitability = exploitability(finding)
        weight = SEVERITY_WEIGHT[finding.severity]
        finding.rank = round(weight * (0.35 + 0.65 * finding.exploitability), 1)
    findings.sort(
        key=lambda finding: (
            -finding.rank,
            -SEVERITY_RANK[finding.severity],
            finding.path,
            finding.start_line or 0,
            finding.rule_id,
        )
    )


def exploitability(finding: Finding) -> float:
    if finding.source == "npm-audit":
        base = _npm_base(finding)
    elif finding.source == "gitleaks":
        base = _secret_base(finding)
    else:
        base = _code_base(finding)
    if is_test_path(finding.path):
        base -= 0.22
    elif is_example_path(finding.path):
        base -= 0.30
    if finding.sample_value:
        base -= 0.20
    return round(_clamp(base), 2)


def _npm_base(finding: Finding) -> float:
    if finding.cvss is not None:
        base = finding.cvss / 10
    else:
        base = {
            Severity.CRITICAL: 0.9,
            Severity.HIGH: 0.75,
            Severity.MEDIUM: 0.45,
            Severity.LOW: 0.25,
            Severity.INFO: 0.1,
        }[finding.original_severity]
    if finding.direct is True:
        base += 0.08
    if finding.dev_dependency:
        base -= 0.18
    return base


def _secret_base(finding: Finding) -> float:
    kind = (finding.secret_kind or "").lower()
    rule = finding.rule_id.lower()
    if "private key" in kind or "private-key" in rule or "private_key" in rule:
        base = 0.92
    elif "generic" in kind or "generic" in rule:
        base = 0.55
    else:
        base = 0.8
    return base


def _code_base(finding: Finding) -> float:
    base = 0.5
    confidence = (finding.confidence or "").lower()
    impact = (finding.impact or "").lower()
    if confidence == "high":
        base += 0.2
    elif confidence == "low":
        base -= 0.18
    if impact in {"high", "critical"}:
        base += 0.08
    if finding.cwe:
        base += 0.05
    return base


def _clamp(value: float) -> float:
    return max(0.05, min(0.99, value))
