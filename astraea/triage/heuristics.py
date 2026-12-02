"""Deterministic verdicts. A model may advise later. It is not required."""

from __future__ import annotations

from astraea.models import Finding, Severity, Verdict, cap_severity
from astraea.paths import is_example_path, is_test_path


def classify(finding: Finding) -> None:
    """Set verdict, reason, and post-triage severity. The finding is never removed."""
    if finding.strong_sample or (finding.sample_value and is_example_path(finding.path)):
        _false_positive(
            finding,
            "The value looks like a placeholder, a published sample, or a documentation fixture.",
        )
        return
    in_fixture = is_test_path(finding.path) or is_example_path(finding.path)
    if finding.source == "gitleaks" and _generic(finding) and in_fixture:
        _false_positive(
            finding,
            "A generic secret rule matched a test, fixture, or documentation path.",
        )
        return
    if finding.sample_value:
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.verdict_reason = "The value matches a sequential sample pattern. Astraea kept the scanner severity."
        finding.severity = finding.original_severity
        return
    if finding.source == "semgrep" and is_test_path(finding.path):
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.verdict_reason = "The match is in a test path. Confirm the vulnerable code is not production code."
        finding.severity = finding.original_severity
        if (finding.confidence or "").lower() == "low":
            finding.severity = cap_severity(finding.severity, Severity.MEDIUM)
            finding.verdict_reason = (
                "Low-confidence Semgrep match in a test path. Severity is capped at medium until someone confirms it."
            )
        return
    if finding.source == "semgrep" and is_example_path(finding.path):
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.verdict_reason = (
            "The match is in documentation or an example. Confirm it is not copied into production."
        )
        finding.severity = cap_severity(finding.original_severity, Severity.LOW)
        return
    if (
        finding.source == "npm-audit"
        and finding.dev_dependency
        and finding.original_severity
        in {
            Severity.LOW,
            Severity.INFO,
        }
    ):
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.verdict_reason = "Confirm the package is not shipped to production."
        finding.severity = cap_severity(finding.original_severity, Severity.LOW)
        return
    if finding.source == "npm-audit" and finding.dev_dependency:
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.verdict_reason = "The vulnerable package is marked as a development dependency."
        finding.severity = finding.original_severity
        return
    finding.verdict = Verdict.TRUE_POSITIVE
    finding.severity = finding.original_severity
    if finding.source == "npm-audit":
        finding.verdict_reason = "The advisory is on a dependency the manifest pulls in."
    elif finding.source == "gitleaks":
        finding.verdict_reason = "The match is a known credential shape in a source path."
    else:
        finding.verdict_reason = "No false-positive signal. The path and the scanner confidence look actionable."


def _false_positive(finding: Finding, reason: str) -> None:
    finding.verdict = Verdict.FALSE_POSITIVE
    finding.verdict_reason = reason
    finding.severity = Severity.INFO
    if finding.original_severity == Severity.CRITICAL:
        finding.verdict_reason = (
            f"{reason} Original severity was critical. The finding stays in the report with that reason."
        )


def _generic(finding: Finding) -> bool:
    text = f"{finding.rule_id} {finding.secret_kind or ''}".lower()
    return "generic" in text
