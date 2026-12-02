"""Plain-language explanation and a fix. This runs with no model."""

from __future__ import annotations

from astraea.models import Finding, Verdict


def explain_finding(finding: Finding) -> None:
    explanation, fix = _pair(finding)
    finding.explanation = explanation
    if not finding.fix:
        finding.fix = fix


def _pair(finding: Finding) -> tuple[str, str]:
    if finding.source == "gitleaks":
        return _secret(finding)
    if finding.source == "npm-audit":
        return _npm(finding)
    return _code(finding)


def _where(finding: Finding) -> str:
    if finding.start_line:
        return f"`{finding.path}` at line {finding.start_line}"
    return f"`{finding.path}`"


def _secret(finding: Finding) -> tuple[str, str]:
    kind = finding.secret_kind or finding.title
    fingerprint = f" Fingerprint `{finding.secret_fingerprint}`." if finding.secret_fingerprint else ""
    location = _where(finding)
    if finding.verdict == Verdict.FALSE_POSITIVE:
        explanation = (
            f"A scanner match for {kind} in {location} is a likely false positive. "
            f"{finding.verdict_reason} The value is redacted.{fingerprint} "
            "The finding stays in the report."
        )
        fix = (
            "Keep an obvious placeholder in documentation and tests. "
            "If this value was ever a live credential, revoke it at the provider."
        )
        return explanation, fix
    explanation = (
        f"{kind} showed up in {location}. The value is redacted.{fingerprint} "
        "If this file is tracked by git, treat the credential as public and rotate it."
    )
    if finding.verdict == Verdict.NEEDS_REVIEW and finding.verdict_reason:
        explanation = f"{explanation} {finding.verdict_reason}"
    fix = (
        "Revoke the credential at the provider, delete it from the file and from git history "
        "if it was committed, and load a new value from an environment variable or a secret manager."
    )
    return explanation, fix


def _npm(finding: Finding) -> tuple[str, str]:
    package = finding.package or "A dependency"
    advisory = finding.advisory or finding.rule_id
    score = f" CVSS {finding.cvss:.1f}." if finding.cvss is not None else ""
    if finding.fix_version:
        fix_sentence = f" A fix is listed at {finding.fix_version}."
        fix = f"Upgrade {package} to {finding.fix_version} or later and refresh the lockfile."
    else:
        fix_sentence = " No patched version was listed."
        fix = (
            f"Check whether {package} can be upgraded, replaced, or removed. "
            "Record a reachability decision in your tracker. Astraea keeps the finding either way."
        )
    relationship = ""
    if finding.direct is True:
        relationship = " It is a direct dependency."
    elif finding.direct is False:
        relationship = " It is pulled in by another package."
    if finding.dev_dependency:
        relationship += " The report marked it as a development dependency."
    explanation = f"{package} is affected by {advisory}: {finding.title}.{score}{fix_sentence}{relationship}"
    if finding.verdict != Verdict.TRUE_POSITIVE and finding.verdict_reason:
        explanation = f"{explanation} {finding.verdict_reason}"
    return explanation, fix


def _code(finding: Finding) -> tuple[str, str]:
    message = finding.message.rstrip(".")
    explanation = f"{message}. This match is in {_where(finding)}."
    if finding.cwe:
        explanation = f"{explanation} {', '.join(finding.cwe)}."
    if finding.confidence:
        explanation = f"{explanation} Scanner confidence: {finding.confidence.lower()}."
    if finding.verdict != Verdict.TRUE_POSITIVE and finding.verdict_reason:
        explanation = f"{explanation} {finding.verdict_reason}"
    if "CWE-89" in finding.cwe:
        fix = "Use a parameterized query. Add a test that fails if string formatting builds SQL again."
    elif "CWE-79" in finding.cwe:
        fix = "Escape the value for the HTML context it lands in, or render it with a template that escapes by default."
    else:
        fix = "Change the code the rule describes, prefer a safe API, and add a test that fails if the pattern returns."
    return explanation, fix
