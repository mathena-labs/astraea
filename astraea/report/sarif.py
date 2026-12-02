"""SARIF 2.1.0 output for GitHub code scanning."""

from __future__ import annotations

import json

from astraea import __version__
from astraea.models import Finding, Report, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: Report) -> str:
    rules = []
    seen: set[str] = set()
    for finding in report.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        rules.append(
            {
                "id": finding.rule_id,
                "name": _rule_name(finding.rule_id),
                "shortDescription": {"text": finding.title[:200]},
                "fullDescription": {"text": finding.message or finding.title},
                "help": {"text": finding.fix or finding.explanation},
                "defaultConfiguration": {"level": _LEVEL[finding.severity]},
                "properties": {
                    "security-severity": _security_severity(finding.original_severity),
                    "tags": ["security", "astraea", finding.source],
                },
            }
        )
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Astraea",
                        "version": __version__,
                        "informationUri": "https://github.com/mathena-labs/astraea",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "failOn": report.fail_on,
                            "failed": report.failed,
                            "advisor": report.advisor,
                        },
                    }
                ],
                "results": [_result(finding) for finding in report.findings],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def _result(finding: Finding) -> dict:
    location: dict = {"physicalLocation": {"artifactLocation": {"uri": finding.path or "unknown"}}}
    if finding.start_line:
        region: dict = {"startLine": finding.start_line}
        if finding.end_line:
            region["endLine"] = finding.end_line
        if finding.snippet:
            region["snippet"] = {"text": finding.snippet}
        location["physicalLocation"]["region"] = region
    properties: dict = {
        "severity": finding.severity.value,
        "originalSeverity": finding.original_severity.value,
        "verdict": finding.verdict.value,
        "verdictReason": finding.verdict_reason,
        "rank": finding.rank,
        "exploitability": finding.exploitability,
        "source": finding.source,
    }
    if finding.secret_fingerprint:
        properties["secretFingerprint"] = finding.secret_fingerprint
    return {
        "ruleId": finding.rule_id,
        "level": _LEVEL[finding.severity],
        "message": {"text": finding.explanation or finding.message},
        "locations": [location],
        "partialFingerprints": {"astraea/v1": finding.fingerprint},
        "properties": properties,
    }


def _rule_name(rule_id: str) -> str:
    cleaned = "".join(character if character.isalnum() else "" for character in rule_id)
    return cleaned[:120] or "finding"


def _security_severity(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "9.0",
        Severity.HIGH: "8.0",
        Severity.MEDIUM: "5.0",
        Severity.LOW: "3.0",
        Severity.INFO: "1.0",
    }[severity]
