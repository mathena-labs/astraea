"""Collapse the same finding reported by more than one file or format."""

from __future__ import annotations

from astraea.ingest.common import stable_fingerprint
from astraea.models import SEVERITY_RANK, Finding
from astraea.paths import normalize


def dedupe(findings: list[Finding]) -> list[Finding]:
    groups: dict[tuple[str, ...], list[Finding]] = {}
    order: list[tuple[str, ...]] = []
    for finding in findings:
        key = _key(finding)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(finding)
    merged: list[Finding] = []
    for key in order:
        merged.append(_merge(key, groups[key]))
    return merged


def _key(finding: Finding) -> tuple[str, ...]:
    path = normalize(finding.path).lower()
    if finding.secret_fingerprint:
        return ("secret", finding.secret_fingerprint, path)
    if finding.package and finding.advisory:
        return ("advisory", finding.package.lower(), finding.advisory.lower())
    line = str(finding.start_line or 0)
    return ("code", finding.source, finding.rule_id.lower(), path, line)


def _merge(key: tuple[str, ...], group: list[Finding]) -> Finding:
    primary = max(
        group,
        key=lambda finding: (
            SEVERITY_RANK[finding.original_severity],
            len(finding.snippet),
            len(finding.message),
        ),
    )
    finding = primary.model_copy(deep=True)
    sources: list[str] = []
    inputs: list[str] = []
    cwes: list[str] = []
    for item in group:
        for source in item.sources or [item.source]:
            if source not in sources:
                sources.append(source)
        for origin in item.inputs:
            if origin not in inputs:
                inputs.append(origin)
        for cwe in item.cwe:
            if cwe not in cwes:
                cwes.append(cwe)
        finding.sample_value = finding.sample_value or item.sample_value
        finding.strong_sample = finding.strong_sample or item.strong_sample
        if item.secret_fingerprint and not finding.secret_fingerprint:
            finding.secret_fingerprint = item.secret_fingerprint
        if item.secret_kind and not finding.secret_kind:
            finding.secret_kind = item.secret_kind
        if item.fix and not finding.fix:
            finding.fix = item.fix
        if item.cvss is not None and finding.cvss is None:
            finding.cvss = item.cvss
        if item.fix_version and not finding.fix_version:
            finding.fix_version = item.fix_version
        if item.confidence and not finding.confidence:
            finding.confidence = item.confidence
        if item.impact and not finding.impact:
            finding.impact = item.impact
        if finding.direct is None and item.direct is not None:
            finding.direct = item.direct
        if item.dev_dependency:
            finding.dev_dependency = True
    finding.sources = sources
    finding.inputs = inputs
    finding.cwe = cwes
    finding.duplicate_count = len(group)
    finding.fingerprint = stable_fingerprint(key)
    finding.severity = finding.original_severity
    return finding
