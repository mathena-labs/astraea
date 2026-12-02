"""Markdown report for a pull request or an email."""

from __future__ import annotations

from astraea.models import Report, Severity, Verdict

_VERDICT = {
    Verdict.TRUE_POSITIVE: "true positive",
    Verdict.FALSE_POSITIVE: "false positive",
    Verdict.NEEDS_REVIEW: "needs review",
}


def render_markdown(report: Report) -> str:
    counts = report.counts()
    verdicts = report.verdict_counts()
    severity_line = _phrase(counts, [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])
    verdict_line = (
        f"{verdicts[Verdict.TRUE_POSITIVE.value]} true positive, "
        f"{verdicts[Verdict.NEEDS_REVIEW.value]} needs review, "
        f"{verdicts[Verdict.FALSE_POSITIVE.value]} false positive"
    )
    lines = [
        "# Astraea report",
        "",
        "Astraea weighed scanner output and kept every finding. "
        "A false positive stays in the report with a reason. This is an aid, not a sign-off.",
        "",
        f"- Version: {report.version}",
        f"- Inputs: {len(report.inputs)}",
        f"- Raw findings: {report.raw_count}",
        f"- After dedupe: {len(report.findings)}",
        f"- Severity: {severity_line}",
        f"- Verdicts: {verdict_line}",
        f"- Model: {report.advisor or 'not called'}",
        f"- Gate: fail on `{report.fail_on}` ({'failed' if report.failed else 'passed'})",
        "",
    ]
    if report.inputs:
        lines.append("Inputs:")
        lines.append("")
        for item in report.inputs:
            lines.append(f"- `{item}`")
        lines.append("")
    if not report.findings:
        lines.append("No findings.")
        lines.append("")
    for finding in report.findings:
        lines.extend(_finding(finding))
    if report.diagnostics:
        lines.append("## Notes")
        lines.append("")
        for item in report.diagnostics:
            lines.append(f"- `{item.path}`: {item.message}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _finding(finding) -> list[str]:
    severity = finding.severity.value.upper()
    verdict = _VERDICT[finding.verdict]
    lines = [
        f"## {severity}  {finding.rank:.1f}  {verdict}  {finding.source}  {finding.rule_id}",
        "",
        finding.explanation,
        "",
    ]
    if finding.duplicate_count > 1:
        lines.append(f"Merged {finding.duplicate_count} reports of this finding.")
        lines.append("")
    meta = [
        f"- Path: `{finding.path}`" + (f":{finding.start_line}" if finding.start_line else ""),
        f"- Exploitability: {finding.exploitability:.2f}",
        f"- Original severity: {finding.original_severity.value}",
    ]
    if finding.package:
        meta.append(f"- Package: `{finding.package}`")
    if finding.advisory:
        meta.append(f"- Advisory: `{finding.advisory}`")
    if finding.secret_fingerprint:
        meta.append(f"- Secret fingerprint: `{finding.secret_fingerprint}`")
    if finding.snippet:
        meta.append(f"- Snippet: `{finding.snippet}`")
    lines.extend(meta)
    lines.append("")
    lines.append(f"**Fix:** {finding.fix}")
    lines.append("")
    lines.append(f"**Reason:** {finding.verdict_reason}")
    lines.append("")
    return lines


def _phrase(counts: dict[str, int], severities: list[Severity]) -> str:
    parts = [f"{counts[item.value]} {item.value}" for item in severities if counts[item.value]]
    return ", ".join(parts) if parts else "none"
