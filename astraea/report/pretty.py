"""Terminal report. Plain text so it stays readable in logs and in CI."""

from __future__ import annotations

from astraea.models import Report, Verdict

_VERDICT = {
    Verdict.TRUE_POSITIVE: "true positive",
    Verdict.FALSE_POSITIVE: "false positive",
    Verdict.NEEDS_REVIEW: "needs review",
}


def render_pretty(report: Report) -> str:
    lines = [
        (
            f"Astraea {report.version}    {_plural(len(report.inputs), 'input')}    "
            f"{report.raw_count} raw    {_plural(len(report.findings), 'finding')} after dedupe"
        ),
        _banner(report),
        "",
    ]
    if not report.findings:
        lines.append("No findings.")
    for finding in report.findings:
        severity = finding.severity.value.upper()
        verdict = _VERDICT[finding.verdict]
        lines.append(f"{severity:<9}{finding.rank:>5.1f}  {verdict:<15} {finding.source:<10} {finding.rule_id}")
        location = finding.path
        if finding.start_line:
            location = f"{location}:{finding.start_line}"
        lines.append(f"           {location}")
        detail = finding.explanation
        if finding.duplicate_count > 1:
            detail = f"{detail} Merged {finding.duplicate_count} reports of this finding."
        for wrapped in _wrap(detail, 88):
            lines.append(f"           {wrapped}")
    if report.diagnostics:
        lines.append("")
        for item in report.diagnostics:
            lines.append(f"WARN      {item.path}: {item.message}")
    lines.append("")
    code = 2 if report.failed else 0
    lines.append(f"exit {code}  (--fail-on {report.fail_on})")
    return "\n".join(lines) + "\n"


def _banner(report: Report) -> str:
    if report.advisor:
        return f"Defensive use only. Advisor, not a sign-off. Secrets redacted. Model advisor: {report.advisor}."
    return "Defensive use only. Advisor, not a sign-off. Secrets redacted. Model not called."


def _wrap(text: str, width: int) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    current = words[0]
    for word in words[1:]:
        trial = f"{current} {word}"
        if len(trial) > width:
            lines.append(current)
            current = word
        else:
            current = trial
    lines.append(current)
    return lines


def _plural(count: int, word: str) -> str:
    suffix = "" if count == 1 else "s"
    return f"{count} {word}{suffix}"
