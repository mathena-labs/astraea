"""Orchestrate ingest, triage, an optional advisor, and the gate."""

from __future__ import annotations

from pathlib import Path

from astraea import __version__
from astraea.ingest import InputError, iter_report_files, load_report
from astraea.llm.client import AdvisorError, advise, advisor_label, default_transport, resolve_advisor
from astraea.models import Diagnostic, Report, Verdict, meets_threshold, parse_severity
from astraea.redact import Vault
from astraea.triage import classify, dedupe, explain_finding, rank_findings


class AstraeaError(Exception):
    """The user can fix this. Exit code 1."""


def triage_paths(
    paths: list[Path] | None = None,
    *,
    fail_on: str = "high",
    explain: bool = False,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    transport=None,
) -> Report:
    """Normalize, dedupe, rank, and optionally explain scanner reports.

    `transport` is for tests. When it is omitted and `explain` is true, Astraea calls the
    configured OpenAI-compatible endpoint. Secret values are redacted before that call.
    """
    threshold = parse_severity(fail_on)
    advisor = None
    resolved: tuple[str, str, str] | None = None
    if explain:
        try:
            resolved = resolve_advisor(base_url, model, api_key)
        except AdvisorError as exc:
            raise AstraeaError(str(exc)) from exc
        advisor = advisor_label(resolved[1], resolved[0])

    vault = Vault()
    try:
        files = iter_report_files(list(paths) if paths else [Path(".")])
    except InputError as exc:
        raise AstraeaError(str(exc)) from exc
    if not files:
        raise AstraeaError("no scanner reports found. Pass a .json or .sarif file, or a directory that contains them.")

    raw = []
    diagnostics: list[Diagnostic] = []
    inputs: list[str] = []
    for path, explicit in files:
        try:
            findings, error = load_report(path, vault)
        except InputError as exc:
            raise AstraeaError(str(exc)) from exc
        if error:
            if explicit:
                raise AstraeaError(f"{path}: {error}")
            diagnostics.append(Diagnostic(path=str(path), message=error))
            continue
        inputs.append(str(path))
        raw.extend(findings)

    if not inputs:
        raise AstraeaError(
            "no scanner reports found. The JSON files in that path are not SARIF, Gitleaks, Semgrep, or npm audit."
        )

    findings = dedupe(raw)
    for finding in findings:
        classify(finding)
        explain_finding(finding)
    rank_findings(findings)

    if explain and resolved and findings:
        url, model_name, key = resolved
        try:
            advise(
                findings,
                vault,
                model=model_name,
                base_url=url,
                api_key=key,
                transport=transport or default_transport,
            )
        except AdvisorError as exc:
            raise AstraeaError(str(exc)) from exc
        rank_findings(findings)

    failed = any(
        finding.verdict != Verdict.FALSE_POSITIVE and meets_threshold(finding.severity, threshold)
        for finding in findings
    )
    return Report(
        version=__version__,
        inputs=inputs,
        raw_count=len(raw),
        findings=findings,
        diagnostics=diagnostics,
        fail_on=fail_on,
        failed=failed,
        advisor=advisor,
        vault=vault,
    )
