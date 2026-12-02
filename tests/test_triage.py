"""Ingest, dedupe, rank, and report using fixtures only."""

import json
from pathlib import Path

import pytest
from astraea.models import Severity, Verdict
from astraea.report import render
from astraea.run import AstraeaError, triage_paths

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"
FIXTURES = ROOT / "tests" / "fixtures"
TOKEN = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
PEM_BODY = "QUFBQUFBQUFBQUFBQUFBQQ=="


def test_examples_are_deduped_ranked_and_redacted():
    report = triage_paths([EXAMPLES], fail_on="high")
    assert report.raw_count == 9
    assert len(report.inputs) == 6
    assert len(report.findings) == 7
    assert report.failed

    assert report.findings[0].path == "src/app.py"
    assert report.findings[0].verdict == Verdict.TRUE_POSITIVE
    assert report.findings[0].severity == Severity.HIGH
    assert report.findings[0].duplicate_count == 2

    lodash = next(item for item in report.findings if item.package == "lodash")
    assert lodash.advisory == "GHSA-35jh-r3h4-6jhm"
    assert lodash.verdict == Verdict.TRUE_POSITIVE
    assert lodash.fix_version == "4.17.21"
    assert "4.17.21" in lodash.fix

    token = next(item for item in report.findings if item.rule_id == "github-pat")
    assert token.duplicate_count == 2
    assert token.verdict == Verdict.NEEDS_REVIEW
    assert token.severity == Severity.HIGH
    assert token.secret_fingerprint
    assert TOKEN not in token.snippet
    assert TOKEN not in token.explanation

    minimist = next(item for item in report.findings if item.package == "minimist")
    assert minimist.verdict == Verdict.NEEDS_REVIEW
    assert minimist.severity == Severity.LOW
    assert minimist.dev_dependency is True

    false_positives = [item for item in report.findings if item.verdict == Verdict.FALSE_POSITIVE]
    assert len(false_positives) == 2
    assert all(item.severity == Severity.INFO and item.verdict_reason for item in false_positives)
    assert report.findings[-1].verdict == Verdict.FALSE_POSITIVE
    assert report.findings[-2].verdict == Verdict.FALSE_POSITIVE
    assert token.rank > minimist.rank
    assert report.findings[0].rank > token.rank

    for output_format in ("pretty", "json", "markdown", "sarif"):
        text = render(report, output_format)
        assert TOKEN not in text
        assert AWS_EXAMPLE not in text
    pretty = render(report, "pretty")
    assert "Secrets redacted" in pretty
    assert "Model not called" in pretty
    assert "exit 2" in pretty

    document = json.loads(render(report, "json"))
    assert document["raw_count"] == 9
    assert "vault" not in document
    sarif = json.loads(render(report, "sarif"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "Astraea"


def test_clean_report_passes_the_gate():
    report = triage_paths([EXAMPLES / "clean-semgrep.json"])
    assert report.findings == []
    assert report.failed is False


def test_npm_v6_advisory():
    report = triage_paths([FIXTURES / "npm-v6.json"])
    finding = report.findings[0]
    assert finding.package == "marked"
    assert finding.advisory == "CVE-2022-21680"
    assert finding.severity == Severity.MEDIUM
    assert "4.0.10" in finding.fix
    assert "CWE-400" in finding.cwe


def test_critical_finding_is_kept():
    report = triage_paths([FIXTURES / "critical-key.json"])
    finding = report.findings[0]
    assert finding.original_severity == Severity.CRITICAL
    assert finding.severity == Severity.CRITICAL
    assert finding.verdict == Verdict.TRUE_POSITIVE
    assert report.failed
    text = render(report, "markdown")
    assert PEM_BODY not in text
    assert "BEGIN PRIVATE KEY" not in text


def test_critical_sample_is_kept_with_a_reason_and_does_not_fail_high():
    report = triage_paths([FIXTURES / "critical-sample.json"], fail_on="high")
    finding = report.findings[0]
    assert finding.original_severity == Severity.CRITICAL
    assert finding.verdict == Verdict.FALSE_POSITIVE
    assert finding.severity == Severity.INFO
    assert "critical" in finding.verdict_reason.lower()
    assert report.failed is False
    assert "placeholder-not-a-real-key" not in render(report, "json")


def test_directory_skips_unknown_json_and_explicit_file_fails():
    report = triage_paths([FIXTURES / "folder"])
    assert report.findings == []
    assert report.diagnostics
    assert "notes.json" in report.diagnostics[0].path
    with pytest.raises(AstraeaError):
        triage_paths([FIXTURES / "folder" / "notes.json"])


def test_readme_and_sample_report_match_the_fixtures():
    report = triage_paths([Path("examples")], fail_on="high")
    pretty = render(report, "pretty").strip()
    markdown = render(report, "markdown")
    assert pretty in (ROOT / "README.md").read_text()
    assert markdown == (EXAMPLES / "sample-report.md").read_text()
    assert TOKEN not in pretty
    assert TOKEN not in markdown


def test_semgrep_line_with_a_token_is_redacted():
    report = triage_paths([FIXTURES / "semgrep-secret.json"])
    finding = report.findings[0]
    assert finding.secret_fingerprint
    assert TOKEN not in finding.snippet
    assert TOKEN not in render(report, "json")


def test_post_triage_severity_drives_the_gate():
    sample = triage_paths([FIXTURES / "critical-sample.json"], fail_on="high")
    assert sample.failed is False
    production = triage_paths([EXAMPLES / "semgrep.json"], fail_on="high")
    assert production.failed is True
    ignored = triage_paths([EXAMPLES / "semgrep.json"], fail_on="none")
    assert ignored.failed is False
