"""Load scanner reports from disk and normalize them into findings."""

from __future__ import annotations

import json
from pathlib import Path

from astraea.ingest.detect import detect_format
from astraea.ingest.gitleaks import parse_gitleaks
from astraea.ingest.npm_audit import parse_npm
from astraea.ingest.sarif import parse_sarif
from astraea.ingest.semgrep import parse_semgrep
from astraea.models import Finding
from astraea.redact import Vault

_PARSERS = {
    "gitleaks": parse_gitleaks,
    "semgrep": parse_semgrep,
    "npm-audit": parse_npm,
    "sarif": parse_sarif,
}

_REPORT_SUFFIXES = {".json", ".sarif"}


class InputError(Exception):
    """A path the user named could not be read as a scanner report."""


def iter_report_files(paths: list[Path]) -> list[tuple[Path, bool]]:
    """Return (file, explicit). Explicit files that fail to parse are fatal."""
    found: list[tuple[Path, bool]] = []
    for path in paths:
        if path.is_file():
            found.append((path, True))
            continue
        if path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if candidate.is_file() and candidate.suffix.lower() in _REPORT_SUFFIXES:
                    found.append((candidate, False))
            continue
        raise InputError(f"path not found: {path}")
    return found


def load_report(path: Path, vault: Vault) -> tuple[list[Finding], str | None]:
    """Parse one file. The error string is set when the file is not a known report."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"could not read {path}: {exc.strerror}") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], f"not valid JSON ({exc.msg})"
    kind = detect_format(payload)
    if kind is None:
        return [], "not a SARIF, Gitleaks, Semgrep, or npm audit report"
    findings = _PARSERS[kind](payload, vault, str(path))
    for finding in findings:
        if not finding.inputs:
            finding.inputs = [str(path)]
        if not finding.sources:
            finding.sources = [finding.source]
    return findings, None
