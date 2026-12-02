"""Semgrep JSON (`semgrep scan --json`)."""

from __future__ import annotations

from astraea.ingest.common import apply_secret, clean_snippet, display_path, map_severity, normalize_cwe
from astraea.models import Finding, Severity
from astraea.redact import Vault, harvest_secrets


def parse_semgrep(payload: object, vault: Vault, origin: str) -> list[Finding]:
    if not isinstance(payload, dict):
        return []
    results = payload.get("results")
    if not isinstance(results, list):
        return []
    findings: list[Finding] = []
    for item in results:
        if isinstance(item, dict):
            findings.append(_one(item, vault, origin))
    return findings


def _one(item: dict, vault: Vault, origin: str) -> Finding:
    extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    rule_id = str(item.get("check_id") or "semgrep")
    raw_message = str(extra.get("message") or rule_id)
    message_note = harvest_secrets(raw_message, vault)
    message = clean_snippet(raw_message, vault)
    severity = map_severity(extra.get("severity"), Severity.MEDIUM)
    impact = _text(metadata.get("impact"))
    if impact and impact.lower() == "critical":
        severity = Severity.CRITICAL
    confidence = _text(metadata.get("confidence"))
    start = item.get("start") if isinstance(item.get("start"), dict) else {}
    end = item.get("end") if isinstance(item.get("end"), dict) else {}
    raw_lines = str(extra.get("lines") or "")
    line_note = harvest_secrets(raw_lines, vault)
    snippet = clean_snippet(raw_lines, vault)
    title = rule_id.rsplit(".", 1)[-1].replace("-", " ")
    finding = Finding(
        source="semgrep",
        sources=["semgrep"],
        rule_id=rule_id,
        title=title,
        message=message,
        severity=severity,
        original_severity=severity,
        path=display_path(item.get("path")),
        start_line=_line(start.get("line")),
        end_line=_line(end.get("line")),
        snippet=snippet,
        cwe=normalize_cwe(metadata.get("cwe")),
        confidence=confidence,
        impact=impact,
        inputs=[origin],
    )
    apply_secret(finding, message_note)
    apply_secret(finding, line_note)
    return finding


def _line(value: object) -> int | None:
    if isinstance(value, int) and value > 0:
        return value
    return None


def _text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
