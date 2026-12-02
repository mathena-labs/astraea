"""Gitleaks JSON. A report is a list of leak objects, or one object."""

from __future__ import annotations

from astraea.ingest.common import apply_secret, display_path, gitleaks_severity
from astraea.models import Finding
from astraea.redact import Vault, harvest_secrets, inspect_secret, redact_text


def parse_gitleaks(payload: object, vault: Vault, origin: str) -> list[Finding]:
    items: list[object]
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict) and ("RuleID" in payload or "Secret" in payload or "File" in payload):
        items = [payload]
    else:
        return []
    findings: list[Finding] = []
    for item in items:
        if isinstance(item, dict):
            findings.append(_one(item, vault, origin))
    return findings


def _one(item: dict, vault: Vault, origin: str) -> Finding:
    rule_id = str(item.get("RuleID") or item.get("rule") or "gitleaks")
    description = str(item.get("Description") or rule_id)
    path = display_path(item.get("File") or item.get("file") or "")
    start = _line(item.get("StartLine"))
    end = _line(item.get("EndLine"))
    secret_note = inspect_secret(_as_text(item.get("Secret")), vault)
    match_raw = _as_text(item.get("Match")) or ""
    match_note = harvest_secrets(match_raw, vault)
    snippet = redact_text(match_raw, vault).strip()
    if not snippet:
        snippet = redact_text(_as_text(item.get("Secret")) or "", vault).strip()
    severity = gitleaks_severity(rule_id)
    finding = Finding(
        source="gitleaks",
        sources=["gitleaks"],
        rule_id=rule_id,
        title=description,
        message=description,
        severity=severity,
        original_severity=severity,
        path=path,
        start_line=start,
        end_line=end,
        snippet=snippet,
        inputs=[origin],
    )
    apply_secret(finding, secret_note)
    apply_secret(finding, match_note)
    if finding.secret_kind is None:
        finding.secret_kind = "Generic API key" if "generic" in rule_id.lower() else description
    return finding


def _line(value: object) -> int | None:
    if isinstance(value, int) and value > 0:
        return value
    return None


def _as_text(value: object) -> str | None:
    if value is None:
        return None
    return str(value)
