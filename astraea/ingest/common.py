"""Helpers shared by the parsers."""

from __future__ import annotations

import hashlib
import re

from astraea.models import Finding, Severity
from astraea.paths import normalize
from astraea.redact import SecretNote, Vault, redact_text

_SEVERITY_WORDS = {
    "critical": Severity.CRITICAL,
    "error": Severity.HIGH,
    "high": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "note": Severity.LOW,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "information": Severity.INFO,
    "none": Severity.INFO,
}


def map_severity(value: object, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return severity_from_score(float(value), default)
    text = str(value or "").strip().lower()
    return _SEVERITY_WORDS.get(text, default)


def severity_from_score(score: float, default: Severity) -> Severity:
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return default


def normalize_cwe(value: object) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    found: list[str] = []
    for item in items:
        for match in re.findall(r"CWE-\d+", str(item), flags=re.IGNORECASE):
            token = match.upper()
            if token not in found:
                found.append(token)
    return found


def as_float(value: object) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, dict):
        return as_float(value.get("score"))
    try:
        return float(str(value))
    except ValueError:
        return None


def apply_secret(finding: Finding, note: SecretNote) -> None:
    if note.kind and not finding.secret_kind:
        finding.secret_kind = note.kind
    if note.fingerprint and not finding.secret_fingerprint:
        finding.secret_fingerprint = note.fingerprint
    finding.sample_value = finding.sample_value or note.sample
    finding.strong_sample = finding.strong_sample or note.strong_sample


def clean_snippet(text: object, vault: Vault) -> str:
    return redact_text(str(text or ""), vault).strip()


def gitleaks_severity(rule_id: str) -> Severity:
    lowered = rule_id.lower().replace("_", "-")
    if "private-key" in lowered or "privatekey" in lowered:
        return Severity.CRITICAL
    if "generic" in lowered:
        return Severity.MEDIUM
    return Severity.HIGH


def stable_fingerprint(parts: tuple[str, ...]) -> str:
    material = "|".join(parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def display_path(path: object) -> str:
    text = normalize(str(path or ""))
    return text or "unknown"
