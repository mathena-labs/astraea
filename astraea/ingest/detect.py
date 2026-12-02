"""Recognize a scanner report from its JSON shape."""

from __future__ import annotations


def detect_format(payload: object) -> str | None:
    """Return gitleaks, semgrep, npm-audit, sarif, or None."""
    if isinstance(payload, list):
        return "gitleaks" if _is_gitleaks_list(payload) else None
    if not isinstance(payload, dict):
        return None
    if _is_sarif(payload):
        return "sarif"
    if _is_npm(payload):
        return "npm-audit"
    if _is_semgrep(payload):
        return "semgrep"
    if _is_gitleaks_object(payload):
        return "gitleaks"
    return None


def _is_sarif(payload: dict) -> bool:
    return isinstance(payload.get("runs"), list) and "version" in payload


def _is_npm(payload: dict) -> bool:
    if "auditReportVersion" in payload and isinstance(payload.get("vulnerabilities"), dict):
        return True
    return isinstance(payload.get("advisories"), dict) and "metadata" in payload


def _is_semgrep(payload: dict) -> bool:
    results = payload.get("results")
    if not isinstance(results, list):
        return False
    if "errors" in payload or "paths" in payload:
        return True
    return any(isinstance(item, dict) and "check_id" in item for item in results)


def _is_gitleaks_list(payload: list) -> bool:
    if not payload:
        return True
    return all(isinstance(item, dict) and _looks_like_gitleaks(item) for item in payload)


def _is_gitleaks_object(payload: dict) -> bool:
    return _looks_like_gitleaks(payload)


def _looks_like_gitleaks(item: dict) -> bool:
    markers = {"RuleID", "Secret", "Fingerprint", "File", "Match"}
    return bool(markers.intersection(item))
