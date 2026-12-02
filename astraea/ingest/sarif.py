"""SARIF 2.1.0. Tool name selects the same source labels as the native parsers."""

from __future__ import annotations

import re

from astraea.ingest.common import (
    apply_secret,
    clean_snippet,
    display_path,
    gitleaks_severity,
    map_severity,
    normalize_cwe,
    severity_from_score,
)
from astraea.models import Finding, Severity
from astraea.redact import Vault, harvest_secrets

_LEVELS = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def parse_sarif(payload: object, vault: Vault, origin: str) -> list[Finding]:
    if not isinstance(payload, dict):
        return []
    runs = payload.get("runs")
    if not isinstance(runs, list):
        return []
    findings: list[Finding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = _driver(run)
        source = _source_name(str(driver.get("name") or "sarif"))
        rules = _rule_index(driver)
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if isinstance(result, dict):
                findings.append(_one(result, source, rules, vault, origin))
    return findings


def _one(
    result: dict,
    source: str,
    rules: dict[str, dict],
    vault: Vault,
    origin: str,
) -> Finding:
    rule_id = str(result.get("ruleId") or result.get("rule", {}).get("id") or source)
    rule = rules.get(rule_id, {})
    raw_message = _message_text(result.get("message"))
    secret_note = harvest_secrets(raw_message, vault)
    message = clean_snippet(raw_message, vault)
    path, start, end, raw_snippet = _location(result)
    snippet_note = harvest_secrets(raw_snippet, vault)
    snippet = clean_snippet(raw_snippet, vault)
    severity = _severity(result, rule)
    if source == "gitleaks":
        severity = gitleaks_severity(rule_id)
    title = _rule_title(rule, rule_id)
    cwe = normalize_cwe(rule.get("properties", {}).get("cwe") if isinstance(rule.get("properties"), dict) else None)
    tags = rule.get("properties", {}).get("tags") if isinstance(rule.get("properties"), dict) else None
    if not cwe:
        cwe = normalize_cwe(tags)
    finding = Finding(
        source=source,
        sources=[source],
        rule_id=rule_id,
        title=title,
        message=message or title,
        severity=severity,
        original_severity=severity,
        path=path,
        start_line=start,
        end_line=end,
        snippet=snippet,
        cwe=cwe,
        inputs=[origin],
    )
    apply_secret(finding, secret_note)
    apply_secret(finding, snippet_note)
    return finding


def _driver(run: dict) -> dict:
    tool = run.get("tool")
    if isinstance(tool, dict) and isinstance(tool.get("driver"), dict):
        return tool["driver"]
    return {}


def _rule_index(driver: dict) -> dict[str, dict]:
    rules = driver.get("rules")
    index: dict[str, dict] = {}
    if not isinstance(rules, list):
        return index
    for rule in rules:
        if isinstance(rule, dict) and rule.get("id"):
            index[str(rule["id"])] = rule
    return index


def _source_name(driver_name: str) -> str:
    lowered = driver_name.lower()
    if "gitleaks" in lowered:
        return "gitleaks"
    if "semgrep" in lowered:
        return "semgrep"
    if "npm" in lowered:
        return "npm-audit"
    slug = re.sub(r"[^a-z0-9]+", "-", lowered).strip("-")
    return slug or "sarif"


def _message_text(message: object) -> str:
    if isinstance(message, str):
        return message
    if isinstance(message, dict):
        for key in ("text", "markdown"):
            value = message.get(key)
            if isinstance(value, str):
                return value
    return ""


def _location(result: dict) -> tuple[str, int | None, int | None, str]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return "unknown", None, None, ""
    physical = locations[0].get("physicalLocation")
    if not isinstance(physical, dict):
        return "unknown", None, None, ""
    artifact = physical.get("artifactLocation")
    uri = artifact.get("uri") if isinstance(artifact, dict) else ""
    region = physical.get("region") if isinstance(physical.get("region"), dict) else {}
    snippet = ""
    snippet_obj = region.get("snippet")
    if isinstance(snippet_obj, dict):
        snippet = str(snippet_obj.get("text") or "")
    elif isinstance(snippet_obj, str):
        snippet = snippet_obj
    start = region.get("startLine")
    end = region.get("endLine")
    return (
        display_path(uri),
        start if isinstance(start, int) and start > 0 else None,
        end if isinstance(end, int) and end > 0 else None,
        snippet,
    )


def _severity(result: dict, rule: dict) -> Severity:
    properties = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    score = properties.get("security-severity")
    if isinstance(score, (int, float)) and not isinstance(score, bool):
        return severity_from_score(float(score), Severity.MEDIUM)
    level = str(result.get("level") or "").lower()
    if level in _LEVELS:
        return _LEVELS[level]
    default = rule.get("defaultConfiguration") if isinstance(rule.get("defaultConfiguration"), dict) else {}
    rule_level = str(default.get("level") or "").lower()
    if rule_level in _LEVELS:
        return _LEVELS[rule_level]
    return map_severity(properties.get("severity"), Severity.MEDIUM)


def _rule_title(rule: dict, rule_id: str) -> str:
    short = rule.get("shortDescription")
    if isinstance(short, dict) and isinstance(short.get("text"), str) and short["text"].strip():
        return short["text"].strip()
    name = rule.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return rule_id
