"""npm audit JSON, both the v2 vulnerabilities map and the v6 advisories map."""

from __future__ import annotations

from astraea.ingest.common import as_float, clean_snippet, display_path, map_severity, normalize_cwe
from astraea.models import Finding, Severity
from astraea.redact import Vault


def parse_npm(payload: object, vault: Vault, origin: str) -> list[Finding]:
    if not isinstance(payload, dict):
        return []
    if isinstance(payload.get("advisories"), dict):
        return _from_advisories(payload["advisories"], vault, origin)
    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, dict):
        return []
    findings: list[Finding] = []
    for name, item in vulnerabilities.items():
        if isinstance(item, dict):
            findings.extend(_from_vulnerability(str(name), item, vault, origin))
    return findings


def _from_vulnerability(name: str, item: dict, vault: Vault, origin: str) -> list[Finding]:
    via = item.get("via")
    advisories = [entry for entry in via if isinstance(entry, dict)] if isinstance(via, list) else []
    nodes = item.get("nodes") if isinstance(item.get("nodes"), list) else []
    path = display_path(nodes[0]) if nodes else "package.json"
    direct = item.get("isDirect") if isinstance(item.get("isDirect"), bool) else None
    dev = _dev_flag(item)
    fix_version = _fix_version(item.get("fixAvailable"))
    if not advisories:
        return [_make(name, item, path, direct, dev, fix_version, vault, origin)]
    findings: list[Finding] = []
    for advisory in advisories:
        merged = dict(item)
        merged.update(advisory)
        findings.append(_make(name, merged, path, direct, dev, fix_version, vault, origin))
    return findings


def _make(
    name: str,
    item: dict,
    path: str,
    direct: bool | None,
    dev: bool | None,
    fix_version: str | None,
    vault: Vault,
    origin: str,
) -> Finding:
    package = str(item.get("name") or item.get("module_name") or name)
    title = clean_snippet(item.get("title") or f"{package} vulnerability", vault)
    severity = map_severity(item.get("severity"), Severity.MEDIUM)
    advisory = _advisory_id(item)
    cvss = as_float(item.get("cvss"))
    if cvss is None:
        cvss = as_float(item.get("cvssScore"))
    message = title
    url = item.get("url")
    if isinstance(url, str) and url.startswith("https://"):
        message = f"{title} ({url})"
    return Finding(
        source="npm-audit",
        sources=["npm-audit"],
        rule_id=advisory or package,
        title=title,
        message=clean_snippet(message, vault),
        severity=severity,
        original_severity=severity,
        path=path,
        package=package,
        advisory=advisory,
        cwe=normalize_cwe(item.get("cwe") or item.get("cwes")),
        cvss=cvss,
        fix_version=fix_version,
        direct=direct,
        dev_dependency=dev,
        inputs=[origin],
    )


def _from_advisories(advisories: dict, vault: Vault, origin: str) -> list[Finding]:
    findings: list[Finding] = []
    for key, item in advisories.items():
        if not isinstance(item, dict):
            continue
        findings_list = item.get("findings") if isinstance(item.get("findings"), list) else []
        paths: list[str] = []
        for found in findings_list:
            if isinstance(found, dict):
                raw_paths = found.get("paths")
                if isinstance(raw_paths, list):
                    paths.extend(str(path) for path in raw_paths)
        path = display_path(paths[0]) if paths else "package.json"
        patched = str(item.get("patched_versions") or "").strip()
        fix_version = patched if patched and patched not in {"<0.0.0", "none"} else None
        cves = item.get("cves") if isinstance(item.get("cves"), list) else []
        advisory = str(cves[0]) if cves else f"npm-{item.get('id', key)}"
        severity = map_severity(item.get("severity"), Severity.MEDIUM)
        title = clean_snippet(item.get("title") or item.get("overview") or advisory, vault)
        recommendation = clean_snippet(item.get("recommendation") or "", vault)
        finding = Finding(
            source="npm-audit",
            sources=["npm-audit"],
            rule_id=advisory,
            title=title,
            message=title,
            severity=severity,
            original_severity=severity,
            path=path,
            package=str(item.get("module_name") or ""),
            advisory=advisory,
            cwe=normalize_cwe(item.get("cwe") or item.get("cwes")),
            cvss=as_float(item.get("cvss")),
            fix_version=fix_version,
            direct=None,
            dev_dependency=None,
            inputs=[origin],
        )
        if recommendation:
            finding.fix = recommendation
        findings.append(finding)
    return findings


def _advisory_id(item: dict) -> str | None:
    url = item.get("url")
    if isinstance(url, str):
        for marker in ("GHSA-", "CVE-"):
            index = url.upper().find(marker)
            if index >= 0:
                token = url[index:].split("?")[0].strip("/").split("/")[-1]
                return token
    source = item.get("source")
    if isinstance(source, str) and source:
        return source
    cve = item.get("cve")
    if isinstance(cve, str) and cve:
        return cve
    return None


def _fix_version(value: object) -> str | None:
    if isinstance(value, dict):
        version = value.get("version")
        if isinstance(version, str) and version:
            return version
    if value is True:
        return "a patched release"
    return None


def _dev_flag(item: dict) -> bool | None:
    for key in ("dev", "isDev"):
        if isinstance(item.get(key), bool):
            return item[key]
    return None
