"""Optional OpenAI-compatible explanation. Off unless the caller asks.

The request body is redacted before it is sent. Tests pass a fake transport and never open a socket.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from urllib.parse import urlsplit

from astraea.models import Finding, Severity, Verdict
from astraea.redact import Vault, redact_text
from astraea.triage.explain import explain_finding

SYSTEM_PROMPT = """You are Astraea, a defensive triage assistant for application-security findings.
You advise. You do not sign off, and you do not write exploit steps, payloads, or proof-of-concept attacks.
Secret values in the input are already redacted. Do not ask for a raw secret and do not invent one.
Respond with JSON only, no markdown, in this shape:
{"findings":[{"fingerprint":"...","verdict":"true_positive|false_positive|needs_review","reason":"...","explanation":"...","fix":"..."}]}
A false_positive verdict needs a reason. A critical finding stays in the report either way.
"""

Transport = Callable[[str, dict[str, str], dict], dict]

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


class AdvisorError(Exception):
    """The optional model step failed. The deterministic report was not trusted as a sign-off."""


def resolve_advisor(base_url: str | None, model: str | None, api_key: str | None) -> tuple[str, str, str]:
    """Return base URL, model, and key. A missing key is an error except on a local endpoint."""
    import os

    resolved_url = (base_url or os.environ.get("ASTRAEA_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or "").strip()
    if not resolved_url:
        resolved_url = "https://api.openai.com/v1"
    resolved_model = (model or os.environ.get("ASTRAEA_MODEL") or "gpt-4o-mini").strip()
    if api_key is not None:
        resolved_key = api_key.strip()
    else:
        resolved_key = (os.environ.get("ASTRAEA_API_KEY") or os.environ.get("OPENAI_API_KEY") or "").strip()
    if not resolved_key and not _is_local(resolved_url):
        raise AdvisorError(
            "pass --explain with ASTRAEA_API_KEY or OPENAI_API_KEY set, "
            "or set ASTRAEA_BASE_URL to a local OpenAI-compatible endpoint such as Ollama."
        )
    return resolved_url.rstrip("/"), resolved_model, resolved_key


def advisor_label(model: str, base_url: str) -> str:
    host = urlsplit(base_url).hostname or base_url
    return f"{model} via {host}"


def advise(
    findings: list[Finding],
    vault: Vault,
    *,
    model: str,
    base_url: str,
    api_key: str,
    transport: Transport,
) -> None:
    """Ask the model for a verdict and a plain explanation. Findings the model omits stay as they are."""
    if not findings:
        return
    endpoint = base_url.rstrip("/") + "/chat/completions"
    batch_size = 8
    for start in range(0, len(findings), batch_size):
        batch = findings[start : start + batch_size]
        payload = _payload(batch, vault, model)
        headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "astraea/0.1.0"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        try:
            response = transport(endpoint, headers, payload)
        except AdvisorError:
            raise
        except Exception as exc:
            raise AdvisorError("the model request failed. Check the base URL and the key.") from exc
        _apply_response(batch, response, vault)


def default_transport(url: str, headers: dict[str, str], payload: dict) -> dict:
    import urllib.error
    import urllib.request

    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise AdvisorError(f"the model request failed (HTTP {exc.code}).") from exc
    except urllib.error.URLError as exc:
        raise AdvisorError("the model request failed. Check the base URL.") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AdvisorError("the model returned a response that was not JSON.") from exc
    if not isinstance(parsed, dict):
        raise AdvisorError("the model returned a response that was not a JSON object.")
    return parsed


def _payload(findings: list[Finding], vault: Vault, model: str) -> dict:
    items = []
    for finding in findings:
        items.append(
            {
                "fingerprint": finding.fingerprint,
                "source": finding.source,
                "rule_id": finding.rule_id,
                "severity": finding.original_severity.value,
                "path": finding.path,
                "line": finding.start_line,
                "title": finding.title,
                "message": finding.message[:500],
                "snippet": finding.snippet[:500],
                "deterministic_verdict": finding.verdict.value,
                "deterministic_reason": finding.verdict_reason,
                "cwe": finding.cwe,
                "package": finding.package,
                "advisory": finding.advisory,
            }
        )
    user = json.dumps({"findings": items}, indent=2)
    user = redact_text(user, vault)
    return {
        "model": model,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
    }


def _apply_response(findings: list[Finding], response: dict, vault: Vault) -> None:
    content = _content(response)
    advice = _parse_advice(content)
    by_id = {item.fingerprint: item for item in findings}
    for entry in advice:
        if not isinstance(entry, dict):
            continue
        fingerprint = str(entry.get("fingerprint") or "")
        finding = by_id.get(fingerprint)
        if finding is None:
            continue
        _apply_one(finding, entry, vault)


def _apply_one(finding: Finding, entry: dict, vault: Vault) -> None:
    verdict_text = str(entry.get("verdict") or "").strip().lower()
    reason = redact_text(str(entry.get("reason") or ""), vault).strip()
    explanation = redact_text(str(entry.get("explanation") or ""), vault).strip()
    fix = redact_text(str(entry.get("fix") or ""), vault).strip()
    applied = False
    if verdict_text == Verdict.FALSE_POSITIVE.value:
        if not reason:
            if finding.original_severity == Severity.CRITICAL:
                finding.verdict_reason = (
                    "The model marked this critical finding a false positive and gave no reason. "
                    "Astraea kept the original severity."
                )
            return
        finding.verdict = Verdict.FALSE_POSITIVE
        finding.verdict_reason = reason
        finding.severity = Severity.INFO
        applied = True
    elif verdict_text == Verdict.TRUE_POSITIVE.value:
        finding.verdict = Verdict.TRUE_POSITIVE
        finding.severity = finding.original_severity
        if reason:
            finding.verdict_reason = reason
        applied = True
    elif verdict_text == Verdict.NEEDS_REVIEW.value:
        finding.verdict = Verdict.NEEDS_REVIEW
        finding.severity = finding.original_severity
        if reason:
            finding.verdict_reason = reason
        applied = True
    if not applied:
        return
    finding.llm_used = True
    if explanation:
        finding.explanation = explanation
    else:
        explain_finding(finding)
    if fix:
        finding.fix = fix


def _content(response: dict) -> str:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise AdvisorError("the model response did not include a choice.")
    message = choices[0].get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise AdvisorError("the model response did not include message content.")
    return message["content"]


def _parse_advice(content: str) -> list:
    text = content.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AdvisorError("the model response was not valid JSON.") from exc
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        raise AdvisorError("the model response did not list findings.")
    return data


def _is_local(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or "").lower()
    return host in _LOCAL_HOSTS
