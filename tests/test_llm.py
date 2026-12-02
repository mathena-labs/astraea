"""The model step is opt-in, and the request is redacted before it can leave."""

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
PEM_BODY = "QUFBQUFBQUFBQUFBQUFBQQ=="


def test_default_triage_does_not_open_a_socket(monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("network")

    monkeypatch.setattr("urllib.request.urlopen", boom)
    report = triage_paths([EXAMPLES], fail_on="none")
    assert report.advisor is None
    assert all(not finding.llm_used for finding in report.findings)


def test_explain_requires_a_key_for_a_hosted_endpoint(monkeypatch):
    monkeypatch.delenv("ASTRAEA_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ASTRAEA_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    with pytest.raises(AstraeaError, match="ASTRAEA_API_KEY"):
        triage_paths([EXAMPLES / "clean-semgrep.json"], explain=True)


def test_prompt_and_echoed_secret_stay_on_the_machine():
    seen: dict = {}

    def transport(url, headers, payload):
        seen["url"] = url
        seen["headers"] = headers
        seen["payload"] = payload
        blob = json.dumps(payload)
        assert TOKEN not in blob
        assert "sk-local-test-key" not in blob
        user = json.loads(payload["messages"][1]["content"])
        token_finding = next(item for item in user["findings"] if item["rule_id"] == "github-pat")
        body = {
            "findings": [
                {
                    "fingerprint": token_finding["fingerprint"],
                    "verdict": "true_positive",
                    "reason": "The file is application code.",
                    "explanation": f"Rotate the leaked token {TOKEN} now.",
                    "fix": "Revoke it.",
                }
            ]
        }
        return {"choices": [{"message": {"content": json.dumps(body)}}]}

    report = triage_paths(
        [EXAMPLES / "gitleaks.json"],
        explain=True,
        base_url="http://127.0.0.1:9/v1",
        model="fake-local",
        api_key="sk-local-test-key",
        transport=transport,
        fail_on="none",
    )
    assert seen["url"] == "http://127.0.0.1:9/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer sk-local-test-key"
    assert report.advisor == "fake-local via 127.0.0.1"
    token = next(item for item in report.findings if item.rule_id == "github-pat")
    assert token.llm_used
    assert token.verdict == Verdict.TRUE_POSITIVE
    assert TOKEN not in token.explanation
    assert TOKEN not in render(report, "markdown")
    assert TOKEN not in render(report, "sarif")


def test_model_cannot_drop_a_critical_finding_without_a_reason():
    def transport(_url, _headers, payload):
        user = json.loads(payload["messages"][1]["content"])
        fingerprint = user["findings"][0]["fingerprint"]
        body = {"findings": [{"fingerprint": fingerprint, "verdict": "false_positive", "reason": ""}]}
        return {"choices": [{"message": {"content": json.dumps(body)}}]}

    report = triage_paths(
        [FIXTURES / "critical-key.json"],
        explain=True,
        base_url="http://127.0.0.1:9/v1",
        api_key="local",
        transport=transport,
    )
    finding = report.findings[0]
    assert finding.severity == Severity.CRITICAL
    assert finding.verdict == Verdict.TRUE_POSITIVE
    assert "no reason" in finding.verdict_reason.lower()
    assert PEM_BODY not in json.dumps(report.model_dump(mode="json"))
    assert report.failed


def test_model_false_positive_on_critical_keeps_the_finding_and_the_reason():
    def transport(_url, _headers, payload):
        user = json.loads(payload["messages"][1]["content"])
        fingerprint = user["findings"][0]["fingerprint"]
        assert PEM_BODY not in payload["messages"][1]["content"]
        body = {
            "findings": [
                {
                    "fingerprint": fingerprint,
                    "verdict": "false_positive",
                    "reason": "The block is a fixture and the process that reads it is a unit test.",
                    "explanation": "This private key is a fixture.",
                    "fix": "Leave the fixture, and keep live keys out of the tree.",
                }
            ]
        }
        return {"choices": [{"message": {"content": json.dumps(body)}}]}

    report = triage_paths(
        [FIXTURES / "critical-key.json"],
        explain=True,
        base_url="http://127.0.0.1:9/v1",
        api_key="local",
        transport=transport,
        fail_on="high",
    )
    finding = report.findings[0]
    assert finding.verdict == Verdict.FALSE_POSITIVE
    assert finding.severity == Severity.INFO
    assert finding.verdict_reason.startswith("The block is a fixture")
    assert report.failed is False
    assert len(report.findings) == 1
