"""CLI exit codes. No network."""

from pathlib import Path

from astraea.cli import app
from typer.testing import CliRunner

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"
TOKEN = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "astraea 0.1.0" in result.stdout


def test_examples_exit_2_and_hide_the_token():
    result = runner.invoke(app, ["triage", str(EXAMPLES), "--no-write"])
    assert result.exit_code == 2
    assert "formatted-sql-query" in result.stdout
    assert "Secrets redacted" in result.stdout
    assert TOKEN not in result.stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in result.stdout


def test_clean_file_exits_0():
    result = runner.invoke(app, ["triage", str(EXAMPLES / "clean-semgrep.json"), "--no-write"])
    assert result.exit_code == 0
    assert "No findings" in result.stdout


def test_explain_without_a_key_exits_1(monkeypatch):
    monkeypatch.delenv("ASTRAEA_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ASTRAEA_BASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    result = runner.invoke(app, ["triage", str(EXAMPLES / "clean-semgrep.json"), "--explain", "--no-write"])
    text = f"{result.stdout}\n{result.stderr or ''}"
    assert result.exit_code == 1
    assert "ASTRAEA_API_KEY" in text


def test_unknown_explicit_file_exits_1():
    result = runner.invoke(app, ["triage", str(ROOT / "tests" / "fixtures" / "folder" / "notes.json"), "--no-write"])
    assert result.exit_code == 1
