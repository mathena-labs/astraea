"""Redaction keeps a fingerprint and drops the value."""

from astraea.redact import Vault, inspect_secret, is_demo_sequence, is_strong_sample, redact_text

TOKEN = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"


def test_known_token_is_fingerprinted_and_removed():
    vault = Vault()
    note = inspect_secret(TOKEN, vault)
    rendered = redact_text(f"token = {TOKEN}", vault)
    assert note.kind == "GitHub personal access token"
    assert note.fingerprint
    assert note.sample
    assert not note.strong_sample
    assert TOKEN not in rendered
    assert "ghp_***" in rendered


def test_private_key_block_is_removed():
    vault = Vault()
    block = "-----BEGIN PRIVATE KEY-----\nQUFBQUFBQUFBQUFBQUFBQQ==\n-----END PRIVATE KEY-----"
    note = inspect_secret(block, vault)
    rendered = redact_text(f"material follows {block} end", vault)
    assert note.kind == "Private key"
    assert "QUFBQUFBQUFBQUFBQUFBQQ==" not in rendered
    assert "BEGIN PRIVATE KEY" not in rendered


def test_placeholder_and_published_example():
    assert is_strong_sample("your-api-key-here")
    assert is_strong_sample(AWS_EXAMPLE)
    assert is_demo_sequence(TOKEN)
    assert not is_strong_sample(TOKEN)


def test_assignment_value_is_removed():
    vault = Vault()
    rendered = redact_text('api_key = "supersecretvalue123"', vault)
    assert "supersecretvalue123" not in rendered
    assert "api_key" in rendered
