"""Redaction helpers. A secret may be seen while parsing. It must not leave the process."""

from __future__ import annotations

import hashlib
import re

# Known token shapes. The value is recorded in the vault and replaced before output or a prompt.
_TOKEN_SPECS: list[tuple[str, str, re.Pattern[str]]] = [
    ("GitHub personal access token", "ghp_", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("GitHub OAuth token", "gho_", re.compile(r"gho_[A-Za-z0-9]{36}")),
    ("GitHub fine-grained personal access token", "github_pat_", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("GitLab personal access token", "glpat-", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}")),
    ("Slack token", "xox", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("AWS access key", "AKIA", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Anthropic API key", "sk-ant-", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI-style API key", "sk-", re.compile(r"sk-[A-Za-z0-9_\-]{20,}")),
    ("Google API key", "AIza", re.compile(r"AIza[0-9A-Za-z\-_]{20,}")),
    ("npm token", "npm_", re.compile(r"npm_[A-Za-z0-9]{36}")),
]

_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")

_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|"
    r"client[_-]?secret|auth)\b(\s*[:=]\s*)(['\"]?)([^\s'\"]{8,})\3"
)

_PLACEHOLDER_VALUES = {
    "changeme",
    "change-me",
    "change_me",
    "password",
    "secret",
    "token",
    "todo",
    "fixme",
    "xxx",
    "xxxx",
    "xxxxx",
    "your-token",
    "your_token",
    "your-api-key",
    "your_api_key",
    "your-api-key-here",
    "replace-me",
    "replace_me",
    "placeholder",
    "dummy",
    "example",
    "redacted",
    "insert-token",
    "insert_token",
    "not-a-real-key",
    "fake-token",
}

_KNOWN_EXAMPLES = (
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "examplekey",
)


class Vault:
    """In-memory set of secret strings that must be stripped from every output."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add(self, value: str | None) -> None:
        if not value:
            return
        text = value.strip()
        if len(text) < 8:
            return
        self.values.add(text)

    def scrub(self, text: str) -> str:
        redacted = text
        for secret in sorted(self.values, key=len, reverse=True):
            if secret and secret in redacted:
                redacted = redacted.replace(secret, "***")
        return redacted


class SecretNote:
    """What a parser is allowed to keep after seeing a secret value."""

    def __init__(self, kind: str | None, fingerprint: str | None, sample: bool, strong_sample: bool) -> None:
        self.kind = kind
        self.fingerprint = fingerprint
        self.sample = sample
        self.strong_sample = strong_sample


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def harvest_secrets(text: str | None, vault: Vault) -> SecretNote:
    """Pull known secret shapes out of a snippet or a message. Prose itself is not a secret."""
    if not text:
        return SecretNote(None, None, False, False)
    notes: list[SecretNote] = []
    for match in _PRIVATE_KEY.finditer(text):
        notes.append(inspect_secret(match.group(0), vault))
    for _kind, _prefix, pattern in _TOKEN_SPECS:
        for match in pattern.finditer(text):
            notes.append(inspect_secret(match.group(0), vault))
    for match in _ASSIGNMENT.finditer(text):
        notes.append(inspect_secret(match.group(4), vault))
    if not notes:
        return SecretNote(None, None, False, False)
    chosen = notes[0]
    for note in notes:
        if note.kind == "Private key":
            chosen = note
            break
        if note.kind and not chosen.kind:
            chosen = note
    return SecretNote(
        chosen.kind,
        chosen.fingerprint,
        any(note.sample for note in notes),
        any(note.strong_sample for note in notes),
    )


def inspect_secret(value: str | None, vault: Vault) -> SecretNote:
    """Record one exact secret value and return only a fingerprint and a kind."""
    if value is None:
        return SecretNote(None, None, False, False)
    text = str(value).strip()
    if not text:
        return SecretNote(None, None, False, False)
    vault.add(text)
    kind = _kind_of(text)
    sample = is_sample(text)
    strong = is_strong_sample(text)
    digest = fingerprint(text) if len(text) >= 8 or kind else None
    if kind and digest is None:
        digest = fingerprint(text)
    return SecretNote(kind, digest, sample, strong)


def is_sample(value: str) -> bool:
    return is_strong_sample(value) or is_demo_sequence(value)


def is_strong_sample(value: str) -> bool:
    """True when the value is a placeholder or a published sample key."""
    text = value.strip()
    if not text:
        return False
    lowered = text.lower()
    compact = re.sub(r"\s+", "", lowered)
    if lowered in _PLACEHOLDER_VALUES:
        return True
    if any(item in compact for item in _KNOWN_EXAMPLES):
        return True
    if re.fullmatch(r"x{3,}|\*{3,}|\.{3,}", lowered):
        return True
    if re.fullmatch(r"<[^>]+>|\{[^}]+\}", text):
        return True
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", text):
        return True
    markers = (
        "changeme",
        "replace-me",
        "replace_me",
        "your-token",
        "your_token",
        "your-api-key",
        "your_api_key",
        "placeholder",
        "insert-token",
        "not-a-real",
        "fake-token",
        "example-key",
        "example_key",
    )
    if any(word in lowered for word in markers):
        return True
    if lowered.startswith(("example", "fake-token", "dummy")):
        return True
    return False


def is_demo_sequence(value: str) -> bool:
    """The sequential fake used in Phylakes demos, such as ghp_ plus 0-9 then a-z."""
    body = _strip_prefix(value).lower()
    if "0123456789" in body and "abcdefghijklmnopqrstuvwxyz" in body:
        return True
    return False


def redact_text(text: str, vault: Vault) -> str:
    """Replace known secret shapes, then any exact value the vault has seen."""
    if not text:
        return ""

    def _sub(pattern: re.Pattern[str], prefix: str, source: str) -> str:
        def replacer(match: re.Match[str]) -> str:
            vault.add(match.group(0))
            return f"{prefix}***" if prefix else "***"

        return pattern.sub(replacer, source)

    redacted = text
    redacted = _sub(_PRIVATE_KEY, "", redacted)
    for _kind, prefix, pattern in _TOKEN_SPECS:
        redacted = _sub(pattern, prefix, redacted)

    def assignment_replacer(match: re.Match[str]) -> str:
        vault.add(match.group(4))
        return f"{match.group(1)}{match.group(2)}{match.group(3)}***{match.group(3)}"

    redacted = _ASSIGNMENT.sub(assignment_replacer, redacted)
    return vault.scrub(redacted)


def _kind_of(value: str) -> str | None:
    if _PRIVATE_KEY.search(value):
        return "Private key"
    for kind, _prefix, pattern in _TOKEN_SPECS:
        if pattern.search(value):
            return kind
    return None


def _strip_prefix(value: str) -> str:
    text = value.strip()
    for _kind, prefix, _pattern in _TOKEN_SPECS:
        if text.startswith(prefix):
            return text[len(prefix) :]
    return text
