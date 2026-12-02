"""Path signals used to judge exploitability. The file is not opened."""

from __future__ import annotations

_TEST_PARTS = (
    "/test/",
    "/tests/",
    "/__tests__/",
    "/spec/",
    "/specs/",
    "/fixtures/",
    "/fixture/",
    "/testdata/",
    "/testing/",
)

_EXAMPLE_PARTS = (
    "/docs/",
    "/doc/",
    "/examples/",
    "/example/",
    "/samples/",
    "/sample/",
    "/demo/",
    "/demos/",
)


def normalize(path: str) -> str:
    text = path.replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text


def _padded(path: str) -> str:
    return f"/{normalize(path).lower().strip('/')}/"


def is_test_path(path: str) -> bool:
    padded = _padded(path)
    name = padded.strip("/").rsplit("/", 1)[-1]
    if any(part in padded for part in _TEST_PARTS):
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name.endswith("_test.go"):
        return True
    if ".test." in name or ".spec." in name:
        return True
    return False


def is_example_path(path: str) -> bool:
    padded = _padded(path)
    name = padded.strip("/").rsplit("/", 1)[-1]
    if any(part in padded for part in _EXAMPLE_PARTS):
        return True
    if name in {"readme.md", "readme", "changelog.md"}:
        return True
    return False
