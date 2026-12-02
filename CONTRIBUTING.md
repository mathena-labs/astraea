# Contributing to Astraea

Thanks for helping. Astraea is a defensive triage tool, and a piece of the Phylakes, Mathena Labs' family of open-source AI security tools. Please read the [code of conduct](CODE_OF_CONDUCT.md) before participating.

Changes should keep the default path offline: no network calls unless the user passed `--explain`, no exploit payloads, and no raw secrets in output, logs, prompts, or tests.

## Setup

Python 3.11 or newer.

```bash
pip install -e ".[dev]"
ruff check astraea tests
pytest
```

`astraea triage examples --no-write` exits 2 because the demo reports are supposed to fail the default `high` gate. `astraea triage examples/clean-semgrep.json --no-write` exits 0.

## Adding a parser

Native readers live in `astraea/ingest/`. SARIF is the escape hatch for a tool that already emits it.

- Detect the file from its JSON shape in `astraea/ingest/detect.py`. A filename is not required.
- Map the tool's severity onto `critical`, `high`, `medium`, `low`, or `info`.
- Run secret fields and snippets through `inspect_secret` or `harvest_secrets` before anything is stored. The finding may keep a fingerprint. It may not keep the value.
- Add a fixture under `tests/fixtures/` or `examples/`. Tests must not call the network.
- Cover the happy path, an empty report, and a case where a fake secret in the fixture does not appear in pretty, JSON, Markdown, or SARIF output.

A new heuristic belongs in `astraea/triage/heuristics.py` with a fixture that locks the verdict, the reason, and the post-triage severity. Do not drop a finding to make a gate pass. Lower the severity and record why.

## Secrets

If you touch parsing, ranking, or reporting, assume a snippet might be a secret. `astraea/report` scrubs the vault and known token shapes on the way out. `astraea/llm` scrubs the request body before the transport sees it, and scrubs the response before it is stored. Do not log report bodies or request payloads.

Use sequential fakes such as `ghp_` followed by `0-9` then `a-z`, or the published AWS example key. Do not put a live token, a real private key, or a customer string in the repo.

## The model

`--explain` is off by default. Tests pass a fake transport into `triage_paths`. Do not add a test that calls a hosted model. A critical finding still needs a reason before it can be marked a false positive.

## Pull requests

- Keep the diff focused on one change.
- Run `ruff check astraea tests` and `pytest`.
- If a finding's wording changed, paste a redacted sample in the pull request.
- Do not publish to PyPI or push a release tag as part of a contribution. Maintainers cut releases separately.

## Issues

- A crash, a missed file, or a bad report: use the bug template.
- A scanner format Astraea does not read yet: use the scanner-format template, with a redacted sample.
- Anything else: use the feature template.
- A vulnerability: do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your work is licensed under the Apache License 2.0, the same license as the rest of the repository.
