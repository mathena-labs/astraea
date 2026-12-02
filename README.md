![Astraea banner: the word Astraea beside golden scales and a wireframe figure](docs/assets/astraea-banner.png)

# Astraea

Weigh every finding. Keep the ones that matter.

[![CI](https://github.com/mathena-labs/astraea/actions/workflows/ci.yml/badge.svg)](https://github.com/mathena-labs/astraea/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![PyPI](https://img.shields.io/badge/PyPI-not%20published%20yet-lightgrey)](#install)

Astraea is part of the Phylakes, Mathena Labs' family of open-source AI security tools. It is a local triage layer for the reports you already have: SARIF, Gitleaks, Semgrep, and npm audit.

**Defensive use only.** Run it on reports from systems you own or are allowed to assess. Astraea is an advisor, not a sign-off. It dedupes and ranks with no API key. A model runs only if you pass `--explain`, and secret values are redacted before that request leaves the machine.

## Why it matters

Gitleaks, Semgrep, and npm audit are good at finding things. They are also good at burying a team. The same leaked token shows up in a JSON report and again in SARIF. A sample key in the docs sits next to a SQL injection in `src/`. A low-severity dev dependency looks the same, in a morning email, as a direct dependency with a fix.

People already pipe findings at a model. Many of those tools are a thin wrapper around one vendor, or they only understand one scanner. The useful gap is a triage step that still works with the model turned off:

- One finding shape, whatever the scanner called it.
- Duplicates collapsed, including the same hit in native JSON and in SARIF.
- A rank from severity and how exploitable the finding looks.
- A plain-English explanation and a fix, written locally.
- A false positive that stays in the report with a reason. A critical finding is never dropped quietly.
- `--fail-on` uses the severity after triage, so a documented sample key does not fail a high gate.

## Features

- Ingest SARIF 2.1.0, Gitleaks JSON, Semgrep JSON, and npm audit JSON (the current vulnerabilities report and the older advisories report).
- Normalize every result into one finding: rule, path, line, severity, snippet, package, advisory, CWE.
- Dedupe secrets by fingerprint and path, advisories by package and id, and code findings by rule, path, and line.
- Rank with a deterministic score. Test paths, documentation, placeholders, CVSS, and scanner confidence all move the score.
- Verdicts are `true_positive`, `needs_review`, or `false_positive`. The reason is always stored.
- Write a terminal report, Markdown, JSON, and SARIF.
- Optional `--explain` against any OpenAI-compatible endpoint, including a local Ollama server. Off by default.
- Redact known token shapes, private keys, and any exact secret the parser saw, in every report and in the model request.
- A GitHub Action that runs the same command.

## Install

Astraea is not on PyPI yet. The package is ready to publish; until then, install from GitHub. You need Python 3.11 or newer.

With [pipx](https://pipx.pypa.io/) (leaves Astraea on your PATH):

```bash
pipx install "astraea @ git+https://github.com/mathena-labs/astraea.git"
```

One shot, without a permanent install, using [uv](https://docs.astral.sh/uv/):

```bash
uvx --from git+https://github.com/mathena-labs/astraea.git astraea triage
```

From a git checkout:

```bash
git clone https://github.com/mathena-labs/astraea.git
cd astraea
pip install .
```

Plain `pip` from GitHub, if you do not use pipx:

```bash
pip install "astraea @ git+https://github.com/mathena-labs/astraea.git"
```

## Quick start

Point Astraea at a report or a directory of reports. JSON and SARIF files are picked up. Other files are left alone.

```bash
astraea triage
astraea triage gitleaks.json semgrep.json npm-audit.json
astraea triage ./scans --fail-on high
astraea triage ./scans --format sarif --out astraea.sarif
```

This repository ships sanitized fixtures in [`examples/`](examples/). The token there is a sequential fake, the AWS key is the published example key, and the advisories are public ids used as sample input. Triage the folder:

```bash
astraea triage examples --no-write
```

`--no-write` prints the report and does not save files. A normal triage also writes `astraea-report.md` and `astraea.sarif` in the current directory. You should see this, and the process should exit 2. That exit code means "findings at or above high after triage", not "Astraea crashed".

```text
Astraea 0.1.0    6 inputs    9 raw    7 findings after dedupe
Defensive use only. Advisor, not a sign-off. Secrets redacted. Model not called.

HIGH      71.2  true positive   semgrep    python.lang.security.audit.formatted-sql-query.formatted-sql-query
           src/app.py:18
           Detected a formatted SQL query. Use parameterized queries. This match is in `src/app.py`
           at line 18. CWE-89. Scanner confidence: high. Merged 2 reports of this finding.
HIGH      69.6  true positive   npm-audit  GHSA-35jh-r3h4-6jhm
           node_modules/lodash
           lodash is affected by GHSA-35jh-r3h4-6jhm: Command Injection in lodash. CVSS 7.2. A fix
           is listed at 4.17.21. It is a direct dependency.
HIGH      59.2  needs review    gitleaks   github-pat
           src/billing/client.py:4
           GitHub personal access token showed up in `src/billing/client.py` at line 4. The value
           is redacted. Fingerprint `6675cd0c365d`. If this file is tracked by git, treat the
           credential as public and rotate it. The value matches a sequential sample pattern.
           Astraea kept the scanner severity. Merged 2 reports of this finding.
MEDIUM    22.4  needs review    semgrep    python.lang.security.audit.formatted-sql-query.formatted-sql-query
           tests/test_app.py:9
           Detected a formatted SQL query. Use parameterized queries. This match is in
           `tests/test_app.py` at line 9. CWE-89. Scanner confidence: low. Low-confidence Semgrep
           match in a test path. Severity is capped at medium until someone confirms it.
LOW       10.9  needs review    npm-audit  GHSA-xvch-5gv4-984h
           node_modules/minimist
           minimist is affected by GHSA-xvch-5gv4-984h: Prototype Pollution in minimist. CVSS 3.1.
           A fix is listed at 1.2.6. It is pulled in by another package. The report marked it as a
           development dependency. Confirm the package is not shipped to production.
INFO       5.4  false positive  gitleaks   aws-access-token
           docs/sample.env:1
           A scanner match for AWS access key in `docs/sample.env` at line 1 is a likely false
           positive. The value looks like a placeholder, a published sample, or a documentation
           fixture. The value is redacted. Fingerprint `1a5d44a2dca1`. The finding stays in the
           report.
INFO       4.3  false positive  gitleaks   generic-api-key
           tests/fixtures/config.py:2
           A scanner match for Generic API key in `tests/fixtures/config.py` at line 2 is a likely
           false positive. The value looks like a placeholder, a published sample, or a
           documentation fixture. The value is redacted. Fingerprint `e25f45c33ff8`. The finding
           stays in the report.

exit 2  (--fail-on high)
```

Nine raw results became seven findings: the GitHub token was in both Gitleaks JSON and Gitleaks SARIF, and the SQL injection was in both Semgrep JSON and Semgrep SARIF. The SQL injection and the direct lodash advisory outrank the sequential token. The published AWS example key and the `your-api-key-here` placeholder are still listed, at info, with a reason. The full Markdown write-up is [examples/sample-report.md](examples/sample-report.md).

An empty Semgrep report exits 0:

```bash
astraea triage examples/clean-semgrep.json --no-write
```

## Usage

```bash
# Terminal, Markdown, JSON, or SARIF. --out writes that format.
astraea triage examples --format json --out astraea.json --no-write
astraea triage examples --format markdown --out astraea-report.md --no-write
astraea triage examples --format sarif --out astraea.sarif --no-write

# The gate uses severity after triage. False positives do not fail it.
astraea triage examples --fail-on medium
astraea triage examples --fail-on none

# Optional model. The key is an environment variable, not a flag.
export ASTRAEA_API_KEY="sk-..."
astraea triage examples --explain --no-write

# A local OpenAI-compatible server, such as Ollama. No key required.
astraea triage examples --explain \
  --base-url http://127.0.0.1:11434/v1 \
  --model llama3.1 \
  --no-write
```

From Python, the same pipeline is `triage_paths`:

```python
from pathlib import Path

from astraea.run import triage_paths

report = triage_paths([Path("gitleaks.json"), Path("semgrep.json")], fail_on="high")
for finding in report.findings:
    print(f"{finding.rank:5.1f}  {finding.verdict.value:<16} {finding.rule_id}")
```

Pass `explain=True` only when a key or a local endpoint is configured. Tests should pass a fake `transport` and should not open a socket.

## Configuration

v0.1 has no settings file. Flags choose the inputs, the format, and the gate. The model is configured with environment variables so the key does not land in shell history.

| Name | Default | What it does |
| --- | --- | --- |
| `--fail-on` | `high` | Exit 2 at this post-triage severity or above: `critical`, `high`, `medium`, `low`, `info`, or `none` |
| `--format` | `pretty` | `pretty`, `markdown`, `json`, or `sarif` |
| `--out` | | Also write the selected format to this path |
| `--sarif` / `--markdown` | | Also write that format, alongside whatever `--format` printed |
| `--no-write` | off | Skip the default `astraea-report.md` and `astraea.sarif` |
| `--explain` | off | Ask a model to revise the verdict, the explanation, and the fix |
| `--base-url` | | Overrides `ASTRAEA_BASE_URL` |
| `--model` | | Overrides `ASTRAEA_MODEL` |
| `ASTRAEA_API_KEY` | unset | Bearer token for `--explain`. `OPENAI_API_KEY` is the fallback |
| `ASTRAEA_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL. `OPENAI_BASE_URL` is the fallback |
| `ASTRAEA_MODEL` | `gpt-4o-mini` | Model name sent with `--explain` |

A hosted endpoint needs a key. A base URL on `localhost`, `127.0.0.1`, or `::1` does not. Astraea never accepts the key as a command-line argument.

## How a finding is weighed

The short version:

1. Parse each file and redact secrets while the raw value is still in memory. The finding keeps a kind and a 12-character fingerprint.
2. Merge duplicates.
3. Assign a verdict. Placeholders and published sample keys become false positives and drop to info. A sequential demo token in a source file stays at the scanner severity and is marked needs review. A critical finding can be called a false positive only with a written reason, and it remains in the report.
4. Score exploitability from 0.05 to 0.99 using CVSS, scanner confidence, direct versus dev dependencies, and whether the path looks like a test or a doc.
5. Rank with `severity weight × (0.35 + 0.65 × exploitability)`. Weights are critical 100, high 80, medium 50, low 25, info 10.
6. If you passed `--explain`, send the redacted finding and a short snippet. Apply the model's verdict only when it is well-formed. Then rank again.

The formulas, dedupe keys, and the critical-finding rule are in [docs/triage.md](docs/triage.md).

## Output formats

| Format | Flag | What it is |
| --- | --- | --- |
| Terminal | `--format pretty` (the default) | A ranked list for a person at the keyboard |
| Markdown | `--format markdown` | A report you can paste into a pull request or an email |
| JSON | `--format json` | One object for scripts. Secret values are not a field |
| SARIF | `--format sarif` | SARIF 2.1.0 that GitHub code scanning can import |

A secret never appears in any of these. The finding names the kind, the location, a prefix such as `ghp_`, and a fingerprint.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above the threshold. False positives do not count |
| 2 | The gate failed. Astraea worked, and a finding is at or above `--fail-on` after triage |
| 1 | Astraea could not run: missing path, a file you named that is not a known report, a bad flag, or `--explain` with no key and no local endpoint |

## Use in GitHub Actions

The Action in this repo runs the same `astraea triage` command. There is no release tag yet. After `main` contains this file, pin `@main` or, later, a commit SHA.

The triage exits 2 when it finds a high or critical issue after triage. That fails the job on purpose. The SARIF upload still runs, so GitHub can show the findings under Security, then Code scanning alerts. `--explain` stays off. Turn it on only if the job is allowed to call your endpoint, and store the key as a secret.

```yaml
name: Astraea
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  astraea:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: mathena-labs/astraea@main
        with:
          path: scans/
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: astraea.sarif
```

`security-events: write` is what lets the SARIF file become code-scanning alerts. `if: always()` uploads the report even when the triage fails the gate. Code scanning must be enabled for the repository (Settings, then Code security).

## FAQ

**Does it need an API key?**
No. Dedupe, rank, the plain-English explanation, and all four report formats run on the machine with no network call. `--explain` is optional.

**Will it print a live token?**
It reports the kind of secret, where it was, and a fingerprint. The value is replaced before the report is written and before a prompt is built. Rotate a key that was ever committed.

**What leaves the machine if I pass `--explain`?**
A redacted finding: rule, path, line, severity, a short snippet with secrets removed, and the deterministic verdict. The raw report and the rest of the repo are not uploaded. Use an endpoint you trust. A local model never has to leave the machine.

**Why did the examples exit 2?**
The fixtures include a real-looking SQL injection and a high npm advisory. Exit 2 is the gate doing its job. `astraea triage examples/clean-semgrep.json` exits 0. The sample AWS key is a false positive and does not, by itself, fail `--fail-on high`.

**Can it hide a critical finding?**
No. Every parsed finding is in the report. A critical result is marked a false positive only with a recorded reason, and the gate then sees info. If a model marks a critical finding a false positive and gives no reason, Astraea keeps the original severity.

**Is a false positive a sign-off?**
No. "False positive" here means the deterministic rules, or the model you opted into, recorded a reason to lower it. A person still owns the decision.

## Roadmap

v0.1 reads SARIF, Gitleaks, Semgrep, and npm audit, dedupes, ranks, explains in plain English, writes Markdown, JSON, and SARIF, and ships a GitHub Action. The model is optional.

Later, if they earn a place: reachability hints, a bit of repo context such as test paths and ignore files, a local feedback file that improves the next run, pull-request comments, and a calibration set so triage quality can be measured. None of that is in this version.

## Contributing

Issues and pull requests are welcome, including a new scanner parser. Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).

```bash
pip install -e ".[dev]"
ruff check astraea tests
pytest
```

## Security policy

Report a vulnerability in private. Use [GitHub security advisories](https://github.com/mathena-labs/astraea/security/advisories/new). Do not open a public issue that contains a live token. Details are in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
