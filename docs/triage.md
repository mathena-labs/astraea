# How Astraea triages

This is the deterministic pass. It runs with no model. `--explain` can revise a verdict afterward, and it cannot delete a finding.

## One finding

Every parser produces the same object: source, rule id, title, message, path, line, severity, and a redacted snippet. Secrets also get a kind and a SHA-256 fingerprint truncated to 12 hex characters. Dependency findings get a package name, an advisory id, CVSS when the report has it, and whether a fix version was listed.

The raw secret is held only long enough to fingerprint it and to add it to an in-memory vault. The vault is used to scrub reports and prompts. It is not serialized.

## Dedupe

| Kind | Key |
| --- | --- |
| Secret | Fingerprint plus the file path |
| Dependency | Package name plus advisory id |
| Code | Source, rule id, path, and start line |

The same GitHub token in `gitleaks.json` and in a Gitleaks SARIF file collapses to one finding with `duplicate_count: 2`. Two different files that contain the same token stay as two findings, because the path differs. The highest original severity in the group wins, and confidence, impact, CVSS, and the fix version are filled in from whichever copy had them.

## Verdicts

| Verdict | When | Severity the gate sees |
| --- | --- | --- |
| `false_positive` | A placeholder, a published sample key such as `AKIAIOSFODNN7EXAMPLE`, or a generic rule aimed at a test, fixture, or doc path | `info` |
| `needs_review` | A sample-shaped value in a source path, a low-confidence match in a test, or a low-severity dev dependency | Original severity, sometimes capped |
| `true_positive` | No false-positive signal | The scanner severity |

A critical finding may be marked `false_positive` only when the sample signal is strong, and the reason says the original severity was critical. The finding stays in the report. A model that returns `false_positive` for a critical finding with an empty reason is ignored, and the original severity stands.

`--fail-on` ignores `false_positive` results. `needs_review` and `true_positive` fail the gate when their post-triage severity is at or above the threshold.

## Exploitability and rank

Exploitability is clamped to 0.05–0.99.

- npm audit starts from CVSS divided by 10, or from the severity if CVSS is missing. A direct dependency adds 0.08. A dev dependency subtracts 0.18.
- A known token shape starts at 0.80. A private key starts at 0.92. A generic rule starts at 0.55.
- Semgrep and other code tools start at 0.50. High confidence adds 0.20, low confidence subtracts 0.18, high or critical impact adds 0.08, and a CWE adds 0.05.
- A test path subtracts 0.22. A docs or examples path subtracts 0.30. A sample value subtracts 0.20.

```text
rank = severity_weight × (0.35 + 0.65 × exploitability)
```

Weights: critical 100, high 80, medium 50, low 25, info 10. Findings sort by rank, then severity, then path.

## What `--explain` is allowed to change

The request is a JSON list of fingerprints, rules, paths, redacted snippets, and the deterministic verdict. The system prompt tells the model it is an advisor, and that it must not write exploit steps or invent a secret.

Astraea applies a returned verdict only when it is one of the three known values. A `false_positive` needs a reason. Explanations and fixes are scrubbed again after the response, so a model that echoes a secret does not get that secret into the report. Rank is recomputed from the severity the verdict produced.

If the call fails, triage exits 1. Astraea does not silently fall back and claim the model ran.
