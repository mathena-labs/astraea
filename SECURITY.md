# Security policy

Astraea triages scanner output and is part of the Phylakes, Mathena Labs' open-source AI security tools. It reads report files you point it at. It does not scan your repository itself, send exploits, or bypass another system's controls.

Use it on reports you are allowed to read. Do not use findings, or the examples, as instructions for attacking a system you do not own.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub security advisories](https://github.com/mathena-labs/astraea/security/advisories/new) for this repository.

Do not open a public issue that contains a live token, a private key, or an unredacted report. If you need to show a finding, replace the secret with a fake of the same shape and include the Astraea fingerprint only.

What helps a report:

- Astraea version (`astraea --version`) and the command you ran
- The scanner format, if a real issue was missed or a benign one was ranked too high
- Whether a secret value appeared in terminal output, Markdown, JSON, SARIF, a log, or a model request

A missed parser is a bug. A printed secret, or a secret sent to the model, is a vulnerability. Astraea's promise is that output and prompts contain the type, the location, and a fingerprint, never the raw value.

## What Astraea will not do

- No network call unless you pass `--explain`
- No API key on the command line. The key is read from the environment
- No silent drop of a finding. A critical false positive requires a recorded reason and stays in the report
- No exploit payloads shipped as sample fixes
- The model is an advisor. A verdict is not a sign-off

The optional model receives the redacted finding and a short snippet. It does not receive the rest of the repository. Point `--base-url` only at an endpoint you trust, or at a local server.
