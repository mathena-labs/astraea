# Examples

These files are sanitized fixtures. Every secret in them is a fake: a sequential demo token, the published AWS example access key, or an obvious placeholder. Nothing here is a live credential. Do not rotate anything, and do not treat the advisory text as a scan of this repository.

`clean-semgrep.json` is an empty Semgrep report and should exit 0. The other reports, taken together, exit 2 under the default `--fail-on high` gate.

```bash
astraea triage examples --no-write
astraea triage examples/clean-semgrep.json --no-write
```
