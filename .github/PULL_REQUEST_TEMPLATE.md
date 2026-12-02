## What changed

<!-- One short paragraph. Name the scanner format or the verdict rule if you added or edited one. -->

## How to test

- [ ] `ruff check astraea tests`
- [ ] `pytest`
- [ ] `astraea triage examples --no-write` still reports the formatted SQL finding and exits 2
- [ ] `astraea triage examples/clean-semgrep.json --no-write` exits 0

## Secrets

- [ ] No live token, private key, or customer data is in the diff or in a report sample.
- [ ] If a finding's wording changed, the sample in the description is redacted.
- [ ] Tests use fixtures. Nothing in this change calls a hosted model.

## Notes

<!-- Anything a reviewer should know. Screenshots only if the terminal output changed. -->
