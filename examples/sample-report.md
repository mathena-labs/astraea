# Astraea report

Astraea weighed scanner output and kept every finding. A false positive stays in the report with a reason. This is an aid, not a sign-off.

- Version: 0.1.0
- Inputs: 6
- Raw findings: 9
- After dedupe: 7
- Severity: 3 high, 1 medium, 1 low, 2 info
- Verdicts: 2 true positive, 3 needs review, 2 false positive
- Model: not called
- Gate: fail on `high` (failed)

Inputs:

- `examples/clean-semgrep.json`
- `examples/gitleaks.json`
- `examples/gitleaks.sarif`
- `examples/npm-audit.json`
- `examples/semgrep.json`
- `examples/semgrep.sarif`

## HIGH  71.2  true positive  semgrep  python.lang.security.audit.formatted-sql-query.formatted-sql-query

Detected a formatted SQL query. Use parameterized queries. This match is in `src/app.py` at line 18. CWE-89. Scanner confidence: high.

Merged 2 reports of this finding.

- Path: `src/app.py`:18
- Exploitability: 0.83
- Original severity: high
- Snippet: `cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`

**Fix:** Use a parameterized query. Add a test that fails if string formatting builds SQL again.

**Reason:** No false-positive signal. The path and the scanner confidence look actionable.

## HIGH  69.6  true positive  npm-audit  GHSA-35jh-r3h4-6jhm

lodash is affected by GHSA-35jh-r3h4-6jhm: Command Injection in lodash. CVSS 7.2. A fix is listed at 4.17.21. It is a direct dependency.

- Path: `node_modules/lodash`
- Exploitability: 0.80
- Original severity: high
- Package: `lodash`
- Advisory: `GHSA-35jh-r3h4-6jhm`

**Fix:** Upgrade lodash to 4.17.21 or later and refresh the lockfile.

**Reason:** The advisory is on a dependency the manifest pulls in.

## HIGH  59.2  needs review  gitleaks  github-pat

GitHub personal access token showed up in `src/billing/client.py` at line 4. The value is redacted. Fingerprint `6675cd0c365d`. If this file is tracked by git, treat the credential as public and rotate it. The value matches a sequential sample pattern. Astraea kept the scanner severity.

Merged 2 reports of this finding.

- Path: `src/billing/client.py`:4
- Exploitability: 0.60
- Original severity: high
- Secret fingerprint: `6675cd0c365d`
- Snippet: `token = "ghp_***"`

**Fix:** Revoke the credential at the provider, delete it from the file and from git history if it was committed, and load a new value from an environment variable or a secret manager.

**Reason:** The value matches a sequential sample pattern. Astraea kept the scanner severity.

## MEDIUM  22.4  needs review  semgrep  python.lang.security.audit.formatted-sql-query.formatted-sql-query

Detected a formatted SQL query. Use parameterized queries. This match is in `tests/test_app.py` at line 9. CWE-89. Scanner confidence: low. Low-confidence Semgrep match in a test path. Severity is capped at medium until someone confirms it.

- Path: `tests/test_app.py`:9
- Exploitability: 0.15
- Original severity: high
- Snippet: `cursor.execute(f"SELECT 1")`

**Fix:** Use a parameterized query. Add a test that fails if string formatting builds SQL again.

**Reason:** Low-confidence Semgrep match in a test path. Severity is capped at medium until someone confirms it.

## LOW  10.9  needs review  npm-audit  GHSA-xvch-5gv4-984h

minimist is affected by GHSA-xvch-5gv4-984h: Prototype Pollution in minimist. CVSS 3.1. A fix is listed at 1.2.6. It is pulled in by another package. The report marked it as a development dependency. Confirm the package is not shipped to production.

- Path: `node_modules/minimist`
- Exploitability: 0.13
- Original severity: low
- Package: `minimist`
- Advisory: `GHSA-xvch-5gv4-984h`

**Fix:** Upgrade minimist to 1.2.6 or later and refresh the lockfile.

**Reason:** Confirm the package is not shipped to production.

## INFO  5.4  false positive  gitleaks  aws-access-token

A scanner match for AWS access key in `docs/sample.env` at line 1 is a likely false positive. The value looks like a placeholder, a published sample, or a documentation fixture. The value is redacted. Fingerprint `1a5d44a2dca1`. The finding stays in the report.

- Path: `docs/sample.env`:1
- Exploitability: 0.30
- Original severity: high
- Secret fingerprint: `1a5d44a2dca1`
- Snippet: `AWS_ACCESS_KEY_ID=AKIA***`

**Fix:** Keep an obvious placeholder in documentation and tests. If this value was ever a live credential, revoke it at the provider.

**Reason:** The value looks like a placeholder, a published sample, or a documentation fixture.

## INFO  4.3  false positive  gitleaks  generic-api-key

A scanner match for Generic API key in `tests/fixtures/config.py` at line 2 is a likely false positive. The value looks like a placeholder, a published sample, or a documentation fixture. The value is redacted. Fingerprint `e25f45c33ff8`. The finding stays in the report.

- Path: `tests/fixtures/config.py`:2
- Exploitability: 0.13
- Original severity: medium
- Secret fingerprint: `e25f45c33ff8`
- Snippet: `api_key = "***"`

**Fix:** Keep an obvious placeholder in documentation and tests. If this value was ever a live credential, revoke it at the provider.

**Reason:** The value looks like a placeholder, a published sample, or a documentation fixture.
