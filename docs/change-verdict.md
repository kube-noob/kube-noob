# Change verdict

`kube-noob vuln verdict` is the decision in front of a scanner. Trivy and Grype stay the matchers. kube-noob says
whether the change is allowed.

## What shipped on this branch

- `src/kube_noob/vuln/verdict.py` decides allow, deny, or not determined from one scan report.
- The CLI is `kube-noob vuln verdict`. Exit 0 is allow, 1 is deny, 2 is a usage error, 5 is not determined.

An empty report is not an allow. A tag is not a digest. Trivy does not write the age of its vulnerability data, so
`--db-built` is required before a quiet Trivy report can allow. A Grype report cannot allow a change on its own,
because it does not list every package it read; it can still refuse one. Red Hat VEX applies to rpm, deb and apk.
A language package does not inherit a statement. An exception needs a CVE, a digest, an owner and an expiry. A
secret's value is not printed. A node running a different digest is a denial.

Without `--expect-digest` nothing is allowed, since a report says nothing of a change that is not named. A hole is
only an old one where `--baseline` is of the image that `--baseline-digest` names. A hole whose severity the scanner
does not know, a scan or a KEV catalog that is too old, and a report that is not as its scanner writes it are not
determined.

## What this branch does not do

- It does not scan image layers, vendor a vulnerability database, or reimplement Trivy's matchers.
- It does not import misconfiguration or license results.
- It does not block a request at admission. `policy generate` and Kyverno remain the place that refuses a request.
- It does not watch syscalls or claim a live attack was seen.
- It does not add an MCP tool. The CLI is the entry point; a tool has to land in the generated safety contract
  before it can.
- It does not cut a release.

## Ledger

| Task | Acceptance | State |
| --- | --- | --- |
| Decide a change from a scan report | exit 0, 1 and 5 covered by tests, including an empty report | done |
| Bind the report to a digest and a platform | a tag, a wrong digest and another platform are not determined | done |
| Refuse a shown-path high, a KEV, a widened path, a secret, a drifted image id | each has a test and the denial wins over a gap | done |
| Keep an OS-only VEX drop and an expiring digest-bound exception | a language package is kept; a dead exception does not allow | done |
| MCP `vuln_verdict` | safety contract, tool profile and plugin map updated together | deferred |
