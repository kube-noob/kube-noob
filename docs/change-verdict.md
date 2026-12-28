# Change verdict

`kube-noob vuln verdict` is the decision in front of a scanner. Trivy and Grype stay the matchers. kube-noob says
whether the change is allowed.

## What shipped on this branch

- `src/kube_noob/vuln/verdict.py` decides allow, deny, or not determined from one scan report.
- The CLI is `kube-noob vuln verdict`. Exit 0 is allow, 1 is deny, 2 is a usage error, 5 is not determined.
- `deploy/watch/kube-noob-watch.yaml` is the contract for a later read-only watcher. It is not applied, and its
  image is not published.

An empty report is not an allow. A tag is not a digest. Trivy does not write the age of its vulnerability data, so
`--db-built` is required before a quiet Trivy report can allow. A Grype report cannot allow a change on its own,
because it does not list every package it read; it can still refuse one. Red Hat VEX applies to rpm, deb and apk.
A language package does not inherit a statement. An exception needs a CVE, a digest, an owner and an expiry. A
secret's value is not printed. A node running a different digest is a denial.

## What this branch does not do

- It does not scan image layers, vendor a vulnerability database, or reimplement Trivy's matchers.
- It does not import misconfiguration or license results.
- It does not block a request at admission. `policy generate` and Kyverno remain the place that refuses a request.
- It does not watch syscalls or claim a live attack was seen. The watch manifest reads image ids through the API.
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
| Watch contract at 100m, read-only, no Secret | the manifest is parsed in tests and is not applied | done |
| MCP `vuln_verdict` | safety contract, tool profile and plugin map updated together | deferred |
| Run the watcher in a cluster | needs the unpublished image and a cluster | blocked |
