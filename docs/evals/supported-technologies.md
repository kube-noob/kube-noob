# Supported technologies: what kube-noob answers from, and how well it answers

kube-noob has no model inside. Each answer comes from one of four sources, so what it can answer about a technology
is exactly what it carries for that technology:

- **Playbooks**: diagnoses keyed on exact error text, with causes, read-only checks and fixes
  (`src/kube_noob/debug/playbooks.py`).
- **Reported issues**: OpenShift bugs from the release notes with the release that fixed them
  (`src/kube_noob/data/known_issues/`, OpenShift 4.20-4.22 bundled; `kube-noob corpus known-issues` builds more
  minors, `kube-noob corpus jira` syncs Red Hat's public Jira).
- **Knowledge**: hand-written, cited sections searched by shared words (`src/kube_noob/data/knowledge/`).
- **Rules and engines**: the audit rules, schemas and policy explainers (Pod Security, SCC, RBAC, Kyverno,
  Gatekeeper, ValidatingAdmissionPolicy, RHACS policies).

## What is bundled per technology (2026-10-28)

| Technology | Playbooks | Knowledge documents | Reported issues | Rules and engines |
|---|---|---|---|---|
| Kubernetes (upstream, kubectl, kubeadm) | 49 that apply everywhere | 46 (incl. the Helm, RHACS and policy-engine docs), incl. kubectl output and scripting (jsonpath, custom-columns, `--sort-by`, `--field-selector`, logs, `wait`, `exec`, `diff`), pods, probes, DNS, Services, Ingress, storage, scheduling, RBAC, Pod Security, TLS, kubelet, etcd backup, kubeconfig exec, kubeadm first-day problems, Deployment rollouts, invalid UTF-8 in runtime requests | none (upstream Kubernetes bugs not indexed) | audit rules and strict schemas (Kubernetes 1.35), removed APIs, NetworkPolicy reachability, Pod Security and RBAC denial explainers |
| OpenShift 4.x | 49 shared + 10 OpenShift-only (SCC, Route 503, ClusterOperator, arbitrary UID, EgressIP, build image quota, CNI not ready, OLM OperatorGroup, image prune registry, CRI-O storage) | 13 OpenShift docs (SCC, Routes, operators, DeploymentConfig, EgressFirewall, EgressIP, arbitrary UID, install and bootstrap, ClusterOperator conditions and stuck updates, etcd quota, pod security label sync, service serving certificates, overview) | 988 bugs from the 4.20-4.22 release notes | SCC, Route and EgressFirewall schemas; must-gather analysis; SCC denial explainer |
| ROSA HCP and classic | shared + 9 ROSA playbooks (HCP nodes, OCM5011 capacity, OCM5010 subnet tags, ELB service-linked role, user-role not linked, expired rosa token, Karpenter discovery tag and CreateTags) | 5 (ROSA HCP, EFS, egress zero, HCP lifecycle: console, subnet tags, upgrades, break glass, deletion; troubleshooting: install logs, quota, private NLB) | HyperShift bugs within the OpenShift release notes | ROSA HCP self-test cases |
| Helm 3 | DBG-HELM-LOCK, DBG-HELM-OWNERSHIP, DBG-HELM-REPO-EXISTS, DBG-HELM-REMOVED-API, DBG-HELM-YAML, DBG-IMMUTABLE-SELECTOR | 6 (basics, troubleshooting, values and templates, CLI operations: `--set` syntax, OCI, rollback, three-way merge, paths; chart authoring: `crds/`, hooks, library charts, whitespace, comments; template functions: `range`, `toYaml`, `default`, `required`, `tpl`, `.Files`, `lookup`, subchart values) | none | chart audit and generation |
| RHACS / StackRox | DBG-STACKROX-ADMISSION + 6 (break glass, webhook failure policy, Scanner registry and CVE data, Collector to Sensor, roxctl image check) | 6 (overview, admission denials, enforcement, policy rules and scope, roxctl in CI, secured cluster troubleshooting) | none (ROX bugs only through a Jira sync) | RHACS policy comparison, scanner-report and image reads |
| Admission policy engines (Pod Security, VAP, Kyverno, Gatekeeper, SCC) | DBG-PSA, DBG-WEBHOOK, DBG-SCC, DBG-VAP | Pod Security, ValidatingAdmissionPolicy, Kyverno, Gatekeeper (denials, and Rego in ConstraintTemplates, audit, `spec.match`, ExpansionTemplate, install), RBAC, SCC, OpenShift pod security sync | none | denial explainers for each engine; generated VAP and Kyverno policies |
| OpenShift Data Foundation, Ceph | storage playbooks (PVC pending, multi-attach, mount) | storage access modes | ODF bugs not indexed | none |

## How well it answers: measured per technology

Graded against accepted answers from the owner's answered-question set (Stack Overflow, Server Fault, forums and
Red Hat Jira resolutions; third-party text, not in this repository). Rows are split once by a hash of their id;
these numbers come only from the **test half** (`scripts/eval_questions.py <csv> --split test`), graded by three
independent agents that saw the question, the accepted answer and kube-noob's answer, never a score.

| Technology | Answered (graded) | Helpful (agrees + partly) | Agrees | Silent rows graded | Silent but should have answered |
|---|---|---|---|---|---|
| Kubernetes | 25 | 9 (36%) | 2 | 10 | 7 |
| OpenShift | 25 | 14 (56%) | 8 | 10 | 6 |
| ROSA HCP | 20 | 7 (35%) | 3 | 8 | 4 |
| Helm | 20 | 2 (10%) | 0 | 8 | 5 |
| ODF / Ceph | 15 | 3 (20%) | 0 | 6 | 5 |
| RHACS | 9 | 2 (22%) | 0 | 8 | 7 |
| Admission policy engines | 8 | 0 | 0 | 8 | 0 |

By answer type across these 180 rows: playbooks helped on 19 of 33, reported issues on 10 of 43 (right when the
bug or its clone is indexed, otherwise a sibling bug), documents on 8 of 46. The graders differ in strictness (one
found no exact agreements in its 60 rows, another found 9), so read the counts as ranges of about plus or minus a
third.

What the graders said kube-noob needed, across the rows it got wrong or left unanswered: a reported-issue entry
for a bug fixed in a named release (69 rows: OpenShift, ROSA HCP, ODF and RHACS bugs outside the 4.20-4.22
release notes), a knowledge document (50 rows: mostly Helm usage and core Kubernetes how-tos) and a playbook with a
specific cause (21 rows).

## Golden questions: what an official-docs reader would ask (baseline 2026-10-28)

`tests/fixtures/golden/` holds 119 questions written for kube-noob from each technology's official documentation
(kubernetes/website, helm/helm-www Helm 3, openshift/openshift-docs for OpenShift, ROSA HCP and RHACS, the Kyverno
and Gatekeeper sites), each with a paraphrased reference answer and the source file at a pinned commit, plus four
questions per technology about another product (Flux, Istio, EKS, Trivy, AWS Lambda...) that should get no answer.
Independent agents wrote them without seeing kube-noob, and other independent agents graded kube-noob's top finding
against the reference: **answers** (cause and fix), **partly**, **wrong** or **silent**. A golden item passes only
when the top finding answers it.

| Technology | In scope | Top finding answers | Partly | Wrong | Silent | Out of scope left unanswered |
|---|---|---|---|---|---|---|
| Kubernetes | 16 | 4 (25%) | 2 | 8 | 2 | 4 of 4 |
| Helm 3 | 16 | 1 (6%) | 1 | 10 | 4 | 2 of 4 |
| OpenShift | 16 | 1 (6%) | 2 | 8 | 5 | 3 of 3 |
| ROSA HCP | 16 | 1 (6%) | 4 | 9 | 2 | 1 of 4 |
| RHACS | 16 | 0 | 3 | 12 | 1 | 2 of 4 |
| Admission policy engines | 16 | 0 | 8 | 6 | 2 | 3 of 4 |
| **All** | **96** | **7 (7%)** | **20** | **53** | **16** | **15 of 23** |

Read this as the size of the gap, not as a verdict on the engine: the community test half (above) is mostly
error text that the playbooks were built for, while the golden questions sample the whole of each technology's
documentation, most of which kube-noob does not carry yet. The graders named what each miss needs (`gap` in each
item): for Kubernetes and Helm mostly a document section or a playbook for a specific error string; for OpenShift,
ROSA HCP and RHACS mostly content kube-noob has none of (OLM, CRI-O, service CA, OCM error codes, auto node, roxctl,
Scanner); for the policy engines a playbook ranked above the one-line policy explanation. Out-of-scope misses are
questions that name ROSA or OpenShift but ask about EKS, AWS Lambda or application code, which the platform words
let through.

`python scripts/eval_golden.py` reruns it; CI fails when a passing item stops passing or an out-of-scope item that
was left unanswered gets an answer. Once a change is made to close a golden gap, that item no longer measures how
well kube-noob generalises: it is kept as a regression test, and generalisation is measured on the community test
half and on fresh questions.

### After QA6: gaps closed for every technology (2026-10-28)

QA6 added the playbooks and documents the graders asked for, each checked against the page they named (CHANGELOG),
first for Kubernetes and Helm, then for OpenShift, ROSA HCP, RHACS and the policy engines (drafted from the cited
pages by separate agents that never saw the golden questions, then reviewed and verified before they went in).
Golden results now, graded again by independent agents:

| Technology | In scope: top finding answers | Out of scope left unanswered |
|---|---|---|
| Kubernetes | 15 of 16 (was 4) | 4 of 4 |
| Helm 3 | 16 of 16 (was 1) | 4 of 4 (was 2) |
| OpenShift | 13 of 16 (was 1) | 3 of 3 |
| ROSA HCP | 16 of 16 (was 1) | 2 of 4 (was 1) |
| RHACS | 15 of 16 (was 0) | 4 of 4 (was 2) |
| Admission policy engines | 14 of 16 (was 0) | 4 of 4 (was 3) |
| **All** | **89 of 96 (was 7)** | **21 of 23 (was 15)** |

OpenShift and ROSA HCP items are now asked with their platform (`platform: openshift` or `rosa-hcp`), as kube-noob
is configured on those clusters; without it, OpenShift-only content stays silent unless the question says OpenShift
(G83), and OpenShift scores 6 of 16 instead of 12 (ROSA HCP questions name ROSA, so they score 16 either way). The
baseline above was measured without a platform.

These golden items said what to add, so their rise is a fit to them, not evidence that kube-noob generalises; they
stay as regression tests. The honest check is the community test half (1,788 answered rows, retired rows left out),
which none of these changes were built from. An independent grader compared each changed answer with the accepted
answer:

| Change | Answers moved | Better | Worse | Neither |
|---|---|---|---|---|
| Kubernetes and Helm content | 36 | 4 | 2 | 30 |
| Bug matcher counts each piece of evidence once | 52 | 12 | 0 | 40 |
| OpenShift, ROSA HCP, RHACS and policy content | 62 | 8 | 3 | 51 |
| Prefixed names match bare; AWS Security Hub gated | 10 | 6 | 2 | 2 |
| Falco and NeuVector questions get no document | 2 | 2 | 0 | 0 |
| Helm namespaced releases and template scope; last-sentence questions | 10 | 5 | 0 | 5 |
| Comments in code blocks no longer split sections | 7 | 1 | 2 | 4 |
| Six documented gap answers; pod, storage and limits documents need their subject's words | 66 | 32 | 12 | 22 |
| 19 frequent documents need their subject's words (answered rows; a random 100 of the rest) | 80; 100 | 60; 84 | 4; 3 | 16; 13 |
| Invalid UTF-8 playbook and its narrowly gated document | 6 | 3 | 3 | 0 |
| Cause-linked triage on 17 playbooks (what users see: cause, fix, first steps) | 121 | 78 | 7 | 36 |
| Cause tuning and plain-word symptoms, after removing the signals graders found harmful (two blinded graders) | 28 | 15; 17 | 4; 7 | 9; 4 |
| Most common cause when nothing points at one (CrashLoopBackOff, image pull, OOM; chosen on the train half) | 105 | 24; 25 | 1; 2 | 80; 78 |
| Steps and guesses fit the infrastructure (ROSA steps, OpenShift DNS steps, no AWS guess elsewhere, init containers) | 44 | 28; 36 | 1; 1 | 15; 7 |
| Mount playbook needs volume words next to "timed out waiting for the condition" (both halves, one grader) | 15 | 15 | 0 | 0 |
| The engine's playbook before the policy explainer when the question is about the policy itself (pol-002, pol-015, rhacs-001) | 0 | 0 | 0 | 0 |
| RHACS admission playbook needs a denial, not the product name | 60 | 58; 58 | 1; 1 | 1; 1 |
| RHEL, Red Hat or RHACS alone is not an OpenShift cluster (steps `oc` or `kubectl`) | 60 | 7; 2 | 4; 3 | 49; 55 |
| RHACS tickets that never say OpenShift get no OpenShift release-note matches (both halves, one grader) | 10 | 10 | 0 | 0 |

Cause choice has its own held-out set (`tests/fixtures/triage/`, 114 questions, one typed and one pasted per cause,
written by an agent that saw only the causes): the answer names the labelled cause for 80 (50 before cause-linked
triage, 63 after it); the right playbook is among the findings for 94 and first for 85. Patterns are tuned only on a
separate training set written the same way (`tests/fixtures/triage-train`, 171 questions: 87 right before tuning,
136 after). `python scripts/eval_triage.py [--dir ...]` prints either per playbook.

The training set rewards recall, and real posts punish false positives. The first version of the plain-word signals
raised the training score to 147 and the held-out score to 84, but on the community halves two blinded graders found
the answers it changed worse more often than better (test half: 35 and 28 better, 51 and 50 worse): a probe mentioned
in passing (48 worse, 21 better across both halves), "mount failed" (15 worse, 1 better), SERVFAIL and other DNS
words, and pod-to-pod traffic named playbooks on feature requests, design questions, Docker posts and CNI or CSI bug
reports. Those signals were removed and the rows above measure what shipped. Showing the playbook's first cause when
nothing points at one was likewise better for CrashLoopBackOff, image pull and OOM but worse for PVC, probe, DNS and
NetworkPolicy answers (where the first cause is a specific one, such as ReadWriteMany on EBS), so only those three
playbooks have a default cause.

Most moved answers were wrong both before and after: real questions are dominated by Red Hat bug reports (the
bundled release notes hold the key for few of them) and by products outside the box, which documentation content
does not reach. What helped real posts most was saying less: the bug-matcher change stopped weak matches to
unrelated bugs (letting the answer point at the bug the report itself names), and the subject gates stopped the most
used documents from answering posts about something else. Rarity in the bundled docs is a count of sections (at most 2), not
a share, so adding documents never makes more words rare; as a share it had made four rows that pointed at the
right bug name an unrelated one. A count of documents was tried and measured worse (33 test-half answers moved: 4
better, 24 worse, 5 neither; most rows with no answer started naming an unrelated bug), so it was not kept and those
rows are retired.

## The owner's by-technology file (QA9, baseline 2026-10-29)

A second answered file from the owner: 2,486 community questions with high-confidence accepted answers, maintainer
replies or Jira resolutions, none of them in the first file. Policy engines (Kyverno, Gatekeeper) 596, ODF/Rook/Ceph
storage 373, Helm 320, workload debugging 249, ROSA HCP 180 and smaller groups. The file stays outside the repository
(third-party text); `docs/evals/by-technology-test-sample-grades.csv` keeps row ids, topics and verdicts only.

Baseline on a stratified sample of the test half (126 rows, 8 per topic where the topic has them), two independent
graders who saw the question, the accepted answer and what kube-noob showed:

| Verdict | Grader A | Grader B |
|---|---|---|
| Helpful (points at the accepted resolution) | 21 | 32 |
| Partial (right topic, misses the resolution) | 18 | 8 |
| Wrong (would mislead) | 6 | 8 |
| Missed (nothing specific, though in scope) | 48 | 60 |
| Out of scope | 33 | 18 |

Nearly every helpful answer is an OpenShift bug matched in the release notes. Nothing helpful came for ODF/Rook
storage (0 of 8), Kyverno and Gatekeeper usage (0 of 8), Helm templating (0 of 8), kubectl and YAML how-tos (0 of
8) or workload debugging (0 of 8). Changes for these are tuned on the train half only and measured on the test half.

### After QA9: documents for the weak technologies (2026-10-29)

Seven documents were drafted from official sources by writers given only train-half topics: Helm template
functions, Gatekeeper usage, Kyverno usage, Rook-Ceph operations, Rook-Ceph troubleshooting, kubectl output and
scripting, and Jobs/CronJobs and kustomize. On real posts, related reading that does not answer the question is worse
than nothing. On the test half (two blinded graders), the Rook-Ceph pair, Jobs and kustomize, and Kyverno usage did
more harm than good, so they are held back. Helm template functions, Gatekeeper usage and kubectl output ship. The
132 test rows that decided this are retired.

A second change came from the train half: in a long post, a document's subject words do not count toward the words
it must share with the post (G103). Two graders scored it 69 and 61 better, 25 and 25 worse.

Two graders compared the shipped change with the previous answers on the 122 changed test rows that decided
nothing:

| Verdict | Grader A | Grader B |
|---|---|---|
| Better | 54 | 53 |
| Worse | 31 | 27 |
| Same | 37 | 42 |

Most of the gain is fewer misleading answers: the subject rule removes word-matched sections, and unrelated
OpenShift bugs drop out. Lexical agreement with accepted answers on the test half did not move (160 and 158 of
1,178 rows not retired). Rook-Ceph and Kyverno remain the weakest technologies. They come next through a Ceph
health-code catalogue and a Kyverno migration check, with their documents re-gated on the train half.

## How these numbers move

- Tune on the train half, report on the test half: `python scripts/eval_questions.py <answered.csv> --out <dir>
  --split test`. Never pick changes by reading test-half rows; a test row that informed a change is retired:
  [community-questions-retired.csv](community-questions-retired.csv) lists it with the change it informed, and
  `--split test` leaves it out (`retiredExcluded` in the summary). The QA5 changes below (the Helm values document,
  the image-pull playbook's local-image cause, the SCC wording) were chosen from the graders' notes on the table
  above, so its 28 Helm rows and 5 image-pull and SCC rows are retired and the table is the before picture (QA6 retired 38 more: 5 rows whose regression led to count-based rarity and 33 that showed a count of documents was worse).
- The golden set (`tests/fixtures/golden/`, run by `scripts/eval_golden.py` and `tests/test_golden.py`) is
  original text written from each technology's official documentation, so it lives in the repository and gates CI.
- More answered questions per technology come from the owner (RHACS, Kyverno, Gatekeeper, ROSA HCP and Helm have
  the fewest), and more reported issues from the release notes of more OpenShift minors and a synced Jira copy.
