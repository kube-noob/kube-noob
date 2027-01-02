# Use cases

Pick your role, run the demo, then try it on your own files. Every demo runs offline in under a second and never
touches your cluster or your saved progress: `kube-noob demo --list`. `kube-noob demo <name> --keep DIR` leaves what
the demo wrote (its sample input, the bundled examples, any report) in DIR, so the commands it prints run again there.

The commands on this page that name `examples/...` use files that ship inside kube-noob. After a brew, uv or pip
install, write them where a command line can name them first:

```bash
kube-noob examples copy examples
kube-noob examples list
```

Running the copy again leaves identical files alone; a file you changed is refused unless you pass `--force`. On
releases without `examples copy` (from 0.9.3), the README shows a one-line `curl` of the two files it uses.

## No AI inside: three ways to use it

kube-noob is the rulebook, not the chatbot. Its audit rules, playbooks, docs index and graders give the same answer
every time, and they run where you put them.

1. **With Claude** (plugin in Claude Code or Cowork): ask in your own words and paste YAML, events or logs. Claude
   calls kube-noob's tools and explains the results. Your conversation goes to Claude as usual; kube-noob sends
   nothing.
2. **With OpenShift Lightspeed or another MCP client**: the same tools, served in your cluster
   ([openshift.md](openshift.md)). That client's model does the talking.
3. **With no AI at all**: the CLI below. Audits, diagnoses, cited search, lessons and evidence bundles need no model
   and no network, which suits CI gates and air-gapped clusters.
4. **With Claude, from the plugin directory** (the `kube-noob-skills` plugin): the same seven skills with no MCP
   server and no code in the plugin. Each skill checks for the kube-noob CLI you installed, runs it through Claude's
   Bash tool on your pasted text in a private folder, and reads the verdict and what was not evaluated from the JSON.
   Ask "is this production ready for OpenShift 4.20?" with a manifest pasted, and Claude runs `kube-noob protocol` on
   it. With no CLI, the skill says nothing was audited and gives the install command, rather than answering from
   memory as if it had checked.

`kube-noob ask` is the one optional command that uses a model: one you configure, and only a local one under the
offline lock.

## Learner or trainer: practise Kubernetes objects offline

You write YAML and get graded feedback straight away. The grader uses the same rules as a production review, and it
knows the platform: an SCC rejection on OpenShift, a storage class on ROSA HCP.

```bash
kube-noob demo learn
kube-noob learn tracks
kube-noob learn lesson k8s-101-objects
kube-noob learn exercise k8s-ex-hardened-deployment
kube-noob learn submit k8s-ex-hardened-deployment -f my-answer.yaml
```

The [learning guide](learning.md) covers running a class.

## Developer: ship YAML that passes on OpenShift and ROSA HCP

```bash
kube-noob demo audit
kube-noob audit -f k8s/ --platform openshift --version 4.22
kube-noob fix -f k8s/deployment.yaml --platform openshift -o fixed.yaml
kube-noob protocol "deploy orders-api" --blueprint examples/blueprint.yaml
kube-noob helm-chart --name orders-api --namespace shop --image quay.io/acme/orders:1.4.2 --platform rosa-hcp -o charts
```

To gate pull requests, run `kube-noob audit -f k8s/ --fail-on high` in CI. It exits 1 on any HIGH or CRITICAL finding.

If you target a Kubernetes or OpenShift minor newer than the one kube-noob's removed-API data was read at, the
report says so rather than reporting nothing:

```console
$ kube-noob validate -f k8s/ --platform openshift --version 4.25
kube-noob audit | platform=openshift k8s=1.38 | score=100.0 |
  not checked: The Kubernetes deprecated-API migration guide was read at 1.37, so no removed or deprecated API
  finding here means none through 1.37 -- not none in 1.38. Check the guide for 1.38 before reading this as clean.
```

In JSON the same thing arrives as a `notCheckedBeyond` block, and `api_history` carries `checkedThrough` and
`beyondCheckedVersions`. A target at or below the ceiling says nothing extra, because for those the answer is
complete.

When the report is going into a model's context rather than a terminal, add `--compact`:

```bash
kube-noob --format json audit -f k8s/ --platform openshift --compact
```

Each rule's constant fields -- title, severity, remediation, citations, controls and the rest -- are collected
once into a `ruleInfo` map keyed by rule id instead of being repeated on every finding that rule produced. On
this repository's `examples/` directory that is 685 findings over 26 rules, and the JSON goes from 863 130 to
315 766 bytes with nothing dropped: `kube_noob.audit.compact.expand_report` turns it back into the flat report
exactly. The MCP and HTTP tool takes the same thing as `compact: true`, off by default so the flat shape stays
what it was. The exit code is the audit's either way, so a gate reads the same verdict with the flag as without.

### The GPU claim that will be refused on apply

Dynamic Resource Allocation is GA from Kubernetes 1.34, and its wiring is three names deep: a container names a
pod-level claim, which in turn names a `ResourceClaim` or a `ResourceClaimTemplate`. A plural on one of those names
reads at a glance like a device request that was made, and `kubectl apply --dry-run=client` does not catch it
either, because a client dry run only validates against the schema and the schema cannot express the reference:

```console
$ kube-noob validate -f k8s/trainer.yaml
kube-noob audit | platform=kubernetes k8s=1.35 | score=90.0 | high=1
  note: No Kubernetes version given; assumed 1.35.
[HIGH    ] KN-V020   Deployment/ml/trainer L18 spec.template.spec.containers[0].resources.claims[0].name
           Container 'train' claims 'gpus', which is not one of the Pod's resource claims: the Pod declares gpu.
           fix: Name a claim the Pod declares: every resources.claims[].name has to match a spec.resourceClaims[].name.
```

The path is printed by index, but the `fingerprint` the JSON report carries beside it is computed from a
name-keyed locator (`containers[name=train]`), so inserting a sidecar ahead of this container does not rotate
the identity a baseline matches on (G190).

The same rule fires when the Pod declares no `resourceClaims` at all, which is the shape a copied container block
produces. `KN-V021` covers the other half: a `spec.resourceClaims` entry that sets both `resourceClaimName` and
`resourceClaimTemplateName`, or neither -- the API server refuses both, and nothing before apply says which.

Two more rules read across the bundle. Audit the **directory**, not one file, because both depend on objects the
other documents carry:

```console
$ kube-noob audit -f k8s/ --version 1.35
[HIGH    ] KN-C015   Pod/ml/inference L11 spec.resourceClaims[0].resourceClaimName
           Pod resource claim names the ResourceClaim 'gpu-pool', which no document in this bundle defines in namespace ml. The Pod is admitted and then stays Pending.
[HIGH    ] KN-S031   ResourceClaim/ml/telemetry L30 spec.devices.requests[0].exactly.adminAccess
           ResourceClaim request 'gpu' sets adminAccess: true, and namespace ml in this bundle does not carry resource.kubernetes.io/admin-access: "true". The API server will refuse this object, so the claim does not exist and nothing that depends on it will schedule.
```

`KN-C015` is the post-deploy failure: the Pod is admitted and then sits Pending, so nothing goes red until
someone looks. It is namespaced and kind-exact -- a `ResourceClaim` called `gpu-pool` does not satisfy a
`resourceClaimTemplateName: gpu-pool` -- and `audit -f one-file.yaml` says nothing, because a claim in a file you
did not pass is not a missing claim.

`KN-S031` is the privilege one. `adminAccess` ignores every ordinary claim to the device with respect to access
modes and allocations, so the workload reaches devices another tenant holds exclusively; it is the DRA equivalent
of a privileged container, and the only gate is a namespace label. When the `Namespace` is in the bundle and does
not carry that label, the message above says the API server will refuse the object, because that is a verdict
rather than a risk. Without the `Namespace` the same finding reports the privilege and claims nothing about
admission.

What none of the four rules claims is `cannot allocate all claims`, the scheduler event users actually report.
Allocation is matched against the `ResourceSlice` objects a driver publishes from the hardware it found, so no
manifest can decide it. For the same reason there is no rule for a `deviceClassName` that names no `DeviceClass`
in the bundle: a `DeviceClass` is cluster-scoped and installed by the driver, so it is absent from almost every
manifest set and such a rule would fire on every correct repository.

## SRE or on-call: diagnose before you change anything

Not sure what you have? `insight` names it first (events, logs, a denial, manifests, a ticket, a build log, a
question; several at once), runs every analyser that applies and merges the answer: findings with their source,
read-only next steps, and what it did not analyse and why. Input with no evidence gets the read-only commands that
collect some. A document is related reading for a long pasted post only when it shares words with the post beyond
the name of its subject: every Gatekeeper post says "gatekeeper".

```bash
kube-noob insight -f whatever-you-copied.txt
oc describe pod web-1 -n shop | kube-noob insight --platform openshift
kube-noob insight 'why does my pod stay Pending?'
```

`insight` recognises a packet capture by its header and reports it under `skipped`: it does not pretend to have read it.
`kube-noob posture packets` opens one (below).

1. Paste events, `describe` output or logs into `diagnose`: as quoted text (multi-line is fine; single quotes stop the
   shell expanding `$`), as a file with `-f`, or piped in. An Alertmanager webhook payload works as it is. You get
   the signals it found (alert names, event and container reasons), the likely cause, then read-only steps (get,
   describe, logs, events).
2. Commands that run inside a container are listed next, and changes come last. Both are marked as needing approval.
3. The default is a text view; `--format json` or `--format yaml` gives every field (the rest of the proposed changes,
   the other playbooks' steps), unchanged from earlier releases. The text view still carries every caveat: what was
   not determined, notes, memory that could not be read, and which steps need approval.

```bash
kube-noob demo diagnose
kube-noob diagnose 'Back-off restarting failed container api in pod api-1'
kube-noob diagnose -f events.txt
kube-noob diagnose -f alert.json
kube-noob signals -f alert.json
oc get events -n shop --sort-by=.lastTimestamp | kube-noob diagnose
kube-noob bundle deployment/orders-api -n shop --cluster-enabled
```

Signals rank the playbooks: a firing `etcdHighNumberOfLeaderChanges` puts the etcd playbook first even when the
words differ, and a payload's `openshift_version` (or `version`) label, when it names an OpenShift 4 release, picks
the reported issues for that version. `signals` (MCP: `kubenoob_extract_signals`) lists what was found, the alerts the
words imply ("leader changed"), each catalogue entry's upstream source and the playbooks they point at.

An ImagePullBackOff whose pull secret sits in another namespace is named for what it is: kubelet's
`FailedToRetrieveImagePullSecret` event (or the question in those words) ranks the pull-secret playbook first, with the
secret and namespace filled in, read-only checks that list Secret names (never values), and the cause the words point
at shown first with its own fix and steps: a secret in another namespace gets "create or sync it in the pod's
namespace and link it" and `kubectl get secrets -A --field-selector metadata.name=<secret>`; only a question that says
OpenShift and names another project's internal registry gets `system:image-puller`. The 17 playbooks that answer
most real posts work this way (cause-linked triage): each cause carries the words that point at it, the read-only
steps that confirm it and its fixes, and text that never says OpenShift gets `kubectl` steps. When nothing in the text
points at one cause, the playbook's most common cause is shown rather than a guess. Plain words name a playbook when
they are specific to the failure ("my Service has no endpoints", "my pod keeps restarting", "the readiness probe keeps
failing", "the PVC stays Pending"), and the steps carry the names in what you paste: `kubectl get svc web` and its
`{.spec.selector}` output give `kubectl describe svc web` and `kubectl get pods -l app=web-frontend`. `audit` catches it before deploy
(KN-C013) when the bundle defines the Secret only in another namespace, and the in-cluster debug reads the pod's and
its ServiceAccount's pull secret names.

```bash
kube-noob diagnose 'ImagePullBackOff when the pull secret sits in a different namespace from the pod'
oc describe pod web-7d9c6b9f5-x2k8p -n shop | kube-noob diagnose --platform openshift
```

`bundle` writes a redacted, read-only evidence pack (`bundle.md` and `bundle.json`) that you can attach to a ticket.
Once a fix is confirmed, save it with `kube-noob learning note`. The team finds it next time as `[kn:local-N#0]`.

### Ask in words, and it names the command

`insight` recognises what you paste. Ask it a question instead and it says which command answers it, because the
answer to "which of our exposed services could reach a node?" is `posture scan`, not a list of `kubectl describe`
steps. The mapping is keyword-matched and deterministic -- there is no model making the choice -- and it covers
attack paths, pod-to-pod reachability, upgrade risks, Kyverno migration, FedRAMP indicators, exceptions, rule
explanations, the RHACS comparison, CVE ranking, the CI gate, drift, Helm failures, builds, must-gathers, threat
models, the learning tracks, policy generation, fixes and the audit itself. A pasted error or manifest gets none
of it: those are diagnosed, not routed.

```bash
kube-noob insight 'which of our exposed services could reach a node?'
kube-noob insight 'what could break if I upgrade OpenShift from 4.16 to 4.18?'
kube-noob insight 'how do I suppress KN-S010 for one namespace until next quarter?'
```

### Does it answer our problems? Test it on them

`kube-noob selftest --cases` runs your own problems through the same diagnosis, search, known-issue and audit paths
the CLI and MCP server use, offline. Start with a plain list of questions (one per line, or multi-line pastes
separated by `---`): each is answered and listed for you to label. Add `expect` (the playbook, documents, issues or
rules you expect, phrases the answer must or must not mention) and the case becomes a test with a pass or fail.
YAML, JSONL and CSV (for a spreadsheet export) work too; `examples/problems.yaml` shows every field.

```bash
kube-noob selftest --cases examples/problems.yaml
kube-noob selftest --cases our-problems.txt --out problem-report
kube-noob selftest --cases our-problems.yaml --gate 0.9
```

kube-noob has no model, so nothing is learned by itself: a failed case is fixed with a playbook, signal, rule or
team memory entry that is reviewed like any other change, and then guards against regressions.

### Is this CVE fixed in my OpenShift?

`corpus advisories` keeps Red Hat's VEX statements for the products kube-noob covers, so search answers which
component is fixed by which erratum, which is not affected and why, offline. The public `kube-noob-db` image carries
them already.

```bash
kube-noob corpus advisories --online --cves CVE-2023-44487
kube-noob search 'CVE-2023-44487 openshift haproxy router'
```

### Which nodes run something with a published hole?

```bash
kubectl get nodes -o yaml > nodes.yaml
kube-noob posture nodes -f nodes.yaml
```

It compares the kubelet, containerd and CRI-O of every node with the published fixes and with upstream's support dates,
and names the version that has every fix it lists. A node whose operating system gets no more security updates is a
finding too. Each finding links its advisory. It exits 0 when nothing was found,
1 for at least one finding and 5 when something was not settled:

- **A vendor's build** (OpenShift, EKS, GKE, k3s, or a version with a package suffix) below the upstream fix is not
  determined. Vendors put fixes into older version numbers. A plain number, which some Debian and Ubuntu packages also
  print, is read as upstream's and is a finding.
- **A version the advisories leave open**, a release line newer than they were read for, or something like `2.3.4-dev`, which may or may not hold 2.3.4's fix.
- **A system without a date.** Container-Optimized OS does not say its release, and Flatcar and Bottlerocket are updated
  as a whole. OpenShift's own system is judged by the dates of the OpenShift release that brings its kubelet.
- **An old list.** 90 days after its last check, a node with nothing against it is not determined.

Looked one up and it is patched? Pass `--accept` with the text the report prints under it, such as
`--accept 'CVE-2026-53488=1.7.27-k3s1 (vendor build)'`. It covers that CVE in that version only, and stays in the report.

A Node object does not carry the version of runc or of the NVIDIA toolkit, and the report says so each time. The list
holds the fixes that matter most for a node, not every one there is. With more than 1,000 nodes, export them in parts
with a label selector and give each file with `-f`.

#### Do the nodes run what the cluster wants?

On OpenShift the fixes for a node arrive as a MachineConfig, and in a paused pool every node looks up to date: it is
never told about the newer one. Give the pools as well:

```bash
oc get nodes,machineconfigpools -o yaml > nodes.yaml
kube-noob posture nodes -f nodes.yaml
```

It holds each node to the configuration its pool wants, and finds nodes that wait in a paused pool or in one with a
failed node, nodes that failed themselves, and nodes that are in two custom pools and so get nothing. An update that is
still running is not determined, and the report says since when the pool calls itself updating: ask again when it is
done. With systems built in the cluster, add `machineosconfigs`. There a failed build is a finding too, and a pool with
a cordoned node stays not determined, because the pool does not say whether it is that node or a new build it waits for. On Flatcar it finds a node whose update waits for a reboot that somebody paused.

#### Which node first?

```bash
kubectl get pods,services,ingresses -A -o yaml > pods.yaml
kube-noob posture nodes -f nodes.yaml -f pods.yaml
```

A hole in a kubelet or a runtime is used from a pod on that node. So of the nodes with something against them, those with
a pod that can be reached from the internet come first, then those reachable from the nodes' network, then by how bad
the finding is, then control-plane nodes. The report prints what the order rests on: how many pods can be reached, and
how many already have a way out of their container. Add `routes` or your Gateway routes if you use them. It does not read
NetworkPolicies or cloud firewalls, so a node can be safer than its place says.

The same files show whether somebody already uses a hole's way in: a `gitRepo` volume, or on CRI-O an annotation that
starts with `org.systemd.property.`. The report names the pod or its controller, and such a node comes before others like it. That may be
ordinary use, so look at the pod first. CVE-2025-1767 has no fix in any version, and a workload with such a volume is
a finding where the kubelet still sets one up: always up to Kubernetes 1.32, and from 1.33 to 1.35 behind a feature gate.
Give the Nodes and the pods of the same cluster: a pod whose node is not in the files is not determined.

#### The kubelet's settings

To judge the kubelet's settings too, save what the running kubelet uses, one file per node:

```bash
kubectl get --raw /api/v1/nodes/worker-1/proxy/configz > settings/worker-1.json
kube-noob posture nodes -f nodes.yaml --kubelet-config settings/
```

It finds a kubelet that allows every request, one that accepts requests without a sign-in, and an open read-only port.
The file's name is the node's; `--kubelet-config worker-1=saved.txt` names it for any other file.
kube-noob never makes that request itself: it takes the `nodes/proxy` permission, which also allows running commands in
every pod of the node. Have an administrator save the file. A `KubeletConfiguration` file works as well, but a flag or
a drop-in file wins over it, so the answer is not determined until you pass `--no-kubelet-overrides`. CI opens a real
kubelet on every Kubernetes version kube-noob supports, and compares what it then answers with what was said of it.

### Is this a known bug?

`known-issues` matches an error or symptom against the issues Red Hat lists in the OpenShift 4.20, 4.21 and 4.22 release
notes: known issues, and the issues each update fixed. You get the issue link, whether a fix exists and in which
version, the workaround, and the release-notes file it came from. Pass your version and issues already fixed there are
left out. A version outside the index (4.16, or a release newer than the snapshot) is answered `versionCoverage:
not-determined` with the reason, in the text view too: no match there is not "no known issue". So is a
pre-release or nightly build, an OKD build (the index is OpenShift Container Platform release notes, which do not say
which OKD build has a fix), and a z-stream newer than the newest one the notes reach (`indexedThrough`). Matches are
still narrowed by the version's minor and z-stream, and a fix in another release is stated without update advice.
Every command and tool that takes the cluster's version reads it the same way (`--version` and `operators issues
--openshift-version` share one grammar): `4.21`, `4.21.3`, `4.21.0-rc.1`, a nightly, an OKD build or a release-image
tag (`4.21.3-x86_64`, the release 4.21.3), exactly as typed; anything else -- a word, a leading `v`, white space
around the value -- is refused with one sentence (exit 2). A paste longer than 100,000 characters is matched on its end, as `diagnose`
reads it, and the result says what was not read (`inputTruncated`). `diagnose`,
`insight`, `build diagnose`, the incident watch, the must-gather report and the gate carry the same statement as
`knownIssuesCoverage`. `diagnose` runs the same check, and on a live cluster `debug` and `bundle` read the version themselves.
A match needs several rare words in common, so everyday errors such as OOMKilled never pull in an unrelated bug;
an error copied word for word from an issue (seven words in a row, one of them rare) is a match on its own.

```bash
kube-noob known-issues 'could not find any suitable subnets for creating the ELB' --version 4.20.8
kube-noob diagnose -f events.txt --platform openshift --version 4.21.4
kube-noob corpus known-issues --online
```

The bundled index is dated (`kube-noob doctor` prints it, and every MCP result carries `knowledgeAsOf`);
`corpus known-issues --online` refreshes it from the release notes on GitHub.

### What could go wrong with this update?

Red Hat attaches known risks to some OpenShift updates ("conditional updates"): a cluster sees them in
`oc adm upgrade --include-not-recommended` when it can reach an update service, and a disconnected cluster only through
a local OpenShift Update Service. `upgrade-risks` answers before you start, with no network: it lists the risks declared
for your update in the public update graph (targets 4.18 and later), with the message, the link and the version that
fixes each. A risk either applies to every cluster, or one fact decides it (the platform type, whether the cluster is a
hosted control plane, a ClusterOperator, an enabled capability, a node label, assigned egress IPs) and you get the
read-only `oc` command or the must-gather file that shows it, or its PromQL query is shown as written because it
cannot be evaluated offline. Whether the update is in your channel is not checked. A target the snapshot does not
cover -- older than 4.18, newer than every target, of a minor it holds no data for, or newer than the newest release of
its minor in the data -- is `covered: false` with the reason, and the command exits 5: not looked up is not "no risk".

```bash
kube-noob upgrade-risks --from 4.20.3 --to 4.21.4
kube-noob upgrade-risks --from 4.18.5 --to 4.19.0 --format json
```

The snapshot is dated and pinned to an upstream commit (`kube-noob doctor` prints it);
`scripts/vendor_upgrade_risks.py` refreshes it from a clone of openshift/cincinnati-graph-data.

### Has Red Hat seen this error before?

The release notes list only a few hundred issues. Red Hat's public Jira holds every reported ticket, including the ones
closed as Not a Bug, Won't Do or Duplicate, which often answer the question faster than a fix would. `corpus jira`
keeps a local copy of every ticket in the OpenShift, ROSA, ACM and RHACS projects (OCPBUGS, ROX, HOSTEDCP and 25
more; `jira-projects` lists them), whatever its status. After that, `known-issues`, `diagnose`, `debug` and the
incident watch also say what became of each matching ticket:

- fixed, in which release, and whether your version already has the fix ("updating to 4.21.3 or later fixes it");
- open, with a fix merged or proposed;
- closed as Not a Bug (expected behaviour or a configuration issue), Won't Do, Cannot Reproduce, Obsolete, or as a
  duplicate of another ticket, which is then followed;
- the workaround, cause or "why closed" sentence from the latest comments.

The copy keeps each ticket's full description and every comment, so you can audit it yourself; commenters appear as
Commenter A, B and so on (per ticket), and names, emails, phone numbers and account ids are removed.

```bash
kube-noob corpus jira-projects --online
kube-noob corpus jira --online
kube-noob known-issues 'x509: certificate signed by unknown authority' --version 4.21.1
kube-noob ticket OCPBUGS-12345 --version 4.21.1
```

The copy is read through Jira's REST API, never by scraping its web pages, at one request per second or slower (the
site's robots.txt asks for that), with a request budget per run (`--max-requests`, default 600). Each later run
fetches only what changed and resumes where a budget stopped it; a request returns up to 100 tickets, and OCPBUGS alone
has keys past 87,000, so the first copy of the default set completes over several runs. Tickets are public but not
licensed for redistribution: they stay in
your data directory (`corpus/jira-*.jsonl` plus a search index in `jira/`), kube-noob never publishes them, and
`--projects all` or `--projects OCPBUGS,ROX` choose other projects. In the cluster, `jira.sync.enabled` keeps the copy
current from the service; offline clusters import a copy built elsewhere with `corpus import`.

### One main copy for the whole organisation, and what changed since yesterday

Seal the copy with your own key before it goes into an image, and give pods the key from a Secret: a new pod answers
ticket questions from its first minute with no Jira egress, and a wrong key imports nothing and says so. The
`jira-db-image` workflow does this after every refresh and refuses a public repository.

```bash
openssl rand -base64 32 > seed.key
kube-noob corpus jira-snapshot -o jira-snapshot.tgz
kube-noob corpus seal jira-snapshot.tgz -o jira-snapshot.tgz.enc --key-file seed.key
kubectl create secret generic kn-seed-key --from-file=key=seed.key
helm upgrade --install kube-noob deploy/helm/kube-noob --set jira.seed.source=image --set jira.seed.image.repository=quay.io/acme/kube-noob-db-jira --set jira.seed.image.digest=sha256:<digest> --set jira.seed.path=/seed/jira-snapshot.tgz.enc --set jira.seed.keySecret.name=kn-seed-key --set config.offline=true
```


Nobody should wait hours for a first sync. Keep one main copy, refresh it every other day (or daily), and start every
other install from it:

```bash
kube-noob corpus jira --online
kube-noob corpus jira-snapshot -o jira-snapshot.tgz
kube-noob corpus import jira-snapshot.tgz
```

The snapshot holds the tickets, the sync state and the change log; an install that imports it answers at once and its
own sync (if any) only fetches what changed since. A brand-new copy fetches each project's open tickets first, so the
tickets people reconcile arrive in the first run. Every sync records what moved, and reconciliation reads it offline:

```bash
kube-noob corpus jira-changes --since 1d
kube-noob corpus jira-changes --since 2026-10-25 --project OCPBUGS --kind fixed --kind reopened
```

You get the tickets fixed (and in which versions), closed as not a bug, won't fix or duplicate, reopened, given a fix
version or opened, each with its link, and the open tickets per project and verdict. Over MCP the same is the
`kubenoob_ticket_changes` tool. `kube-noob corpus jira-audit` shows what the copy holds: tickets per project and
verdict, comments kept against what Jira reported, tickets cut at the size cap or still in the older format, key
coverage, size, sync state, what the anonymiser replaced, and a self-check that no email, account id or profile link
is left (the daily workflow fails if one is).

The `corpus-refresh` workflow keeps the main copy in GitHub Actions: every other day at 05:17 UTC (set the repository
variable `JIRA_EVERY_DAYS` to `1` for every day), newest updates first, continuing the previous run's copy. A run that
cannot decrypt that copy fails and leaves it in place. The changes and open tickets are in the run summary, and the
new copy is uploaded only encrypted with your `CORPUS_PASSPHRASE`. Ticket text is not published on the website. In
OpenShift, put the snapshot in a private image and set `jira.seed` so every new pod starts from it (an init container
copies it; the image needs `cp` and must run as non-root):

```bash
gh run download "$(gh run list --repo kube-noob/kube-noob --workflow corpus-refresh.yml --status success --limit 1 --json databaseId --jq '.[0].databaseId')" --repo kube-noob/kube-noob -n jira-main-copy-encrypted -D seed
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in seed/jira-snapshot.tgz.enc -out seed/jira-snapshot.tgz -pass env:CORPUS_PASSPHRASE
printf 'FROM registry.access.redhat.com/ubi9/ubi-micro:latest\nRUN mkdir -p /seed && chmod 0755 /seed\nCOPY --chmod=0444 jira-snapshot.tgz /seed/jira-snapshot.tgz\nUSER 1001\n' > seed/Containerfile
podman build -t registry.example.com/platform/kube-noob-jira-seed:2026-10-28 seed
podman push registry.example.com/platform/kube-noob-jira-seed:2026-10-28
helm upgrade --install kube-noob deploy/helm/kube-noob --reuse-values --set jira.seed.source=image --set jira.seed.image.repository=registry.example.com/platform/kube-noob-jira-seed --set jira.seed.image.tag=2026-10-28
```

`jira.seed.source: pvc` reads the snapshot from a read-only claim instead. Keep the image, bucket or volume private:
the tickets are public but not licensed for redistribution.

### What is in this must-gather? Opening one safely

A must-gather from a customer or another team is untrusted input. `must-gather analyze` reads the directory, or the
`.tar.gz` that `tar cvaf` made of it, without extracting anything or running anything: an archive member with an
absolute path or `..` refuses the whole archive, links and device files are never followed, nested archives (audit
logs) are listed and not opened, and files named like Secrets are never read. It says which gather images wrote
what, for which version (`version`) and when (`timestamp`), and how many resources, namespaces, pods and logs each
holds.

Then it says what is wrong, most severe first: a Failing or unavailable cluster version and an update that stopped
partway, cluster operators that are not Available or are Degraded, NotReady nodes (control-plane first) and node
pressure, degraded machine config pools, failed OLM operators, pods that cannot start (CrashLoopBackOff with the last
error line from the container's log, image pull errors, OOM kills, Unschedulable), warning events by reason, and
etcd's slow-disk and leader-election lines. Each finding names the file it came from, the signals it carries (the
same keys known-issue and memory matching use) and read-only commands to confirm it on the live cluster. A plain
`oc adm inspect` output works too; whatever was not collected is listed.

```bash
oc adm must-gather
tar cvaf must-gather.tar.gz must-gather.local.*/
kube-noob must-gather analyze must-gather.tar.gz
kube-noob must-gather analyze must-gather.tar.gz --fail-on critical
kube-noob --format json must-gather analyze must-gather.local.5421342344627712289/
```

Before you open a case, `--report` writes `report.md` and `report.json` with every finding matched to the known
OpenShift bugs for the version the cluster runs (and to your team's approved memory entries), and `--case-draft`
adds `case-draft.md`: environment, update history, evidence files, matched bugs and the read-only checks to paste,
with a `[FILL IN: ...]` for everything only you know. `knownIssuesVerdict` says whether the findings were looked up
at all: an OKD must-gather (a version such as `4.20.0-okd-scos.6`) is `not-determined`, titled OKD, and every file says
why, in the same words `operators issues --must-gather` uses -- the bundled release notes are OpenShift Container
Platform's; a cluster with no ClusterVersion is `not-applicable`. `kube-noob demo must-gather` shows the whole flow
offline.

```bash
kube-noob must-gather analyze must-gather.tar.gz --report case-01 --case-draft
kube-noob demo must-gather
```

From an MCP client, `kubenoob_analyze_must_gather` takes the must-gather's path. The local server reads any path
you give it; a shared server on OpenShift reads only the must-gathers on the claim you mount
(`mustGather.pvc.claimName`).

```bash
helm upgrade --install kube-noob deploy/helm/kube-noob --reuse-values --set mustGather.pvc.claimName=case-files
```

```text
OpenShift 4.20.3; updating to 4.20.4; platform AWS; 1/2 nodes Ready; 2/3 cluster operators Available, 1 Degraded
findings: 2 critical, 8 high, 10 medium, 2 low, 2 info
  CRITICAL clusterversion: the cluster version operator reports Failing [ClusterOperatorDegraded]
  CRITICAL clusteroperators: cluster operator image-registry is not Available [NoReplicasAvailable]
  HIGH     pods: shop/ReplicaSet/web-6b8f9: container web: CrashLoopBackOff (2 pods), 14 restarts
           log: Error: connect ECONNREFUSED 10.0.0.5:5432
           next: oc describe pod -n shop web-7d9f
  MEDIUM   etcd: etcd logged "slow fdatasync" 1 time(s) on 1 member(s)
```

### Which operators are installed, at what version, and from where?

`operators inventory` lists what OLM installed: each operator's package, version (and whether `spec.version` stated
it or it was read off the name), catalog, channel, approval mode, its namespace and the namespaces it serves, its
phase, an upgrade waiting to happen and a Manual approval waiting for a person. OLM copies an operator's
ClusterServiceVersion into every namespace it serves; those copies are folded into one operator with the list of
namespaces, never counted as more installs. A Subscription with nothing installed, and a ClusterServiceVersion with
no Subscription (catalog and channel then say unknown), each get a state of their own.

It reads manifests, a must-gather or the cluster (ClusterServiceVersions and Subscriptions only, read-only). What it
could not read is part of the answer, and the list is `listed` only when nothing it needs was skipped: no
ClusterServiceVersions read is "not determined"; a file it could not parse, a file the must-gather reader skipped, an
object it could not use, or a namespace with CSVs and no Subscription in the files you gave makes it `partial` and is
named; a cluster that answers 404 for `operators.coreos.com` on both reads is "not an OLM cluster". None of them is
reported as zero operators. A Subscription counts as installed only through the CSV its `installedCSV` names.
`--require-complete` exits 5 on anything but a complete answer. With `-f DIR`, every `.yaml`, `.yml` and `.json` file
is read on its own. Operators installed by Helm or plain manifests are outside it, and it says so.

```bash
kube-noob operators inventory --must-gather must-gather.tar.gz
oc get csv,sub,ip,og -A -o yaml > olm.yaml
kube-noob operators inventory -f olm.yaml --format json
kube-noob --cluster-enabled operators inventory --live --require-complete
```

```text
operator inventory (must-gather): partial -- 1 operator from OLM data; Subscriptions were not read, so catalog, channel and approval are not determined for every operator
  rhacs-operator.v4.6.0  package unknown  version 4.6.0 (derived from the name)  state subscription-not-read  phase Failed [InstallCheckFailed]
      namespace rhacs-operator; copied into 1: shop
      catalog unknown, channel unknown, approval unknown (not read)
not read: subscriptions (not-read) not in this must-gather (namespaces/<ns>/operators.coreos.com/subscriptions)
```

From an MCP client, `kubenoob_operator_inventory` takes the objects as YAML, `kubenoob_cluster_operator_inventory`
reads the cluster when cluster access is on, and `kubenoob_analyze_must_gather` and `kube-noob must-gather
analyze` return the same inventory as `operatorInventory`.

### Do the release notes report a problem with an operator I run?

`operators issues` is a **lookup in the OpenShift release notes, not a vulnerability check and not a gate** on "do my
operators have known issues". It takes the same inputs as `operators inventory`, through the same reading code, and
for each installed operator lists the known and fixed issues in the bundled release notes (4.20 to 4.22, as of the
date it prints) that use a name kube-noob has for it, for the release the cluster runs.

What it can say is limited by the release notes more than by kube-noob. They key issues by OpenShift release and
text, not by operator or operator version, so the match goes through a table of names per package: the product's
name (`named`), and component names and abbreviations only its stack uses, such as `linuxptp-daemon` or `OSSM`
(`mentioned`, a weaker tier, never merged into the first). An issue that also names another product or a platform
component (the Cluster Ingress Operator, the web console, FRR-K8s) is shown as a mention with that reason: it is about
where the two meet, and its fix may be in the platform. On the bundled notes that leaves seven packages with issues
that name them outright and six more that are only mentioned; "named" says the notes name the product, not that it
is affected. Most operators have no table entry and are `no-alias` -- not matched, which is not the same as no issue.

- **Open issues come first.** A known issue with no fix listed stays listed at later releases ("listed for OpenShift
  4.20; no fix listed since"), the rule `known-issues` uses. Each row gives its issue link, release-notes file and
  corpus date; each package's list is given once however many operators share it, with what was withheld per class.
- **A fix is never decided.** The notes list "fixed in 4.21.4" and do not say whether that ships in the OpenShift
  payload or the operator's own bundle, so `installedHasFix` is `not-determined`; `fixReleaseVsCluster` says only
  whether 4.21.4 is at or before the cluster's version.
- **Only Red Hat's build.** An operator from `community-operators`, `certified-operators` or `redhat-marketplace`
  is not looked up; one from any other catalog (a mirror, a custom one) keeps its matches, labelled as unverified.
- **The release.** `--openshift-version`, and the must-gather's or the live ClusterVersion named `version`, which is
  read even when a version is given, so a disagreement is reported. An update in progress searches both releases and
  is incomplete, even when the version you give is the one it is updating from; `releasesSearched` lists only the
  releases actually searched. A version taken from `status.desired` says so. A cluster that does not serve
  ClusterVersion is not OpenShift, and an OKD version (`4.20.0-okd-scos.6`) is not OpenShift Container Platform: the
  notes do not apply to either, and a release outside 4.20-4.22 is not determined for every operator.
- **One gate, for the evidence.** `complete` is exactly "`incompleteBecause` is empty", and `--require-complete` exits 5
  unless it is: the inventory read in full, and the release known, settled, indexed and OpenShift's. So a cluster the
  release notes do not cover -- not OpenShift, OKD, or a release outside the index -- exits 5 too, and the refusal
  names the reason. That is the documented applicability of the answer, not a crash. Whether every operator was
  matched is a different question, about kube-noob's name table rather than about unread evidence, so it is not an exit
  code: `allMatched` is true only when at least one operator was looked up, every one was, and none came from a catalog
  kube-noob cannot verify. A gate on it is `jq -e '.allMatched == true'`. The verdict says which: `matched`,
  `partly-matched` (some not matched, or matches only from an unverified catalog, which the summary says),
  `not-matched`, `partial`, `not-determined`, `nothing-to-match` or `no-olm`.

```bash
kube-noob operators issues --must-gather must-gather.tar.gz
kube-noob operators issues -f olm.yaml --openshift-version 4.21.9 --format json
kube-noob --cluster-enabled operators issues --live --require-complete
kube-noob operators issues -f olm.yaml --openshift-version 4.21.9 --format json | jq -e '.allMatched == true'
```

```text
operator known issues (manifests): partly-matched -- 1 of 2 installed operator(s) were not matched against the release notes; 1 named and 0 only mentioned in the OpenShift 4.22 release notes as of 2026-10-27 (6 open, 9 fixed issue(s)); 0 looked up and named in no issue (a release-note lookup, not a vulnerability check)
complete: yes; all matched: no
  openshift-ptp/ptp-operator.v4.22.0-202601010000  named: the OpenShift 4.22 release notes name this product in 4 issue(s) and only mention it in 11 more
      OCPBUGS-66413 [open, mentioned, OpenShift 4.22]
        via 'PTP': uses 'PTP', a component name or abbreviation, not the product's name
      OCPBUGS-74358 [fixed, named, OpenShift 4.22]
        fix listed for OpenShift 4.22.0; cluster at 4.22.3: at-or-before; in this operator: not-determined
  openshift-sriov-network-operator/sriov-network-operator.v4.22.0-202602050101  no-alias: not matched against the release notes (no alias): ...
```

From an MCP client, `kubenoob_operator_known_issues` takes the objects as YAML and an `openshift_version`,
`kubenoob_cluster_operator_known_issues` reads the cluster and its ClusterVersion when cluster access is on, and
`kubenoob_analyze_must_gather` and `kube-noob must-gather analyze` carry the answer as `operatorKnownIssues`, with at
most five issues per package; its hints point at `kube-noob operators issues --must-gather` for the rest. The next
step that would make this an answer about the operators rather than the release notes is a join through the local
Red Hat Jira copy, which keeps each ticket's components and fix versions (roadmap R5).

### Is that compliance report compliant, or was the failing check tailored out?

`compliance results` reads the OpenShift Compliance Operator's own objects -- `ComplianceCheckResult`,
`ComplianceScan`, `ComplianceSuite`, `Rule`, `Profile`, `TailoredProfile` -- and answers with the rules the profile
**said** would be evaluated, each passing, failing or **not evaluated**. That is the whole point: an operator report
is easiest to misread when it is green, because four different absences all look like a pass.

- a rule a `TailoredProfile` **disabled** -- the answer names the tailored profile and the rationale it gave
- a rule it marked **manual** -- no automated check evaluated it
- a check reporting `NOT-APPLICABLE`, `INFO`, `MANUAL`, `ERROR` or `INCONSISTENT`, each named with its own reason
- a rule the profile lists that **no result names at all** -- the silent one, and the most valuable thing here
- a `PASS` from a `ComplianceScan` that never reached `DONE` or reported an error, which is not a pass

A `ComplianceSuite` reporting `COMPLIANT` over any of those is reported as **undetermined, not compliant**, with the
suite's own claim printed beside the reason it does not hold, and the pass rate withheld rather than computed over
rules nothing evaluated. A `FAIL` is never softened: an incomplete scan does not withdraw a failure the operator did
report. Nothing here reaches a cluster: it reads files and must-gathers, needs no credential, and an input with no
Compliance Operator objects is undetermined, never "the operator is not installed".

Where a `Rule` carries `control.compliance.openshift.io/NIST-800-53`, those ids are joined to kube-noob's own
control map, so each control comes out evidenced by the Compliance Operator, by a kube-noob rule, by **both**, or by
**neither** -- the last being a control the operator names only on a rule it did not evaluate and that kube-noob has
no rule for. There is no "satisfied": the operator's reference is to 800-53 Rev 4 and kube-noob's catalogue is Rev 5,
and a mapping is evidence about a control, not an assessment of it.

```bash
kube-noob compliance results --must-gather must-gather.tar.gz
oc get compliancecheckresults,compliancescans,compliancesuites,rules,profiles,tailoredprofiles -n openshift-compliance -o yaml > compliance.yaml
kube-noob compliance results -f compliance.yaml --format json
kube-noob compliance results -f compliance.yaml --require-complete
```

```text
compliance results (manifests): undetermined -- 6 rule(s) the profile expected: 1 evaluated and passing, 0 failing, 5 not evaluated (2 tailored out, 1 with no result at all, 1 NOT-APPLICABLE, 1 from a scan that did not complete); undetermined, not compliant: 3 reason(s) below. A suite that is green because checks were tailored out or never ran is not a compliant one.
pass rate withheld: 5 of 6 rule(s) were not evaluated
  suite cis-suite  phase DONE  reports COMPLIANT  DOES NOT HOLD
      5 rule(s) in its profile were never evaluated; its scan(s) ocp4-cis-node-worker did not complete
  ocp4-scc-limit-privileged-containers  NOT-EVALUATED [disabled-by-tailoring]  severity high  Platform
      a TailoredProfile disabled this rule, so the suite never evaluated it
      TailoredProfile cis-tailored: accepted risk for the build namespace
  control IA-2 (no title)  evidence neither  not-evaluated  operator 0 passing / 0 failing / 1 not evaluated  kube-noob rules none
      the Compliance Operator names this control on a rule it did not evaluate, and kube-noob has no rule mapped to it: nothing in this answer is evidence about it
```

`--require-complete` exits 5 on anything but a complete answer, so a pipeline cannot read a tailored-out suite as a
passing one. From an MCP client, `kubenoob_compliance_results` takes the objects as YAML. What it cannot do is
re-check a rule, decide whether a `NOT-APPLICABLE` check should have applied, or see a rule no profile in the input
names -- so pass the `Profile` or `TailoredProfile` along with the results.

### Why was this denied?

`policy explain` reads a denial and explains it policy by policy: Kyverno, OPA Gatekeeper, ValidatingAdmissionPolicy,
Pod Security Admission, OpenShift SCC, RHACS, ResourceQuota, LimitRange and RBAC. You get the policy and rule, the
field that failed, read-only commands with the names filled in, the change that satisfies the policy (a ready patch
for Pod Security and RBAC, scoped to exactly the missing permission) and the audit rules that would have caught it
before deploy. Exceptions, quota increases and new permissions are marked as the policy owner's decision. `diagnose`,
`debug` and `bundle` add the same explanation when a denial is in the text.

```bash
kubectl apply -f deploy.yaml 2>&1 | kube-noob policy explain
kube-noob policy explain -f examples/events-scc.txt --platform openshift
```

### Can pod A reach pod B?

`policy reach` evaluates all three network policy tiers the way the cluster does: egress from the source and
ingress to the destination must both allow the port, and each direction runs through `AdminNetworkPolicy`, then the
namespace's NetworkPolicies, then `BaselineAdminNetworkPolicy`. The two cluster-scoped tiers are why the answer
needs them: an ANP `Deny` blocks traffic every NetworkPolicy in the namespace allows, and a BANP decides the traffic
no NetworkPolicy selects. Each verdict names the tier, the policy and the rule that decided it, says for every other
rule whether the peer or the port did not match, and proposes the smallest NetworkPolicy that would allow the
traffic. There is a third verdict: two `AdminNetworkPolicy` objects at one priority whose rules disagree have no
defined winner in the API, so the answer is `undetermined` (`UNKNOWN` in the text output), it names both policies,
and it proposes nothing -- a NetworkPolicy cannot override the admin tier whichever way the tie lands. A duplicate
priority is reported as a note even where the tied policies agree. It exits 1 when the traffic is denied or
undetermined, so CI can assert the paths an application needs. `--live` reads the
policies, both admin tiers, namespace labels and workloads from the cluster (read-only); a cluster without the
`network-policy-api` CRDs is a note, not a failure. EgressFirewall and CNI-specific policies are listed as not
evaluated.

Those two cluster-scoped tiers only decide on a cluster whose CNI enforces them, and Calico stopped: it removed
`AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` support in 3.32 in favour of `ClusterNetworkPolicy` and does
not enforce them from 3.32 onward, without reporting an error. Pass `--cni calico:3.32` and every policy in that
tier is reported as **NOT ENFORCED** -- read, named, and not allowed to decide -- with the replacement kind, so an
`ANP` that looks like a guardrail is shown as the no-op it has become. The NetworkPolicies then give the answer,
which can be the opposite of the one that tier would have given. A CNI nobody documents either way (`--cni
cilium:1.18`) is evaluated both ways -- with the tier and without it -- and the verdict is `undetermined` only
where the two readings disagree: evaluating the tier would assume enforcement and dropping it would assume the
reverse, but an answer that holds under both still holds. A Calico version too coarse to decide (`--cni calico:3`,
which does not say whether the cluster is on 3.31 or 3.32) is treated the same way. With `--live` the flag is
usually unnecessary: Calico publishes its version in `clusterinformations.crd.projectcalico.org` and kube-noob
reads it, so the answer uses the cluster's real CNI rather than an assumption. A cluster without that CRD is not
running Calico -- recognised only when the API says it does not serve the resource, not from any error that happens
to say "not found" -- and kube-noob then reads it as Cilium when `ciliumclusterwidenetworkpolicies.cilium.io` is
served and as OVN-Kubernetes when `egressfirewalls.k8s.ovn.org` is; otherwise the CNI was not identified and an
answer the admin tier decides is `undetermined`, saying so. A read that failed (forbidden, an expired login, an auth plugin
missing from PATH) says so and is treated like a CNI nobody documents: the admin tiers are evaluated both ways and
the verdict is `undetermined` only where the two readings disagree (G279). An explicit `--cni` always wins, because
a caller who passes it knows something a forbidden read cannot see. Offline (`-f`) without `--cni`, the admin
tiers are evaluated with OVN-Kubernetes semantics, as they always were, and every such answer now says so in the
text and in the JSON `notes`: "admin-tier policies evaluated with OVN-Kubernetes semantics; pass --cni <name> for
your CNI".

`kube-noob audit --cni calico:3.32` turns the same fact into a finding a CI gate fails on: **KN-N014** reports an
`AdminNetworkPolicy` or `BaselineAdminNetworkPolicy` that this CNI no longer enforces, at HIGH, because a policy
gate that silently stopped applying is worse than one that was never there. `gate --cni` takes it too. Without the
flag the rule is reported as NOT EVALUATED rather than clean: no manifest states which CNI runs the cluster, and
"nobody told me" is not "the policy is enforced".

```bash
kube-noob policy reach --from web/frontend --to shop/orders-api --port 8080 -f examples/netpol-shop.yaml
kube-noob policy reach --from shop/orders-api --to shop/payments --port 9090 -f examples/netpol-shop.yaml
kube-noob policy reach --from web/frontend --to shop/orders-api --port 8080 -f examples/netpol-admin-tiers.yaml
kube-noob policy reach --from web/frontend --to shop/orders-api --port 8080 -f examples/netpol-admin-tiers.yaml --cni calico:3.32
kube-noob policy reach --from shop/orders-api --to shop/payments --port grpc --live --cluster-enabled
```

### What did we learn last time?

`memory` keeps your team's fixes as code: one reviewed YAML file per lesson in a repository you own
(`entries/MEM-<n>.yaml`), with the signals it shows, the cause, the fix and what happened each time someone applied it.
`memory match` puts the entries next to the playbooks: signals first (an alert name in a payload), then distinctive
words. Fixes come first, then runbooks, then what was tried and did not work; an entry whose fix is already in your
version shows as retired. Each match says how often it was applied and how often it resolved the problem.

```bash
kube-noob memory init team-memory
kube-noob memory add team-memory --symptom "etcd leader changes after the update" --cause "catalog sync I/O" --fix "update to 4.21.1" --signal alert:etcdHighNumberOfLeaderChanges --platform openshift
kube-noob memory validate team-memory
kube-noob memory match -f alert.json --dir team-memory --version 4.21.0
kube-noob memory outcome team-memory MEM-1 --result resolved --ticket INC-4211 --cluster prod-east
kube-noob demo memory
```

`validate` is the guard against a poisoned entry, and `init` writes a CI workflow that runs it on every pull request:
every patch is validated, audited and red-teamed, commands must carry the classifier's labels, and grants of the
privileged SCC, cluster-admin, hostPath or wildcard RBAC fail unless the entry records who accepted the risk and why.
`add` writes a proposed entry and never commits; `migrate-learning` turns confirmed learning notes into proposed
entries, and `import --from servicenow-json|servicenow-csv|jira-json|jira-csv -f export` turns resolved tickets into
proposed entries with their outcomes, without the people in them. `replay` answers whether that memory would have
helped: it replays later tickets in order, without hindsight, and reports hits, misses and, with your labels,
how many matches were useful (the gate is 30%). kube-noob reads the repository where it runs and never uploads, bundles or exports it.

Set `memory.paths` (or `KUBE_NOOB_MEMORY_PATHS`) and `diagnose`, `known-issues`, `debug` and `bundle` add the
matching approved entries to every answer, cited as `[mem:MEM-<n>]`. Over MCP, `kubenoob_memory_match` searches
them and `kubenoob_memory_propose` turns a fix the user confirmed into an entry; only a local stdio server saves
it (as proposed, after the user asks), and the HTTP server never writes.

### Always on: the incident watch

`watch` polls your namespaces read-only (pods, events, deployments, replicasets; never Secrets) and turns what it sees
into incidents: crash loops, OOM kills, image pulls, container config errors, pods that cannot be created (with the
policy that denied them), scheduling, mount and probe failures, stuck rollouts and evictions. Each new incident is
explained once (playbook, policy denial, reported OpenShift bug) and gets a "what changed" note when it started soon
after a rollout ("started 4 min after the rollout to revision 2: image 2.7.0 -> 2.7.1; memory limit 256Mi -> 128Mi").

The incident ledger is its memory: how often each incident came back, how long each one lasted, and the fix your team
confirmed, which comes back with the next occurrence and with the same problem in other workloads. Claude or
Lightspeed read it through `kubenoob_incidents`; in the cluster, set `watch.enabled` in the chart.

```bash
kube-noob --cluster-enabled watch -n shop -n payments
kube-noob --cluster-enabled watch -n shop --once
kube-noob incidents
kube-noob incidents show inc-3fa94c0e12
kube-noob incidents confirm inc-3fa94c0e12 --cause "memory limit cut to 128Mi" --fix "restored the 256Mi limit"
```

### An alert fires: the evidence before anyone opens a console

Point an Alertmanager webhook receiver at `POST /v1/alert-reports` on the in-cluster service, and each notification
becomes an evidence report per alert: the signals it carries, the playbook diagnosis and its likely cause, the
reported OpenShift bugs for the release that alert's `openshift_version` label names (with the release that fixes
them), fixes your team approved in its memory repository, and the read-only checks to run first, with the namespace
and pod taken from the alert's labels. Every section says what it could not determine -- no version label, a release
outside the ones kube-noob's local issues cover, no playbook, no memory configured or a repository it could not read
-- and an alert kube-noob recognises nothing in says exactly that instead of looking healthy. With
`alertReports.store` (and, in the chart, `replicaCount: 1`) the server keeps the report, and on-call or a chat bot
reads it back by id. The same report comes from a payload file with no server at all:

```bash
kube-noob alerts report -f examples/alertmanager-etcd.json
kube-noob alerts report -f payload.json --format json
kube-noob alerts list
kube-noob alerts show 20261111T091241.000000Z-6f3a1c2b9d8e7f0112345678
kube-noob demo alerts
```

The receipt-to-report time is in every answer and on `/metrics`; a post gets 30 s of work (`alertReports.budgetSeconds`)
from receipt and names the alerts it did not reach, and when two reports are already being built a post is answered 503
with `Retry-After` within 5 s, which Alertmanager retries; `kube-noob demo alerts` posts the bundled payload and fails if it takes more
than 2 s. The receiver configuration is in [operations.md](operations.md).

### What does this Ceph health code mean? Rook-Ceph and OpenShift Data Foundation

Paste `ceph health detail`, `ceph status` (text or `-f json`), a CephCluster's status or a firing Rook or ODF alert
into `kube-noob insight`. Each health code gets what it means, the likely causes, the fix in words and the read-only
steps that confirm it: the CephCluster status first (no shell needed), then the Ceph commands to run in the Rook
toolbox, which need approval because they execute in a container. On ODF the steps use `oc` and `openshift-storage`;
on Rook they use `kubectl` and `rook-ceph`. When the usual fix can lose data (unfound objects, inconsistent placement
groups, lost monitor quorum, full OSDs), the answer says to stop and involve storage support, and kube-noob never
offers the destructive command. ODF alerts that only say "contact support" come with the evidence to collect first.

```bash
oc get cephcluster -n openshift-storage -o jsonpath='{.status.ceph.details}' | kube-noob insight -f -
kube-noob insight -f ceph-health-detail.txt --platform openshift
```

## Platform admin: run it inside the cluster, locked down

`kube-noob demo doctor` shows what kube-noob itself can reach and how the lock narrows it (`demo posture` is its old
name and still works; `kube-noob posture` is the attack-path scan).

```bash
kube-noob demo doctor
helm install kube-noob deploy/helm/kube-noob --set auth.existingSecret=kube-noob-token --set config.offline=true
kube-noob doctor
```

`config.offline=true` (or `KUBE_NOOB_OFFLINE=1`) is an admin lock:

- no web, no corpus downloads, and local models only;
- nothing later in the config chain can lift it;
- the chart refuses to render if web access is also requested.

Start answering from day one without any egress: build the corpus image yourself and pin it by digest. Pods import
it on start when it is newer than what they have.

> **Not published yet.** The `db-image` workflow that would publish a public `kube-noob-db` image has failed on
> every scheduled run since it was added and has never published one, so there is no image to pull. Pack your own
> bundle with `kube-noob corpus db-bundle`, check it with `kube-noob corpus db-check`, put it in an image and push
> that to a registry you control, then pin its digest below. This note goes when the workflow publishes.

```bash
helm upgrade --install kube-noob deploy/helm/kube-noob --set db.enabled=true --set db.image.repository=<your-registry>/kube-noob-db --set db.image.digest=sha256:<digest> --set config.offline=true
kube-noob corpus db-check kube-noob-db.tgz
```

`doctor` prints what the process can reach and exits 1 if the configuration contradicts the lock. To add kube-noob
as a tool in OpenShift Lightspeed, or to run it as a sidecar, follow [openshift.md](openshift.md). Index your own
runbooks with `kube-noob corpus add-docs <folder> --source platform-runbooks`, and prove the answers on your
machine with `kube-noob selftest`.

## Build: from a failed build to the fix

`build diagnose` reads the log your CI system already wrote: GitHub Actions (`gh run view <id> --log-failed`),
Jenkins (the console), Tekton (`tkn pipelinerun logs <run>`) or an OpenShift build (`oc logs build/<name>`). It names
the failing step and why it is that step (the step with `##[error]`, the stage that ran before the skipped ones, the
task that `tkn` reports failed, the STEP buildah stopped at), the error line and its template, the cause class
(dependency fetch, compile, test, image push, registry auth, quota, timeout, out of memory, permissions), reported
issues and team memory for the error lines, and the fix for that system (a BuildConfig push secret, a Tekton step's
`computeResources`, `timeout-minutes`). Quoted lines are redacted.

```bash
gh run view 1234567890 --log-failed > build.log
kube-noob build diagnose -f build.log --format text
oc logs build/web-7 -n shop | kube-noob build diagnose -f - --platform openshift --version 4.20
```

`build audit` checks a Containerfile before it is built and the image after: base images pinned by digest, a
non-root `USER` (on OpenShift: group 0 owns what it writes), no credentials in `ENV`, `ARG`, `LABEL`, `RUN` or copied
files, no download piped into a shell, package caches cleaned, a health check or the workload's probes, a multi-stage
build. With `--context` it lists the credential files `COPY . .` would take; with `--image-layout` it reads the built
image from disk (no pull, no extraction) and finds credentials in its layers, including one a later layer deleted,
and in its config and history. Values are never printed, only the kind and where.

```bash
kube-noob build audit -f Containerfile --context . --manifests k8s/deployment.yaml
skopeo copy docker://quay.io/acme/web:1.8.0 oci:/tmp/web-oci:1.8.0
kube-noob build audit -f Containerfile --image-layout /tmp/web-oci --fail-on high
```

### Gate a release before it deploys

`gate` is one command for CI: the audit rules over manifests and rendered charts, the exception list, whether each
finding would be refused by the generated admission policy in enforce mode, open reported issues in the target
OpenShift release that name a kind you deploy, and the Containerfile checks. It exits 1 at `--fail-on` and writes
SARIF (GitHub code scanning), a Markdown summary and GitLab code quality JSON. Findings in a rendered chart point at
the template file.

```bash
kube-noob gate --chart deploy/helm/shop --values deploy/helm/shop/values-prod.yaml --containerfile Containerfile \
  --platform openshift --version 4.20 --exceptions kube-noob-exceptions.yaml --sarif kube-noob.sarif \
  --summary kube-noob-summary.md
```

GitHub Actions. `@v0` follows the latest 0.x release (the release workflow moves it); pin a release tag such as
`@v0.14.0`, or its commit, when a new release must not change your gate unannounced:

```yaml
permissions:
  contents: read
  security-events: write   # only for upload-sarif
steps:
  - uses: actions/checkout@v4
  - uses: kube-noob/kube-noob@v0
    with:
      chart: deploy/helm/shop
      values: deploy/helm/shop/values-prod.yaml
      containerfiles: Containerfile
      platform: openshift
      version: "4.20"
      html: kube-noob-report.html   # uploaded as the artifact `kube-noob-report` (html-artifact renames it)
      upload-sarif: "true"          # off by default: sends the SARIF to code scanning, whatever the gate decided
```

The action installs kube-noob into a private venv under the runner's temp folder and puts nothing on your job's
`PATH`: a Python your job set up before it is still the Python after it, without kube-noob's packages (G539). The
HTML report and the SARIF upload run even when the gate fails, because that is the run a reviewer opens.

The action also prints the findings as annotations, so they appear on the pull request instead of only in the log
(`--github-annotations` does the same from the CLI; `annotations: "false"` turns it off). Findings at or above
`--fail-on` are errors and the rest are warnings. GitHub displays ten annotations of each kind per step, so the
tenth says how many are not shown rather than letting the eleventh disappear: the SARIF file and the job summary
carry every one.

The audit writes SARIF too, for a pipeline that wants findings in code scanning without the gate's pass-or-fail:

```bash
kube-noob audit -f k8s/ --platform openshift --version 4.20 --format sarif > kube-noob.sarif
```

Every rule in either file carries the NIST SP 800-53 controls it is evidence about, as `NIST-800-53/AC-6` tags a
code-scanning view can filter on and as a `nist-800-53` list a program can read. And because a SARIF file is only a
list of results, the audit's own caveats go into it as notifications on the run: what it did not evaluate because
it was given part of a namespace, and any file it could not read. A short list from a partial audit should not be
mistaken for a clean one by whatever reads the file next. Both outputs are validated against the OASIS SARIF 2.1.0
schema in this project's own CI.

With the images' scanner output (`--scanner-report`, plus `--vex` and `--kev`), the gate also lists their
vulnerabilities after Red Hat VEX, ranked against the manifests; a fixable or known-exploited one at `--fail-on`
fails it, an unfixable one is reported without blocking. A name carried by two different objects (two Deployments `shop/web` in the files) is not resolved to one: each copy is placed on its own as `Deployment/shop/web#1`, `#2`, with its own images, rights and token, counted once each, and the output's `ambiguous` list names each copy's ServiceAccount and the fields the copies differ in. `-n` places objects without a namespace as `kubectl apply -n` does (`vuln report -n`, `code report -n`, `gate -n`, and `namespace` on the MCP tools); without it an object with no namespace that bears on a workload is listed in `ambiguous` too.

```bash
trivy image -f json --list-all-pkgs -o trivy.json quay.io/acme/shop:1.4
kube-noob gate -f k8s/ --platform openshift --version 4.20 --scanner-report trivy.json \
  --kev known_exploited_vulnerabilities.json --sarif kube-noob.sarif
```

Tekton: `oc apply -f deploy/tekton/kube-noob-gate.yaml`, then a pipeline task with `taskRef: {name: kube-noob-gate}`,
the source workspace and `params: [{name: paths, value: k8s}]`. GitLab: include
`deploy/gitlab/kube-noob-gate.gitlab-ci.yml` and extend `.kube-noob-gate` with `KUBE_NOOB_PATHS`; findings show in
the merge request through the code quality report.

All three wrappers run the same shell (`scripts/ci/gate.sh`) and report the same five things, for every exit code
the gate has, never leaving one unset: `result` is the exit code by name (`passed`, `failed`, `config-error`,
`clarification`, `internal-error`, `evidence-incomplete`; any other code is `internal-error`), `exit-code` is the
number, `evidence` is `complete`, `incomplete` or `not-run` as read from the gate's report (a check that did not run,
an unreadable file; `not-run` when the gate wrote no report), `because` says why, and `audit` is the manifest
audit's own verdict (`passed`, `failed`, `undetermined` or `not-run`; see below). On GitHub they are the action's
outputs; in GitLab a later job reads `KUBE_NOOB_RESULT`, `KUBE_NOOB_EXIT`, `KUBE_NOOB_EVIDENCE`,
`KUBE_NOOB_BECAUSE` and `KUBE_NOOB_AUDIT` from the dotenv report; in Tekton they are the Task's results. Merge status is not evidence
status: a gate at `fail-on: never`, or a step under `continue-on-error`, exits 0 with `evidence: incomplete` when
no scanner report or SARIF was given, and its summary reads "merge allowed · evidence: incomplete (…)" rather than
"passed". A workflow that must not merge on a gate that could not read its inputs gates on **both**:
`result == 'passed' && evidence == 'complete'` (never on `!= 'failed'`, and never on `result` alone). `result`
alone is not enough and the paragraph above says why: a gate at `fail-on: never`, or one given no
`--containerfile`, `--scanner-report` or `--sarif-report`, exits 0 and so reports `result: passed` with
`evidence: incomplete`. Measured on a clean Pod with no scanner input: `result=passed`, `exit-code=0`,
`evidence=incomplete`, `because=Containerfile audit ... vulnerability checks ... code checks`. Three families of
check never ran, and a gate written to the old advice merges it. One that rolls the gate out non-blocking gates
on `result` only and watches `evidence` -- that is the case the old sentence described, and it is the only one it
was right for (G367).

A workflow that gives the gate manifests and nothing else has `evidence: incomplete` on every run, so it cannot gate
on that. `audit` is what the audit of the manifests said, whatever other checks ran: `passed` and `failed` at
`fail-on`, `undetermined` when a file or an object was not read, `not-run` when no manifest was audited or there is
no report. A value the wrapper does not know, or a kube-noob too old to state one, is `undetermined`. Gate on
`audit == 'passed'`; at `fail-on: never` it answers only that everything was read (G473).

### Which tests are flaky, and which steps got slower?

`build analytics` reads a CI history on disk: one folder per run with `run.json` (the run, its jobs and steps, as the
GitHub Actions API or `gh run view --json` writes it), the run's JUnit XML reports and, for failed runs, the build
log. It lists the flaky tests (passed and failed on the same commit, or failed then passed on a rerun within a run),
tests that fail without being flaky, commits with both a failed and a successful run, each step's mean, median, p90
and maximum with its trend (newest half against oldest half), and the failure classes per week.

```bash
kube-noob build analytics --history ci-history/ --format text
GITHUB_TOKEN=<token> kube-noob --config ci.yaml build history --github acme/shop --workflow ci.yml -o ci-history
```

`build history` needs `ci.githubEnabled: true` and reads only: every attempt of every run, with a random pause between
requests. GitHub serves test reports and logs from another host, so add them with `gh run download <run-id> -D
ci-history/run-<run-id>-<attempt>` for flaky-test analysis.

## Security: policy-aligned reviews and red-team scenarios

Each audit finding maps to the RHACS (StackRox) policy that would fire. `redteam` shows how an attacker would use a
bundle: escape paths, lateral movement, credential exposure.

```bash
kube-noob redteam -f k8s/ --platform openshift
kube-noob explain KN-S004
```

### Something a reviewer will actually open

`--html` writes one self-contained page: `gate --html report.html`, `posture report --html`, `posture diff --html`,
`ksi --html`. One file, inline styling, no script, no stylesheet, no font, no image -- nothing the browser fetches,
so it opens from an email attachment on a laptop with no network, which is the situation this tool is used in.
Verified that way rather than asserted: a test parses the page and fails on any `src`, `href` on a `<link>`, inline
handler or `<script>`, and the page is rendered in a real browser with the request log checked.

The caveats come first and the findings after, because a reader who meets an empty findings table first has already
drawn their conclusion. `audited: false`, `assumed`, `not checked that far`, a file that could not be read, a
withheld control standing, and the shows/does-not-show pair all survive into the page -- an HTML report that drops
them would be the same defect in a third format.

The page is laid out as what it is: an evidence document, not a dashboard. It opens with the verdict as a sentence, the three numbers that decide what the reader does next -- findings, how much reached no verdict, and what was evaluated and clean -- and a provenance block stating the scope those numbers are true of. Section 1 is the limits of the examination, numbered and ahead of anything the run found, because a rule that was never evaluated is indistinguishable from a clean one in any table that does not say so. Sections are numbered so a reviewer can cite one, every finding and control row has an id so a colleague can be sent to a single line, and controls with nothing to report fold away on screen and open again in print, so the PDF in an audit package is never a subset of the page.

The page carries charts, and they are drawn rather than plotted: inline SVG, still no script and still nothing
fetched. A gate report gets findings by severity; a posture report gets open findings per control, the five
standing buckets as a stacked bar, and open against excepted findings across the snapshots still kept. Three rules
decide what may be drawn. A chart shows only what a table on the same page shows, so every bar has a row under it
to check. Every bar is labelled with its name and its count, so a reader in print, in forced colours or with no
colour vision at all loses nothing -- the palettes were put through a colour-vision validator in both light and
dark rather than eyeballed. And a count that was withheld is not drawn at all: the trend is withheld entirely when
any snapshot in the series could not read every resource, when a report written before kube-noob recorded that
cannot say, when a kept file could not be read back, or when the folder mixes a `-f` run with a `--live` run --
in every case with the reason and the per-snapshot counts in its place, because a line through a floor publishes
a fall in findings that may only be a fall in what kube-noob was allowed to see.

Everything from a manifest is escaped before it is written. Resource names, messages and paths come from someone
else's cluster, and this is the one place in the product where that text becomes a document another person opens:
a Deployment named `<script>alert(1)</script>` appears as text, and a test asserts both that it is shown and that
it is inert.

```bash
kube-noob gate -f deploy/ --fail-on high --html gate-report.html
kube-noob posture report --live --html posture.html
kube-noob ksi -f deploy/ --html ksi.html
```

### Can somebody who does not trust me check this verdict?

`--receipt PATH` on `audit` and `gate` writes a reproducible verdict receipt: one self-describing JSON document a
third party can check offline. It binds, in one place, the schema it is written to, the kube-noob that wrote it,
every input by SHA-256 -- file by file, with the path as given and the path it resolved to -- the identity and the
**meaning** of every rule in the rule set, the settings and flags that changed the verdict (platform, version, CNI,
the exception list by hash, `--fail-on`, `--min-severity`, whether the bundle was partial, the configured registry
allowlist), the scope actually read and what was not read, and the verdict itself: the counts, the score, the reason there
is no verdict (`verdict.undetermined`, null when there is one), the exit code, and every finding by its
line-independent fingerprint.

The score and that reason are the ones the command gave, decided by the one predicate
(`Report.undetermined()`): a receipt records the verdict it was given and never re-judges it. For an audit the
reason is the report's own `summary.verdictReason`; for a gate it is the reason the gate is `incomplete`, which
also covers a file that could not be read and a file the walk declined to read as a manifest. So the exit code it
records follows the published rule -- an **undetermined** report is exit **1** whatever `--fail-on` says, because
1 means a verdict was reached and it is not a pass, while 5 means no verdict was reached at all -- and a gate
that exits 5, for either of its two reasons, leaves a receipt that records 5. A receipt that
recorded 0 for an undetermined run would disagree with the exit code the command returned, and a receipt that
disagrees with a published contract is worse than no receipt. The three records that make a report undetermined
travel in the receipt's scope as `declinedRules`, `notEvaluatedRules` and `notAudited`, and a gate receipt also
carries the gate's own headline word, which is `incomplete` and never `passed` there.

`kube-noob receipt verify PATH` re-runs those inputs and answers one of three things, and the third one is the
point:

| Answer | Exit | What it means |
|---|---|---|
| identical | 0 | the same inputs give the same verdict |
| differs | 1 | they do not, and the answer names every field that moved |
| **cannot be checked** | **5** | an input is missing, an input's digest differs, the receipt was written by another kube-noob, a rule no longer means what it meant, or the run is not replayable from the files the receipt binds |

Exit 5 is **not a pass**, and it names what could not be got. A changed input digest is never reported as a changed
verdict: a different input is a different question, and calling it "differs" would invite a reader to treat a fresh
audit as a reproduction. A receipt from a newer or older kube-noob is "cannot be checked" with both versions named,
never a silent pass -- and so is a receipt whose rule set has moved, which is why the receipt records a **meaning
version per rule** derived from the rule's own declaration (its title, subject, default severity, remediation,
description, citations and controls) rather than a hand-maintained number. A rule id is stable on purpose, so
"KN-S001 clean" says nothing without saying which KN-S001.

The verdict payload is byte-identical for identical inputs; that is the product, not a side effect. Everything that
cannot be deterministic -- the clock, how long the run took -- is in a separate `envelope` outside the hashed
payload, so two honest runs minutes apart still match. The envelope records **no hostname and no runner identity**:
an unsigned document cannot attest to who produced it, so a self-asserted host in it would be a claim the document
itself says it cannot support, and a receipt is written to be forwarded. The fields are present and null with that
reason in their place.

**Integrity, not authenticity.** SHA-256 and nothing else: no signature, no key, no key management, and
`cryptography` is not a dependency. The document states in its own text that it proves the same inputs give the same
verdict and proves **nothing about who produced it** -- anyone who can run kube-noob can write a receipt for any
input they hold. Check the inputs yourself with `sha256sum`; check the verdict with `receipt verify`. A signer would
be an adapter: it would wrap this document and add its own block beside `payload` and `integrity`, and the payload
digest is the seam it would sign. That is left clean and not built.

What a receipt does not do: it does not replay a gate that also read a Containerfile, a vulnerability scanner
report, a SARIF report, a VEX document, a KEV catalogue or a rendered Helm chart. Those verdicts rest on a build
context, on `helm`, or on the local advisory data in kube-noob's data directory -- none of which is a file the
receipt binds -- so the receipt says `replay.supported: false` with the reason, and `receipt verify` answers "cannot
be checked" and names the input class. Standard input is bound by hash and is also "cannot be checked": its bytes
are not a file to read again. And a file ADDED to a directory since the receipt was written is caught too -- the
receipt carries one digest over the whole input set, so a run that would now read a different set of files is not
reported as the same question answered differently.

The MCP server has `verify_receipt`, which takes the receipt and the manifests as text, because the server reads no
path on the caller's machine. That bounds what it can check and the answer says so.

```bash
kube-noob audit -f k8s/ --platform openshift --version 4.20 --receipt audit.receipt.json
kube-noob gate -f deploy/ --fail-on high --receipt gate.receipt.json
kube-noob receipt verify audit.receipt.json
sha256sum k8s/*.yaml
```

### Which FedRAMP 20x indicators does a finding speak to?

`ksi` joins kube-noob's findings to the FedRAMP 20x Key Security Indicators through the NIST SP 800-53 controls both
sides name: every indicator in the dataset carries `controls: [...]`, kube-noob maps every rule to the controls it
gives evidence about, and the crosswalk is the inversion. With `-f` it audits first and reports, per indicator, the
findings, the rules that ran and found nothing, and the rules that did not run at all -- a zero on its own cannot
tell a clean indicator from one nothing looked at.

Read the two lines under a curated indicator before quoting the first one, and read the rule titles printed beside
them. `KSI-CNA-RNT` (Restricting Network Traffic) is evidence that policies exist, not that the cluster enforces
them; `KSI-SVC-VRI` (Validating Resource Integrity) is evidence that images are pinned by digest, not that any
signature verifies; `KSI-RPL-ABO` (Aligning Backups with Objectives) is about surviving the loss of a pod, and says
nothing about backups at all. 15 of the 46 indicators have no kube-noob rule behind them and say so instead of
showing a zero.

Two rows carry a warning rather than evidence, and they are the most useful thing in the page. An indicator and a
rule meet here only because they name the same NIST control, and a shared control is not shared subject matter:
`KSI-IAM-SNU` is about how non-user credentials are issued, it cites `ac-4` (Information Flow Enforcement), and
kube-noob maps its NetworkPolicy rules to `ac-4` because that is what `ac-4` is -- so eight traffic and RBAC rules
arrive under an authentication indicator. Those rows say so on their face.

`ksi -f` reads its input exactly as `audit` does, which is deliberate: it refuses a Helm values file instead of
scoring it, treats one file as part of a namespace rather than the whole of it, exits 5 and names a file it could
not read, and carries the audit's own assumptions into the page. A finding whose rule reaches no indicator -- a
schema error, or a rule whose only control nothing cites -- is listed under `findingsNotMapped` rather than
dropped, and a filter that hides rows says how many.

It is a projection of one audit, not a second audit, so the numbers reconcile: it takes the same
`--exceptions` list and the same `--min-severity` as `audit`, with the same defaults. An excepted finding is
counted under `excepted` on the indicators it reaches rather than as an open finding -- an exception is a
reviewed, owned, expiring decision about a control, and it reads the same way on both pages -- and a finding the
threshold removed is reported as `withheld` rather than counted clean. An expired or refused entry fails the
gate here too, with exit 1.

```bash
kube-noob ksi
kube-noob ksi -f k8s/ --evidenced-only
kube-noob ksi -f k8s/ --exceptions kube-noob-exceptions.yaml --format json
kube-noob ksi --control AC-6 --format json
kube-noob ksi --indicator KSI-IAM-JIT
```

The MCP server and the skill expose the same crosswalk as `fedramp_ksi`, with `manifests` optional. One difference
from `audit_manifests`, and it is deliberate: `partial_bundle` defaults to **true** there, because a manifest pasted
into a conversation is usually a fragment and a rule that fires on an absent object cannot tell a real gap from an
object the caller did not paste. Set it false for a whole namespace. A test holds the two front doors to the same
answer on the same input.

Every row carries its own `evidence.shows` and `evidence.doesNotShow`, not only the counts, because the JSON is the
whole of what an assistant reads and a count without that second sentence is the thing this page exists to prevent.
A row whose rules reach it only through a shared control carries a `warning` as well. Without an audit there are no
counts at all and `audited` is `false`: zeroes on 28 rows would read as 28 clean results. When a rule declines, the
row names it -- `notEvaluatedRules: ["KN-N014"]` on an AdminNetworkPolicy bundle is the rule asking for the
cluster's CNI, which `--cni` and the tool's `cni` supply. And when the target version is past the removal table's
ceiling the reply carries `notCheckedBeyond`, because SA-22's evidence is exactly those removed-API rules.

The dataset is vendored with its version and sha256 and the crosswalk is generated from it, because the hand-written
version of this mapping asserted a release, a family count, an id scheme and a retirement list that were all wrong
at once. A mapping is evidence, never a compliance claim: see [FedRAMP 20x KSI](fedramp-ksi.md).

### What does RHACS check that kube-noob does not, and the other way round?

`rhacs compare` maps every RHACS policy (export them from the RHACS portal with Export policy to JSON, or
`POST /v1/policies/export`) to kube-noob's rules, by the default policy names each rule cites and by the
policy's criteria, and gives each one outcome with the reason. Overlap names the rules and any difference in severity
or scope (RHACS scopes a policy by namespace; kube-noob checks every object). Related means the same risk seen another
way: RHACS records who exec'd into a pod, kube-noob checks who is allowed to (KN-S017); RHACS combines a privileged
container with fixable CVEs, kube-noob checks the privileged part. Gap names a deploy-time setting kube-noob has no
rule for. Outside is what a static manifest check cannot see: image contents and vulnerabilities, processes and
network flows at runtime, API events, label conventions. The report also lists where the two disagree, the default
policies RHACS ships disabled that kube-noob checks, and the kube-noob rules no policy covers. A policy with
criteria kube-noob does not know is unexplained and the command exits 1.

```bash
kube-noob rhacs compare -f policies.json --format text
kube-noob rhacs compare -f policies.json --format text --outcome gap --outcome related
ROX_API_TOKEN=<token> kube-noob --config rhacs.yaml rhacs compare --live
```

`--live` reads Central with `rhacs.enabled: true` and `rhacs.endpoint` in the configuration: GET only, to that host
only, a token that can read policies (the Analyst role is enough), a short random pause between requests; under the
offline lock only an in-cluster Central (`*.svc`).

### Can the RHACS policies be asked without Central, and enforced without its admission controller?

`rhacs check` asks the deploy-time policies about manifests, `rhacs image` the build-time policies about an image, and
`rhacs runtime` the runtime policies about what Tetragon, Hubble and the API server wrote down. They decide a policy as
StackRox's own engine does. `rhacs coverage` says for each policy which of them answers it and what can block it. The policies come from an
export, from `SecurityPolicy` resources in Git, or from StackRox itself: the 89 it comes with are asked where `-p` is
not given.

```bash
kube-noob rhacs coverage -p policies.json --format text
trivy image -f json --list-all-pkgs -o app.json registry/app:1.2
kube-noob rhacs image -r app.json -p policies.json --format text
kube-noob rhacs check -f k8s/ -r app.json -p policies.json --format text
kube-noob rhacs runtime --events tetragon.log --audit-log audit.log -f k8s/ --format text
kube-noob rhacs runtime --events today.log --learned last-week.log --policy 'Unauthorized Process*' --format text
kube-noob rhacs runtime --flows today.json --learned-flows last-week.json -f k8s/ --format text
kube-noob rhacs risk -f export.yaml -r app.json --complete --format text
kube-noob rhacs enforce --policy 'Kubernetes Actions*' --action Deny --exclude-by-pod-name -o guards.yaml
kube-noob rhacs enforce --tetragon --partly -r app.json -o guards.yaml
```

| | RHACS | kube-noob |
|---|---|---|
| What has to run | Central, a sensor, a collector on each node, an admission controller | nothing |
| What it cannot see | taken for not there | not determined, and exit 5 |
| A policy that can never be violated | taken without a word | named, and exit 1 |
| A list of every Secret | its reader drops it before a policy is asked | named under what Central never sees |
| An exec by somebody who acts as another | the policy is told the other | both are named |
| An image's packages and holes | scanned by it | from a report of Trivy, Grype, `vuln scan` or Central (`-r`) |
| Network flows | its own collector, a baseline that somebody locks | Hubble's export, an earlier one as the baseline |
| Files that were touched | its own agent | Tetragon's export, with the tracing policy that `enforce --tetragon` writes |
| Stopping a process that runs | deletes the pod, after it ran | the kernel ends it before it runs (`enforce --tetragon --action Deny`) |
| The risk of a workload | a number, with the history of its alerts | the same number from files, with what is missing |
| The 89 policies it comes with | all asked, and blocked where you say so | all can be answered, 68 can be blocked |

What an event does not hold is not decided. A process whose parent is not in the export, a command line that the
sensor cut, a pod whose workload is in no file: each is reported with what is missing. A baseline is an earlier export
(`--learned`), and a container that is not in it has none. Tetragon does not write down what the kernel's buffer lost.

`rhacs enforce` writes a ValidatingAdmissionPolicy for a policy on `kubectl exec`, `attach` and `port-forward` or on a
setting of a workload. The API server asks it with nothing installed. A policy that cannot be carried over whole is
named and not written, since one that guards less under the same name would look like a guard. An exclusion of a
workload is one of those for an exec, because the request names only the pod: `--exclude-by-pod-name` takes the pod's
name for it, which is wider. Nothing is applied. Try it with `--action Warn` first.

A policy on images becomes the list of the images in your reports (`-r`) that violate it, by digest and by tag. An image
without a report is let through: `policy images --only-scanned` is the stricter way. `--tetragon` adds a tracing policy
for each policy on the name of a program, and one that makes Tetragon tell of files. A policy that asks for more than a
name (arguments, a user, a parent) is not written, since a kill by the name alone would reach more. `--partly` writes
what can be said and names what is left out.

The cluster's own namespaces and accounts (`kube-system`, `openshift-*`, nodes, the garbage collector) are left alone,
as Central's admission controller leaves them. `--everywhere` asks them too. Central also lets a workload past that has
the break-glass annotation. This does so only with `--break-glass`.

A kill by name stops a habit and no attacker: a copy of the program under another name runs, here and with RHACS.

How it is held to the originals: `scripts/rhacs_parity.py` asks StackRox's engine and the API server's CEL code the
same made-up questions, and a part of the answers is kept in `tests/data/rhacs/`. The workflow `rhacs-parity` makes
the comparison again when one of these files changes, and tries the guards on a cluster with Tetragon
(`scripts/rhacs_kind_test.py`).

What RHACS does and this does not: it keeps no alerts between two runs, has no deferral of a CVE with an end, does not
follow a cluster by itself and has no console. Nodes are not scanned.

### Who used break-glass to get past RHACS, and what did it go past?

The annotation `admission.stackrox.io/break-glass` lets a workload past every policy of RHACS's admission controller,
and every later change of it as well. RHACS can alert that it is there. It does not keep who set it, for how long, what
was changed under it or which policies it went past.

```bash
kube-noob rhacs bypasses -f export.yaml --audit-log audit.log --ticket '^INC-[0-9]+$' --format text
```

It reads the annotation where it is now and where it came from, asks the deploy-time policies that were not asked, and
says who took it away. Exit 1 while one is open, or where the text is no ticket. The audit log has to keep the request
of a change (`level: Request` or higher for workloads); a change whose body is not kept is named as not determined. It
also names the namespaces that RHACS never blocks because of how they are called: its pattern takes every name that
begins with `kube` and one more letter for a namespace of the system.

### Which build step brought a vulnerability or a secret, and whose is it?

```bash
trivy image --scanners vuln,secret --list-all-pkgs -f json -o app.json registry/app:1.2
trivy image -f json -o base.json debian:12
kube-noob vuln layers -r app.json --base base.json --format text
```

Each vulnerability and secret stands at the build step that brought it, marked as the base image's or yours, with what
to do about it. It reads RHACS's own report of an image too (`roxctl image scan -o json`). Without `--base` the end of
the base image is guessed as Trivy guesses it, and the report says so. Build arguments in a step are never printed.

### Let break-glass end by itself, and only with a ticket

```bash
kube-noob rhacs break-glass --ticket '^(INC|CHG)-[0-9]+$' --hours 8 --group sre -o break-glass.yaml
kubectl apply --dry-run=server -f break-glass.yaml
kubectl annotate deployment/web -n shop admission.stackrox.io/break-glass=INC-4711 kube-noob.com/break-glass-until=2027-01-02T18:00:00Z
```

RHACS lets a workload past every policy as long as the annotation is there, and nobody takes it away. This writes an
admission policy of Kubernetes itself (1.30 and later), with nothing to install. It wants a ticket, an end that is at
most `--hours` ahead, and one of the groups. Others may work on the workload while it lasts and cannot make it longer.

When it is over, every change of the workload is refused until the annotation is gone, and then RHACS is asked again.
What runs goes on running, and scaling, the controllers and a deletion are not held up. Begin with `--action Warn` to
see who would be stopped. In Git, give the end beside the annotation, so that Argo CD or Flux stops at the same time.

### One report to send around, and tables to work through

```bash
kube-noob rhacs report -f export.yaml -r app.json --base base.json --audit-log audit.log -o report.html --csv tables/
```

One HTML page that loads nothing: what is wrong in one sentence, what to do first and who does it, then the evidence.
It works on a phone, in the dark and on paper. `--csv` writes a table for each kind (policies, break-glass,
vulnerabilities, secrets, what was not checked) with one row for each finding.

### May I revoke the old password yet?

```bash
kubectl get deploy,sts,ds,rs,cronjob,job,pod,sa,ingress -n shop -o yaml > shop.yaml
kubectl get secret db -n shop --show-managed-fields -o json > db.json
kube-noob credentials rotate shop/db -f shop.yaml -f db.json
```

Changing a Secret breaks nothing. The outage comes later, when the old password is revoked and a program that started
before the change still has it. The answer is **no** with the pods that have the old one, **yes** as far as the cluster
shows, or **not determined** with what is missing, and then the commands in the order to run them. The exit code is 1, 0 or 5, so a pipeline can wait
for it.

- A variable, `envFrom` and a file mounted with `subPath` are what they were when the container started. Only a start
  after the change gives them the new value.
- A file in a mounted folder is new within two minutes. Whether the program reads it again only its people know: say
  `--rereads deployment/web` when it does.
- It says yes only when all pods are in the files that the controllers say there are, and when the files were written
  after the change. Export again after each restart.
- Other objects that name the Secret, such as a PersistentVolume, a ServiceMonitor or an operator's own kind, are asked
  about. `--rereads persistentvolume/share` is the answer. Add their kinds to the export, and `secretproviderclass` when
  you have the secrets-store driver.
- `db.json` has the values in it. They are not read, and you can leave them out: only `metadata` is needed, or give the
  time yourself with `--changed 2027-01-02T10:00:00Z` and no Secret at all.
- Before you change it, `--before` says who has it, what has to be restarted and which workload would not start because
  the key it wants is not there.
- A Secret that is made by External Secrets, cert-manager, Vault or Sealed Secrets is changed at its source, and the
  answer says so.

### Where do passwords lie open?

```bash
skopeo copy docker://registry.example.com/shop/web:1.4 docker-archive:web.tar:web:1.4
trivy image -f json --scanners vuln,secret -o api.json registry.example.com/shop/api:2.0
kube-noob credentials list -f k8s/ --image web.tar -r api.json
```

One list over manifests, `.env` files and everything else below a folder, the layers and the configuration of images,
and what Trivy found. What was edited away and is still in the last-applied annotation is in it too. A
password that is in a ConfigMap, a variable and a layer is one entry with three places, since it is one thing to change.
No value is shown. `--accept CR-2f2a3e5b9c` takes one place off the count, and it stays in the list.

### What is new, what was fixed, and what came back, over all scanners?

```bash
trivy image -f json --list-all-pkgs -o web.json registry.example.com/shop/web:1.4
kubectl get policyreports -A -o json > policies.json
kube-noob findings -s findings.json -r web.json -r prod=policies.json -r kubescape.sarif \
  --accept accepted.yaml --within critical=7 --within high=30 --only-new --csv findings.csv --html findings.html
```

The first run makes `findings.json`, and each later one brings it up to date. It is text with a line for each finding,
so you can keep it in Git or in a pipeline's cache. Without `-r` the command only shows what it holds.

- **Fixed** means that the tool which told of the finding looked at the same thing again and it is not there. A report
  that is empty, cut or of a failed run closes nothing and is named, with exit 5. What another scanner does not list
  stays open too. Where the whole thing is no longer there, give every report you have and `--complete`: then it is
  **gone**, which is not called fixed.
- A vulnerability that Trivy, Grype and RHACS all report is one finding, and it is open until the last of them no longer
  has it. An image is known by its repository, so the next tag is the same image.
- A Trivy report with no part for the system's packages, or none for those of a language, closes nothing of that class:
  there may be none, or `--pkg-types` left them out. When you know that you left nothing out, say `--unfiltered`.
- PolicyReports and SARIF often do not say which cluster or run they are of. Name them: `-r prod=policies.json`. They
  often have no time either and are taken to be of now, so give them in the order they were made.
- RHACS: `-r` takes an image from Central and its list of alerts (`GET /v1/alerts`). Alerts close when Central says
  RESOLVED.

To have it done each night, copy [examples/nightly](../examples/nightly). `nightly.sh` fetches the advisories and your
images with `curl` and `skopeo`, scans them, and gives a command of your choice the message when something is new, back
or late, or could not be looked at (`TELL='mail -s kube-noob me@example.com'`). `nightly.yml` runs it on GitHub and opens
an issue. Both are off until you turn them on, and nothing is sent when nothing changed.

What you decide to live with is a file of its own, for review in a pull request:

```yaml
apiVersion: kube-noob.io/v1
kind: AcceptedFindings
accepted:
- id: ACC-12
  finding: CVE-2026-1234                     # one vulnerability, rule or policy/rule
  on: registry.example.com/shop/*            # one image, or a folder of them; Deployment/shop/web for an object
  package: openssl                           # optional, as are tool: (trivy) and scope: (the cluster you named)
  as: deferred                               # deferred, risk-accepted or false-positive
  untilFix: true                             # ends on the day there is a fix
  owner: team-web
  reason: No fixed version yet, and the service is not exposed
  ticket: OPS-77
  expires: 2027-06-30                        # needed, at most 400 days ahead
```

An entry with a misspelled word, without an owner or too wide covers nothing, and the command exits 1 and says so.

### Which exposure leads where? Attack paths

`posture scan` follows what is exposed (a Route, an Ingress, a Gateway API HTTPRoute attached to a Gateway, an Istio
VirtualService bound to a gateway other than `mesh`, a LoadBalancer, NodePort or externalIPs Service) to the
pods it reaches and what an attacker running code in them could do: take the node (a privileged container, a
hostPath volume, the host's PID or network namespace, a capability the audit calls dangerous, an unmasked `/proc`, a
Windows HostProcess pod) or use the pod's ServiceAccount token, automounted, projected by a volume or mounted from a
legacy token Secret (read Secrets, exec or attach, add ephemeral containers, create workloads that run as any
ServiceAccount of the namespace, mint ServiceAccount tokens -- a TokenRequest for another account, or a token
Secret the account can read back or mount -- escalate, bind or impersonate, the kubelet API, create PersistentVolumes, control admission
webhooks, issue client certificates, or on OpenShift a privileged SCC plus the right to create pods -- the escalation
rights the Kubernetes RBAC good-practices page names). Each path scores exposure (internet 3, node network or a
restricted load balancer 2, internal 1) times blast radius (1-10, cluster-wide above one namespace), lists every step
with the field that proves it, and ends with a fix. A pod with no token, automounted or projected, has no token
step; unexposed pods are not paths. It reads RBAC objects, never Secrets (Secret objects in a bundle are dropped
unread). The same documents in any order give the same output. `--fail-above` makes it a CI gate: exit 1 when a path
scores above it, exit 5 when an object or a read was refused (an object of the wrong shape, a read the cluster forbade
or did not answer; listed under `refused`), else 0. A CRD the cluster does not serve or a role the bundle does not
carry is listed under `notRead` and fails the gate only with `--require-complete`, which exits 5 on it with or
without `--fail-above`. A file in `-f DIR` that cannot be read is exit 5 too, and no answer is printed. NetworkPolicies
on the entry edge are not applied: check a path with `policy reach`. RBAC resources match as the API server
matches them (`*`, the exact name, or `*/<subresource>`). `notRead` names what the scan could not account for:
a read that failed, a routing object of a kind it does not read (Contour, Traefik, Ambassador, the other Gateway
API routes), a Route or Ingress whose Service is not in the input, an RBAC object that is not the shape the API
requires, and a name carried by two different objects (two Services of one name: each candidate's selector is
followed and the path says which; two Roles of one name: neither is read), and an exposure field that is not
the shape the API requires (a VirtualService `gateways` string, an HTTPRoute `backendRefs` map, a Service
`selector` string). Read live, any list the cluster did not answer is in `notRead` -- a 404 included, because
an Istio older than 1.22 or a Gateway API older than v1.0 answers 404 for the version kube-noob reads, and
kube-noob does not read API discovery to tell them from a cluster without them. `refused` is the part of
`notRead` the gate fails on: every field of the wrong shape above, a legacy binding the server would refuse, two
Roles under one bound name, and a live list that was forbidden, timed out, or answered with something that is
not a list of what was asked; a list the backend's own words say the cluster does not serve is not refused. OpenShift's legacy
`authorization.openshift.io` Roles and bindings are read as the RBAC objects they proxy. A VirtualService
delegate takes its parent's gateways, and a mirror counts as a route.

A workload whose pod spec is embedded in a CRD is scored per component, named `Kind/namespace/name[component]`: a
Ray head and each worker group separately, a KServe predictor, transformer and explainer separately. Where the
operator generates the pod's labels rather than the manifest carrying them, the scan says so in `limitations`
naming that component -- its node and API capabilities are scored, but no exposure edge can be traced to it from
that input, which is not the same as it being unexposed.

```bash
kube-noob posture scan -f k8s/
kube-noob posture scan -f k8s/ --fail-above 17
kube-noob posture scan -f k8s/ --fail-above 17 --require-complete
kube-noob --cluster-enabled posture scan --live -n shop -n payments
```

What `--live` reads, per command and MCP tool -- API group, resource and verb, recorded from the code rather than
written down -- and that the chart's read-only Role and ClusterRole grant exactly that set and no Secret, is
[docs/permissions.md](permissions.md). An operator who grants less than the chart (one capability's row) gets every
read that was refused named, in the text view and in the result (`notRead`, `errors` or an evidence line), and the
attack-path scan's headline reads `not determined: N resource list(s) not read (...)` before its counts; nothing
refused reads as clean.

### What can this pod reach if it is compromised? Blast radius

`posture scan` starts at what is exposed. `posture reach` starts at the other end: the one workload a scanner just
flagged or an incident is about, exposed or not. Name it as `Kind/name` with `-n`, or as `Kind/namespace/name` the way
the scan prints it. The object named is the object answered, from its own spec -- a Pod, because it is what runs;
an old ReplicaSet or a Job a CronJob made, because it can differ from its owner's template -- with its owner chain
and anything about it that differs from the top owner (another ServiceAccount, a node escape, the images that
differ, the labels Services select on); a Pod name that is not in the files gets an error naming the owner to ask
for instead of a guess, and two different objects with the anchor's name are an error rather than a pick (an
ambiguous owner is said, and the comparison is not made). The answer is five legs -- exposure, token, RBAC, Secrets, node --
each `reached`, `none` or `not determined`: the ServiceAccount whose token the pods hold, each binding that names it
(directly or through `system:serviceaccounts`, `system:serviceaccounts:<namespace>` or `system:authenticated`), what
each binding allows, the Secrets it may read by RBAC or reach by creating a pod (by name, or every Secret of a
namespace or of the cluster; contents are never read), the node when the pod spec can escape to it, and which
namespaces or the whole cluster that covers. Every step names the object and field that prove it, and the paths
`posture scan` ranks through the workload come along.

What the input does not show is reported, not skipped: a ServiceAccount, Role or aggregated ClusterRole that is not
in the files, a stand-in for `admin`, `edit` or `view`, a field that is not the shape the API requires, an RBAC
object it could not read, a bound resource and verb kube-noob does not classify (each rule is read pair by pair, so
a rule that reads Secrets and patches nodes is both), a projected token for another audience, a token Secret
mounted at the token path that is not in the files, a routing object it does not read or a Route or Ingress whose
Service is not in the files, a refused SecurityContextConstraints list for an account that can create pods, or a
live list the account may not read -- each becomes a `not determined` leg with the reason. A short, named list of
rights is known to grant nothing ranked: self and access reviews (`selfsubjectaccessreviews`,
`selfsubjectrulesreviews`, `selfsubjectreviews`, and `subjectaccessreviews`, `localsubjectaccessreviews` and
`tokenreviews` create, which tell the caller about authorization and identity and grant nothing to act with),
leases (leader election), events, `<resource>/status` writes except `certificatesigningrequests/status`, role and
binding writes without `bind` or `escalate`, impersonating only `userextras/*` (OpenShift binds every authenticated
user to the scope one), and a TokenRequest for the account's own name. Anything else stays not determined. Read
live, a list the cluster did not answer leaves its leg not determined, 404 or refusal alike, so on a plain
Kubernetes cluster a workload no Service reaches has its exposure not determined (no Routes, HTTPRoutes or
VirtualServices could be listed); measured on the sets below read live from such a cluster, 18 of 25 legs are
determined, against 22 when a 404 counted as an answer. Read with `--read-namespace`, an HTTPRoute or
VirtualService in a namespace not read can route in, so exposure is not determined unless something read
reaches the pod. With automount off, a Secret the pod reads by volume, projection or environment that may be
a token (a token Secret, one the files do not carry, or any Secret read live) leaves the token leg not
determined. hostPort and hostNetwork put the pod on the node's network, and the exposure leg and the summary say
so. Two different workloads of one name are both kept, each placed on its own. An object without a namespace is
placed where `-n` says, as `kubectl apply -n` does; without `-n` its namespace is not known, so its token and
RBAC legs are not determined (a ServiceAccount subject in any namespace may be its account) and the scan names
it in `notRead`. GRPCRoutes are read like HTTPRoutes, and an HTTPRoute's `requestMirror` backend is a route; a
backend that is not a Service (an InferencePool), a Service without a selector and an ExternalName aliasing an
in-cluster Service are not determined. Read live, exposure is never `none`: TLSRoutes, TCPRoutes, UDPRoutes and
other routers are not listed. Measured on an app
with a leader-election Role, an operator with a typical ClusterRole and `system:auth-delegator`, and the bootstrap
bindings every cluster carries (`--whole-bundle`): 8 of 10 legs are determined, against 6 of 10 before the named
list; the two still open are the operator's writes to its own custom resource, which kube-noob cannot rank. A set of files cannot show the bindings, Services, Routes or
Ingresses it leaves out, so for files `none` is only said of what the pod spec decides and the answer is never
complete unless `--whole-bundle` asserts the files are everything that applies to the workload; `--require-complete`
exits 5 until then, and on anything at all under `notRead`, refused or absent, and a name that matches nothing
exits 2. `--format json` prints the graph (schema `kube-noob/blast-radius` v1: nodes, edges with their evidence, the
not-determined legs, `notRead` and the `refused` part of it the posture gate fails on, each with the count it
withholds, and what was withheld when it hit its node, edge or byte cap -- every list is bounded, the open legs
first, and a document never exceeds its byte cap), and `--format mermaid` draws the same graph as a flowchart to paste into a pull
request or a wiki page, with the undetermined legs dashed and the limitations as notes.

```bash
kube-noob posture reach deployment/web -n shop -f k8s/
kube-noob --format mermaid posture reach Deployment/shop/web -f k8s/ > web-reach.mmd
kube-noob --format json posture reach pod/web-5d8f-x7k2q -n shop -f k8s/ --whole-bundle --require-complete
kube-noob --cluster-enabled posture reach deployment/web -n shop --live
```

### Is this workload contained? One verdict, and what it rests on

`posture reach` draws what one workload reaches. `posture contain` asks the question a platform team signs off on:
from code running in each workload's pods, has every path out been followed, and does none lead out? It follows the
pod itself (Pod Security `restricted`, init, ephemeral and injected containers included), every credential the pod
holds and what each identity may do (escalation, and any route to a new identity, sibling ServiceAccounts walked to a
fixed point), where its traffic can go (cloud credential endpoints in IPv4 and IPv6, the kubelet, the API server, the
internet, DNS as a relay), which other pods it can act on -- by a connection an egress rule allows, or a volume both
mount -- and what an escape to the node would reach. A pod that may call a contained pod is still contained; one that
may call a pod that is not, is undetermined, and the ledger names that pod.

An edge closes only when the input shows it closed, or when it rests on an assumption the profile accepts -- the
Roles in the input are all of them, no mounted Secret holds an API credential, admission sets the restricted fields a
manifest leaves unset, the CNI enforces NetworkPolicy, no admission object weakens a pod it changes, the workloads in
the input are all of them, the cluster resolver carries nothing out, a device gives no way to the node -- or when the
profile's `boundary` names its destination as inside.
Nothing else closes it: an assumption nobody accepted is an unknown, and an unknown never reads as a pass. Guardrails
count as paths out too (RC-5): an identity the workload holds or reaches that can write a Namespace's Pod Security
labels, a NetworkPolicy or admin tier, an admission policy or its binding, a webhook, a Kyverno or Gatekeeper policy,
a Cilium or OpenShift egress policy, or an SCC can undo every other answer after deploy. A cloud role on a ServiceAccount the pod runs as
(IRSA, ROSA STS, GKE or Azure Workload Identity) leads out of the cluster to whatever the role allows; that is in
the cloud's IAM, not in any manifest, so it stays undetermined (RC-8) until that policy is supplied.

```yaml
apiVersion: kube-noob.dev/v1alpha1
kind: ContainmentProfile
metadata: {name: payments}
spec:
  acceptedAssumptions: [rbac-input-complete, cni-enforces-networkpolicy]
  boundary: [Deployment/payments/ledger, cidr 10.20.0.0/16]
  cni: calico
```

Exit 0 contained, 1 a path out is proven, 5 undetermined or contradicted, 4 the profile was refused (an unknown key or
assumption refuses it whole). For each workload the report is a ledger: every path out with the field to change, the
assumptions it would need you to accept, and what it could not decide from the input.

```bash
kube-noob posture contain -f k8s/ --profile containment.yaml
kube-noob --format json posture contain -f k8s/ -f rbac-export.yaml --profile containment.yaml
```

**For an authorization package.** `--format sarif` writes the verdict as SARIF 2.1.0 (a result per workload
objective that is not contained; an undetermined one is an `error` result marked `evidence-gap`, never an absence) and `--oscal` as an
OSCAL assessment-results document with the NIST SP 800-53 Rev. 5 controls each objective gives evidence about
(nothing is `satisfied` while anything in the report is undetermined). The mapping is in
[runtime-security.md](runtime-security.md#the-controls-catalogue).

```bash
kube-noob posture contain -f k8s/ --profile containment.yaml --format sarif > contain.sarif
kube-noob posture contain -f k8s/ --profile containment.yaml --oscal > contain-oscal.json
```

**Is it still true?** The verdict is about the objects it read. Give it the API server's audit log since then and it
says what changed under it while the workload ran: a NetworkPolicy deleted, a role bound, a debugging container added,
a command run in the pod. Any of those leaves the verdict undetermined (exit 5) and names who, what and when. The log
never improves a verdict, and one that shows nothing is not evidence that nothing happened; an empty log, a line that
cannot be read and a log that ends before the manifests were collected are undetermined too. Only the request's
metadata is read, never a body, so an audit policy at `Metadata` level is enough. A connection between two pods, a call
made straight to a kubelet and what a process does inside its container are in no API audit log, and are not answered.

```bash
kube-noob posture contain -f k8s/ --profile containment.yaml --audit-log audit.log --collected-at 2026-12-08T10:00:00Z
```

A log that cannot show it lost nothing does not hold `contained` up either: one too short or too sparse to have a
hole found in it, events with no time, no `--audit-policy` to say what was written at all, a Falco host with fewer
than two metrics snapshots. The report is then undetermined (exit 5) and names the source and what it could not
prove. For a first look, `--accept-unproven` also says what the report would read if that evidence were trusted;
the verdict and the exit code are unchanged -- never better than undetermined, never exit 0 -- so it is never
what a pipeline passes on.

```bash
kube-noob posture contain -f k8s/ --profile containment.yaml --audit-log audit.log --audit-policy audit-policy.yaml --collected-at 2026-12-08T10:00:00Z
kube-noob posture contain -f k8s/ --profile containment.yaml --audit-log audit.log --collected-at 2026-12-08T10:00:00Z --accept-unproven
```

A review a change-control process can keep: `--receipt FILE` writes what the review read and found (the manifests'
digests, the profile, each evidence file's SHA-256, each workload's verdict), with no clock in it, and
`--verify-receipt FILE` in CI fails when what is deployed is not what was reviewed, when a verdict got worse, when the
profile accepts more, or when bound evidence is gone. A better verdict is listed and proves nothing.

```bash
kube-noob posture contain -f k8s/ --profile containment.yaml --receipt containment-receipt.json
kube-noob posture contain -f k8s/ --profile containment.yaml --verify-receipt containment-receipt.json
```

### Would it catch an attack on my evidence? A drill

A verdict is only as good as the readers behind it, on the evidence you actually export. `kube-noob drill` takes the
same manifests, audit log and sensor events, picks the first exported Pod the review reads contained, and writes one
attack at a time into a copy: a command run in the pod, its token used from another address, that address forged
into the Pod's status (with and without the `pods/status` patch in the log), a Critical Falco alert, a line that
gives one key twice, the Falco DaemonSet deleted, a shell from a container the Pod's spec does not name, a
ClusterRoleBinding created 30 seconds before `--collected-at` that the export does not hold, the Pod's service
account used from elsewhere with a token bound to no pod, 190 seconds of the audit log deleted, and Falco's
terminal-shell rule copied under another name at Notice, and `crictl exec` into the pod's container run on its
node. Each copy is assessed again. A drill is caught when the pod stops reading contained, or the
reader refuses the smuggled line; a missed one says what to export to catch it; one your evidence cannot carry is not
staged and never counted as caught. Nothing is run and no file is changed. Exit 0: every staged drill caught; 1: one
missed; 5: nothing could be staged.

```bash
kube-noob drill -f export/ --profile containment.yaml --audit-log audit.log --audit-policy audit-policy.yaml --sensor-events falco.json --collected-at 2026-12-08T10:00:00Z
kube-noob drill --only list
```

### AI and GPU workloads: the pods an operator runs for you

A KServe `InferenceService` or a KubeRay `RayCluster`, `RayService` or `RayJob` does not keep its pod spec at
`spec.template.spec`. It carries one per component -- `spec.predictor` (and its `workerSpec` for multi-node
inference), `spec.transformer`, `spec.explainer` and `spec.canary[].predictor` for KServe; `headGroupSpec.template`
and every entry of `workerGroupSpecs` for Ray, under `rayClusterConfig` in a RayService and `rayClusterSpec` in a
RayJob, plus that job's `submitterPodTemplate` -- and those are the pods that actually run. Every pod-level rule in
the catalogue reads them: a privileged predictor, a Ray worker running as root, a `hostPath` mount, a mutable
image tag, a mounted ServiceAccount token, a missing memory limit on something holding a model in RAM. Findings
name the component, so `spec.workerGroupSpecs.0.template.spec.containers.0` tells you which group to change.

A predictor written the usual way is read the usual way. `model: {modelFormat: {name: sklearn}, storageUri: ...}`
is a container, not a settings block -- as are the ten framework shorthands it replaced (`sklearn`, `xgboost`,
`tensorflow`, `pytorch`, `triton`, `onnx`, `huggingface`, `pmml`, `lightgbm`, `paddle`) and the explainer's `art`
-- so a privileged `model:` scores exactly what the same container in a `containers:` list would. KubeRay's
`autoscalerOptions` is read as what it is too: a container the operator injects into the head pod.

Two things these objects cannot tell you from a manifest, and both are said rather than assumed. An operator
merges extra labels onto the pods and creates the Services they are served through, so where no exposure edge can
be proven `posture scan` names the component and lists what it can do instead of leaving it looking unexposed; and
a Service or NetworkPolicy selector that does not match the labels the manifest shows makes the wiring rules
decline, because the label it asks for may be one the operator adds -- telling you a working NetworkPolicy
protects nothing would be worse than saying nothing.

It reads these four kinds in full, each at paths taken from the published CRD schema, and it checks the API group
before reading: a CRD of the same name from somewhere else is left alone, and the report says which group it
declared and that its pods were not audited rather than going quiet.

The admission webhook runs the same rules, so a privileged predictor or a root Ray head is refused there too:
the chart asks the API server to send `serving.kserve.io` InferenceServices and `ray.io` RayClusters, RayJobs
and RayServices, whether or not KServe or KubeRay is installed (a webhook rule for a resource the cluster does
not serve never matches). The generated ValidatingAdmissionPolicies and Kyverno policies do **not** cover these
kinds -- their CEL would have to index each CRD's own pod-spec paths -- and the generated file says so in its
header rather than leaving "the policies refuse exactly what the audit reports" to be read as covering them.

**Any other workload CRD is named, not passed.** There are far more of them than four -- Argo Rollouts, Knative
Services, Kubeflow Notebooks, the training-operator jobs, Seldon, Volcano, JobSet, Flink, ECK -- and a guessed
path would produce a confident wrong finding, so kube-noob does not guess. It recognises the shape instead: an
object of a kind it has no reader for that contains a pod spec is reported as one it did not audit, with the
object and the path, and `posture scan` records the same in `notRead`. You get a gap you can see rather than a
clean report you cannot trust, and a kind worth reading properly can be added with its published schema.

```bash
kube-noob audit -f serving/            # the same 107 rules, now reaching the components
kube-noob posture scan -f serving/     # per-component attack paths
kube-noob --cluster-enabled posture scan --live -n model-serving
```

### The scan is clean. Was there anything to scan?

Removing the package database makes an image smaller and its scan empty, with every library still inside. A scanner looks
up the packages an image says it has, and a clean report does not say that there were none:

```bash
mkdir img && docker save registry.example.com/web:1.4 | tar -x -C img
kube-noob build contents --image-layout img/
```

That takes Docker 25 or later; `skopeo copy docker://IMAGE oci:img` works as well. It reads the image from disk, runs nothing of it, and finds:

- **No package records**, or packages whose files are there and whose names were taken out of the records.
- **An operating system that gets no more security updates.** The date is the image's own `SUPPORT_END`, else from a
  table with a source for each family. Debian's LTS counts; support you pay for is told and does not.
- **A setuid or setgid program no package owns.**
- **A program, or a directory on PATH, that anybody in the container may rewrite.**
- **A label the node's runtime takes for its own.** containerd without the fix for CVE-2026-53488 copies an image's
  labels to the container, and two of them together name a program it then runs on the node. No image needs a label that
  starts with `containerd.io/` or `io.cri-containerd`.
- **A program that makes its caller root by a file capability**, such as `cap_setuid` on an interpreter. It is a setuid
  program that no search for setuid finds.
- **A library loaded into every program** by `LD_PRELOAD` or `/etc/ld.so.preload` that no package owns, and a `PATH` or
  `LD_LIBRARY_PATH` with an empty place in it, which is the current directory, where anybody may write there.
- **What the build left behind, in every layer:** a `.git` directory with its history, the login that a CI job's checkout
  wrote into it, and the state of Terraform or OpenTofu. A later `rm` hides these and does not remove them. nvm, Oh My Zsh and other tools that are installed by
  cloning them are named and not counted.
- **A checkpoint in place of an image.** A runtime that restores it brings back the rights the saved process had,
  whatever the pod says. `posture nodes` names the nodes that lack these fixes.

An image whose config, manifest or index writes a field twice, or in another spelling, is not settled: a runtime reads
such a file differently from most scanners, so what they show is not what runs. Images for another system than Linux are
named and not judged, and do not change the exit code.

It also tells what is ready for whoever gets in: a shell, an interpreter, a download tool. It exits 0 when nothing was
found, 1 for a finding and 5 when something was not settled. An image that names no operating system and keeps no records,
such as one built `FROM scratch`, is not settled: nothing in it says what it is made of. Neither is one with rpm's older
database, as RHEL 8 has: it is found and not read. `--accept` takes the text the
report prints under a finding. It names no CVE; run a scanner for those. CI compares what it reads in
Debian, Alpine and UBI images with what their own package manager and files say.

### Which vulnerabilities matter here? Scanner output, VEX and reachability

`vuln report` reads what your scanner already wrote: Trivy or Grype JSON, a CycloneDX or SPDX SBOM, or an RHACS
image scan. Every format gives the same finding per package, installed version, CVE and fix version. Red Hat VEX
then removes what Red Hat says does not affect the image's product (or is already fixed in the installed version),
and each removed finding cites the statement, its justification and the VEX document. SBOMs carry packages, not
findings: their RPMs are matched against the same VEX statements. With the CISA KEV catalog (CC0) and the manifests
that run the images, findings are ranked by base score x exposure (internet 3, node network 2, internal 1) x
privileges (1 + the workload's blast radius / 10) x known exploitation (2 when listed), each with its attack path. A name carried by two different objects (two Deployments `shop/web` in the files) is not resolved to one: each copy is placed on its own as `Deployment/shop/web#1`, `#2`, with its own images, rights and token, counted once each, and the output's `ambiguous` list names each copy's ServiceAccount and the fields the copies differ in. `-n` places objects without a namespace as `kubectl apply -n` does (`vuln report -n`, `code report -n`, `gate -n`, and `namespace` on the MCP tools); without it an object with no namespace that bears on a workload is listed in `ambiguous` too. `code assess` places its findings the same way.

```bash
kube-noob corpus advisories --online --since 2026-10-01
trivy image -f json --list-all-pkgs -o trivy.json quay.io/acme/shop:1.4
kube-noob vuln report -r trivy.json -m k8s/ --kev known_exploited_vulnerabilities.json
kube-noob vuln report -r sbom.spdx.json --vex csaf_vex/ --format json
ROX_API_TOKEN=<token> kube-noob --config rhacs.yaml vuln report --rhacs-image sha256:<digest> -m k8s/
```

VEX for RHEL speaks about Red Hat RPMs only; Python, Java and JavaScript packages keep the scanner's verdict, and the
output says how many were outside VEX. A vendor's own RPM (nginx.org's `1.26.1-2.el9.ngx`) is not Red Hat's build,
so Red Hat's statements leave it alone. A module stream's statement (`nodejs:18`) applies to that stream only, and
when statements for one package disagree the finding stays. RHACS and Trivy without `--list-all-pkgs` name binary
packages only; give the image's SBOM too so not-affected statements, which name source RPMs, can match.

Reports of the same image (same digest or image id, or the same tag and the same RHEL release) are assessed
together; two images never share VEX scoping. A finding with no severity in the report is graded by its CVSS score,
or medium without one, and a known-exploited one counts as at least high, so it cannot slip past `--fail-on`. A
CycloneDX report's own analysis (`not_affected`, `resolved`) does not clear its findings unless you pass
`--trust-report-vex`: whoever wrote the report could otherwise empty it. `--product` takes CPE prefixes down to a
release (`cpe:/o:redhat:enterprise_linux:9`), so RHEL 8 statements never speak for a RHEL 9 image.

### Which running images has nobody scanned?

The scanner's dashboard is green, and it lists what it scanned. The sidecar somebody added by hand is not on it, and
neither is the image it could read nothing in.

```bash
kubectl get pods,nodes -A -o yaml > export.yaml
kube-noob vuln coverage -f export.yaml -r scans/
```

```text
HIGH registry.example.com/db:9 runs, and no report is of it
MEDIUM registry.example.com/web:1.4 was last scanned on 2026-11-02, 53 days ago
```

- `-r` takes Trivy and Grype JSON and RHACS images, or a directory of them. With the Trivy Operator, export
  `vulnerabilityreports` beside the pods and leave `-r` out.
- An image is held to the reports by its digest. A report that names only the tag, or another digest, settles nothing:
  scan by digest, as in `trivy image NAME@sha256:... --platform linux/arm64`.
- One digest can stand for an image for each platform, and a scanner reads one of them: Trivy takes linux/amd64, and Grype that of its own host.
  So the report and the node have to agree on it, and the Node objects belong in the export. The Trivy Operator does not
  say which one it read, so on Arm nodes its reports settle nothing.
- `--max-age` is how many days old a scan may be, and its data where the report says how old they were. The default is 7.
  Grype says it, and Trivy does not.
- A scan that recognised no package is a finding of its own, and so is one of a system the scanner has no list for, such
  as Fedora with Trivy. Such a report has no holes in it either.
- An SBOM and a report of a directory are no scan of an image, and a scan written as CycloneDX does not say what the
  scanner could not look at. Give the scanner's own JSON.
- What `--accept` keeps holds for that scan and that reason. An old scan is asked about again every month.
- An image whose system gets no more advisories is one too: a new hole is in no list for it.

It exits 0 when every running image was scanned in time, 1 when one was not and 5 when the files do not settle it. It
does not say what the scans found: `vuln report` does.

CI runs six public images on a cluster, scans some of them with both scanners, and compares.

### Are we affected by this CVE?

It is in the news, and the scanner's search finds two images. That is two of those it looked at, when it looked.

```bash
kubectl get pods,nodes -A -o yaml > export.yaml
kube-noob vuln affected CVE-2026-1234 --known-since 2026-12-20 --unfiltered -f export.yaml -r scans/
```

```text
CVE-2026-1234: of 41 images in 160 pods, 2 have it, 1 have it set aside, 30 do not, 8 not determined
HIGH registry.example.com/web:1.4 has CVE-2026-1234
  workloads: shop/web, shop/worker
```

- An image has it when a report of that very image lists it, however old the report is. One that the report sets aside,
  by an ignore rule or VEX, is a finding of its own: a rule is no patch.
- An image does not have it only when a report could have listed it and does not. No report says since when a hole is
  known, so you do, with `--known-since`: data of that day or before cannot say no. Most do not say what they were told
  to leave out, so you do that as well, with `--unfiltered`: Trivy without `--severity`, `--ignore-unfixed`, `--skip-dirs`
  or `.trivyignore`, and RHACS images fetched with `includeSnoozed=true`. A Grype report that has its configuration
  in it says so itself, unless it was made from an SBOM.
- Everything else is not determined, exit 5, with the reason for each image: nobody scanned it, the scan is older than
  the hole, a report says that its system gets no more advisories, or the report lists holes under a vendor's own name
  without the CVE, as Trivy does for SUSE. Grype's report does not say that a system has ended.
- On the first day no scanner knows it. Ask for the package then, also in SBOMs:
  `kube-noob vuln affected --package log4j-core --below 2.17.1 --unfiltered -f export.yaml -r scans/`. Repeat `--below`
  for each line of versions the fix went into, as with Go's `--below 1.24.8 --below 1.25.2`. A distribution takes a fix
  into an older version, so an older version of one of its packages is not determined and no finding. Where a gem and a
  package of the distribution have one name, `--ecosystem gem` or `--ecosystem distribution` says which you mean.

### Can we scan an image with nothing installed and nothing sent out?

`vuln scan` reads the image as a folder or an archive (`docker save` from version 25, `skopeo copy`, `podman save --format oci-archive`) and needs one file
of advisories. OSV publishes them for free and without an account, one archive for each system:

```bash
curl -fsSLo debian.zip https://osv-vulnerabilities.storage.googleapis.com/Debian/all.zip
curl -fsSLo pypi.zip https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip
kube-noob vuln db debian.zip pypi.zip our-own-advisories/ -o osv.db
skopeo copy docker://registry.example.com/web:1.4 oci-archive:web.tar
kube-noob vuln scan web.tar --db osv.db -o web.json --format text
```

- Ubuntu's archive is a gigabyte, and holds every release. Keep the ones you run: `vuln db ubuntu.zip --only Ubuntu:22.04
  --only npm`.
- Red Hat's and SUSE's package databases are read in all three formats that rpm has had, so RHEL 7, 8 and 9 work.
- An image with `linux-libc-dev` or `kernel-headers` has thousands of the kernel's holes to its name and no kernel. They
  are listed, told apart and do not count for `--fail-on`.
- A release that nobody looks after any more (Debian 11) has holes that are in no list. That is exit 5, and not clean.
- The report that `-o` writes is in Trivy's format, so `vuln layers`, `vuln verdict`, `vuln coverage`, `policy images`
  and other tools read it.
- `--sarif scan.sarif` writes it for GitHub code scanning and `--cyclonedx sbom.json` as an SBOM with its holes. What was
  not looked at is in both: a page without findings is no clean image.
- Where the distribution gives a hole no severity, the highest that another advisory gives the same CVE is taken, and
  that advisory is named.
- A folder with advisories of your own in OSV's format is read like the others. Nothing of it leaves the machine.
- Exit 5 where the answer is not whole: the file has no advisories for the image's system, a program could not be read,
  or the data are older than `--max-age` (7 days). For Go take OSV's own archive: GitHub's has no advisories for Go's
  standard library.
- In a Go program the names of the functions say which packages are in it, also after `strip`. A hole in a package that
  is not in it is left out, and the report counts those.

### Can the cluster refuse images with known holes, without a webhook that can be down?

```bash
kubectl get pods,deployments,replicasets,statefulsets,daemonsets,cronjobs -A -o json > pods.json
kube-noob policy images -r web.json -r api.json --running pods.json --grace 14 -o gate.yaml --format text
```

It writes a ValidatingAdmissionPolicy, its binding and a ConfigMap with one line for each image. Read what it says could
not start again, look at the warnings for a week, and write it again with `--deny`. An exemption is a file in Git:

```yaml
exemptions:
  - image: registry.example.com/web@sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0
    owner: payments
    ticket: SEC-123
    until: 2027-01-31
    reason: the fix comes with the next release
```

- With the ReplicaSets in `pods.json` it also says which older revisions you could not roll back to.
- The API server ends it on that day, also when nobody runs kube-noob again. `--max-days` (90) is the longest one.
- An image without a digest is refused, because nobody can say which image a tag will be tomorrow. `--allow-tags` lets
  them through unjudged.
- `--only-scanned` also refuses images without a report, and `--max-scan-age 7` lets a scan count for seven days. With
  both, write the list again on each scan, or nothing new starts.
- `kube-system` is left out. On OpenShift add `--openshift`.
- The list has to be there: without the ConfigMap or its namespace nothing new starts. To take the gate away, delete
  the binding first (`kubectl delete validatingadmissionpolicybinding kube-noob-images`).

### Which CVE of today touches our images, before the scanner says so?

A CVE is public once it is in the CVE List, which is on GitHub, needs no account and is updated every few minutes. A
scanner says it when its own data have it. The archive of what changed since midnight (UTC) comes out every hour:

```bash
D=2026-12-31 H=05
curl -fsSLO "https://github.com/CVEProject/cvelistV5/releases/download/cve_${D}_${H}00Z/${D}_delta_CVEs_at_${H}00Z.zip"
syft registry.example.com/web:1.4 -o cyclonedx-json > web.cdx.json
kube-noob vuln early -r web.cdx.json --cve-list "${D}_delta_CVEs_at_${H}00Z.zip" --format text
```

```text
2 CVEs affect these images and are not in the scanner's report, 0 more are to check, of 7633 records and 484 packages
Affected:
CVE-2026-33818 high (CISA-ADP 7.5), public since 2026-08-13 21:58
    Enforce maximum recursion depth in encoding/asn1
    web: stdlib v1.24.4, fixed in 1.25.13
```

- It is affected where the record names the package itself (a package URL, a registry, a Go module's repository) and the
  version is in its range, or where Red Hat says in the record which build of its package has the fix.
- Most records name only a product. A package of that name is listed to check, exit 5, and never called affected. For
  1,685 names earlier CVEs have shown which package is meant ("isaacs node-tar" is npm's `tar`), and those are found
  too. One that goes by another name is missed, so this is a warning ahead of the scanner and does not replace it.
- `--live` fetches the records of yesterday and today, and CISA's list of holes that are used in attacks, and no
  `--cve-list` is needed: `kube-noob vuln early -r web.cdx.json --live --format text`. They are kept for an hour and
  their age is in the answer. `--fresh` fetches them again. Nothing about your images is sent. When a list cannot be
  fetched an older one is used, the answer says so, and it is not an all-clear (exit 5).
- `--ledger early.json` keeps one file between runs. Each run then says what is new, gone, rated anew or withdrawn, and
  how many hours after the record each scanner's report had it. It learns names from what your scanner finds.
- `--running pods.json` (`kubectl get pods -A -o json`) holds the Red Hat images in the cluster to what Red Hat says of
  each in the record, by the build in its tag. No report is needed for that.
- `--image web.tar` reads the image itself. A hole in a Go package or function that no program in it holds is left out.
- Where CISA, Red Hat and the author rate it differently, it says on which question. What nobody has rated is listed
  apart, since a gate on severity lets it through. `--euvd` takes ENISA's list and names the European id as well.
- To have it run each hour for free, copy
  [examples/early-warning/early-warning.yml](../examples/early-warning/early-warning.yml). It is off until you turn it on.
- A few records do not say what they are about at all. Their number is in the summary, and they do not change the exit
  code unless there is nothing else.
- Each CVE comes with everyone who rated it, whether it is used in attacks (CISA) and when Red Hat got to know of it,
  where the record says so.
- Give the scanner's own report instead of an SBOM, and what it has already is left out. What it lists without a
  severity and somebody has rated, and what was withdrawn since, are listed apart.
- The archive also holds old records that changed. `--published-since 2026-12-30` leaves them out.

Then `vuln act` says what to do about it.

### A CVE came out: what do we do, in which order?

```bash
kubectl get pods -A -o json > pods.json
kube-noob vuln act CVE-2026-33818 -r web.json --cve-list records.zip --running pods.json --base ubi.json \
  --events tetragon.jsonl --grace 7 --deny -o fix/ --format text
```

It says which images have it, where they run, which build step brought it, whether that is your step or the base image's,
and whether the program was ever started, going by Tetragon's export. Then it lists what to do and who does it.
`fix/gate.yaml` keeps these images from being started again. The image is known by its scanner's report, and with
`--cve-list` also before the scanner knows the CVE.

- Where the hole is used with a request you can describe, add it: `--request 'path=/actuator/*;method=POST'` or
  `--request 'header:X-Route=*exec(*'`. `fix/istio.yaml` and `fix/modsecurity.conf` then refuse such a request. Istio has
  no rule for the query, the body or a `*` in the middle, and that is told. It is a patch and no fix: the hole can often
  be used with another request.
- "Not seen" means that the program was not started in that container while Tetragon was recording. For a library or a
  lock file it is not known, because a sensor sees the program that loads it.
- A new base image is out: `kube-noob vuln rebuild -r web.json -r api.json --old ubi-old.json --new ubi-new.json` says
  which images stand on the old one and which build takes away the most.

### What does rolling out the fix break?

The fixed image is there, and somebody has to put it into every workload. `vuln patch` finds the workloads that run the
old one and asks each what `plan 'kubectl set image'` asks:

```bash
kubectl get deploy,rs,sts,ds,jobs,cronjobs,pods,svc,ing,pvc,pdb,hpa,quota,limits,cm,sa -A -o yaml > export.yaml
kubectl get ns,nodes,pv,priorityclasses,validatingwebhookconfigurations,mutatingwebhookconfigurations -o yaml > cluster.yaml
kube-noob vuln patch CVE-2026-1234 --to registry.example.com/web:1.4.0=registry.example.com/web:1.4.1 \
  -f export.yaml -f cluster.yaml --complete --format text
```

```text
to fix CVE-2026-1234: something breaks, or the fix does not get through
  1. ok   Deployment shop/web (3 pods, container web)
  2. GAP  StatefulSet shop/db (1 pod, container db)
       - Service shop/db has no ready endpoint until a replacement pod is ready
to roll it out (stops at the first that does not get through):

kubectl -n shop set image deployment/web web=registry.example.com/web:1.4.1 &&
kubectl -n shop rollout status deployment/web --timeout=10m
```

- The order is: what gets through first, the smallest of those before the larger, and what the cluster itself needs
  after the others. If the new image is bad, that shows where it costs the least.
- `GAP` gets through, and something is dark meanwhile: its commands are listed apart. `STOP` does not get through, and has
  no command. A StatefulSet with `OnDelete` or a partition is a `STOP`: its pods keep the hole.
- With the reports of both images (`-r old.json -r new.json`) `--to` can be left out, and a new image that has the hole as
  well is found.
- "Nothing runs it" is said only of a complete export in which every image could be read. Another version of the same
  image, a pod without an owner, a kind that is not read, such as an Argo Rollout, and an image by a digest that no report
  names are not determined.
- Whether the new image starts is not seen. `kube-noob build fits` holds an image on disk to the pods that use it.
- Exit 0: every rollout gets through. 1: one does not, or something goes dark. 5: not determined.

### What would a rollback bring back?

Ten earlier versions of a Deployment wait in the cluster, and `kubectl rollout undo` starts the last one. A scan of what
runs says nothing of them.

```bash
kubectl get deploy,rs,rc,sts,ds,controllerrevisions,pods,nodes -A -o yaml > export.yaml
kube-noob vuln rollback -f export.yaml -r scans/
```

```text
HIGH `kubectl rollout undo` of Deployment shop/web brings back 14 holes that it does not have now
  Revision 7 (web-6d5f7c9b4) starts registry.example.com/web:1.3. CVE-2026-1234 (critical, openssl 3.0.11-1) and 13 more.
```

- Scan the images of the earlier revisions as well, with the same scanner and for the platform of your nodes:
  `kubectl get rs,controllerrevisions -A -o yaml | grep image: | sort -u` lists them.
- What a workload has now is what its pods run. In the middle of a rollout that hangs, that is the old version.
- A hole that today's report does not list can also be newer than that report. It counts when the package is gone or has
  the version with the fix, and otherwise only when today's report is the later one and left nothing out.
- That nothing comes back is only said when a report could have shown it: it is of a digest or your registry fixes its
  tags (`--fixed-tags`), it left nothing out (`--unfiltered`), and it is not older than `--max-age` days.
- An old revision is worth keeping for the day you need it. Build that version again on a patched base, or delete the
  ReplicaSet that has no pods, so nobody starts it in a hurry.

### Two scanners disagree. Which one is right?

Usually neither is wrong. One did not see a package, read another version of it, counts the source package where the
other counts the binary, or leaves out what has no fix. Neither says so:

```bash
trivy image -f json --list-all-pkgs IMAGE > trivy.json
grype --by-cve -o cyclonedx-json IMAGE > grype.json
kube-noob vuln compare --same-image -r trivy.json -r grype.json
```

Every difference is grouped by the reason the two reports show, and one they do not prove is "not known". What is left
under "their data disagree" is the part worth your time: both read the same package at the same version, and only one
names the vulnerability. Look those up at your distribution. What one scanner found and left out, by your ignore rules
or its own analysis, is listed as left out. It also lists what both name and rate differently.

It exits 0 when they name the same vulnerabilities on the same packages, however each rates them, 1 when they differ and
each difference has its reason, and 5 when one has none or the reports are not known to be of one image. The flags
matter. `--list-all-pkgs` and `cyclonedx-json` make a report say which packages it read; without them "it did not see
it" cannot be told from "it says it is fine". `--by-cve` makes Grype write the CVE where it has one, and not only
GitHub's id. `--same-image` is your word that you scanned one image twice: Trivy and Grype often write no digest in
common. It takes the scan formats `vuln report` takes, an RHACS image among them. An SBOM that names no vulnerability is
refused, because it is not a scan. It decides nothing about which scanner is right.

### Which code findings matter? SAST output, the images that ship it and the pods that run it

`code report` reads the SARIF your SAST tools already write: Semgrep, Bandit, SpotBugs with FindSecBugs, ESLint and
CodeQL (kube-noob has no analysis engine of its own). The same file, line and CWE reported by several tools becomes
one finding with every tool as a source; suppressed results, results the baseline says are fixed and non-failing
results are excluded with the reason, and lint or quality results are counted but never ranked. Severity comes from
the tool's `security-severity` score (bands as GitHub code scanning uses them), Bandit's issue severity, or the SARIF
level.

With the Containerfiles (`-c PATH=IMAGE[,context=DIR][,target=STAGE]`; the context defaults to the Containerfile's
directory, so `docker build -f deploy/Containerfile .` is `-c deploy/Containerfile=IMAGE,context=.`), each file is
followed into the images that ship it: copied (with its path in the image) or built (an input of a stage the final
image copies from or builds on, including sources bind-mounted with `RUN --mount=type=bind`), and the
`<Containerfile>.dockerignore` or the context's `.dockerignore` is honoured. Containerfiles are read the way
BuildKit reads them (a byte order mark, tabs, heredocs only in RUN, COPY and ADD; COPY wildcards that never cross
`/`). With
the manifests, findings rank by exposure and privileges like image vulnerabilities, each with its attack path, so an
SQL injection behind a Route ranks above the same weakness in an internal worker, and a finding in `tests/` that no
image ships is listed apart. With the images' scanner reports (`-r`), every language-package vulnerability points at
the line to change: the lockfile the image copied, and the manifest that declares the package.

```bash
semgrep --config auto --sarif -o semgrep.sarif
bandit -r web -f sarif -o bandit.sarif
kube-noob code report -s semgrep.sarif -s bandit.sarif -s codeql.sarif \
  -c web/Containerfile=quay.io/acme/shop-web -c worker/Containerfile=quay.io/acme/shop-worker \
  -m deploy/ -r trivy-web.json --source-root "$GITHUB_WORKSPACE" --fail-on high
kube-noob gate -f deploy/ --containerfile web/Containerfile --sarif-report semgrep.sarif --fail-on high
kube-noob gate --containerfile deploy/Containerfile,context=. --sarif-report codeql.sarif --fail-on high
```

Bandit writes SARIF with its `sarif` extra (`pip install "bandit[sarif]"`), ESLint with
`@microsoft/eslint-formatter-sarif`, SpotBugs with `-sarif`, CodeQL with `codeql database analyze --format=sarif-latest`.
Pass `--source-root` with the directory the tools ran in when their SARIF has absolute paths (ESLint always writes
them; SpotBugs names its source directories). In the gate, a finding fails the build only when one of the gate's
Containerfiles ships its file, or when shipping cannot be known: a path outside the source root, a path that is no
file of the repository (the scanner ran in a subdirectory), or a Containerfile that could not be read as a build.
Those fail closed and say why.

### What could go wrong with this application? A threat model

`vuln threat` builds a STRIDE threat model per application (workloads sharing `app.kubernetes.io/part-of`, else a
namespace): entry points (Routes, Ingresses, exposed Services), trust boundaries (internet to cluster, pod to node,
pod to the API through its token, the namespace network), data stores (StatefulSets, PVCs, database and cache
images) and identities (the mounted ServiceAccounts and their RBAC). Each threat has a status (open with the failing
rules as evidence, mitigated, or not assessed), the kube-noob rules, generated admission policies and RHACS policies
that mitigate it, and MITRE ATT&CK for Containers technique ids. With `-r`, public-facing exploits are assessed from
the images' scanner reports. `ambiguous` lists every name two different objects carry (each copy is modelled,
and the application's identities are every copy's) and every object without a namespace; `-n` places those in
a namespace as `kubectl apply -n` does.

```bash
kube-noob vuln threat -f k8s/ --platform openshift --version 4.20
kube-noob vuln threat -f k8s/ -r trivy.json --format json
```

### Was the prediction right?

`plan` asks to be believed before a change. `prove` checks it afterwards, on your own cluster:

```bash
kube-noob --cluster-enabled plan --promise "kubectl -n shop scale deploy/web --replicas=0"
kubectl -n shop scale deploy/web --replicas=0
kube-noob --cluster-enabled prove
```

It reads the cluster again and says whether each claim came true: the pods that were to stop, the pods
that were to be replaced and are back, the size a workload was to be left at, the Services that were to go dark, the volumes that were to be deleted or kept, and that no
other Service of those namespaces stopped answering. It exits 0 when every claim held and 1 when one did not and nothing
had changed for a minute. It exits 5 when that cannot be settled: the command did not run or is not over, this is another
cluster, the promise is more than two hours old, or something could not be read. Run it
again then.

```bash
kube-noob prove --record
```

shows how often `plan` was right on each cluster and every miss. A promise is written down when it is made, and so is a
look that settled nothing, so harm that was undone before anyone looked is there to see too. Each entry carries the
digest of the one before it, and the last digest is kept beside the record, so taking a miss out shows; that does not stop
someone from writing a new record or putting an older copy back. The record and the open promises stay in kube-noob's data directory, and nothing
is sent anywhere. The command is kept as you typed it; a line that carries a credential, or a flag `plan` does not know,
is not predicted at all.

Three limits. Some of what `plan` warns of leaves no mark, such as a Service that was dark for a moment or a disruption
budget that was broken; a "no" that rests only on those is checked and not scored. If someone else broke a Service of
those namespaces in between, that counts as a miss: `prove` cannot tell whose change it was. And a deleted pod that a
rollout replaced looks the same as one the command replaced.

A pod that is still starting or stopping is waited for, up to a quarter of an hour after the first look that
saw the command had run. Until then the
answer is "not settled" and not a miss.

If a prediction was wrong, `kube-noob prove ID --case miss.yaml` writes the objects it was made from, reduced to the
fields `plan` reads and with their names replaced. `plan -f miss.yaml --complete` gives the same answer again, so attached
to an issue it can become a test. Counts, the number at the end of a name and the words of the Kubernetes API are kept, so
read it before you share it.

### Can it check my agent's changes by itself?

```bash
kube-noob hook install --prove --write
```

This adds two more hooks beside the check that runs before a command, for Claude Code and Codex. When the agent runs a
change `plan` models, the first keeps the prediction. The second watches the cluster in the background until the
prediction is settled: for up to half an hour, or two minutes when the command failed. If it held, nothing is said. If a Service of
the namespaces it touched stopped answering and no prediction foresaw it, or the prediction was wrong in another way, the
agent and you are told what the cluster shows. `kube-noob prove --record` has the score.

They read the cluster with your kubeconfig, read-only, which is why they are installed only with `--prove`. They cannot
block a command or let one through, and if the cluster cannot be reached they do nothing. `KUBE_NOOB_DEBUG=1` in the
agent's environment makes them say why. `KUBE_NOOB_HOOK=off` turns them off with the check.

What they do not do:

- When two changes overlap, an effect that the other one was predicted to have is not held against the first, once the
  other one ran on the same cluster. What neither foresaw is still a miss.
- A change `plan` does not model, such as `kubectl apply -k` or a helm upgrade it was not given the manifests of, may have done anything. If one ran in the
  meantime, what happened is still told, with "helm upgrade" beside it, and it is recorded as not settled. Only the tool
  and the verb of such a command are written down, since the line may hold a password.
- A script (`./deploy.sh`, `make deploy`) is not seen to change a cluster, and a second change that is still running when
  the first is judged has not said yet that it ran. Either can make a correct prediction look like a miss.
- A line with more than one command, one that sets a variable in front of kubectl, and a PowerShell command are not
  predicted.
- A session that ends takes its background check with it. The record counts that prediction as never checked, with those
  of commands that were stopped.
- The tests hold the hooks to the two agents' documentation and CI runs them around real commands. No test runs Claude
  Code or Codex itself, and whether your version of Codex runs background hooks shows only in the record.

An entry you wrote or changed yourself is left as it is. To remove them, delete the entries that run `kube-noob hook before` and `kube-noob hook after` from the settings file. Do
that before you go back to an older kube-noob: one that does not know these commands ends with exit code 2, which an agent
takes as a block.

### Put it back, and only it

The change was wrong, and since then a colleague has raised a memory limit in the same Deployment. `kubectl rollout undo`
and applying the old file take both back. This takes back the one:

```bash
kube-noob --cluster-enabled plan --keep-undo 'kubectl apply -f web.yaml -n shop'
kubectl apply -f web.yaml -n shop
kube-noob --cluster-enabled undo
kube-noob --cluster-enabled undo --script > undo.sh
```

`plan --keep-undo` keeps on this machine what the command is about to change. `undo` compares that with what is there now.
A field that still holds what the change put there goes back. One that somebody has set since is left alone and named, with
who set it where the API server wrote that down, and then nothing of that object is touched. What was deleted is made
again, and what was made is deleted, if nobody has changed it.

Nothing is run for you. Each command in the script carries the state it was made for, so the API server refuses it when
somebody comes in between; run `undo` again then.

For an agent, `kube-noob hook install --prove` keeps this by itself around each of its commands. `kube-noob
--cluster-enabled undo --agent --since 2h` then takes everything it changed in two hours as one change.

Some things do not come back, and it says so: the data of a deleted volume, a deleted namespace, the content of a
ConfigMap or Secret, and any value that looks like a credential, which is never written down. It exits 0 when all of it can
be put back or already is, 1 when only part of it can and 5 when that could not be told.

### Did my agent change something that no command of it explains?

A hook sees the commands an agent runs. It does not see another terminal with the same credential, a process the agent
left running, or an agent on a machine without the hook. The API server's audit log sees every request, and does not know
which came from a command somebody could review. `hook unseen` joins the two:

```bash
kube-noob hook unseen --audit-log audit.log --account system:serviceaccount:agents:coder
```

`hook install --prove` writes down when each command ran and which objects it names. A change in the log belongs to a
command only when that command names the object, asks that of it, once, with its own client, and is known to have ended.
Listed are the changes made while no command ran, those made while only a script ran, and what was tried and refused.
What fits a command only in part is counted and makes the answer not determined.

| Exit code | Meaning |
|---|---|
| 0 | Every change of the account is of a command that names it |
| 1 | Some are of no command, or happened inside a script |
| 5 | Not determined: the log and the record do not settle it, and the output says why |

What to know before you rely on it:

- The audit log names a credential, and not who used it. Give the agent an account of its own. Without `--account` the
  one account whose requests fit the commands is taken, and it is an error when none or more than one does.
- It needs an audit log with every write, at the `Metadata` level or above. What the policy leaves out is not found.
- `kubectl label`, `helm upgrade` and other commands that a hook cannot plan are written down by tool and verb only. A
  change that fits one by its tool and time is not determined.
- It finds what went past the hooks. It does not stop an agent that sets out to deceive it: the record is a plain file on
  the agent's machine, and a client can name itself as it likes. A change made while a command that names the same object
  ran, and itself asked for nothing, is taken for that command's.
- Written down are object names, the tool, the verb, times, whether the command failed, the uid of the cluster's
  kube-system, and digests that tell one call from another. The command line itself is not. The file is
  `promises/commands.jsonl` in kube-noob's data folder, for its owner to read. Nothing is sent anywhere, and
  `hook unseen` does not contact the cluster.

### What happens when the guardrail itself goes down?

Kyverno, Gatekeeper, RHACS and most operators check changes through an admission webhook. When the program behind one is
down, one of two things happens, and neither shows until that day. With `failurePolicy: Fail` the API server refuses
everything the webhook matches. If that includes the webhook's own pods, or DNS and networking in kube-system, the
cluster cannot start what would repair it. With `Ignore` nothing is checked and nothing says so.

```bash
kube-noob --cluster-enabled policy outage
```

For each webhook it says whether it is down now, how close it is (one pod, or every pod on one node), what the API
server would refuse, and which namespaces to leave out. It also finds webhooks that refuse each other's pods, which
cannot start after a full restart. If you are locked out, it prints the object to delete. It is read-only, and exits 0
for no such risk, 1 for at least one and 5 when something could not be read or settled.

`kube-noob plan` uses the same reading. Stopping a guardrail names what the cluster then refuses, and a command that
needs new pods is a deny while a webhook that is down would refuse them.

It does not evaluate `matchConditions`, and it cannot see what answers a webhook called by URL; both are said. Managed
platforms call some of their own webhooks by URL, so on those the answer is not determined until you name them:
`--accept NAME` shows what such a webhook would refuse and does not count it. Its being down still counts. CI holds
it to real clusters: it breaks a webhook on purpose and compares what the API server refuses with the prediction, on
every Kubernetes version kube-noob supports.

### Will this upgrade get to the end?

An upgrade drains every node in turn. One budget that wants every copy running lets no pod go, and the upgrade hangs at
that node, at night, half done. `kubectl drain --dry-run` looks at one node and does not ask the budgets.

```bash
kube-noob --cluster-enabled rehearse
kube-noob --cluster-enabled rehearse -l node-role.kubernetes.io/worker
kube-noob --cluster-enabled rehearse -l cloud.google.com/gke-nodepool=main --surge
```

It answers in two parts. What holds in whatever order the nodes go: the budgets that never let a pod go, with the nodes
they stop the upgrade at, and the copies that the nodes left cannot hold. And what holds as things stand, node by node:
the pods that wait and why each other node refuses them, the Services that go dark while the node is away, and the pods
and volumes that are lost. It also names what is slow to stop and what has nothing to keep its copies apart.

Without `--surge` a node comes back when it is done, as with kubeadm and OpenShift. With it a new node of the same shape
is there first and the old one does not come back, as with most managed pools; a volume that lives on a node is then
lost and not only away. The exit code is 0 when every node drains and nothing is lost or dark, 1 when something is, and
5 when it could not be told.

It takes one node at a time and judges each on what runs now. Two nodes at once leave less room, and are not predicted.
It works on exported objects too (`-f`, with `--complete` when they are all there). CI drains every node of a real
cluster with a client watching each Service, and compares, on every Kubernetes version kube-noob supports.

### Is that security tool protecting anything?

A tool can be installed and do nothing: every policy only reports, the sensor is not on the control-plane nodes, or its
alerts go nowhere. Export the objects and ask:

```bash
kubectl get nodes -o yaml > export/nodes.yaml
kubectl -n falco get pods,daemonsets,deployments,configmaps -o yaml > export/falco.yaml
kubectl -n kyverno get deployments -o yaml > export/kyverno.yaml
kubectl get clusterpolicies,validatingpolicies -A -o yaml > export/policies.yaml
kube-noob posture guards -f export/
```

Export the namespace of each tool you run, and its policies: `constraints` for Gatekeeper,
`validatingadmissionpolicies,validatingadmissionpolicybindings`, `tracingpolicies,tracingpoliciesnamespaced`,
`kubearmorpolicies`, `nvsecurityrules,nvclustersecurityrules`, and `securedclusters,securitypolicies` for Red Hat ACS. A
kind your cluster does not have makes `kubectl get` fail. The answer lists:

- **Policies:** which block and which only report, for Kyverno, Gatekeeper, ValidatingAdmissionPolicy, KubeArmor,
  NeuVector and Red Hat ACS. A tool whose every policy only reports is a finding, except Red Hat ACS, and so is a Tetragon policy written to
  stop an attack and set to `monitor`. Beside Kyverno 1.20 or later, a ClusterPolicy is one that no longer runs.
- **Sensors:** the nodes where no pod of Falco, Tetragon, KubeArmor, NeuVector or the Red Hat ACS collector is Ready, and
  the ones where it was killed for memory. Windows, Fargate and virtual nodes and nodes that are not Ready are named and
  not counted. A Ready pod is not proof that a sensor sees anything; the canary of
  `kube-noob posture tripwires` is.
- **Falco's own settings:** every output off, every rule off, or alerts that only reach the pod's own log.

It exits 0 when nothing was found, 1 when a tool is not protecting and 5 when something was not settled, such as a tool
with no policy in the files, or a ClusterPolicy without the Deployment that shows which Kyverno runs. Whether the
admission webhook itself is installed is not judged. Reporting first is often on purpose: `--accept` takes the text the report prints under a
finding, and for a sensor it takes one node at a time, so a new node without a sensor is still said.

Red Hat ACS keeps its built-in policies in Central, not in the cluster, so its answer is never complete here. CI holds
what is said of Kyverno and ValidatingAdmissionPolicy to a real API server; the rest rests on each tool's documentation.

### Did the settings arrive? What the kernel really applies

A scanner reads what a manifest asks for. What a process gets is decided later, on the node, by the runtime, its
settings, a hook and the kernel, and none of them reports back. A privileged container that also asks for
`seccompProfile: RuntimeDefault` runs without a filter. `capabilities.add` gives nothing to a process that is not root.
And whoever has been on the node may have made a read-only root writable, or put a shell into a container.

```bash
kube-noob posture applied --script > node-evidence.sh
```

Read it: it is about a hundred lines of shell that read `/proc` and `/sys`, print, and write nothing. It leaves out command
lines and environments, since those hold passwords. Then run it on a node as root, with `sh node-evidence.sh > NODE.txt`.
Where you have no shell there, a debug pod does. The first command prints the pod's name, which goes where `POD` is:

```bash
kubectl debug node/NODE --profile=sysadmin --image=busybox:1.36 -- chroot /host sh -c "$(cat node-evidence.sh)"
kubectl logs POD > NODE.txt
kubectl delete pod POD
```

Take it from the pod's log. In our own checks what `kubectl debug -i` printed did not arrive whole. Then:

```bash
kubectl get pods -A -o yaml > pods.yaml
kube-noob posture applied NODE.txt -f pods.yaml
```

For each container it says what was asked, what the kernel has, and where a reason is known, why: seccomp, capabilities,
`no_new_privs`, user and groups, read-only root and mounts, AppArmor, SELinux, namespaces and the memory limit. OPEN is less
protection than was asked, SHORT is something asked for and not given. A process with more than its container was given is
said first: those settings only ever get stricter from parent to child, so nothing in the container can have started it.
What is in place and not asked for is listed too, which settles many a finding of a manifest scanner.

It also names a container on the node that belongs to no pod, such as one somebody started with `ctr` or `podman`. The
API server has never heard of it, so no policy, quota or audit log shows it. And where SELinux keeps containers apart, it
names namespaces whose containers have the same categories, since nothing separates those. A container that hides in the
cgroup of a pod you did not export is only counted: export all namespaces, or a real one is left to you.

It exits 0 when everything is as asked, 1 when something is not and 5 when it could not be told, such as a container in a
gVisor or Kata sandbox. The node's own kernel is the witness, so this does not prove that a node is clean. CI makes the
pods, changes three of them on the node, starts a container without a pod, and compares what the script reads with what the kernel says inside.

### Somebody may be in this pod. What do I do, and is it over?

The usual answer is a NetworkPolicy that denies everything and then `kubectl delete pod`. Each half can fail without a
word. Policies add up, so one that allows traffic in the namespace keeps the pod connected. A token that was made from
inside the pod goes on working after it is deleted. And deleting it first throws the evidence away.

```bash
kube-noob --cluster-enabled respond web-7d9f -n shop --audit-log audit.log
```

It says which way out stays open whatever you do, such as the node when the pod is privileged. Then it lists what the
account may do and who shares it, what its token did, what it left behind, and which Secrets to change, the surest first:
read by the log, in the pod, on the same node, or only within reach. It gives their names and reads none of them.

Each step is a script. Read it, then run it, in this order:

```bash
kube-noob --cluster-enabled respond web-7d9f -n shop --script cut > cut.sh
kube-noob --cluster-enabled respond web-7d9f -n shop --script rights > rights.sh
kube-noob --cluster-enabled respond web-7d9f -n shop --script keep > keep.sh
kube-noob --cluster-enabled respond web-7d9f -n shop --script end > end.sh
```

`cut` keeps the pod running, so its memory and files stay until `keep` has saved what goes with it. `account` makes the
account again, which is the only thing that ends a token that names no pod. `restore` undoes `cut` after a false alarm.

An hour later, ask with a newer audit log whether it worked:

```bash
kube-noob --cluster-enabled respond web-7d9f -n shop --audit-log newer.log --after 2026-12-24T22:43:00Z
```

It names anybody who still acts with those tokens. A dead token that is still tried shows the address it comes from. If
the log covers less than ten minutes after that time or has a gap, the answer is not determined and never quiet. For a pod that was ended, add
`--pod-file evidence-shop-web-7d9f-ID/pod.yaml`, which `keep` saved.

It exits 0 when the steps close every way known here, 1 when one stays open or somebody still acts, and 5 when it could
not be told. A cluster with Cilium or Calico gets 5 until you have looked at the policies of the plugin's own kind,
which `respond` names but does not judge. It cannot say whether somebody is in the pod: `posture contain` reads the
evidence for that. CI cuts off pods on a real cluster, tries the usual advice first to see it fail, and checks which
tokens the API server still takes.

### How would I know that somebody is looking for credentials?

Leave one to be found. A decoy is a ServiceAccount that may do nothing and the Secret with its token. Nobody has a
reason to touch either, so whoever does is worth a question.

```bash
kube-noob --cluster-enabled decoy make shop/deployer > decoy.yaml
```

Pick a name that looks worth stealing. Before it prints anything, it works out from the roles of the cluster that the
token would open nothing, and it names the accounts that could find it. If every account there has rights by a group, it
refuses and says which. Nothing in the file says what it is, so keep the name out of your repository. Apply the file, then
read the Secret once yourself, to see that the log would show it:

```bash
kubectl -n shop get secret deployer-token -o name
kube-noob decoy check shop/deployer --audit-log audit.log --tested-by kubernetes-admin
```

It names who read the Secret and from which pod, and the address from which its token was used. It says quiet only when
your own touch is in the log and the log goes on for ten minutes after it without a gap. Give the name of a tool that
reads every Secret by its name, such as a backup, with `--expected`. Google's Cloud Logging export is not
read, and is said not to be. It exits 0 when quiet, 1 when touched and 5 when it could not be told. For a pod that it names, go on with `respond`, as above.

An intruder who lists all Secrets at once is not counted, because controllers do the same all day. The accounts that did
are listed. Using the token gives them away.

### Did anybody take a guard down, and what got in meanwhile?

Somebody deletes a webhook to get a deployment through and means to put it back. An intruder does the same. Both are
requests, so the audit log has them:

```bash
kube-noob posture lowered --audit-log audit.log --before yesterday/ -f today/
```

It covers admission webhooks and policies, Kyverno, Gatekeeper, NetworkPolicies, Tetragon's policies, OpenShift's
SecurityContextConstraints, the Pod Security label of namespaces, and the engines themselves when they are deleted or
scaled to nothing. For each one that was deleted or weakened, it says who did it, from which address, and whether it is
back as it was. For a guard at the door it lists the workloads that were created or changed while it was down. Putting
it back does not look at those again, so check them.

Both exports are optional. What was changed is in the log only where the audit policy writes request bodies, and how a
guard was before is there only if the log goes back that far. Without that, and where a change is one it does not
understand, it says so and does not guess. The two exports settle most of these. It exits 0 when no guard was lowered or
each one is back, 1 when one is not, and 5 when it could not be told. Who could do it tomorrow is what `posture
off-switch` answers.

### If somebody takes one node, what else do they get?

Whoever escapes a container onto its node can read the token of every pod there. So one escape costs every account that
has a pod on that node, and a DaemonSet has one on all of them. Export the pods and the permissions, without any Secret:

```bash
kubectl get nodes,pods,daemonsets,deployments,statefulsets,replicasets,jobs,cronjobs,serviceaccounts -A -o yaml > export/pods.yaml
kubectl get roles,rolebindings,clusterroles,clusterrolebindings -A -o yaml > export/rbac.yaml
kube-noob posture one-node -f export/
```

It names every account on a worker node that takes the whole cluster, or reads every Secret in it, with:

- **How:** the right, and the binding and rule it comes from. A right in one namespace is followed: whoever may create
  pods in `kube-system` can run one as an account there that may change any role.
- **Where:** on every node, or on how many of them. That is also how many nodes give the cluster to whoever takes one.
- **What to change:** for a DaemonSet, move the part that needs the right into a Deployment with its own account.

A right that gives nothing by itself is not listed: `bind` without the right to write a binding, or `escalate` without
the right to change a role. A control-plane node is not counted, because it is the cluster already. It exits 0 when no
account does, 1 when one does, 4 when the files hold more than 20,000 objects, and 5 when they do not settle it, such as
a binding whose role is not in them. `--accept` keeps an account you decided about.

The export has no Secret in it, so an account that may read Secrets beside a powerful account is not determined until you
have looked whether one of them is a token. The report prints the command that lists them.

It does not follow what admission decides: whoever may create a pod can try to put a privileged one on another node.
Neither does it follow rights over an operator's own objects, such as an Argo CD Application. CI makes about 40 accounts
with one set of rights each, on Kubernetes 1.33 and 1.37, and tries the attacks with their tokens.

### Who can switch your security tools off?

Whoever gets into a cluster turns the cameras off first, and it takes one request: delete the sensor's DaemonSet, empty
the ConfigMap with its rules, delete a policy or the webhook it is asked through, or take the Pod Security label off a
namespace. Export the tools beside the pods and permissions of the section above:

```bash
kubectl get namespaces,configmaps -A -o yaml > export/more.yaml
kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations -o yaml > export/webhooks.yaml
kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings -o yaml > export/policies.yaml
kube-noob posture off-switch -f export/
```

Add the policies of the tools you run, as for `posture guards`, and Gatekeeper's `constrainttemplates`. It finds Falco,
Tetragon, KubeArmor, NeuVector, the Red Hat ACS collector, Kyverno, Gatekeeper, ValidatingAdmissionPolicy and Pod
Security. For each it asks who may delete or change what the tool stops with: what it runs as, the ConfigMaps and
Secrets it reads, its policies and their definitions, the webhook it is asked through and the Service behind that, its
namespace, and the Pod Security label of a namespace.

It names every account, user and group that may, by which right and binding, and through which other accounts. An account
whose token is in a running pod comes first, because whoever gets into that pod has it. Somebody bound to everything in
the whole cluster as a user or a group is named and not counted, and so are the control plane and a tool's own accounts,
for that tool alone. It exits 0 when nobody else can, 1 when somebody can, 4 when the files hold more than 20,000
objects, and 5 when they do not settle it, such as an engine whose policies or webhook are not in them. A deployer that
is meant to is kept with `--accept`.

It reads rights, not what was done with them. A tool stops in more ways than these: an exception to a policy, a setting
in its console, a NetworkPolicy that cuts it off, an operator that installs it. Those are not followed. CI makes the
objects of the tools on a real cluster and tries each switch with the token of every ServiceAccount in it.

### Is what runs the image we asked for?

A manifest names an image by a tag, and somebody can move a tag. A pod started before the move and one started after it
run different images, and both say `web:1.4`. An image loaded on a node by hand never passed what your cluster checks at
a pull.

```bash
kubectl get pods -A -o yaml > export/pods.yaml
kubectl get nodes -o yaml > export/nodes.yaml
kube-noob posture images -f export/
```

```text
MEDIUM registry.example.com/web:1.4 stands for 2 digests
  containers: shop/web-7d9-0[web], shop/web-7d9-1[web], shop/web-7d9-2[web]
```

It compares what each container asks for with the digest in the pod's status and with the names the image has in its
node's own list. It exits 0 when it finds nothing, 1 for a tag that was given out as several digests or an image the
kubelet did not pull, 4 when the files hold more than 20,000 objects, and 5 when they do not settle it. For each tag with
one digest it prints what to write to pin it, and says where to look first. What is meant to be so is kept with `--accept`, for the digests that were
seen and no others.

- One image can have several digests, so another digest than the one asked for is not determined, and never "wrong
  image". Two digests for one tag are a finding only when the nodes' lists show that they are not two names of one image.
- A node lists its fifty largest images with at most five names each. It is up to a
  minute late, so export the nodes a minute after the pods started. What is not in the list is not determined.
- Both findings are for nodes that run containerd. CRI-O makes up a digest for an image that was loaded by hand, so there
  such an image is not found.
- The status is the node's word. This finds a moved tag, not somebody who controls the node.

CI moves a tag between two pods on a real cluster, loads an image by hand and checks that both are found.

### Which rights wait for somebody to take them, and which tokens does nobody use?

A binding may name an account that does not exist, and Kubernetes says nothing. A chart was removed and left its
binding to `cluster-admin`: whoever may create an account in that namespace has the cluster, and the built-in roles
`edit` and `admin` may.

```bash
kubectl get serviceaccounts,namespaces,nodes,pods,replicasets,deployments,roles,rolebindings,clusterroles,clusterrolebindings \
  -A -o yaml > export.yaml
kube-noob posture accounts -f export.yaml
```

```text
HIGH shop/deployer does not exist, and 1 binding(s) give it rights (ClusterRole cluster-admin)
  Whoever may create accounts in namespace shop gets it; the built-in roles edit and admin may. That account may do anything in the cluster.
```

With the API server's audit log it also finds the workloads that hold a token of an account with rights and sent no
request with it. Such a token is only good for whoever gets into the pod:

```bash
kube-noob posture accounts -f export.yaml --audit-log audit-1.log --audit-log audit-2.log --every-api-server
```

- Each API server writes its own log. Without `--every-api-server`, which says that you gave all of them, no token is
  called unused.
- The log has to hold reads of some account, and the start of a pod of the workload with a day after it in which no hour
  is missing: many programs ask once, when they start. It cannot see what the audit policy leaves out, so a pod that
  only writes Events can look unused.
- A request names the pod whose token it came with, so two workloads with one account are told apart. One that names no
  pod, or a pod that is gone, counts for every workload of the account.
- A pod can show its token to something else, such as Vault. The log then has a TokenReview by whoever asked, and the
  report names them. Check that before you set `automountServiceAccountToken: false`.

It exits 0 when it finds nothing, 1 for a finding, 4 when it refuses, such as more than 20,000 objects, and 5 when the
files do not settle it, such as an export without a namespace's accounts. A binding that waits on purpose, for an
operator still to be installed, is kept with `--accept`, until a binding or a role of that account changes. Rights that
wait in `kube-system`, and on OpenShift in an `openshift-` namespace, are a note: whoever can create accounts there runs
the cluster already. CI takes such rights on a real cluster as somebody who may only edit the namespace, and holds the tokens called unused
to the log of a real API server.

**Who used this token, and from where?** Whoever reads a Pod's token can use it from anywhere until it runs out. Since
Kubernetes 1.32 the audit log gives each token a number, when it is made and with every request that shows it:

```bash
kube-noob posture tokens -f export.yaml --audit-log audit-1.log --audit-log audit-2.log --every-api-server
```

```text
HIGH the token of Pod shop/web was used from 203.0.113.9 (nobody in the files)
  Token JTI=80351fa5-e0d7-400b-9189-776d6d77fe64 of account shop/web, held by shop/web on node worker-2. 14 from 203.0.113.9 ...
  fix: Take it for stolen until you know better: delete Pod shop/web, which ends the token, ...
```

- It finds a Pod's token used from another Pod, another node or an address that is neither; a node's credential used away
  from the node; tokens somebody made by hand, with who made them; and tokens of the old kind, by their Secret.
- `--token JTI=...` prints the whole way of one: who made it, and each address it was used from. No token is printed.
- The address of the Pod's own node counts as the Pod's. Where no Pod of a node is ever seen at its own address, something
  stands before the API server, and the answer is not determined. An egress gateway that only some Pods use looks like
  somebody else: accept it once you know it.
- A Pod that is gone left no address in the export, so what its token did is not determined, except where the nodes'
  `podCIDRs` say it. Export soon after the log ends: what was asked later than the export is not determined either.
- Export nodes and Pods with one `kubectl get nodes,pods,...`: the nodes say when that was, and Pods alone do not. Two
  exports of different times are refused, because whose an address was cannot be told from both.
- It was held to real clusters of kind (Kubernetes 1.33 and 1.37). OpenShift and the managed clusters were not tried.
- Give the logs of the kube-apiserver. Behind it, OpenShift's own API server writes the kube-apiserver's address for
  everybody.
- It needs the nodes and Pods of the export, and an audit policy that keeps the user's extra fields, which `Metadata` does.

### Was an answer that I acted on wrong?

Some released versions said "ok" where they should not have. A changelog says that something was fixed, and not that what
you applied last month should be looked at again. This does:

```bash
kube-noob withdrawn                                  # every answer that is taken back
kube-noob withdrawn gate.json receipt.json           # is one of these among them?
kube-noob withdrawn --version 0.14.0 --command verify
```

```text
TAKEN BACK `verify` allowed a command that prints the values of Secrets
  by: verify
  right from: 0.17.0 (G602)
  An agent could read them, and what it read is in its transcript. Change what was in them if the transcript goes anywhere.
```

- Each answer has a case, and which versions give it is measured: CI installs every release from PyPI and asks it. The tests
  hold the version that the list comes with to the right answer in every case.
- It reads the version, and the command where it is said, from a receipt, a gate or containment report, SARIF, OSCAL and a
  policy that `posture netpol` wrote. `audit --format json` does not say which version made it, so give `--version` as well.
  A report that says nothing is named and is no pass, whatever the others say.
- A version answers such a case wrongly. Whether your files had one is not known, so ask again with a version that is right.
- Only a newer list can name a mistake that was found later. It is one file, `src/kube_noob/data/withdrawn.yaml` in the
  repository, and `--list FILE` reads it without a new version.
- It exits 1 when an answer of that version is taken back, 5 when the list does not know the version or the command, and 0
  when nothing is known. A mistake that nobody has found is not on it.

### Would my detection rules fire on a real attack?

A rule that never fires looks the same as a quiet cluster. kube-noob comes with recordings of 21 attacks, as the audit
log of a real API server shows them, and runs your Sigma rules over them:

```bash
kube-noob posture detections                 # which attacks there are
kube-noob posture detections -r rules/       # what your rules see of them
kube-noob posture detections -r rules/ --log audit.log   # the same rules over a log of yours
```

```text
HIGH Privileged pod can never fire: no audit event has a field capabilities
MEDIUM no rule sees shell-in-a-pod: Runs a command in a running pod and reads its token (T1609, T1528)
    kubectl -n shop exec web-55bdd496b8-x2m5n -- sh -c id; env
  almost: Exec into container would see it but for verb, which is get
how often they fire on 484 requests of ordinary work:
  5 times: An application asks for what it may not have
```

- Only requests that the attacker made count. A rule that fires on what a controller does beside them sees something else.
- A rule that asks for a field no audit event has can never fire, on any cluster. Some products rename the fields first:
  `--map capabilities=requestObject.spec.containers.securityContext.capabilities.add` tells it what yours does, and
  `--map kubernetes.audit.=` that it puts a prefix before each.
- `almost` names a rule that sees the attack without one of its fields: `kubectl exec` is a `get` in the audit log today,
  and many rules ask for `create`.
- `--export recordings/` writes the recordings out as JSON lines, with the numbers of the attacker's requests, for your
  SIEM or any other tool, and `rules.yml` with a rule for each attack, to start from. They are under kube-noob's licence.
- Rules that count events or join several are not run, and said to be so. Rules for other logs are left out and counted.
- It is one small cluster and one audit policy. A rule that sees these attacks can miss one that is done another way, and
  your own audit policy may not keep what a rule needs. `--log` names each rule that goes by the object of a request which
  your log does not have, line by line, and a log that leaves out reads or stops at a page.

It exits 0 when every attack is seen by a rule and every rule can fire, 1 when not, and 5 when a rule could not be run. With
`--log` it exits 0 when no rule fired and 1 when one did. The rules are read as the Sigma specification has it, and the tests
hold that to the reference implementation, pySigma.

### Tell us of an attack while it happens, without a page for every shell

```bash
kube-noob posture lookout --events /var/run/cilium/tetragon/tetragon.log --audit-log /var/log/kubernetes/audit/audit.log \
  --state state.json --keep evidence/
```

```text
2026-12-31T12:01:10Z HIGH cca8a6b23f shop/web-7d9f8b6c5d-x1abc, let in by mallory from 198.51.100.7
    A command in a running container
    somebody had a shell started in the container from outside
    /tmp/x was started from a folder that anybody can write to
    next: kube-noob respond web-7d9f8b6c5d-x1abc -n shop
```

- It needs Tetragon on the nodes (open source, one DaemonSet) for what runs in the pods, and the audit log for who did
  it. One of the two is enough to begin with.
- All that belongs to one pod is one incident. It is told once, and again when it gets worse. `--level medium` also tells
  of a plain `kubectl exec`; without it those are counted at the end.
- For `--learn` hours (24) it learns what each container runs. After that a program that never ran there is told. What
  ran in an incident is not learned. `--accept shop/web/web=/bin/sh` says that a program is as it should be.
- "SILENT", "LOST" and "NOT WATCHED" say that nothing is known of that time. That is no quiet night.
- `--alertmanager http://alertmanager.monitoring.svc:9093 --alert-label cluster=prod` sends what it tells to your
  Alertmanager. `KubeNoobIncident` has severity `critical` or `warning` and the command to go on with. `KubeNoobBlind`
  says that a log is silent or was cut. `KubeNoobWatching` always fires: route it to a service that calls you when it
  stops, such as a dead man's switch, since a watcher that is gone tells nothing. With a token or a CA of its own, give
  `--alertmanager-token` and `--alertmanager-ca`. Without the option nothing is sent anywhere. Kube-prometheus
  ships a NetworkPolicy for its Alertmanager: let the namespace `kube-noob` in there.
- `kube-noob posture lookout --events ... --audit-log ... --manifest > lookout.yaml` prints two DaemonSets, one for each
  node and one for the control plane. They read one log each, hold no token and can reach nothing, or only the
  Alertmanager when you name one. Your log collector
  takes what they print. Each sees one log: the one on the nodes does not know who came in, and the one on the control
  plane tells of a pod's token that does what it never did. `posture investigate` puts both together.

### Something happened in this pod: who came in, what did he do, and what do we not know?

```bash
kube-noob posture investigate --events tetragon.log --audit-log audit.log --pod shop/web-7d9f8b6c5d-x1abc \
  --keep evidence/ --format text
```

It says who came in and with what, every program that was started, and what the pod's own token did at the API server
afterwards. Then it lists what these logs cannot answer, such as what was sent out. `--learned last-week.log` also tells
of programs that never ran there before. `kube-noob respond` then works out how to cut the pod off, and
`posture left-behind` what the intruder made elsewhere. Hand on `evidence/` with the sum in the report:
`kube-noob posture investigate --verify evidence/cca8a6b23f.jsonl` finds a line that was changed or taken out.

### The scan has a hundred failed controls. Which fix can go in on a Friday?

Keep the scanner. Ask what its fixes do before you apply them:

```bash
kubescape scan framework nsa --format json --output scan.json
kubectl get ns,deploy,ds,sts,rs,pods,nodes,svc,sa,pdb,quota,netpol,rolebindings,clusterrolebindings -A -o yaml > now.yaml
kube-noob posture fixes scan.json -f now.yaml --canary canary.yaml
```

```text
DaemonSet shop/logs
  nothing read here speaks against it, and only the program can say the rest:
    - container logs: securityContext.allowPrivilegeEscalation = false  [C-0016, C-0211]
        alone it is refused: container logs sets allowPrivilegeEscalation to false and is privileged, so the API server
        refuses it. Apply it with container logs: securityContext.privileged
Namespace shop
  breaks something:
    - metadata.labels.pod-security.kubernetes.io/enforce = "restricted"  [C-0197, C-0198, C-0200, C-0201]
        DaemonSet shop/logs: a pod that is lost is not made again: Pod Security restricted:latest does not allow it
```

- The same change is asked for by several controls, and is told once with all of them.
- What can go in now comes with one command for each object. What a chart or a GitOps tool holds has none: change it there.
- Some questions only the program can answer, such as whether it writes outside its volumes. Read `canary.yaml`, apply
  it, wait, export the pods again and run the same command: it reads how the pod did. It counts as an answer when the pod
  is as it was written, has a readiness probe, is ready and never restarted. The pod has none of the workload's labels,
  so no Service sends it traffic. It does run the program a second time, so none is written for a workload that keeps or
  shares data, has init containers, uses its node, or is held by a NetworkPolicy that goes by its labels.
- What the scanner did not check is listed. It is not a pass.

### Do my NetworkPolicies really hold? Ask the packets

A policy is a promise of the network plugin. A capture shows whether it was kept:

```bash
kubectl debug -n shop db-0 --image=nicolaka/netshoot --profile=netadmin -- tcpdump -i any -s 0 -U -w - > db.pcap
kubectl get pods,services,nodes,namespaces,networkpolicies -A -o yaml > export.yaml
kube-noob posture packets db.pcap -f export.yaml
```

```text
CRITICAL a connection that the NetworkPolicies deny was made  [f95a8d675c]
         pod shop/web-1 -> pod shop/db-0:6379
         Denied: shop/pod/web-1 -> shop/pod/db-0 on TCP 6379 is blocked by the ingress policies of shop/pod/db-0.
         Do: find out whether the network plugin enforces NetworkPolicies on that node, and whether the policy was changed since
```

- It also names passwords and tokens in clear (never what they are), credentials that the cloud's metadata service gave
  out, databases without TLS, old TLS, certificates outside their time, scans and miners.
- It lists what left for the internet, with the names it went by, how much, and how regularly. A regular rhythm is a
  number here and no accusation: health checks have one too.
- "Not determined" names what was cut, lost or not whole. TLS 1.3 certificates, meshes and encrypted DNS are said where
  they were met. Nothing is decrypted.

### Is there code in my pods that no image brought?

Whoever puts code into a program that already runs starts nothing, so no tool for programs hears of it:

```bash
kube-noob posture threads --script > node-threads.sh          # read it, then run it as root on a node
kube-noob posture threads node-a.txt node-b.txt -f pods.yaml
```

```text
HIGH     code in memory is not what the file says  [546468ebf0]
         shop/web/c: shop/web-1/c
         4 KiB of /usr/lib/x86_64-linux-gnu/libc.so.6 were changed in process 17528 after it was loaded
         1 of its 3 copies has this and the others do not
```

- The copies of a workload are held against each other. What one has and the others have not comes first. What all have is
  usually a tracer that is on every node, and is only listed.
- Java, Node and .NET make code while they run. That is listed as explained and *not looked into*. When a thread calls the
  kernel from such memory it is told, in them too: their own code goes through a library for that.
- It also finds programs without a file, programs that call themselves a part of the kernel, processes that another one
  traces, and threads that have rights the rest of the program gave up.

### Which programs start in my containers, where eBPF is not allowed?

```bash
kube-noob posture sensor --manifest --image ghcr.io/kube-noob/kube-noob@sha256:... > sensor.yaml    # nothing is applied
kube-noob posture sensor --out programs.log                   # or by hand, as root on one node
kube-noob posture investigate --events programs.log
```

It is optional and small: it asks the kernel's fanotify which programs are opened to be run in containers, and writes
them as Tetragon's export does, so `lookout`, `investigate`, `rhacs runtime` and `contain --sensor-events` read it. It has
no token and can reach nothing.

- Each start comes with the file's SHA-256 and `writtenAfterStart`: whether that file is from the image or was written
  into the container later. The second kind is what an intruder brings.
- `--refuse shop` makes the kernel refuse the second kind in the namespace `shop`. No list, no learning. Run it without
  first and look for `"writtenAfterStart": true`: that is what would have been refused.
- Read [what gets past it](limits.md#the-sensor-the-packets-and-the-memory-what-gets-past-them) before you rely on it.

### Which of the threats in my model did anybody look at?

```bash
kube-noob posture packets db.pcap -f export.yaml --format json > packets.json
kube-noob posture threads node-a.txt -f pods.yaml --format json > threads.json
kube-noob vuln threat -f k8s/ --evidence packets.json --evidence threads.json
```

```text
0 threats happened, 1 went past a control that is declared, and 2 were seen at work.
Of 14 threats, 4 were not looked at by anything that was given, and 0 were watched and not seen.
```

A threat that was watched and not seen stays as open as before: a quiet source is no control. `posture detections --format
json` can be given too, and then each threat says on how many recordings of such an attack your own rules fire.

### Falco and Tetragon wrote twenty alerts. How many incidents is that?

A sensor tells of processes. It does not know who had them started, so one intruder looks like twenty problems in four
pods. The API server's audit log knows it:

```bash
kube-noob posture incidents --alerts tetragon.log --audit-log audit.log     # or Falco's alerts with json_output
```

```text
  17 alerts, 4 incidents
HIGH it began in build/runner and went on from there: 2 alerts in 2 pods
    2026-12-26T21:32:19Z sensitive-files in build/runner-85c7554bf8-h6jwj: /bin/cat /var/run/secrets/kubernetes.io/serviceaccount/token
    2026-12-26T21:32:19Z system:serviceaccount:build:ci with the token of pod build/runner-85c7554bf8-h6jwj from 172.18.0.1 runs in shop/web-668555ff96-xvxtt: cat /etc/shadow
    2026-12-26T21:32:19Z sensitive-files in shop/web-668555ff96-xvxtt: /bin/cat /etc/shadow
  one incident, because shop/web-668555ff96-xvxtt was entered with pod build/runner-85c7554bf8-h6jwj
LOW shop/nosy does this since it was started: 12 alerts in 2 pods
```

- Each alert is followed to its way in: a command that somebody ran through the API server, somebody who went into the
  container on its node and past the API server, or the container's own program. From there the audit log is followed, as
  `posture left-behind` does, to the tokens that he could read and the pods that he made or went into.
- Nothing is dropped, and nothing is joined because it happened at about the same time. Who else was in the pod then, and
  what else is only likely, is under `maybe`. Where two logins ran the same command there at once, or more processes began
  than there are requests for them, nobody is named as the one.
- What a workload does since it was started is one entry, whatever number of pods and alerts it has. Accept it once: more of
  the same stays accepted, and so does a day on which it does less of it. A new command, another rule, file or image comes up
  again, and so do the same things in a workload that somebody else made and every other visit of a person. The account
  counts for that and not its address, since CI has another one each day: a token that was stolen from the account that makes
  the workload is told with its address, and the same things done with it stay accepted.
- Who made a pod or its workload in the time of the log, or changed what its pods are, is told by name.
- Tetragon says whether a process was put into a running container from outside, and which process came from which. Falco's
  alerts say less of that: one that is no command of a request is told as such, with whoever was in the pod under `maybe`,
  and never as something that a program does since its start. One that the runtime started is accepted for that time only.
- It exits 5 where it would exit 0 when there is no `--audit-log`, when that does not reach the time of the alerts or has
  nobody who went into a pod, and when a sensor lost events.

CI does six things at once on a real cluster with a real Tetragon: a stolen CI token in three pods, an administrator who
looks at a file, somebody else in the same pod at that moment, a noisy program, a hole in a program, and somebody on the
node. The report has to have these six incidents, each with its own pods and alerts, and nothing else. Falco is read as its documentation has it: no version of it from 0.42
to 0.45 starts with its eBPF probe on the kernels that CI has.

### Can it tell me while it happens?

Yes, without anything installed in the cluster. It reads the audit log as the API server writes it:

```bash
kube-noob posture detections --follow --log /var/log/kubernetes/audit.log                         # on the control plane
ssh cp1 sudo tail -n 0 -F /var/log/kubernetes/audit.log | kube-noob posture detections --follow --log -   # from elsewhere
```

```text
2026-12-26T12:00:01Z 23 rules over standard input; they see 21 of the 21 recorded attacks
2026-12-26T12:04:08Z HIGH A command that reads the token of a pod: system:serviceaccount:build:ci get pods/exec shop/web-55bdd496b8-x2m5n from 172.18.0.1
2026-12-26T12:09:08Z MEDIUM Events are deleted: system:serviceaccount:build:ci, 83 more: events shop/cart-565bf7f57f-b62qd.18f4c58b83c38d76, ...
2026-12-26T12:31:40Z SILENT no event for 5 minutes: the log has stopped, or it no longer gets here
```

- A log that stops looks like a quiet cluster, so silence is said, after five minutes or `--silence SECONDS`. So are a reader
  that is behind, a line that is no event, and a rule that cannot judge because the audit policy does not keep the object.
- What one account does again is counted and told every five minutes (`--again SECONDS`), with up to 50 names and the number
  of the others. Beyond 20 accounts and deeds at once, the rest of that rule is told together. Another rule that fires is
  told at once all the same, so noise does not hide it.
- It goes over to the new file when the API server starts one, and reads those that came and went meanwhile. A log that is
  emptied in its place can lose what was written just before, and a file that was deleted before it was read is lost to it.
  Both are said.
- The address is the one that the API server saw. A client can name others before it, and JSON has them under `claimed`.
- A client can choose the number of its request (`Audit-ID`) and send a body that is too deep to be read. Neither hides the
  request: it is told apart by who, what and when, and judged by the rest of the event.
- `--format json` writes one record in each line, for whatever sends your alerts. It keeps nothing itself and sends nothing.
- With several control planes, each API server writes its own log: follow each of them.
- It ends with the log, or with Ctrl-C or SIGTERM after it has read what is written by then, and says what it saw. It exits
  1 when a rule fired; 5 when none did but the log fell silent, was not read whole or not to its end in time, or a rule
  could not run or judge; and 0 otherwise.

It is one process that somebody has to keep running, and whoever has root on the control plane can write what he likes into
the log. CI holds it to a real API server that starts new files while the recorded attacks run: every event is read, every
rule fires as often as it does over the same log at rest, and the cluster is stopped for a while to hear it say so.

### How do I get these rules into Loki or Elasticsearch?

A rule in a file watches nothing. This writes it in the language of the store that holds your audit log:

```bash
kube-noob posture queries --for loki --output-dir alerts               # alerts for the ruler of Loki
kube-noob posture queries --for elasticsearch --output-dir queries     # or opensearch: queries, and a mapping for them
kube-noob posture queries --for elasticsearch --mapping mapping.json   # can they fire on the index you have
```

```text
HIGH A privileged container can never fire on this index: verb is of the type text, which is cut into words, so no value is found whole
MEDIUM a requestURI longer than 256 characters is not in the index (ignore_above), and whoever sends the request chooses how long it is
```

- Without `-r` it writes kube-noob's own 23 rules, which see each of the recorded attacks. With `-r` it writes yours.
- CI puts the recordings, and copies of them with one value changed a little, into a real Loki, Elasticsearch and
  OpenSearch, two versions of each. Every query has to find the events that the rule finds, and no other. Loki's own ruler
  has to fire each alert.
- `mapping.json` is what `GET INDEX/_mapping` answers. Elasticsearch gives a text without a mapping an exact copy of at most
  256 characters. A longer one is left out of it and nothing says so, so an attacker who puts blanks into his command is not
  found by a rule that asks for the address of the request. CI shows this on a real Elasticsearch.
- The mapping that it writes keeps the fields that the rules ask for and leaves the rest of an event in its source. For
  Elasticsearch the object of a request is one field in it: whoever sends a patch can put anything anywhere into it, and an
  index that has a type for each value refuses the whole event, so that no rule sees it. `--mapping` says so of yours.
  OpenSearch has no type that takes everything, so `--mapping` says it of every index there that has fields for objects.
- Some events are refused whatever the mapping, such as a patch with one key twice or a very deep object. Let your shipper
  tell you what the index refuses: it is as good as an alert.
- `--under kubernetes.audit` is for a shipper that puts the event inside a field, and `--selector '{job="audit"}'` for the
  labels that your stream has in Loki. The default is `{log_type="audit"}`, as OpenShift's logging names it.
- What a store cannot be asked in the same meaning is not written, and named with the reason: a search word without a field,
  a network, or a regular expression in Elasticsearch. It exits 5 then. It exits 1 when a
  rule cannot fire, when a value may be too long for the index, and when somebody can send an event that the index refuses.
  It exits 0 when all rules are written and nothing of that is so.
- Splunk is not among them: a query that was never run there would only be a guess.

### Did an account do something it never did before?

A stolen token is let in: its rights are its rights. But most accounts of a cluster do the same few things every day, and a
thief does something else. This keeps what each account did in the past and says what is new:

```bash
kube-noob posture first-seen --past last-week.log --save past.json            # once
kube-noob posture first-seen --past past.json --log today.log --save past.json   # every day
kube-noob posture first-seen --log audit.log --since 2026-12-26T00:00:00Z      # one log, divided at a time
```

```text
HIGH system:serviceaccount:build:ci: 2 things that it never did before (in 16 lines since 2026-12-26T10:02)
    2026-12-26T10:04:41 opens pods/exec in shop (shop/maintenance): runs a command in a container
    2026-12-26T10:04:40 create pods in shop (shop/maintenance): runs a program of its choice
  meant to be so? --accept first=b34cd43d35ba
new as well, and not in the table of what is judged here: reads pods in shop
```

- A deed is a verb, a kind of object and a place. Reading the Secrets of its own namespace is another one than reading
  those of every namespace. An account that did a thing in five namespaces of the past is taken to do it in any. That does
  not hold where the cluster itself or a guard runs, known by names such as `kyverno` or `falco`, nor for grants and
  guards that are in no namespace, such as a ClusterRoleBinding or a webhook. So an installer such as Argo CD gives a
  finding for each new one it makes.
- Only what an attacker has a use for is a finding, by a table in kube-noob. Whatever else is new is named, so look there
  for kinds of your own operators.
- What did not succeed counts a step lower. When it succeeds later that is new again: a guard may be gone. Five different
  things that were refused to an account for the first time are a finding, also over several days. After an error of the
  server (500 and up) a change may be made all the same, so that is no step lower.
- An account that acts as others, as a console does, is told apart for each of them. One more user behind a console that
  acts for twenty is told and no finding, unless it is a strong one such as `system:masters`.
- What weighs too little for a finding, such as one more Secret of a namespace that the account reads, is told once and
  makes no finding. It does not make the account one that does such things everywhere. Of
  long lists the first are printed, and the rest is in `--format json` and told again if it happens again.
- `--save` writes what is known of the past into a small file, with the new log in it. Open findings are kept there and
  told every time until you accept them. The file holds names of accounts, namespaces and objects, and no value.
- What the past holds is taken for usual. Somebody who was there before it ends is not found, so take a stretch that you
  trust, of a week or more: with less, what is done once a week looks new.
- A thief who does only what the account does every day does nothing new. `posture tokens` goes by where a token is used.
- Kubernetes' own controllers and nodes are taken to do what they are there for. Whoever has the login of one can hide in
  that.

It exits 0 when it has no finding, 1 when it has one, and 5 when part of the log could not be judged. That is said for this
log only, and not again with the next one. With 0, still read what it names as new. CI records 21 attacks on real clusters (Kubernetes 1.33 and 1.37) and holds this to finding the attacker in each. The past is
a minute of ordinary work there, so how much it says on a cluster of yours in a month is not measured.

### Which rights can I take away without breaking anything?

Every scanner says that an account has too many rights, and nobody takes them away, because nobody can say what breaks.
The API server's audit log has every request that the account made. This holds it against what the account may do, and
writes the smaller role that still does the work:

```bash
kubectl get pods,replicasets,deployments,daemonsets,statefulsets,jobs,cronjobs,serviceaccounts,roles,clusterroles,\
rolebindings,clusterrolebindings -A -o yaml > export.yaml
kube-noob posture rights -f export.yaml --audit-log audit.log --every-api-server --output-dir smaller
```

```text
HIGH shop/reporter holds a wildcard and used 3 rights
    What it did not use lets it do anything in the whole cluster
not determined:
  - shop/billing holds 24 rights and used 2 rights, but whether it needs more is not known:
    CronJob/shop/month-end: no run of it is in the log
```

The folder has three files: `1-new-rights.yaml` with the new roles, `2-take-away.sh`, which ends the old bindings once
the new ones are there and leaves alone what was changed since the export, and `3-way-back.yaml`, which gives the old
rights again. Nothing is changed until you run them. Then watch the log for refusals of the account.

- Some rights are used and no request shows it, and a role made from a log alone breaks there. `use` of a
  SecurityContextConstraints, `bind`, `escalate`, an owner's `finalizers` and parts that no client asks for, such as
  `imagestreams/layers`, stay if the account holds them. `create` is added where an apply made something new, and beside
  `get` for a command in a pod. The metrics of a kubelet are kept unless the log shows whom the kubelets asked about.
- Many audit policies leave out Events and Leases. A kind for which nobody's request is in the log is taken for left
  out, and rights on it are kept. Without its Lease a controller cannot become the leader.
- An account that writes roles or bindings has to hold everything that it gives, so nothing is proposed for it.
- The answer for an account is "not determined", and nothing is written, when the log is shorter than `--days` (7), when
  a workload of it did not start in that time with an hour after it or a CronJob did not run, when a role is not in the
  files, when it asked about its own rights and the log does not hold which, or when it did something that the files do
  not allow.
- A right that is kept although no request shows its use is named in the report. A dangerous one, such as `escalate` or
  `nodes/proxy`, is a question that you have to answer: it stands first in the finding, or makes the answer "not
  determined" where nothing else is to be taken away.
- What an account holds in every namespace and used in some alone is named, and is a finding when it is dangerous.
  `--narrow` writes it for those namespaces. That breaks a program that works in each new one.
- Rights that everybody in a namespace or in the cluster has by a group are findings of their own when they are
  dangerous: no log says who needs them.
- Accounts in `kube-*`, `openshift-*` and other namespaces of the platform are only counted. Name one with `--for`.
- A binding that Helm, an operator, Argo CD or Flux wrote is named with its writer, who would put it back.

It exits 0 when nothing is to be taken away, 1 when an account does not use what it holds or everybody has a dangerous
right, and 5 when that could not be told. CI applies the roles on a real cluster (Kubernetes 1.33 and 1.37), also for
CoreDNS, the network and the storage of the cluster, takes the old rights away, restarts everything and lets it work
again: no request may be refused, and what was taken away has to be.

### What did the intruder leave behind?

The stolen token is revoked, the pod is deleted, and he comes back: through an account that he made, a token that he made
for it, or a CronJob that this one started. The audit log has every step. This follows him from login to login:

```bash
kubectl get namespaces,serviceaccounts,secrets,configmaps,services,pods,replicasets,deployments,daemonsets,\
statefulsets,cronjobs,jobs,roles,clusterroles,rolebindings,clusterrolebindings,networkpolicies,\
certificatesigningrequests,validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -A -o yaml > today.yaml   # keep it safe: it holds Secrets
kube-noob posture left-behind --who system:serviceaccount:build:ci@203.0.113.7 --since 2026-12-26T10:00:00Z \
  --audit-log audit.log -f today.yaml --taken "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

```text
how he got from login to login:
  system:serviceaccount:build:ci from 203.0.113.7, 9 requests
  token JTI=…: system:serviceaccount:build:ci had a token made for account kube-system/helper, …, 6 requests
HIGH cronjobs.batch kube-system/cleanup is still there: made by token JTI=…
    take it away: kubectl delete cronjobs.batch cleanup -n kube-system
HIGH certificate X509SHA256=… for backup lasts until 2027-12-26T10:01:16Z
MEDIUM pods shop/web-0 still runs, and he was inside
not determined:
  - he read these Secrets or gave them to a pod of his, and whether what is in them was changed since is not known: …
```

- `--who` is an account, an account from one address, or one token by its number, as `posture tokens` prints it. Give
  the address where the account also has honest work: its requests from elsewhere are then counted and not taken for
  his.
- From there on he is also whoever uses a token that he had made, an account that he made, a certificate that he asked
  for, a token from a Secret that he read, or a pod that he started. What they do is followed again.
- Some of these have other users: a pod that he only ran a command in, a certificate that he only approved or that the
  log shows by its name alone. What comes from there is told as "maybe", a step lower and without a command.
- An object that somebody else makes again under the same name is another one: neither it nor its pods are his.
- An object is gone when it is not in an export that is newer than what he did and holds others of its kind. An export
  of one namespace says nothing about another, so take one with `-A` and without a selector. A pod, Job or ReplicaSet
  that outlived what he had made is named too.
- What he removed is a finding until somebody put it back. Pods and Jobs are only listed: a controller makes them anew.
- Whether the login that he came with still works is a question of its own, asked until you accept it or the account is
  made again.
- What nobody can follow from an audit log is named one by one: what is in the pods that he was in, rights that he gave
  to somebody else (ask again with `--who`), a role that others have, an object for which a controller or a webhook
  acts, a node that a pod of his took, a port that he opened, hours that the log leaves out. Each has a key for
  `--accept` once you looked into it. A new deed of the same kind has another key.
- The log of every API server has to be in it, and at level `Request` at least for pods and workloads: with `Metadata`
  alone it says that it cannot tell which Secrets or node they got.
- The log is read again for each step, so give a file. No value of a Secret is printed.

It exits 0 when nothing of his is left, 1 when something is, and 5 when it could not be told. CI sends an intruder through a
real cluster (Kubernetes 1.33 and 1.37), compares all objects before and after, and holds this to naming exactly his.

### Which attack paths does no guard of my cluster stop?

`posture scan` lists the ways from outside to a node or to rights in the API. The cluster also has guards: Pod Security,
admission policies, Kyverno. Ask what they do with the next step on each way:

```bash
kubectl get namespaces,nodes,pods,deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,services,ingresses,\
serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,validatingadmissionpolicies,\
validatingadmissionpolicybindings,validatingwebhookconfigurations,mutatingwebhookconfigurations \
  -A -o yaml > export.yaml   # and clusterpolicies and policies, where Kyverno runs
kube-noob posture unguarded -f export.yaml
```

```text
MEDIUM Deployment/shop/ci, reached by internet (public load balancer): no guard stops 1 of 2 ways on (1 refused)
  OPEN: create or change workloads (run as any ServiceAccount of the namespace) in build
    a pod with full privileges in an init container is let in
  refused: create or change workloads (run as any ServiceAccount of the namespace) in shop
    all 51 pods that were tried refused by Pod Security (enforce baseline)
```

- It writes the requests that somebody there would make, as far as the account's roles allow: pods that take their node in
  some fifty ways, alone and through each controller, an ordinary pod that runs as an account that takes the cluster or
  gets past a guard, a binding to cluster-admin and to the strongest other roles in the files, a command in a pod with a
  terminal and without one, a token, a volume of the node, a webhook, a guard that is taken away. A guard has to refuse
  all of a kind.
- A refusal that goes by labels, names or images goes by what the attacker writes himself, so it is not determined.
- `ONLY REPORTED` names the guard that sees it and lets it in. `kube-noob policy ready` says what stops when it refuses.
- `RUNS ON` is a workload that a guard would refuse today and that runs from before it.
- No guard is asked when a Secret is read or somebody acts as somebody else. Only taking the right away helps there.
- Webhooks other than Kyverno's, Gatekeeper's rules and OpenShift's security context constraints are not run: what they
  would say is not determined.

It exits 0 when each way is refused or there is none, 1 when one is open or only reported, and 5 when something is not
known. CI sends every request it judges to real API servers (Kubernetes 1.33 and 1.37), as the account that would make
it, and holds the answers together.

### What does this node's kubelet really run with?

The benchmark read `/var/lib/kubelet/config.yaml` and was happy. A flag in a systemd file sets the read-only port, a
drop-in file turns seccomp off again, and a third one ends in `.yaml` and was never read. The kubelet adds its settings
up from its file, the `.conf` files of a drop-in directory and its flags, and the last one wins.

Copy them from the node and ask:

```bash
kubectl debug node/worker-1 -it --image=busybox -- chroot /host sh   # or ssh
cat /proc/$(pidof kubelet)/cmdline > /tmp/cmdline                     # as it is; and the files that --config and --config-dir name
kubectl get --raw /api/v1/nodes/worker-1/proxy/configz > configz.json

kube-noob posture kubelet --cmdline cmdline --kubelet-config config.yaml --drop-ins kubelet.conf.d/ --configz configz.json
```

```text
MEDIUM config.yaml sets readOnlyPort to 0, and that does not count
  --read-only-port comes after it: the kubelet takes 10255, which is weaker.
MEDIUM the kubelet does not read 10-pids.yaml
```

- It lists each setting with its value and the source it comes from, and what each later source undoes.
- A kubelet that is started without `--config` takes the defaults of the command line, and those let anybody run commands
  in its pods. Drop-in files do not change that unless they set it.
- With `--configz` it compares that with what runs. The kubelet reads its files when it starts, so a change that nobody
  started it for is in the file and nowhere else. Without `--configz` the answer is not determined. Reading it takes the
  `nodes/proxy` permission, which also allows running commands in every pod of the node.
- `--declared` takes what was meant for the node: the MachineConfig that its annotation
  `machineconfiguration.openshift.io/currentConfig` names, kubeadm's ConfigMap `kubelet-config`, or a
  `KubeletConfiguration` from your repository.

It exits 0 when nothing was found, 1 for a finding and 5 when a source is missing or cannot be read. CI gives a real
kubelet different files, drop-in files and flags, and holds the answer to what the kubelet then says it uses.

### What does the machine under the pods leave open?

Somebody measured that the database runs faster with `mitigations=off`, and it went into the MachineConfig of every worker.
Since then a program in any pod can read the memory of the others. On another cluster one pod with a leak took the whole
node down, because nothing was set aside for the node itself. No manifest shows either.

```bash
cat /proc/cmdline > cmdline                                                    # on the node
grep -H . /sys/devices/system/cpu/vulnerabilities/* > holes.txt                # on the node
cat /sys/kernel/security/lsm > lsm                                             # on the node
kubectl get --raw /api/v1/nodes/NODE/proxy/configz > configz.json
kube-noob posture host --kernel-cmdline cmdline --vulnerabilities holes.txt --security-modules lsm --configz configz.json

oc get machineconfigs -o yaml > mc.yaml && kube-noob posture host -f mc.yaml   # before a node has it
```

```text
HIGH mitigations=off switches off protection against holes of the processor
  The kernel says it is open to: mds, meltdown, spectre_v2. ...
MEDIUM no memory is set aside for the node itself
MEDIUM one pod can take every process number of the node
```

- **The kernel's command line:** switches for holes of the processor, SELinux, AppArmor, auditing, address randomization,
  write protection of the kernel, SMEP and SMAP. Other arguments are never printed.
- **Whether a switch matters here:** the kernel says of each hole whether it is open. A switch for a hole this processor
  does not have is told and is no finding. A hole that is open although no argument explains it, mostly for want of newer
  microcode, is one low finding. Virtual machines of cloud providers often have one: accept it if it is theirs to mend.
  Without that file the answer is not determined.
- **Whether SELinux or AppArmor is left:** `selinux=0` is nothing to a node that runs AppArmor, and `apparmor=1` starts
  nothing. The list of modules that run settles it. On a node with SELinux add `--selinux-enforce` with a copy of
  `/sys/fs/selinux/enforce`, which says whether it only writes down what it would refuse.
- **A node its pods can starve:** no memory in `systemReserved` or `kubeReserved`, no `podPidsLimit` and no `pid` set
  aside, a limit on all pods that is not enforced, and an `evictionHard` that names some signals and so switches the
  others off. A cluster as kubeadm makes it has the first two. Whether an amount is enough is not judged.
- Without `configz`, give the kubelet's own files with `--cmdline`, `--kubelet-config` and `--drop-ins`, as for
  `posture kubelet`.

It exits 0 when nothing was found, 1 for a finding and 5 when something was not settled. CI boots a kernel with other
arguments and holds the answers to what it then says of itself, and holds those about a kubelet to the limits of the
cgroup that all pods are in.

### What does this node's container runtime let through?

The manifests are clean and the policies hold. On the node, somebody opened containerd on a TCP port for a debugging
session, told it not to check the registry's certificate, and gave every container a device. No manifest shows any of it.

```bash
containerd config dump > containerd.toml && crictl info > info.json     # on the node
kube-noob posture runtime --containerd containerd.toml --crictl-info info.json --hosts certs.d/

crio status config > crio.toml                                          # the same for CRI-O
kube-noob posture runtime --crio crio.toml --registries registries.conf --signature-policy policy.json -f pods.yaml
```

```text
CRITICAL containerd takes commands at 0.0.0.0:2375 from anybody who reaches it
HIGH images of registry.example.com:5000 are taken from whoever answers
MEDIUM quay.io/acme/shop:1.4 runs without anybody having signed it
```

- **Who may give it commands:** a TCP address where it answers without asking for a client certificate, and a socket that
  belongs to another user or group. Whoever can start containers is root on the node.
- **What every container gets:** devices, capabilities and cgroups to write to. The parts of the runtime that change
  containers before they start, such as NRI plugins and hooks, are named, and one that lies where others than root may
  write is a finding.
- **Where images come from:** a registry whose certificate is not checked or that is reached by plain HTTP, and a
  `hosts.toml` that containerd cannot use and passes over with no more than a line in its log. Give `--hosts` once for
  each directory that `config_path` names.
- **Which images nobody signed:** CRI-O reads `policy.json`, where the closest entry decides alone. Give your images with
  `--image` or `-f`. For an image without a registry in its name, `--registries` says where it is looked for. The
  packages of CRI-O point it at `/etc/crio/policy.json`: a copy under another name stays open until you accept that it is
  one. containerd has no such file.
- `containerd config dump` shows its files, and the running one may have been started before they were changed.
  `crictl info` shows that one, and without it the answer is not determined. It leaves out the running one's TCP address
  and who owns its socket, and from containerd 2.0 on its registries and whether it answers at that address.
- Give `registries.conf` first and then the files of `registries.conf.d` in the order of their names: a later one counts
  over an earlier.

It exits 0 when nothing was found, 1 for a finding and 5 when something was not settled. CI changes the settings of a real
containerd and a real CRI-O and holds the answers to them, asks containerd 1.6 to 2.x at its TCP address, and holds each
rule about signatures to what `skopeo` does.

### Does what should keep these pods apart really do it?

The payment pods have nodes of their own, untrusted code runs in a sandbox, and nothing runs beside the control plane.
Each of these rests on a label, a class or a taint, and each can be there and do nothing.

```bash
kubectl get nodes,pods,deployments,daemonsets,statefulsets,services,runtimeclasses -A -o yaml > export.yaml
containerd config dump > containerd.toml                               # on a node, to know what a handler starts
kube-noob posture placement -f export.yaml --containerd containerd.toml
```

```text
HIGH the RuntimeClass gvisor is no sandbox: it starts runc
MEDIUM another node can have Deployment/pay/api sent to it
MEDIUM default/miner is started from a file on worker-2, and not on the other nodes of its kind
```

- **Beside the control plane:** which workloads tolerate its taint or name such a node, and whether they run there now.
  Those of the system's own namespaces are counted in a note.
- **Nodes of their own:** the API server lets a node set most labels on itself. Whoever holds one node sets the label the
  payment pods look for and gets the next one, with its Secrets. A label under `node-restriction.kubernetes.io/` is not
  the node's to set. Workloads that choose hardware by a label are a note.
- **Sandboxes:** the handler of a RuntimeClass is a name in the runtime's configuration, and may start plain `runc`. It
  also says when a handler is missing on a node that may get the pod (nodes name their handlers from Kubernetes 1.31 on).
- **Pods from a file on a node:** the kubelet starts them without asking the API server, so no policy sees them. One that
  is on every node of its kind is taken for a part of the set-up.
- **Public addresses:** host ports and NodePorts on nodes that have one. A firewall before them is not in the files.

It exits 0 when nothing was found, 1 for a finding and 5 when something was not settled. CI lets a real node label itself
with its own credentials and take another node's pod, and holds 18 labels to what the API server allows.

### What does this new version of the image bring?

One line changed in the Containerfile. The base image moved as well, a mirror served an older library, and a script fetched
an agent that nobody asked for. The scan of the new image says what holes it has and not that any of this happened.

```bash
skopeo copy docker://registry.example.com/web:1.4 oci:old && skopeo copy docker://registry.example.com/web:1.5 oci:new
kube-noob build diff --before old --after new
kube-noob build diff --before old --after new --base debian/            # and what came with the base image
```

```text
  dpkg packages: 88 -> 89 (1 added, 12 newer, 1 older)
    + libpsl5 0.21.2-1 (added above the base image)
    < libssl3 3.0.15-1~deb12u1 -> 3.0.11-1~deb12u2 (from the base image)
  HIGH 1 file of a package differ, and the package is the same version
  MEDIUM 1 new program on PATH that no package owns
```

- **Packages:** what was added, removed or updated is listed, and one that went back to an older version is a finding.
- **Files somebody wrote over:** the package has the same version in both images and its program or library differs.
- **Programs without a package:** a scanner that looks up packages does not see them, and nobody updates them.
- **Rights, ports and user:** everything `build contents` finds in the new one and not in the old one, a new port, and an
  image that now runs as root.
- **Base or app:** `--base` takes the layout of the base image and says which part brought each change.
- Packages of Python, Node or Java are files here. `build contents --packages` lists what dpkg, apk or rpm installed.

It exits 0 when there is nothing to look at, 1 for a finding and 5 when something was not settled. CI holds the packages it
reads and the order of their versions to dpkg, apk and rpm in real images.

### What does this release bring, when all I have is its SBOM?

A vendor ships version 2.4 with a list of its packages. The release notes say "security fixes". The list says that OpenSSL
went back a version, and that one npm package has the same version as before and another content.

```bash
kube-noob vuln sbom-diff shop-2.3.cdx.json shop-2.4.cdx.json
```

```text
  < deb openssl 3.0.15-1~deb12u1 -> 3.0.13-1~deb12u1
HIGH 1 package with the same version and another content
MEDIUM 1 package went back to an older version
```

- **It reads** CycloneDX and SPDX 2 in JSON. Make both with the same tool, because tools name packages differently: with
  two of them the answer is not determined until you accept that.
- **Several versions beside each other** are common in npm. A copy that left is held to one that came in its own release
  line. Where the lists do not say which became which and the newest may have gone back, the answer is not determined. An
  older copy that came beside a newer one is shown, and not asked about.
- **Another content under one version** shows only for packages whose digest is in both lists. The report says for how
  many that is. `npm sbom` writes one for nearly every package, and image scanners for few.
- **A shorter list is no clean-up.** Where the new one names no package of a kind the old one had, lost most of them (from four
  on), or is declared incomplete, the answer is not determined.
- It does not say whether a version has a hole: scan the new image for that. With both images at hand, `build diff` also
  sees changed files, new programs and new rights.

It exits 0 when nothing was found, 1 for a finding and 5 when something was not settled. CI compares SBOMs that Trivy
writes of real Debian, Python, Alpine and Red Hat images with what the package manager inside each of them lists.

### Does this image have what the pod asks it to run?

The manifest says `curl -f localhost/health`, and somebody moved the image to a base without `curl`. The scan is
cleaner, the image is smaller, and the pod never becomes ready.

```bash
docker save web:1.4 -o web.tar && mkdir web && tar -x -C web -f web.tar
kube-noob build fits --image-layout web --image web:1.4 -f deployment.yaml
```

```text
HIGH its readinessProbe runs curl in a shell, and the image has no such file: it never gets traffic
```

- `--image` is the image's name in the manifests. A container that names it by digest needs none.
- It looks for the command, the exec probes and the `postStart` and `preStop` hooks of every container, init containers
  too, in the container's own PATH and working directory, and asks whether its user may run them.
- A script needs its interpreter, and `#!/bin/bash` in an image with only `sh` is a common one. A program built against
  another libc needs a loader the image does not have. The node says `no such file or directory` about the script or the
  program itself.
- It says when the image's `USER` does not exist, and when the pod asks for `runAsNonRoot` and the user is only a name:
  the kubelet does not start that.
- A program whose file has a capability it needs from its start does not run where that one is dropped. Caddy with
  `cap_net_bind_service=ep` in a pod with `drop: [ALL]` is the usual case, and the node says only `operation not
  permitted`. It names the capability to add. One that containerd gives every container and CRI-O does not, such as
  `NET_RAW`, is not determined. Neither is a program like that which `tini` or a start script is given to start.
- A capability is written without `CAP_`. containerd takes `CAP_IPC_LOCK` for a name it does not know and adds nothing,
  and dropping such a name drops nothing. CRI-O understands it.
- Of a `sh -c` line it looks for the program only when the line is one plain command.
- **Mounts and the image have to go together.** The usual mistakes are a whole ConfigMap mounted at a file, and a
  `subPath` that is no key of it, for which the kubelet makes a directory. Give the ConfigMap with `-f`, and its keys are
  known. One that a controller fills in, such as OpenShift's bundle of certificates, or that is there twice with another
  content, may have more keys than the file shows, and then a missing one is not called missing.
- A volume hides what the image has in that directory, and Kubernetes copies nothing into it, unlike Docker. An
  `emptyDir` over the program is a finding when no other container could have filled it. For another volume over it the
  answer is not determined. What else is hidden is only told.
- **A `VOLUME` in the image can take data away from yours.** With a claim at `/var/lib/postgresql` and an image that has
  `VOLUME /var/lib/postgresql/data`, containerd mounts a directory of its own over `data`. What the database writes is
  then not in the claim and is gone with the container. Mount the claim at the `VOLUME` itself.
- A script from a ConfigMap has the mode 0644 unless `defaultMode` says otherwise, and then nobody may start it.
- The runtime follows the links in the image. With `/data -> /srv/data` a volume at `/data` lies at `/srv/data`, and
  another one at `/srv` is mounted later and hides it.
- Inside the volume of a ConfigMap or Secret the kubelet makes a directory for whatever is mounted there. A whole volume
  can be mounted in it, and one file with `subPath` cannot: add that file to the volume with `projected` instead.
- runc, which containerd uses, and crun, which CRI-O mostly uses, do not agree on everything. A volume inside
  another read-only one, such as a claim, or one at a link into `/proc`, starts with crun only; a directory at a link to
  nothing with runc only.
  Then the answer is not determined, and it says which of them refuses.
- What a Secret holds is not used, only the names of its keys. Where the image was not read whole, the answer is
  not determined.
- A ConfigMap that is taken whole with `envFrom` could set `PATH`. Give it with `-f` and it is looked at; otherwise the
  image's own `PATH` is used and the report says so.

It exits 0 when everything is there, 1 when something is missing and 5 when the files do not settle it. An OpenShift SCC
or an admission webhook can change the user, and this does not see that.

CI starts the same pods on a real node, and what is said not to fit must fail there. It also mounts volumes at random
into random images with runc and crun themselves, and compares.

### What does this seccomp profile let through?

A pod can name a profile of its own, and most start as a copy of Docker's. containerd and CRI-O do not read that file
the same way: in Docker's format a rule can be for a capability, and containerd drops that part. The rule is then for
every container.

```bash
kube-noob posture seccomp -f /var/lib/kubelet/seccomp/profiles/ --runtime containerd
```

```text
HIGH on containerd it lets through 40 call(s) that it is written to refuse: unshare, clone (user namespace), clone3, bpf, perf_event_open, init_module, finit_module, delete_module and 32 more
```

- Without `--runtime` each file is judged for both.
- It compares with what containerd's own default gives a container without extra capabilities, for both runtimes, and
  groups what is more: user namespaces and io_uring are high, the rest is medium. CRI-O's default allows a little more.
- **A comparison can be stepped around.** The filter compares 64 bits of an argument, and for `socket` the kernel takes
  the lower 32. A profile that allows every family "not equal to" or "greater than" 40 lets AF_VSOCK, which is 40,
  through with a higher bit set. Docker 28's profile and containerd's default up to 2.4.1 do that. Name the families the
  program needs instead.
- `SCMP_ACT_TRACE` counts as letting the call through: a process may trace its own child, and then the call runs.
- 32-bit programs have calls of their own, such as `umount`. They count where the file lists that architecture.
  There `socketcall` opens a socket of any family, even when `socket` is allowed for some only, and that is a note.
- A dangerous call is one of the groups it knows. Another call that the default refuses is a note, and so is a name that
  is no system call: `unsahre` refuses nothing.
- In a directory every file is read, whatever its name, because a pod can name any of them.
- `--accept` keeps a finding that is meant to be so, until the calls behind it change. It holds for the file by
  the path you gave. What is not determined is accepted for the file as it is, and any change to it asks again. A file that was not read, such
  as one over 8 MiB, cannot be accepted.

It exits 0 when it finds nothing, 1 for a finding and 5 when the file does not settle it: no JSON, a field written
twice, a rule that hands the decision to a program on the node, or conditions that meet in a way whose result was not
seen to hold. It does not say which pod uses a profile, or whether the file is on the node.

CI puts Docker's profile and others on a real containerd node, asks the kernel for these calls from a pod, and compares
the answers. How CRI-O reads a file is taken from its code and was not run on a node.

### Which policy exemptions let through more than anybody meant?

An exemption is approved once and then read by nobody. This reads the ones in your files, so a pull request can be
stopped before a wide one is merged:

```bash
kube-noob policy exemptions -f policies/
```

It reads Kyverno's PolicyException (the CEL one and the legacy one), and Gatekeeper's Config, constraints and
`admission.gatekeeper.sh/ignore` label. For each it says who is let through, from which policies, since when if the file
holds it, and whether the audit still reports them. Kyverno's advice is "to only allow very narrow exceptions", and its
sample policy refuses one that names no resource; that is what counts as too wide here. It also says when a safeguard is
ignored: `validations` in an exception count only for ValidatingPolicy and NamespacedValidatingPolicy.

It exits 0 when none of those it read is too wide, 1 for at least one and 5 when one was not settled. CEL is not run:
only an exact name, prefix or namespace is read, and an exception that turns on anything else is not determined. A whole
namespace counts as wide unless the platform runs in it: kube-system, kube-public, kube-node-lease and gatekeeper-system
are known, and you name the others, such as `--platform-namespace cert-manager` or `--platform-namespace 'openshift-*'`.
`--accept` takes one that is wide on purpose, exactly as the report names it.

Other ways to leave something out are not read: `exclude` in a Kyverno policy, Kyverno's ConfigMap, a webhook's selectors
and RHACS exclusions. CI compares what it says about Kyverno exceptions with a real Kyverno; what it says about
Gatekeeper rests on Gatekeeper's documentation.

### Move off legacy Kyverno policies before 1.20

What becomes of each part of them without Kyverno is on [a page of its own](kyverno.md).

Kyverno 1.19 deprecated ClusterPolicy, Policy, the cleanup policies and the legacy PolicyException, and 1.20 removes
them. `kube-noob policy migrate-check -f policies/` reads your policies and says, rule by rule, what moves to the CEL types and how. A rule is `direct` when a
`validationFailureAction: Enforce` becomes `validationActions: [Deny]` or a label pattern becomes a CEL check. It is
`inverted` when a `deny` must be rewritten as the allowed case. It is `manual` for JMESPath, API lookups, anchors or
strategic merge patches, and `blocked` when Kyverno documents no CEL equivalent, such as `sum()` or manifest
validation. Each finding points at the line and the Kyverno documentation section. With `-o migration/` it writes a
draft CEL policy for each rule that maps directly, plus a `kyverno test` skeleton that runs the old rule and the draft
on the same good and bad resources; run `kyverno test migration/` and keep a draft only when both pass. In CI,
`--fail-on blocked` stops a pipeline that still depends on something CEL cannot do. Nothing is applied: kube-noob
lints, your Kyverno CLI proves.

```bash
kube-noob policy migrate-check -f policies/
kube-noob policy migrate-check -f policies/ -o migration/ --fail-on blocked
```

### Keep your Kyverno validate rules, without Kyverno

Kyverno 1.20 does not run a `ClusterPolicy` any more. Kyverno's own answer is to rewrite each policy as a
ValidatingPolicy and keep Kyverno. If validating is all you used it for, Kubernetes has had the mechanism since 1.30:

```bash
kube-noob policy compile -f policies/ -o admission.yaml
kubectl apply --dry-run=server -f admission.yaml
```

Each validate rule becomes one ValidatingAdmissionPolicy and its binding, named after the policy and the rule. Nothing
is installed and nothing has to stay up: the API server decides them itself. `validate.cel`, `pattern` and `anyPattern`
are compiled, with their anchors, the match and exclude blocks, and the rules Kyverno writes for Deployments, Jobs and
CronJobs out of a rule for pods. So are preconditions, `deny` conditions, `foreach`, and the variables, functions and
operators in them, and `podSecurity` rules with what they exclude. A rule that calls the API server or an image registry
while the request waits, or reads the roles of whoever asks, cannot be an admission policy: it is listed with the
reason, and the exit code is 1 while one is left. Of the 443 validate rules in the files of Kyverno's own policy
library, 385 compile today; many are there more than once, and of the 296 different ones it is 240. An API server of
Kubernetes 1.33 and one of 1.35 take the objects they make.

A rule that reads a ConfigMap can do it two ways:

```bash
kube-noob policy compile -f policies/ -o admission.yaml --config-map allowed-teams.yaml
```

With `--config-map` the data is written into the policy, and you compile again when it changes. Without it the policy
reads the ConfigMap in the cluster as its parameter. While the API server finds none, it then refuses every request for
the kinds of that rule, whatever else the rule matches. And if no policy uses a ConfigMap for a moment, the API server
does not begin to read them again before it is started anew
([kubernetes/kubernetes#130887](https://github.com/kubernetes/kubernetes/issues/130887)), so `policy compile` adds a
policy and a binding named `kube-noob-keeps-configmap-parameters` that decide nothing. Leave them in place.

A `podSecurity` rule holds pods to the Pod Security Standards. Kubernetes does that itself with a label on the namespace
(`pod-security.kubernetes.io/enforce`), and where your rule excludes nothing the label is less to keep. The label cannot
leave out one control or one image, and the compiled rule can. It follows Kyverno, which is not the published standards
in every point:

- Every control counts in every version. At `version: v1.19` a pod still has to drop all capabilities, which the
  standards ask from 1.22 on.
- `level: privileged`, or no level, holds a pod to everything `restricted` asks.
- An exclude of `Seccomp` or `Running as Non-root` without images also lets one container through that does not set the
  field, whatever its image. `policy compile` prints a note where your rule does this.
- Two excludes that both name one host port, sysctl or hostPath take out that one and another beside it. Put the values
  in one exclude.
- For AppArmor the `restrictedField` `metadata.annotations`, as Kyverno's own list has it, leaves nothing out. An
  exclude that leaves nothing out is named in a note.

The claim is that a compiled rule decides as Kyverno 1.19 did, so that is what was measured.

- The library's rules on their own test objects, against Kyverno's command line: 11,474 pairs, 11,471 the
  same, and 3 that files cannot answer.
- Made-up patterns on made-up objects, against the same: 32,580 pairs, and none that Kyverno fails is let through.
  In 272 the compiled rule refuses where Kyverno does not.
- Made-up conditions, loops, contexts and functions, on objects made, updated and deleted: 37,550 pairs, none let
  through. In 1,710 the compiled rule refuses where Kyverno does not. These rules are made to be awkward; of the
  library's own pairs it is none.
- Made-up `podSecurity` rules, with every level and version Kyverno takes, on pods and what makes pods, made, updated
  and deleted: 49,227 pairs, none let through. In 19 the compiled rule refuses where Kyverno does not, each time for a
  list with a null in it, which no API server stores.
- The compiled policies on a Kubernetes 1.35 API server against `policy admit` from files: 9,143 pairs of the library
  and 1,000 of made-up rules, the same on each once the object is the one the server stored. Of `podSecurity` rules it
  is 1,858 pairs there and 2,324 on a server that behaves as 1.33, the same on each.

Where the compiled rule refuses and Kyverno does not, the value is one Kyverno reads in a way CEL cannot follow, or one
it answers by chance: a number with a fraction, or one past what a float holds exactly, held to a pattern that is a text
such as `1*`; a text with the words `conditional anchor mismatch` in it, which make Kyverno skip a rule the object
fails; the first key of a map, whose order Go leaves open; and a list or a map with `{{ }}` inside, where Kyverno goes
on to look up what the sender of the object wrote. The expression fails on purpose there and the message says why.

These are the numbers of one run. The workflow `kyverno-native` makes the comparison again on every change, with new
made-up rounds each time, against the command line and against Kyverno's webhook in a cluster (two directories of the
library and thirty rounds there), and it fails if one object is let through. A review by someone who had not written
the compiler found four, and the workflow then found two more on its first run with wider rounds. They are fixed and
are tests.

One of them is worth knowing whatever you use. A key of a pattern whose value is null, such as `X(cpu): null`, is
left out by `kubectl apply` and sent by `kubectl create`. Four rules of Kyverno's own library are written that way,
and applied to a cluster they are stored as rules that check nothing. The compiled rule holds an object to the pattern
read both ways, and says so; write `X(cpu): "null"` and it is the same rule either way.

A policy's YAML is read with the types Kyverno and kubectl give it, which are not the ones most readers give: `1e3` is
a number there, `Y` is true, and `1:30` is a text.

Things a policy does not say, and Kyverno did anyway:

- Kyverno's default installation is never asked about the namespaces `kyverno`, `kube-system`, `kube-public` and
  `kube-node-lease`, nor, in any namespace, about Events, Nodes, ReplicaSets, bindings, API services and the access
  and token reviews. The compiled policies are. `--exclude-namespace kyverno-defaults` leaves out the same namespaces
  and kinds. Without it a policy for every kind refuses the events a cluster writes about itself.
- It also leaves out whatever a node asks for. The compiled policies do not.
- `--action enforce` or `--action audit` sets every rule one way. Under audit the API server records a failure in its
  audit log and lets the request through. It writes no PolicyReport.

Exceptions come along when you hand them over:

```bash
kube-noob policy compile -f policies/ -o admission.yaml --exception exceptions.yaml
kube-noob policy admit -p policies/ -f k8s/ --exception exceptions.yaml
```

Each PolicyException is written into the policies of the rules it names, with its match block and its conditions. One
that lies among the policy files is named and not used, because it takes a guard away. If one cannot be followed, its
rule is not compiled and the reason is given. A file whose shape Kyverno's own schema does not take, such as
`names: "a*"` where a list is wanted, is a usage error. kube-noob also says what an exception does not reach: a rule
name that matches nothing, and the `autogen-` rules Kyverno writes for Deployments and CronJobs, which an exception has
to name too. `operations` in an exception have no effect, as in Kyverno. A wildcard in a `selector` is held to the
label as it is; Kyverno matches nothing where that label has a value Kubernetes does not take (`a: "a:b"`), and no API
server stores such an object. On 44,700 pairs of a made-up rule with an
exception and an object, none that Kyverno fails is let through. `policy mutate` takes `--exception` as well.

Your tests still run. Kyverno's command line from 1.20 on refuses a legacy policy, and with it every
`kyverno-test.yaml` written for one:

```bash
kube-noob policy test -f policies/
```

Each expected result is `ok`, `differs`, or `not determined` with the reason, and the exit code is 0, 1 or 5. A test
names its policies and resources by path. They are read only inside the directory you gave with `-f` (for one test
file, the directory above the one it is in), and `--root` names another. A test that names a file outside it, or
that has no expected result in it, is `not determined`. As in Kyverno, the mutate rules of the test come first and the
validate rules see what they leave. In one thing the answer is another on purpose: where no rule looks at the object a
result names, `kyverno test` passes whatever is expected, and kube-noob takes that for `skip`.

### What do your Kyverno policies say of everything that is there?

An admission policy decides about what comes in. What was there before, and the lookups an admission policy cannot
make, are the other half of what Kyverno did:

```bash
kube-noob policy scan -p policies/ -f k8s/ --complete --report reports.yaml
kube-noob --cluster-enabled policy scan -p policies/
```

Each validate rule is asked about each object it is for, as Kyverno's reports controller asks: as if the object were
made now, by nobody. The answer is Kyverno's word for it: pass, fail, warn (a policy with
`policies.kyverno.io/scored: "false"`), error or skip. Such a question holds the object, its namespace and the
operation `CREATE`, and nothing else of a request: `request.name` or `request.oldObject` is unknown there, as it is to
Kyverno's own scan. An object whose file names no namespace is taken as one of `default`.

A rule with an `apiCall` in its `context` is answered by the objects given, so "no two Ingresses with one host" is
decided in CI:

- An object that is looked up by name is read where it is among the files. One that is not may be in the cluster, and
  the rule is then not determined.
- A list is every object of its kind that there is. Files say that only with `--complete`: with it, what is not among
  them does not exist. A cluster says it by itself.
- A policy with `background: false` is asked only when an object is made, and then the object is in no list yet.
  Kyverno's own reports leave such a policy out; here it is asked in that way.
- What the API server fills in is not in a file. A rule that reads the whole of an object it looked up, or a field the
  server sets, is not determined. A file written by `kubectl get -o yaml` holds those fields (it has a `uid` and a
  `resourceVersion`) and is read as what the cluster has, except for a Secret and for `metadata.managedFields`.
- A call the API server would refuse is an error of the rule and no empty list: a version it does not serve, or a
  label selector with a value no label can have. `tier>1` holds a label to a whole number, as the API server does.
- Two objects of one kind and name in the files make a list that is not determined.

Every rule has a row with how many objects it looked at, and one that looked at none is named: a rule for a kind that
nobody has reads like a clean report. What was not read is named too, and is never a clean run: a document that is no
Kubernetes object, a policy of a newer kind among the legacy ones, a `verifyImages` rule, and a policy Kyverno itself
does not take, such as one with two rules of one name. `--report` writes one PolicyReport for each object, in the form
Kyverno writes and Policy Reporter reads; `--report-api openreports.io/v1alpha1` writes the newer one. What was not
determined stands there as an `error` with the property `kube-noob.com/result: undetermined`, and what was not read in
a ClusterPolicyReport of its own, `kube-noob-not-read`.
Without `--at` a report has no time in it, so the same input makes the same file, and a rule that asks how long ago
something was (`time_since()`) is not determined.

Exit code 1 means that a rule fails or ends in an error, 5 that none does and something is not determined or was not
read, or that no rule looked at any object.

Measured against Kyverno 1.19.2's command line, asked the way the command asks, none different:

- the library's validate rules on their own test objects: 11,414 pairs, 18 more not determined;
- made-up rules with conditions, loops, contexts and exceptions: 15,643 pairs, 2,237 more not determined;
- made-up rules that read ConfigMaps: 2,537 pairs;
- made-up rules that call the API server, on a Kubernetes 1.35 one, some with addresses and selectors it refuses:
  1,710 pairs, 153 more not determined.

The same rules worked out by the expressions alone, also where an admission policy decided, differ nowhere either.

Not followed, and then not determined: a lookup in an image registry, Kyverno's own cache (`globalReference`), a call
that posts, the roles of whoever asks, and an address that names no kind of Kubernetes' own and of none of the
CustomResourceDefinitions given.

### Keep what Kyverno generated, without Kyverno

A generate rule has Kyverno create a resource whenever a trigger appears: a default-deny NetworkPolicy and a quota for
every new namespace, a copy of a ConfigMap. Kyverno 1.20 does not run the `ClusterPolicy` that says so. kube-noob has
no controller and writes nothing to a cluster, so it gives you the resources themselves, as files for Git:

```bash
kube-noob policy materialize -p policies/ -f k8s/ -o generated/
```

For each object in `k8s/` that a generate rule matches, `generated/<namespace>/<kind>-<name>.yaml` is the resource
Kyverno 1.19 would have created for it: `data`, `clone`, `cloneList` and `foreach`, with `{{ }}` variables,
preconditions, match and exclude worked out. Nothing is applied, and a file that is there already is not overwritten.
Kyverno's own labels (`app.kubernetes.io/managed-by: kyverno`, `generate.kyverno.io/*`) are left out, because a
Kyverno that still runs would take such a resource for its own and delete it with the policy; `--kyverno-labels`
writes them.

`synchronize: true` meant that Kyverno put a generated resource back when somebody changed or deleted it, and when
that stopped working nobody was told. The check is what replaces it:

```bash
kube-noob policy materialize -p policies/ -f k8s/ --check
kube-noob --cluster-enabled policy materialize -p policies/ --check
```

Each generated resource is looked for among the same manifests or in the cluster (read-only), and is one of:

- `present`: it was compared, every field the rule sets is there with that value, and nothing is there beside. What
  the API server adds to a resource of that kind is not counted, and two writings of one quantity or duration
  (`1000m` and `1`, `1h` and `60m`) are the same, as they are to Kyverno's synchronize;
- `missing`;
- `drifted`: a field the rule sets is not there with that value;
- present `with additions`: something is there that the rule does not say, such as an `ingress` rule on a
  default-deny, or labels in a selector the rule leaves empty. Kyverno would have put the rule's resource back;
- not determined: it is there and was not compared. That is a Secret always, and in a cluster a ConfigMap, because
  kube-noob's read of a cluster does not show what a ConfigMap holds.

Exit 1 when one is missing, drifted or has additions, or when Kyverno itself would have an error on a trigger; 5 when
none is and something could not be determined; 0 otherwise. A drift under a rule without `synchronize` is said and
does not fail, because Kyverno would have left it too. The list of what the API server adds covers the workload
kinds, Service, Namespace, NetworkPolicy and RoleBinding. A default that a mutating webhook or the schema of a custom
resource adds is not known here and shows as an addition.

The files `-o` writes are read by kubectl as Kyverno created them: a text such as `08`, `y` or `1e3` is written in
quotes. Policies and manifests are read the same way, so an unquoted `n` in a file is `false` here as it is there. A
file with the same key twice is a usage error: kubectl takes the last of the two and Kyverno's command line does not
take the policy at all, so the file does not say one thing.

A rule is followed exactly or it is refused for that trigger, with the reason, and a refusal is never taken for
nothing to do. Refused is:

- a context entry that asks an image registry or reads Kyverno's own cache. A `variable` is worked out, and a
  ConfigMap or a call of the API server is answered by the objects given: one that is not among the files may be in
  the cluster, and a list is all there is only with `--complete`, which says that the files hold every object of the
  kinds the rules look up;
- `request.userInfo` and the rest of what a request holds beside the object: a file of what exists does not say who
  made it;
- a rule that runs on DELETE or UPDATE only, which is something that happened;
- what the API server sets and the file does not hold: `metadata.uid`, `creationTimestamp`, a Pod's
  `serviceAccountName` or `dnsPolicy`, a Deployment's `strategy`, and any `status` (the one in a file is not the
  cluster's). A map or a list with such a field inside is not used whole either. The name label of a Namespace
  (`kubernetes.io/metadata.name`) is the exception: the API server always sets it, so it is taken as set;
- in a cluster, a value kube-noob's read masks (`--password=***`, a variable named like a credential), and a map or
  a list with one inside;
- an expression that tells a whole number held as an integer from one held as a float, such as
  `request.object.spec.replicas > `2``: Kyverno's controller and its command line differ there;
- `random()`, `time_now()`, `parse_yaml()`, `semver_compare()`, `x509_decode()`, `sha1()` and `md5()` (kube-noob has
  no hash that a system in FIPS mode refuses), a `$( )` reference, and a rule of a namespaced `Policy`;
- a document among the manifests that is no object: a list, one without a kind or without a name. It is named, and
  the answer is exit 5;
- an object of a custom kind that names no namespace, where the namespace makes a difference: give its
  CustomResourceDefinition with the files, and the namespace with `-n`;
- two triggers that generate the same resource differently, where what Kyverno leaves is a matter of timing, and a
  `foreach` that makes one resource twice differently under `synchronize`;
- a `PolicyException` among the policy files that names the rule: whether Kyverno heeds exceptions is its
  configuration. Give its file with `--exception` and it is followed;
- under `generateExisting`, `request.operation` and a trigger that is itself generated here: Kyverno then goes
  through every trigger there is, whoever made it, and asks with no operation;
- `--kyverno-labels` for a trigger whose file holds no `metadata.uid`, which Kyverno's label carries.

Kyverno's own error on a trigger is exit 1 and not a refusal. That includes a resource the API server would not take,
since Kyverno's create then fails and nothing is generated: a name or a namespace that is none, a rule or policy name
that is no label value (Kyverno puts both on everything it generates), a `kind` in `data` other than the rule's, and
in a cluster a namespace that is gone or being deleted. `kyverno apply` shows none of these, because it creates in a
client that takes everything.

A Secret is never read and never written. Where a rule copies or makes one, `generated/` holds a short note in its
place, and the check says `missing` when no Secret of that name is there and not determined when one is. A copy of a
ConfigMap read from a cluster is not written either, because the read masks its data: give the source as a file to
have the copy written. In a cluster such a copy is held against its source in what is read (labels, annotations), so
it can be `drifted`; it is never `present`.

`generateExisting` and `orphanDownstreamOnPolicyDelete` say when Kyverno generates and what it deletes. Files do
neither, so both are reported as notes on the rule: every trigger there is gets its resource, and a file stays until
you take it out.

Cleanup policies are the other thing Kyverno did on its own. This is the dry run:

```bash
kube-noob policy cleanup -p policies/ -f k8s/ --at 2026-01-01T00:00:00Z
```

For each `CleanupPolicy` and `ClusterCleanupPolicy` it says which objects a run at that time would delete, with match,
exclude and the conditions worked out (`target`, `time_now_utc()`, `time_since()`), and which objects with the label
`cleanup.kyverno.io/ttl` are past their time. It deletes nothing. From files, an age needs the object's
`creationTimestamp` in the file; without `--at` the time is now. The entries of a `context` are answered by the
objects given, with `--complete` as above. An entry that reads the object itself is not followed: Kyverno loads it for
the first object of a run and keeps it for the rest. A `CleanupPolicy` whose file names no namespace
needs `-n`, since it deletes only in the namespace it is applied to. With `--cluster-enabled` the label is read on
the objects the policies name; no list of every kind is made, so the answer says the rest was not read and is exit
5. `--no-ttl` leaves the label out.

What was measured, against Kyverno 1.19.2 itself:

- Kyverno's JMESPath, its functions, its `{{ }}` substitution and its condition operators are worked out by
  `kube_noob.kyverno_vars`. On 130,000 made-up expressions, documents, conditions and elements of a `foreach` (four
  seeds), against a Go build of Kyverno's own packages, 124,552 are answered the same and 5,448 are not followed and
  said so. None differs. 16,252 of them are one element of a `foreach`, put into the context by Kyverno's own code as
  its controller does it: a map or a list keeps the whole numbers of the trigger as integers, a number alone does not.
- 1,500 expressions against the released `kyverno jp query`: 1,473 the same, 26 not followed, one with an answer
  that binary could not print.
- Of the 20 generate rules in Kyverno's policy library, 10 give the same objects as `kyverno apply` on 53 pairs of a
  policy and a trigger, with Kyverno's labels on. One copies a Secret. Nine are not worked out: two use `random()`,
  two are about Rancher's Secrets (`parse_yaml()`, two context entries of one name), two ask for the namespace of a
  Namespace, one runs on DELETE only, one on an exec only, one matches on cluster roles.
- 1,200 made-up rules, contexts among them, each on six made-up triggers, both sides reading the same YAML files: 401
  pairs give the same objects, 3,942 give nothing in both, 1,061 are not determined, none differs. With one or two
  PolicyExceptions beside the rule: 119, 1,732 and 296, none differs. 61 pairs are not compared because Kyverno's
  command line runs a `foreach` whose preconditions it could not work out, and 56 because it creates what an API
  server would refuse.
- A clone: `kyverno test` passes the file kube-noob writes and fails it with one value changed.
- Both cleanup policies of the library: their conditions give the answer of Kyverno's evaluator on 400 made-up
  objects.
- Against a Kubernetes 1.35 API server (`scripts/kyverno_generate_e2e.py`, 23 steps): every file `-o` writes is
  created as it is; read back, all are `present` from files and from the cluster; an added rule, a changed quota, a
  changed label on a copy and a deleted resource are with additions, drifted, drifted and missing; three resources
  the API server refuses are Kyverno's error; a masked argument is not determined and no mask is written.

What was not held to Kyverno, and is followed by reading its source: a `cloneList`, which its command line does not
carry out; the steps of a cleanup run around its conditions; the TTL label, where a value in days or weeks is not
followed at all; and whatever the controller does that its command line does not. Kyverno's `resourceFilters` are
configuration and not policy: `--exclude-namespace kyverno-defaults` leaves out the four namespaces its default
installation does. A policy Kyverno's own admission check would refuse is not always refused here.

### Keep your Kyverno mutate rules, and see what they change before a cluster does

A mutate rule is the harder half of leaving Kyverno: nobody reads a wrong default, the pods just run with it. The
mutate rules of each policy are compiled into one MutatingAdmissionPolicy and its binding, and `policy mutate` applies
them to your manifests from files:

```bash
kube-noob policy compile -f policies/ -o admission.yaml --mutating-api v1beta1
kube-noob policy mutate -p policies/ -f k8s/ --diff
```

`--diff` prints what would change in each object and nothing else; without it the objects are printed as they would
leave. Exit code 1 means a policy refuses an object, 5 that an object could not be determined. A MutatingAdmissionPolicy
is `v1` from Kubernetes 1.36 (the default) and `v1beta1` on 1.35, where the API has to be turned on. 1.34 serves
`v1beta1` too, but does not yet take the list functions these policies need.

Compiled today: `patchStrategicMerge` with `+()`, `()` and `<()`, also on the elements of a list; lists merged by a
key; the rules Kyverno writes for Deployments, Jobs and CronJobs; preconditions; `patchesJson6902` with `add`, `remove`
and `replace`; a variable `{{ }}` in a patch, as a whole value, inside a text or inside another variable; a `context` of
variables, a ConfigMap or the labels of the request's namespace; `images`; and a `foreach` of three shapes. Of the 83
mutate rules in Kyverno's own policy library, 59 compile today, those that put another registry in front of every
image among them.

A `foreach` is compiled where the patches of two elements cannot meet. Kyverno makes each element's patch on the
object the one before it left; a patch worked out from the object as it came gives the same object only when every
element changes a place of its own. Three shapes are sure of that: a `patchesJson6902` whose path goes through
`{{elementIndex}}`; a `patchStrategicMerge` that is one element of one list with
`name: "{{ element.name }}"` or `(name): "{{ element.name }}"`, and beside it whatever is the same for every element; and
one text under a key with the element's name in it, as an annotation for each container. With the plain `name:` the
list and the elements that are not there are made; with `(name):` nothing is. A `remove` at the index itself
needs `order: Descending`. Any other `foreach` is refused when compiling, with the reason. Where a rule asks about what
its own patches change, its entries become one patch if none reads what one before it changes, and else it is refused.

Not compiled, and listed with the reason: `targets` (12 rules of the library), a lookup in an image registry or of the
API server while the request waits (7), and five rules with one construct each. `generate` and `verifyImages` rules are
listed too, since the output is then not all of the policy. A `Policy` has to name its namespace in the file: it holds
in that one and in no other. And a `patchStrategicMerge` for every kind (`kinds: ["*"]`) is refused, because the merge
is another one for each schema: name the kinds.

A rule with `targets` changes objects that are already there. No admission policy of Kubernetes does that, and in a
cluster it takes a controller: `policy compile` says so by name and writes nothing for it. From files, `policy mutate`
reads such a rule for each object given against the other objects given, and prints after the rest which of them it
would change and into what, each with the rule and the object that sets it off. Six of the library's twelve such rules
are followed; the others look something up, or ask who is asking. A target picked by a `selector` is not followed, and
where two targets change one object nothing is said about the order.

The rules of one policy stay one policy, in order, because that is the only order the API server keeps. Two policies
that depend on each other were never in a sure order in Kyverno either.

The claim is that a compiled rule leaves the object Kyverno 1.19 left, so that is what was measured.

- The library's rules on their own test objects and on copies of them with parts changed, against Kyverno's command
  line: 370 pairs, 354 the same object, 16 refused on purpose, none different.
- Made-up policies on made-up objects, against the same, with contexts, variables, `foreach`, `images` and `targets`
  among them: 19,808 pairs, 17,896 the same, 1,912 refused on purpose, none different.
- The compiled policies on a Kubernetes 1.35 API server against `policy mutate` from files: 1,878 pairs, objects made
  and objects changed. One was different, a patch that made an annotation of a map, which is refused since. The server
  takes all 100 objects that the library compiles to.

Refused on purpose means the expression fails and the request is refused, with a message that says why; it never
means the object passes unchanged. It happens where Kyverno itself does something no patch says. Its merge walks every
list that has a merge key, whether the patch names it or not, and keeps one of two elements with one key: after any
`patchStrategicMerge`, two environment variables of one name in a container are one, and so are two host aliases of
one address. A compiled policy does not do that to your pods. It refuses the object instead, and Kyverno would have
changed it.

What this does not do. The API server reads an object of its own kinds back into that kind between two mutations, so
a second rule of a policy does not see an empty map the first one left, and a patch that adds a field the kind does
not have is refused where Kyverno's was dropped in silence. `failurePolicy: Ignore` is compiled as `Fail`. The
compiled policy runs once in a request (`reinvocationPolicy: Never`); Kyverno ran again where another webhook changed
the object after it. `v1` could not be tried on a server: 1.35 serves `v1beta1`. And the files do not know the
defaults the API server fills in before it asks a policy.

`policy test` runs the mutate results of a `kyverno-test.yaml` too: the rule has to change the object, and the policy
has to leave the object the test names under `patchedResources`.

### Verify image signatures without a webhook that calls a registry

A Kyverno `verifyImages` rule has Kyverno's webhook fetch signatures from a registry and ask a transparency log
while the pod waits, and Kyverno 1.20 no longer runs the rule. The same rule can be decided in two steps that need
nothing running in the cluster. Your pipeline saves the evidence when it builds or promotes an image:

```bash
cosign save --dir evidence/ghcr.io/org/app/v1.4.2 ghcr.io/org/app@sha256:<digest>
```

`cosign save` writes an OCI image layout with the image's manifest, its `.sig` and `.att` manifests and the
sigstore bundles attached to it. The directory stands in for the registry: each image is saved under
`<registry>/<repository>/<any name>/`, and a rule's `repository:` (signatures kept elsewhere) is looked up the same
way. Docker Hub is `index.docker.io`, with `library/` for a one-word image, as cosign names it. Then, with no
network:

```bash
kube-noob policy verify-images -p policies/ -f k8s/ --evidence evidence/ --trusted-root trusted_root.json
```

Every image a rule covers is listed with one of four answers. The exit code is 0 when at least one is verified and
the others are verified or skipped, 1 when one is not verified or a rule is not followed, and 5 when something is not
determined or no image was verified at all:

- `verified`: the checks of Kyverno 1.19.2 that this knows were made here and held. They were compared with Kyverno's
  own command line on made-up policies and signatures; `CHANGELOG.md` has the numbers.
- `not verified`, with the reason: no signature, wrong key, wrong identity, wrong issuer, digest differs,
  attestation missing, condition false, not enough attestors, certificate expired, log entry.
- `not determined`: a check could not be made from the files, or the evidence for the image was not saved or could not
  be read. It is never counted as a pass.
- `skipped`: the rule's `skipImageReferences` names it, as it is written and by its digest, or the rule has no attestor
  and says `required: false`. Nothing was verified.

Three things are not determined on purpose. An image named by a tag: which digest the tag points to is known only
to the registry. Give it with `--digests`, a file of lines `IMAGE DIGEST` that your pipeline writes
(`echo "ghcr.io/org/app:v1 $(crane digest ghcr.io/org/app:v1)" >> digests.txt`); the report then says that the tag
was resolved from that file and that a tag can move. A signature with no transparency log entry stored beside it,
where the rule asks for one: Kyverno would ask Rekor. A rule checks the log unless its attestor says
`rekor: {ignoreTlog: true}`, also for a plain public key. And a keyless attestor without roots of its own when no
`--trusted-root` is given: Fulcio's certificates and the keys of the Rekor and CT logs come from that file, a
sigstore `trusted_root.json` (`cosign trusted-root create --fulcio ... --rekor ... --ctfe ... --out
trusted_root.json` writes one for your own services; the public instance publishes its own).

cosign 2 writes signatures as `.sig` manifests, which a rule of `type: Cosign` (the default) reads; cosign 3 writes
sigstore bundles, which a rule of `type: SigstoreBundle` reads. A rule reads one kind and never the other, as in
Kyverno. Images no rule covers are listed as `not covered by any rule`, and a policy of another kind among the policy
files as `policy not read`; neither changes the exit code while another image is verified. A pattern with a typo that
covers nothing is exit 5.

With `-o` the result becomes a policy the API server enforces by itself:

```bash
kube-noob policy verify-images -p policies/ -f k8s/ --evidence evidence/ -o admission.yaml
```

It writes a ValidatingAdmissionPolicy and binding for each entry of each rule, and of each rule Kyverno writes for
Deployments, other pod controllers and CronJobs. For the images the entry covers, with the name read as Kyverno reads
it (`nginx`, `docker.io/nginx`, `nginx:1.25@sha256:...`), the policy admits the digests just verified for that entry,
and the images it skips by `skipImageReferences`, which nothing was verified of. Two rules that would write an object
of one name write none, and the exit code is 1. What it cannot do as Kyverno does is in the rule's notes:

- It refuses a covered image that has no digest, and a skipped one too where the rule has Kyverno write or ask for a
  digest. Kyverno resolves the tag at the registry, and writes the digest in when the rule says `mutateDigest`. An API
  server cannot ask a registry. The report prints the digest of each resolved tag
  (`digest: IMAGE -> IMAGE@sha256:...`) so that the manifests can name it.
- The list is what was verified at one moment (`--now`, by default the time of the run). An image signed since is
  refused until the policy is written again. A signature that would no longer verify stays admitted until then.
- The digests are in the policy's own expression. Past 60,000 characters (`--digest-list` chooses) they go into a
  ConfigMap that the policy reads as its parameter. Whoever may change that ConfigMap decides which images are
  admitted, and without it the policy refuses every object its rule looks at. On the Kubernetes 1.35 API server
  this was tried on, a ConfigMap that was deleted went on being used for more than half a minute: after changing
  it, send one pod that must be refused and one that must be admitted.

What is not followed is listed with its reason and is exit 1: a `context` lookup, a key in a Secret or a KMS,
Notary signatures, a variable `{{ }}` in the rule, preconditions, a timestamp authority, an attestation without
attestors, a kind with a wildcard when writing a policy, a field Kyverno's policies do not have. A rule with
`mutateDigest` and the action Audit is one Kyverno refuses to store; `--action enforce` reads it as enforced, and
`--action audit` changes only what the written policy does. Conditions on an attestation are held to the predicate as
Kyverno holds them. One that asks for the time since a moment (`time_since` up to now), or reads a name that Kyverno
has beside the predicate (`request`, `images`, `image`, the attestation's own name) is not determined. `--exception`
takes PolicyExceptions as `policy compile` does. Image extractors are followed when
verifying and are not written into an admission policy. RFC 3161 timestamps, entries of Rekor's second version, name
and policy constraints on a certificate and keys on other curves than P-256 and P-384 are not determined. An object
without a namespace is taken to be in `default`, as `kubectl apply` would put it there.

What this was held to: Kyverno's command line for signatures, attestations, conditions and matching; cosign 3.0.6 and
3.1.7 and the source of sigstore-go 1.3.0 for sigstore bundles, since Kyverno's command line takes its trusted root
for those from the network. The written policies were tried on a Kubernetes 1.35 API server in their first form and
not again since their expressions changed.

### Would the API server take this? Admission policies in CI

A ValidatingAdmissionPolicy is only ever tried by applying to a cluster that has it. From files:

```bash
kube-noob policy admit -p policies/ -f k8s/
```

`-p` takes ValidatingAdmissionPolicies with their bindings, and legacy Kyverno policies, which are compiled first. Each
object in `-f` is decided as a request to create it: allowed, denied, warned or audited. An object is `undetermined`
where a rule for its kind could not be compiled. The mutate rules of the policies are not asked, and a note says so
where there are any, because Kyverno and the API server ask those first. For a Deployment it also
asks about the pod the Deployment would make, since a policy for pods is shown that pod and never the Deployment. A
Deployment that is taken and whose pods are then refused is the failure this finds.

What only a cluster knows is not guessed. If a policy reads who is asking, the labels of a namespace that is not among
the files, or a parameter object that is not there, the answer for that object is `undetermined` and the exit code is 5.
Put the Namespace or the parameter among the files and it is decided; a parameter written without a namespace is one
of `default`. A rule written for another version of the object's kind is `undetermined` too, because the API server
converts the object before it asks. The object is decided as it is written. The API server fills in defaults first and
writes some values its own way (a memory of `1024Mi` becomes `1Gi`), so a policy that reads such a field may answer
differently there. A regular expression is read as Go reads it; one with a part that is not followed here, such as a
class of Unicode, is `undetermined`.

### What changed since yesterday? The daily drift and policy report

`posture snapshot` records every watched object (workloads, Services, Routes, Ingresses, NetworkPolicies, RBAC,
SCCs, PDBs, HPAs, ConfigMaps, StorageClasses, claims and namespaces) as a hash of its desired state plus a short hash
per field, and today's findings with each object's owner (its `owner` or `team` label, else its namespace's). No
values are kept. `posture diff` compares two snapshots: objects added, removed and changed with the fields that
changed, findings new and fixed, and open findings by namespace, owner, rule and **NIST control**. Scaling, status, server-set
metadata and the ReplicaSets and pods a controller makes are not drift. `posture report` does both in one step and
keeps the newest snapshots and reports (JSON and Markdown) in a folder; `serve` with `posture.reportEnabled` (chart:
`posture.report.enabled`) writes one a day at a random time, and the MCP tool `posture_report` returns the newest
with an `ageSeconds`, since a failed daily run leaves the previous report as the latest one.
Excepted findings (`--exceptions`) are not counted open.

The control grouping answers a platform team's question rather than a rule author's: which controls are standing
open, and in which namespaces. A finding counts once for every control its rule names, so that column does not sum
to the finding total. Beside it, `controlStanding` separates the two things a count cannot: a control whose rules
ran and found nothing (`clean`) from one nothing evaluated (`notEvaluated`). That needs the snapshot to record
which rules ran, so a snapshot taken before that record existed gets the counts and no standing at all, and the
report says why -- a control with no open finding is not a control that passed.

A live snapshot records what it could not read, and the diff uses it. An object that was in yesterday's snapshot
and is missing from today's is only `removed` if today's run could read its kind; if the backend refused that
resource -- RBAC narrowed, a CRD uninstalled -- the object is `undetermined` and its findings are
`undetermined` rather than `fixed`, and the report says so above every count. Losing permission to look is not a
finding being fixed, and a report that conflated the two would call an RBAC regression an improvement.

```bash
kube-noob posture snapshot -f k8s/ -o monday.json
kube-noob posture diff monday.json tuesday.json --markdown drift.md
kube-noob --cluster-enabled posture report --live -n shop --exceptions kube-noob-exceptions.yaml
```

### Accept a risk on purpose: exceptions as code

An exception is a file entry, reviewed by pull request like the manifests: the rule, the objects it covers (a
namespace, or a prefix such as `team-*`, optionally a kind and a name pattern; a cluster-scoped object by kind and
exact name), who owns it, why, and when it expires (at most 400 days ahead). `kube-noob audit --exceptions` hides
exactly the findings an active exception covers and lists them as excepted with the owner and expiry; the same rule on
any other object still fails. An expired entry, or one refused for a missing owner or reason, an unknown rule, a scope
wider than a namespace or an expiry too far out, fails the gate (exit 1) with the reason. Exceptions nothing uses are
reported so they can be deleted. `policy generate --exceptions` turns the active entries into exemptions in their
rule's admission policy, including the ReplicaSets and pods the excepted workload makes.

```bash
kube-noob exceptions check examples/kube-noob-exceptions.yaml
kube-noob audit -f k8s/ --exceptions examples/kube-noob-exceptions.yaml
kube-noob policy generate --mode enforce --exceptions examples/kube-noob-exceptions.yaml -o policies.yaml
```

### What this cluster's audit configuration can and cannot record

Pass the cluster's `APIServer` object (it is in a must-gather, and `oc get apiserver cluster -o yaml` prints it)
and the audit adds a detection-coverage block: which categories of API activity the settings record -- who did
what to which object, what a create or update contained, what a get or list returned, an OAuth token grant,
activity on Event objects -- and which they do not.

Every row is read from the manifests `cluster-kube-apiserver-operator` generates the real policy from
(openshift/library-go), not from the API type's summary comment, and the block names that source so a reader
can check it. The difference matters: the comment says events are never logged, and the rule that dropped them
was removed in OpenShift 4.18 -- and one release later on a hosted control plane, because HyperShift generates
that policy from its own vendored copy, so ROSA HCP records Event activity from 4.19 and not from 4.18. That
row is therefore decided by `--platform` and `--version` together, and reported as undecidable without a
version; telling a reader that a deleted Event left no trace on a cluster whose audit log has it would be the
worst kind of wrong here. Two other rows the comment does not mention: no profile records the body of a Secret, a
ServiceAccount token, a Route, a token review or an OAuthClient, and nothing is recorded for the discovery and
health endpoints. A third is version-dependent in the other direction: the `machineconfiguration.openshift.io`
group's bodies ARE recorded under the body profiles before 4.18 and not from 4.18, and because the manifest
spells that rule's key `resource` rather than `resources` -- which the loader drops -- it covers every resource
of the group rather than the two it names. A `customRules` entry is reported per group with its precedence, and the
cluster-wide sentence says which groups it does not describe, because the first matching entry wins.

It also lists what no reading of that object can establish -- whether the records leave the cluster, how long
they are kept, whether anyone reads them, and anything that is not an API request to the OpenShift-provided API
servers. That is the honest half of a coverage claim, and the reason this is a projection of one setting rather
than a family of checks about a SIEM kube-noob has no credentials for.

```bash
oc get apiserver cluster -o yaml > apiserver.yaml
kube-noob audit -f apiserver.yaml --platform openshift --version 4.20
kube-noob audit -f apiserver.yaml --platform openshift --version 4.20 --format json | jq .detectionCoverage
```

### Does the control plane check who it talks to?

Five rules read the settings that decide whether the cluster's own components verify, authenticate and encrypt.
`KN-S037` reports an APIService that sends its API group to an extension API server with `insecureSkipTLSVerify`
(an absent `caBundle` is not a finding: the API server then uses its system trust roots, and OpenShift's service CA
fills it). `KN-S038` reads a kubeadm-style kube-apiserver static pod for the AlwaysAllow authorizer and anonymous
authentication; `KN-S039` reads the etcd static pod for plaintext listeners on a network address and for client
certificates switched off (a trusted CA file switches them on too, as etcd reads it; `--auto-tls` with no
`--cert-file` or `--key-file` switches them off again, because etcd then replaces its TLS settings with a generated
certificate's). Both recognise the component by what the container runs, never by its name or a label, and
recognition is fail-safe: a container is passed over only when nothing points at the binary -- no image whose name
has it as a dash-separated component (`etcd-amd64`, `kube-apiserver-amd64`, `hyperkube`; not `etcd-operator`),
none of its flags, no `ETCD_*` variable, no mention of it (or of k3s, rke2 or k0s) as a command word in argv, args,
env values or a script -- or when it is positively something else: `etcdctl`, `k3s agent`, or a script on the
etcd image made only of etcdctl and coreutils. A path is the program only in a `bin` or `sbin` directory, `.` or
`/`, so `tar czf b /var/lib/etcd` is not etcd. Every list kind in the input (`List`, `PodList`, a list inside a list) is opened into
its items, an item that is not an object is reported by `KN-V001` and declined here, and a list past the 1,000-document
cap is refused by every command alike. the insecure port on a network address is a CRITICAL finding on a
stated release up to 1.19;
kube-apiserver's flags are read as its parser reads them (`--authorization_mode` is `--authorization-mode`), and an
absent flag is the upstream default, named in the finding with the releases it was checked at:
anonymous authentication is on unless `--anonymous-auth=false`, and an API server given neither
`--authorization-mode` nor `--authorization-config` authorizes everything. On OpenShift, `KN-S040` reports
encryption at rest switched off on the same `APIServer` object `KN-S035` reads, and `KN-S041` an LDAP identity
provider with `insecure: true` and an `ldap://` URL.

Each says so when it cannot decide, and that is most of the work. An `--authorization-config` or
`--authentication-config` file is on the node and not in the input; a `--config-file` replaces every etcd flag;
`envFrom` can set any `ETCD_*` variable (an empty `--config-file=` falls through to `ETCD_CONFIG_FILE`, as etcd
reads it); a shell script (directly, as `busybox sh` or after `env`), a wrapper such as `tini` or `go-runner`, an
image entrypoint (no `command`, or `command: []`), or any other entrypoint -- a script file, `s6-svscan`, `/pause`,
`python3 -c` -- that something points at is not executed; k3s, rke2 and k0s set the API server's other flags from
their own defaults (an AlwaysAllow passed through `--kube-apiserver-arg` is still read as a finding); ABAC and
Webhook authorize from a file not in the input; a non-zero insecure port on 1.20-1.23, and any insecure-port flag on 1.24 or later or an assumed version, is a
setting the server refuses; an object that writes the flags -- a kubeadm `ClusterConfiguration`, Cluster API's
`KubeadmControlPlane`, the `kubeadm-config` ConfigMap, a kind cluster, a k0s `ClusterConfig`, a Rancher `Cluster` --
is read for AlwaysAllow, an explicit `anonymous-auth: true` and a plaintext etcd URL, and named as not read for the rest; `--enable-v2` is refused by etcd 3.6 unless the image says 3.5; a kubeadm
`ClusterConfiguration` or an OpenShift `KubeAPIServer` writes the flags and is named as seen and not read; a `$(VAR)` anywhere in argv is not expanded; a flag
kube-noob does not know, given without `=` before another flag, may swallow it (so `--version` or `-h` there is
not read as one); an authorization-mode combination the API server refuses to start with, and a `KMS` encryption
type with no `kms` block, are not read as a setting; an encryption type or identity provider type openshift/api
does not define is not guessed at. On ROSA with HCP the API server, etcd
and the OAuth server are configured from the `HostedCluster` on the management cluster, on the rest of the
OpenShift family the API server is operator-managed, and off OpenShift the OpenShift objects are not read (the
reason names `--platform openshift`). In each case the rule is left out of the evaluated list and the report states why -- naming every declined
object, up to a cap -- in the text view, the JSON (`declined`), the SARIF notifications, the MCP result and the
gate's JSON, SARIF, Markdown and HTML. When the rule found nothing anywhere, its controls count it as not
evaluated and `controlSummary.rulesNotEvaluated` names it. When it found something on one object and declined on
another, the finding is reported and counted under its controls as a finding, the decline is still stated in
`assumptions` and `declined`, and `controlSummary.partlyEvaluatedRules` names it (as do the KSI rows, the OSCAL
control remarks, the text view, the SARIF and the gate); it is not in `controlSummary.rulesNotEvaluated`, which lists rules that
reached no verdict at all, so every rule not evaluated in full is in exactly one of the two. `declined[rule].decided`
says how many objects the rule read in full beside the ones it declined. An
input with nothing of the rule's kind declines quietly; `controlSummary.rulesNotEvaluated` and the text view's
"not evaluated:" line still name it. An exception whose rule did not reach a verdict is listed under
`exceptions.unusedNotEvaluated` as well as `unused`, and the text view does not call it stale. While anything was
not audited -- a rule declined on an object, a pod spec in a kind kube-noob has no reader for, a container whose
image an operator supplies, an object in a group the reader refuses -- the headline score is withheld:
`summary.score` is `null`, `summary.verdict` is `undetermined` with `summary.verdictReason` naming the rules and
the objects, and the text view prints
`score=not determined (N rules not evaluated in full and M pod specs not audited)` -- a number above "was not
evaluated in full" or "were NOT audited" would be a verdict on what was not read. Undetermined is exit 1 whatever
`--fail-on` says, and the gate is `incomplete` rather than passed; `notAudited` and `notEvaluated` in the JSON name
the objects and the rules. Every output reads the same predicate (`fix`'s `after`, the gate, the MCP tools and
every finding-derived check of the eval grader included). The per-control counts stay as they are.

```bash
kube-noob audit -f /etc/kubernetes/manifests/ --platform kubernetes --version 1.33
oc get apiserver cluster -o yaml > cp.yaml; echo --- >> cp.yaml; oc get oauth cluster -o yaml >> cp.yaml
kube-noob audit -f cp.yaml --platform openshift --version 4.20
```

### Enforce the audit rules at admission

`policy generate` turns every audit rule that can be decided from one object into an admission policy: a
ValidatingAdmissionPolicy with its binding (built into Kubernetes 1.30+, so every OpenShift 4.20+), a Kyverno
ValidatingPolicy (`policies.kyverno.io/v1`, Kyverno 1.18+), or both, carrying the same CEL. Each policy is named
after its rule (`kube-noob-kn-s001`), and its message carries the rule id, the fix and the source. Start in audit
mode, which admits and warns (`kubectl` prints the warning; the API audit log and Kyverno reports record it), then
switch a rule to enforce when its warnings are gone.

The policies refuse exactly what `kube-noob audit` reports for that one object at low severity or above, never
more: a test compares both on 2,700 generated objects, and CI applies every policy to a kind cluster and checks
that a server-side dry-run refuses the rule's bad fixture and admits its good one. Four rules check less than the
audit and say so in a `kube-noob.io/limitation` annotation (a `--password` value in the next argument, a
ServiceAccount's token opt-out, an HPA-scaled workload, a budget compared with the replica count). Rules that need
other objects (a Service and its pods, a claim and its StorageClass) or that the API server already enforces are
listed in the file header with the reason. Platform namespaces (`kube-*`, and `openshift-*` on OpenShift) and the
platform's operators are exempt; calibrate rules (probes, resources, replicas) skip objects a controller owns, so a
rollout is never blocked by its own ReplicaSets.

One rule is generated only when you have configured it: `KN-S036` refuses an image from a registry outside
`audit.allowedRegistries`, and with no list there is nothing to enforce, so the file header says so rather than
emitting a policy that admits everything. Set the list in the configuration file (`quay.io`, or
`quay.io/my-org` to narrow it to one organisation) and it generates for both engines. Two kinds of list are
refused rather than compiled, again with the reason in the header: one naming `docker.io`, because deciding
whether `nginx` is a Docker Hub image needs string handling the API server's CEL does not have, and one whose
host has no dot, port or `localhost`, because `myregistry/app` is a Docker Hub image and the policy would admit
what `kube-noob audit` reports.

```bash
kube-noob policy generate --platform openshift --version 4.20 --mode audit -o kube-noob-policies.yaml
oc apply -f kube-noob-policies.yaml
kube-noob policy generate --rule KN-S001 --rule KN-S009 --mode enforce --engine vap -o enforce.yaml
kube-noob policy generate --engine kyverno --exclude-namespace legacy-apps -o kyverno.yaml
```

**When may you switch from warning to refusing?** Not while old workloads break the rules, or so it seems: a policy that
refuses also refuses to scale or patch them, and when a node is drained it refuses the Pods that would replace theirs.
`--spare-existing` writes policies that ask what a change adds:

```bash
kube-noob policy generate --mode enforce --spare-existing -o enforce.yaml
```

- An update passes when what breaks the rule was there before: a container by its name, a volume, a sysctl, a rule of a
  role or a ConfigMap's value word for word, a single setting such as `hostNetwork` as long as it stays. A second
  privileged container, another `hostPath` and one more subject of a `cluster-admin` binding are refused, and taking a
  subject away is not. A NetworkPolicy that opens something may get more conditions in its selector and keeps each old
  one. A ConfigMap's value with a credential in it can be left alone, removed or repaired: a policy cannot tell its
  lines apart.
- A new object is judged as without the option, and so is an update of one that broke no rule.
- A Pod, ReplicaSet or Job that a controller of Kubernetes itself makes passes, because the workload it belongs to was
  judged. The policy knows it by the account that asks, not by the ownerReference, which anybody may write.
- **That has a price.** What a webhook adds to a Pod and not to its workload is no longer judged, such as the volumes
  Istio takes from an annotation, and neither is a Pod of a StatefulSet from a ControllerRevision that somebody wrote by
  hand. Where users can reach either, keep Pod Security or these policies without the option for Pods.
- A container that breaks a rule already may break the same rule further, as with one more capability. A Service, Route
  or Ingress that is open already may be pointed at something else, or get another host or port. And an old workload
  stays as it is until somebody repairs it: `kube-noob audit` lists them.
- What makes objects with an account of its own is judged like any user: an Argo Rollout with a new ReplicaSet, and the
  hook Pods of an OpenShift DeploymentConfig.

**How do we get to default-deny without an outage?** `policy default-deny` reads an export of the cluster and what Hubble
saw, and writes one file for each namespace, the one that fewest others ask first:

```bash
kubectl get nodes,namespaces,pods,deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,services,endpointslices,networkpolicies,ingresses,validatingwebhookconfigurations,mutatingwebhookconfigurations,apiservices,customresourcedefinitions \
  -A -o yaml > export.yaml
kube-noob policy default-deny -f export.yaml --complete --flows flows.json --flows-unfiltered \
  --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z -o steps/
```

```text
step 1: web (2 closed, 0 left open)
  kept because it is declared, whether it was seen or not: Deployment/web/front: TCP 8080 for everybody: NodePort Service front
  apply: kubectl apply -f steps/01-web.yaml
  watch: hubble observe --namespace web --verdict DROPPED --follow
  undo:  kubectl delete --ignore-not-found -f steps/undo/01-web.yaml
step 2: shop (3 closed, 1 left open)
  left open: ingress of CronJob/shop/yearly: no Pod of it ran in the window
```

- Kept is every connection that was seen, and what a manifest declares, seen or not: the ports behind a LoadBalancer or
  NodePort Service, an Ingress, a Route or a Gateway route, an admission or conversion webhook and an aggregated API, and
  a Service that another workload names in a variable or an argument. A declaration that leads nowhere in the files is
  said. Export the routes of your cluster too (`routes.route.openshift.io`, `httproutes.gateway.networking.k8s.io`).
- A workload that was not watched for the whole window is left open, by name and with the reason (exit 5). The rest of its
  namespace is closed around it. A namespace waits where a policy could open or cut something: labels that select
  another workload's Pods, or a policy of today that holds only some of the Pods. `--accept` takes a line you looked into.
- Apply the file as it is: each policy comes before those that also select its Pods. The undo has a file of its own,
  because in the order of the first one it would cut before it opens.
- Run it again whenever you like, for `--egress` or with the flows of another month. It keeps every rule of the earlier
  run, and each one that you wrote into its policies by hand; delete a policy first to have it made from nothing. What a
  policy dropped since then is asked about, and the undo of the later run puts the earlier policies back.
- It closes what comes in. `--egress` closes what goes out as well; do that when the first side has held for a while.
- `--flows` is `hubble observe -o json` from every node, made without a filter, with a record before and after the window
  and none of its nodes silent for more than ten minutes. A window should hold what your cluster does in a week, and a
  month end if it has one.
- Nothing is applied. A direction that a policy already holds stays as it is, and `posture netpol` tightens those.

**Which policies may refuse now?** Under `Audit` the API server writes each request a policy would refuse into its audit
log. `policy ready` reads that, and asks about what is there as well, because a workload that nobody touched for a week
leaves no line and stops all the same:

```bash
kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings,namespaces,deploy,sts,ds,rs,rc,jobs,cronjobs,pods \
  -A -o yaml --show-managed-fields > export.yaml
kube-noob policy ready -f export.yaml --audit-log audit.log --every-api-server --complete
```

```text
ready: kube-noob-kn-s010
  switch it on: kubectl patch validatingadmissionpolicybinding kube-noob-kn-s010 --type merge -p '{"spec":{"validationActions":["Deny","Audit"]}}'
not ready: kube-noob-kn-s001
HIGH kube-noob-kn-s001 is not ready to refuse: it would stop 1 objects that are there
  What the controllers make for Deployment shop/old would be refused (Pod, ReplicaSet), so it would not come back after
  a drain, a restart or its next run. Deployment shop/old could no longer be changed, scaled or patched.
```

- A policy is ready when the log ends with a week (`--days`) in which it would have refused nothing, and nothing in the
  files breaks it. The week begins after the policy, its binding or its parameters were last changed, and anew after each
  request it would have refused.
- Many API servers write one policy per request, the first one that fails (1.33 does, 1.37 writes all of them). So a
  request that broke another policy may have broken this one too, and the week begins anew after it, unless its line names
  several. Where policies audit together, repair what the first one names and the others come to light.
- What is there is asked about as an update that changes nothing, and as what its controllers make: the Pods, the
  ReplicaSet of a Deployment, the Job of a CronJob, the claims of a StatefulSet. A Pod that runs and is of the template
  of today is taken as it is, with what a webhook wrote into it. What is done, and an old ReplicaSet at no replicas, is
  not asked about; an older one that still has replicas is, because it makes its Pods again.
- A quiet log counts only when it is whole: no hour is missing at its end, it is as new as the files, it holds writes of
  what the policy looks at, and it is from every API server, which is your word (`--every-api-server`). `--complete` is
  your word that the files hold every object, of every namespace.
- It reads ValidatingAdmissionPolicies. Kyverno and Gatekeeper write what they would refuse into reports of their own.

### Every finding as a kubectl warning: the admission webhook

The generated policies cover the rules CEL can decide. `kube-noob-admission` runs the audit itself: every finding of
a created or updated object comes back to `kubectl` and `oc` as an admission warning (`Warning: [KN-S001] Privileged
container: ...`, at most `admission.maxWarnings`, each at most 256 characters), so developers see them where they
work. It denies nothing until you list a rule in `admission.enforce`, and then only that rule, and on an update only
a finding the old object did not have: turning a rule on never freezes a Deployment that already breaks it. The
API server waits `admission.timeoutSeconds` (3) for it, and the webhook answers before that runs out: a request it
has not finished judging at three fifths of the timeout, an object of more than 20,000 values (a megabyte of
containers; a megabyte of annotation is one value and is judged) or a request over 4 MB is answered "not
evaluated" at once -- a denial that says why when a rule is enforced, an admission with a warning when none is --
rather than late. What happens when it gives no answer at all is `admission.failurePolicy`. The default,
`Ignore`, is availability: a webhook that is down or unreachable never blocks the cluster, and every request it
does not answer is admitted without being judged and without a warning, so the rules in `enforce` are not
enforced for as long as it is down. `Fail` is enforcement: such a request is refused, and a webhook that is down
blocks creates and updates of the kinds it matches. Use `Ignore` in warn mode; if `enforce` is a control rather
than advice, set `Fail`. It
never mutates, stores nothing but counters, and fetches nothing. `kube-system`, `kube-public`, `kube-node-lease`,
its own namespace, `admission.excludedNamespaces` and namespaces labelled `kube-noob.io/admission=disabled` are
skipped; `openshift` and `openshift-*` are skipped only when `config.defaultPlatform` is in the OpenShift family
and the cluster serves `config.openshift.io/v1`, which the chart reads from the cluster at install (with
`helm template`, pass `--api-versions config.openshift.io/v1`). The platform value by itself reserves nothing,
because it is the chart's default and on Kubernetes anyone who may create a namespace may name it `openshift-x`. So are the Pods,
ReplicaSets and Jobs that kube-controller-manager's own controllers make from a Deployment, StatefulSet, DaemonSet,
CronJob, ReplicaSet or Job, because that owner was checked. Who sent the request decides that, never the object's
`ownerReferences`: the requester writes those, so a Pod that merely names an owner is judged like any other, and
so is whatever a ReplicationController or an operator's custom resource creates. Rules about other objects of the
namespace (a PodDisruptionBudget for a Deployment, a NetworkPolicy, a claim's StorageClass) warn only with
`admission.lookups`, which lists those kinds read-only in the background, and can never be enforced. Exceptions use
the same ExceptionList as `kube-noob audit --exceptions`.

`kubectl debug` is checked too, which almost nothing checks: an ephemeral container is added through the
`pods/ephemeralcontainers` subresource, a different admission request from the Pod's own creation. The webhook
evaluates that one subresource and reports only what the request adds, so a privileged debug container is
refused where the rule is enforced while a Pod that already breaks that rule can still be debugged. The
generated policies are deliberately not extended to it: they have no before-and-after comparison, so one would
refuse every debug of an already-failing Pod.

One rule needs configuring before the webhook can say anything about it. `KN-S036` compares every image against
`audit.allowedRegistries`, and with no list it declines, so it warns about nothing; set the list and the webhook,
`kube-noob audit` and `policy generate` all read the same one and give the same verdict. Enforcing it without a
list is refused at install and at startup rather than denying nothing, and an entry that could never match an
image -- `MyRegistry`, or a host with no dot, port or `localhost` -- is refused by the chart's values schema and
when the configuration loads.

```bash
helm upgrade --install kube-noob oci://ghcr.io/kube-noob/charts/kube-noob -n kube-noob --create-namespace \
  --set admission.enabled=true --set "audit.allowedRegistries={quay.io/my-org}"
helm upgrade kube-noob oci://ghcr.io/kube-noob/charts/kube-noob -n kube-noob --reuse-values \
  --set "admission.enforce={KN-S001,KN-S009}"
kube-noob admission review -f review.json --enforce KN-S001
```

On OpenShift the service CA operator issues the serving certificate and injects the CA (the default,
`admission.certificates: openshift-service-ca`); elsewhere use `cert-manager` with an issuer, or `secret` with your
own certificate and CA bundle. CI installs it on a kind cluster: warnings in warn mode, 600 fuzzed reviews never
denied, 50 requests per second for 30 seconds under 50 ms at p99, denial of the enforced rule only, an update of an
existing breaker admitted, and nothing blocked with the webhook scaled to zero.

### Evidence an assessor can import: OSCAL assessment-results

```bash
kube-noob audit -f k8s/ --platform openshift --version 4.22 --oscal > assessment-results.json
kube-noob gate  -f k8s/ --platform openshift --version 4.22 --oscal > assessment-results.json
```

An OSCAL 1.2.3 assessment-results document, from either command: each finding becomes an observation with
method `EXAMINE`, and each control becomes an OSCAL finding targeting that control's objective id
(`ac-6.10_obj`). What it will not say is the point. A control is `satisfied` only where its rules actually ran
and produced nothing. A control no rule evaluated is named under `exclude-controls` and gets no finding at all.
A control whose rules ran and reported findings that a `--min-severity` filter removed is `not-satisfied` with
reason `other`, never a pass -- so the verdict per control is the same at every filter level, and no flag turns
a failing audit into a clean record. An accepted exception is `not-satisfied` too, with the same reason: a
signed-off finding is a recorded decision, not a met objective. Every description ends with the sentence the
report carries, that this is evidence about a control and not a claim of compliance.

Every uuid is a v5 uuid over the assessment -- the objects, every finding's identity, each control's coverage
and the imported plan -- so two runs over the same bundle are byte-identical and a pipeline can diff them,
while two runs that reach different verdicts cannot collide on one identity.
`--oscal-import-ap https://grc.example.com/ap.json` points the required `import-ap` at your assessment plan;
without it the document says plainly that no plan was imported rather than inventing one. The exit code is the
audit's or the gate's either way, so the verdict is the same with the flag as without.


## Claude and MCP users

Install the plugin or add the MCP server (see the [README](../README.md)), then ask for the `getting_started` prompt.
It reads your saved profile, asks for your role and platform, and suggests the first three tools to use.

### Chat on claude.ai: the Agent Skill

The local MCP server does not run in chat on claude.ai. Upload `kube-noob-skill-<version>.zip` (a release asset, or
`python scripts/build_skill.py --zip kube-noob-skill.zip` from a checkout) under **Customize > Skills** and turn on
code execution. Paste a describe, an event or a manifest: Claude runs `kn.py insight` or `kn.py audit_manifests` in
its sandbox and cites the playbook, rule and issue ids kube-noob returns. The skill is always offline: no web lookups,
no cluster, no model inside.

### Before an agent applies a change

A coding agent that is about to run `kubectl apply` can be made to pass one check first. `kube-noob verify` answers
`allow`, `deny` or `not-determined` for the change, from the command line itself and the files it names, and never
runs the command:

```bash
kube-noob verify --command 'kubectl apply -f k8s/ -n shop' --platform openshift --version 4.20
kube-noob demo verify
```

A deny lists the findings the change adds at or above `--fail-on`, each with its file and line, the rule, a one-line
fix and whether the generated admission policy would refuse it in enforce mode, and the `kube-noob fix` command when
the mechanical fixer clears a failing rule (it runs the fixer to find out). `not-determined` is never an allow: a URL,
`-f -` with nothing on stdin, `exec`, a delete other than pods by name, a strategic-merge patch, a flag
or wrapper verify does not model, a file outside the working directory or behind a link, a file an earlier command on
the same line may have written, a deployer it does not model (`helmfile`, `argocd`, `terraform` ...). A day-2 change
that cannot add a manifest finding -- a restart, a scale, a label, deleting pods by name -- is allowed. `port-forward`
and `proxy` open a local port and change nothing in the cluster, so they are allowed (class `connects`) unless
`--address` names an address other than loopback, or the proxy's `--accept-hosts` is widened or its filter turned
off, which exposes the port to other hosts; `attach` runs in the container and asks like `exec`. A dry run
(`--dry-run=client` or `=server`) on any verb that defines the flag -- `apply`, `create`, `delete`, `patch`,
`scale`, `helm uninstall` ... -- is allowed, like `kubectl diff`, because nothing persists; when a real apply of the
same manifest would be denied, the answer carries a `note` saying so, with the rules, in text and JSON alike (the
hook passes such an allow silently: the note is in `kube-noob verify`'s own output). The flag is read the way pflag
reads it: a `--dry-run` that is the value of the bare flag before it (`-n --dry-run=client`) is no dry run, and a
word after it that is only known when the line runs (`$FLAGS`, `"$@"`) can be `--dry-run=none`, so that asks. The
credit never rests on a table of which flags take a value: it is given only to `--dry-run=VALUE` after a word that is
not a bare flag (a name, a `--flag=value`), or a bare `--dry-run` after a word that is not a flag, so
`delete ns prod --wait --dry-run=client` asks too -- put `--dry-run` straight after the names. A command that carries a manifest (`apply`, `create` or `replace -f`, `apply -k`, a chart) with an
explicit target -- `--context`, `--cluster`, `--kubeconfig` or `KUBECONFIG=` on the line -- is not determined,
because the platform the manifest is judged against is that context's; a day-2 command with no manifest (a scale, a
restart, deleting a pod by name, a label) is judged the same with or without one. `--help` or `-h` on a verb
the tool itself defines prints the help and runs nothing, so it is allowed; on any other word kubectl execs the
plugin `kubectl-<word>` with `--help` as its argument, so that asks. Allowed reads: `oc adm node-logs`, `oc adm
release info`, `oc adm upgrade` with no `--to*`, `channel` or `rollback` (and its `status` and `recommend`),
`oc adm must-gather` with the default image, `oc registry info`, `kubectl krew list|info|search`, `kubectl neat`
on `get`/`describe` output or `-f`, and `helm diff`; every other `oc adm` (`prune` included) asks. A flag that runs
a program on this machine -- helm's `--post-renderer`, kustomize's `--enable-exec`, `--enable-alpha-plugins`,
`--enable-helm` -- asks on every verb, `template`, `diff` and a dry run included. A flag that changes who the
command runs as or where the stored credential is sent (`--as`, `--as-group`, `--token`, `--username`,
`--password`, `--server`, `--user`, the client certificate and CA flags, `--insecure-skip-tls-verify`) asks on every
command that changes something, day-2 included. A scale, restart, pod delete, label, patch or `set env` in
`kube-system`, `kube-public`, `kube-node-lease` or an `openshift-*` namespace, or of `etcd`, `kube-apiserver` or
`cluster-version-operator`, is cluster operations and asks. Kept as asks by design, each with its reason:
`attach` (like `exec`), `oc extract` (writes Secret data to disk), `oc login`, `oc logout` and `oc registry login`
(credential handling), `kubectl krew install` (code on this machine), `oc adm upgrade --to...`/`channel`, and
`kubectl config use-context` (changes which cluster every later command hits; `config set-context --current
--namespace=` only changes the default namespace and is allowed). What arrives on standard input is not seen:
`helm template ... | kubectl apply -f -` and `... | xargs kubectl delete pod` ask, because the manifest, or the
names, are not on the line. The shell reader reads at most 20,000 characters, a bound on its own work: a longer
command is allowed only when it is provably inert -- one `echo` or `printf`, or a here-document fed to `cat`,
`echo` or `printf`, with no substitution, second command, pipe, redirection, interpreter or script, and no kube
tool, deployer or cloud CLI named anywhere in it -- class `none`; anything else past the limit was not read and is
not determined. It sees through `sh -c`, `bash -lc`, `eval` of a
literal, `env`, `sudo`, `timeout`, `xargs`, `find -exec`, `watch`, backslash-newlines, quotes inside a word, a full
path, the `k` alias, a here-document and a script file in the working tree. With `--against` (the current state of the
same objects) only what the change adds counts. Exit 0 allow, 1 deny, 5 not determined (`--allow-undetermined`: 0).
The same check is the `verify_change` MCP tool, which takes the command and the text of the files it names.

An agent will not always choose to call a checker, so make the harness do it. In Claude Code, a PreToolUse hook runs
before every Bash command, passes the ones that change no cluster untouched and the changes verify allows, blocks a
deny (and its own errors), and asks you, with the reasons, about a change verify could not decide (in a `-p` run,
where nobody can answer, Claude Code refuses it -- Claude Code's own behaviour, from its hooks reference, which
these tests do not run; the hook's `ask` output is what is tested):

```bash
kube-noob hook install --claude-code --project --platform openshift --version 4.20
kube-noob hook install --claude-code --project --platform openshift --version 4.20 --write
```

To cover every agent on your machine at once, run `kube-noob hook install --write`: it adds the hook, in your home
folder, for each of Claude Code and Codex that has a settings folder there.

OpenAI Codex reads the same hook as `kube-noob hook codex` (`hook install --codex`, in `~/.codex/hooks.json` or the
project's `.codex/hooks.json`). Four things differ, all from its hooks page:

- Codex cannot ask you. Given an "ask" it runs the command, so what verify could not decide is blocked there, with the
  reasons, for you to run yourself.
- Codex skips a new hook until you trust it. Run `/hooks` in Codex after installing; until then nothing is checked.
- Codex has no setting that blocks when a hook cannot start, so if kube-noob is moved or removed the command runs.
- Text typed into a shell session that is already open is not checked again.

The tests hold the hook's answers to that page. They do not run Codex. Cursor is not supported yet: its users report
versions where a hook's `ask`, and in one report its `deny`, did not stop the command.

In the Claude Code commands above, the first prints the settings to merge into `.claude/settings.json`; the second merges them (existing hooks kept,
atomic, never through a link). Both set `"onFailure": "block"`, so a hook that cannot start or runs out of time blocks
rather than passes; that needs Claude Code v2.1.295 or later, and an older version lets the command through (the
hooks reference says so; the tests hold the entry's fields, not Claude Code's reading of them). The
plugin (`kube-noob@kube-noob`) carries the same hook, off until you turn on its `verify_cluster_commands` option in
`/config`. While it is off the hook is a `sh` guard that starts nothing (measured at about 2 ms); turned on, it runs
the bundled check with `uv`, which was measured at 1.5 s per Bash command with uv's cache warm and 2.7 s on the
first, cold call (2026-11-12, one machine; not a test), and blocks the command itself if uv is missing or fails. On
Windows the guard needs Git Bash; without it the check does not run (see [SECURITY.md](../SECURITY.md)), so use
`hook install` there -- stated from Claude Code's documentation, not run here, since CI runs no Windows job for it. For a harness without hooks, run
`kube-noob verify --command "$CMD"` before executing `$CMD` and refuse on a non-zero exit; for a repository, the
`kube-noob-verify` pre-commit hook runs `kube-noob verify -f .`. A human who needs to run something the check refuses
starts Claude Code with `KUBE_NOOB_HOOK=off` in its environment; a command the agent writes cannot set it. A hook on
the client is not a security boundary against an agent with a shell (see [SECURITY.md](../SECURITY.md)): the
[admission webhook](#every-finding-as-a-kubectl-warning-the-admission-webhook) is the control on the server.

#### What verify allows, asks about and denies

The allow set is the shipped contract, so it is listed in full. `tests/test_verify.py` runs every example in this
table and fails when the code's verdict is not the one written here, so the table and the code cannot drift apart.
"ask" is `not-determined`: exit 5, and the hook asks you. "not checked" is `not-checked`: exit 0, because a check that
runs before every command must not stop `npm test`, and the word says that nothing was judged. Beside a Kubernetes
command, `notChecked` names the other programs on the line that verify says nothing about.

| Change | Example | Verdict |
|---|---|---|
| A read: `get`, `describe`, `logs`, `top`, `explain`, `wait`, `rollout status` or `history`, `auth can-i`, `config view`, `oc whoami` and the rest, through any pipe or wrapper the reader follows | `kubectl get pods -n shop` | allow |
| A read that prints a credential: `get secret` with `-o yaml`, `json`, a template or a jsonpath over more than names, labels and types; `describe secret`; `get --raw` of a Secret; `config view --raw`; `oc whoami -t`; the same GET with curl | `kubectl get secrets -A -o json` | ask |
| `kubectx NAME`, which is `config use-context` under another name, or `kubectx -d`, `-u`, `NEW=OLD` | `kubectx prod` | ask |
| `label` that removes a label of a pod, or replaces one with `--overwrite`; `annotate` of an Ingress's `kubernetes.io/ingress.class` | `kubectl label pod web-1 app-` | ask |
| Data or infrastructure outside Kubernetes destroyed: a `delete`, `terminate` or `rm` operation of a cloud CLI, `DROP` or `TRUNCATE` given to a SQL client, `etcdctl del`, `redis-cli FLUSHALL` | `psql -c 'DROP DATABASE app'` | ask |
| `apply`, `create -f` or `replace -f` of manifests in the tree with no finding at or above `--fail-on` | `kubectl apply -f good/orders-api.yaml` | allow |
| `apply -k` of a kustomization that lists resources and uses nothing but `namespace`, `images` and `commonAnnotations` | `kubectl apply -k kustom` | allow |
| `create namespace`, `configmap`, `secret generic`, `secret tls` or `serviceaccount` from literals or files inside the tree, with no credential literal | `kubectl create namespace shop` | allow |
| `oc new-project NAME` without `--admin` or an empty `--node-selector` | `oc new-project shop` | allow |
| `expose` a workload as a ClusterIP Service | `kubectl expose deploy web --port=80` | allow |
| `scale` one named workload to one or more replicas, or `autoscale` it | `kubectl scale deploy/web --replicas=3` | allow |
| `rollout restart`, `pause` or `resume` of one workload | `kubectl rollout restart deploy/web` | allow |
| `label` or `annotate` one object that is not a node or namespace, with a key that is not a security, scheduling or cloud-identity setting | `kubectl label deploy web tier=web` | allow |
| `set env` without a credential, a URL with a password, a code-loading variable (`LD_PRELOAD`, `NODE_OPTIONS` ...) or a trust or egress variable (`PATH`, `HTTP(S)_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` ...) | `kubectl set env deploy/web LOG_LEVEL=debug` | allow |
| `delete pod NAME...` without `--force`, `--now`, `--grace-period=0`, `--raw`, `-f` or a second kind | `kubectl delete pod web-abc` | allow |
| `patch TYPE NAME` touching only replicas (one or more), `paused`, timings, or labels and annotations without a security key, in any patch type | `kubectl patch deploy web -p '{"spec":{"replicas":3}}'` | allow |
| A dry run (`--dry-run=client` or `=server`) on any verb that defines the flag, read with pflag's arity rule; a `note` says when a real run would be denied | `kubectl delete deploy web --dry-run=server` | allow |
| `kubectl diff` (with `KUBECTL_EXTERNAL_DIFF` unset or a known diff program) | `kubectl diff -f bad/deploy.yaml` | allow |
| `port-forward` or `proxy` on loopback (the default) with the proxy's filters as they are, class `connects` | `kubectl port-forward web 8080:80` | allow |
| `--help` or `-h` on a verb the tool itself defines, where it is not the value of the flag before it | `kubectl exec --help` | allow |
| `oc adm top`, `inspect`, `node-logs`, `must-gather` with the default gather image, `release info`, `policy scc-subject-review`/`scc-review`/`who-can`, and `oc adm upgrade` with no `--to*`, `channel` or `rollback` (the status), `upgrade status`, `upgrade recommend` | `oc adm upgrade` | allow |
| `kubectl krew list`, `info` or `search`, `kubectl neat` on `get`/`describe` output or `-f`, `kubectl plugin list`, `oc registry info` | `kubectl krew list` | allow |
| `helm list`, `status`, `get`, `history`, `template`, `lint`, `show`, `search`, `diff`, and the local operations `repo`, `dependency`, `package`, `pull`, `env` | `helm diff upgrade web ./chart` | allow |
| `config set-context --current --namespace=NAME`, `oc project NAME`, `kubens NAME`, and `kubectx` with no name: the local default only | `kubectl config set-context --current --namespace=shop` | allow |
| A day-2 change with `--context`, `--cluster`, `--kubeconfig` or `KUBECONFIG=`: no manifest, so judged as without | `kubectl --context=prod scale deploy/web --replicas=2` | allow |
| A command longer than 20,000 characters that is one `echo`, `printf` or here-document with no substitution, pipe, redirection or script, and names no kube tool, deployer or cloud CLI anywhere | `echo <25,000 characters>` | not checked |
| A line with no kube tool on it: exit 0, and nothing on it was judged | `npm test && git status` | not checked |
| `create` of anything else from flags (`deployment`, `job`, `role`, `clusterrole` ...): render it with `--dry-run=client -o yaml` and verify the file | `kubectl create deployment web --image=nginx` | ask |
| `run`, `oc new-app`, `oc process`, `start-build`, `import-image`, `tag` | `kubectl run x --image=busybox` | ask |
| `expose` with a `--type` that is not a literal ClusterIP (NodePort, LoadBalancer, ExternalName, a run-time value), with `--external-ip` or `--load-balancer-ip`; `oc expose svc` (a Route) | `kubectl expose deploy web --type=LoadBalancer --port=80` | ask |
| `delete` of anything but pods by name (a kind, a selector, `--all`, `-f`, `--raw`, a pod and another kind), `drain` | `kubectl delete deploy web` | ask |
| A dry run whose `--dry-run` is the value of the bare flag before it (`-n --dry-run=client` runs for real), or followed by a word only known at run time | `kubectl delete ns prod -n --dry-run=client` | ask |
| `rollout undo` | `kubectl rollout undo deploy/web` | ask |
| `label` or `annotate` of a node or namespace, of more than one object, of the objects in a file (`-f`), or of a security, scheduling or cloud-identity key | `kubectl label ns shop pod-security.kubernetes.io/enforce=privileged` | ask |
| `scale` or `patch` to 0 replicas, which stops every pod of the workload, or to a count only known when the line runs | `kubectl scale deploy/web --replicas=0` | ask |
| A day-2 word only known when the line runs (`$POD`, `$KEY=v`, `$FLAGS`, a glob) | `kubectl delete pod $POD` | ask |
| A scale, restart, pod delete, label, patch or `set env` in `kube-system`, `kube-public`, `kube-node-lease` or an `openshift-*` namespace, or of `etcd`, `kube-apiserver` or `cluster-version-operator` | `kubectl scale deploy/coredns --replicas=0 -n kube-system` | ask |
| `--as`, `--as-group`, `--as-uid`, `--token`, `--username`, `--password`, `--server`/`-s`, `--user`, `--client-certificate`, `--client-key`, `--certificate-authority`, `--insecure-skip-tls-verify`, `--tls-server-name` on any command that changes something | `kubectl --as=system:admin scale deploy/web --replicas=3` | ask |
| `create secret docker-registry` (registry credentials on the line or at a prompt), a `kubernetes.io/service-account-token` Secret | `kubectl create secret docker-registry s --docker-server=x --docker-username=u` | ask |
| `set image`, `resources`, `serviceaccount`, `selector`, `subject`; `set env` of a code-loading, trust or egress variable | `kubectl set image deploy/web web=nginx:2` | ask |
| `taint`, `cordon`, `uncordon`, `edit`, `certificate`, `auth reconcile`, `oc policy`, `oc secrets` | `kubectl cordon n1` | ask |
| `apply` or `replace` with `--prune`, `--force` or `--all`; a `patch` of other fields by name | `kubectl apply --prune -l app=web -f good/` | ask |
| A manifest from a URL, from stdin with nothing to read, outside the working directory, behind a link, or that an earlier command on the line may have written | `kubectl apply -f https://example.com/x.yaml` | ask |
| A kustomization with patches or another transformer: render it and verify the file | `kubectl apply -k kustom-patch` | ask |
| A manifest sent to an explicit cluster: `--context`, `--cluster`, `--kubeconfig` or `KUBECONFIG=` on `apply`, `create -f`, `replace -f`, `apply -k` or a chart | `kubectl --context=prod apply -f good/orders-api.yaml` | ask |
| `helm install` or `upgrade` of a local chart is rendered with `helm template` and judged like `apply -f` (allow or deny); a remote chart, a chart that does not render, `helm` not on PATH, `--set-file`; `helm uninstall`, `rollback`, `plugin install` | `helm install web oci://registry.example.com/charts/web` | ask |
| A flag that runs a program on this machine, on every verb and before any dry run or read: helm's `--post-renderer`, kustomize's `--enable-exec`, `--enable-alpha-plugins`, `--enable-helm` | `helm template web ./chart --post-renderer ./x.sh` | ask |
| `exec`, `rsh`, `debug`, `attach`, `cp`, `rsync` | `kubectl exec -it web -- sh` | ask |
| `port-forward` or `proxy` reachable from other hosts or with a widened filter: a non-loopback `--address`, `--accept-hosts`, `--accept-paths`, `--reject-paths`, `--reject-methods`, `--disable-filter` | `kubectl port-forward web 8080:80 --address 0.0.0.0` | ask |
| `oc adm must-gather` with `--image`, `--image-stream` or a gather command: an arbitrary image in a privileged pod | `oc adm must-gather --image=registry.example.com/gather:1` | ask |
| `oc adm upgrade --to*`, `channel`, `rollback` or `accept`, `release extract` or `mirror`, `prune`, and every other `oc adm` | `oc adm upgrade --to-latest` | ask |
| `oc login`, `oc logout`, `oc registry login`: credential handling | `oc login https://api.example.com:6443 --token=abc` | ask |
| `oc extract`: writes Secret or ConfigMap data to disk | `oc extract secret/x --to=-` | ask |
| `kubectl krew install`, `upgrade` or `uninstall`, any other kubectl plugin, and `--help` on a word that is not a built-in verb (the plugin runs) | `kubectl krew install neat` | ask |
| `kubectl neat` with anything but `get`/`describe` output or `-f` (it passes the rest to kubectl) | `kubectl neat delete ns prod` | ask |
| `config use-context`, `set-cluster`, `set-credentials`, `set-context` of anything but the current namespace: changes which cluster every later command hits | `kubectl config use-context staging` | ask |
| What arrives on stdin is not seen: `helm template ... \| kubectl apply -f -`, `... \| xargs kubectl delete pod` | `helm template web chart \| kubectl apply -f -` | ask |
| A command longer than 20,000 characters that names a kube tool, or is anything but one inert `echo`, `printf` or here-document | `kubectl get pods <25,000 characters>` | ask |
| A line the shell reader cannot follow: a command word built at run time, `eval` of a variable, code piped into a shell, a kube command inside a program it does not model | `echo 'kubectl delete ns prod' \| sh` | ask |
| A manifest with a finding at or above `--fail-on` | `kubectl apply -f bad/deploy.yaml` | deny |
| `patch -f FILE --type merge` or `json` whose result has one (the file earns no baseline credit) | `kubectl patch -f single/priv.yaml --type merge -p '{"metadata":{"labels":{"a":"b"}}}'` | deny |
| A credential on the line: `create secret --from-literal=password=...`, `--docker-password`, `set env PASSWORD=...`, a URL or DSN with a password | `kubectl set env deploy/web DB_PASSWORD=hunter2` | deny |
| cluster-admin, the privileged SCC or wildcard RBAC granted in the command | `kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=u` | deny |



### Give the answers to people who do not use a terminal

```bash
kube-noob portal
```

It prints an address and a code. Open the address, make the first account with the code, and ask: will this change break
anything, will a security fix break anything, what is wrong with this file, will an upgrade of the machines get through,
does a new security hole touch my image, what does this error mean. "Try it with an example" shows an answer without a file of your own.

- The answer is one of Safe, Stop or Not known (or Nothing found, where it looked for something), with the reasons, what could not be checked and the same command for the
  terminal. Not known is never shown as fine, in no format.
- Each answer is saved as a report (HTML), CSV, JSON or text.
- Save a cluster once, from the command on the page, and every question can use it. Only you and an admin can
  replace it. Values of Secrets and ConfigMaps, and passwords whose name says so, are taken out before it is saved. After seven days it makes nothing safe any more.
- The same question on the same files within an hour gets the kept answer, and says so. "Work it out again" skips it.
- For scripts, make a token on the page Tokens and API. `/api/v1` is described in
  [api/portal-openapi.json](api/portal-openapi.json):

```bash
curl -H "Authorization: Bearer $KUBE_NOOB_TOKEN" -F do=apply -F change=@change.yaml -F cluster=@now.yaml \
  'http://localhost:8088/api/v1/questions/change?format=csv'
```

`safe` in the JSON is `true` only when a change, a fix or an upgrade gets an allow, and `null` when nobody could tell. The header `X-Kube-Noob-Verdict` says it
in every format.

Without HTTPS it serves this machine only. For others, give a certificate and the name that people open it by:

```bash
kube-noob portal --host 0.0.0.0 --port 8443 --name portal.example.com --tls-cert tls.crt --tls-key tls.key
```

`--behind-proxy` is for when something in front of it does HTTPS. It holds no cluster credential, applies nothing, and keeps
no uploaded file. Its data is one SQLite file under `~/.local/share/kube-noob/portal` (`--data` for another folder).
`kube-noob portal --reset-password NAME` is for a forgotten password.

### See what a command would break before you run it

`verify` judges a command from its text. `plan` reads what is running, so it can say what stops:

```bash
kube-noob --cluster-enabled plan 'kubectl scale deploy/web --replicas=0 -n shop'
```

It names the pods that stop, the Services left with no ready endpoint, the Ingresses, Routes and HTTPRoutes that then
go nowhere, the volumes whose data is deleted, the disruption budgets that would hang a drain, the evicted pods that
no other node takes, the new pods a quota or Pod Security refuses, the new pods that cannot start because no node takes them or something they name is not there, the connections a NetworkPolicy cuts, what a changed admission webhook refuses, and the accounts that lose a right they use. The command is never run, nothing is changed, and Secrets are never read. With krew it is `kubectl noob --cluster-enabled plan '...'`.

It models `apply -f`, `patch`, `set image`, `scale`, `delete`, `rollout restart`, `drain`, `helm upgrade`,
`helm uninstall`, `create quota` and `label namespace`. The objects come from the context the command itself names. Without cluster access, export them first and pass the files:

```bash
kubectl get deploy,rs,sts,ds,jobs,cronjobs,pods,svc,ing,pvc,pdb,hpa,quota,limits -n shop -o yaml > shop.yaml
kubectl get ns,pv,nodes -o yaml > cluster.yaml
kube-noob plan -f shop.yaml -f cluster.yaml 'kubectl -n shop delete deploy web'
```

| Exit code | Verdict | Meaning |
|---|---|---|
| 0 | allow | Everything it needed was read, and nothing running loses its last pod, endpoint or volume |
| 1 | deny | Something breaks, is destroyed, or blocks the command |
| 5 | not determined | Something was not read, or it does not model the command |

A file can only show what it holds. When an export has no disruption budget in a namespace, `plan` cannot tell "none"
from "not exported", so it answers not determined and never allow. If you know the export holds everything in its
namespaces, say so with `--complete`; for a drain that means every namespace (`kubectl get pods -A -o yaml`). The answer is
then only as good as that. Reading the cluster with `--cluster-enabled` needs no such promise.

How often it is right, and every time it was not, is in [accuracy.md](accuracy.md): CI makes each prediction, does the
thing on a real cluster and compares.

What it does not see: clients that reach pods without a Service, custom resources in a namespace, and anything that
changes between the reading and the command.

#### What will this `helm upgrade` stop or delete?

```bash
helm get manifest web -n shop > now.yaml
helm template web ./chart -n shop --is-upgrade -f values.yaml > new.yaml
kube-noob --cluster-enabled plan 'helm upgrade web ./chart -n shop -f values.yaml' --current now.yaml --rendered new.yaml
```

Helm decides from the manifest the release has, the one the chart makes now, and what is there. It gives you the first
two, because kube-noob runs no chart and never reads the Secret that Helm keeps a release in. Then each object is merged
as Helm merges it, and the answer names what is rolled out, what the chart no longer has and is deleted (`keep` stays),
what somebody changed by hand and is set back, and what makes Helm refuse the whole upgrade:

- an object that is there already and belongs to no release or to another one;
- with Helm 4, a field of the chart that somebody else changed, such as the number of pods after `kubectl scale`. Helm 3
  sets it back without a word.

A hook that runs a Job before or after the upgrade is code that nobody has seen, so that is not determined, and so is a
kind of object that `plan` does not know and the upgrade deletes. It was held to real releases with Helm 3.19 and 4.0 on
Kubernetes 1.37: 18 upgrades with each went as predicted.

#### Will the evicted pods find another node?

`kubectl drain` does not say. A pod can be evicted, and its replacement then waits for a node that takes it. `plan`
applies the filters of the Kubernetes scheduler to every pod the drain evicts, and names each node's reason:

```bash
kube-noob --cluster-enabled plan 'kubectl drain worker-3 --ignore-daemonsets --delete-emptydir-data'
```

| What keeps a pod off a node | Read from |
|---|---|
| Taints and cordoned nodes | the node's taints, the pod's tolerations |
| `nodeSelector` and required node affinity | the node's labels and name |
| CPU, memory, ephemeral storage, the number of pods, devices | what the node can give, less what its pods request |
| Required anti-affinity, both ways, and required affinity | the pods on every node |
| Topology spread with `DoNotSchedule` | the pods and labels of every node, the drained one included |
| A volume that only some nodes reach | the volume's node affinity |
| A host port in use | the pods on the node |

A pod that no node takes is a deny. Pods of one workload are counted together, so "room for 2 of the 4" is said too. A
cluster autoscaler may add a node; that is not predicted. Another scheduler, a device claim, or a node that cannot be
read makes the answer not determined.

#### Does a quota let the new pods in?

`kubectl rollout restart` and `kubectl scale` report success, and a ResourceQuota then refuses the new pods. The only
sign is an event on a ReplicaSet. `plan` applies the API server's own quota rules to the pods the command needs:

```bash
kube-noob --cluster-enabled plan 'kubectl -n shop rollout restart deploy/web'
```

```text
new pods that are refused:
  - the restart of Deployment shop/web stops with 3 old and 0 new pods, and the old pods keep running: ResourceQuota
    compute: 3 of 3 pods used now
```

| Command | What it says |
|---|---|
| `scale` up | How many of the new pods are let in, and for a StatefulSet how many get their volume claims |
| `rollout restart` | Whether it gets through, and how many pods are lost on the way. With 3 replicas and the default settings it needs room for one more pod |
| `delete pod`, `drain` | Which pods are not made again |
| `create quota`, `patch quota` | Which workloads could not replace a pod they lose later. Nothing stops when a quota is cut, so nobody notices until a node goes |

It counts pods, CPU, memory, ephemeral storage, huge pages and extended resources, reads the scopes of the quota and the
defaults of a LimitRange, and says when a quota demands an amount that a container does not name. What makes the answer
not determined: a quota that was changed a moment ago, pods that are just stopping, pods that differ from their template
in a way that matters, resources set for a whole pod, and another workload that waits for the same room. It does not
check a LimitRange's own minimum and maximum, or limits an administrator sets for the whole cluster in the API server's
configuration.

#### What does this `kubectl apply` do to what is running?

`kubectl diff` shows which lines change. `plan` says what the change does:

```bash
kube-noob --cluster-enabled plan 'kubectl -n shop apply -f app.yaml'
kube-noob --cluster-enabled plan "kubectl -n shop patch deploy web --type merge -p '$PATCH'"
kube-noob --cluster-enabled plan 'kubectl -n shop set image deploy/web web=registry.example.com/web:2'
```

| The change | What it says |
|---|---|
| A new pod template | A rollout: how many pods are down at once, and whether the new pods fit the quota with what they ask for now |
| The file no longer names `replicas` | The API server sets 1. This is the usual accident when an autoscaler takes over |
| A Service with another selector, or pods with other labels | Whether the Service loses its last endpoint, for good or until the new pods are ready |
| A port that is renamed or taken away | Which Service, Ingress or HTTPRoute still sends to it |
| A merge patch with a list of containers | Which containers it takes out: a merge patch replaces the whole list |
| An autoscaler with other limits, or a size outside them | The pods that go, or that the size does not last |
| A quota | Which workloads could not replace a pod they lose |
| A claim, a StatefulSet, a Job | Fields the API server does not let you change |
| A StatefulSet with a pod that crashes | That nothing happens: by default its controller waits for that pod before it updates, adds or removes any, and a fixed template reaches the pod only once you delete it. `scale` and `rollout restart` say so too |

It works out the merge as kubectl does: the file, what was applied last, and what is there now. The files are read from
the working directory only. Objects of one command are judged with each other. A value that looks like a credential is
never shown or kept; whether it changes is still seen.

What is not judged: whether the program in the new pods works (image, command, memory it needs, probes), admission
policies, what the content of a ConfigMap or Secret does to the pods that mount it, and most of what the API server's
validation refuses (`kubectl apply --dry-run=server` asks it). These make the answer not determined and never an allow: a kind it does not model, such as
a Role or a custom resource; a Service or Ingress that sends somewhere else; a rollout that waits and
that the change can set going; `--server-side`, `--prune`, `--force`, `-k` and a JSON patch.

#### Can the new pods start at all?

`kubectl apply` prints `configured`, and the new pods wait for a node that does not exist or for a ConfigMap that nobody
made. `plan` says it before, with how many of the old pods stay:

```text
leaves pods with no node (Pending until one that takes them is there):
  - the restart of Deployment shop/web stops with 3 old and 0 new pods, and the old pods keep running: no node could take
    a new pod, even with nothing else on it: each of n1, n2, n3 has too little cpu left (6 asked, 2 free)
does not come up:
  - the restart of Deployment shop/web stops with 3 old and 0 new pods, and the old pods keep running: container web takes
    its environment from ConfigMap shop/web-config-v2, which is not there
```

| The change | What it says |
|---|---|
| New pods that fit on no node: CPU, memory, `nodeSelector`, required affinity, taints, spread | Deny, with each node's reason. Old pods that the rollout takes away first count as gone |
| A new workload that only waits for room | A note: it hurts nobody who runs |
| The same where an autoscaler is seen (Karpenter, cluster-autoscaler, Fargate, GKE Autopilot) | Not determined |
| A ConfigMap, Secret, key or claim that is not there | Deny: the new pods wait. `optional: true` is respected |
| A ServiceAccount or PriorityClass that is not there | Deny: the API server refuses the new pods |
| A ConfigMap that loses a key which a template needs | Deny: nothing stops now, and a pod that is lost does not start again |
| A disruption budget that lets no pod go | Deny: the next drain or upgrade hangs |
| A new claim whose StorageClass is not there | Deny, unless somebody made a volume with that class name |
| `automountServiceAccountToken: false` for an account that has rights | Not determined: whether its pods use the API is not seen |

What to know:

- What the same files make counts as there.
- "Not there" needs a complete reading. An export says so with `--complete`, and only for a kind of which it holds at
  least one: every namespace has a ConfigMap and a ServiceAccount of its own, so an export with none left them out. What a
  pod that has started uses already is not asked about again, so an export without them still answers for a new image.
- Secrets are never read from a cluster. A new name of one is not determined. In files only the names of Secrets and of
  their keys are looked at, and no value is kept.
- Without the nodes, a rollout that asks for more than now, or has other rules on where it runs, is not determined.
- From a live cluster the names of ConfigMaps and of their keys are read when a template names one or when one is applied.
  An account that may not read them gets "not determined" for a new name.

#### What does this admission webhook do to the cluster?

```bash
kube-noob --cluster-enabled plan 'kubectl apply -f guard.yaml'
```

```text
goes wrong at the next restart, drain or upgrade:
  - ValidatingWebhookConfiguration guard (guard.example.com) is answered by 1 ready pod of guard/guard, and while that
    does not answer the API server refuses starting its own pods, so it cannot come back by itself; ...
```

It is asked for a ValidatingWebhookConfiguration or MutatingWebhookConfiguration that is applied, patched or deleted,
with the rules of [`policy outage`](#what-happens-when-the-guardrail-itself-goes-down).

| The change | Verdict |
|---|---|
| Fails closed, and nothing answers it | Deny: from then on everything it matches is refused |
| Fails closed, is up, and would keep itself, kube-system or the nodes from coming back | Deny, unless it was so before |
| Fails closed, is up, and needs nothing of that | Allow, with what it refuses while it is down |
| Names no CA, and nothing says who fills one in | Not determined |
| Is called by URL, or has `matchConditions` | Not determined |
| Is deleted | Deny: what it would refuse is let in, or what it adds to pods is missing |
| Is deleted while nothing answers it | Allow: that is the way out of a lock-out |

#### Would it have said so in a real outage?

```bash
kube-noob lab
kube-noob lab skyscanner-2021-namespaces
```

`lab` holds six outages that companies wrote about, each rebuilt as a small cluster with the link to what they wrote. It
asks kube-noob about each as it would have been asked on that day, and says what of it kube-noob does not see. They are
in [examples/incidents](../examples/incidents), so you can change one and ask again.

#### Whom do the new pods push out?

A new workload with a higher priority on a full cluster makes the scheduler evict other pods, and `kubectl apply` says
nothing of it. With a default PriorityClass nobody even has to name one. `plan` says it for `apply` and `scale`:

```text
pushes out pods of a lower priority:
  - Deployment new/ingester asks for 2 new pods of priority 500, and the nodes have room for 0: the scheduler evicts
    pods of a lower priority to make more, from among those of shop/ingester
```

It says that somebody goes and from among whom; which ones is the scheduler's choice. New pods that would only wait are a
note and no deny, since they hurt nobody and your autoscaler may add a node. It needs the nodes, pods and PriorityClasses.

#### Who loses access when this role or binding goes?

`kubectl delete rolebinding` and an edited Role report success. What breaks shows later, as a 403 in the log of some
controller. `plan` reads roles, bindings and ServiceAccounts in `delete`, `apply` and `patch`:

```bash
kube-noob --cluster-enabled plan 'kubectl delete clusterrolebinding metrics-reader'
```

```text
takes away access that something running has:
  - ServiceAccount monitoring/agent may no longer list pods, nodes, and 6 pods run as it (monitoring/agent-2x9kq, ...)
```

A right counts as lost only when nothing else gives it: every other binding of the account and of its groups is taken
into account, and so are the ClusterRoles that collect the rules of others by label, such as `admin` and `view`. With
`--format json` each right is listed under `access`. Where a ServiceAccount is deleted, the tokens of the pods that run
as it end at once and no pod can be made again.

It is a deny when running pods hold a token of the account, and not determined for people and for accounts no pod runs
as, since who signs in from outside is not seen. The other way round, a change that gives somebody a right over the whole
cluster that leads to more is a deny as well: reading every Secret, making pods, a token for any account.

#### Which connections does this NetworkPolicy cut?

A policy is applied without a word, and the first sign of a missing rule is a timeout in another namespace. `plan` asks
for each workload and port whether the connection is allowed before and after the change:

```bash
kube-noob --cluster-enabled plan 'kubectl -n shop apply -f policy.yaml'
kube-noob --cluster-enabled plan 'kubectl -n shop delete networkpolicy db'
```

```text
breaks:
  - Deployment shop/web may no longer reach Service shop/db:5432, which its variable DB_HOST names
  - Deployment shop/web may no longer reach the cluster's DNS, so it cannot look up a name
```

The cluster does not record who uses a connection. So one that closes is said to break something only when there is a
sign that it is used: nobody at all may reach the Service any more, the pod's own variables, arguments or command name
it, an ingress controller sends to it, or it is DNS. Any other connection that closes is named, and the answer is not
determined. That is the usual answer for a first policy, since it closes addresses outside the cluster as well. Taking
away the last policy that holds a pod is a deny. What a rule adds is named and stops nothing. `--format json` lists the
connections under `connections`, with up to 20 ranges of addresses for each stretch of ports.

Pods are asked about one pair at a time. Addresses are compared as sets, so a range that gets smaller, an exception and
a range of ports that ends earlier are seen whatever they hold. IPv6 is left out when no pod has an IPv6 address.

What to know:

- It holds where the network plugin enforces NetworkPolicy. Flannel alone, for example, does not, and then nothing
  changes.
- Whether an `ipBlock` matches pods differs between plugins. Where a connection closes under one reading only, it is not
  determined.
- AdminNetworkPolicy, BaselineAdminNetworkPolicy and ClusterNetworkPolicy are read with it. The cluster-wide policies of
  Cilium and Calico are not judged and make the answer not determined. A CiliumNetworkPolicy in a namespace is not read.
- It asks about pods that run and about CronJobs. A port that neither a pod nor a Service names is not asked about, nor
  whether the only pod of a workload may reach itself. Nodes and pods on the host network count as addresses.
- When the same files change a Service, a workload or the labels of a namespace, the answer is not determined.
- Up to 40,000 pairs are asked about; more is not determined.
- From exported files it needs every namespace: `kubectl get pods,rs,svc,netpol,ns,cronjobs -A -o yaml`, and
  `--complete`.

#### Does Pod Security let the new pods in?

A namespace label with a stricter level leaves running pods alone, so nothing happens until one is lost and does not come
back. `kubectl` prints a warning and reports success. The same goes for a Deployment whose template the namespace does
not take: the rollout stops half way.

```bash
kube-noob --cluster-enabled plan 'kubectl label ns shop pod-security.kubernetes.io/enforce=restricted'
```

```text
cannot be made again once lost:
  - Deployment shop/web: a pod that is lost is not made again: Pod Security restricted:latest does not allow it: runAsNonRoot != true (container "web")
```

It is asked for `label namespace`, for every workload that `apply`, `patch` or `set image` gives another template, and for
every command that needs new pods: a restart, a scale-up, a deleted pod, a drain. A template that replaces no pod now
(`OnDelete`, a paused Deployment, a ReplicaSet, a CronJob) is asked about the pod it makes later. The rules are Kubernetes'
own, from v1.0 to v1.37, and agree with all 4,241 pods in its tests.

- The version of the API server is not read. It is taken to be no older than the newest kubelet, or 1.29 when no node can
  be read. Where the answer goes by it, it is not determined, also for a version the namespace names: an older API server
  takes its own.
- A webhook may change a pod on its way in, and OpenShift fills in what a pod does not say. A pod that runs and was made
  from the same template shows what was filled in, and the next one is taken to get the same as long as the template still
  leaves it out. Where something may change pods and none shows how, the answer is not determined.
- The labels of the namespace have to be read, and without them the answer is not determined for any command that needs new
  pods. An account of one namespace needs `get` on `namespaces` for it, which the chart's own Role does not give. Files need
  the namespace too, also with `--complete`: `kubectl get namespace shop -o yaml`.
- An exemption or another default in the API server's own configuration is not seen. `audit` and `warn` refuse nothing.

#### Does applying this file undo a fix somebody made in the cluster?

Someone raises a memory limit during an incident and does not change the file. The next `kubectl apply`, for another
reason, puts the old limit back and prints `configured`, as it does for any change.

```bash
kube-noob --cluster-enabled plan 'kubectl -n shop apply -f web.yaml'
```

```text
takes back what somebody changed since the last apply:
  - Deployment shop/web: spec.template.spec.containers[web].resources.limits.memory goes back from 2Gi to 512Mi (set by kubectl-edit, last seen 2026-12-20)
```

`plan` compares three things: the file, what was applied last (kept in an annotation of the object) and what is there. It
is a deny when the file says what it said the last time and the cluster says something else, and when a field that somebody
took out comes back.

- When the file changes the field too, a note says that the cluster has another value already.
- What somebody added and the file never named stays, and is not listed. A list whose items have no name, such as
  `tolerations` or the rules of a NetworkPolicy, is replaced as a whole, so an item somebody added there is taken back.
- What the file no longer names is taken out, and a note lists it.
- Who comes from the managers the API server writes down: `kubectl-edit` or `kubectl-set`, not the name of a person. The
  day is the last one on which that manager wrote anything to the object. Exported files have both only with
  `--show-managed-fields`.
- A value that changed while it was applied, by a webhook for instance, is a note. So is a field the API does not have.
- Values are shown for numbers, on and off, images, resources and the types of a Service or an update strategy. Of
  environment variables, annotations, labels and arguments only the name is.
- An autoscaler's number of replicas is not listed, since the autoscaler sets it again.
- An object that names no last apply was made in another way. Where the managers say who made it, what another set since is
  a deny. Where they do not, what the file overwrites is not determined. What somebody took out cannot be seen there.
- A ConfigMap, a Secret, a ServiceAccount and a Namespace are not compared, and `--server-side` is not modelled.

#### Can a pull request be stopped before it breaks what runs?

[`examples/plan-gate`](../examples/plan-gate/README.md) has a GitHub workflow to copy, the read-only account it needs, and
two changes to try without a cluster: both are valid and set a new image, and one of them takes the shop offline.

## Model builders

Build the corpus, score answers with the deterministic reward and export datasets: see [training](training.md).
