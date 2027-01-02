# What kube-noob cannot tell you

Most security tools document what they find. This page documents what they miss, because a finding you trust for the
wrong reason is worse than no finding. Everything here is a deliberate boundary, not a backlog item.

If you are evaluating kube-noob against another tool, read this page first and ask the other tool for its equivalent.

## The one-sentence version

kube-noob reads manifests. It can tell you what you **declared**. On its own it cannot tell you what your cluster
**runs**, and those differ for reasons that have nothing to do with the quality of the analysis. `posture contain`
narrows that gap only as far as the evidence you export reaches: it reads an audit log and the output of sensors you
already run (Falco, Tetragon, Hubble, CloudTrail). It runs no sensor unless you install its own small one
(`posture sensor`, optional), and a sensor that saw nothing is never counted as a pass.

## Four claims that are not the same thing

Treating these as interchangeable is the commonest way to over-read a clean report.

| Claim | What establishes it | Does kube-noob establish it? |
| --- | --- | --- |
| This is what the manifest declares | Static analysis of the files | Yes |
| The API server would accept this | Submitting it to a real API server | Partly — `admission review` evaluates offline, which is not the same as the server's answer |
| Admission actually enforces this | The full admission chain, in your cluster, in order | No |
| The workload behaves this way at runtime | Observation of the running cluster | No. `posture contain` reads the evidence your sensors and audit log exported; evidence can take a verdict away, and a quiet log or silent sensor never proves a behaviour |

A clean audit is evidence about the first row. It is not evidence about the fourth.

## What the portal does not do

- It answers from the files it is given. What changed in the cluster since is not in the answer, and a cluster saved more
  than seven days ago makes nothing safe.
- It keeps answers, names of files and what was found in them. Values of Secrets and of settings with a telling name are
  taken out, so a password in a setting called `X` can still be in an answer if a command printed it.
- A saved cluster is the same: values of Secrets and ConfigMaps, logins in addresses, and settings and arguments whose
  name says password, token, key or the like are taken out. A password under another name stays. Where a setting with such
  a name held the bare name of a Service, `plan` does not see that the workload needs it.
- Everybody who can sign in can use every saved cluster. Only who saved it, or an admin, replaces or removes it. Answers
  are for who asked only.
- "It holds everything" is believed unless the export itself says otherwise: no Namespace in it, objects of a namespace
  that is not there, or fewer pods than a workload says it has. An export that lacks something else is not noticed.
- For the questions that look for something (a file, a new hole, a capture, a log), an allow means that nothing was
  found in what was given. The page says "Nothing found" and not "Safe", and `safe` is `null`.
- Thirty wrong passwords from one address make that address wait for five minutes, so people behind one address can hold
  each other up. Behind a proxy the address is the last one in `X-Forwarded-For`: a proxy that does not write it makes
  everybody one address.
- It has users of its own. There is no single sign-on and no second factor: put it behind something that has both when
  more than a few people use it.
- It is one process on one machine, and works out two questions at once.

## What the admission webhook does not look at

`admission.enforce` denies what the webhook is sent and can judge. These are the requests it is not sent, or lets
through, and who can cause each one -- so that "enforced" is not read as more than it is.

| Not judged | Who can cause it |
|---|---|
| `kube-system`, `kube-public`, `kube-node-lease`, the release namespace, `admission.excludedNamespaces` | Whoever can create objects in those namespaces |
| `openshift` and `openshift-*`, only when `config.defaultPlatform` is in the OpenShift family AND the cluster served `config.openshift.io/v1` when the chart was installed | The platform's operators; OpenShift refuses those names to project requests. On Kubernetes nothing reserves them, so they are judged there even under the default `config.defaultPlatform: openshift`. A chart rendered with `helm template` and no `--api-versions config.openshift.io/v1` judges them on OpenShift too: the safe direction, and noisy, so pass the flag |
| A namespace labelled `kube-noob.io/admission=disabled` | Whoever can label a namespace |
| A Pod, ReplicaSet or Job made by kube-controller-manager's own controller from a Deployment, StatefulSet, DaemonSet, CronJob, ReplicaSet or Job | Nobody through the object: the test is `request.userInfo`, which the API server writes. Holding one of those identities takes a `kube-system` ServiceAccount token, the manager's certificate or the right to impersonate it. The owner was judged when it was created or changed; an owner that predates the rule keeps getting its Pods, as an update keeps its old findings |
| An object being deleted (`deletionTimestamp`, on an update) | Nobody: the API server sets and clears that field |
| A finding the old object already had, on an update | By design: turning a rule on never freezes a workload that already breaks it |
| A kind no rule reads, or a rule that declined | Admitted with a warning that says the object was not fully audited (G337) |
| Any request, while the webhook is down, unreachable or slower than `admission.timeoutSeconds`, with `admission.failurePolicy: Ignore` (the default) | Whoever can make it so -- and nothing in the response says it happened. `Ignore` is availability, `Fail` is enforcement; with `Fail` such a request is refused |

What the webhook is sent and does not evaluate is a different case, and is never an admission that looks like a
pass. A request over 4 MB, an object of more than 20,000 values (mappings, lists and scalars; about 4,000 minimal
containers), an evaluation that raised, or one not finished at three fifths of `admission.timeoutSeconds` is
answered "not evaluated": with a rule enforced that is a denial with the reason, in warn mode an admission with a
warning. So a legitimate object past the budget cannot be created in a namespace where a rule is enforced until
an administrator excludes the namespace; `kube-noob audit` reads an object of any size. The budget counts values,
not bytes: on the build machine an object at the budget takes about half a second and an update about one.

`ownerReferences` is not on that list. Until G440 a Pod that named any owner was skipped, with a rule enforced.


`kube-noob policy generate` emits admission policies for about half the rules on Kubernetes and rather more on
OpenShift, and lists the rest in the header of every generated file with the reason for each. The table below is
generated by `scripts/doc_numbers.py`, so it moves when the rules do. How many depends on the platform, because several rules are OpenShift
specific and generate there but have nothing to match on plain Kubernetes:

| Platform | Rules generated | Not generated |
| --- | --- | --- |
| kubernetes | 52 | 55 |
| openshift 4.20 | 59 | 48 |

Run `kube-noob policy generate --platform <your platform>` and read the header for the list that applies to you.
The reasons fall into three honest categories:

- **The API server already refuses it.** Generating a policy would duplicate a check the cluster performs anyway.
- **The rule needs objects admission cannot see.** Admission evaluates one object. "No NetworkPolicy selects this
  workload" is a fact about a namespace, not about the object being admitted. `kube-noob audit` checks these over the
  whole bundle instead.
- **The rule belongs in CI, not at admission.** A secret committed to Git is a property of the repository. Every
  Secret in a running cluster carries its data legitimately.

This is not a coverage gap being explained away. The rules on that list are ones an admission policy *should not*
implement, and a tool that generated a policy for every rule would be producing policies that are wrong. (The two
counts that used to be in this sentence are gone on purpose: they were hand-kept, they were platform-dependent, and
one of them was still 78 when the code had 89 rules. The command's own header counts them for your platform.)

## Network reachability: a policy verdict is not a packet

`kube-noob policy reach` evaluates AdminNetworkPolicy, NetworkPolicy and BaselineAdminNetworkPolicy in cluster
precedence order and names the tier, policy and rule that decided. That is a statement about **declared policy**.

It is not a statement that a packet will or will not arrive. Three separate things must hold, and kube-noob can only
speak to the first:

1. **Policy decision** — what the declared policies permit. kube-noob answers this.
2. **Enforcement capability** — whether the installed network plugin actually enforces those semantics. Kubernetes
   requires a supporting plugin for NetworkPolicy to do anything at all; installing policy objects on a cluster whose
   CNI ignores them restricts nothing. For the two admin tiers kube-noob now answers part of this when you name the
   CNI: `--cni calico:3.32` reports every `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` in the input as not
   enforced (Calico removed support in 3.32 and stops applying them silently) and lets the NetworkPolicies decide,
   and a CNI whose support is undocumented makes the verdict `undetermined`. NetworkPolicy enforcement itself is
   still outside what kube-noob can see.
3. **Observed connectivity** — whether a connection actually succeeded. That needs the running cluster.

Where kube-noob cannot see a policy that could change the answer — a ClusterNetworkPolicy, a Cilium or Calico
cluster-scoped policy, a pod on the host network, an egress firewall outside the cluster — it returns
**UNDETERMINED** and names what it could not read. It does not return `allowed`.

That matters more than it sounds. A checker that evaluates the NetworkPolicies it can see and stays quiet about the
rest gives you a confident answer that is wrong in exactly the environments where cluster-wide guardrails exist. An
`allowed` that silently ignored an unread policy is not a weaker answer than UNDETERMINED; it is a false one.

The same rule applies to malformed input: a policy document that cannot be parsed is **not** the same as a policy
that does not exist. Skipping it would make the computed connectivity more permissive than reality.

## How much one run reads

`kube-noob audit`, `validate`, `fix`, `gate`, `verify`, `helm-audit`, `posture scan` and every other command that
reads manifests from `-f`, a directory or standard input read at most **16,000,000 bytes in one run**, all the
files together. The MCP tools and the REST routes take at most **1,000,000 characters in one argument**, which is
a request-size guard and is not the command line's limit: until 0.11.1 it was, and a chart that ships its CRDs as
templates (cloudnative-pg, argo-cd, external-secrets, kyverno) could not be audited from its own render.

The 16,000,000 is measured. Of the 25 charts in `bench/charts.yaml` the largest render is kyverno 3.10.0 at
5,916,202 bytes; the limit is 2.7 times that. An audit of 15.3 MB took 53 seconds and 361 MB of memory on a
laptop, so the limit is a bound on time and memory and not a statement about what a chart should be.

Over either limit **nothing is read**. The command exits 4 (a tool call is an error) with one line: the size, the
limit, and what to do -- split the input, or audit the chart by part with `helm template --show-only`. A limit
that cut the text instead would audit the objects before the cut and say nothing of the rest, so no limit here
cuts manifest text. Two other limits can refuse an input that is under the size: more than 1,000 YAML documents
in one run (every item of every list counts; `posture contain` has its own budget, below), and more than 2,000
files under one directory given to `gate` or `verify`.

### `posture contain` has budgets of its own

A containment review is meant to read a whole cluster, and the 1,000 objects every other command reads refused
that: OpenShift's ClusterRoles alone are more. `posture contain` reads at most **5,000 objects** by default, and
`--max-objects` sets anything from 1 to **50,000** -- the attack-path inventory every containment reader is built
on refuses more, so a higher number would only move the refusal. Its budgets are independent, and each refuses:

| Budget | Default | Raise it with | Most |
|---|---|---|---|
| objects (every item of every list) | 5,000 | `--max-objects N` | 50,000 |
| YAML nodes (anchors and aliases expanded) | 500 per object | `--max-objects` | 25,000,000 |
| bytes of manifest text, every file together | 32,000,000 | `--max-bytes N` | 256,000,000 |
| seconds | 180 | `--time-budget SECONDS` | 3,600 |
| seconds, with `--fix` | 900 | `--time-budget SECONDS` | 3,600 |

The time budget is a deadline read between phases, once per workload in each reader, every 1,024 nodes while a
`kind: List` is parsed (a whole-cluster export is one List per kind, so one document), every 1,024 lines of an
audit log or a sensor's output and before each CloudTrail file and each file of `--evidence` -- never a signal or a
thread, so a refusal is raised where the run stands, and names what it was reading. Time spent waiting for
standard input is not counted. Every page is rendered before anything is written and the deadline is read once
more after it. Whatever runs out, the command exits 4 with one line naming the budget, the limit and what was
observed, and writes **nothing**: no report in any format, no SARIF, no OSCAL, no `--fix` file, no receipt. An
exhausted budget is never a verdict on the part that fitted, and a budget that runs out while a profile, an audit
policy or a file of evidence is read is that refusal, never "not readable". A budget outside its range is a usage
error (exit 2), before anything is read. The MCP tool `containment_assess` reads under the same defaults (the
larger time budget with `fix`), and its argument under the 1,000,000-character request cap; it has no argument
that raises them, and its refusal says so in its own words. `kube-noob collect --max-objects N` stops its script
at N objects and puts `--max-objects N` in the contain command it prints.

Memory is measured and not enforced. The one portable reading without a new dependency, `resource.getrusage`, is
the process's high-water mark for its whole life (in the MCP server an earlier call's peak would refuse every
later call), is not available on Windows, and read after a phase can only report an allocation that already
happened, never stop it. The object, node and byte budgets bound it instead.

The defaults are measured, not guessed. `python scripts/bench_contain.py run --shape SHAPE --sizes ... --runs 3`
writes deterministic synthetic bundles the way `kube-noob collect` writes an export (one `kind: List` per kind)
and times the real command line in a child process, with its peak resident memory from `os.wait4`. On the build
machine (2 CPUs, about 7 GB, CPython 3.13, another test run sharing it), median and maximum of the runs each row
counts (three, or one for the two largest, which were measured again for G528):

<!-- bench:contain -->
| Shape | Flags | Objects | Bytes | Runs | Seconds (median, max) | Peak RSS MB (median, max) | Exit |
|---|---|---|---|---|---|---|---|
| realistic | - | 1,000 | 1,121,796 | 3 | 5.9, 5.9 | 102, 103 | 1 |
| realistic | - | 5,000 | 5,738,752 | 3 | 34.5, 36.1 | 302, 302 | 1 |
| realistic | - | 10,000 | 11,526,175 | 3 | 90.6, 96.8 | 555, 555 | 1 |
| realistic | - | 20,000 | 23,056,545 | 1 | 212.6, 212.6 | 1,061, 1,061 | 1 |
| realistic | `--fix` | 1,000 | 1,121,796 | 3 | 27.7, 27.9 | 189, 189 | 1 |
| realistic | `--fix` | 3,000 | 3,453,090 | 3 | 95.8, 96.7 | 521, 521 | 1 |
| realistic | `--fix` | 5,000 | 5,738,752 | 3 | 174.1, 177.1 | 875, 878 | 1 |
| realistic | `--fix` `--receipt` | 1,000 | 1,121,796 | 3 | 37.4, 38.8 | 189, 189 | 1 |
| realistic | `--fix` `--receipt` | 3,000 | 3,453,090 | 3 | 128.0, 132.3 | 521, 522 | 1 |
| realistic | `--fix` `--receipt` | 5,000 | 5,738,752 | 3 | 234.5, 235.8 | 875, 875 | 1 |
| huge | - | 8 | 13,420,794 | 3 | 11.8, 13.2 | 203, 203 | 1 |
| tiny | - | 1,000 | 99,611 | 3 | 1.0, 1.5 | 61, 61 | 1 |
| tiny | - | 5,000 | 459,605 | 3 | 3.0, 3.4 | 101, 101 | 1 |
| tiny | - | 10,000 | 909,605 | 3 | 6.3, 6.5 | 152, 152 | 1 |
| tiny | - | 20,000 | 1,819,599 | 3 | 8.6, 8.8 | 253, 253 | 1 |
| fanout | - | 999 | 329,132 | 3 | 2.0, 2.3 | 69, 69 | 1 |
| fanout | - | 4,999 | 1,607,132 | 3 | 7.3, 7.4 | 147, 147 | 1 |
| fanout | - | 9,999 | 3,204,632 | 3 | 14.6, 16.3 | 245, 245 | 1 |
| fanout | - | 19,999 | 6,399,632 | 3 | 20.7, 20.9 | 440, 440 | 1 |
| namespaces | - | 999 | 895,234 | 3 | 6.1, 7.0 | 104, 104 | 5 |
| namespaces | - | 4,998 | 4,478,537 | 3 | 35.1, 38.5 | 310, 311 | 5 |
| namespaces | - | 9,999 | 8,959,594 | 3 | 117.6, 128.7 | 570, 571 | 5 |
| namespaces | - | 19,998 | 17,919,137 | 1 | 293.2, 293.2 | 1,096, 1,096 | 5 |
<!-- /bench:contain -->

The default object budget is the largest measured size of the realistic mix -- an OpenShift-like export of
namespaces of Deployments with their ReplicaSets and running Pods, ServiceAccounts, Services, NetworkPolicies,
Roles and bindings, and ClusterRoles, ClusterRoleBindings and Nodes -- that took under 60 seconds and 2 GB:
5,000 objects, in 35 seconds and 302 MB. 10,000 took 91 seconds. 20,000 of these objects is 23 MB, which the
16,000,000 bytes this command shared with every other until G528 refused before one object was counted, whatever
`--max-objects` said; under its own byte budget it took 213 seconds and
1,061 MB. With `--fix` and a receipt of the fix, 5,000 objects took 234 seconds: remediation reads the manifests
again after each pass and the receipt reads the fixed ones, so `--fix` gets the larger time budget. Each default
time budget is at least three times the slowest recorded run it covers (`tests/test_containment_limits.py` holds
them to `bench/contain.json`), and a larger `--max-objects` needs a larger `--time-budget`.

The byte budget is sized from the same record. The realistic mix measures 1,148 bytes an object at 5,000 and
1,153 at 20,000, and a real export carries more than the synthetic one -- status, annotations, a last-applied
configuration -- so the budget allows 6,400 bytes an object: 32,000,000 for the default 5,000 objects, which also
reads the 23 MB above without a flag. A byte budget below what the object budget admits would only refuse first,
which is what the shared cap did. Bytes alone are cheap and objects are not: the 5,000-object bundle with a
5,200-byte annotation added to every object (32 MB) took 42 seconds and 389 MB where the same objects without it
took 28 seconds and 306 MB, measured once each on the same machine. `--max-bytes` goes up to 256,000,000, which is
50,000 objects at 5,120 bytes each; the same 5,000 objects padded to 255,842,942 bytes took
140 seconds and 1,060 MB, and one byte over the ceiling was refused in a second. Memory at
both ceilings together -- 50,000 objects in 256 MB -- was not measured: at the 53 MB per 1,000 objects of the
realistic mix it would be near 3 GB, so raise the two with the machine in mind. Other commands are unchanged: they
read 16,000,000 bytes and 1,000 objects.

Files given with `-f` are refused by their sizes together, before any of them is read: a file one byte over the
ceiling used to be read whole (563 MB of memory) to be refused. A directory is counted file by file as it is
walked, and standard input once it has been read. The byte budget counts manifests only. Evidence has bounds of
its own: an audit log and a sensor's output are read a line at a time and held to `--time-budget`, not to a size;
a CloudTrail file, or any file of `--evidence`, is refused past 512 MiB expanded; an audit policy found in
`--evidence` past 1 MiB; and `--evidence` past 1,000 files.

The adversarial shapes: `tiny` is that many minimal ServiceAccounts; `fanout` binds one workload's ServiceAccount
from half the objects, each binding to a Role of its own; `namespaces` is a third Namespaces, a third
NetworkPolicies and a third Pods, one of each per namespace; `huge` is eight objects near the byte cap. The
many-namespaces shape is the slowest per object (293 seconds and 1,096 MB at 19,998 objects, over the default time
budget, so it needs `--time-budget`); none was refused for its shape. Until G528 the two over 16,000,000 bytes were
refused for their size before anything was parsed, and the byte cap, not the object count, was what a large
cluster met first. Time is what it meets first now: past 10,000 objects of the realistic mix a review needs a
larger `--time-budget`, or is done by namespace (`kube-noob collect --namespace`), knowing that a namespace-scoped
collection never lets a profile accept `rbac-input-complete`.

The numbers here are the record in `bench/contain.json`, which `python scripts/bench_contain.py run --record
bench/contain.json` writes; `scripts/doc_numbers.py` renders the table from it and holds every number quoted above
to it, and never runs the benchmark, whose times belong to the machine that ran it.

## The knowledge ceiling

Rules are checked against Kubernetes versions up to a recorded ceiling (`CHECKED_THROUGH` in
`src/kube_noob/catalog.py`). Ask for a version beyond it and the report says so, in the output, rather than answering
confidently for a version nobody verified.

An absent warning means the version was checked. It does not mean the cluster matches the manifest.

## What is never read

kube-noob does not read Secret data, and no flag enables it. A rule about secret material therefore reasons about
*references* — a literal value in an env var, a missing `secretKeyRef` — never about the value itself. A finding will
name the field; it will not print the credential.

`kube-noob plan` and `vuln patch` look whether a Secret that a template names is there, in files you exported and never in
a cluster. They keep the names of Secrets and of their keys, and no value.

`kube-noob credentials rotate` does the same and keeps the times of a Secret too. It cannot see a program that asks the
API for the Secret and is not told its name in a manifest, a program that took the value from another program, or a copy outside of the cluster. It does
not know whether a program reads a mounted file again: it asks, and you answer with `--rereads`.
`kube-noob credentials list` says that a file holds the values of a Secret and does not look at them, so the same
password in a Secret and in a ConfigMap is two entries. It knows a password by the name of its setting or by its shape.
One that stands alone in a text, such as in a note, is not found. In source code a password is found where it stands in
quotes behind a name that says so. A chart is read as text until `helm template` has made manifests of it, and a packed
one is named and not opened.

## What `plan` and `vuln patch` cannot say of new pods

They say when a new pod cannot start for want of a node or of something it names. That it starts is not said:

- Whether the image can be pulled and its program works, whether its probes pass, and whether its memory limit is enough
  for what it does.
- Whether a cloud adds a node for it, where no autoscaler is seen in the cluster. A rollout in a full cluster is then a
  deny that the cloud may put right.
- What the content of a ConfigMap does to the program that reads it. A Corefile with a mistake in it is not found.
- Whether a volume can be attached to the node a new pod goes to, and how many volumes a node may attach.
- What a webhook for mutation changes in a pod on its way in, and whether the certificate of a webhook is the one its CA
  signed.

## Out of scope entirely

Not gaps to be filled later. Different tools:

| Not covered | Use instead |
| --- | --- |
| Watching system calls, files and connections as they happen | Falco, Tetragon, and the commercial runtime products. kube-noob reads what they export ([runtime-security.md](runtime-security.md)). Its own optional sensor knows which programs start, and nothing else |
| What is inside encrypted traffic, or in the memory of a program | Nothing here. `posture packets` and `posture threads` say where they could not look |
| Cloud IAM, VPC and managed control-plane posture | A CSPM |
| Helm's own error messages and template line numbers | Nothing, currently — the broken line numbers originate in Helm's renderer, and a tool reading post-render output inherits them. kube-noob audits the rendered manifests and says so. |
| Whether a cluster is compliant with a framework | A mapping is not an attestation. See below. |

### The sensor, the packets and the memory: what gets past them

- **`posture sensor`** hears of a program when its file is opened to be run. A script handed to a shell is a start of the
  shell, a program handed to `ld.so` is a start of the loader, and a program without a file raises nothing until a sweep
  finds it, which is up to 10 seconds later and not at all when it has ended by then. The first programs of a container,
  before the sensor has found it (up to a second), are found late in the same way.
- **`posture sensor --refuse`** stops only the start of what was written after the container began. An interpreter that is
  in the image can still run a script that is not. It fails open: when it hangs, starts in those containers wait up to
  about two seconds and then go on, and it says that it no longer refuses. If the whole pod of the sensor is frozen, they
  wait until it is not. A node that starts very much at once is held off by a fixed number of starts that may wait: what
  does not fit is let through where nothing is refused, and counted as lost in the log. It was tried on Linux 6.18 with runc and overlayfs, and not on a cluster, CRI-O or OpenShift.
- **`posture threads`** sees one moment, and does not read memory. In Java, Node and .NET it finds foreign code only
  while a thread of it waits in the kernel.
- **`posture packets`** sees what the capture holds. DNS inside HTTPS looks like HTTPS, and QUIC is not opened.
  For a connection that is older than the capture it does not know who began it, so it only says when the policies allow
  it in neither direction. A part of a path that is no plain word is written as "(not shown)", because it may be a token.

`kube-noob vuln scan` finds known holes in an image by its own reading. How right it is on real images, beside Trivy and
Grype and by somebody else's word, is in [scan-accuracy.md](scan-accuracy.md). For Red Hat and SUSE nobody has judged it
yet, and their data hold no hole that they have not fixed. A jar without Maven coordinates is known by its manifest, its
name and its classes, which whoever built it wrote: Trivy's index of checksums knows more of them.

`kube-noob vuln verdict` does not take vulnerability matching away from Trivy or Grype. It reads a report they already
wrote and says whether a change of image is allowed, refused, or not determined. An empty report is not determined.

`kube-noob rhacs` answers RHACS's policies from files and is as good as they are. A scanner's report that was made with
a filter does not say so. Tetragon and Hubble do not write down all that they missed. It keeps no alerts between runs,
does not follow a cluster by itself and does not scan nodes. A program that is killed by its name runs under another.

`kube-noob findings` knows what the reports it is given say. A scanner that was run with a filter (`--severity`,
`--ignore-unfixed`) does not say so in its report, and what the filter hides looks fixed. Where one tag of an image was
known, a scan of another takes its place, and whether the old one still runs is a question for `vuln coverage`. Two
people who bring the file up to date at once overwrite each other: keep it in one pipeline.

## Compliance mappings are evidence, not conclusions

kube-noob maps findings to NIST SP 800-53 controls and names the matching RHACS policies. That is traceable technical
evidence an assessor can follow to a control.

It is not a statement that your organization satisfies that control. Most controls have organizational and process
components that no manifest contains. A tool that told you otherwise would be selling you a risk, not reducing one.

## Why this page exists

The three-valued verdict, the documented 31, and the knowledge ceiling are the same design decision applied in three
places: say what you do not know, in the output, where it cannot be missed. This page is that decision applied to the
product as a whole.

If something on this page is wrong, that is a bug worth reporting.
