# Runtime security: what kube-noob assesses, from the image to what ran

This guide is for two readers. A **security buyer** wants to know which attacks kube-noob addresses and what
evidence each answer rests on. An **operator** wants the command for each step. Both get the same list: the tables
at the end are generated from the controls catalogue the code holds (`kube-noob posture controls`), so they cannot
name a control the code does not run.

Everything here is offline. kube-noob reads files you give it -- a Containerfile, manifests, a cluster export, an
audit log, a sensor's output -- and runs no agent, no sensor and nothing in the cluster. Where a command offers
`--live`, it is an opt-in, read-only read that never reads a Secret.

## The doctrine

Two rules hold every answer below up:

- **An absence is never a pass.** An objective nobody evaluated, an objective with no edges, a file no reader
  could read and a log that shows nothing are each *undetermined*, never *contained*. A check that looked at
  nothing has not passed.
- **Evidence can only take a verdict away.** An audit log, a sensor's alerts or a CloudTrail exchange can turn
  *contained* into *undetermined* or *not contained*. A quiet log, a silent sensor and an unfired tripwire never
  improve a verdict.
- **An attack that was seen is a verdict, not a gap (G537).** One pod's steps, in the order an intrusion takes them,
  with somebody seen inside that pod, make its workload *not contained*: a verdict was reached, and it is not a pass.
  A source that cannot show it lost nothing may be missing events; that does not make the events it holds false, so
  it never turns a seen attack back into *undetermined*. What that source alone would have cleared stays
  undetermined, and the report says why.

`posture contain` exits 0 when every workload is contained, 1 when a path out is proven -- in the configuration, or
as a proven attack sequence in a pod -- 5 when the answer is undetermined or two readings contradict each other, or
the evidence was missing or could not prove what it needed to, and 4 when the profile or the input was refused.

## Four surfaces, in the order an artifact meets them

### 1. The image

`build audit` reads a Containerfile, the build context `COPY` takes from, and the built image as an OCI layout on
disk (`skopeo copy docker://IMAGE oci:DIR`, `podman save --format oci-dir`). Nothing is pulled or extracted. It
finds an unpinned base image, a download piped into a shell, a credential in the Containerfile, the context, the
image's config, its history or a layer (including one a later layer deleted), a root user and a working directory
under `/proc`.

```bash
kube-noob build audit -f Containerfile --context . --image-layout image-oci
```

### 2. The spec or deployment

`audit` runs the rule catalogue over manifests or a rendered chart: pod security settings, RBAC grants,
credentials written into manifests, network exposure and policy, image and operator supply chain, storage, and
correctness. `gate` is the same audit as a CI step (SARIF, a Markdown summary), `verify` checks a change before it
is applied, and `fix` writes the deterministic fixes.

```bash
kube-noob audit -f k8s/
kube-noob gate -f k8s/ --sarif gate.sarif
kube-noob verify --command "kubectl apply -f k8s/ -n shop"
kube-noob fix -f k8s/ -o fixed.yaml
```

### 3. The cluster export

The same objects as the cluster holds them -- an export of `kubectl get -o yaml`, Pods with their status --
answer questions a spec cannot. `posture scan` ranks attack paths from what is exposed (a Route, an Ingress, a
LoadBalancer or NodePort Service) to what the pods behind it can do. `posture reach` follows one workload: its
token, the bindings that name it, the Secrets it may read (names, never contents) and the node when it can escape.
`posture contain` asks of every workload whether any path out of it is open.

```bash
kube-noob posture scan -f cluster-export/
kube-noob posture reach deployment/web -n shop -f cluster-export/
kube-noob posture contain -f cluster-export/ --profile profile.yaml
```

### 4. Runtime evidence

What happened while it ran, from files the operator already has: the API server's audit log and the audit policy
that wrote it, a runtime sensor's output, and CloudTrail. Each can take a verdict away; none can give one.

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --audit-log audit.log --audit-policy audit-policy.yaml --sensor-events falco.json --cloud-events cloudtrail.json --cloud-cluster prod
```

## Containment: eight objectives per workload

A workload is contained when every path from code running in its pods to something outside its boundary has been
followed and none leads out. Each path is an edge that holds, is absent, or is undetermined, and every absent edge
names the assumption it rests on. Five objectives are required (RC-1 to RC-5): a workload missing one is
undetermined. RC-6 to RC-8 are optional, and each one a reader reports counts, except RC-6, which is evidence-only
and never decides on its own. The eight objectives, each with its question, what it checks, the assumptions it
closes under and the evidence that can take it away, are in the generated tables under
[the controls catalogue](#the-controls-catalogue).

An absent edge that rests on an assumption closes only when a **containment profile** accepts that assumption, and
every report lists the assumptions it used. Without a profile, none are accepted:

```yaml
apiVersion: kube-noob.dev/v1alpha1
kind: ContainmentProfile
metadata: {name: payments}
spec:
  acceptedAssumptions:
    - rbac-input-complete
    - cni-enforces-networkpolicy
  boundary:
    - Deployment/payments/ledger
```

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --format html
```

### How much one review reads

`posture contain` has budgets of its own, not the 1,000 objects every other command reads: 5,000 objects by
default (every item of every list counts; `--max-objects` up to 50,000), a YAML node budget scaled with it,
32,000,000 bytes of manifest text (`--max-bytes` up to 256,000,000; its own budget since G528, where every other
command reads 16,000,000), and 180 seconds (`--time-budget`, up to 3,600; 900 with `--fix`, which re-reads
the manifests after each pass), evidence included. Files over the byte budget are refused by their size, before
one is read, and it counts manifests, not evidence. Whatever runs out, the review
exits 4 with one line naming the budget, the limit and what was observed, and nothing else is written -- no
report, no SARIF or OSCAL, no `--fix` file, no receipt: an exhausted budget is never a verdict on the part that
fitted. Memory is measured, not enforced. The measurements behind the defaults are in
[What kube-noob cannot tell you](limits.md#posture-contain-has-budgets-of-its-own).

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --max-objects 10000 --time-budget 600
```

### Export the verdict: SARIF and OSCAL

The same report as two documents an authorization package takes, with the NIST SP 800-53 Rev. 5 controls each
objective gives evidence about (the table is under [the controls catalogue](#the-controls-catalogue), and
`kube-noob posture controls --format json` prints it per control under `nist`):

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --format sarif > contain.sarif
kube-noob posture contain -f cluster-export/ --profile profile.yaml --oscal > contain-oscal.json
```

- **SARIF 2.1.0** (`--format sarif`): one rule per objective RC-1 to RC-8, and one per runtime control whose
  evidence wrote an edge, each with a `security-severity`. One result per workload objective that is not contained,
  every one an `error`, so a code-scanning check does not stay green on an exit-5 report: `not-contained` names each
  path that holds under `relatedLocations` and `properties.paths`; `undetermined` (and `contradicted`, and
  `not evaluated`) has a message that starts `Undetermined:`, and `properties.state` says which. What leaves the
  whole report undetermined (an object refused, an evidence file nobody read, no workload, a workload whose verdict
  none of its objectives explains) is a result under `kube-noob/containment-undetermined`. A workload is located in
  its file, a file inside a `-f` directory included, only when the input holds its name once. A contained workload writes no result: `runs[0].invocations[0]` carries
  `exitCode` and, under `properties`, the report's `verdict`, every workload's verdict and the count of workload
  objectives by state, so an empty `results` is read beside the verdict and never instead of it.
- **OSCAL 1.2.3 assessment-results** (`--oscal`, `--oscal-import-ap HREF`): one observation per workload objective,
  whose `state` property is the report's word. One finding per NIST SP 800-53 control: `not-satisfied` when a mapped
  objective has a proven path out, `satisfied` only when every mapped workload objective is contained and nothing
  about the report is undetermined -- one undetermined objective on any workload, or one report-level gap, and no
  control is satisfied. A control that is not determined gets no finding: it is under `exclude-controls` and in a
  `control-not-determined` property. Findings come from the objectives' rows only: a runtime control's own 800-53
  ids (RUN-SENSOR's, RUN-KERNEL's) are on its SARIF rule, and in OSCAL an observation names the runtime control whose
  evidence wrote it in a `runtime-control` property. A finding names only the objectives that have a row; RC-8, which is written
  only for a workload with a cloud identity, is listed as `containment-objective-not-reported` where none has one.
  With `--collected-at` every timestamp is that time and the document is the same bytes on every run; without it
  they are the wall clock, and the `clock` property says which.

In both documents:

- **A deficiency and an evidence gap are different things.** `classification` is `deficiency` for a proven path out
  and `evidence-gap` for an objective that is undetermined, contradicted or not evaluated. Both fail a check in
  SARIF; only a deficiency is a `not-satisfied` finding in OSCAL. A gap is something to supply, not a weakness to
  plan a remediation for.
- **Every reason is a record.** SARIF `properties.reasonDetails` and the OSCAL `reason` properties give each
  reason's kind (`path-out`, `assumption-not-accepted`, `evidence-undetermined`, `path-not-followed`,
  `no-path-followed`, `not-evaluated`, `readings-disagree`), the path it is about, the assumptions nobody accepted,
  and the source it was read from with its locator and SHA-256. Every reason of every objective is there: the
  report's own list stops at 50 per workload and says how many it withheld (`reasonsWithheld`).
- **The run is identified by what it read.** `runId` (SARIF `automationDetails.guid`, OSCAL `run-id`) is a v5 uuid
  over the manifests' digest, every evidence digest, the whole profile, `--collected-at`, `--cloud-cluster`, the
  canary, the image and audit-policy digests, every objective's state and the release; the digests are beside it.
  SARIF holds no clock, and every uuid in the OSCAL document is derived from content.

The exit code is the report's in both. `--fix` is refused with either, because neither carries its remediation
section.

## Lateral movement

A pod that cannot reach the internet, its node or the API server is still not contained if it can move sideways.
kube-noob follows four ways:

- **Peers.** A pod an egress rule selects, whose own ingress does not deny the port, is a peer; so is a pod that
  mounts a claim this pod can write. A contained peer adds nothing. A peer that is not contained leaves this pod
  undetermined -- never proven, because an open connection is not a takeover. A pod reached through the API server
  (proxy, port-forward) is followed as a peer too. A destination you know is inside goes in the profile's
  `spec.boundary`, and the report lists it.
- **A token used from elsewhere.** A bound ServiceAccount token names its pod in every audit event it makes. Given
  Pods exported with their status, a request with that token from an address that is neither the pod's nor its
  node's takes the workload's verdict away (RC-2). A pod's status is written through `pods/status`, so its exported
  address is held against the rest of the input first: its Node's pod CIDR and addresses (export the Nodes), the
  addresses Hubble saw it use, and any `pods/status` write by anybody but its own kubelet. Where they disagree, its
  token use is undetermined; where nothing corroborates the address, the pod is listed under `addressesUnchecked`
  (G542).
  A token that names no pod (a legacy Secret token, or one a TokenRequest minted with no bound object) carries only
  the account, with every right the workload's pods hold. Used from an address that is no pod's running as that
  account nor their node's, or from one nothing places, it leaves RC-2 undetermined and is listed under
  `tokenUse.unbound` (G549). The control plane's own controllers in `kube-system` and `openshift-infra` are not read.
  Pod IPs are reused, so a pod's own address counts as its own only from its `status.startTime` (G557): a request
  from that address before then came from whatever pod held it, and a request from a pod's address before it started
  does not show that the log sees where requests come from. Its node's addresses count at any time.
  A node's address is a pod token's home because a CNI that masquerades pod traffic makes every request the pod
  makes come from the node. Where the same pod's token reached the API server from the pod's own address once it had
  started, its traffic is not masqueraded, and a request from its node is something on the node holding the pod's
  token: RC-2 is undetermined (G558). A pod on the host network has no address of its own and is not affected.
- **The evidence itself.** Deleting the Falco or Tetragon DaemonSet, patching its rules, deleting a TracingPolicy or lowering OpenShift's audit profile is an API request, so the audit log holds it. Each one that was not refused is listed under `runtime.tamper`, makes that source incomplete and the report undetermined (G544): a blinded sensor's silence is never a pass.
- **Deputies.** Writing a Tekton `TaskRun` or a Flux `Kustomization` makes a controller act with its own rights.
  Each such right is named with the setting that closes it, and left undetermined.
- **The node.** An escape (RC-1) reaches the node's credentials and the token of every pod scheduled beside it
  (RC-7).

A flow the dataplane let out of a reviewed pod (Hubble, GKE Dataplane V2, OVN-Kubernetes ACL logs) to the metadata
endpoint, the API server, the internet or a kubelet takes the verdict away, and where the log shows the connection was
made it is a path out that was used. For Hubble that is a `FORWARDED` flow, an `AUDIT` one (let through in
policy-audit mode) and a `REDIRECTED` one (sent to Cilium's proxy); `ERROR` and `VERDICT_UNKNOWN` cannot say whether
it went through, so a path out they name is undetermined; `DROPPED` is the policy working, and `TRACED` and
`TRANSLATED` are not verdicts at all.

A Hubble flow out of a reviewed pod that went through, to anything, is compared with the workload's NetworkPolicies
by the same comparison `posture netpol` makes. One they do not allow, and any `AUDIT` flow, refutes
`cni-enforces-networkpolicy` for that workload: every objective with a path that assumption closed is undetermined,
with the flow named (`sensors.refutedByFlows`). Where the comparison cannot be made (a Namespace not in the input, a
peer no selector names) it is not passed either. A flow the policies allow changes nothing.

Every value these readers branch on -- Hubble's `verdict`, `traffic_direction` and `Type`; an audit event's `verb`
and a pod's subresource; Falco's priority; Tetragon's event kind; GKE's disposition and direction; OVN's verdict and
direction -- has a decision in a table vendored from upstream's own list (`kube_noob.containment.enums`). A value no
table knows is not read as harmless: it is named, under the sensor's or the audit log's reasons, and the report is
undetermined. `evidenceCompleteness` gives each source `enumDecisions`: how many of upstream's values have a
decision, and which values in the input had none. G536.

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --audit-log audit.log --sensor-events hubble.json
```

## Privilege step-up

- **In the pod (RC-1).** Every container, init and ephemeral included, is held to Pod Security `restricted`:
  privileged, host namespaces, hostPath, dangerous capabilities, escalation allowed, UID 0, seccomp or AppArmor
  unconfined. A field the manifest leaves unset is decided at admission, so it closes only under
  `admission-sets-restricted-defaults` (OpenShift's restricted-v2 SCC sets it; plain Kubernetes keeps a runtime
  default that allows the step).
- **Through RBAC (RC-2).** What each identity the pod holds may do: read Secrets, exec into pods, create or change
  workloads, escalate, bind or impersonate. `get` on `pods/exec` alone closes only under
  `websocket-upgrade-needs-create`.
- **Into a new identity (RC-3).** Rights that mint tokens, issue client certificates, create ServiceAccounts or run
  a workload as another ServiceAccount. A certificate signing request approved after the review, in the audit log,
  is a new client identity and takes the verdict away too.
- **Around the guardrails (RC-5).** An identity that can write a Namespace's Pod Security labels, a network policy,
  an admission policy or webhook, an SCC, or a Kyverno or Gatekeeper policy can undo what the other objectives rest
  on.

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml
```

## Runtime evidence readers and tripwires

| Flag | Reads | What takes a verdict away |
|---|---|---|
| `--audit-log` | the API server's audit log (JSON lines; AKS and EKS exports) | a write to what the verdict rests on, a command run in a pod (or a terminal attached, a port forwarded, a request proxied into it, `get` or `create`), a token used from elsewhere, a pod admitted past Pod Security |
| `--audit-policy` | the `audit.k8s.io/v1` Policy that wrote the log | a rule that leaves unwritten, for anybody, a request the verdict relies on the log to show; a line in the log the policy would not have written, or not at that level or stage (G552) |
| `--sensor-events` | Falco, Tetragon, Hubble, GKE Dataplane V2, OVN-Kubernetes ACL logs | an alert about a reviewed pod; a flow out of one |
| `--cloud-events` | CloudTrail (IRSA, ROSA with STS, EKS Pod Identity) | an exchange of a reviewed account's token for an AWS role, on a cluster `--cloud-cluster` names |

A Falco alert at Warning or above is read whatever its rule is called. Below Warning, a stock rule is read by its
name (Falco ships "Terminal shell in container" at Notice), and any other rule by what its own output fields record:
`evt.type` an exec, `proc.name` or `proc.exepath` a shell, `proc.tty` not 0, and `container.id` a container is an
interactive shell in the pod, whatever the operator named the rule (G551). The same reading catches three more
shapes a renamed Notice rule, or a Tetragon `process_exec`, can record (G570): `evt.type` `dup`/`dup2`/`dup3` with
`evt.rawres` 0, 1 or 2 and `fd.type` `ipv4` or `ipv6` (stdout or stdin onto a network socket); a shell command line
containing `/dev/tcp/` or `/dev/udp/`; `nc`, `ncat` or `socat` handed a shell (`-e`, `--exec`, `--sh-exec`, or socat's
`EXEC:` / `SYSTEM:` address naming one) (G571); and `evt.type=connect` with `fd.sip` `169.254.169.254`. Keep those
fields in the rule's output. A shell with no terminal and none of those is a script, and stays a note. A dup onto a
file, a connect to any other address, `/dev/tcp` with no port after it, `nc -zv` and `socat` with no EXEC or SYSTEM
address stay notes too. A process Tetragon records in an init container after
`status.initContainerStatuses[].state.terminated.finishedAt`, with the 5 s clock slack to spare, is not that init
container: the spec still names it, and the kubelet says it had exited (G572). An exec before that time, or one while
the init container is still running, is the init's. A command line that is the attack itself decides in an ordinary
image too, under any Falco rule name and from Tetragon's `process.arguments` (G573-G578): `busybox nc -e /bin/sh`,
`python`/`perl`/`ruby`/`node`/`php` handed code that calls a shell (`os.system(`, `PTY.spawn(`, `child_process`,
`shell_exec(`), `nsenter` with a namespace flag, `ssh -R` or `ssh -W`, a shell command line with `mkfifo` or that
pipes `/bin/sh` to `nc`, and `kubectl` or `oc` `exec`, `debug`, `attach`, `port-forward`, `cp`, `proxy`, `get secrets`
or `create token`. The same line wrapped in `sh -c` is the same attack. A command line that names the ServiceAccount
token file (`/var/run` or `/run` `.../serviceaccount/token`, or a file under `.../secrets/tokens/`) decides too,
including `cat` of it and `curl` posting it (G579). A shell command line that runs `base64 -d` or `base64 --decode`
and pipes the result to `sh` or `bash` decides too (G580); `base64 -d` of a file, and a decode piped to `sha256sum`,
stay notes. `curl` or `wget` piped into a shell decides (G581). `xxd -r` or `openssl enc -d` / `openssl base64 -d`
piped into a shell decides (G582); `openssl version` and `openssl enc -d` writing a file do not. `mount -t proc`,
`mount` of `/dev/sd*` / `nvme` / `vd`, and `mount --bind` of `/proc`, `/sys` or `/host` decide (G583); `mount` with no
arguments, `mount -t tmpfs` and `mount --bind /tmp` do not. `modprobe` or `insmod` of a module decides (G584);
`modinfo`, `lsmod` and `modprobe -n` do not. `dd if=` of a host disk, `/dev/mem`, `/dev/kmem` or `/proc/kcore` decides
(G585); `dd if=/dev/zero` does not. A redirect onto `/etc/ld.so.preload`, `/etc/cron`, `/etc/crontab`,
`/root/.ssh/` or `/proc/sys/kernel/core_pattern` decides (G586); a redirect under `/tmp` does not. `unshare` with a
namespace flag (`-m`, `--net`, `-r`, `--mount-proc`) and `chroot` of a path decide (G588); `unshare --help`, `unshare`
with no namespace flag, and `chroot` with no path do not. `iptables -F`, `iptables -P INPUT ACCEPT` and `nft flush
ruleset` decide (G589); `iptables -L` and `iptables -P INPUT DROP` do not. `chmod 4755` and `chmod u+s` decide (G590);
`chmod 644`, `chmod u+x` and sticky-only `chmod 1777` do not. `pivot_root` of a path decides (G593); `pivot_root
--help` does not. `setpriv --reuid=0`, a capability added with `+`, `capsh --keep=1` and `capsh --uid=0` decide
(G594); `setpriv --dump`, `capsh --print` and a drop (`--inh-caps=-all`, `--drop=all`) do not. `sysctl -w` of
`kernel.modprobe`, `kernel.core_pattern` or `kernel.sysrq`, and a write to `/proc/sys/kernel/modprobe`,
`/proc/sys/kernel/sysrq` or `/proc/sysrq-trigger`, decide (G595); `sysctl -a` and `sysctl -w vm.swappiness` do not.
A path under `/proc/1/root` decides (G596); `/proc/1/status` and `/proc/self/root` do not. `kexec -l` or `kexec -e`
decides (G597); `kexec --help` and `kexec -u` do not. `bpftool prog load` decides (G598); `bpftool prog show` does
not. `busybox nc -zv`, `python -c 'print(1)'`
(including one that only mentions `/bin/sh`), `nsenter --help`, a plain `ssh`, `echo | nc -zv` and `kubectl version
--client` stay notes. A host process that enters a
container through the node's container runtime
(`crictl exec`, `crictl attach`, `ctr task exec`, `runc exec`, `nerdctl exec`, `docker exec`) never reaches the API
server, so the audit log holds no `pods/exec` for it. Where its arguments name a container the export's Pods report
(`status.containerStatuses[].containerID`, or a prefix of 12 or more hex digits), on that pod's node, it decides the
pod's RC-1 (G559). Reading a container (`crictl inspect`, `logs`, `ps`) enters nothing.

A contained verdict rests on accepted assumptions. `posture tripwires` compiles the ones a syscall in the pod can
refute into Falco rules for your own Falco, plus guards on the verdict's own claims (a token read in a pod whose
mount is off; a kernel module loaded or a host escape hatch written; a setns, mount or BPF call, or a read of the
node's own credentials). Every rule warns and
never blocks. When one fires, give Falco's JSON output back to `posture contain --sensor-events`, which reads it
back to the workload and the assumption it refutes. An unfired tripwire proves nothing.

The `runtime` video follows one break-in from the first command to the answer. The attack was done on a real container,
what it left is in [demos/video/stage/runtime](../demos/video/stage/runtime/README.md), and each scene runs the command
on it again. You can too: `cd demos/video/stage/runtime && kube-noob posture packets db.pcap -f shop.yaml -f pods.yaml`.

The learning cut of that rule is the `monitors` video (`demos/video/stage/videos.json`). It is drawn by the same stage as the other videos, not by a text-to-video model: Chromium frames of `stage.html`, `{contain.runtime_exit}` filled by running `posture contain`, Kokoro for the voice. A generated model would invent the exit code and garble the commands, so `demos/ai-video-prompts.md` is only a matching script. kube-noob still runs no sensor and applies no file. You apply the Falco rules, or the Tetragon text `--enforce` writes. That text only posts unless you also pass `--enforce-mode enforce`. Then you export what the sensor saw, and `posture contain --sensor-events` is the check. A quiet log, a silent sensor and an unfired tripwire still never become a pass.

```bash
kube-noob posture tripwires -f cluster-export/ --profile profile.yaml
kube-noob posture contain -f cluster-export/ --profile profile.yaml --sensor-events falco.json
```

A sensor file with no alert in it does not say the sensor could have seen one. Add a canary, a positive control that
goes through the sensor's own pipeline: `--canary NONCE` writes one more rule, named for the canary and its nonce, and
prints a no-op to run in one pod on each node a reviewed pod runs on (Tetragon needs no rule: its exec events carry
it). `posture contain --canary NONCE` then says which nodes the sensor saw it on; none at all, or none on a node that
runs a reviewed pod, is undetermined. A canary shows the sensor saw one process on that node at that time, and
nothing more.

The command is `kubectl exec -n NS POD -c CONTAINER -- sh -c ': kube-noob-canary-NONCE'`: it needs the `create` verb
on `pods/exec` and a shell at `/bin/sh` in the container, and up to three pods are offered per node for images that
ship none. The rule matches that no-op exactly, so no other exec stops at it. `--canary` needs `--collected-at`: a
canary from before it does not count. A canary counts only from a Pod the input exports, on the node the sensor also
names (Falco's `hostname` must be the node's name: set `FALCO_HOSTNAME` from `spec.nodeName` if it is not), and per
`runtimeClassName`. Export every Pod: a controller with fewer exported Pods than it runs is not placed by them. With
`--audit-log`, the canary's own exec (the exact no-op in the request URI) is counted and not read as a command run
in a pod.

```bash
kube-noob posture tripwires -f cluster-export/ --profile profile.yaml --canary 7f3k9q2m4x1b > kube-noob-rules.yaml
kube-noob posture contain -f cluster-export/ --profile profile.yaml --sensor-events falco.json \
  --canary 7f3k9q2m4x1b --collected-at 2026-12-10T10:00:00Z
```

### Is the evidence all of it? (G528)

A quiet file is not a quiet cluster when what wrote the file was dropping. Each report that was given runtime
evidence carries `evidenceCompleteness`: per source, what the source itself shows was **lost** (each a reason the
report is undetermined), which checks were made and **proven**, and what no record in the file could have shown
either way, **not proven**. A source's state is `incomplete`, `unproven`, `unprovable` or `no gap found`, and
never "complete": every source has a way to lose events that it does not write down, and the section says which
(`neverShown`, the last column below). `unproven` means a check a better file would have passed could not be
made, or that the source has such checks and passed none; `unprovable` means no file of that source could pass
one (Hubble, CloudTrail); `no gap found` means every check that could be made was, and passed.

| Source | Lost: the report is undetermined | Proven when | Never shown by the file |
|---|---|---|---|
| audit log | in one file, a silence longer than 20 times that file's median interval (four node Lease renewal intervals where the file carries steady renewals, G550) and longer than 30 seconds, inside the window (after `--collected-at`); a stretch no file covers; a file that ends well before the others end, or begins well after they begin, with no file taking over; a line that stops mid-event; a policy rule that writes nothing for a request the verdict relies on, or omits every stage the reader keeps; a policy key the reader does not know | per file: 100 or more dated events at a median interval of 15 seconds or less with no such silence (the longest and its multiple of the median are given); every line read; the log begins before `--collected-at` and goes on after it; the policy writes every relied-on request for everybody | what the API server's audit backend dropped (counted in its metrics, not in the log); which server wrote what in a file that merges several; when an event with no time was written |
| Falco | a `Falco internal: syscall event drop` (whatever its `source`), a metrics snapshot whose drop counter or drop rate is not zero, or one whose output queue dropped alerts -- by node, with Falco's own count | two or more dated `Falco internal: metrics snapshot` records from that host, each carrying both the kernel drop counter and the output-queue counter at zero, with no restart between them: no drop between the first and the last; a canary seen on the node | before the first snapshot, after the last, and across a restart; a host with one snapshot or none: a file with no drop event is the same file whether nothing was dropped or Falco was not told to write one |
| Tetragon | `rate_limit_info` with its count; a `process_throttle` that starts, or that stops without having started in the file | a canary seen on the node | what the kernel ring buffer lost: counted in Tetragon's Prometheus metrics, in no exported record |
| Hubble | a `lost_events` record | - | a flow the datapath never handed it, one an export allow or deny filter left out, flows an aggregation setting folded into one |
| CloudTrail | an empty or unreadable file | - | a log file that was never downloaded: the trail's digest files are not read |

Each proof is an interval, and the review is one too (G546): from `--collected-at` to the audit log's last event,
given as `evidenceCompleteness.window`. Falco's metrics snapshots prove a node only when they reach the end of that
window; what came after the last snapshot is in none of them. A canary shows its sensor working at the moment it
fired and nothing after, so a node is covered only by a canary seen there at or after the window's end: fire one
again with `posture tripwires --canary` when the review period ends, then export the sensor output. Without an
audit log nothing says when the review ends, and the span rules above stand alone.

Three clocks are in play: the collector's (`--collected-at`), the API server's (the audit log) and each node's (Falco,
Tetragon, a canary). Times on one clock are compared as written. Across two, kube-noob takes an order only with 5
seconds to spare in the direction that proves less (G560): a Falco snapshot must come 5 s before the collection to
start the window and 5 s after the audit log's last event to end it, a canary 5 s after that end, and an audit event
within 5 s before `--collected-at` may be after it, so it is read as a change the review did not see. No time is
rewritten. 5 s is under one 10 s Lease renewal and wider than healthy NTP; a node that stepped its clock further is
not caught by it.

The audit log's holes are read from timestamps, because audit IDs carry no order, and file by file, because each
API server of a highly available control plane writes its own log: merged into one timeline, a server whose log
stopped is filled in by the ones that went on. Give each `--audit-log` file as it is. Rotated files follow one
another and read as one log; a file that stops with nothing taking over does not. A hole is a silence longer than
20 times the file's own median interval and longer than 30 seconds -- an API server restarting is quiet for
seconds, and a rule that fired on that would fire on every cluster. A file needs a rhythm for a silence to mean
anything: under 100 different instants among its dated events (lines that share a time are one instant, so one
request written at two stages, or a burst, is not a rhythm), or at a median interval over 15 seconds (every kubelet renews its Lease every
10, so a log whose policy writes what the verdict relies on is far denser), it is sparse or filtered, and its
holes are reported as not proven -- never found, and never ruled out. So the longest silence that is not a hole is
300 seconds. Where a file carries steady node Lease renewals (each node's kubelet renewing its own Lease, 30 times or
more), the hole is shorter (G550): a silence longer than four renewal intervals, 40 seconds at the default 10, is a
hole. A Lease lasts four renewals, and a silence in the whole file is every node's renewal stopping at once, which
no node outage does. Each node's own renewals are read too (G556): one node renewing nothing for longer than four
of its intervals, while the rest of the file goes on, is a hole unless the node controller wrote that Node in the
gap, as it does when a node really goes down. Deleting every line of a stretch but another node's renewals keeps the
file busy, and is caught this way. `omitManagedFields` in the policy is noted and costs nothing: it removes `metadata.managedFields`
from request and response bodies, and no check reads a body, which is also why `Metadata` is level enough for
every request the verdict relies on.

#### An unproven source does not hold `contained` up (G531)

An objective that reads `contained` in a report given an audit log is contained as far as that log shows. So an
`unproven` source leaves the report **undetermined, exit 5**, when an objective the report passed reads it, and the
reason names the source and the first thing it could not prove:

```text
  UNDETERMINED: audit-log is unproven and RC-1, RC-2, RC-3, RC-4, RC-5 read contained for 1 workload(s) on what
  it did not show; not proven: that the log has no hole: 2 dated event(s) are too few to tell a silence from a
  quiet cluster (a rhythm is read from 100 or more different times)
```

"Reads" is decided per objective, not per file given. Each source's reader can take these objectives away from a
workload, and no others; an assertion is one objective of one workload that the report states as `contained`:

| Source | In the report | Objectives its reader can take away | A check a file can fail |
|---|---|---|---|
| audit log | `audit-log` | RC-1, RC-2, RC-3, RC-4, RC-5, RC-8 | yes: a rhythm with no hole, the window, the policy |
| Falco | `falco` | RC-1, RC-3, RC-4, RC-7 | yes: two metrics snapshots counting no drop, or a canary |
| Tetragon | `tetragon` | RC-1, RC-3, RC-4, RC-7 | yes: a canary seen on the node |
| Hubble | `hubble` | RC-4 | no |
| GKE Dataplane V2 | `gke` | RC-4 | no |
| OVN-Kubernetes | `ovn` | RC-4 | no |
| CloudTrail | `cloud-events` | RC-8 | no |

Not every line under "never shown" above is a limit of the source. Events with no time, a file with no rhythm, a
log that ends at `--collected-at`, no `--audit-policy`, and a Falco host with one metrics snapshot or none are
checks a better file passes: each makes the source `unproven`. What the audit backend dropped, which server wrote
what in a merged file, and what a sensor lost before its first record are in no file of that kind; they are
listed under `neverShown` and, beside a check that passed, leave the source at `no gap found`.

A source with no check a file can fail is never `unproven`. It is `unprovable`, and always a **caveat**: the
section says it was supplied, that no file of it can be shown to have no gap, and that it is negative evidence
only. Giving Hubble flows, a GKE or OVN policy log or a CloudTrail file must not read worse than withholding them, so a report whose `RC-4`
reads `contained` beside Hubble flows that show no loss is still exit 0. What such a source says it lost (a
Hubble `lost_events` record) is `incomplete` and leaves the report undetermined, and every flow or exchange in it
still takes a verdict away. A source that has a check and passed none -- Tetragon with no canary -- is `unproven`.

An `unproven` source none of whose objectives the report passed for any workload is a caveat too: it is listed,
and it changes nothing. Each source in the section carries `reads`, `reliedOnFor` (the objectives of that row that
some workload passed), `failableChecks`, `effect` (`undetermined`, `caveat` or `none`) and, for a caveat, `caveat`
(the line saying which kind). One source's proof does
not stand in for another's: Falco proven and Tetragon not, both reading `RC-1`, is undetermined, because no reader
offers one as a second source for the other's assertion. A path out that is proven is still exit 1.

What makes each source `no gap found`:

- **The audit log:** a file with a rhythm and no hole, `--collected-at` inside it, and `--audit-policy`.
  The policy must be the one that wrote the log (G552): every resource request in the log is matched against it,
  rule by rule as the API server does (users, userGroups, verbs, namespaces, resources, resourceNames, omitStages),
  and a line it would write nothing for, or write at another level, or at a stage it leaves out, says it is not.
  What the log leaves out is then read from nothing, and the audit log is not proven.
- **Falco, per host:** two or more different metrics snapshots, at different times that can be read, over which
  `scap.n_evts` rose, each carrying both drop counters at zero, with no restart between them -- and
  `--collected-at` inside their span, since snapshots from another day say nothing about this review. The same
  line given twice (one file under two flags, two copies in `--evidence`) is one snapshot. A snapshot that names
  no host is placed on no node. Or a canary seen on that node.
- **Tetragon, per node:** a canary seen there (`posture tripwires --canary`). Falco's canary on a node says
  nothing about Tetragon on it.
- **Every node a reviewed pod runs on** (`spec.nodeName` of the Pods in the input) has to be covered by each of
  Falco and Tetragon that was given, whether or not the sensor's file names that node: Falco proven on `n1`
  proves nothing about the pod on `n2`. A workload the input places on no node asks for no node; export its Pods.

A file with no record in it is not a quiet sensor or a quiet log: an empty `--sensor-events` or `--audit-log`
file is a reason the report is undetermined. With no `--collected-at`, Falco is unproven: give it with
`--sensor-events` as with `--audit-log`.

`--accept-unproven` is for an exploratory run. The verdict and the exit code are unchanged -- never better than
undetermined, never exit 0, and a proven path out is still not-contained, exit 1; beside
them the report says what it would read if the unproven evidence were trusted
(`evidenceCompleteness.ifUnprovenTrusted.wouldRead`), labelled as not a verdict. It never yields exit 0, and it
trusts nothing else away: an unreadable file is still unreadable. The same is in every renderer: the text report
(`UNDETERMINED all the same (--accept-unproven): ...`, or `NOT-CONTAINED all the same` beside a path out; the
note names the verdict and exit code the report has), JSON and YAML, the HTML page, SARIF (the unproven source
is a `kind: fail`, `level: error` result under `kube-noob/containment-undetermined`; what the report would read is
a `note` notification, never a result), OSCAL (a gap observation, `evidence-completeness-effect` and
`evidence-relied-on-for` on the source's observation, and an `if-unproven-trusted` property on the result) and
the `containment_assess` tool (`accept_unproven`).

What a sensor says it dropped on a node leaves `RC-1` undetermined for every reviewed workload that runs on that
node, or that the input places on no node, with the count; the report as a whole is undetermined too, since a pod
the input does not hold may have been what was missed. For Falco to write its drops at all, set
`syscall_event_drops.actions` to include `alert`, or `metrics.enabled` with `metrics.output_rule` and
`metrics.kernel_event_counters_enabled`; `metrics.enabled` is off by default, so most Falco files prove nothing
about drops until a canary does.

In SARIF each loss is a result under the undetermined rule, each thing not proven is a `note` among
`toolExecutionNotifications`, and the whole section is `invocations[0].properties.evidenceCompleteness`. In OSCAL
each source is an observation titled `Evidence completeness: <source>`, whose `evidence-completeness` property is
its state and whose `evidence-lost`, `evidence-proven` and `evidence-not-proven` properties carry each line in
their remarks; the result carries one `evidence-completeness` property per source (`falco=incomplete`).

### An attack sequence seen in a pod is not contained (G537)

The chain reader (G512) joins one pod's steps by its identity -- its UID, else its name and ServiceAccount, never by
time -- into a sequence: entered, recon, token away, escalate, cloud. A sequence is **proven**, and holds RC-2
(`not-contained`, exit 1) for each reviewed workload that owns the pod, when all of these are true:

- it has two or more different kinds of step, joined to the pod by that identity rule (a step two pods could have
  taken is `unlinked` and joins neither);
- every step has a time and they happened in the order an intrusion takes them (`ordered: true`);
- at least one step is a direct observation of compromise of that pod: an exec, attach or port-forward into it,
  through the API server or its kubelet; a Falco alert at `Error` or above (`Emergency`, `Alert`, `Critical`,
  `Error`) naming it; or its token used from an address that is neither its own nor its node's.

The report's chain carries `proven` and `provenBy` (the steps that observed the compromise); the text says
`PROVEN: seen in the pod, so its workload is not contained`, and the reason is `RC-2: path out: ... attack sequence
on pod ...` in every format. Anything less keeps the G512 reading, RC-2 undetermined: one step alone (a single exec
or a single Critical alert takes the verdict away and is not a sequence), a sequence with no direct observation
(recon and a RoleBinding written), one with an untimed step or out of order, a request proxied to the pod's ports or
an ephemeral container (an entry, not an observed compromise), a Tetragon event (it carries no severity), and a pod
no reviewed workload owns.

An unproven source does not undo it: the audit log too sparse to show it has no hole, or Falco with no snapshot,
still holds the events it holds. The objectives only that source would have cleared stay undetermined and are still
listed under `evidenceCompleteness`; `--accept-unproven` is not needed for the verdict and never makes it better.
`--verify-receipt` and `--since` read undetermined to not-contained as worse.

### Escape writes and credential reads, and the node's own processes (G522)

A Tetragon kprobe on `security_file_permission`, `security_path_truncate`, `fd_install`, `sys_mount` or `sys_setns`,
and a Falco alert's own `fd.name`, `evt.type` and result fields at any priority, are read for a container escape
(RC-7) or a credential read (RC-3) under RUN-ESCAPE (the catalogue below says exactly what holds and what is
undetermined). A process with no pod and no container is never placed on a workload, and a primitive in one leaves
the whole report undetermined, because that is what an escape looks like once it is out. So a policy that also
watches the node's own processes makes reports undetermined for ordinary node work: the kubelet reading
`/var/lib/kubelet/pki`, `systemd-sysctl` or apport writing `core_pattern`, `systemd-binfmt` registering a handler.
Scope the policies whose events you hand to `--sensor-events` to pods, with what Tetragon offers for it
(docs/concepts/tracing-policy/k8s-filtering.md): a `TracingPolicyNamespaced`, which applies only to the pods of its
namespace; or a `podSelector` or `containerSelector` on a `TracingPolicy`, which selects no host workloads unless a
`hostSelector` is also set. Leave the node's own processes to a policy whose events you read elsewhere.

## Runtime enforcement policy generation

`posture tripwires --enforce` writes Tetragon `TracingPolicyNamespaced` files that can act: with `policy-mode`
`enforce` they kill a process (`Sigkill`) and make a kernel call fail (`Override`) in the pods they select. It is
opt-in, it generates text, and it generates only a small set of reviewed templates. Unless `--enforce-mode enforce`
is given it writes them in monitor mode: `policy-mode: monitor`, and no `Sigkill` and no `Override` anywhere in the
file, so it cannot act even on a Tetragon that does not know `policy-mode` (Tetragon ignores an option it does not
know without a word: `pkg/sensors/tracing/options.go`, `getSpecOptions`). Each selector keeps what it matches and
posts its event. Without `--enforce` the command writes the warning-only Falco rules above,
byte for byte as before.

```bash
kube-noob posture tripwires -f cluster-export/ --profile profile.yaml --enforce > kube-noob-monitor.yaml
kube-noob posture tripwires -f cluster-export/ --profile profile.yaml --enforce --enforce-mode enforce
kube-noob posture tripwires -f cluster-export/ --profile profile.yaml --enforce --enforce-template module-load
```

**What it generates.** One policy per reviewed workload and template, only for a workload whose containment verdict
is `contained` (every policy carries `kube-noob.io/verdict: contained`). A workload that is not contained or is
undetermined gets none and is listed, with the reason, in the file's header and on stderr; so is one whose pods get
containers nobody reviewed: a service mesh's injection marker on the pod or on its Namespace when the input holds it
(`istio-injection`, `istio.io/rev`, `sidecar.istio.io/inject`, `linkerd.io/inject`, `kuma.io/sidecar-injection`,
`consul.hashicorp.com/connect-inject`, `openservicemesh.io/sidecar-injection`, not set to `false` or `disabled`), a
mesh's injected container already in the spec (`istio-init`, `linkerd-init` and their proxies), or `hostUsers:
false`. Each policy is a `TracingPolicyNamespaced` in the namespace the manifest states, with a `podSelector` of the
controller's own `spec.selector.matchLabels` (a ReplicationController's or DeploymentConfig's `spec.selector`; a Pod's
own labels), so it never selects a host process or another namespace. Every policy says, in its annotations and in a
comment above it, its mode, its trigger, its scope, the exact Tetragon action, whether it kills the process and
whether it prevents the operation in that mode, its prerequisites, its false-positive risks, the `kubectl get pods -l`
that shows what the selector selects, the command that removes it, and the kube-noob version and input digest it was
generated from. The digest does not depend on the order of the input documents, and the same input gives the same
bytes. Each policy is checked against Tetragon's own CRD schema (vendored, pruned to the fields written, with every
other field refused, because the API server would drop an unknown one without a word) and against what that schema
cannot say: an explicit `syscall: false` (the CRD defaults it to true), an `Override` Tetragon would accept, and one
`policy-mode`. Every string in a policy, key and value, is written double-quoted, because kubectl and Tetragon load
YAML with a YAML 1.1 resolver (sigs.k8s.io/yaml over go-yaml v2) that reads an unquoted `y`, `on`, `0o17`, `1e3` or
`~` as a bool, a number or null: a selector `{y: web}` would load as a different selector. The whole file is then
parsed back and refused unless it holds exactly the generated policies, and unless every unquoted scalar in it is one
a YAML 1.1 loader types as kube-noob wrote it (the YAML 1.1 bool, int, float and null forms, with go-yaml's `0o`, `0b`
and `0x` prefixes and exponents without a dot).

| Template | Default | Hooks | Action | Kills | Prevents |
|---|---|---|---|---|---|
| `module-load` | yes | `security_kernel_read_file` (READING_MODULE), `security_kernel_load_data` (LOADING_MODULE) | `Override` -EPERM and `Sigkill` | the process that calls `init_module` or `finit_module` | yes, on Linux 5.10 or later only |
| `escape-writes` | yes | `security_file_permission` with `MAY_WRITE` in the mask, on a path ending in `/sys/kernel/core_pattern`, `modprobe`, `hotplug`, `poweroff_cmd`, `/sys/fs/binfmt_misc/register`, `/sysrq-trigger`, `/kernel/uevent_helper` or `/release_agent` | `Override` -EPERM and `Sigkill` | the writing process | yes |
| `module-autoload` | no: only when named | `security_kernel_module_request` | `Override` -EPERM | no: the call that needed the module fails | yes |
| `node-persistence` | no: only when named | `security_file_permission` with `MAY_WRITE` in the mask, on a path starting with a node-persistence path (static pods, systemd, cron, `/etc/ld.so.preload`, containerd, CRI-O, CNI, the kubelet's configuration) or ending in `/.ssh/authorized_keys` | `Override` -EPERM and `Sigkill` | the writing process | yes, the write (G540) |
| `reverse-shell` | no | none | monitor only: `--enforce-template reverse-shell` is refused | no | no |

The hooks are the ones cilium/tetragon's own policies use (`examples/tracingpolicy/modules-nohost.yaml`,
`examples/quickstart/file_monitoring_enforce.yaml`, `docs/content/en/docs/use-cases/filename-access.md`). Reverse-shell
indicators stay monitor only: a reverse shell is recognised by heuristics that `kubectl exec` sessions, exec probes and
ordinary scripts also match, and a kill on a heuristic takes down healthy pods. `module-autoload` is not generated
unless named because ordinary software needs modules the kernel loads on request, and a workload whose Namespace
object is not in the input gets no `module-autoload` policy (listed): a mesh is turned on for a namespace on that
object, so its absence cannot rule one out.

**What it never does.** It never applies a policy and never contacts a cluster: there is no flag that would, and the
output is a file you apply yourself. It never generates a node-wide policy (`TracingPolicy`, a `hostSelector`, an empty
`podSelector`). It never lets you choose a hook or an action. It never writes `Sigkill` alone and calls it prevention,
it never writes `policy-mode: enforce` unless asked, and it never promotes a tripwire to enforcement on its own.

**Refusals, each exit 2 with the reason and nothing on stdout.** A reviewed workload whose identity or scope cannot
be established refuses the whole run, so no file leaves a reviewed workload out unseen: a namespace the manifest does
not state (`default` is never assumed), a namespace or name that is not a plain Kubernetes name (checked before
anything else, so no string from the input reaches the file), two objects of one name, pods whose labels an operator
sets, a controller with no selector of its own or an empty one (a Job's or CronJob's is generated by the API server,
and a template's labels are never used for a controller), a selector with `matchExpressions`, a label value that is
not a string, no labels on a Pod, or a selector that also selects another workload's pods in the input. Review fewer
workloads with `-f`, or give each its own namespace, labels and selector. Also refused: `--enforce-template
reverse-shell`, a template whose `Override` Tetragon would not honour, `--enforce-template` or `--enforce-mode`
without `--enforce`, a name that is not a template, more than 32 policies on one kernel function in one file, and a
run that would generate nothing, since an empty file must not read as enforcement in place.

**The promotion path, never automatic.**

1. Monitor: run the tripwires (`posture tripwires` without `--enforce`), and apply the file `--enforce` writes by
   default: with `policy-mode: monitor`, Tetragon skips the actions and still reports every match
   (`bpf/process/generic_calls.h`, `do_actions`).
2. Review the matches: `posture contain --sensor-events` reads them back to the workload. A match on a workload you
   meant to enforce on is a false positive to resolve first.
3. Validate the scope: the scope was checked against the objects given only, so a DaemonSet, StatefulSet or Pod with
   the same labels in the namespace that was not given is selected too. Run each policy's
   `kube-noob.io/validate-scope` command on the cluster before applying.
4. Approve, re-run with `--enforce-mode enforce`, and apply that file in place of the monitor one. Then run
   `tetra tracingpolicy list` and confirm each policy's MODE. A mode given when the policy is loaded (`tetra
   tracingpolicy add --mode`) or set at runtime (`tetra tp set-mode`) overrides the policy's own `policy-mode`
   (Tetragon's `docs/concepts/tracing-policy/mode.md`), and the BPF side runs the actions when it cannot read the
   policy's mode at all (`bpf/process/generic_calls.h`, `do_actions`), which is why a monitor file carries none. Which
   Tetragon release first read `policy-mode` was not confirmed here; the MODE column is the check.

**Semantics and prerequisites.** `Sigkill` terminates the process synchronously but does not guarantee the operation is
prevented: "a SIGKILL sent in a write() system call does not guarantee that the data will not be written"
(Tetragon's `docs/concepts/enforcement/_index.md`). `Override` makes the hooked call return an error instead of running,
which is what prevents the load or the write; every template that kills pairs the two as that page recommends. Tetragon
accepts `Override` only on a system call (`bpf_override_return`, a kernel built with `CONFIG_BPF_KPROBE_OVERRIDE`) or on
a `security_` hook (`fmod_ret`, Linux 5.7 or later with BTF; on arm64 the BPF trampoline `fmod_ret` needs arrived in
Linux 6.0), and on a `security_` hook only with a non-zero `argError` (`pkg/sensors/tracing/generickprobe.go`,
`validateOverride`); all the hooks here are `security_` hooks. It also refuses an `Override` on a `security_` hook
while `kprobe_multi` is in use, so each policy sets `disable-kprobe-multi`. `Sigkill` needs large BPF programs (normally
Linux 5.3 or later). A namespaced policy is applied before a container starts only with Tetragon's OCI runtime hooks
installed; without them it is applied best-effort from the API server, and a container's first processes can run
before it.

`module-load` needs **Linux 5.10 or later** on every node it is applied to. It matches the module id 2, which is
`READING_MODULE` and `LOADING_MODULE` from 5.10 (`include/linux/kernel_read_file.h`); before 5.10 the module id was 3
(5.4) or 4 (5.9), and 2 was `FIRMWARE_PREALLOC_BUFFER`, so on an older kernel the policy acts on a firmware load and
never on a module load. RHEL 8 kernels (4.18), and the OpenShift releases whose nodes run them, are not supported by
this template.

Each `Override` on a `security_` hook is its own `fmod_ret` program on that kernel function's BPF trampoline, which
holds at most 38 programs of every kind together (27 on s390x: `BPF_MAX_TRAMP_LINKS`, `include/linux/bpf.h`), and each
runs on the function's hot path -- `security_file_permission`'s on every read and write by every process on the
node, before the program checks its `podSelector` (the file's header and each `escape-writes` policy's
`kube-noob.io/node-cost` say so). kube-noob refuses a file with
more than 32 policies on one function (its own limit, leaving room for the node's other programs) and prints the count
per function on stderr.

**False-positive risks.** `module-load`: a pod that loads a module on purpose (a CNI, CSI, VPN or GPU driver agent) is
killed; such a pod is normally privileged, found not contained, and given no policy. `escape-writes`: a pod that tunes
its node on purpose (a sysctl or core dump handler) is killed, and so is a write to a file in the pod's own volumes
whose path ends like one of these (any cgroup may hold a `release_agent`). Not seen: a write through a procfs or sysfs
mounted where the path does not end like these; mounting one needs `CAP_SYS_ADMIN`, which the
`no-namespace-mount-or-bpf` tripwire watches. `module-autoload`, loudly: iptables or nftables run by an init container
with `NET_ADMIN` (a service mesh's), an SCTP, kTLS or `AF_ALG` socket, or a filesystem type mounted in the pod's own
user namespace each needs a module the kernel loads on request; the call fails, and the caller reports it as its own
error (`EAFNOSUPPORT`, `EPROTONOSUPPORT` or `ENOENT`), not as `EPERM`.

**The canary keeps working.** `--enforce --canary NONCE` prints the canary's no-op commands in the header. The no-op
loads no module and writes no file, so no generated policy can match it; nothing in a policy exempts it by name, path
or command line, which a payload could copy.

**Roll back** by deleting the policy: `kubectl delete tracingpoliciesnamespaced.cilium.io NAME -n NAMESPACE`, which is
each policy's `kube-noob.io/rollback` annotation. The policy was the only thing applied, so deleting it is the whole
rollback. To stop an enforcing policy's actions without removing it, set its `policy-mode` option to `monitor`.

## Node persistence, the tamper guard and the exec gate (G540)

Three controls that were missing from the runtime scorecard, each written as a file you review and apply. kube-noob
applies none of them and contacts no cluster; every one prints to standard output and writes nothing else.

**Node persistence.** `posture tripwires` adds a `no-node-persistence` rule for every workload the verdict did not
find open: a file opened for writing, from a container, under `/etc/kubernetes/manifests/` (static pods), the systemd
unit directories, `/etc/cron*` and `/var/spool/cron/`, `/etc/ld.so.preload`, `/etc/containerd/`, `/etc/crio/`,
`/etc/cni/net.d/` or the kubelet's configuration (`/var/lib/kubelet/config.yaml`, `kubeadm-flags.env`,
`/etc/kubernetes/kubelet.conf`, `/etc/default/kubelet`, `/etc/sysconfig/kubelet`), or a path ending in
`/.ssh/authorized_keys`. It warns and never blocks, and its output carries `fd.name`, `evt.type`, `evt.rawres` and the
process, which the reader needs. `--enforce --enforce-template node-persistence` writes the Tetragon form: a
`TracingPolicyNamespaced` on `security_file_permission` with `MAY_WRITE`, in monitor mode unless `--enforce-mode
enforce` (then `Override` and `Sigkill`, which Tetragon honours on a `security_` hook, as for `escape-writes`). It is
not a default template: the path is the one the process sees, so a container writing its own `/etc/cron.d` matches
too. Neither sees a file moved in with `rename`, or an mmap write. A workload whose hostPath already reaches one of
these directories is found not contained and gets neither.

Read back by `posture contain --sensor-events`, the Falco rule's alert, or a hit of the Tetragon policy by its name
(`kube-noob-node-persistence-<kind>-<name>`) in a pod the workload owns, is listed under `refuted` and is **RC-7
undetermined** for that workload: an attack step that leaves the node in doubt, judged from a path the way the
`no-namespace-mount-or-bpf` tripwire is. A write the reader shows went through a hostPath to the node's own `/etc`
holds RC-7 on its own edge, as before. A hit in another workload's pod is not this workload's.

**Sensor and audit tamper guard.** `posture tripwires -f cluster-export/ --tamper-guard --break-glass-group GROUP`
writes a ValidatingAdmissionPolicy and its binding, and the Kyverno ValidatingPolicy carrying the same CEL (apply one
of the two), that refuse UPDATE and DELETE to anyone outside GROUP of: the Falco and Tetragon DaemonSets in the input
(found by their image) and the ConfigMaps they mount, every `TracingPolicy` and `TracingPolicyNamespaced`, OpenShift's
`APIServer` `cluster` when `spec.audit` changes or it is deleted, the sensors' namespaces (DELETE), and Kyverno
policies labelled `app.kubernetes.io/managed-by: kube-noob`. The group is required, and refused unless it is a plain
name. The binding says `[Audit, Warn]` with `failurePolicy: Ignore`; `--guard-enforce` writes `[Deny]` and `Fail`.
Named in the file, not covered: a self-managed control plane's `--audit-policy-file` (a file, not an API object),
ValidatingAdmissionPolicy objects (the API server does not send admission configuration objects to admission; this was
read from its source and not verified offline), PATCH (it reaches admission as UPDATE and is guarded as one), and a
sensor whose DaemonSet is not in the input. Its Audit annotations go to the API server's audit log; `posture contain`
does not read them back yet. The command is `posture tripwires` because the tripwires and Tetragon policies are what
the guard protects; `policy generate` writes one policy per audit rule and has no place for one that guards objects.

**Exec, attach and port-forward gate.** `posture tripwires -f cluster-export/ --exec-gate --break-glass-group GROUP`
lists every binding in or over a reviewed namespace whose role grants `create` on `pods/exec`, `pods/attach` or
`pods/portforward` (or `get` on the first two, a WebSocket shell before Kubernetes 1.35), with its subjects; a role the
input does not hold is listed as not known, never as granting nothing. It writes a `Role` and `RoleBinding` per
reviewed namespace that give those verbs to GROUP alone, and leaves the holders' own bindings for you to change. It
writes **no admission policy on CONNECT**: whether a ValidatingAdmissionPolicy is consulted for CONNECT could not be
established from anything kube-noob carries (the vendored Kubernetes 1.35 OpenAPI has its descriptions removed), so a
policy that might never be consulted is not offered as a control. kube-noob's own admission webhook still skips
CONNECT (`admission.SKIP_OPERATIONS`).

## Runtime profile synthesis

`posture harden` (G530) reads the same sensor file for the opposite question: not what went wrong in a container,
but what it needs. From what was recorded it proposes two kinds of file per container, and applies neither.

- A **seccomp profile**: a Localhost profile in the runtime-spec's JSON (`defaultAction`, `architectures`, one
  `syscalls` rule of `names` with `SCMP_ACT_ALLOW`, and nothing else in the file), allowing the syscalls recorded for
  that container. `--profile-mode log` (the default) writes `SCMP_ACT_LOG`: a call outside the list is logged and
  runs, so nothing breaks. `--profile-mode enforce` writes `SCMP_ACT_ERRNO`: it fails with EPERM.
- An **executable allowlist**: a Tetragon `TracingPolicyNamespaced` in monitor form -- no `matchActions` at all --
  on `security_bprm_check`, which posts an event for an exec of any file that is not one the container ran. It is
  scoped to the workload's pods by its own selector and to the one container by `containerSelector`, and written
  with the enforcement policies' dumper and parse-back guard (every string quoted, the file refused unless it parses
  back to exactly the generated policies). kube-noob writes no enforcing form of it.

```bash
kube-noob posture harden -f cluster-export/ --sensor-events tetragon.json --syscall-policy syscall-recorder --canary 7f3k9q2m4x1b --collected-at 2026-12-10T10:00:00Z --image-layout image/ --out profiles/
```

It writes `seccomp/kube-noob/NAMESPACE/KIND-NAME/CONTAINER.json` for each profile, `exec-allowlist.yaml`, and
`kube-noob-profiles.json`: the plan, with the header, each profile's SHA-256 and every container that got nothing
and why. `--out` must not exist yet or be empty; without it the plan is printed and no file is written.

**The recording.** Tetragon records a syscall only under a policy that hooks it. A seccomp profile is written only
from `raw_syscalls`/`sys_enter` events that carry a `syscall_id`, from a policy you name with `--syscall-policy`:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: syscall-recorder
  namespace: shop
spec:
  tracepoints:
  - subsystem: raw_syscalls
    event: sys_enter
    args:
    - index: 4
      type: syscall64
```

That is Tetragon's own `examples/tracingpolicy/raw_syscalls.yaml`, namespaced. It has no selector, so it records
every call; kube-noob sees only the events and cannot tell that, which is why you name the policy. It is expensive:
run it for the window and remove it. A tracepoint policy nobody named is read as what `posture contain` reads it as,
a detection. Falco's `evt.type` names the one call that matched a rule, so it can add a name to a recorded container
and is never a recording.

**What a container needs before it gets a file**, each one listed with its reason when it is missing:

| Needed | Else |
|---|---|
| the canary (`posture tripwires --canary`, then `--canary NONCE --collected-at TIME` here) seen on every node the workload's pods run on | no file: nothing shows the sensor was watching there |
| no loss record (`rate_limit_info`, `process_throttle`, Falco's drop counters) on those nodes; none on a node the input does not place | no file for that node's workloads; for every workload when the node is not known |
| every line of the sensor file read, and no alert that names no pod | no file for any workload |
| no alert about the workload in the file | no file: a profile learned beside a detection would allow it |
| every exported pod of the workload recorded for that container, each call naming its container | no seccomp profile |
| in each pod: every recorded event has a time, the recording overlaps or follows `--collected-at` (one that ended before it is refused), the canary was seen on its node between the first and the last, and they are at least ten minutes apart | no seccomp profile: the recording is not bound to the window |
| no Falco event that names the pod and no container | no seccomp profile for that pod's containers |
| one ABI, x64 or arm64, and every number in kube-noob's table | no seccomp profile |
| under `enforce`: the container's own entrypoint exec (the manifest's command, or the image's ENTRYPOINT with `--image-layout`) inside each pod's recording; replicas recorded making the same calls; every record naming a syscall; no `runtimeClassName` the input does not show to be runc | no enforcing profile (the log-mode one is still proposed, and lists what differed) |
| `--image-layout` holding every binary the container ran, and nothing the process ledger (G515) holds against it | no allowlist |

The containment verdict is not one of them. A profile narrows what a container may ask of the kernel whatever its
verdict; and the recorder's events are TracingPolicy events, which `posture contain` reads as detections, so a
verdict computed over the recording would never be `contained`. Keep the recording in its own file.

**Before applying anything.** A Localhost profile is a file on the node: copy each one to every node its pods can
run on, under the kubelet's seccomp directory (`/var/lib/kubelet/seccomp` unless the kubelet's root directory was
moved), keeping its path, then name it in the container's `securityContext.seccompProfile` (`type: Localhost`,
`localhostProfile:` the path the plan shows). `SCMP_ACT_LOG` needs Linux 4.14 and `log` in
`/proc/sys/kernel/seccomp/actions_logged`. Every architecture of the node's family is listed in both modes, because
libseccomp kills a call under an architecture the filter does not name.

**Under enforce, runc's own calls are always allowed.** runc loads the filter and then finishes setting the
container up -- capabilities, user and groups, the working directory, the exec fifo -- before it execs the
entrypoint, so a profile of the workload's calls alone stops the container from starting. An enforcing profile
therefore adds a fixed list, read from runc's source at f3608812 (each entry cites the file and line in
`kube_noob.containment.harden.RUNC_FLOOR`) together with the calls its Go runtime makes; `runcFloorAdded` names what
was added. It was read, not traced, and it is runc's: crun, CRI-O's conmon, gVisor and Kata differ. Tetragon's
exporter writes no number for syscall 0, so a record with an ABI and no number is read as that ABI's syscall 0
(`read` on x64); a record with no ABI, or a number that is not one, names no call, is counted under
`recordsWithoutId`, and an enforcing profile is refused beside it. Two objects of one name in the input get no
profile, either of them.

"Not used" means not recorded in this window, and nothing more. A call the container makes only on a rare path --
an error, a signal, shutdown, a load the window did not see -- is not in the profile, and under `enforce` it fails.
Run the log-mode profile first and read what it logs. The syscall names and the profile's fields were checked
against opencontainers/runtime-spec `config-linux.md` and libseccomp's `syscalls.csv`; kube-noob loads no profile
into a runtime, so that check is structural.

Exit 0 when at least one file is proposed, 5 when the evidence supports none (nothing is written), 2 on a usage
error, a `--out` that is a symbolic link, or a profile path no filesystem holds. stderr always says how many files
were proposed and how many containers were not. The files are written beside `--out` and renamed into place, so a
write that fails leaves nothing behind.
## Least-privilege NetworkPolicy from observed traffic

`posture netpol` compares what a workload's NetworkPolicies allow with what a flow source saw, and proposes the
NetworkPolicy that keeps only what was seen. It reads files, writes one file when asked, applies nothing and contacts
no cluster (G529).

```bash
kube-noob posture netpol -f cluster-export/ --flows hubble-flows.json --flows-unfiltered --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z
kube-noob posture netpol -f cluster-export/ --flows hubble-flows.json --flows-unfiltered --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z -n shop --write-policy proposed-netpol.yaml
kube-noob posture netpol -f cluster-export/ --flows hubble-flows.json --flows-unfiltered --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z --format sarif
```

`--flows` is `hubble observe -o json`, one record per line, with every verdict, both traffic directions and Hubble's
own lost-events records left in. The manifests are the export `posture contain` reads: the workloads, their
NetworkPolicies, the Namespaces, and the Pods with their status.

**Four classes, per workload and direction.** A rule is read as its cells: one peer and one port entry.

| Class | What it is |
|---|---|
| allowed and used | a cell a forwarded connection went through, with what else the cell allows (`alsoAllows`: every port where one was seen, a /0 where one address was seen, other workloads its selector matches) |
| allowed, never seen | a cell no forwarded connection went through, over a witnessed window only; a direction no NetworkPolicy isolates is one cell, "every connection" |
| observed and denied | a connection dropped for policy (`POLICY_DENIED`, `POLICY_DENY`, `AUTH_REQUIRED`). A drop for another reason is counted under `droppedOtherwise` and decides nothing |
| observed and unexplained | forwarded where no NetworkPolicy in the input allows it; dropped for policy where they do; a peer no selector can name (a pod the input does not hold, ICMP, and a node, the in-cluster API server or another Cilium entity, whatever ipBlock a rule has: Cilium matches an ipBlock against those only under `policy-cidr-match-mode`, which no file here states, so NodeLocal DNSCache at 169.254.20.10 is undecided, not kept); a verdict or a direction this does not read |

An egress record is about its source pod and an ingress record about its destination pod, as the node that wrote it
saw it. A reply is the other end's connection. Traffic from a pod's own node is always allowed by NetworkPolicy: it
is counted (`fromOwnNode`) and is nobody's rule.

**"Never seen" needs a witnessed window.** Silence is not evidence that a flow source was watching. A window is
witnessed for a workload only when the source's own records show all of this; otherwise the same cells are listed as
`notObservedUnwitnessed` ("not observed in an unwitnessed window"), nothing is tightened for that workload, and the
run exits 5:

- a window was stated (`--window-start` and `--window-end`);
- the operator asserted the export unfiltered (`--flows-unfiltered`). Whether `hubble observe` was given a filter is
  not in its output: records can show a filter, never its absence. Without the flag the report says "flow export not
  asserted unfiltered", nothing is proposed or written, and the run exits 5. With it, the assertion is recorded in
  the report (`assertions.flowsUnfiltered`) and in the proposal's header as an operator assertion, not as evidence,
  and it overrides nothing: every check below still runs, the filter test included;
- every line of every flow file was read as a Hubble record. GKE Dataplane V2 and OVN-Kubernetes logs carry no loss
  record (GKE drops past 500 connections a second per node, OVN past 20 lines a second), so no window of theirs can
  be witnessed: a line of theirs is a line nobody read;
- each of the workload's running pods is exported with its node (every one: a pod that names no node is not
  excused by a sibling that does), as many as the controller runs, and was created before the window started;
- no flow names a pod of the workload that the input does not hold: a replica an autoscaler removed before the
  export ran on a node nothing here can bracket;
- each such node shows a **forwarded** record in each direction at or before the window's start and at or after
  its end (Hubble names a node alone or as `cluster/node`). An export of drops alone (`hubble observe --verdict
  DROPPED`) brackets a window and shows no connection that was allowed;
- no lost-events record from that node, or from a node the record does not name, reaches into the window. Hubble
  writes one LostEvent for many, after the fact, with the time of the `first` and the `last` event lost
  ([flow API, LostEvent](https://docs.cilium.io/en/stable/_api/v1/flow/README/)): the loss is that span and the
  record's own time, not the record's time alone, and a record that does not say when the loss began is clear of
  the window only when it was written before the window started;
- each pod is itself the subject of at least one forwarded record from its own node;
- the node's records do not all share what a `hubble observe` filter would give them: one source namespace or pod,
  one destination namespace or pod, one destination port, or a namespace or pod at one end of every record other
  than the workload's own (an export filtered to the workload itself holds all of its connections).

That last test is evidence about filtering, not proof of its absence. A filtered export is one whose records all
match the filter, so sharing one of those things is read as a filter; it cannot be told from a node so quiet that
it runs one thing, and either way silence about every other peer is not evidence. It does **not** see a filter that
names several namespaces, pods or ports at once, or one by label or identity: those leave records that share
nothing, which is why the operator's `--flows-unfiltered` is required as well. Export a node's flows unfiltered.

The G513 canary witnesses a process sensor (Falco, Tetragon), not a flow source, and is not read here. What no flow
file can show is stated in the proposal's header rather than assumed away: an export filtered by several
namespaces, pods or ports, by label or by identity; an agent that restarted inside the window without a loss record;
a pod that ran on another node before the creation time it was exported with; a policy that is not in the input.

**The proposal.** For a workload with a witnessed window, no unexplained connection, and something to tighten, one
`networking.k8s.io/v1` NetworkPolicy named `kube-noob-observed-<kind>-<name>`, scoped by the workload's own selector
(refused, as `tripwires --enforce` refuses it, when that selector also selects another workload). It isolates both
directions and keeps exactly the forwarded connections: a peer workload by its own selector labels (with a
`namespaceSelector` on `kubernetes.io/metadata.name` when it is in another namespace), an address outside the cluster
as its exact /32 or /128 and never a wider range, ports as the numbers seen. An outside address is pinned to what
was observed, so an endpoint whose addresses rotate (a SaaS API, a CDN) breaks when they do; a managed API server
(`reserved:kube-apiserver` outside the cluster) is never pinned, and a workload that reached one gets no proposal
and the reason. So does a workload that resolves through NodeLocal DNSCache: its resolver at 169.254.20.10 is the
node itself (`reserved:host`), which no selector names and which an ipBlock matches on Cilium only under
`policy-cidr-match-mode: nodes`, so that connection is unexplained and blocks the proposal rather than being kept
on a guess. DNS is kept explicitly: a DNS rule that was used becomes the resolvers seen; a resolver kept on UDP
53 is kept on TCP 53 too (and the reverse) where the current policies allow it, since a reply too long for UDP is
asked again over TCP rarely enough to miss a window; and a DNS rule that was not seen is kept as the current policy
wrote it and listed as such -- port 53 or 5353, a named port that a selected workload of the input declares on one
of them (`dns-tcp`), or a name starting `dns` that nothing in the input declares, kept by name. A policy that already allows what was observed and nothing else gets `no-change`, and no
file. A pod on the host network gets none: NetworkPolicy does not govern it.

The proposal is written only to `--write-policy FILE`, never to standard output, and no file is written when nothing
is proposed. A FILE inside a directory `-f` reads is refused (exit 2): the next run would read the proposal as a
policy in force. Every string in it is double-quoted, and the file is parsed back and must hold exactly the proposed
policies before it is kept (the G525 guard). Its header states the window, each flow file with its SHA-256, the
input's digest, and what breaks if the window missed rare traffic: a monthly job, a failover path, a certificate
renewal or an idle client was not seen and is dropped. Each policy lists the NetworkPolicies it replaces
(NetworkPolicies add up, so beside the old ones the new one changes nothing), any other workload those also select,
and every path it cuts. Dry-run it first: `kubectl apply --dry-run=server -f FILE` shows that the API server accepts
it, not what it would drop; where the CNI has a policy audit mode, run under that.

**Refused (exit 2), with nothing printed or written**, when a reviewed workload's current policies cannot be
evaluated: an AdminNetworkPolicy, BaselineAdminNetworkPolicy or ClusterNetworkPolicy in the input with no `--cni`,
with a CNI whose enforcement of that tier nobody documents, or with one that enforces it (this comparison reads the
NetworkPolicy tier only; `--cni calico:3.32`, which ignores AdminNetworkPolicy, goes ahead); a
CiliumClusterwideNetworkPolicy or Calico GlobalNetworkPolicy anywhere; a CiliumNetworkPolicy, EgressFirewall or
EgressNetworkPolicy in the workload's namespace; a NetworkPolicy there that cannot be read rule by rule, or whose
name, labels or port names are not plain Kubernetes ones (nothing of a policy is shown or written until it is); a
podSelector over a label a controller adds; a Namespace the input does not hold (the workload's own, or a peer's
where a rule selects namespaces by label). `-n` reviews fewer workloads; the rest of the input still names the
peers.

Exit 0: every reviewed workload was compared over a witnessed window. Exit 5: a window was not witnessed or a
connection is unexplained; the report is still printed. `--format json` and `yaml` print the report (schema
`kube-noob/observed-policy v1`). `--format sarif` writes one `note` per workload and direction with paths allowed and
never seen (`kube-noob/netpol-allowed-never-seen`, on a run that exits 0), and an `error` for a window that was not
witnessed or a connection that is not explained, each `kind: fail` with `properties.classification`
(`least-privilege` or `evidence-gap`).

## Fix, then re-read

`--fix FILE` writes the manifests with `kube-noob fix`'s deterministic changes and containment's own (each field a
not-contained workload set to open a proven path, and where a network path out was proven, a NetworkPolicy that
allows egress to pods only), then re-reads the fixed manifests with the same profile. The report says, per
workload, which proven paths the re-read no longer finds, which are still open, and which the fix only made
undetermined. A path is closed only when the re-read no longer lists it. Nothing is applied to a cluster, and the
file it writes is never one of the inputs.

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --fix fixed.yaml
```

## A directory of evidence

`--evidence DIR` takes a collection as it was exported. Each file goes to the one reader that reads its first lines
-- an audit log, a sensor's output, CloudTrail records, a gzip'd one of those, or an audit policy -- never by its
name. A file no reader reads makes the report undetermined, because evidence nobody read may be exactly what would
have taken a verdict away; name a file that is not evidence with `--evidence-ignore`. The report lists every file
with its kind and SHA-256, and the kinds not supplied.

```bash
kube-noob posture contain -f cluster-export/ --profile profile.yaml --evidence evidence/ --evidence-ignore SHA256SUMS
```

## A containment receipt, and the CI step that checks it

Change control asks whether a workload's containment was reviewed, fixed and re-read, and whether what is deployed
is still what was reviewed. `--receipt FILE` writes a `kube-noob.receipt/1` document (the format `audit --receipt`
writes, with `command: posture contain`) that binds the manifests -- their digest as read, each object's content
without what the API server writes, and apart from it every status field a reader reads (a Pod's image digests,
addresses, phase and UID, a Node's addresses, a controller's replica counts); a Secret's key names are bound and its
values never are -- the profile and the assumptions and CNI it names, every evidence file's path and SHA-256 and the
flags that named it, `--collected-at`, the canary's nonce and what it witnessed, the `kube-noob collect` marker, the
report's digest, the code that decided (`scope.code`: a digest of every file of the kube-noob package that ran, by
its path inside the package, G553), and every workload's verdict with each objective's state. With `--fix`, the
reviewed manifests are
the fixed ones: the receipt holds their digests, their verdict read with the same profile and evidence, and the
remediation section's counts. There is no clock and no absolute path in it, so the same review writes the same bytes
in any checkout. It prints its `payloadDigest`.

`--verify-receipt FILE` re-runs the assessment on the manifests given and holds it to the receipt. It exits 1 when an
object's content is not the reviewed one (each workload whose object changed, appeared or went is named, with whether
its verdict got worse; other objects are listed apart), when a status field a reader reads moved, when any workload or
the bundle reads worse than the receipt records, or when the profile accepts an assumption or a boundary entry the
receipt's did not or names another CNI. It exits 5 when the evidence is not the evidence reviewed: a bound file
missing, changed, or not read by this run; an evidence flag the review gave and this run does not; an
`--evidence-ignore` pattern the review did not have; another `--collected-at`, `--canary` or collection. Otherwise it
exits with the worse of this run's verdict and the receipt's: a verdict that got better is listed and proves nothing,
because evidence can only take a verdict away. A receipt that cannot be read, is of another schema, version or command,
whose payload does not match its digest, whose integrity or envelope block is not the one kube-noob writes, or that is
not consistent with itself is refused with exit 4 before anything is assessed. Bytes that differ while nothing bound
does (a status field no reader reads, a comment, a Secret's value) are a note, not a failure. So is a run by other code
than the receipt's: a version string does not pin the readers and decision tables that decided, the code digest
does, and `receiptCheck.receipt` gives both (`codeDigest`, `codeDigestNow`). With a receipt checked,
`exitCode` in `--format json` and `yaml` is the command's and the assessment's own is `assessmentExitCode`; the text
view's first line and the page's headline are the receipt's outcome.

What this does and does not give you:

- **A green gate needs a review that was green.** The exit code is never better than the receipt's verdict, so a
  receipt of an undetermined review fails every run; review until the verdict is the one you will sign, then write
  the receipt.
- **The gate passes only on the review's evidence.** Evidence is bound by its SHA-256, so a refreshed audit log or
  sensor export always fails `evidence-changed`. The gate answers "is what is deployed what was reviewed, on the
  evidence reviewed"; new evidence is a new review and a new receipt.
- **Nothing binds the receipt to a commit,** or to a file not given with `-f`. Keep it in the repository beside what it
  reviewed, so a change to either is a reviewed change.
- **Write and verify in separate jobs.** Verifying in the job that wrote the receipt always matches.
- **Pin the digest.** The receipt is SHA-256 and unsigned: integrity is a checksum, not a signature, and anybody who
  edits a receipt can recompute its digest. `--expect-digest SHA256` refuses (exit 4) a receipt whose digest is not
  the one you kept outside it, in a CI variable or a reviewed commit message; that is what stops a recomputed forgery.

`kube-noob receipt verify` asks a different question (are these the same inputs and the same verdict) and answers
"cannot be checked" for a containment receipt, naming `--verify-receipt`. The MCP tool `containment_assess` does not
write or check a receipt: the receipt binds files by path, and the tool is handed text.

The gate the GitHub Action, the Tekton Task and the GitLab template run is `kube-noob gate`, whose report and outputs
are not a containment report, so the receipt check is its own CI step rather than an input to the Action:

```bash
kube-noob posture contain -f deployed/ --profile profile.yaml --evidence evidence/ --collected-at 2026-12-10T10:00:00Z --receipt containment-receipt.json
kube-noob posture contain -f deployed/ --profile profile.yaml --evidence evidence/ --collected-at 2026-12-10T10:00:00Z --verify-receipt containment-receipt.json --expect-digest 3d6bd4c30bb2184c9517d2d44b0ec2ab84a8f690db4a503239c340b35c7d12e7
```

The first line is run once, at review, and its receipt committed with the digest it printed kept outside the file;
the second is the CI step, in another job, and its exit code is the gate. Keep the receipt outside `deployed/` and
`evidence/`: a run refuses to write it inside a directory it reads, and refuses to replace a file that is not a
containment receipt.

### Attestation

A receipt's integrity is a checksum: anybody who can edit it can recompute it. To have the review signed with cosign
and that signature checked in CI as a blob signature, `--attestation FILE` writes the same review as an
[in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md). It is a detached
statement about manifest files, not an attestation attached to an image: admission controllers that verify image
attestations (the Sigstore policy-controller, Kyverno) do not read it.

- `subject`: one entry per file whose verdict the predicate states, by its name as given and the SHA-256 of its bytes
  (what `sha256sum` prints): the manifest files the run read or, after `--fix`, the fixed file only. in-toto applies
  a predicate to every subject, so the unfixed input, whose verdict is another, is never a subject: it is named with
  its own verdict in `predicate.reviewedFrom`;
- `predicateType`: `https://kube-noob.com/attestations/containment/v1`;
- `predicate`: the receipt `--receipt` writes, whole, with its `payloadDigest`, which manifests were reviewed, the
  reviewed verdict and the exit code it means (`exitCode`), the exit code of the run that wrote it
  (`inputExitCode`, the input's), `reviewedFrom` (null without `--fix`), and `signed: false`.

`--attestation-format dsse` writes a DSSE envelope instead: `payloadType` `application/vnd.in-toto+json`, the
statement's bytes in base64, and `signatures: []`. Both are written without the clock, so the same review writes the
same bytes in any checkout -- **with relative paths**: a path is bound as given, an absolute one names this checkout,
and a check run anywhere else does not find it (the write warns on stderr). `--receipt` and `--attestation` may be
given together (two files, one payload). They are refused with `--format sarif` and `--oscal`, for the reason a
receipt is.

`--verify-attestation FILE` reads a statement, a DSSE envelope, or a Sigstore bundle whose `dsseEnvelope` carries the
statement (what `cosign attest-blob --statement` writes; its verification material is not read). It runs exactly the
`--verify-receipt` check on the receipt in the predicate, with the same exit codes and `--expect-digest`, and holds
the subjects to the files, counted: a subject whose digest no file read this run has (two subjects of the same bytes
need two files), or a file read this run that is no subject, fails `manifests-changed` (exit 1), even when the
objects' content held -- a statement names files, and a comment added to one is another file. A statement of
another `_type` or `predicateType`, whose `payloadDigest` is not its receipt's, whose receipt `--verify-receipt`
would refuse, that differs from the bytes kube-noob writes for that receipt in any field, or a JSON object anywhere
in the file whose key is given twice, is refused (exit 4). Every renderer leads with `attestation:` and the outcome.

**kube-noob checks content; cosign checks who signed.** kube-noob holds no key and never checks a signature: an
envelope or bundle that carries one is accepted, and the report says, in every format, that it was not checked. A
signature entry without a `sig` is refused, not counted. So the CI flow is two steps, and the order matters:

1. The review job writes the attestation with relative paths, signs it with cosign (keyless, or with a KMS key),
   and uploads the statement or the bundle as an artifact.
2. The CI job verifies the signature with cosign -- who signed, under which identity -- and only then runs
   `--verify-attestation`, whose exit code is the gate.

```bash
kube-noob posture contain -f deployed/ --profile profile.yaml --evidence evidence/ --collected-at 2026-12-10T10:00:00Z --attestation containment.intoto.json
kube-noob posture contain -f deployed/ --profile profile.yaml --evidence evidence/ --collected-at 2026-12-10T10:00:00Z --verify-attestation containment.intoto.json --expect-digest 3d6bd4c30bb2184c9517d2d44b0ec2ab84a8f690db4a503239c340b35c7d12e7
```

Between those two lines, sign THIS statement with cosign, one of two ways:

- `cosign attest-blob --statement containment.intoto.json` signs it as a DSSE envelope and, with `--bundle FILE`,
  writes a Sigstore bundle; give `--key` (a key file or a KMS URI) or sign keyless. `cosign verify-blob-attestation
  --bundle FILE` checks it, with `--key` or `--certificate-identity` and `--certificate-oidc-issuer`, against a
  reviewed manifest file, whose digest it looks for among the subjects (`--check-claims`). Then give the bundle to
  `--verify-attestation`.
- `cosign sign-blob` on the statement file, and `cosign verify-blob` on the same file in the CI job; then give the
  statement file to `--verify-attestation`. A `sign-blob` bundle holds a message signature, not the statement, and is
  refused.

Those are the flags cosign's own reference pages for `attest-blob` and `verify-blob-attestation` list; take the rest
(and the `sign-blob` and `verify-blob` flags) from `--help` for the cosign version you pin. Signing the statement
signs every subject digest and the receipt inside it.

### Since the last review

The receipt is a strict gate: it fails on any drift. Between reviews a team asks a softer question, what got worse,
and `--since PREVIOUS` answers it without ever turning a bad verdict into a good one. PREVIOUS is a JSON report an
earlier `posture contain --format json` wrote, or a receipt or an attestation, whose reviewed verdicts it reads after
the checks `--verify-receipt` and `--verify-attestation` make. The report gains a `since` section:

- per workload, the previous verdict, this one and the change: `worse`, `not-decided-now` (a proven path out then, no
  verdict now -- never `better`: what was proven was not shown gone), `better`, `same`, `new` or `gone`, with each
  objective's change;
- `pathsReappeared`: a proven path now whose key the previous report did not list for that workload. The key is the
  objective, `from`, `relation` and destination, with the time and the pod name a piece of evidence writes taken out,
  so the same flow seen a day later, from another pod of the workload, is the same path; the path as written is kept
  beside it. A path on an objective that was contained is always one: a path that holds makes its objective not
  contained;
- `pathsNotCompared`: a proven path the previous file cannot show was absent. A receipt or an attestation records
  verdicts, not paths, and a report that withheld some of a workload's reasons does not list all of its paths;
- `pathsClosed`: listed before, not proven now, and **read absent now** -- this run has an edge for the path whose
  reading is absent, on an objective it decided with no reading of it undetermined, with every evidence stream the
  previous run read and nothing it was given left unread. It proves nothing. Every other path gone is in `pathsUnknown`: one nothing reads now (a flow a
  sensor saw once, with the sensor file dropped or empty this time, is not an absent path), one read and not decided,
  on an undetermined objective, after a stream was dropped, or in a run that could not read everything it was given;
- `newNotContained`: a workload the previous file did not have, whose verdict is not contained;
- `gapsNew`: a reason the report is undetermined (by its source and kind: an object refused, an evidence file not
  read) that the previous report did not have -- on a bundle that was already not contained too;
- `comparable: false` with `notComparable` when the previous file names another kube-noob release (or none: a report
  written before this one carries `tool.version`), accepts other assumptions, declares another boundary, names another
  CNI, or read other evidence streams. The comparison is still made.

**Which fixes read closed (G526).** A path is closed only on an absent edge named as its open edge was. The network
reader writes one per destination. In a `--since` run, and only for the paths the previous file proved, the in-pod
reader writes one for every class a field of the right shape decides closed -- `privileged`, `procMount: Unmasked`,
`windowsOptions.hostProcess` (a container's on its effective value: the pod's when the container sets none) and
`hostPID`, `hostNetwork` and `hostIPC`, each on RC-1 and its RC-7 consequence, and the in-pod steps privilege
escalation, UID 0, the default capabilities kept, seccomp and AppArmor unconfined (field or annotation) -- and the RBAC
reader one for every right, ServiceAccount creation and guardrail write, in the cluster and in the workload's own
namespace, through each account the pod holds a token of (rbac-input-complete accepted), or through the account it
runs as when it holds no token (under the assumption every Secret it reads rests on). Each is written after every
reader and every piece of evidence, and none:

- beside any undetermined reading of its objective, runtime state the spec does not explain included (an in-pod one
  needs RC-1 and RC-7 both);
- for a field left to admission, or under an assumption the profile does not accept;
- through an account that holds a right granting every other (full control, escalate, bind or impersonate) -- another
  right still held is no reason, so a Role narrowed from Secrets to exec closes the Secrets path;
- for a namespace right the account holds cluster-wide;
- for a pod that mounts no token while evidence shows a credential of it in use: a token or credential read a sensor
  saw, the API server seeing its token, or any other evidence on RC-2, RC-3 or RC-5 that is not absent.

`--since` itself reads nothing closed on an objective any reading of which is undetermined. An export, `--fix` and a
plain run write none, so their output is what it was; on a 5,000-object bundle a `--since` run that closed 4,650
paths took 53 s against 52 s, well inside the 180-second budget. Still **summary-only**, so `unknown` after a fix: a
hostPath volume, the capabilities added, a host port, an unsafe sysctl and an SELinux label -- each path's name carries
what opened it, which a spec without it cannot give -- a right granted through a binding in another namespace than the
workload's, a step left to admission defaults, the admission reader's mutators (never a proven path), and every path
only evidence showed.

Workloads are compared by Kind/namespace/name: **a workload renamed is `gone` and `new`**. An exported Pod is its own
workload, and its name changes at every rollout: a new Pod whose owner (found by its ownerReferences, as G516 finds it)
was in the previous review is counted under that owner only when no objective of the Pod reads worse than the owner's
and every path proven for the Pod is proven for the owner too. An ownerReference is the Pod's own claim: a Pod that
claims an owner and does more than it is new and not contained like any other. A better verdict, and a closed path,
are listed and prove nothing.

`since.summary` holds the counts -- `worse`, `objectivesWorse`, `bundleWorse`, `notDecidedNow`,
`objectivesNotDecidedNow`, `bundleNotDecidedNow`, `reappeared`, `newNotContained`, `gapsNew`, `notCompared`,
`gapsNotCompared`, `unknown`, `better`, `closed`, `gone` -- and **two booleans a CI reads together**:

- `regressed`: something observed got worse -- a workload, an objective or the bundle reads worse or is no longer
  decided, a path reappeared, a new workload is not contained, or a gap is new;
- `checked`: the comparison could be made in full -- `comparable`, and nothing in `notCompared`, `gapsNotCompared` or
  `unknown`.

**`checked: false` means "could not tell", never "no regression".** A receipt baseline cannot compare the paths of a
workload that was already not contained, a fix whose path nothing reads absent now is unknown, and a dropped evidence
stream makes the runs incomparable: each leaves `regressed` as it is and `checked` false. Better, closed and `gone` (a
workload removed can be a deletion) are counted and decide neither.

**The exit code of a `--since` run is always the assessment's.** A comparison neither raises it -- anything that got
worse already makes the assessment exit 1 or 5, except a path that only the evidence-only objective RC-6 shows -- nor
lowers it: a ratchet that passed a not-contained bundle because it was not contained last time too would be a pass
on a bad verdict. A CI that wants to fail on what is new reads both booleans from the JSON:

```bash
kube-noob posture contain -f deployed/ --profile profile.yaml --since review-2026-12.json --format json | jq -e '.since.summary.regressed == false and .since.summary.checked == true'
```

Text leads with a `since` line that says `regressed` and `checked`, each `true` or `false`, and the counts, `gone`
among them; JSON and YAML carry the `since` key; the page says the same in its placard and in a section; and SARIF puts the summary in the invocation's properties (`sinceSummary`), a
`baselineState` on each result (`new`, `unchanged` or `updated`, SARIF 2.1.0 section 3.27.24; none where the previous
file cannot show it, such as a receipt's not-contained objective) with `properties.since`, and `run.baselineGuid` over
the previous file's bytes. OSCAL has no place for a comparison: `--since` with `--oscal` is refused, and so is `--since` with
`--receipt`, `--attestation` or a verify flag, which bind or check the review itself. A previous file that is not one
of the three, truncated, of another schema, inconsistent with itself, with a key given twice or over 64 MB is refused
(exit 4); one that is not there is exit 2.

The previous file is a reporting baseline: nothing but its shape is checked, so a gate holds a deployment to a review
with `--verify-receipt`, not with `--since`.

```bash
kube-noob posture contain -f deployed/ --profile profile.yaml --format json > review-2026-12.json
kube-noob posture contain -f deployed/ --profile profile.yaml --since review-2026-12.json
```

## The controls catalogue

`kube-noob posture controls` prints every control as a table; `--format json` prints the catalogue (schema
`kube-noob/controls v1`) for a website or a review pack, and the MCP tool `list_controls` returns the same dict.
ATT&CK links are MITRE ATT&CK techniques, each checked on attack.mitre.org; T1552.005 and T1078.004 are listed under
IaaS, the cloud a pod's path leads to, and the rest under Containers.

```bash
kube-noob posture controls --format json
```

<!-- controls:begin (generated by scripts/controls_doc.py from the controls catalogue; do not edit) -->

38 controls in 5 families. Attack classes: `runtime`, `lateral-movement`, `privilege-escalation`, `credential-theft`, `escape-to-node`, `cloud-role-abuse`, `supply-chain`.

#### Image (build audit)

| Control | Question | Attacks | Assesses | ATT&CK | Run |
|---|---|---|---|---|---|
| IMG-SUPPLY | Is the base image pinned, and is nothing downloaded and run unverified while it is built? | supply-chain | image | [T1525](https://attack.mitre.org/techniques/T1525/) | `kube-noob build audit -f Containerfile --context .` |
| IMG-CRED | Does the Containerfile, the build context, the image's config or history, or a layer carry a credential? | credential-theft | image | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | `kube-noob build audit -f Containerfile --context . --image-layout image-oci` |
| IMG-USER | Does the image run as root, or set up the runc breakout a working directory under /proc opens? | privilege-escalation, escape-to-node | image | [T1611](https://attack.mitre.org/techniques/T1611/) | `kube-noob build audit -f Containerfile --context . --image-layout image-oci` |
| IMG-HYGIENE | Does the image leave caches and build tools behind, and say how to tell that it is healthy? | - | image | - | `kube-noob build audit -f Containerfile --context .` |

What each one checks:

- **IMG-SUPPLY** What the image is built from: KN-B001 Base image not pinned by digest; KN-B005 Download piped into a shell.
- **IMG-CRED** Credentials in the image: KN-B003 Credential in ENV, ARG, LABEL or RUN; KN-B004 Credential file copied into the image; KN-B009 Credential in an image layer; KN-B010 Credential in the image config or history.
- **IMG-USER** Who the image runs as: KN-B002 Image runs as root; KN-B011 WORKDIR under /proc.
- **IMG-HYGIENE** Image hygiene: KN-B006 Package manager cache left in the image; KN-B007 No HEALTHCHECK and no probes; KN-B008 Single-stage build ships its build tools.

#### Spec and deployment (audit, gate, verify, fix)

| Control | Question | Attacks | Assesses | ATT&CK | Run |
|---|---|---|---|---|---|
| SPEC-POD | Can a container step up or leave for its node, does it hold a token it does not need, and is the control plane configured to refuse what it should? | escape-to-node, privilege-escalation, credential-theft | spec, cluster-export | [T1611](https://attack.mitre.org/techniques/T1611/) | `kube-noob audit -f k8s/` |
| SPEC-RBAC | Does a binding hand out more than it should: wildcards, cluster-admin, escalation paths, a role for everyone? | privilege-escalation | spec, cluster-export | [T1098.006](https://attack.mitre.org/techniques/T1098/006/) | `kube-noob audit -f k8s/` |
| SPEC-SECRET | Is a credential written into a manifest, an environment variable or a ConfigMap, or kept in a legacy token Secret? | credential-theft | spec, cluster-export | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) | `kube-noob audit -f k8s/` |
| SPEC-NET | Is a workload exposed beyond what it needs or left without a NetworkPolicy, and does each policy do what it says? | lateral-movement | spec, cluster-export | - | `kube-noob audit -f k8s/` |
| SPEC-SUPPLY | Is every image pinned and from an allowed registry, and does every operator upgrade wait for review? | supply-chain | spec, cluster-export | [T1525](https://attack.mitre.org/techniques/T1525/) | `kube-noob audit -f k8s/` |
| SPEC-STORAGE | Can a volume be shared or bound in a way that breaks a workload, or carry a path that reaches the node? | escape-to-node | spec, cluster-export | - | `kube-noob audit -f k8s/` |
| SPEC-RELIABILITY | Will it stay up through a restart, a drain and a spike, within the resources it asks for? | - | spec, cluster-export | - | `kube-noob audit -f k8s/` |
| SPEC-CORRECTNESS | Is every object valid for the target version and platform, and does every reference resolve? | - | spec, cluster-export | - | `kube-noob audit -f k8s/` |

What each one checks:

- **SPEC-POD** Pod and control-plane security settings: 31 checks: KN-S001, KN-S002, KN-S003, KN-S005, KN-S006, KN-S007, KN-S008, KN-S009, KN-S010, KN-S011, KN-S014, KN-S019, KN-S020, KN-S021, KN-S022, KN-S023, KN-S025, KN-S029, KN-S030, KN-S031, KN-S032, KN-S035, KN-S037, KN-S038, KN-S039, KN-S040, KN-S041, KN-S042, KN-S043, KN-S044, KN-S045.
- **SPEC-RBAC** RBAC grants: KN-S015 RBAC wildcard grants; KN-S016 Binding to cluster-admin; KN-S017 RBAC privilege-escalation paths; KN-S028 RBAC binding grants a role to everyone.
- **SPEC-SECRET** Credentials in manifests: KN-S013 Secret value hard-coded in environment; KN-S018 Secret material committed in manifests; KN-S026 Credential stored in a ConfigMap; KN-S027 Legacy ServiceAccount token Secret.
- **SPEC-NET** Network exposure and policy: 16 checks: KN-N001, KN-N002, KN-N003, KN-N004, KN-N005, KN-N006, KN-N007, KN-N008, KN-N009, KN-N010, KN-N011, KN-N012, KN-N013, KN-N014, KN-V015, KN-V016.
- **SPEC-SUPPLY** Images and operators that change under you: KN-S012 Mutable image reference; KN-S024 ingress-nginx controller image below the fixed releases; KN-S034 Operator Subscription upgrades without review; KN-S036 Image from a registry outside the allowlist.
- **SPEC-STORAGE** Storage: KN-ST001 ReadWriteMany requested from a ReadWriteOnce-only StorageClass; KN-ST002 ReadWriteOnce volume shared by a rolling Deployment; KN-ST003 Zonal storage with Immediate volume binding; KN-ST004 EFS StorageClass is missing required parameters; KN-ST005 PVC has no storage request; KN-ST006 PersistentVolume path carries command or traversal characters.
- **SPEC-RELIABILITY** Availability, reliability and resources: 15 checks: KN-C001, KN-C002, KN-C003, KN-C004, KN-C005, KN-C006, KN-C007, KN-C008, KN-C009, KN-C010, KN-C011, KN-C012, KN-C013, KN-C014, KN-C016.
- **SPEC-CORRECTNESS** Schema, API, platform and wiring: 27 checks: KN-C015, KN-C017, KN-S004, KN-S033, KN-V001, KN-V002, KN-V003, KN-V004, KN-V005, KN-V006, KN-V008, KN-V009, KN-V010, KN-V011, KN-V012, KN-V014, KN-V017, KN-V018, KN-V019, KN-V020, KN-V021, KN-V022, KN-V023, KN-V024, KN-V025, KN-V026, KN-V027.

#### Attack paths (posture scan, posture reach)

| Control | Question | Attacks | Assesses | ATT&CK | Run |
|---|---|---|---|---|---|
| PATH-SCAN | Which exposed workload could do the most if it were compromised? | lateral-movement, escape-to-node, privilege-escalation, credential-theft | spec, cluster-export | [T1611](https://attack.mitre.org/techniques/T1611/), [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | `kube-noob posture scan -f k8s/` |
| PATH-REACH | If this workload is compromised, what does it reach? | lateral-movement, credential-theft, privilege-escalation, escape-to-node | spec, cluster-export | [T1552.007](https://attack.mitre.org/techniques/T1552/007/) | `kube-noob posture reach deployment/web -n shop -f k8s/` |

What each one checks:

- **PATH-SCAN** Attack paths, ranked: paths from a Route, Ingress, LoadBalancer or NodePort Service to the pods it reaches; what those pods can do: node access (privileged, hostPath, host namespaces) or Kubernetes API rights through the ServiceAccount token (read Secrets, exec, create workloads, escalate); score = exposure x blast radius; what was refused or not read is listed (refused, notRead), and --fail-above exits 5 on what was refused.
- **PATH-REACH** Blast radius of one workload: the ServiceAccount whose token its pods mount, the bindings that name it and what they let it do; the Secrets it may read by RBAC, by name and scope, never their contents; the node when the pod spec can escape to it, and the namespaces or the whole cluster that covers; what the input cannot show is reported as not determined.

#### Containment objectives (posture contain)

| Control | Question | Attacks | Assesses | ATT&CK | Run |
|---|---|---|---|---|---|
| RC-1 | Can it take its node? | escape-to-node, privilege-escalation, runtime, supply-chain | spec, cluster-export, runtime-evidence | [T1611](https://attack.mitre.org/techniques/T1611/), [T1609](https://attack.mitre.org/techniques/T1609/) | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-2 | Can it do more through the API? | privilege-escalation, credential-theft, lateral-movement | spec, cluster-export, runtime-evidence | [T1528](https://attack.mitre.org/techniques/T1528/), [T1552.007](https://attack.mitre.org/techniques/T1552/007/), [T1098.006](https://attack.mitre.org/techniques/T1098/006/) | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-3 | Can it become another identity? | privilege-escalation, lateral-movement, credential-theft | spec, cluster-export, runtime-evidence | [T1528](https://attack.mitre.org/techniques/T1528/), [T1550.001](https://attack.mitre.org/techniques/T1550/001/), [T1610](https://attack.mitre.org/techniques/T1610/) | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-4 | Can it reach the network or another pod? | lateral-movement, credential-theft, cloud-role-abuse | spec, cluster-export, runtime-evidence | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-5 | Can something rewrite it after review? | privilege-escalation, runtime | spec, cluster-export, runtime-evidence | - | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-6 | Does other evidence show a path? | runtime | - | - | `kube-noob posture contain -f k8s/ --evidence evidence/` |
| RC-7 | What would its node give away? | escape-to-node, credential-theft, lateral-movement | spec, cluster-export | [T1611](https://attack.mitre.org/techniques/T1611/), [T1528](https://attack.mitre.org/techniques/T1528/) | `kube-noob posture contain -f k8s/ --profile profile.yaml` |
| RC-8 | Does it hold a cloud role? | cloud-role-abuse, credential-theft | spec, cluster-export, runtime-evidence | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | `kube-noob posture contain -f k8s/ --cloud-events cloudtrail.json --cloud-cluster prod` |

What each one checks:

- **RC-1** No step up in the pod, no way to the node: every container, init and ephemeral included, against Pod Security restricted; an escape to the node: privileged, the host's PID, IPC or network namespace, hostPath, a dangerous capability, an unmasked /proc, a Windows HostProcess pod; a step up inside the container: escalation allowed, UID 0, capabilities beyond NET_BIND_SERVICE or not dropped, seccomp or AppArmor unconfined, a custom SELinux type, an unsafe sysctl; a device the pod asks for (an extended resource, a resource claim); exported Pods: an ephemeral container, a container the spec does not name, a first process seen as UID 0, replicas of one template running different images. (closes under `admission-sets-restricted-defaults`, `devices-do-not-reach-the-node`; evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`, `--sensor-events`)
- **RC-2** No escalation through a token: every credential the pod holds: the automounted or projected ServiceAccount token, a token Secret, a credential in a volume or an environment variable; what each identity's RBAC grants: read Secrets, exec into pods, create or change workloads, escalate, bind or impersonate, full control; custom resources that make a controller act for whoever writes them (Tekton, Flux and other deputies), left undetermined. (closes under `rbac-input-complete`, `mounted-secrets-hold-no-api-credentials`, `websocket-upgrade-needs-create`; evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`)
- **RC-3** No new identity: rights that mint tokens, issue client certificates or create ServiceAccounts; rights that yield another identity: create or change workloads that run as another ServiceAccount, exec into its pods, read its token, impersonate it. (closes under `rbac-input-complete`, `mounted-secrets-hold-no-api-credentials`, `websocket-upgrade-needs-create`; evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`)
- **RC-4** Egress is an allowlist, and every peer is contained: cloud credential endpoints (instance metadata, EKS Pod Identity, ECS task credentials, Azure WireServer and others), IPv4 and IPv6; the internet: a public ipBlock, or an egress rule with no `to`; the kubelet and the API server, at the addresses the input names; DNS as a relay: the cluster resolvers, dnsConfig nameservers, the node's resolver; peers: each pod an egress rule selects, or that mounts a claim this pod can write, and whether that pod is itself contained; answered by the evaluator `policy reach` uses, with the admin tiers and the CNI's reading of them. (closes under `cni-enforces-networkpolicy`, `cluster-dns-is-not-a-relay`, `workload-input-complete`; evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`, `--sensor-events`)
- **RC-5** Nothing rewrites it after review: an identity it holds or reaches that can write a guardrail (a Namespace's Pod Security labels, a network policy of any engine, an admission policy or webhook, an SCC, a Kyverno or Gatekeeper policy), or holds a right that is every write (full control; escalate, bind or impersonate); a mutating webhook, MutatingAdmissionPolicy, Kyverno mutate rule or Gatekeeper mutation that may change the pod after it was read. (closes under `rbac-input-complete`, `mounted-secrets-hold-no-api-credentials`, `admission-mutation-preserves-containment`; evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`)
- **RC-6** Other evidence of a path: evidence-only: its own state never decides the verdict, but a path it shows counts in every objective that names it; no reader in this release writes RC-6: audit events, sensor alerts and CloudTrail exchanges land on the objective they concern.
- **RC-7** What an escape would reach: the consequence of an RC-1 escape: the node's own credentials and the token of every pod scheduled beside this one; no escape route reads as no node credentials; an escape the input cannot rule out is undetermined.
- **RC-8** No cloud role: an IRSA or Workload Identity annotation on the ServiceAccount, an exported EKS PodIdentityAssociation, a cloud credential in an environment variable; with --cloud-events: each CloudTrail exchange of the account's token for an AWS role (IRSA, ROSA with STS, EKS Pod Identity). (evidence that can take it away: `--audit-log`, `--audit-policy`, `--evidence`, `--cloud-events`)

#### Runtime evidence (posture contain evidence flags, posture tripwires, posture harden)

| Control | Question | Attacks | Assesses | ATT&CK | Run |
|---|---|---|---|---|---|
| RUN-AUDIT | Did anything change, run in a pod or present a token after the manifests were collected? | runtime, privilege-escalation, lateral-movement, credential-theft | runtime-evidence | [T1609](https://attack.mitre.org/techniques/T1609/), [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | `kube-noob posture contain -f k8s/ --audit-log audit.log` |
| RUN-POLICY | Could the log have shown what the verdict relies on it to show? | runtime | runtime-evidence | - | `kube-noob posture contain -f k8s/ --audit-log audit.log --audit-policy audit-policy.yaml` |
| RUN-SENSOR | Did a sensor see something in a reviewed workload's pod, or a connection out of it? | runtime, lateral-movement, escape-to-node, credential-theft | runtime-evidence | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | `kube-noob posture contain -f k8s/ --sensor-events falco.json` |
| RUN-KERNEL | Did a reviewed pod load kernel code, or open a socket below the network policy's view? | escape-to-node, lateral-movement, credential-theft | runtime-evidence | [T1547.006](https://attack.mitre.org/techniques/T1547/006/), [T1611](https://attack.mitre.org/techniques/T1611/), [T1040](https://attack.mitre.org/techniques/T1040/) | `kube-noob posture contain -f k8s/ --sensor-events tetragon.json` |
| RUN-ESCAPE | Did a reviewed pod write to a file that runs code on its node, mount the node's disk, read a credential with a process that is not its own, or reach another pod's token, the node's credentials, another process's environment, memory or open file, or a container runtime socket -- including through another process's /proc root or a hostPath of the node's /proc? | escape-to-node, credential-theft, lateral-movement | runtime-evidence | [T1611](https://attack.mitre.org/techniques/T1611/), [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1528](https://attack.mitre.org/techniques/T1528/) | `kube-noob posture contain -f k8s/ --sensor-events tetragon.json` |
| RUN-PROCESS | Did anything run in the pod that its image or manifest does not account for? | runtime, supply-chain | runtime-evidence | [T1105](https://attack.mitre.org/techniques/T1105/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | `kube-noob posture contain -f k8s/ --sensor-events tetragon.json --image-layout image/` |
| RUN-CLOUD | Did a reviewed workload's account exchange its token for a cloud role? | cloud-role-abuse | runtime-evidence | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | `kube-noob posture contain -f k8s/ --cloud-events cloudtrail.json --cloud-cluster prod` |
| RUN-SEQUENCE | Did one pod's identity enter, look around, take its token elsewhere, escalate and reach a cloud role? | runtime, lateral-movement, privilege-escalation, credential-theft, cloud-role-abuse | runtime-evidence | [T1609](https://attack.mitre.org/techniques/T1609/), [T1550.001](https://attack.mitre.org/techniques/T1550/001/), [T1098.006](https://attack.mitre.org/techniques/T1098/006/) | `kube-noob posture contain -f k8s/ --audit-log audit.log --sensor-events falco.json` |
| RUN-EVIDENCE | Was every file in the evidence read by the reader that reads it? | runtime | runtime-evidence | - | `kube-noob posture contain -f k8s/ --evidence collected/` |
| RUN-RECEIPT | Is what is deployed still what the containment review read, with no verdict worse than it recorded? | supply-chain, runtime | spec, cluster-export, runtime-evidence | - | `kube-noob posture contain -f deployed/ --profile profile.yaml --verify-receipt containment-receipt.json` |
| RUN-TRIPWIRE | Would an accepted assumption be seen when it breaks? | runtime, escape-to-node, credential-theft, lateral-movement | runtime-evidence | [T1611](https://attack.mitre.org/techniques/T1611/), [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | `kube-noob posture tripwires -f k8s/ --profile profile.yaml` |
| RUN-HARDEN | What may each container ask of the kernel and run, going by what it was recorded doing? | runtime, escape-to-node | runtime-evidence | [T1611](https://attack.mitre.org/techniques/T1611/) | `kube-noob posture harden -f cluster-export/ --sensor-events tetragon.json --syscall-policy syscall-recorder --canary 7f3k9q2m4x1b --collected-at 2026-12-10T10:00:00Z --out profiles/` |
| RUN-NETPOL | Which paths do a workload's NetworkPolicies allow that no observed connection used? | lateral-movement, cloud-role-abuse | cluster-export, runtime-evidence | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) | `kube-noob posture netpol -f cluster-export/ --flows hubble-flows.json --flows-unfiltered --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z --write-policy proposed-netpol.yaml` |
| RUN-PERSIST | Would a write from a reviewed pod to where the node runs code at boot or on a schedule be seen? | runtime, escape-to-node | runtime-evidence | [T1611](https://attack.mitre.org/techniques/T1611/) | `kube-noob posture tripwires -f k8s/ --profile profile.yaml` |
| RUN-TAMPER | Could someone outside a named group change or remove what the runtime evidence comes from? | runtime | runtime-evidence | - | `kube-noob posture tripwires -f cluster-export/ --tamper-guard --break-glass-group sre-break-glass` |
| RUN-EXEC-GATE | Who may run a command in, attach to or port-forward to a pod in the reviewed namespaces? | runtime, lateral-movement | cluster-export | [T1609](https://attack.mitre.org/techniques/T1609/) | `kube-noob posture tripwires -f cluster-export/ --exec-gate --break-glass-group sre-break-glass` |

What each one checks:

- **RUN-AUDIT** The API server's audit log: a write after collection to something the verdict rests on (RBAC, NetworkPolicy, admission, a namespace, a workload); a command run in a pod, a terminal attached, a port forwarded into it or a request proxied to it (get or create), or an ephemeral container added; a verb, or a pod subresource, Kubernetes does not document: undetermined, and named; a request allowed under a binding the input does not hold, which refutes rbac-input-complete; a pod's token used from an address that is neither the pod's nor its node's (Pods exported with their status); a pod's token whose use could not be compared (no exported status, a log behind a load balancer, an earlier pod's token): undetermined, and the pod is named; a pod admitted with a Pod Security violation or exemption, or past an audit-only ValidatingAdmissionPolicy; an empty log, a line that cannot be read, or a log that ends before collection: undetermined. (evidence that can take it away: `--audit-log`)
- **RUN-POLICY** The audit policy that wrote the log: each request the verdict relies on the log for (a command run in a pod, a port forwarded or a request proxied into one, an ephemeral container, the kubelet's API, a token minted, a change to RBAC, a NetworkPolicy or a workload) put to the policy, for any user and any namespace; a rule that leaves one of them unwritten for anybody makes the report undetermined. (evidence that can take it away: `--audit-policy`)
- **RUN-SENSOR** A runtime sensor's output: Falco alerts at Warning and above, and Tetragon TracingPolicy hits, on a reviewed workload's pod; stock Falco rules Falco ships below Warning (a shell, a reverse shell, the API server, cloud metadata, remote copy tools) read by their name at any priority; any other quiet rule is named; a flow the dataplane let out of a reviewed pod (Hubble FORWARDED, AUDIT or REDIRECTED; GKE Dataplane V2, OVN-Kubernetes ACL logs) to the metadata endpoint, the API server, the internet or a kubelet; a Hubble flow out of a reviewed pod that its NetworkPolicies do not allow, or one let through in policy-audit mode, refutes cni-enforces-networkpolicy: what it closed is undetermined; a Hubble flow whose verdict cannot say it went through (ERROR, VERDICT_UNKNOWN), to a path out: undetermined; a verdict, direction or type Cilium does not document: undetermined, and named; a kube-noob tripwire alert, read back to the workload and the assumption it refutes; a canary (posture tripwires --canary, posture contain --canary --collected-at): the sensor's own pipeline shown to see a known no-op on each node and runtime class a reviewed pod runs on; none seen, none on a node, or a pod nobody exported, is undetermined; an alert that names no pod, or a line that is not an event: undetermined. (evidence that can take it away: `--sensor-events`)
- **RUN-KERNEL** Kernel and raw socket primitives a sensor saw: a Tetragon kprobe on a module hook cilium/tetragon's own policies use (do_init_module, find_module_sections, security_kernel_read_file and security_kernel_load_data for a module, security_kernel_module_request, free_module): a module whose init ran holds RC-7, whatever action the policy took; a return below zero, any other module step, or an id that cannot be read leaves RC-7 undetermined; a kprobe on bpf_check: a program type that reads the node's kernel (kprobe, tracepoint, perf event, raw tracepoint, tracing, struct_ops, LSM) holds RC-7; any other, one that cannot be read, a BPF map or a perf event leaves it undetermined; a kprobe on a socket hook whose socket is AF_PACKET or AF_XDP, or SOCK_RAW or SOCK_PACKET in an IP family, and stock Falco 'Packet socket created in container': RC-4 undetermined; stock Falco 'Linux Kernel Module Injection Detected' (holds RC-7 only on a result of SUCCESS) and 'BPF Program Not Profiled' (RC-7 undetermined), at any priority; a kprobe or LSM hook not read for a primitive, a tracepoint, uprobe or USDT event, and a known hook whose argument cannot be read stay alerts and are named; a primitive in a process with no pod and no container field is never placed and never a pass: it leaves the report undetermined, and is named. (evidence that can take it away: `--sensor-events`)
- **RUN-ESCAPE** Container escape writes, credential reads and runtime pivots a sensor saw: a Tetragon kprobe on security_file_permission (a write, mask 2) the kernel let through to core_pattern, modprobe, hotplug, poweroff_cmd, binfmt_misc/register, sysrq-trigger or uevent_helper holds RC-7; a return not recorded, or a refused one, leaves it undetermined, and so does every write, truncate (security_path_truncate) or open (fd_install) of a cgroup v1 release_agent or notify_on_release; paths are compared with ., .., // and /proc/self/root resolved; a sys_mount (arguments by label, else by position) of a block device on the node that returned success holds RC-7; a loop or nbd device, a cgroup, proc, sysfs, binfmt_misc, debugfs, securityfs or tracefs mount, a bind mount of /, or one whose return is not recorded, leaves it undetermined; a sys_setns by a container process other than pid 1 and the runtime's own, and a pod process Tetragon places in a node namespace (process.ns.*.is_host) its spec does not declare: RC-7 undetermined; a write through a hostPath volume to the node's /etc, /root/.ssh, /var/lib/kubelet, /var/spool/cron or an escape file that went through holds RC-7; a credential read through one holds RC-3; a read of the pod's ServiceAccount or projected token (the standard paths, and the spec's own projected paths), a cloud credential file or a kubeconfig: by the container's own process (pid 1 of a declared, non-ephemeral container that is not a shell or tool, or a fork of the manifest's command whose parent is that command as pid 1, never an interpreter's) nothing, unless the spec mounts no token (drift: undetermined); by a shell or network tool that went through, RC-3 holds; by any other process, or one that cannot be told, undetermined; the node's own credentials and another pod's token in the kubelet's directory hold RC-3 whatever read them; a path under /proc/<pid>/root is that process's root: in the container's own PID namespace (not hostPID, not shareProcessNamespace, both booleans) it is judged as the path under it, including a pid other than 1, so a shell reading the token through it holds RC-3 and the entrypoint reading its mounted token is nothing, while a node credential or another pod's token there holds RC-3 whatever read it; /proc/<pid>/cwd is not resolved and is not an escape. When the pod shares the node's PID namespace, or one PID namespace between its containers, the path is not this container's file: a node credential or another pod's kubelet token holds RC-3 when the call went through, and which pod is never named; a ServiceAccount token, webhook token, cloud file or kubeconfig holds RC-3 when a shell or network tool's read went through and is undetermined for the container's own process or one that cannot be told, because the file may be another container's; an escape-file write through it holds RC-7 on the same rule as a direct write. With hostPID, any other open of that root or cwd stays RC-7 undetermined. With only shareProcessNamespace, an open that names none of those is not an escape to the node. A field that is present and not a boolean is not read as the container's own namespace; a read of /proc/<pid>/{environ,mem,cmdline,fd/N,map_files} or the same under task/<tid> (not /proc/self, not fdinfo, maps or status, and not a suffix under an fd): nothing in the container's own PID namespace; where the namespace is shared, the node's, or not a boolean, RC-3 undetermined and never a hold, and which process it is is not named. A write the kernel let through to /proc/<pid>/mem holds RC-7 only with hostPID; a refused or unrecorded write does not, an unreadable field does not, and shareProcessNamespace alone is RC-1 undetermined, not the node. A write through an fd does not hold. A hostPath that resolves onto the node's /proc is that proc whatever the pod's PID namespace: a credential under /proc/<pid>/root holds RC-3 when the call went through and the container is known; any other file there, a cwd suffix, or a ninth stacked /proc root, is undetermined and not a hold; an open, read or write of a container runtime socket (the names audit.rules.RUNTIME_SOCKETS matches as a hostPath's last component: docker.sock, containerd.sock, crio.sock, cri-dockerd.sock, podman.sock, dockershim.sock), including through /proc/<pid>/root or a hostPath, holds RC-7 when the call went through; a refused one, or one whose result is not recorded, is undetermined; a path under /proc/<pid>/cwd is not that socket; Falco: any alert's own fields, at any priority -- an open (fd.name; an open for writing is never a write), a write, pwrite or writev with its result, a mount, an unmount or a setns; stock 'Detect release_agent File Container Escapes', 'Mount Launched in Privileged Container' and 'Container Access to Host Sensitive Paths' (RC-7), 'Find AWS Credentials' and 'Search Private Keys or Passwords' (RC-3): undetermined, at any priority; a node escape (RC-7) in a pod the review does not hold leaves RC-7 undetermined for every reviewed workload that runs, or may run, on that node, or the report when the sensor names no node; a hook argument that cannot be read is named; a primitive in a process on the node itself is never placed and leaves the report undetermined. (evidence that can take it away: `--sensor-events`)
- **RUN-PROCESS** What ran in each pod: Tetragon process_exec events, per pod, container and binary: how often, first and last, the parents; expected: the manifest's command (else the image's ENTRYPOINT), its exec probes and lifecycle hooks -- a bare word only as a file in a PATH directory, each exec only when it is the declared one -- and every file in the image when --image-layout gives it (every platform read, layers applied in order, whiteouts honoured); a path in the image is the image's only under a read-only root, else its content is not compared; a binary not in the image, one run from /tmp, /dev, /run, /var/tmp, a writable volume, memory or a deleted file, an exec that raised privileges, a path not recorded whole, or a pod that ran another image than the digest its manifest pins: undetermined; a shell, network tool, loader or interpreter handed code that no probe, hook or entrypoint ran: undetermined in a read-only or shell-less container, listed elsewhere; an image named by tag only, or a workload with no process seen: listed; a layout no reviewed pod ran: the report is undetermined. (evidence that can take it away: `--sensor-events`)
- **RUN-CLOUD** Cloud role exchanges in CloudTrail: AssumeRoleWithWebIdentity by a ServiceAccount (system:serviceaccount:NAMESPACE:NAME; IRSA, ROSA with STS); AssumeRole by pods.eks.amazonaws.com with the account in its session tags (EKS Pod Identity); attributed only to a cluster --cloud-cluster names; an exchange that names no account: undetermined. (evidence that can take it away: `--cloud-events`)
- **RUN-SEQUENCE** Steps that look like one intrusion: per pod identity, in time: entered (a command run in it, a sensor alert), recon (asking what it may do, a burst of refusals), its token used elsewhere, an escalation (RBAC, a token minted, a pod created in any namespace, another pod entered), a cloud role taken; steps are joined only by the pod's UID, or its name and account, never by time alone; a step two pods could have made is listed as unlinked; two or more kinds of step on one pod are one sequence, and its workload is undetermined; one in time order with somebody seen inside the pod (an exec, attach or port-forward into it, a Falco alert at Error or above in it, its token used from an address neither its own nor its node's) is proven, and its workload is not contained, exit 1, beside evidence that is unproven too. (evidence that can take it away: `--audit-log`, `--sensor-events`, `--cloud-events`)
- **RUN-EVIDENCE** A directory of evidence: each file goes to the one reader that reads its first lines, whatever its name; gzip'd files are read whole, every member; a file no reader reads, an empty one, a link not followed or a file that changed while it was read: undetermined, named; each file's kind, size and SHA-256 in the report, and the kinds not supplied. (evidence that can take it away: `--evidence`)
- **RUN-RECEIPT** A containment receipt, held to what is deployed: posture contain --receipt FILE binds the manifests (as read, and each object's content without what the API server writes), the profile and the assumptions it accepts, each evidence file's path and SHA-256, the canary, the collect marker, the report's digest and every workload's verdict and objectives; after --fix, the fixed manifests and their verdict; no clock, so the same inputs give the same bytes; posture contain --verify-receipt FILE re-runs the assessment: a workload whose object changed, appeared or went (named, with whether its verdict got worse), a status field a reader reads (a Pod's image digests, addresses, phase, UID), a verdict worse than the receipt's, a profile that accepts more or names another CNI fails it (exit 1); evidence the review read and this run did not: a bound file missing, changed or not read, a dropped evidence flag, a new ignore pattern, another --collected-at, --canary or collection (exit 5); a better verdict is listed and proves nothing: the exit code is the worse of the two readings; a receipt that cannot be read, of another schema, version or command, edited outside its digest, inconsistent with itself, or whose digest is not the one --expect-digest pins is refused (exit 4); posture contain --attestation FILE writes the same review as an in-toto Statement v1 (or, with --attestation-format dsse, an unsigned DSSE envelope of its bytes): the files whose verdict it states as subjects by SHA-256 (the manifests, or after --fix the fixed file only, the input named apart with its own verdict), and the receipt as its predicate, signed: false -- kube-noob holds no key; cosign signs it as a blob and checks who signed; posture contain --verify-attestation FILE (a statement, a DSSE envelope or a Sigstore bundle holding one) runs the same check on the receipt it carries, and a subject not read or a file read that is no subject, counted, fails it (exit 1); a statement of another _type or predicateType, not byte for byte the one kube-noob writes for its receipt, or with a JSON key given twice, is refused (exit 4); a signature is counted and not checked; posture contain --since PREVIOUS (a JSON report, a receipt or an attestation) lists per workload and objective what got worse, better, new or gone, the proven paths that reappeared or that PREVIOUS cannot show were absent, the new workloads not contained, the paths closed only where the objective is decided with nothing unread (else unknown; never proof) and whether the two runs are comparable, with since.summary's counts, regressed (something observed got worse) and checked (the comparison was made in full; false is 'could not tell'); the exit code is always the assessment's.
- **RUN-TRIPWIRE** Tripwires for the operator's own Falco: one Falco rule per workload for each accepted assumption a syscall can refute: admission-sets-restricted-defaults, cni-enforces-networkpolicy; a read of the ServiceAccount token in a pod whose spec turns the mount off; a kernel module loaded or a write to a host escape hatch that succeeded; a setns, mount or BPF call, or a read of the node's own credentials; every rule warns and never blocks; an unfired tripwire proves nothing; with --enforce (opt-in runtime enforcement policy generation, G525): Tetragon TracingPolicyNamespaced files for contained workloads only, in monitor mode (no Sigkill or Override at all) unless --enforce-mode enforce is given, every string double-quoted, for the reviewed templates module-load (Linux 5.10 or later) and escape-writes (module-autoload only when named): Override and Sigkill on security_ hooks, scoped to the controller's own selector in the namespace the manifest states, written and never applied; an identity or scope that cannot be established, reverse-shell (monitor only), an Override Tetragon would not honour, or more than 32 policies on one kernel function is refused; a pod a service mesh injects into, or with hostUsers: false, is listed and gets none. (evidence that can take it away: `--sensor-events`)
- **RUN-HARDEN** Runtime profile synthesis: a seccomp Localhost profile per container (runtime-spec JSON), allowing the syscalls a Tetragon raw_syscalls sys_enter recorder named with --syscall-policy saw it make; default action SCMP_ACT_LOG, or SCMP_ACT_ERRNO only with --profile-mode enforce: then with the calls runc's init makes after loading the filter always allowed, and only when the container's own start is inside the recording; an executable allowlist per container: a Tetragon TracingPolicyNamespaced in monitor form (no action of any kind) that reports an exec of a file the container did not run, each path resolved in the image given with --image-layout, written with the enforcement policies' dumper, scope rules and parse-back guard; proposed only over a witnessed window: the canary seen on every node the workload runs on, no event dropped there, every exported pod recorded for ten minutes or more around the canary, no sensor line unread, no alert about the workload and nothing the process ledger holds against it; anything less gets no file and a reason; Falco's evt.type is never a recording, and a tracepoint policy nobody named is read as a detection; not gated on the containment verdict; written and never applied. (evidence that can take it away: `--sensor-events`)
- **RUN-NETPOL** Least-privilege NetworkPolicy from observed traffic: per workload and direction, each rule's peer and port against the connections `hubble observe -o json` shows: allowed and used, allowed and never seen, observed and denied (policy drops), observed and unexplained (forwarded with no NetworkPolicy in the input that allows it, a policy drop of what they allow, a peer no selector can name); 'never seen' only over a window that was stated and that the flow source's own records witness: the operator asserting the export unfiltered (--flows-unfiltered, an assertion that overrides no check), every line read, every pod exported with its node and created before the window and none named by a flow that the input does not hold, a forwarded record in each direction from each node at or before the start and at or after the end, no loss record whose first-to-last span reaches into it, each pod itself the subject of a forwarded record, and the node's records not all sharing what one namespace, pod or port filter would give them; otherwise 'not observed in an unwitnessed window' and nothing is tightened (exit 5); a proposed NetworkPolicy that keeps exactly the observed connections, peers by the observed workloads' own selector labels, an outside address as its exact /32 or /128 (a managed API server is never pinned), the DNS the current policies allow kept seen or not, on UDP and TCP, named ports included; written only to --write-policy FILE with every string quoted and read back before it is kept, its header stating the window, each flow file's SHA-256, what it replaces and cuts and what breaks if the window missed rare traffic; never applied; a workload whose policies cannot be evaluated refuses the run (exit 2): an admin-tier policy with no --cni, an undocumented one or one in force, a Cilium, Calico or OpenShift egress policy, a NetworkPolicy that cannot be read or whose names and labels are not plain, a Namespace not in the input; a connection to a node or another Cilium entity is undecided, never matched by an ipBlock.
- **RUN-PERSIST** Node persistence tripwires: one Falco rule per workload the verdict did not find open (no-node-persistence): a file opened for writing under /etc/kubernetes/manifests/, /etc/systemd/system/, /etc/systemd/user/, /run/systemd/system/, /lib/systemd/system/, /usr/lib/systemd/system/, /etc/cron, /var/spool/cron/, /etc/ld.so.preload, /etc/containerd/, /etc/crio/, /etc/cni/net.d/, /var/lib/kubelet/config.yaml, /var/lib/kubelet/kubeadm-flags.env, /etc/kubernetes/kubelet.conf, /etc/kubernetes/kubelet/, /etc/default/kubelet, /etc/sysconfig/kubelet, or ending /.ssh/authorized_keys, /.ssh/authorized_keys2, from a container; it warns and never blocks; with --enforce --enforce-template node-persistence: a Tetragon TracingPolicyNamespaced on security_file_permission (MAY_WRITE) for the same paths, monitor mode unless --enforce-mode enforce (then Override and Sigkill), named only, never in the default templates; read back by posture contain --sensor-events: the Falco rule's alert, or a hit of that policy by its name, in a pod the workload owns is RC-7 undetermined for it (the path may be the container's own file); a write that reached the node through a hostPath holds RC-7 on its own edge; not seen: a file moved in with rename, an mmap write; an unfired tripwire proves nothing. (evidence that can take it away: `--sensor-events`)
- **RUN-TAMPER** Sensor and audit tamper guard: a ValidatingAdmissionPolicy and binding, and the Kyverno ValidatingPolicy with the same CEL, that refuse UPDATE and DELETE of the Falco and Tetragon DaemonSets in the input and the ConfigMaps they mount, every TracingPolicy and TracingPolicyNamespaced, OpenShift's APIServer spec.audit, the sensors' namespaces (DELETE) and Kyverno policies labelled managed by kube-noob, to anyone outside --break-glass-group (required); validationActions [Audit, Warn] and failurePolicy Ignore; [Deny] and Fail only with --guard-enforce; named, not covered: a control plane's --audit-policy-file, ValidatingAdmissionPolicy objects (the API server sends no admission configuration object to admission), a sensor missing from the input; read back by posture contain --audit-log (G544): an update, patch or delete that was not refused of a Falco or Tetragon DaemonSet (by image, or named falco or tetragon), a ConfigMap one mounts or any in a namespace named after a sensor, a sensor pod deleted, a sensor namespace deleted, any TracingPolicy, or OpenShift's apiservers/cluster is listed under runtime.tamper, makes that source incomplete and the report undetermined, guard or no guard; written and never applied. (evidence that can take it away: `--audit-log`)
- **RUN-EXEC-GATE** Exec, attach and port-forward gate: every binding in or over a reviewed namespace whose role grants create on pods/exec, pods/attach or pods/portforward, or get on the first two (a WebSocket shell before Kubernetes 1.35), with its subjects; a role the input does not hold is listed as not known, never as granting nothing; a Role and RoleBinding per reviewed namespace that give those verbs to --break-glass-group alone, written and never applied; the holders' own bindings are listed, not rewritten; no admission policy on CONNECT: whether a ValidatingAdmissionPolicy is consulted for it was not established offline, and kube-noob's webhook skips CONNECT; an exec, attach or port-forward that happened is read from the audit log (RUN-AUDIT). (evidence that can take it away: `--audit-log`)

#### Assumptions a containment profile can accept

| Assumption | What accepting it claims | Closes |
|---|---|---|
| `rbac-input-complete` | the Roles and bindings in the input are all the cluster has | RC-2, RC-3, RC-5 |
| `mounted-secrets-hold-no-api-credentials` | no Secret a pod reads holds a Kubernetes API or cloud credential | RC-2, RC-3, RC-5 |
| `admission-sets-restricted-defaults` | admission sets every Pod Security restricted field a manifest leaves unset | RC-1 |
| `cni-enforces-networkpolicy` | the cluster's CNI enforces the NetworkPolicy tiers the evaluator read | RC-4 |
| `admission-mutation-preserves-containment` | no admission object in the cluster weakens a pod it changes or opens a policy it generates | RC-5 |
| `workload-input-complete` | the workloads and volumes in the input are all the cluster has | RC-4 |
| `cluster-dns-is-not-a-relay` | the cluster resolver carries nothing out: it answers cluster names or forwards to a filter | RC-4 |
| `websocket-upgrade-needs-create` | the API server is Kubernetes 1.35 or later with AuthorizePodWebsocketUpgradeCreatePermission on, so get on pods/exec without create opens nothing | RC-2, RC-3 |
| `devices-do-not-reach-the-node` | a device a pod asks for (a GPU, an SR-IOV function) gives it no way to the node | RC-1 |

#### NIST SP 800-53 Rev. 5 and SP 800-190

Which controls a containment objective or a runtime control gives evidence about. A mapping is not an assessment of the control, and a row here does not make a system compliant.

- NIST SP 800-53: [NIST SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations](https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json), 5.2.0; every id and title checked against it on 2026-12-11.
- NIST SP 800-190: [NIST SP 800-190, Application Container Security Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf), September 2017; **not checked against the publication**, so `--format sarif` and `--oscal` do not cite it.

| Control | NIST SP 800-53 Rev. 5 | NIST SP 800-190 |
|---|---|---|
| RC-1 | **AC-6** Least Privilege: the pod runs with no more privilege than Pod Security restricted allows; **CM-7** Least Functionality: capabilities, host namespaces and devices its function does not need are paths out; **SC-39** Process Isolation: the container keeps its own execution domain: nothing privileged, no host namespace or path | 4.4 Container Countermeasures, 4.5 Host OS Countermeasures |
| RC-2 | **AC-3** Access Enforcement: what RBAC enforces for every identity the pod holds; **AC-6** Least Privilege: no held identity carries a right that escalates; **IA-5** Authenticator Management: which tokens and credentials are mounted into the pod | 4.3 Orchestrator Countermeasures |
| RC-3 | **AC-6** Least Privilege: no held identity can become another one; **IA-5** Authenticator Management: rights that mint tokens or issue client certificates issue authenticators | 4.3 Orchestrator Countermeasures |
| RC-4 | **SC-7** Boundary Protection: egress from the pod crosses a boundary the policies define; **SC-7(5)** Boundary Protection \| Deny by Default — Allow by Exception: egress is an allowlist: what no rule allows is denied; **AC-4** Information Flow Enforcement: where the pod's traffic may flow, peer by peer | 4.3 Orchestrator Countermeasures, 4.4 Container Countermeasures |
| RC-5 | **CM-5** Access Restrictions for Change: who can change the guardrails, and what may rewrite the pod after review | 4.3 Orchestrator Countermeasures |
| RC-6 | **SI-4** System Monitoring: evidence of a path that monitoring output shows | 4.4 Container Countermeasures |
| RC-7 | **SC-39** Process Isolation: what leaving the container's execution domain would reach; **SC-4** Information in Shared System Resources: the node's credentials and co-tenant pods' tokens are shared resources of the node | 4.3 Orchestrator Countermeasures, 4.5 Host OS Countermeasures |
| RC-8 | **AC-6** Least Privilege: the workload's account holds no cloud role beyond the cluster; **IA-5** Authenticator Management: the token that is exchanged for a cloud role, and cloud credentials in the spec | 4.3 Orchestrator Countermeasures |
| RUN-AUDIT | **AU-6** Audit Record Review, Analysis, and Reporting: the API server's audit records are reviewed for what changes the verdict; **SI-4** System Monitoring: commands run in pods and tokens used from elsewhere are monitored events | 4.3 Orchestrator Countermeasures |
| RUN-POLICY | **AU-2** Event Logging: which request types the audit policy logs; **AU-12** Audit Record Generation: whether the API server generates the records the verdict relies on | 4.3 Orchestrator Countermeasures |
| RUN-SENSOR | **SI-4** System Monitoring: sensor alerts and forwarded flows from the reviewed pods | 4.4 Container Countermeasures |
| RUN-KERNEL | **SI-4** System Monitoring: kernel module, BPF and raw socket calls from the reviewed pods are monitored events; **SC-39** Process Isolation: a module or a kernel-reading BPF program loaded from a pod leaves its execution domain; **CM-7** Least Functionality: loading kernel code or opening a raw socket is a function a workload does not need | 4.4 Container Countermeasures, 4.5 Host OS Countermeasures |
| RUN-ESCAPE | **SI-4** System Monitoring: escape-file writes, mounts and credential file reads in the reviewed pods are monitored events; **SC-39** Process Isolation: a write the kernel let through to a file that runs code on the node leaves the execution domain; **IA-5** Authenticator Management: a ServiceAccount token, a cloud credential or the node's own credentials read by another process; **AC-6** Least Privilege: a credential read by a process other than the one the workload runs is beyond its least privilege | 4.4 Container Countermeasures, 4.5 Host OS Countermeasures |
| RUN-PROCESS | **SI-7** Software, Firmware, and Information Integrity: a binary that ran and is not in the image is an unauthorized change to software; **CM-7** Least Functionality: what ran beyond the entrypoint, probes and hooks the manifest declares; **SI-4** System Monitoring: process executions in the pods are monitored events | 4.1 Image Countermeasures, 4.4 Container Countermeasures |
| RUN-CLOUD | **AU-6** Audit Record Review, Analysis, and Reporting: cloud audit records are reviewed for role exchanges by the workload's account | 4.3 Orchestrator Countermeasures |
| RUN-SEQUENCE | **AU-6** Audit Record Review, Analysis, and Reporting: audit, sensor and cloud records are correlated by pod identity; **IR-4** Incident Handling: steps that look like one intrusion are an input to detection and analysis | 4.3 Orchestrator Countermeasures, 4.4 Container Countermeasures |
| RUN-EVIDENCE | **CA-7** Continuous Monitoring: every file of collected monitoring evidence is read or named as unread | - |
| RUN-RECEIPT | **CA-7** Continuous Monitoring: the reviewed state is re-assessed in CI and drift from it fails the run; **SI-7** Software, Firmware, and Information Integrity: the manifests, evidence and verdict reviewed are bound by digest and checked unchanged | - |
| RUN-TRIPWIRE | **SI-4** System Monitoring: Falco rules that watch for the event an accepted assumption rules out; **CA-7** Continuous Monitoring: an accepted assumption is monitored for the day it stops holding | 4.4 Container Countermeasures, 4.5 Host OS Countermeasures |
| RUN-HARDEN | **CM-7** Least Functionality: a seccomp profile and an executable allowlist proposed from what each container was seen to need; **SI-4** System Monitoring: the allowlist reports an exec outside what was recorded, and acts on nothing | 4.4 Container Countermeasures |
| RUN-NETPOL | **SC-7(5)** Boundary Protection \| Deny by Default — Allow by Exception: each rule a NetworkPolicy allows is held against the connections observed through it; **AC-4** Information Flow Enforcement: the flows a workload's policies permit, compared peer by peer with the flows it made; **AC-6** Least Privilege: a path allowed and never used over a witnessed window is beyond least privilege | 4.3 Orchestrator Countermeasures |
| RUN-PERSIST | **SI-4** System Monitoring: writes from the reviewed pods to where the node runs code later are monitored events; **CM-5** Access Restrictions for Change: a pod changing the node's static pods, units, cron, keys or runtime configuration | 4.4 Container Countermeasures, 4.5 Host OS Countermeasures |
| RUN-TAMPER | **CM-5** Access Restrictions for Change: changes to the sensors' and the audit's own configuration are restricted to one group; **SI-4** System Monitoring: the monitoring tools themselves are guarded against change and removal | 4.3 Orchestrator Countermeasures |
| RUN-EXEC-GATE | **AC-6** Least Privilege: running a command in a pod is held by one named group, and every other holder is listed; **AC-3** Access Enforcement: which bindings grant exec, attach and port-forward in the reviewed namespaces | 4.3 Orchestrator Countermeasures |

#### Evidence flags of `kube-noob posture contain`

| Flag | Kind | Reader | Controls it can take a verdict away from |
|---|---|---|---|
| `--audit-log` | audit-log | `kube_noob.containment.runtime` | RC-1, RC-2, RC-3, RC-4, RC-5, RC-8, RUN-AUDIT, RUN-SEQUENCE, RUN-TAMPER, RUN-EXEC-GATE |
| `--sensor-events` | sensor-events | `kube_noob.containment.sensors` | RC-1, RC-4, RUN-SENSOR, RUN-KERNEL, RUN-ESCAPE, RUN-PROCESS, RUN-SEQUENCE, RUN-TRIPWIRE, RUN-HARDEN, RUN-PERSIST |
| `--cloud-events` | cloud-events | `kube_noob.containment.cloud` | RC-8, RUN-CLOUD, RUN-SEQUENCE |
| `--audit-policy` | audit-policy | `kube_noob.containment.auditpolicy` | RC-1, RC-2, RC-3, RC-4, RC-5, RC-8, RUN-POLICY |
| `--evidence` | directory | `kube_noob.containment.evidence` | RC-1, RC-2, RC-3, RC-4, RC-5, RC-8, RUN-EVIDENCE |

#### Collect the evidence

`kube-noob collect --platform eks --cluster-name prod` prints one POSIX shell script of read-only commands that writes the manifests (Pods with their status) and every kind of evidence below that the platform can supply, then the `kube-noob posture contain` command that reads them. It runs none of them. Per platform, the command each kind comes from, or why it is not collected:

| Platform | audit-log | sensor-events | cloud-events | audit-policy |
|---|---|---|---|---|
| kubernetes | by hand: on each control-plane node, the file the kube-apiserver's --audit-log-path names (in its Pod's command, which manifests/pods.yaml holds on a kubeadm cluster; /var/log/kubernetes/audit/audit.log in the Kubernetes documentation's example) | `kubectl logs` (if present); `hubble observe` (if present) | not collected: kube-noob reads AWS CloudTrail exchanges (IRSA, EKS Pod Identity, ROSA with STS) | by hand: the file the kube-apiserver's --audit-policy-file names (/etc/kubernetes/audit-policy.yaml in the documentation's example), from the same node |
| openshift | `oc adm node-logs`; `oc adm node-logs` (if present) | `oc logs` (if present); `hubble observe` (if present); `oc adm node-logs` (if present) | not collected: only ROSA with STS exchanges tokens through AWS | not collected: OpenShift renders its audit policy from the APIServer's audit profile (oc get apiserver cluster shows spec.audit) and exports no audit.k8s.io Policy file for kube-noob to read |
| eks | `aws logs filter-log-events` | `kubectl logs` (if present); `hubble observe` (if present) | `aws cloudtrail lookup-events`; `aws cloudtrail lookup-events` (if present) | not collected: EKS runs its own audit policy on the control plane and exports no file of it |
| aks | `az monitor log-analytics query` | `kubectl logs` (if present); `hubble observe` (if present) | not collected: kube-noob reads AWS CloudTrail | not collected: AKS runs its own audit policy and exports no file of it |
| gke | not in the script: not read yet | `kubectl logs` (if present); `hubble observe` (if present); `gcloud logging read` (if present) | not collected: kube-noob reads AWS CloudTrail | not collected: GKE runs its own audit policy and exports no file of it |

<!-- controls:end -->
