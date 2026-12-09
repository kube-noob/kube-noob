# Changelog

## Unreleased

- **A cloud role on a ServiceAccount the pod holds is a path out of the cluster (G476).** RC-8: IRSA and ROSA STS (`eks.amazonaws.com/role-arn`), GKE Workload Identity (`iam.gke.io/gcp-service-account`) and Azure Workload Identity (`azure.workload.identity/client-id`, or the pod label `azure.workload.identity/use: "true"`) exchange the pod's token for cloud credentials whose reach is in the cloud's IAM, not in any manifest. Each is an undetermined edge for every account the pod holds, so `posture contain` reads undetermined until that policy is supplied; no assumption closes it. An account the pod does not hold (automount off, no token mounted) is not read.
- **Containment asks who can undo it: RC-5, guardrails (G475).** An identity a workload holds or reaches -- its own token, a token it mounts, a sibling ServiceAccount it can run as -- that can create, update, patch or delete a guardrail is a path out: a Namespace (its Pod Security labels), a NetworkPolicy or admin tier, a ValidatingAdmissionPolicy, MutatingAdmissionPolicy or binding (exempt from admission, so RBAC is all that guards them), a webhook configuration, a Kyverno policy or exception, a Gatekeeper template, constraint or mutation, a Cilium or OpenShift egress policy, or an SCC. Full control and escalate/bind/impersonate count, a rule nothing explains that can write keeps RC-5 undetermined, and reads and `use` do not. A mutating webhook, a MutatingAdmissionPolicy, a Kyverno policy with a `mutate` rule or a Gatekeeper mutation that can reach a workload may rewrite the pod after review, so its edge closes only under the new assumption `admission-mutation-preserves-containment`. A Multus secondary network is outside NetworkPolicy and makes RC-4 undetermined. With RC-5 read, `posture contain` can now say contained (exit 0). Red-team fixes: a profile with a key given twice, a `cni` the evaluator cannot read or an unknown metadata key is refused; `--profile` naming a directory, and standard input given to both the manifests and the profile, are usage errors; a malformed NetworkPolicy or `dnsPolicy` makes that workload's RC-4 undetermined instead of crashing; one path is one ledger entry; network edges point at the namespace's egress policy to change; names are quoted in the text report; the input's unread list is taken after the readers run. `check_reachability` takes `suggest=False` to skip writing the suggested NetworkPolicy YAML nobody reads; RC-4 uses it, and 500 workloads with 21 Nodes went from about 22 s to about 5 s.
- **`kube-noob posture contain`: one containment verdict per workload, and the ledger it rests on (G474).** The readers of G469-G471 wired to the verdict model: RC-1 and RC-7 from the pod, RC-2 and RC-3 from every credential it holds, RC-4 from where its traffic can go, decided under the assumptions a `ContainmentProfile` (`--profile`) accepts. An unknown profile key or assumption refuses the whole profile (exit 4); without a profile nothing is accepted. RC-5 comes from the new guardrail readers (G475). A required objective no reader reports is "not evaluated", which is undetermined. An input with no workload, or with an object refused or not read, is undetermined unless a proven path out decides it. Exit 0 contained, 1 a path out is proven, 5 undetermined or contradicted, 4 the profile refused. Each workload's ledger lists every path out with the field to change (the pod's own fields first), the assumptions it would need accepted, and what the input could not decide. The network reader no longer crashes on a workload whose `spec` is not a mapping; its egress is undetermined instead.
- **Containment judges the pod itself, and SCCs by what they allow (G470).** `kube_noob.containment.inpod` gives RC-1 and RC-7: every container, init and ephemeral container is held to Pod Security `restricted`. An escape to the node (privileged, a host namespace, a hostPath, a dangerous capability, an unmasked /proc, HostProcess) is read by the same `_node_capabilities` `posture` ranks; a step up inside the container (privilege escalation, UID 0, a capability beyond NET_BIND_SERVICE, `drop` without ALL, seccomp or AppArmor unconfined, a custom SELinux type, user or role, an unsafe sysctl) is a path out too. A field left unset is decided at admission, so it closes only under the new assumption `admission-sets-restricted-defaults`; a malformed field and a volume type outside the restricted set are undetermined. RC-7 makes an escape the start of a path: the node's credentials and every co-tenant pod's token. `attack_paths._privileged_scc_names` now judges a SecurityContextConstraints by what it allows -- host PID, IPC or network, a dangerous or wildcard capability allowed or added by default, a hostPath or wildcard volume, or a field that is not the API's shape -- so a custom SCC allowing hostPID and SYS_PTRACE is privileged in `posture` as well. `containment.identity` counts `create` on ServiceAccounts as RC-3 (it was an unexplained rule) and follows "create or change workloads" into every ServiceAccount a created pod may run as, and their rights in turn, to a fixed point, so the report names the sibling bound to cluster-admin. On OpenShift the admission assumption holds only where every SCC the pod's ServiceAccount may use sets the restricted fields (restricted-v2, nonroot-v2, or a custom SCC that requires a non-root UID, no privilege escalation, drop ALL and a confined seccomp profile): a `use` grant on anyuid, the v1 `restricted`, a RunAsAny SCC or every SCC leaves an unset field undetermined, because the pod may be admitted under it with the image's user and the runtime's defaults (from the Gemini and Grok review). A red-team review then closed: a hostPath without a text path, an unknown `procMount`, a non-boolean `hostProcess`, a non-text seccomp type (which crashed), an AppArmor value outside RuntimeDefault, Localhost, `runtime/default` and `localhost/*`, an explicit `runAsNonRoot: false` with no UID (the image decides, so not closable by the admission assumption) and a non-mapping embedded container are undetermined; a host port is a path out; the autoscaler KubeRay injects into the head pod is judged even when `autoscalerOptions` names no image; a Windows pod is not asked for Linux-only fields; an SCC allowing `flexVolume` with no driver list is privileged; `create` on ServiceAccounts with resourceNames authorizes nothing; a ServiceAccount named only as a binding subject is reached; a report names at most 25 sibling accounts and counts the rest.
- **Containment asks where a pod's traffic can go (G471).** `kube_noob.containment.network` gives RC-4 from the evaluator `policy reach` uses, one question per workload and destination: the cloud credential endpoints in IPv4 and IPv6 (EC2 metadata, EKS Pod Identity, Azure WireServer, GCP metadata) and an arbitrary public address are a path out when allowed, and closed only under the new assumption `cni-enforces-networkpolicy` when denied; the cluster DNS and every custom `dnsConfig.nameservers` entry are relays, so reachable DNS is undetermined, never closed; the kubelet and the API server are asked about where the input names their addresses (Node `status.addresses`, the `default/kubernetes` Endpoints or EndpointSlice) and are undetermined otherwise. A dual-stack allow that excepts only 169.254.169.254 reaches fd00:ec2::254 and is not contained. Probes alone cannot prove a negative, so the egress rules that select the pod are read too (red-team review): any ipBlock that still allows a public address after its `except` and the private, shared and link-local ranges, on any port, and any rule with no `to`, is a path to the internet (undetermined where an admin-tier policy could deny first); DNS is asked on UDP and TCP 53 and OpenShift's 5353 for kube-dns, EKS CoreDNS, OpenShift DNS and NodeLocal DNSCache, and a rule that could reach a resolver through a named port, a range or no ports keeps it a relay; `dnsPolicy: Default` and `ClusterFirstWithHostNet` add the node's resolver as a relay; a namespaced CiliumNetworkPolicy, a name used twice and a Node with no address are undetermined; the kubelet is asked on 10250, 10255 and the port a Node reports; ECS, Alibaba, Tencent and Oracle IPv6 credential endpoints are asked.
- **Containment follows every credential a pod holds (G469).** `attack_paths._token` stops at the first way a pod holds a ServiceAccount token, so a pod that automounts a powerless account beside a mounted cluster-admin token Secret read as "no API rights" -- a limitation `posture` states in prose. `_tokens` returns every way (automount, each projected token, each token Secret volume), and `_token` stays its first, so `posture` output is unchanged. `kube_noob.containment.identity` turns each workload's credentials into RC-2 (escalation through the API) and RC-3 (a new identity: minting tokens, token Secrets, client certificates) edges from the same RBAC reading `posture` uses. A token Secret read into an environment variable is followed too. A credential the input cannot attribute (a Secret not in the input under a token-like key, `KUBECONFIG`), a binding whose role is not in the input, a rule no capability explains and a binding to `system:unauthenticated` or `system:anonymous` are undetermined. "No such right" rests on the assumption `rbac-input-complete`. Holding a token is a step, never a way out by itself. The reader fails closed (red-team review): every Secret, projected Secret source and CSI volume the pod reads is an edge -- undetermined at or above the token directory (either spelling, `subPath` too), for a token Secret naming no ServiceAccount, or under a credential-like name, key or variable; a literal JWT, `KUBECONFIG` and a `.kube` ConfigMap are undetermined; any other Secret closes only under the new assumption `mounted-secrets-hold-no-api-credentials`. RBAC the scan could not read, an unplaced object and a malformed pod-spec field block a contained verdict. Full control, escalate/bind/impersonate, reading Secrets, creating workloads, exec, ephemeral containers, the kubelet API and PersistentVolume creation count for RC-3 as well. Owned Pods are scored on their own, and the inventory is not changed. A second review closed the rest: a token Secret placed in no namespace, two token Secrets of one name naming different accounts (now order-independent and unattributed in `Inventory` too), any spelling of the token directory, any other volume at the token or a `.kube` directory, JWTs and bootstrap tokens in env, command and args, `--token`/`--kubeconfig`, credential-named ConfigMaps, unknown projected sources (`podCertificate`), malformed inner fields and unreadable binding subjects are undetermined; admission webhooks and privileged pods count for RC-3; the kubelet's own token volume at the token directory still reads as the pod's token. Roles are read once per call (`_grants` takes the role book), not once per ServiceAccount.

## 0.13.0 - 2026-12-07

- **OSCAL said a control was satisfied on the word of a rule that judged nothing (G456). This changes an exit 0 to exit 1 for an OpenShift APIServer whose `spec.audit` holds a value the API does not define.** A rule counted as evaluated and clean when an object of its kind was in the input, whether or not it was one the rule judges. One ordinary ConfigMap made SI-2 `satisfied`, because KN-N010 judges only the ingress-nginx controller's ConfigMap; a Traefik Ingress made SI-2, SI-10 and SC-7 satisfied; a Pod with no containers made nine controls satisfied; a ConfigMap whose `data` is a list left IA-5(7) and SC-28 satisfied. Such a rule is now not evaluated, with the reason, and a control no other rule judged is excluded. Controls whose rules read the object stay satisfied. `rulesNotEvaluated`, the KSI record and posture snapshots show more rules as not evaluated, and a `learn mechanism` walk stops (exit 5) at a hop whose every rule judged nothing. Scores do not change, except that the APIServer case above is undetermined.
- **The SARIF result that says the gate reached no verdict had no location, so code scanning did not show it (G472).** `kube-noob/undetermined` now points at the object that was not read (its file and line), or at the file, or at every file read when the gap belongs to no one of them. The gate's JSON carries the object's place as `undeterminedAt`.
- **The GitHub Action could not tell an audit's verdict from a check nobody asked for (G473).** Its `evidence` output is `incomplete` on every run given only manifests. A new `audit` output (Tekton result `audit`, GitLab `KUBE_NOOB_AUDIT`, `auditVerdict` in the gate's JSON) is the manifest audit's own verdict: `passed`, `failed`, `undetermined` or `not-run`. A missing or unknown value is `undetermined`, never a pass.
- **The containment verdict model (G468).** `kube_noob.containment.model` is the contract for the coming `posture contain` command: each path out of a workload's boundary is an `Edge` with its state (holds, absent, undetermined), where it was read, the semantics it was judged by and the assumptions it rests on; `decide` turns objective results into one of four verdicts -- not contained (exit 1), contradicted (5), undetermined (5), contained (0). No objectives, a missing required objective (RC-1 to RC-5), an objective with no paths, a path not followed and an assumption the caller did not accept are each undetermined, never contained; a path any source shows holds whatever another source says; detection (RC-6) is reported and never decides. No command uses it yet.
- **Alerts Alertmanager left out of a webhook payload were never mentioned (G467).** A receiver's `max_alerts` caps how many alerts one webhook call carries, and Alertmanager says how many it dropped in `truncatedAlerts`. `alerts report` never read the field, so a group of seven firing alerts cut to two reported "2 alert(s)" with nothing to say five more were firing. The two are still diagnosed; the rest are now a `notIncluded` row with the count and the reason, and a caveat says how to see them. A `truncatedAlerts` that is not a whole number says the count is not known rather than reading as zero.
- **The same object collected twice with different content was a silent pick (G288). This can add findings, and makes `--require-complete` exit 5, for a must-gather whose gather images disagree.** A must-gather with several gather directories (the default image and an operator's, or two runs in one archive) can hold the same Node, ClusterOperator or Pod more than once. The analysis kept the first copy in path order and dropped the rest, so a worker collected `Ready=True` by one image and `Ready=False` by another was reported Ready, decided by the images' names. Every copy that differs is now analysed too and its findings kept (a finding both copies raise is reported once), each such object is listed under `conflicts` with every path it was read from, and the analysis is not complete. The first copy still sets the cluster's version, platform and counts. Copies that differ only in `resourceVersion`, `managedFields` or condition heartbeat and probe times are one object read twice, as identical copies are.
- **An SBOM that calls its own inventory incomplete was read as one with no vulnerable dependency (G466). This changes an exit 0 to exit 1 for `vuln report`, and a passed gate to incomplete, for such a document.** CycloneDX states how complete an inventory is in `compositions[].aggregate`. `vuln report` and `gate` never read it, so a document declaring `aggregate: incomplete` with `vulnerabilities: []` reported 0 findings at exit 0. Every composition declared other than `complete` (an `incomplete*` value, `unknown`, `not_specified`, a missing or unrecognised value) is now named under the image's and the report's `incomplete`, the report is `verdict: undetermined`, `vuln report` exits 1 at any `--fail-on`, and the gate is `incomplete`. The findings such a document does carry still stand. A document with no `compositions`, which is most of what Trivy and Syft write, makes no claim and is read as before. A `complete` inventory still says nothing about how current the vulnerability data it was matched against is; that is the evidence-clock work, not this.
- **A scanner run that said it failed was read as a clean scan (G465). This changes an exit 0 to exit 1 for `code report`, and a passed gate to incomplete, when a SARIF run did not finish.** SARIF records whether the tool finished (`invocations[].executionSuccessful`) and lets a result be `review` or `open`, meaning the tool looked and did not decide. `code report` and `gate` read only the failing results, so a run that stopped before it read anything (`executionSuccessful: false`, `results: []`) printed "0 results, 0 findings" at exit 0, the same as a full scan that found nothing. The findings such a run did report still stand; the report now carries `verdict: undetermined` and an `incomplete` list naming each run and why, `code report` exits 1 at any `--fail-on` (as `audit` does for an undetermined report), and the gate is `incomplete`, never `passed`. The same holds for an invocation that does not say true or false, for results the tool left undecided (`review`, `open` or a kind SARIF does not define), and for failing results with no file location, which were only a note before. A run with no `invocations` at all, which most tools write, is read as its results say.
- **A list that continues on the server audited as the whole list (G464). This changes an exit 0 to exit 1 for a saved page of a longer list.** `kubectl get -o yaml --chunk-size=N`, a client paging with `limit`, and a list saved straight from the API carry `metadata.continue` (and usually `metadata.remainingItemCount`) on every page but the last. The reader opened `items` and dropped that metadata, so a `PodList` holding the first of 42 pods scored 100.0 and exited 0, exactly as the whole list did. The objects on the page are still audited and their findings stand; the list itself is now a `notAudited` row naming the list and its line, so the verdict is undetermined (exit 1 from `audit` and `gate`). A token that is not a string, or a count that is not a whole number, is read as "more pages". An empty token, a null token and `remainingItemCount: 0` are the last page and change nothing.
- **CI: the admission scaling test no longer fails on one noisy sample (G463).** It compares the fastest of three runs at each size, after a 0.09 s sample on a shared runner failed a dependency bump that changed no code.

- **A must-gather archive that carries the same path twice is refused (G462).** The last copy used to replace the first silently, so a MachineConfigPool shown paused in the first copy disappeared from the report when a benign copy followed. `must-gather analyze` (and every reader of a must-gather) now exits 2 and names the duplicated paths.

- **Two clean results on a privileged Pod that read less than they were given (G461).** `audit -f app.yaml -f cm.yaml` read only cm.yaml and exited 0; a command that reads one input now exits 2 on a second `-f` (a directory still reads every file in it). The `audit_manifests` tool with `stages` that leave out `audit` returned score 100.0 with no rule run; that run is now `verdict: undetermined` with a null score.

- **The G457 image checks could not fail, and the seed image never refreshed its base (G460).** The KN-B001 test read `id` where findings carry `ruleId`; the build test matched only `docker build`; the pull helper read the first `ARG BASE_IMAGE` where Docker uses the last. The tests now fail on each of those mutations, `scripts/ci_pull_base.sh --resolve` resolves a digest with retries for release, db-image and the seed image, and the seed image is built from a freshly resolved base.

- **The audit demo showed 37.0 (medium=7) for a command that gives 41.0 (medium=6), and `fix -f FILE` scored its result 59.0 where `audit -f` on the file it wrote gives 63.0 (G459).** Both scored one file as if it were a whole namespace. `fix` now takes `partial_bundle` as `audit` does (the CLI sets it from `-f`), the demo passes it, and its printed `fix` command carries the `--version` it uses. The homepage figure and the release GIFs follow from the demo.
- **`verify --command` allowed a cluster change spelled another way (G458).** On a Makefile whose `deploy` applies a privileged Pod, `make deploy` was denied and `gmake deploy` allowed; `kubectl argo rollouts promote` was not determined and `kubectl-argo-rollouts promote`, the same plugin by its binary name, allowed; `skaffold run` was not determined and `tilt up` and `devspace deploy` allowed. Every make name now reads the Makefile, a `kubectl-NAME`/`oc-NAME` binary is read as the plugin, and tilt and devspace are deployers whose reading subcommands still pass. `make --version` and `--help` no longer read the Makefile. A red team on the first cut closed three more ways through: a script in the tree named `gmake` or `kubectl-NAME` is read as that script, `--` ends make's options, and a deployer's read word must be its subcommand (`tilt up get`, `devspace -p list deploy` and `terraform apply list` had passed as reads).
- **kube-noob's own images now pass its own KN-B001, and a refused registry token no longer fails CI (G457).** The three Containerfiles default `BASE_IMAGE` to the digest the last release resolved instead of `:latest` (release builds still resolve the current tag), and every CI build from a Red Hat base first pulls it through `scripts/ci_pull_base.sh`, which retries four times and then fails. Two jobs failed on 2026-11-30 on `brew.registry.redhat.io ... 401 Unauthorized` alone.

- **`--min-severity` changed the score and the exit code, not only what was shown (G455). This changes an exit 0 to exit 1 for a run that filtered out findings at or above `--fail-on`.** On examples/insecure-deployment.yaml the score was 51.0 unfiltered and 100.0 at `--min-severity critical`, which also exited 0 with two high findings under the default `--fail-on high`. The score is now computed over every finding, the exit code reads the withheld ones against `--fail-on`, and `summary.belowMinSeverity` says how many of each severity the view withheld (present only when it withheld any; the default `low` withholds `info` findings, which weigh nothing in the score).
- **The Claude directory refused `kube-noob-skills` 0.12.0 for what its own text said (G454).** Two runs on the same files gave two DP_TAG_BOUNCE findings. "Plugin text adds a server the plugin does not declare": the README and two skills pointed the user at `kube-noob@kube-noob`, whose engine is a local MCP server that only a Verified organization's plugin may bring. "A statement is missing or doesn't match": the README said the skills never turn on cluster access while kube-debugging handed out `kube-noob bundle ... --cluster-enabled`, said every command runs with `KUBE_NOOB_LEARNING_ENABLED=false` while `learning profile` runs without it, and called the plugin "Markdown and one image" though it also ships a manifest and a licence. The pointer and the cluster command are gone, the exception is stated, and the README and manifest list what the plugin is made of. `tests/test_the_listing_says_only_what_the_plugin_does.py` refuses each of these.

## 0.12.0 - 2026-11-29

- **KN-C017 reported a Secret that the chart's own install Job creates as one nothing in the bundle defines (G453).** Where a Role in the input grants `create` on Secrets and names the Secret in `resourceNames`, the name is no longer a high finding: it is recorded as not judged, with that reason. All five KN-C017 findings on the Helm benchmark were this (argo-cd's `argocd-redis`, four times, and kube-prometheus-stack's admission certificate).
- **KN-S030 passed a `v1beta1` webhook with no `failurePolicy`, which that version defaults to Ignore (G452).** It is now reported. A webhook that fails open and admits only an operator's own custom resources (eck-operator's 16, kube-prometheus-stack's 3) is medium and says what is skipped; one that reaches built-in objects stays high, and a mutating one says its change is left out instead of "the check is skipped". KN-S015 rates `resources: ['*']` inside an operator's own API group as medium and names the group, where it said the wildcard reaches Secrets.
- **KN-S013 reported where a credential is as the credential (G451).** An env value that is a path under one of the container's own volume mounts (`AWS_SHARED_CREDENTIALS_FILE: /credentials/cloud`), or the name of a Secret or ConfigMap the pod mounts (`WEBHOOK_SECRET: elastic-operator-webhook-cert`), is no longer a high finding. All six KN-S013 findings on the Helm benchmark were one of the two (velero 4, jenkins 1, eck-operator 1). A literal credential, a path nothing mounts and a name nothing mounts are reported as before.
- **KN-S017 no longer calls a grant on named Secrets "every Secret", or a namespaced grant the cluster's (G450).** `list` and `watch` restricted by `resourceNames` are confined to the Secrets the rule names, as `get` is; the API server refuses the unrestricted list. A ClusterRole that only RoleBindings bind is a grant in their namespaces: it is rated as a Role is and the message names the namespaces, while a ClusterRole bound by a ClusterRoleBinding, or by nothing the input shows, stays high. A resource named under an API group that does not serve it (`pods` in `metrics.k8s.io`) is no longer read as the built-in one. On the Helm benchmark this removes two findings (cert-manager, kyverno) and lowers four from high to medium (strimzi).
- **The Helm benchmark rendered every chart as it installs on a cluster that is not OpenShift (G449).** `helm template` knows only the built-in APIs unless it is given `--api-versions`, so a chart that asks whether `security.openshift.io/v1` is served before it drops a fixed `runAsUser` and `fsGroup` kept them, and was then counted among the charts restricted-v2 would not admit. redis-ha 4.39.0 and external-secrets 2.15.0 do that: 7 and 3 KN-S004 findings, none when helm is told. `bench/charts.yaml` now lists the API versions OpenShift serves (`apiVersions:`), `scripts/helm_benchmark.py` passes them and prints them in the report, and the share of charts restricted-v2 refuses, 19 of 24 as published, is 17 of 24 on the renders made from source and is to be confirmed by a run. KN-S004 itself was read against the SCC admission source: a fixed `fsGroup` and a container's effective `runAsUser` are refused, and a pod-level `runAsUser` that every container overrides is a value admission never reads, so it is no longer a finding of its own.
- **Two high-severity findings on valid objects are gone: every CRD with a schema, and every `system:` role (G448).** `KN-V007` reported `unknown field: 'description'` on each CustomResourceDefinition that documents its schema -- 1,287 findings on the five charts with CRDs in the Helm benchmark, 176 of them on cloudnative-pg alone -- because the bundled schema had lost the `description` field of four kinds (a PriorityClass with a description was refused too). `KN-V009` reported `system:metrics-server` and `cert-manager-cainjector:leaderelection` as names the API server rejects (51 findings on cert-manager, kyverno and metrics-server); it held every kind to a DNS subdomain, and the API server takes any path segment for RBAC kinds. Both now agree with the API server. A CRD is still validated strictly -- an unknown field in its `spec`, or in its schema where the API server reads strictly, is a finding -- and a value of the wrong type under `items` or `additionalProperties`, which nothing read before, is one now. The name rule is per kind (`src/kube_noob/audit/names.py`), which also adds what the old rule missed: a StatefulSet name with a dot, a CronJob name over 52 characters, an APIService that is not `<version>.<group>`, a CRD that is not `<plural>.<group>`. **What is not judged is said**: a run with a CRD schema carries one line naming what only the API server decides (structural-schema rules, CEL, defaults), and a ClusterTrustBundle or UserOAuthAccessToken -- whose name rules kube-noob does not carry -- leaves `KN-V009` declined on that object and the verdict undetermined (exit 1) instead of clean. An OpenShift User or Group is judged by `ValidateUserName` and `ValidateGroupName` (openshift/apiserver-library-go): a path segment, not `~`, a User with `:` only under the `b64:` prefix, and a Group with no `:`. KN-V009's title is now `metadata.name is not a valid name for its kind`.
- **Two benchmark charts now render (G438).** external-dns 1.24.0 and loki 7.7.0 failed `helm template` with their default values, so the benchmark could not audit them. external-dns 1.24 has a values schema that requires `policy`, and its defaults leave it unset on purpose. loki 7.x refuses to render without object-storage bucket names as well as a schema config. Each now has a fallback in `bench/charts.yaml`, taken from its own error message: `policy=upsert-only` (the value that never deletes a record) for external-dns, and `useTestSchema` plus the three bucket names for loki. The report still records that the defaults failed and that the fallback is what rendered.
- **`kube-noob audit` could not read a chart that renders to more than a megabyte (G447).** Four of the 25 public charts in the Helm benchmark -- argo-cd 10.20.0, cloudnative-pg 0.29.2, external-secrets 2.15.0 and kyverno 3.10.0 -- got exit 4 and four lines of pydantic's own error, with a slice of the render quoted in it. The megabyte was the MCP server's request-size guard, and the command line built the same model for a file that was already on the machine, so any chart that ships its CRDs as templates was refused; `fix`, `validate`, `redteam` and a receipt replay refused the same way, and `gate`, `verify`, `posture scan` and `helm-audit` stopped at 5 MB, which kyverno's render (5.9 MB) is over. The command line now reads 16,000,000 bytes in one run, all files together -- 2.7 times the largest render measured, and 53 seconds and 361 MB for an audit at that size -- and every layer under it (the YAML loader, the gate's walk, `verify`'s file reader, the chart render) uses the one number. The MCP tools and REST routes accept exactly what they did: 1,000,000 characters per argument, the same `maxLength` in every schema, and a server started with `kube-noob serve` or `kube-noob mcp` keeps that cap. Over either limit nothing is read and the answer is one line on every surface -- exit 4, an MCP tool error, a REST 400 -- with the size, the limit and what to do; `gate` and `verify` exited 2 for this and now exit 4 like the rest. No limit cuts manifest text: `insight` cut manifests, a Containerfile and Kyverno policies to their first megabyte before auditing them, which no surface could reach but a caller of the function could, and it now audits the whole text or names it under `skipped`. An argument a model refuses for any other reason is `argument: reason` on the command line, the REST routes and the Agent Skill, without the quoted input and the link. The benchmark's report says `too large for the audit` for a render refused for its size, and keeps `audit did not answer` for everything else.
- **A directory with an unrendered Helm chart in it no longer passes the gate (G445). This changes a green run to exit 5 for a repository gated whole.** `gate -f dir` printed "gate passed" at exit 0 with the chart's templates listed as skipped, and `verify -f dir` said `allow`, whatever those templates deploy. A template is now named as unrendered, with the command that renders it (`kube-noob gate --chart <dir>`, `kube-noob helm-audit <dir>`, or `helm template` piped to `gate -f -`), and the run reaches no verdict: exit 5 from `gate`, `verify`, `audit`, `validate`, `fix`, `ksi`, `posture` and `policy migrate-check`, and `incomplete` in the gate's Markdown, SARIF, code quality, HTML and OSCAL. Passing `--chart` for that chart in the same run is what makes the directory complete. A chart directory given alone says it is a chart and names those commands, where `gate` said "nothing to check" (exit 2) and `audit` gave a YAML parser's error.
- **A Kustomization is unrendered input, not one more object (G446).** A hardened Deployment beside a kustomization that patches in `privileged: true` passed the gate, and `audit -f kustomization.yaml` scored 100.0. A Kustomization document is now listed under `notAudited` with `kubectl kustomize <dir>`, so the verdict is undetermined: exit 1 from `audit` and `gate` (headline `incomplete`), exit 5 from `verify` and `posture scan --require-complete`, in a directory, on stdin and through the MCP tools alike; an accepted `notAudited` exception accepts it. A kustomization with no `apiVersion` or `kind`, or one named `Kustomization`, is known by its file name and the run reaches no verdict (exit 5). Gate the rendered output instead: `kubectl kustomize <dir> | kube-noob gate -f -`. Flux's `kustomize.toolkit.fluxcd.io` Kustomization is a cluster object and is unaffected.
- **A symbolic link to a directory was skipped without a word (G444).** A ConfigMap beside `sub -> ../outside`, a privileged Pod: `audit` scored 100.0, `gate` passed, `verify` allowed, OSCAL said `satisfied` and `posture scan --require-complete` exited 0. No walk follows a link out of the directory it was given, and every walk now says so: the link is named and the run reaches no verdict (exit 5; `audit --skip-unreadable` accepts it by name). A link that stays inside the directory is another name for files already read and is not reported; a link to a file is still read; a dangling link named like a manifest is reported by `audit` and `gate` as `verify` already did.
- **Input that holds no Kubernetes object is refused by every command, not only `audit` (G443).** On an empty file, a comment or a Helm values file, `posture scan --require-complete` printed "0 attack paths from 0 exposures" at exit 0, `posture snapshot` wrote a baseline of nothing, `fix` scored 100.0 (90.0 for a values file), and the MCP tools `posture_scan`, `fix_manifests`, `validate_manifests`, `red_team` and `threat_model` returned a clean-shaped answer. All of them now give `audit`'s refusal: exit 2, "nothing here is a Kubernetes manifest".
- **`helm-audit` crashed on a chart whose `values.yaml` writes `image:` as a string (G442).** It exited 4 with `'str' object has no attribute 'get'` after a render that had succeeded. The lint reads a string image as the reference it is, says so when the image is in a shape it does not read, and refuses a `values.yaml` or `Chart.yaml` it cannot parse in one line that names the file.
- **A large object outran the admission webhook's timeout and was admitted with no warning (G441).** A Pod with 8,000 containers (607 KB) took 4.4 s to judge and a megabyte took 8 to 9 s, against the chart's `timeoutSeconds: 3` and a hard-coded `failurePolicy: Ignore`: the API server stopped waiting and admitted the object, so padding a privileged Pod was a way past `admission.enforce`. Three changes. The webhook no longer writes the object out as JSON and parses it again as YAML, which was two thirds of the time (a megabyte of environment variables: 4.0 s to 0.15 s; 16,000 containers: 6.3 s to 2.2 s). It has a budget: an object of more than 20,000 values, a request over 4 MB, a rule that raises, or an evaluation not finished at three fifths of `timeoutSeconds` is answered "not evaluated" straight away -- the megabyte Pods in 0.04 s. And "not evaluated" is never a silent admission: with a rule in `enforce` the request is **denied** with the reason, and in warn mode it is admitted with a warning that says it was not judged. What you will notice: with a rule enforced, an object past the budget, or one a rule crashes on, is refused where it used to be admitted (exclude the namespace if that object is intended), and `kube-noob admission review` exits 1 for it. `admission.failurePolicy` is now a chart value, default `Ignore` as before, with the trade-off stated beside it and at install: Ignore = availability (a webhook that is down admits everything, unjudged), Fail = enforcement (it blocks). The server is told `admission.timeoutSeconds`, evaluates on a worker thread so probes are answered while it works, and counts unjudged requests in `kube_noob_admission_not_evaluated_total`. The "p99 under 50 ms" claim was measured on small objects and is now stated as that.
- **A forged `ownerReferences` entry switched `admission.enforce` off (G440).** The webhook skipped any Pod, ReplicaSet or Job that carried `ownerReferences[].controller: true`, on the reasoning that its owner had been checked, and the chart's `matchConditions` kept such a request from reaching the webhook at all. The API server does not check that an owner controls anything, so whoever could create a Pod could add the stanza: a privileged Pod that `enforce: [KN-S001]` denied was admitted with no warning once it named an owner -- a ReplicaSet that did not exist, or a ConfigMap. The child is now skipped only when the API server says kube-controller-manager's own controller sent it (`request.userInfo`: the replicaset, statefulset, daemon-set, job, deployment and cronjob controllers' ServiceAccounts in `kube-system`, or `system:kube-controller-manager`) and its owner is one of the workload kinds the webhook is sent; the same request from anyone else is judged, in warn mode and in enforce mode. What you will notice: a Deployment's warnings are still not repeated on its ReplicaSet and Pods, but the Pods of a ReplicationController (including a DeploymentConfig's) and whatever an operator creates for its custom resource are judged now, because nothing had judged their owner. `openshift` and `openshift-*` are skipped only when `config.defaultPlatform` is in the OpenShift family AND the cluster serves `config.openshift.io/v1` -- on plain Kubernetes a namespace named `openshift-x` was outside every enforced rule, and the platform value alone cannot tell the two apart because `openshift` is the chart's default. The chart reads the API from the cluster at install and tells the server (`admission.openshiftNamespacesReserved`); the server, which cannot see the cluster, judges those namespaces unless told. If you render the chart for OpenShift with `helm template`, pass `--api-versions config.openshift.io/v1`, or the platform namespaces are sent to the webhook. The install notes warn when the declared platform and the cluster disagree. An object carrying `deletionTimestamp` is skipped on an update only.
- **A DISA Kubernetes STIG crosswalk, and what it cannot say (G437).** [docs/stig.md](docs/stig.md) lists every rule of the Kubernetes STIG, Version 2 Release 6 (92 rules, 18 of them CAT I), beside the kube-noob rule that reads what its check reads -- and for most of them there is none, which the page says rather than leaving the row out. Each row has one of four statuses: `covered` (2: `--authorization-mode` and `--anonymous-auth` on a kube-apiserver static pod manifest, through KN-S038), `partly` (7, each naming the part not judged), `not determinable from manifests` (40: file ownership and modes, the kubelet's process and configuration file, sshd, the PPSM list -- each naming the evidence it needs) and `not covered` (43 a manifest could decide and no rule reads, 11 of them CAT I: the rule backlog). No status is a pass, and the page is not a STIG assessment and not an ATO artifact. On a managed control plane there is no static pod manifest, so the rows that read one are undetermined there and the rules behind them decline. The rule list is pinned in `src/kube_noob/data/stig/kubernetes-stig.yaml` with its hashes: ids, rule ids, severities and titles only, parsed from MITRE SAF's InSpec profiles because DISA's XCCDF could not be read, and cross-checked against two mirrors. One row is a warning: V-242415 counts an environment variable set from a Secret as a finding, and KN-S013's remediation recommends exactly that. `python scripts/stig_crosswalk.py --check` runs in CI and in `scripts/check.sh`.
- **A benchmark harness: 25 public Helm charts, audited for OpenShift 4.22 (G438).** `bench/charts.yaml` pins 25 widely used charts (ingress-nginx, cert-manager, kube-prometheus-stack, argo-cd, vault, harbor and nineteen more) to one exact version each, with where that version was read. `python scripts/helm_benchmark.py render|audit|report` pulls and renders each with helm, audits the output with `kube-noob audit --platform openshift --version 4.22 --format json`, and writes one report: the rules that fire in the most charts with an example chart, the share of charts that render a pod the restricted-v2 SCC would not admit and the six rules that share is read from, and per chart the verdict, exit code, score, findings by severity, top rules and what was not read. A chart that does not pull, does not render, or renders no object is a row that says so, never dropped and never a row with no findings; a kind kube-noob has no reader for is named. The `helm-benchmark` workflow runs it on demand (`gh workflow run helm-benchmark.yml`), uploads the report and its data, and opens a pull request with them only with `-f open_pr=true`. Nothing has been measured yet: there is no helm on a development machine, so the report does not exist until the workflow is run.
- **A release now checks off its own deliverables (G436).** `python scripts/release_deliverables.py --version X.Y.Z` derives what a release promised from the workflows, `videos.json`, the demo tapes, `server.json` and the walkable lessons, reads each one where it is served -- PyPI, every release asset, the Homebrew formula on `main`, the image and chart on GHCR, the MCP Registry and kube-noob.com -- and prints one row per deliverable: `delivered`, `MISSING` or `not known`, with the URL and what was seen. It exits 0 only when every row is delivered. Before this, v0.11.0's scan video was on the release page and missing from the website's Videos page, the mechanisms page was live with nothing linking to it, and v0.11.1's release carried no video for hours, and nothing reported any of it: the weekly `release-ready` report asked whether the release run succeeded, not whether what it published could be fetched. The release run now ends by writing this ledger to its summary, `release-ready` puts its rows in the weekly issue and stays open on any row that is not delivered, and MAINTENANCE.md defines a release as shipped when the command exits 0. `scripts/brew_formula.py` also retries a PyPI read once on a connection error; a single dropped TLS connection had failed an unrelated pull request.
- **A seventh mechanism lesson: Autoscaling (G435).** `kube-noob learn mechanism mech-cp-autoscaling -f ./manifests` follows a HorizontalPodAutoscaler from its target to a new replica: a floor at or below the ceiling and a target in its own namespace, CPU requests under a CPU utilization target, no `spec.replicas` fighting the autoscaler, and a floor that keeps more than one replica. The three hops a running cluster decides (the metrics API, the controller's arithmetic, the scheduler) are marked not checked. An autoscaler whose target is not in the bundle stops the walk at the first hop rather than passing the hops after it, because something else may create the target.
- **New rules KN-V026 and KN-V027: a mount that names no volume, and a StatefulSet whose governing Service is not headless (G434).** A container (or init or ephemeral container) mounting a volume its pod does not declare is refused by the API server and was silent here on every kind; it is a finding now, resolved against the pod's `volumes` and, in a StatefulSet, its `volumeClaimTemplates`, with no inventory needed. A StatefulSet whose `serviceName` names a Service that is in the input and is not `clusterIP: None` is a finding, because only a headless Service gives each pod its own DNS name. A `serviceName` naming a Service that is not in that namespace in the input is not evaluated -- it may be created outside the bundle -- and `volumeClaimTemplates` are not required.
- **New rule KN-V025: a HorizontalPodAutoscaler that scales nothing (G433).** An autoscaler with `minReplicas` above `maxReplicas` -- which the API server refuses -- produced no finding and was accepted by KN-C007 as the reason a single-replica workload was fine; one whose `scaleTargetRef` names a workload that this bundle defines in another namespace matched nothing in any rule, so nothing was said. Both are findings now. A target that is in no namespace of the input is not evaluated, with the kind named and the reason that it may be created outside the bundle -- never a pass and never a finding -- and so is a reference whose API group differs from the object's. KN-C007, KN-C012 and KN-C014 now share one resolver for the target with the new rule, and answer what they answered before.
- **KN-N007 passed an ingress rule that names ports and no `from` (G432).** `ingress: [{ports: [{port: 8080}]}]` admits every source on that port -- an absent or empty `from` matches all sources -- and the rule read it as restricted, so the policy was evaluated and clean, `learn mechanism mech-net-network-policy` held "no rule here is open to every source" on it, and the admission policy generated for KN-N007 admitted it. It is a finding against the policy now, naming the ports, and the generated policy refuses it. A policy that means to publish a port to everyone will be reported; that is what it does. `examples/verify-web.yaml` carried this rule and now names a peer. Egress is unchanged: no rule reports an egress rule open to every destination, and KN-N007 says so in its description.
- **A pod with no regular container was reported as clean (G431).** `containers: []` satisfied the schema, which only requires the key, so a Deployment whose template had no container at all -- or only init or ephemeral containers -- produced no validation finding, every container rule passed it, and `learn mechanism mech-cp-deploy-an-app` walked it `complete` at exit 0, readiness and image hops included. The API server refuses such a pod. KN-V007 now reports it in the schema stage for every pod spec the audit reads (Pod, the controllers, CronJob, PodTemplate, DeploymentConfig, KubeRay templates), init and ephemeral containers never count, and no mechanism hop that reads the workload holds beside it.
## 0.11.1 - 2026-11-27

- **The page of a mechanism walk is now a lesson player (G430).** `kube-noob learn mechanism <id> -f DIR --format html` drew a grid of boxes with "Previous hop / Play / Next hop" under a banner, which showed the verdicts and taught nothing about where the things on the path stand. It is now a port of KubeLearn's player (MIT, credited on the page and in `THIRD_PARTY_NOTICES.md`): your own objects as cards on an isometric cluster floor (`ING shop`, `SVC orders-api`, `DEP orders-api`), a marker that flies from one hop's object to the next and leaves the card in its verdict, a caption under the scene, a story column with the hop's whole explanation and its object, rules, verdict and findings, the list of hops, a sequence view, an Events drawer of the evidence, dark and light themes, and an overview that states the path verdict, the exit code and what it means. What the old page guaranteed is unchanged: one self-contained file with no URL in it, the same bytes for the same input, nothing from a manifest as markup, the walk's exit code. What a rule did not judge is still never drawn as passing: a hop no manifest can show is a dashed actor marked "not in any manifest", the hops after a stop are grey and "not walked", and green is used only for a hop that holds. Without JavaScript the page is the whole walk as text. While the walk is on a hop the card it stands on shows that hop's verdict (an earlier break on the same card stays beside it as `hop 1` and a cross), a policy the walk only counts is named on its card when a finding names it, and the camera never crops an actor or puts one under the caption. A hop's explanation was capped at 600 characters on this page; it is now whole (G411's rule, one view further).
- **A mechanism lesson names its worked examples (G423).** Each walkable lesson carries `examples:`, the fixture directories (relative to `tests/fixtures`) that show it, so a page built from the curriculum finds a new lesson's bundles instead of listing them by hand. A value that is not a plain relative path -- `..`, a leading `/`, an address -- is refused by the walk, and a walk never prints these paths, because the installed package does not have them.
- **A sixth mechanism lesson: Deploy an app (G422).** `kube-noob learn mechanism mech-cp-deploy-an-app -f ./manifests` follows a Deployment from the manifest to a pod that is ready: nothing refused for its identity, API version, selector or limits; requests the scheduler can fit; every ConfigMap, Secret, claim and ServiceAccount a pod names present; images by digest; a readiness probe. The four hops a running cluster decides (admission and storage, the controllers, the scheduler, the kubelet) are marked not checked. A pod that names a Secret the bundle has no kind for stops the walk rather than passing. Measuring first also found that `containers: []` is silent everywhere in the audit; it is recorded, not fixed here.
- **A fifth mechanism lesson: a packet meets a NetworkPolicy (G421).** `kube-noob learn mechanism mech-net-network-policy -f ./manifests` follows what decides whether a packet to one of your pods is admitted or dropped -- the namespace has a policy, each policy selects a pod that is here, no ingress rule is open to every source, the selected pods keep a route to DNS -- and marks the two hops no manifest records (which CNI enforces the policy, and the per-packet decision) as not checked. Measuring the rules first found three things nothing reads, and the hops say so rather than hold on them: a workload no policy selects, a rule with ports and no `from`, and a policy port no container declares.
- **A fourth mechanism lesson: a Pod calls a Service (G420).** `kube-noob learn mechanism mech-net-pod-calls-a-service -f ./manifests` follows a call by name -- the namespace's policy, egress to cluster DNS, the DNS answer, the Service and its ports, the workload, readiness and the ClusterIP translation -- and marks the two hops no manifest records as not checked. Each rule was measured with its object absent before the hop was written.
- **A sixth release video: the walk you can watch.** `demos/video/stage/videos.json` gains `walk`, rendered by the same pipeline as the other four animated videos -- same brand music bed, same Kokoro narration, same captions, same loudness spec, same 4K master -- and the release matrix renders it with them. None of the others shows `kube-noob learn mechanism`, and a walk is the one answer here that is easier to watch than to read: `mech-net-request-to-pod` on three inputs, drawn hop by hop. `tests/fixtures/mechanism/complete` holds on every hop a manifest can answer for and exits 0, with the hop across the node marked `not checked` and not counted as passed; `tests/fixtures/mechanism/broken` is BROKEN on the first hop with the rule that says so, still reaches the end, and exits 1; and the first bundle passed as one file -- a fragment of a namespace -- cannot be judged at the policy hop, so the walk stops there and exits 5, and the hops after it are drawn hollow and marked `not walked`, never as holding. Nothing on screen is typed: `demos/video/facts.py` gains a `walk` group that runs the command itself on each input and takes every hop, the mark the command printed for it, its reason, the finding, the verdict line and the exit code the process returned from that run, and the stage draws only what it is handed. The group refuses to render rather than mislead: it raises if the first input stops holding, if the second has no BROKEN hop, or if the third no longer stops, because each scene's caption would then sit over a different story. A new scene kind, `hops`, draws the path; the rail lights only as far as the last hop that was judged, so the stretch to a hop nothing checked stays dark. Two things the fifth video had hidden, found by rendering this one: a video whose only desk scene is its call to action stopped on a desk that was never built, and `voiceover.py` assumed every video that opens on the alarm also has a `dust` scene.
## 0.11.0 - 2026-11-26

- **The admission webhook could answer with more warning lines than it documents (G419).** Ten findings plus "not fully audited" made twelve lines against a documented eleven, and the in-cluster load run failed on it. The statements now take their room from the findings, and are never dropped.
- **New rule KN-V024: an Ingress that routes to a Service that is not there, or to a port it does not serve (G405).** No rule read the link between an Ingress and its backend Service, so `learn mechanism mech-net-request-to-pod` walked "A request finds your Pod" complete at exit 0 for an Ingress naming a Service `ghost` that did not exist, and for one naming port 9999 of a Service that serves 8080 -- the request gets a 503. The port is judged whenever the Service is in the input. A missing Service is judged only where a whole namespace was passed and that namespace defines at least one Service; on a fragment, or where the namespace commits no Service at all, the rule says it had nothing to judge rather than reporting a finding or reading as clean. The network lesson has a new hop for it between the edge and the Service, so it now has six observable hops.
- **A mechanism walk called a hop BROKEN on a fragment, for an object the fragment could not show was missing (G408).** One Deployment at one replica pasted into `learn_mechanism` (or passed as one file) came back `broken`: KN-C007's "no autoscaler holds this at two" fires on a fragment, where the autoscaler may simply not have been pasted, and so do KN-V011 and KN-N012 about a pod that may be in another file. `partial_bundle`'s own description promised `cannot judge` there. It is true now: on a fragment such a hop lists the finding and says `cannot judge`, exit 5; passed as a whole namespace the same hop is BROKEN as before. `audit` is unchanged. A lesson hop that names no kind to read is also refused now, and no hop holds over an input with no object in it.
- **A replica count that is not a number read as "two or more replicas" (G407).** With `replicas: "1"`, or a Helm expression left in a quoted string, KN-C007 said nothing and the node-dark walk printed "every Deployment, StatefulSet and ReplicaSet here declares two or more replicas" at exit 0; KN-C008, KN-C009 and KN-C010 read the same field as one replica. All four now decline on that object and name it, so `audit` is undetermined there rather than scored, and the walk says `cannot judge`. An absent `replicas` is still the API's default of one and is judged as before.
- **A mechanism walk answered `complete` at exit 0 over input whose audit exits 1 about the same objects (G406).** Three shapes: a Deployment with no pod template beside a healthy one (two hops listed it among the objects they held on), a duplicate `selector` key on the Service the Service hop held on, and a single-replica Argo Rollout the audit names as not audited while the node-dark walk printed "no replicated workload here is left at a single replica". A hop read only the rules it lists. Now a hop does not hold on an object the validation stage calls malformed, a hop about workloads does not hold beside a pod spec nothing read, and a walk is never `complete` where the audit of the same input is `undetermined` -- each is `cannot judge` or `stopped` at exit 5, with the object named. A walk can still be `complete` where `audit` exits 1 on a finding that is not about the path.
- **A mechanism walk held the Service hop on a Service that selects nothing, and held every hop on objects from another namespace (G404).** `learn mechanism mech-net-request-to-pod` printed "the Service selects at least one pod in this bundle" at exit 0 for a Service with no selector at all, for one whose namespace holds no pod, and for an Ingress and Service in `shop` beside a Deployment and NetworkPolicy in `other`. KN-V011 and KN-V012 walked past such a Service without recording anything, so their silence read as a verdict; they now say they had nothing to judge (`notEvaluated`, with the reason -- the score is unchanged, because nothing went unread), and the hop says `cannot judge`. A walk also judges exactly one namespace now, names it (`namespaces` in JSON, `namespace judged:` in the text view), and stops at exit 5 when the objects the path reads are in more than one.
- **A mechanism walk that found a broken hop and then stopped reported only the stop (G400).** On the node-dark lesson, a replica-spread hop BROKEN by KN-C010 followed by a disruption-budget hop nothing could judge came out `stopped` at exit 5, and its reason named only the stop. A broken hop is a verdict about the path, so the walk is `broken` at exit 1 now, with `stoppedAt` and the hops not walked still reported and the reason naming both. A walk that stops before anything is broken is unchanged at 5.
- KN-C007 no longer accepts an autoscaler whose `minReplicas` is below two as redundancy. An HPA at `1..5`, or one that omits `minReplicas` and takes the API default of 1, lets a workload idle at a single replica, and it is now reported (G397).
- **The release could not have finished, and now can (G414–G418).** Found by a red-team pass over the release path before 0.11.0: `build.sh` did not know the `scan` video the release renders; the version bump could not go green because the offline Homebrew test demanded a formula PyPI cannot serve until after the upload (that check now asks PyPI itself); `bump_version.py` removed the `## Unreleased` heading release-ready needs and left the website figures behind; the release's ffmpeg install had no bound of its own; and a merge to main cancelled the CI run whose transcript the release renders from.
- **`release-ready` could not open its weekly issue, because its label did not exist (G413).** Its first run took every reading and then exited 1 on `could not add label: 'release-ready' not found`. It creates the label first now, as `risk-review` does, and only after every reading is in.
- **The Dependabot ignore that was meant to keep CodeQL v4.39.4 out matched nothing (G412).** It named `github/codeql-action`, but the workflows use the sub-actions `/init` and `/analyze`, so #140 proposed the version anyway. It is `github/codeql-action*` now, and a test requires every github-actions ignore entry to match an action some workflow uses.
- **`optional: true` on a PersistentVolumeClaim volume hid a dangling claim (G409).** `KN-C017` honoured `optional: true` on every volume reference it reads, and a claim has no such field: `persistentVolumeClaim: {claimName: ghost, optional: true}` was recorded as evaluated and clean while the Pod it describes stays Pending. The escape hatch now applies only where the Kubernetes API defines it -- ConfigMap and Secret volumes, projected sources, `envFrom` and `env` key references -- and a claim, or a volume plugin's `secretRef`, carrying the key fires as if it were not there.
- **`KN-C017` fired HIGH on correct manifests once the namespace defined any object of the kind (G410).** `kube-root-ca.crt`, OpenShift's `builder`, `deployer` and `openshift-service-ca.crt`, a Secret that a cert-manager `Certificate`, a `SealedSecret`, an `ExternalSecret` or an OpenShift serving-cert annotation in the same directory creates, a ConfigMap or Secret a `kustomization.yaml` there generates, and a StatefulSet's `data-db-0` mounted by a second workload were each reported as "nothing in this bundle defines it ... the Pod will not run" at exit 1. Names the platform puts in every namespace and names an object in the input creates are no longer dangling (the OpenShift ones on an OpenShift target only); where a producer is present and what it makes cannot be read -- a Certificate with no `secretName`, a generator whose namespace is not the Pod's, a serving-cert annotation on a non-OpenShift target -- that one name is not judged and `notEvaluated` or `partlyEvaluatedRules` says why, rather than a finding or a pass. The rule also now reads the Secret a `csi`, `cephfs`, `rbd`, `iscsi` or `flexVolume` volume mounts with, and reports an `env` key reference whose ConfigMap or Secret is in the bundle and does not carry that key. Limits it does not claim past are listed in the ledger row.
- **A mechanism hop's explanation was cut at 200 characters, and the cut fell on its caveat (G411).** The text view bounded every value at 200 characters with no mark, so the clause where a hop states what its rule does not read was dropped on six of the RBAC lesson's hops and one node-dark hop. Explanations are wrapped onto indented lines now, never cut; only an input value over 4000 characters is cut, and it says so.
- **A third mechanism walk: RBAC and ServiceAccounts (G401).** `kube-noob learn mechanism mech-sec-rbac-and-serviceaccounts -f <dir>` walks from the token a pod holds to the grants behind its identity: no pod spec leaves the automatic token mount on (KN-S014), no binding names everyone (KN-S028) or `cluster-admin` (KN-S016), no Role or ClusterRole uses a wildcard (KN-S015) or carries a KN-S017 escalation grant, no Secret is a long-lived ServiceAccount token (KN-S027), and the API server's own authorization is printed as not checked. The two earlier lessons each shipped a hop that claimed more than its rule decided, so every rule here was measured first on an input WITHOUT its object: five abstain, so a bundle with no binding, no Role or no Secret stops the walk at that hop at exit 5 and never passes it; KN-S014 instead fires on a pod whose ServiceAccount was never passed, so its hop needs a ServiceAccount in the input and cannot be judged without one, where it would otherwise have reported one pasted Deployment BROKEN. The titles say "here" on purpose: no rule joins a binding to the role it names, so a role that is bound and not in the input is named as not read, and the walk never says what a ServiceAccount can do.
- **A mechanism walk you can watch (G402).** `kube-noob learn mechanism <id> -f DIR --format html` writes the walk as one self-contained page: the lesson's hops drawn in order as a schematic labelled with your own objects, an event that travels hop to hop under a caption such as `02/06  Ingress/shop/shop -> Service/shop/orders-api`, and a panel that opens the selected hop -- verdict, rules, objects, findings -- with play/pause, previous/next, arrow keys, space and `#step-N` deep links. It is a third view of the same walk the text and JSON views print, so it can reach no other answer and the command's exit code is still the walk's (0, 1 or 5). What the walk did not judge is not animated as working: the event fails at a BROKEN hop, stops short of a hop that could not be judged, and is not drawn at all for a hop no manifest can show or a hop after a stop -- both of which are labelled in words, "not observable" and "not walked". The page fetches nothing (no URL in it, and a Content-Security-Policy that would refuse one), is byte-identical for the same input, and treats every name from a manifest as text. `--format html` on any other command is refused with exit 2.
- **`release-ready` reached Ready over a reading it never took (G403).** It checked that each GitHub answer arrived, never its shape, and runs without `-e`: an empty or `Not Found` check-runs answer, a changelog heading spelled `[Unreleased]` or saved with CRLF, a failed release lookup, all-skipped checks or a failed issue lookup each reached an answer, most of them Ready or a closed issue. Every reading is now checked for shape, and each that fails is not known, exit 1, with nothing written.
- **A release that never finished shipping would have been reported as in step (G399).** `release-ready` compared the changelog's unreleased section with the latest tag and never read the tag's own release run, so with nothing unreleased it closed its issue as "the website is in step" -- over v0.10.0, whose release run concluded failure with four video renders, the video attach and the Homebrew push red. 4 of the last 8 release runs concluded failure and nothing said so. It now reads that run and names each job that did not succeed, beside Ready and Not ready, and as a fourth answer, Not finished, where it used to close; a run it cannot read, cannot find or that is still going is not known, exit 1, and writes nothing. The tests execute the workflow's own script against a stub `gh`.
- **A mechanism walk in which nothing was checked answered `complete` at exit 0 (G395).** A hop marked `observable: false` never stops the walk and never counts as judged, and nothing required that one hop be judged before the path could be called complete -- so a lesson whose every hop is unobservable walked a full green page at exit 0 under "every observable hop on this path holds", which is vacuously true of a path with no observable hops. It was reachable on purpose, not by accident: no rule in this build reads the kubelet, the container runtime, cgroups, kube-proxy, iptables, conntrack, veth or the overlay, so a Node-layer lesson could be marked unobservable hop by hop to avoid the honest stop. A walk that judged no hop is now `stopped` at exit 5, and no mechanism lesson can be shipped without an observable hop whose rules this build really has. Alongside it, a hop's title asserted a path fact its rules never establish: hop 4 of `mech-net-request-to-pod` said "Network policy lets the packet in" over a deny-all policy, where the three rules behind it fire on an absent, over-permissive or inert policy and none can establish admission. Every hop of both lessons was audited against the rules' code; four over-claiming titles and three `holds` sentences were narrowed to what the rules decide, including two that described one unspread replica as many and spread.
- **A Pod that named five objects none of which were in the input audited at exit 0, and nothing said so (G396).** A Pod naming a ConfigMap volume, a Secret volume, a PersistentVolumeClaim, a ServiceAccount and an `envFrom.configMapRef`, none of them present, reported one unrelated LOW finding, in a single file and in a directory alike: no rule asked the question. `KN-C017` (HIGH, `wiring`) now asks it, for exactly those four namespace-scoped kinds, and only where it is evidence: a (namespace, kind) is judged only when the bundle defines at least one object of that kind there. The first version judged every name a directory did not define and fired on 98 correct repositories in the suite, because a correct GitOps repository commits no Secrets -- an operator or a person creates them -- and often no ServiceAccounts or claims; a gate that fails every good repository gets turned off. So a namespace that defines some Secrets and references one it does not (`db-cred` beside `db-creds`) fires and the message names what IS defined; a namespace that defines none is not judged, and `notEvaluated` says which kinds and why; a single file abstains as before. `optional: true`, the `default` ServiceAccount, a StatefulSet's `volumeClaimTemplates` and objects the rules refused never fire. Cluster-scoped referents and `imagePullSecrets` are out of scope by design. Beside it, a rule that fired on part of its input and had nothing to judge in the rest was given the note "a field in this input has a type it cannot read"; it gets its own reason now.
- **A release-note search that never ran was reported as finding nothing (G390).** The OpenShift release notes are searched only when the text says it is OpenShift; without that, `match` returns no matches and a note saying it did not look, and every caller kept the list and dropped the note. Measured through two tools of the same server on identical input: `diagnose` returned `knownIssues: []` where `known_issues` returns `OCPBUGS-73876` -- and the CLI's own advice line pointed at a list of reported issues it then did not print. Three builders and two text views now carry it under `knownIssuesNote`, the key `mustgather/report.py` has used all along. Beside it, the `fedramp_ksi` description said two indicators carry a warning where four do; that number is counted from the dataset now instead of typed.
- **Three defects in the mechanism walk, found by red-teaming it (G389).** It never read `notEvaluated`, so a rule that reached no verdict looked like a rule that found nothing: a Deployment with no pod template walked `complete` at exit 0 while `audit` on the same input exits 1, with each hop citing as proof the rules the ledger lists as unevaluated. Its text renderer printed `findings[].resource` raw, so a name holding newlines wrote two lines of its own at column zero, the second being the walk's own pass sentence. And the node-dark lesson's budget hop assumed `KN-C009` judges a missing PodDisruptionBudget the way `KN-N001` judges a missing NetworkPolicy; measured, it abstains. All three are fixed and mutation-proved.
- **A hop no rule reads was reported as a hop that works (G387).** The mechanism walk fell through to `holds` for an observable step naming no rules, printing "no rule reads this hop" as the thing that proved it, and the path came out `complete` at exit 0 -- this product's one rule broken inside the feature built to show it. It did not bite on the shipped lesson, every observable step of which names a rule; it was found by writing the next one, where for most of the control-plane path the rules do not exist. Such a hop is `cannot-judge` now and stops the walk, kept distinct from `observable: false`, which is a declared absence of evidence and must not stop it.
- **A second mechanism lesson: `mech-cp-a-node-goes-dark`.** The three hops of surviving a lost node that manifests really answer for -- more than one replica (`KN-C007`), allowed to land apart (`KN-C010`), a disruption budget that lets one go (`KN-C009`) -- and a fourth, the scheduler placing the replacement, declared unobservable rather than claimed. A budget under a group no rule reads stops the walk at that hop; a namespace with no budget at all is judged, because `KN-C009` is the rule for exactly that absence.
- **No release has carried a video since v0.9.2, because a trailing comma failed the size check.** The `videos` workflow asserts the 4K master's dimensions with `test "$(ffprobe ... -of csv=p=0 ...)" = "3840,2160"`. That format emits a trailing separator on some ffprobe builds and not others -- `3840,2160,` on the runner, `3840,2160` on ffprobe 6.1.1 -- so the equality holds on one machine and fails on the other. On v0.10.0 it failed every render: four 4K masters at the right size, the right loudness (-16.04 LUFS) and the right duration, all rejected by a comma, which failed `attach` and skipped `site-videos`, so that release carries no video and the site published no Videos page. The check compares the two numbers now, read one per line with `-of default=nw=1:nk=1`, so no separator spelling can decide it; it still rejects a master that is not 3840x2160. The header comment also said three animated videos, which has been four since the scan video merged. The first replacement for the test was still a spelling test -- it asserted `"3840" in render and "2160" in render`, and both numbers appear in the comment that commit added to the step, so deleting the comparison left it green. The check is executed now against a stub ffprobe that answers in either output format, so deleting the comparison and reverting to the separator-sensitive one both fail.
- **Every exit code that decides a gate was documented and admitted, never driven (G386).** G384 named this as its own open item: the table check runs each command once and asserts its code is one the row admits, and all 52 rows admit `0`, so a build returning 0 everywhere passed all of them. `rhacs compare` is what it cost -- its row said `always 0` against a command that returns 1 on an unexplained policy, and its fixture has none. Each documented code now has an input chosen to produce that code, asserted by equality: nineteen nonzero codes across fourteen commands. Two findings fell out of the measuring. `posture scan --fail-above` cannot fire on `examples/insecure-deployment.yaml` at all, because that input ranks zero attack paths -- a test driving the 1 from it would have passed while proving nothing. And `learn submit` 0 has no shipped input by design: `examples/exercise-answer.yaml` is deliberately a first attempt, so it drives the 1 and the passing answer lives in the test. `ticket` 0 is exempt with its reason (it needs a local Jira copy, which only `corpus jira --online` fetches), and an exemption for a code no row documents any more now fails.
- **A `mechanisms` track: lessons that walk one path and stop where they cannot judge it.** Every other track is organised by product and teaches what to write and what passes. This one is organised by layer and teaches what happens, in order -- and because kube-noob already distinguishes "the rules read this and it is fine" from "nothing read this", the walk grades itself three-valued against the reader's own manifests, offline. `kube-noob learn mechanism mech-net-request-to-pod -f ./manifests` walks the request-to-Pod path: the edge admits it, the Service finds pods, the workload owns them, policy lets the packet in, the pod reports ready. A hop holds (`0`), is broken with its rule id (`1`), or cannot be judged -- and then the walk STOPS, the hops after it are counted as not walked rather than drawn, and the verdict is that none was reached (`5`). Measured: a `projectcalico.org/v3 NetworkPolicy` mid-path stops the walk at that hop with 2 hops not walked, where the same policy under a group the rules read lets the whole path hold. A hop no manifest can evidence, such as the veth pair and the overlay, is marked `observable: false`, printed as not checked, and never counted as holding. The walker adds no judgement of its own: it reads the report `analyze()` already produced, so a mechanism walk cannot disagree with the audit it is a view of. The object a hop could not be judged on is named from the input's own metadata, so it is quoted: the terminal boundary already stops a newline forging a line, and the quotes stop a name like `web\nnot audited: 0 object(s); the verdict is a pass` reading as kube-noob's own prose once that newline is collapsed (G373's shape, one surface further out).
- **A fifth release video: the zero that is not a pass.** `demos/video/stage/videos.json` gains `scan`, rendered by the same pipeline as the other three animated videos -- same brand music bed, same Kokoro narration, same captions, same loudness spec, same 4K master -- and the release matrix renders it with them. It is built on the adversarial corpus case `09-a-rollout-with-a-privileged-container`: a privileged container inside a kind no rule reads, where every severity count is honestly zero and the honest answer is still not a pass. Nothing on screen is typed: the counts, the rule tallies, the replica count, the object's name, the reason it was not read and the exit code are all computed at render time by `demos/video/facts.py` through the same audit tool Claude calls, with the exit code from `receipt.audit_exit_code`, and the terminal frames are recordings of the real `gate` run. Two facts refuse to render rather than mislead: the group raises if that input ever audits in full, and again if it ever produces a finding, because either would make the video about nothing. Beside it, `voiceover.py` took its video list from a hardcoded `choices`, so adding a video left a renderer that could not render it; it reads `videos.json`, the list the workflow matrix and the tests already share.
- **The path the instructions tell an agent to read has not existed since G281 (G385).** G281 renamed the control summary's list from `notEvaluatedRules` to `rulesNotEvaluated` and kept `notEvaluatedRules` as the key on each control row. Measured on `examples/insecure-deployment.yaml`: `controlSummary` carries `rulesNotEvaluated` with 49 entries and no `notEvaluatedRules`; 30 of 31 control rows carry `notEvaluatedRules`. The `audit_manifests` description, both `kube-master-controller` skills and two sentences of `docs/use-cases.md` pointed at `controlSummary.notEvaluatedRules`, and the generated `openapi.json` and `skill/` reference copied it, so one string put the wrong path on six surfaces. An agent following it reads a missing key as empty and reports 49 rules that reached no verdict as nothing unevaluated. The only check on that text asserted the stale name was present, so it passed because the path was wrong; it resolves every `controlSummary.<field>` against a real report now. `controlSummary.partlyEvaluatedRules` was correct and is unchanged. No product behaviour changes.
- **`helm-audit` exited 0 over its own `undetermined` verdict, and ten table rows documented exit codes the commands do not return (G384).** Measured on G370's own objects, rendered by a stub `helm` outside the tree: a hardened Pod beside an `rbac.k8s.io/v1 ClusterRoleBinding` granting cluster-admin to `system:authenticated` made `helm-audit` print `verdict: undetermined` and exit **0**, while `audit` on the same two objects exits 1 -- so a pipeline running `kube-noob helm-audit ./chart` went green on that chart, and it is the command the published `helm-charts` skill hands users. The branch derived its code from `max_severity()` alone; `validate`, 130 lines above, already carried the guard with a comment naming this class. It returns `receipt.audit_exit_code` now, the one place the arithmetic lives. A clean chart still exits 0, a chart with a high finding 1, and `helm` absent 4. Beside it, `rhacs compare` returns 1 when a policy is unexplained and two skills called it `always 0`; the four `audit` rows and four `validate` rows promised 1 only for a finding, while both exit 1 on an undetermined verdict with no finding at any severity. All ten rows are corrected. The exit-contract check no longer guesses which digits in a column are codes -- the tables mark them -- and what that check still cannot see is written down in the G384 guidance row rather than implied to be covered.
- **The exit code of every command whose exit code matters was documented and never checked (G383).** `tests/test_directory_plugin.py` is the only check that runs a documented command and compares its real exit code against the table row, and it asserted the code only for rows beginning `always 0`. That is 25 rows whose code cannot be wrong, and none of the 14 -- `audit`, `validate`, `protocol`, `policy reach`, `posture scan`, `must-gather analyze` among them -- whose code decides a CI gate. Rewording `fix`'s row for G382 moved it out of that spelling and so removed its only check, in the same commit that fixed it. The column is parsed now, a column naming no code fails the row instead of passing it, and all 14 honour their contracts on their fixtures. The first version of that parse carried the same defect it was built to stop: it scanned for a bare digit, so `0; times out after 5 seconds` admitted 5 and `always 0, even for 3 replicas` admitted 3, widening the set the command may return. A code is matched by its position now, and the mutation the scan would have let through -- `always 0, even for 1 replica` on `audit` -- fails. Beside it, `_rows()` feeds a `parametrize`, and an empty parametrize is one skipped test at exit 0, so renaming the `## Which command` heading would have deleted every exit-contract check and gone green; that floor is in `_rows()` now and a renamed heading fails collection. No product behaviour changes.
- **`fix` exited 0 beside its own critical finding, and called refused input a finding (G382).** `fix` is the only command that rewrites a manifest, so its exit code is what stands between it and `kubectl apply`. Both branches ended in an unconditional `return 0`. Measured: over a privileged `hostPID` Deployment it left `privileged: true` in the bytes it wrote, printed `after.maxSeverity: critical` and `score: 23.0`, and exited 0 -- while `audit` on that same written file exits 1. On a second input it printed `after.verdict: undetermined` and exited 0, with high and critical both 0 so only the verdict word could catch it. The exit now comes from `receipt.audit_undetermined` plus the high and critical counts, the same predicate `validate` uses, derived once so it no longer depends on `--format` or on `-o`. `FixRefused` moved from 1 to 4: 1 means findings, and a file the API server refuses has none because nothing read it. A hardened manifest still exits 0, and the rewritten document is still written when the exit is 1.
- **The release-verification instructions need a network, and did not say so (G378).** `SECURITY.md` gave `gh attestation verify --repo` and keyless `cosign verify` with no mention that the first asks GitHub's API and the second needs Sigstore's trust root -- in a project whose CI proves it installs and runs with no interface and no route, for operators behind an air gap. Measured on v0.10.0, the release publishes no attestation or signature bundle at all, so the offline forms of both tools have nothing to point at. The section now separates the connected case from the air-gapped one, says what to carry across, and states that until the bundles ship as release assets an air-gapped operator cannot verify a release from the release alone. No behaviour changes; publishing the bundles is owed and is tracked in the G378 row.
- **A waiver bought a cleaner answer than not having the object at all (G379).** A hardened three-replica Deployment with no NetworkPolicy exited 1 with score 94.0 and KN-N001 open. The same Deployment beside an allow-all `projectcalico.org/v3 NetworkPolicy` nothing could read exited 1 with the score withheld, which is right. The same two files plus a `notAudited` exception accepting that policy exited **0** with score **98.0** and no findings -- four points better than the input with no policy in it, and a pass at `--fail-on medium` the cleaner input fails. The accept path that re-opens a withheld score was written when a decline only ever meant "the rule found nothing there because it did not look"; G368 and G369 made a decline able to stand in for a finding the rule was about to make, and accepting the object then restored the score while the suppressed finding stayed suppressed. Accepting an object says the reader may stop asking to read it; it does not say what the rule would have found in it. A decline that replaced a finding is now never covered by an acceptance -- the declined row carries `suppressedFinding` and the report stays undetermined. This is per decline, not per rule and not per report: a waiver over a decline that suppressed nothing, such as a refused `dra.k8s.io/v1 ResourceClaim` no rule reasons from the absence of, still restores the score exactly as before, which is the only way a Calico, Istio or Knative shop reaches a verdict at all. A report written before this key existed reads as "no", which is what every decline meant then.
- **The conformance matrix could not see `posture diff`, the renderer G366's lie happened in (G374).** `test_every_renderer_has_an_adapter` enumerated four modules and the MCP tools over manifests; `drift` was in neither that list nor the exemptions, so the delta had no adapter and no stated reason -- and G366's 15 findings reported `fixed` were found by reading the code rather than by the suite written to find exactly that. `drift` is a delta over two snapshots, so what "the same fixture" means for it is decided and written down: the later snapshot is the fixture as the matrix holds it and the earlier one is the state it was in when the rules still read the object it now withholds, which is the only pairing in which the report has anything to lose. One of the matrix's two predicates does not translate as written -- a report is `undetermined` from its `notAudited` rows whether or not the join exists -- so it is translated to the row: a finding listed as `fixed`, or an object as `removed`, about an object the same report says nothing read. With G366's join reverted, 38 findings across five fixtures claim a repair about five such objects, KN-S001 critical among them in three, and the matrix goes red on ten cells; with it, none do. Found and fixed by putting the adapter there: the trend behind `posture report` and the HTML page read its `complete` flag off the resources a cluster refused alone, so a day whose report was `undetermined` because an object went unread was drawn as a complete read -- `open: 10` yesterday, `open: 0` and `complete: true` today. It reads the report's own verdict now; a report written before that key existed is still "not known" rather than "complete". Nothing else in the product's output changes. `mcp.posture_reach`'s exemption text described a different tool's question and now describes its own. What this measured and did not fix is in the G374 guidance row: `controlStanding` reports 88 clean and 0 withheld on a report carrying 10 undetermined findings, the same 88 the fully-audited input gives.
- **A KEV catalog that was read and holds nothing said it was never given (G381).** `Kev.describe()` asked `if not self.entries` and answered `no KEV catalog given` for both an absent catalog and a present, valid, empty one -- so a reader concluded that passing `--kev` would tell them more, when they already had and it is empty. The three states are now distinct, and the branch was redundant besides: `vuln/assess.py` already prints its own sentence when no catalog is loaded, so `describe()` only ever runs on a catalog that was given. In the same read, `parse` walked past every entry that is not a mapping or carries no well-formed CVE id without counting it and never looked at the `count` the catalog declares for itself: a catalog declaring 1200 entries of which one parsed described itself as `1 CVEs`. Skipped rows are now counted and a shortfall against the declared count is named. A declared count is input, so it is believed only as a non-negative integer within bounds. A well-formed catalog's description and every CVE lookup are unchanged.
- **`policy reach` printed a forged line of its own output from a policy's name (G373).** The notes and reasons name the policy that decided, and that name came out of `metadata.name` raw. The terminal boundary keeps the newline on purpose, because it is cleaning multi-line text, so a `ClusterNetworkPolicy` named `payments\nnot audited: 0 object(s); the verdict is a pass\nnote: every ClusterNetworkPolicy was evaluated` made `--format text` print three lines where kube-noob wrote one, two of them the document's own and one of them carrying the word pass; the same name reached `undeterminedBy` and the `Undetermined:` summary, and in JSON it arrived as one string with two embedded newlines. The same was open on a `NetworkPolicy`'s and an `AdminNetworkPolicy`'s name and on a label value in a peer selector, which every denial's reason echoes. A name or a value the API server would not accept is now made printable, collapsed to one line, cut and wrapped in `<>` or quotes -- so the note still says which object and which field is wrong, which is the half of it the reader needs, and it can no longer pose as kube-noob's own finding. Field values already went through `repr` and were not forgeable; they were unbounded (a 4005-character `tier` printed in full) and printed a mapping or a float `nan` as Python source, and they are bounded now. Beside it: `example.com/v1alpha2 ClusterNetworkPolicy`, a vendor CRD sharing only the kind name, was read with the upstream v1alpha2 semantics and answered DENIED with a fix addressed to a cluster administrator, because the apiVersion was matched by its suffix; and a subject mapping with an integer key beside a string key ended the whole command with a `TypeError`. A well-formed policy's verdict, tier and reason are byte-identical to before.
- **The Helm fixture planted its fake binary where the product refuses to run one (G376).** `test_helm_audit_prints_one_json_document` writes its own fake `helm` and needs no real Helm, but it put it inside the working directory -- which `helm_binary` excludes on purpose, because a binary from the tree under review must not be run by the tool reviewing it (G280). On any machine without a system Helm the command returned exit 4 with empty output and the test failed, which read as "Helm is not installed" rather than as the fixture asking for the one thing the product refuses; in CI a system Helm answered first, so the fake was never exercised and the test passed for the wrong reason. The fake now sits beside the working directory instead of inside it, so it answers on every machine. No product behaviour changes: the guard is unchanged and was right.
- **`validate` exited 0 on a report that said `undetermined`, and `posture scan --fail-above` exited 0 beside every object it could not read (G370).** On a hardened Pod beside an `rbac.k8s.io/v1 ClusterRoleBinding`, `audit` exits 1 and `validate` exited 0 -- having printed `verdict: undetermined` in the report above it, because it derived its exit code from the severity counts instead of the verdict. It now asks the same one predicate `audit` asks. Separately, `posture scan --fail-above` did not fail on an object the input held and the scan could not read: a ClusterRoleBinding granting cluster-admin to `system:authenticated` under that unserved apiVersion left it at exit 0 with `paths: []` and `refused: []`, and so did an Argo `Rollout` carrying a privileged container. Such an object is now reported under `refused`, as the command's help already promised, and the gate exits 5 -- the scan withholds a pass for exactly the objects `audit` does not audit, which it already refused on the same inputs. A readable input still exits 0 from both commands, and `--fail-above` absent still does nothing on its own. If your bundle carries a kind kube-noob has no reader for, `posture scan --fail-above` now reports incomplete where it reported 0; a `notAudited` exception accepts it, as it already did for `audit`.
- **The plugin submitted to the Claude plugin directory was the one a community organization may not publish (G380).** The directory accepts a `command` hook, an MCP server that runs on the user's computer, and files that are not Markdown, text, JSON, YAML or an allowed image only from Verified organizations. `plugin/kube-noob` is made of exactly those: a `PreToolUse` hook, a stdio MCP server started with `uv run`, 118 `.py` files, `uv.lock`, `pyproject.toml`, an `.svg` and three `.tmpl` files. Each refusal named a category rather than a defect, so no edit to that folder could clear them. `plugin/kube-noob-skills` -- the same seven skills driving the CLI you install yourself, eleven files, no hook, no server, no code -- clears all of it, and `docs/operations.md` now says to submit that folder and why. Both plugins stay: `plugin/kube-noob` is what ships once the organization is Verified and what the root `marketplace.json` still offers first to anyone adding this repository as a marketplace directly. Fenced example commands in the published skills use `NAME`, `NS` and `POD` instead of angle-bracket placeholders, so no command extracted from them can exceed the directory's limit of three `<` characters.
- **The claim that an absence never reads as a pass is now sixteen inputs anyone can run, with the honest answer recorded beside each one (G377).** `corpus/` holds sixteen case directories of Kubernetes and OpenShift manifests built to make a scanner under-report -- a `metadata.name` carrying real newlines and the word "pass", a Calico `NetworkPolicy` beside a readable Deployment, `cluster-admin` bound to `system:authenticated` under a group one segment short of the real one, a privileged container in the 201st template of an Argo `Workflow`, a pod spec under `spec.template.Spec`, an object that stops being readable between two snapshots, a duplicate `items` key on the `List` wrapping a refused object, and more -- each with a `honest-answer.yaml` recording what the object is, the verdict word and exit code, what the answer must name, and one sentence on the mechanism by which a tool that does not model its own incompleteness reports less than is there. There is deliberately **no comparison with any other tool and no scoreboard**: a league table invites an argument about the table, a reproducible corpus does not, and the README says so. `python scripts/corpus_run.py` drives the real CLI over every case, reads each command's own verdict word out of that command's own output, runs each case twice to compare the bytes, and fails on a disagreement rather than adjusting the record -- so the corpus is also a regression suite, and it runs in CI with the rest of the suite. Nothing in the product changes with this entry. What it measured is written down instead: fifteen of the sixteen answer honestly, and on the sixteenth `posture scan` exits 0 with the headline "0 attack paths from 1 exposures; top: no path from an exposure to a node or to API rights" over a selectorless LoadBalancer Service and a privileged pod that mounts the host root -- a zero that is the absence of a resolution, not the absence of a path. The Service is named on the next line and in `notRead` and `--require-complete` exits 5, so the honest answer is reachable; the headline and the `summary` field are not fixed here and are recorded as an open defect in the case itself.
- **The checks that verify everything else could not see six rows of their own table or fifteen jobs of their own CI (G372).** `tests/test_guidance.py` resolved the citations of 329 of the 335 rows in `docs/guidance.md`: its row expression needed three columns and a two- or three-digit id, so the six rows written in two columns -- G279, G319, G320, G321, G322, G325, the first of them citing 69 tests -- were dropped before any citation was resolved, and a four-digit `G1000` would have been dropped the same way once the table reached it. One reader, `tests/guidance_table.py`, now matches a row by its id at any length and takes the citations from everything after the id whatever the column shape; all 335 rows are read and every citation in them resolves. No guidance row's text changed. Separately, fifteen jobs in `release.yml`, `brew.yml`, `codeql.yml`, `scorecard.yml`, `risk-review.yml` and `db-image.yml` carried no `timeout-minutes`, so a hang there read as "still running" for GitHub's six hours instead of as a failure; each now has a budget sized off its slowest successful run of the last ten, and the timeout check walks every workflow file rather than `ci.yml` alone. No job's name, steps or required status changed.
- **One question about a rule's evidence had two half-answers, and seven rules still stated or excused an absence a refusal explains (G369).** The kinds a rule reads without judging them were declared twice -- `context=` on eight rules, asked only whether such an object was refused, and `_PARTNER_KINDS` on ten, asked only whether one was malformed -- and the newer guard ran only when the kind was absent from the whole input, so one readable object answered for a refused one beside it. On a bundle holding a readable PodDisruptionBudget and a refused `policy.k8s.io/v1` one whose `minAvailable: 3` on three replicas is what KN-C009 exists to catch, KN-C009 was reported checked-and-clean. And KN-C016 said "no ResourceQuota in this bundle" beside a refused ResourceQuota, KN-C008 "No PodDisruptionBudget selects this workload" beside a refused PDB that selects it, KN-C015 "no document in this bundle defines" the claim beside a refused claim of that name, KN-ST001 "neither defined in this bundle" beside a refused StorageClass of that name, KN-C007 reported a single replica a refused HorizontalPodAutoscaler would have excused, KN-S014 reported a pod for mounting a token a refused ServiceAccount opts it out of, and KN-S031 explained a claim as if the namespace were managed elsewhere. There is now one declaration, checked in one place against both predicates, and each rule declines with the refusal phrase and names the object -- per namespace or per named object, so a refusal in `prod` does not blind the rule in `staging`. KN-S031's HIGH finding still fires and is recorded as partly declined instead. A kind that genuinely is absent still fires its finding and is still reported absent, and a readable object of that kind is still read and the rule still clean.
- **`policy reach` answered DENIED from an AdminNetworkPolicy, BaselineAdminNetworkPolicy or ClusterNetworkPolicy in somebody else's API group, and `audit` could not refuse a `ClusterNetworkPolicy` at all (G371).** G365 fixed this for `NetworkPolicy` and named the gap. The three cluster-scoped tiers have their own collectors: one matched `kind` alone and never read `apiVersion`, the other accepted any apiVersion whose version part ended `/v1alpha2`, so a document of one of those kinds under `evil.example.com/v1alpha2` was evaluated as the Kubernetes kind of that name and reported as the policy blocking the traffic. `refusal` also knew no API group for `ClusterNetworkPolicy`, which meant nothing of that kind could be refused anywhere: `audit` over one under a foreign group exited 0 with an empty `notAudited` and no verdict, so an unrecognised shape read as an absent one, while the same mistake in an `AdminNetworkPolicy` was refused. Such a document is now named with the audit's own reason and the answer is `undetermined` in `audit`, `policy reach` and `check_network_policy` alike. A policy under the group kube-noob reads the kind under, and one with no `apiVersion` at all as an in-cluster list's items carry, is read and decides exactly as before.
- **A refused kind is not an absent kind (G368).** On a bundle holding one `projectcalico.org/v3 NetworkPolicy`, KN-N001 fired a MEDIUM finding reading "No NetworkPolicy for namespace prod in this bundle" -- about a bundle that holds one, which the same report names under `notAudited` -- and five rules recorded `evaluated without networking.k8s.io NetworkPolicy`, the record that reaches the control summary, the FedRAMP KSI page, OSCAL, `drift`, `gate` and the MCP tools as "the input held no such object". A rule that reasons from the absence of a `context=` kind now asks whether the input holds one nothing read, per namespace, and declines with the refusal phrase instead of stating the absence. A genuinely absent kind is still reported absent, and a readable NetworkPolicy still covers its namespace.
- **The CI gating condition in the documentation merged a gate that could not read its inputs (G367).** `gate.sh` reports `result` and `evidence` separately and always has; the documented condition used only `result`. A gate at `fail-on: never`, or one given no `--containerfile`, `--scanner-report` or `--sarif-report`, exits 0 -- so it reports `result: passed` with `evidence: incomplete`, and a workflow written to the old advice merged it with three families of check never run. The advice now requires `result == 'passed' && evidence == 'complete'` for a blocking gate, and says that gating on `result` alone is for a non-blocking rollout that watches `evidence`. No behaviour changes: the wrapper's outputs are unchanged and are now held by tests that run it.
- **`posture diff` reported a critical finding as **fixed** when its object merely stopped being read (G366).** The guard that keeps a lost read from reading as an improvement was a set of KINDS, so moving one Deployment to an apiVersion the rules refuse -- while another Deployment in the same input stayed readable -- left the kind out of `notReadKinds` and sent the refused object's findings into `fixed`: 15 of them on the fixture, KN-S001 among them, with `undetermined` empty and the report's own headline reading `15 fixed`. The object was named under `notAudited` in the same report. A finding now moves to `fixed` only when the object it was raised against was read in the new snapshot; otherwise it is carried under `findings.undetermined`, and the same object-level test decides whether an object is `removed`. A finding whose object is still read and no longer violating is reported as fixed exactly as before.
- **`policy reach` answered DENIED from a Calico NetworkPolicy it read as a Kubernetes one (G365).** `policy reach` and the MCP tool `check_network_policy` matched `kind: NetworkPolicy` without its API group, so a `projectcalico.org/v3 NetworkPolicy` -- a different kind with a different schema -- was evaluated as the built-in and reported as the policy blocking the traffic, while `audit` refused the same object. The reader now asks the audit's own refusal check: such a policy makes the answer `undetermined` and is named, and a workload under a refused `apiVersion` is no longer an endpoint. A NetworkPolicy under `networking.k8s.io` or `extensions`, or with no `apiVersion`, is evaluated as before.
- **The renderer conformance suite holds the mixture, and `docs/report-ir.md` records what the mixture shows (G364).** Eight fixtures put clean objects beside one object nothing read, in every position and for every reason an object goes unread; the webhook adapter is sent every object rather than the first. Nothing in the product's output changes with this entry. What it measured is written down instead: on such an input the verdict is correctly withheld, and the counts beside it -- `clean` per control, "N rules evaluated", KSI `clean`, a snapshot's evaluated rules, `posture diff`'s "fixed" -- are the same numbers the clean objects give alone. Those are not fixed yet; the document proposes the coverage ledger that fixes them once.
- **A container at a place the reader for its kind does not look was scored and passed (G360).** For a kind kube-noob has a reader for, the detector that reports a container no rule read returned nothing without looking, and `DeploymentConfig`, `InferenceService` and the KubeRay kinds have no bundled schema to notice. A `DeploymentConfig` with a privileged container under `template.Spec` scored 92.0 to 96.0, gated `passed` and verified `allow`; so did an `InferenceService` with a privileged `explainer.alibi` (79.0) and a `RayCluster` or `InferenceService` with a pod spec at an unlisted path (80.0). This was not a way to run a privileged container: a current API server prunes or rejects each of those fields. What was wrong was the score and the pass. Such an object is now listed under `notAudited` with the path of the field and the reason `holds a container where kube-noob does not read one in this kind`: `audit` prints no score and exits 1, `gate` is incomplete, `verify` answers `not-determined` (exit 5), the webhook warns, and `posture scan` lists it under `refused`. The findings on the part of the object that was read are unchanged, and a `notAudited` exception accepts the row as it does any other. A core kind with an unknown field holding a container (a Deployment with `template.Spec`) was already failing on KN-V007 and now also reports the container as not audited, so the gate reads `incomplete` where it read `failed`; the exit code is 1 either way. Still scored: a workload with no pod spec anywhere, such as a `DeploymentConfig` with no `template`.
- **OSCAL reported objectives `satisfied` and `red_team` answered `mitigated` beside an object nothing had read (G363).** Whenever one readable object sat beside an unaudited one, every rule ran clean on the readable one and both outputs took that for the input: a hardened Pod beside a privileged Tekton step gave 16 `satisfied/pass` objectives and two `mitigated` scenarios in a run the gate called incomplete. While a `notAudited` row is open, or a file was skipped in a way that forbids a verdict, no control is reported satisfied on clean rules alone and no scenario is `mitigated`; findings and `exposed` scenarios are reported as before, and an accepted exception restores the objectives.
- **A container past the 200th item of a list was never looked at (G362).** In a kind with no reader the detector read the first 200 entries of each list, so an Argo `Workflow` with a privileged container in its 201st template scored 100.0. It reads every entry now. The same detector no longer raises `TypeError` on a mapping that has an integer key beside a string key.
- A weekly release-ready check says whether there is anything to release and whether every check on main is green, because the website is built from the latest release and the cadence had no check on it (G361).
- **A deterministic verdict nobody can re-derive is a claim, not evidence (G310).** kube-noob's product claim is a verdict that is the same for the same input, and until now the only way to believe it was to trust whoever ran it. `audit --receipt PATH` and `gate --receipt PATH` write one self-describing JSON document binding the schema, the kube-noob that wrote it, every input by SHA-256 (file by file, with the path as given and the path it resolved to), the identity and the **meaning** of every rule in the rule set, the settings that changed the verdict, the scope actually read and what was not read, and the verdict itself -- counts, score, the reason there is no verdict (`verdict.undetermined`), exit code, and every finding by `Finding.fingerprint()`. `kube-noob receipt verify PATH` re-runs those inputs and answers identical (exit 0), differs and names the fields (exit 1), or **cannot be checked** (exit 5).

  Exit 5 is the answer worth building. A verifier that cannot get an input and reports a pass is worse than no verifier, so a missing input, an input whose digest moved, a receipt from another kube-noob, a rule set that no longer means the same thing, and a run that cannot be replayed from the files the receipt binds are each "cannot be checked" with the thing it could not get named. A changed input digest is never "differs": a different input is a different question, and reporting it as a changed verdict would invite a reader to take a fresh audit for a reproduction.

  - **Rule meaning, not just rule id.** A rule id is stable on purpose -- a baseline, an exception list and a SARIF alert history all key on it -- so a receipt cannot rest on it: "KN-S010 clean" is worthless if KN-S010's default severity, subject or wording changed between the two runs. The receipt records a meaning version per rule, derived from `Rule.as_dict()` (the rule's own declared title, stage, category, default severity, description, remediation, citations, RHACS policies and NIST controls) and never hand-maintained, plus one digest over all of them. `receipt verify` checks the tool version and that digest BEFORE it re-runs anything, because a receipt from another build cannot be reproduced here whatever the files say, and calling that "differs" would read as a regression in the code.
  - **Determinism is the product, so the clock is not in the payload.** `payload` is byte-identical for identical inputs; `envelope`, outside the hashed payload, holds the time it was taken and how long it took. A test writes two receipts minutes apart over the same files and asserts the payloads are byte-identical and the envelopes are not. The envelope records **no hostname and no runner identity**, with the fields present and null and the reason in their place: an unsigned document cannot attest to who produced it, so a self-asserted host in it would be a claim the document itself says it cannot support -- and a receipt is written to be forwarded.
  - **Integrity, not authenticity, said in the document's own text.** SHA-256 only. No signature, no key, no key management, and `cryptography` is still not a dependency -- no new dependency at all. `integrity.statement` says that the receipt proves the same inputs give the same verdict and proves nothing about who produced it, and a test holds that sentence. A signer is an adapter that would wrap this document and sign the payload digest; the seam is left clean and nothing is built towards a key.
  - **A file added since is caught, not reproduced.** Per-input digests cannot see a file ADDED to a directory after the receipt was written: the receipt names what it read, the replay reads those files, both agree, and `audit -f dir/` today would answer differently. The receipt carries one digest over the whole input set and the replay re-expands the `-f` argument the way the command does, so that is "cannot be checked" with the reason, which is a skipped input reading as complete in its own right.
  - **What a receipt does not claim.** A gate run that also read a Containerfile, a scanner report, a SARIF report, a VEX document, a KEV catalogue or a rendered Helm chart records `replay.supported: false` with the reason: those verdicts rest on a build context, on `helm`, or on the local advisory data in the data directory, none of which is a file the receipt binds. Standard input is bound by hash and is "cannot be checked" too -- its bytes are not a file to read again. The score and the reason there is no verdict are **not** the receipt's own judgement: `Report.undetermined()` (G272) is the one predicate, it reaches the receipt already serialised as `summary.verdict: undetermined` with `summary.verdictReason` (G281), and the receipt records it as `verdict.undetermined`. The exit code follows from it by the published rule -- an undetermined report is 1 whatever `--fail-on` says, because 1 means a verdict was reached and it is not a pass while 5 means none was reached at all (AGENTS.md, "1 and 5 are not two answers to the same question") -- and `receipt.audit_exit_code` is the single place the CLI, the receipt and the MCP verifier all read it from, as `receipt.gate_exit_code` is for the gate (G359). The three records behind an undetermined report travel in the receipt's scope (`declinedRules`, `notEvaluatedRules`, `notAudited`), and a gate receipt also records `gate.verdict_word`, which is `incomplete` and never `passed` there.
  - `Finding.fingerprint()` is now `kube_noob.audit.model.fingerprint_for(rule_id, resource, locator)` with the method calling it, so the receipt fingerprints the gate's finding dicts -- which carry CVE and SAST results beside audit rules -- from the one definition instead of a second copy of the key. The identity itself is unchanged.
  - The MCP server gains one tool, `verify_receipt` (57 tools), offered under the `review` and `compliance` tool profiles. It takes the receipt and the manifests as text, because the server reads no path on the caller's machine; that bounds what it can check and the answer says so. Its input model is the only one on the server that does not strip white space: a receipt binds bytes, and trimming a trailing newline before hashing would turn every honest check into "the input changed".
- **A receipt read the verdict from a key the report no longer writes, so it would have re-opened the false pass G272 closed (G359).** The receipt's rule is that it records the verdict it was given and never re-judges it, and it kept that rule against a report shape that moved under it. `receipt.audit_exit_code` -- the one place `audit` takes its exit code from -- read `summary.scoreWithheld`; G281 retired that name for `summary.verdict: undetermined` with `summary.verdictReason`, the key was then simply absent, and an absent key read as "nothing withheld". Merged as written, an undetermined audit with nothing at `--fail-on` exited **0**, with or without `--receipt`, and its receipt recorded exit 0 and a null score with no reason. It now reads the two keys the report writes; a report that says `undetermined` and gives no reason is still exit 1. The gate had the same drift in three places. G325 gave `gate` a second way to exit 5 (a file the walk declined to read as a manifest) in a branch that ran after the receipt was written, so that run left a receipt saying 1. `receipt verify` recomputed the gate's exit code with two lines of its own that knew one of the two reasons, and did not pass `--skip-unreadable` on to the replay, so a faithful receipt of a waived run came back DIFFERS. And the receipt recorded the audit's `undetermined` alone as the reason, so a gate incomplete for a file (G340) said `incomplete` with no reason at all. One function, `receipt.gate_exit_code`, is now what the command returns, the receipt records and the replay recomputes, read off `open_unread`, the new `blocked_manifests` and `passed`; the reason is `model.incomplete_reason`, the reader every gate renderer already uses. The receipt's field is renamed `verdict.scoreWithheld` -> `verdict.undetermined`, before any release carried it: bringing back under a new document the name G281 removed as a second way of saying one thing would have been the same defect again. A gate receipt also wrote `assumptions: []` whatever the gate had assumed and no count of the findings an exception removed; both are read off the report now. The receipt is a view of the verdict, so `tests/test_renderer_conformance.py` holds both documents to its two predicates (`receipt.audit`, `receipt.gate`: twenty adapters), and against the code as it was four cells of that matrix fail. `verify_receipt` is exempted there with what it still owes stated. Two sentences in `docs/use-cases.md` and `docs/architecture.md` still described `summary.scoreWithheld` and are corrected.

- site-sync fails when the website's own last deploy failed, not only when the published site is behind a release: twelve consecutive deploy failures were invisible because nothing had moved (G358).
- `brew install kube-noob` serves the version this repository is, and the release workflow stops pushing the formula at a protected branch and reporting success over a branch nobody merged (G357).
## 0.10.0 - 2026-11-23

- A rerun of the release workflow after a partial PyPI upload is a no-op instead of a failure that strands the tag with no release page and no krew archive (G345).
- kube-noob.com is published as soon as a release exists instead of after the 2-hour video render, and asked again once the videos are attached (G356).
- The Agent Skill's install hint is generated from `plugin/kube-noob/uv.lock` instead of copied by hand, so a dependency bump can no longer leave a stale version behind two slow test legs (G349).
- **Commands that read a directory dropped the files they could not read (G350).** `posture scan`, `posture reach`, `posture snapshot`, `policy reach`, `vuln threat` and `protocol` read `-f DIR` through a helper that kept the readable files and discarded the list of the rest, so `posture scan -f k8s/ --fail-above 30 --require-complete` exited 0 beside a file YAML could not parse. They now exit 5 naming each file, as the same file named on its own always was refused.
- **`audit -f DIR` scored 100.0 over a directory holding a manifest it never opened (G351).** The audit's walk reads `.yaml` and `.yml`; a privileged Pod in `pod.json` beside a clean `ok.yaml` exited 0 where `gate` exited 5 on the same directory. The gate's decision about an unopened file is now one function both walks ask. The file is an `unreadable` row: exit 5, or `--skip-unreadable` to audit the rest with it still named. A JSON file that is not a manifest stays silent.
- **The gate passed a directory holding a JSON manifest YAML cannot parse (G352).** JSON indented with tabs, or written as a stream of objects, is valid for `kubectl apply -f` and is not YAML, and the gate asked only the YAML parser whether an unopened file was a manifest. Such a `pod.json` now makes the gate incomplete, exit 5, like any other manifest the walk did not open.
- **`posture scan --require-complete` did nothing without `--fail-above` (G353).** It exited 0 on an object the scan itself listed under `refused`. It now exits 5 on anything under `notRead`, with or without a score threshold.
- **`verify -f DIR` allowed a manifest under a chart's `templates/` that kubectl would send (G354).** It took the gate's "a Helm template" for a plain manifest and listed the file under `files` as checked. A file there that is a manifest as it stands is now audited; a template that is not yet YAML is still skipped. `gate` is unchanged.
- **Three more container shapes were read by no rule and reported clean (G355).** An Argo `templates[].script`, a Tekton `stepTemplate` and a KubeVirt `containerDisk` are now reported as not audited, which withholds the verdict, as G333 did for `steps`, `sidecars` and `container`. An operator CR that declares only `spec.image` is still not detected.
- **`scripts/check.sh` run from a git worktree tested the main checkout instead (G346).** The editable install records one checkout, every worktree shares it, and check.sh set no import root: it collected the worktree's tests and ran them against the other tree's modules. On a branch whose fix was correct that read `14 failed, 8567 passed`, 13 of them the branch's own new tests failing as they fail without the fix -- a gate failing while the code is right, which is G264 in a mirror and costs the same trust. check.sh now resolves its own root (through symlinks, from any directory), exports an absolute `PYTHONPATH`, prints which tree it is testing, and refuses to run any gate when `kube_noob` imports from anywhere else, naming both paths. `scripts/check.sh --where` prints that and stops. Steps that drive a built artifact (the wheel's venv, the air-gap checks, the plugin's locked environment) run without the import root, since with it they would have tested `src/` and called it the wheel. Also: check.sh ran `mypy src` where CI runs bare `mypy`; it now runs CI's command, and a test holds the two together.
- **A row or a changelog bullet that a union merge wrote twice is now named (G347).** `merge=union` cannot conflict, so it cannot report that both sides carried the same line. `tests/test_guidance.py` refused a duplicate id only for rows in the three-column shape -- six rows are in two columns, and a repeat of one of them passed -- and said `duplicate guidance ids` without naming one; nothing checked `CHANGELOG.md`. `tests/test_append_only_duplicates.py` names every `G<n>` with more than one row and every bullet in the unreleased section that appears twice.
- **Every job in `ci.yml` has a `timeout-minutes` (G348).** Only `videos` had one; `test` and ten others ran to GitHub's six-hour default, with one `ci` workflow running at a time. `test` gets 90 minutes against a slowest green leg of 59.1 over the last 30 runs; jobs without a cluster get 10, jobs with one get 20. The reasoning is in the workflow, and a test fails on a job without a budget or a `test` budget within a quarter of, or more than twice, the slowest green run.
- **`kube-noob fix` rewrote somebody else's custom resource into a broken built-in (G344).** `_fix_api_version` rewrote any `apiVersion` whose `kind` it recognised, so a kind this tool models under a group it does not serve was read as a typo in a built-in. A Calico `projectcalico.org/v3 NetworkPolicy`, whose spec is a `selector` expression and an `ingress` of actions, came back as `networking.k8s.io/v1`; Knative's `serving.knative.dev/v1 Service` became core `v1`; Volcano's `Job` became `batch/v1`; and the Kubernetes documentation's own `stable.example.com/v1 CronJob` example became `batch/v1`. Each was a valid manifest turned into a broken one, and through `protocol` -- where `apply_fixes` is the default -- the broken core Service came back carrying a new HIGH finding of its own, the tool manufacturing the problem it then reports. The audit had this right all along: `refusal` says the apiVersion names a group it does not know that kind under, and withholds the verdict. So the reading half and the writing half of one binary disagreed about the same object, and the half with no guard was the one that edits files. The rewrite now asks that same `refusal` first and, when it answers, writes a `manual` line naming the reason and both readings -- the served apiVersion if this is a typo, nothing to change if it is a custom resource of that name -- rather than picking one. The guard is narrowed to a group no rule in this tool reads any kind under, read off the same table the audit uses, so a typo in the group of a real kind is still corrected: `apps.openshift.io/v1 Route` becomes `route.openshift.io/v1` as before, because `apps.openshift.io` is a group kube-noob serves and the spec survives the rewrite. A wrong version inside a served group (`apps/v3 Deployment`, `networking.k8s.io/v1beta9 NetworkPolicy`, `extensions/v1beta1 Ingress`) is unchanged too.

- **One conformance suite for every renderer of the audit report, instead of an eighth one-renderer fix (G338).** Seven renderers of the same report were each found, separately, to drop the half of the answer that says what was not evaluated -- the two SARIF builders, GitLab code quality, OSCAL, the admission webhook, the CLI's `verify` and three MCP tools -- and each fix taught one renderer one lesson, so the next renderer started from zero. `tests/test_renderer_conformance.py` reads the renderers out of the source with `ast` (the public functions of `gate`, `oscal`, `admission` and `report_html`, and every MCP tool whose input carries `manifests`) and holds each to one assertion over one fixture set: on a report whose verdict is withheld, the output says so AND its real consumer cannot read it as clean. Both halves, because two of the seven defects ended with the gap stated in prose a consumer does not parse beside a field it does. The predicates are written the way each consumer reads: an empty or findings-only `runs[].results` for SARIF, `[]` for GitLab, a `satisfied/pass` objective for OSCAL, `allowed: true` with no warning for the webhook, a clean masthead with no limits section for the Markdown and text views. A rule with no subject in the input is outside both predicates, so a renderer does not report a gap on every run. A renderer with no adapter and no stated exemption fails the suite, which is what makes renderer eight correct by construction. Putting them side by side found four defects nobody had tripped over, each recorded as a strict xfail so it fails the day it is fixed: `red_team` answers `RT-NODE-CRASH: mitigated` with empty evidence for an object no rule read, while `RT-PRIVESC` in the same answer answers `undecided`; the gate's `incomplete` predicate counts a file the walk declined to read and not a file it could not read, so `gate.markdown` writes "## kube-noob gate passed" for a run with an unreadable file in it; OSCAL reports objectives `satisfied` on that same run; and the HTML page and the OSCAL remark lose the file's name, both reading `path` from rows a gate report keys on `file`. No renderer is at fault for the Tekton `Task` with a privileged `docker:24-dind` step -- the gate reports that input as a pass, the detector is a separate change, and the fixture is checked against the report rather than declared, so the day that lands every renderer is held to it.
- **The gate reported `passed` for a run in which a file could not be read (G340).** `gate -f DIR` exits 5 for a file YAML cannot parse, and the report the same run wrote said `passed: true`, `incomplete: false`: the Markdown summary read "gate passed" without naming the file and nothing was annotated on the pull request. `incomplete` counted the files the directory walk declined to open (G325) and never the ones it could not read. It does now, decided once in `gate.run`, so the headline, the HTML masthead, the annotations and the SARIF invocation's `properties.incomplete` all follow. `--skip-unreadable` still decides on the files that were read and still exits 0 or 1; each row it accepted carries `acceptedBy`, and the summary and the annotations now name the file under the flag too, where before they did not mention it.
- **The HTML report and the OSCAL document lost the name of a file that was not read (G341).** Both read `path` from rows a gate report keys on `file`, so the page said "File not read." beside an empty name and the assessment-results remark said "could not be read and were skipped: ?.". All four renderers of those rows now read them through one function.
- **`red_team` answered `mitigated` on empty evidence for an object the audit had refused (G342).** A privileged Deployment under `apps.k8s.io/v1` came back `RT-NODE-CRASH: mitigated` and `RT-ZONE-OUTAGE: mitigated` with `evidence: []`, and three scenarios that are `exposed` for the same object under `apps/v1` were missing from the answer. Every scenario that rests on an object nothing read is now `undecided` and names the object; a rule whose subject is simply absent from the input still does not withhold `mitigated`. Reached through the `red_team` MCP tool and `kube-noob redteam`.
- **OSCAL reported objectives `satisfied` on a run with a file that was never read (G343).** G335's exclusion covered a rule that reached no verdict and not a file no rule ever met. A control evidenced only by clean rules is now excluded while a file is unread and nobody accepted that; findings are reported as before. `audit --skip-unreadable` marks the rows it accepted with `acceptedBy`.

- **OSCAL reported control objectives `satisfied` on partial evidence (G335).** On a report the gate itself called undetermined, three objectives read `satisfied/pass` -- CM-6 on 6 clean rules with 27 that reached no verdict. The gap was stated in the finding's `description`, which a GRC tool does not parse while it reads `status.state`. A control whose evidence was not gathered is now excluded rather than reported: `not-satisfied` would assert the objective is unmet, which partial evidence does not say either, and this document already excluded controls no rule ran over at all. A rule that did not run because its subject is absent from the input ("no Secret in the input") is scope rather than a gap, so `satisfied` stays reachable -- a clean input reports 17 satisfied objectives where counting absent subjects as gaps left 1 of 23. A rule whose reason is not recorded counts as a gap. A control with a finding, a withheld rule or an accepted exception is never excluded. Per-control coverage counts are now emitted as OSCAL `props` as well, so what stands behind an objective is machine-readable. Measured on a Deployment-only directory: 11 of 31 controls excluded and 6 satisfied, where before this change it was 10 and 7 -- exactly one control moves, CM-2, which read satisfied on 1 clean rule with 1 that reached no verdict.
- **`gate -f` on a directory passed it while never opening some of its manifests (G332).** The walk kept `.yaml` and `.yml` and did not enter dot-directories, and a file outside that was recorded nowhere -- not in `files`, not in `skipped`, not in `unreadable`. A directory holding `pod.json` (privileged, `hostPID`) and `.hidden/pod.yaml` (privileged, `hostNetwork`) answered exit 0, `passed: true`, `skipped: []`, while `audit -f` on the same directory reported eleven findings. `skipped: []` was a false statement, not a thin one. The walk now records any file it declined to open that demonstrably holds a manifest -- it is opened and looked at for a document carrying both `apiVersion` and `kind`, because deciding from the extension would record `.github/workflows/ci.yml` and hold every real gate run incomplete -- and that forbids the verdict: the gate reads "incomplete", exit 5, and names each file with the rule that excluded it and what to pass instead. A file that could not hold a manifest, such as a README or a lockfile, is still passed over silently. A candidate is compared against the files actually opened by `(st_dev, st_ino)` rather than by name, because a ConfigMap volume mount exposes each key twice -- as a symlink and as the real file under `..data/` -- and reporting the second took the Tekton Task from `passed` to `evidence-incomplete`. Which extensions the walk should read remains open and is a product decision; this change is the part that holds under every answer to it.

- **The admission webhook admitted what it could not evaluate, and said nothing (G337).** Admitting is the right policy -- a fail-closed webhook that denies what it cannot read freezes the cluster, including the deploy that would fix it -- but the response carried no warning, so at the one point where a verdict gates a real action, a privileged container in a kind no rule reads went in clean and the cluster admin saw a blank response. `_findings` iterated `report.findings` and nothing else. It now also reads `report.undetermined()` and appends one `warnings` entry naming what was withheld: non-blocking, already the channel used here for cross-object rules that could not be evaluated, and already printed by `kubectl`. It is said even when there are findings, because "this object has problems" and "part of it was never read" are independent. A clean object still gets nothing.
- **Containers in a field not called `containers` were never looked at (G333).** `unread_pod_specs` finds the shape of a pod spec in a kind no reader knows and reports the object as not audited, which withholds the verdict rather than inventing a finding. Its detector required a `containers` list, so three shapes that genuinely run containers read as clean: Tekton's `spec.steps[]` and `spec.sidecars[]`, Argo's `spec.templates[].container` (one mapping rather than a list), and any pod spec carrying only `initContainers`. A privileged `docker:24-dind` step in a Tekton `Task` scored 100.0, exited 0, gated `passed` and verified `allow`. The discriminator has not moved -- a mapping is container-shaped only if it declares a string `image` -- so widening which key may hold one does not widen what gets accused: a CRD that declares replicas and endpoints, and a Kyverno policy that names `Pod` as a match target, are still not accused of hiding pods. A kind the registries do read is unaffected.
- **`kube-noob protocol` and the `run_protocol` tool said `ready` for a workload the audit had not read (G339).** The status came from an absence of HIGH findings alone, so a privileged container that is `blocked` in a `Deployment` was `ready` in an Argo `Rollout` or any other kind no rule reads -- exit 0, `remainingBlockers: []`, and `kubectl apply -f manifest.yaml` printed under it -- while the audit summary inside the same result said `undetermined`. This is the tool the server tells a model to use first for a review. The status now follows the audit's own predicate: `undetermined`, with `statusReason` naming what was not read, and exit 5 from the command. `blocked` is unchanged and carries the reason as well when both hold. Scenarios the red team could not decide are listed under `undecidedScenarios` rather than only inside `steps`. A status the command's exit table does not know now exits 4 instead of 0. A workload the audit read in full is still `ready`, exit 0.
- **A product doc edit had broken the website's build, and only the website could tell (G336).** The site lifts the `## Status` section of `docs/roadmap.md` into `/insights/` verbatim, and refuses three plugin-index strings on every page it writes, because that pull request is not open and the command does not work. A row naming the command was moved into `## Status` here, so the site's own suite failed -- found a week later in a session sourced at the other repository. The row now says what is waiting without naming the command, and a test here holds those strings out of that section using the site's own extraction expression, so the check sits where the content is authored rather than where it is published. Verified by running the site's full suite against a patched product checkout: 34 passed, where it had been 1 failed, 33 passed.
- **GitLab's Code Quality report was empty for an undetermined gate (G334).** An empty list is how that widget spells "no issues", so a gate that reached no verdict told the reviewer the change was clean. G328 fixed this for `audit --format sarif` and G331 for `sarif_of_gate`; `codequality` is the third renderer of the same report. It now carries the gate's undetermined line, one issue naming every rule that reached no verdict, and one per file not read or not audited. All at `severity: info` and never a blocker: the exit code is what stops a pipeline, and a coverage gap raised as a defect gets the whole report dismissed as noise. A Helm template or a file that is simply not a manifest is still not raised -- `forbidsVerdict` is the one marker, and reading it wrong would put an issue on every chart in the repository.
- **Three MCP tools answered as though they had read an object the audit refuses (G330).** A privileged `Deployment` under `apps.k8s.io/v1` is an apiVersion the API server would never serve and the audit refuses outright. `posture_scan` ranked it as a real `apps/v1` Deployment anyway and reported `workloads: 1`, no attack paths and an empty `notRead`, so a model answering from that result told the user the workload was clean; the scan knew two families of wrong apiVersion -- routing kinds under another group, RBAC kinds under a legacy one -- and a workload kind fell past both. `threat_model` is built on the same inventory and said the same by saying nothing. `Inventory.add` now asks the audit's own `refusal` before ranking any kind it models, so there is one detector rather than a third local idea of what a wrong group looks like, and the refusal is recorded under the gated `refused` cause. An object with no apiVersion at all is still ranked, deliberately: the in-cluster backend's list items carry none. Separately, `fedramp_ksi` set `verdict: undetermined` after the indicator crosswalk, which in insertion order put it at byte 54,945 of 55,269 -- an MCP client that truncates a long tool result dropped exactly the word withholding the page's claim, and the model read a full KSI page with no caveat. The verdict is now first, so a 1 KiB prefix still carries it.
- **The SARIF the CI Action uploads did not say what the run had not evaluated (G331).** G328 fixed that for `audit --format sarif` and left `sarif_of_gate` alone -- and `sarif_of_gate` is the renderer behind `gate --sarif`, which is the file `scripts/ci/gate.sh` hands to GitHub code scanning. So the uploaded artifact carried fourteen findings and nothing else for a report whose own `controlSummary` said fifty-two rules reached no verdict, and for an input made only of kinds no rule reads it carried zero results, which is how SARIF spells "nothing found". It now builds the same coverage record, with the two keys that differ from the audit's report normalised (`unreadable` rows carry `file` here and `path` there; the input uri comes from `files`, because a gate finding has no `file`). A file the walk declined to read as a manifest is the same absence and now gets the same result instead of being the one file-level gap with no alert. G272's `kube-noob/undetermined` result is unchanged -- the two answer different questions, and both stay.
- **`verify` answered `allow` for manifests the gate called incomplete, and two more readers of the gate's report did the same (G329).** `kube-noob verify -f` on a privileged Deployment written under `apps.k8s.io/v1` printed `allow` and exited 0, directly above the audit's own sentence that the object "was not audited, so this verdict is undetermined"; `gate -f` on the same file said `incomplete` and exited 1. The same held for a `kind` in the wrong case, for a `ClusterRoleBinding` to `cluster-admin` under a group the rules refuse, and for a control-plane rule that declined -- every reason the audit learned to call undetermined after `verify` was written, because `verify` kept its own list of them instead of reading the gate's. It matters most where nobody is watching: `verify` is the check a coding agent passes before `kubectl apply`, and the MCP tool handed a model `"verdict": "allow"`. It is `not-determined` now (exit 5; a deny stays a deny). Two neighbours had the same shape. `insight` returned `ran: audit` and no findings for that object, with no word that the audit had reached no verdict; it now says so under `skipped`. The CI wrapper behind the GitHub Action, the Tekton Task and the GitLab template wrote `evidence=complete` for an undetermined gate whenever a Containerfile, a scanner report and a SARIF report were all supplied, because it read `notRun` and never the report's own `incomplete`; `evidence` is `incomplete` there now and `because` starts with the audit's reason.

- **The audit's SARIF said what it had not evaluated only where no consumer reads it (G328).** `audit --format sarif` on one privileged Deployment emitted twelve results, every one a finding, and put all thirty-six statements about what it had not evaluated -- fifty-five rules that reached no verdict, by reason -- into `invocations[0].toolExecutionNotifications`. GitHub code scanning raises alerts from `runs[].results`; DefectDojo and the scanner operators import findings from `runs[].results`. So the file arrived as twelve findings and nothing else, and the undetermined half of the answer was destroyed at the first hop. The unevaluated rules are now one `kind: review` result naming every reason and every rule id, and each file that could not be read is one result anchored to that file; the notifications stay, so a reader of the invocation loses nothing. One result rather than thirty-three because thirty-three near-identical alerts are what gets a rule muted, and a muted rule is a worse outcome than the notification this replaced. Both new rules say how to close the gap and say that it is not a pass. The remedy already existed in the same file for the gate (G272) and for objects no rule read; the unevaluated rules were the neighbour nobody carried it to.
- **`kube-noob mcp --tools incident|review|compliance|learn` offers one job's tools instead of all fifty-six (G327).** Fifty-six tools is more than most MCP clients list usefully and more than a model picks well between: the tools for the job in hand compete with fifty that do not. A profile offers fifteen to twenty-three. What it must never do is make a withheld tool look like a tool kube-noob does not have -- a model that cannot see `kubenoob_fedramp_ksi` and is not told why answers the compliance question from its own knowledge, and the user reads an unaudited answer in a session that looked audited. So the server's instructions name every tool the profile withheld, with the flag that offers it, and say not to answer from knowledge and not to claim kube-noob cannot do it. A test holds that every tool the hand-written instructions recommend by name is either registered or listed as withheld, never recommended and silently missing. An unknown profile name exits 2 instead of quietly offering all or nothing, and a profile changes only which tools are listed -- never what one answers, so two servers started differently give the same call the same bytes.

- **A ruff release could turn every open pull request red with no change to this repository.** `pyproject.toml` asked for `ruff>=0.8` in both the `dev` extra and the lint tooling, so the `lint` job installed whatever was newest at the moment it ran. A ruff release that adds a lint rule then fails a tree that passed an hour earlier, on every branch at once, and the failure names a style rule rather than the change under review -- which is the most expensive kind of red build, because nothing in the diff explains it. It also meant a contributor and CI were running different linters: `ruff check` passed locally on 0.16.9 and failed in CI on 0.17.6 with `PLC0207` and an import-order rule that 0.16.9 does not carry. Pinned to `ruff==0.17.6`, the version CI was already resolving to, so the linter changes when someone decides it changes. `mypy>=1.13` and `pytest>=8.3` have the same shape and are not touched here: this is the one that has actually gone off.

- **Merging G272 into G281: one verdict predicate, one record of what was not evaluated, and five rules that
  now declare their subjects.** Both branches had independently invented `Report.undetermined()` and
  `not_audited`, and the merge kept G272's predicate as the only one: a rule that declined on an object withholds
  the score, not just an object the reader refused. Where the two genuinely disagreed, the side that refuses to
  call something clean won -- so a decline now withholds the verdict, and `KN-V002` (not `KN-V001`) owns a
  non-string `apiVersion`, because one field judged by two rules was two verdicts for one field. A platform or
  version guard, a partial bundle and an unconfigured policy are NOT unread objects: they are named in
  `notEvaluated` with their reason and keep the score, which is what G272 means by a quiet decline. Three
  integration defects that neither branch could see alone are fixed with it: a rule whose kind is simply absent
  declined with no reason at all and so was in NEITHER `evaluatedRules` nor `notEvaluated`, leaving
  `controlSummary`, the KSI page, the OSCAL document and the gate each with a rule they could not account for;
  `partlyEvaluatedRules` was inferred from a rule having findings and not having run, which G281 makes impossible
  by recording such a rule as having run, so that list would have been empty for every input on both the control
  summary and the KSI page, and it is now read from the audit's own record; and an exception that accepted an
  object no longer leaves the two control-plane rules that declined *because of that same object* holding the
  verdict open. `KN-S037`..`KN-S041` declare their subjects like every other rule, and `APIService` and `OAuth`
  are in `SUBJECT_GROUPS` so they can. `notEvaluated` keeps the rule's own words rather than a count of them, the
  `notAudited` row keeps the `apiGroup` and `line` an exception matches on and the SARIF locates by, and
  `verdictReason` is the one name for the withheld-verdict text (`alert_report` already used it; `scoreWithheld`
  said it a second way). No exit code changes. Those five rules move to `kube_noob/audit/cprules.py`, unchanged,
  because the merged `rules.py` put the generated plugin copy 30 KiB over the directory's 256 KiB per-file limit;
  the walk that checks every rule declares the kinds it reads now covers both modules.

- **A rule about a kind that was not in the input counted as evaluated and clean (G281).** The coverage record
  -- `controlSummary` in `audit`, `audit_manifests` and the gate, `coverage` in a posture snapshot, the KSI
  crosswalk's columns -- recorded a rule as evaluated when its check ran, whatever it ran over. `kube-noob audit
  -f examples/kube-noob-exceptions.yaml` therefore recorded 87 of 93 rules as evaluated on a file holding one
  ExceptionList (the other six had declined on the partial bundle): no Pod was "no privileged container", no Role
  was "no wildcard grant", no Service was "no NodePort", and the OSCAL document built from a Deployment-only
  directory reported 15 controls `satisfied` and excluded none. Five rules gated on the platform did the same: an
  OpenShift-only rule read as checked-and-clean on every Kubernetes bundle. This is the absence-read-as-pass the
  project exists to refuse, in the record that is supposed to be the refusal.

  Every rule now declares what it is about (`subjects=` on `@rule`: a kind, alternatives such as `Role` or
  `ClusterRole`, the pod-spec kinds, or every object for the per-document validations), and a rule whose subject
  is not in the input does not run: it is `notEvaluated` with the reason `no Service in the input`, whatever
  else it could have read. A kind counts only in the API group the rules know it in, so an ACM or Knative
  `Subscription`, a Knative `Service` or somebody else's `MachineConfigPool` is not the subject
  (`no operators.coreos.com Subscription in the input`), and `by_kind` and `workloads` apply the same rule. A
  rule that needs two subjects (a Service and a pod spec; a NetworkPolicy and a pod spec; a PodDisruptionBudget
  and a replicated workload) needs both; a rule that reads a kind beside its subject names it when absent under
  `rulesEvaluatedWithout` (`KN-S014 without ServiceAccount`), and KN-N001 still fires on a whole namespace whose
  workloads no NetworkPolicy selects. Every rule that declines carries its own reason (`part of a namespace was
  passed, so the namespace's NetworkPolicies were not passed`; `does not apply on kubernetes: ...`), and a rule
  that declined on one object and reported on another is evaluated, with the decline kept as a note rather than
  listed as both fired and not evaluated. Subject labels are sorted, so the record is the same bytes under any
  `PYTHONHASHSEED`.

  The reasons are in every embedding: `controlSummary.rulesNotEvaluated` and per-control `notEvaluatedRules` in
  the audit (JSON, YAML, and grouped by reason in the text view, with the count the JSON has), the MCP
  `audit_manifests` and `fedramp_ksi` results, `audit --format sarif` (one `toolExecutionNotification` per
  reason, beside the assumptions G269 put there), the gate's JSON, Markdown summary and HTML page (one coverage
  line: `45 rules evaluated, 48 not evaluated: no Service in the input (6); ...`), the OSCAL selection remarks,
  a posture snapshot's `coverage.notEvaluated` (with the resource named when the cluster refused it), the
  posture report's `controlStanding` in JSON, Markdown and HTML, and the KSI page, which labelled every such
  rule "Declined to decide" and now says "Not evaluated" with the reasons. An OSCAL deliverable now lists under
  `exclude-controls` every control whose rules only read kinds the input lacks -- 10 of 31 on a directory holding
  one Deployment -- and reports fewer controls `satisfied` (7, where 0.9.2 reported 16). A snapshot from 0.9.2
  carries no reasons and keeps its older shape; a diff between one and a new snapshot reports nothing new, fixed
  or regressed. The exit code is unchanged for an absent kind: it is not a finding and not unreadable evidence.

  A third review found the group match drawn too tight, in three ways, each a kind of absence-read-as-pass in
  the other direction (a real object refused, so the rules about it did not run). An object with NO `apiVersion`
  was refused as "a kind of another group": the in-cluster backend's list items carry none, so a live posture
  snapshot or scheduled drift job evaluated 3 rules on a cluster where 0.9.2 fired 19 (KN-S001, S015, N007
  among them). No group is an unknown, not a contradiction, as `podspec.refused_group` already held; and
  every live collector -- the posture snapshot's, the attack-path scan's and the operator inventory's, through
  one helper -- now records the `apiVersion` the object was listed under, so the stored object says which API
  it came from, as kubectl's output does, and KN-V001/V002 no longer report a live object as missing it. (The
  one visible consequence, for users of the in-cluster backend only: a folder of posture snapshots taken before
  this release has no `apiVersion` on its objects, so the first `posture diff` after upgrading reports that one
  field changed on each of them, and those two rules fixed; nothing else, and the scan and the inventory keep
  no history to diff.) Kubernetes' own retired groups -- `extensions/v1beta1` Deployment, DaemonSet,
  ReplicaSet, Ingress and NetworkPolicy, `apps/v1beta1`, `apps/v1beta2` -- were refused the same way:
  `audit -f <legacy dir> --version 1.15 --fail-on high` exited 0 where 0.9.2 exited 1, `tests/fixtures/legacy-bundle.yaml`
  lost KN-C001/C002/C009/C010/C014/V010 and gained a false KN-V011 ("selects no pod template"), because the
  Deployment was dropped while the Service beside it was read. `SUBJECT_GROUPS` now holds every group a kind has
  ever been served under, derived from the removed-API history the version rules read (`REMOVED_APIS`), never
  hand-listed; reasons still name the group the kind is served in today. OpenShift 3.x's ungrouped `v1` is
  OpenShift's own history the same way: `oc get -o yaml` on 3.x wrote `apiVersion: v1` for DeploymentConfig,
  Route, BuildConfig, Build, ImageStream, ImageStreamTag, Template, Project, SecurityContextConstraints,
  ClusterResourceQuota and the authorization kinds, so those are read as the kinds they are (KN-V002 still
  says the API is gone), from `LEGACY_OPENSHIFT_V1`, kind to the group it moved to, cited to openshift/api
  release-3.11 `<group>/v1/legacy.go`; `v1` is accepted for exactly those kinds, so a core `v1 Deployment` is
  still not a Deployment. The neighbour of that shape -- a
  `Deployment` in `example.com/v1` beside a real one and a Service -- is refused rightly and now SAID: the
  report's assumptions name the object as not audited, and KN-V011 and KN-N012 decline for that namespace
  instead of concluding "selects nothing" from pods they did not read. Four declarations were wider or narrower
  than their rule: KN-V010 judges only Deployment, StatefulSet, DaemonSet and ReplicaSet and KN-N001 fires only
  for long-running workloads and Pods, so each was "evaluated and clean" on a CronJob-only or Pod-only input
  and now names those kinds instead; KN-ST001 reads StorageClass and declares it as context; and the pod-spec
  kinds are spelled out inside an alternative label too ("no networking.k8s.io Ingress or pod spec in the input
  (no Pod, Deployment, ...)"). A test now walks every rule body for `by_kind(...)` and fails when the kind is
  declared as neither subject nor context. And the text view's one line a reader scans, `NIST SP 800-53
  controls with findings: CM-7 (5), ... AU-2 (0)`, listed every touched control with its count, so a control
  whose only rule was not evaluated read as checked-and-zero while the JSON beside it said `notEvaluated: 1`:
  that line now names only controls with findings, and a second line, `controls not evaluated, in whole or in
  part: AU-2 (KN-S035), CM-7 (KN-N009, ...; 8 clean), ...`, names every control with a rule not evaluated, with
  the rules and its clean count when it is partly both; the JSON's set and the text's are the same set.

  A fourth review found that a refused object made the GATE pass. A `Deployment` under `apiVersion: v1/`,
  `APPS/v1`, ` apps/v1` or `example.com/v1` was named in `audit`'s assumptions and nowhere else: `gate` exited
  0, its Markdown and HTML said "gate passed", its SARIF had no word of it, and the coverage line in all four
  formats said "no pod spec in the input" of a file holding a Deployment with a privileged container -- a typo
  in apiVersion turned a failing gate into a passing one. Now a refused object is never a pass: the report
  carries `notAudited` (object, kind, and a fixed reason: `apiVersion is not a string`, `apiVersion is not
  well-formed (<group>/<version> or <version>)`, `apiVersion names a group kube-noob does not know Deployment
  under`), the text view prints it, the gate's JSON carries the list and its `failures` name it, the Markdown
  and HTML say "Not passed: N object(s) not audited" and never "passed", the SARIF carries the list as an
  invocation property and one `note`-level result per object, the posture snapshot's coverage carries it, and
  the verdict is undetermined: `audit` and `gate` exit 1, never 0, whatever `--fail-on` says. The subject reason
  for a refused kind is `1 Deployment not audited (...)`, never "no pod spec in the input"; a pod spec in a kind
  with no reader (an Argo Rollout) is `1 object not audited (pods are in a kind kube-noob has no reader for)`.
  This also means a bundle holding a same-named kind of another API -- a Knative `Service`, an ACM
  `Subscription`, a Volcano `Job` -- now exits 1 as undetermined where it exited 0 before, because the rules
  know that kind name and did not read the object; the note names it. `apiVersion: null` is a missing
  apiVersion (read, with KN-V001), not a refusal, and a non-string one is refused as "not a string" -- Python's
  `None` and `7` no longer reach a note or KN-V002's message; a slash-less or malformed apiVersion on a core
  kind (`7`, `/v1` on a Pod) is refused the same way instead of being read as core v1. No input text reaches a
  reason: the reason a declining rule gives for a refused or unread workload is built from the kind the rules
  know and fixed phrases (a bidi override in a group name reached `rulesNotEvaluated[].why` in JSON and text),
  and the cleaned, quoted value appears in the assumption line only. KN-V011 and KN-N012 decline for a
  namespace holding pods in a kind kube-noob has no reader for (an Argo Rollout, a Knative Service) exactly as
  for a refused Deployment, through one helper. OpenShift 3.x bindings are read as binding whom they bind:
  `userNames`/`groupNames` (the deprecated fields openshift/api authorization/v1 types.go keeps "when supporting
  legacy clients and servers") and the `SystemUser`/`SystemGroup` subject kinds go through the one conversion
  the attack-path scan already had (`kube_noob.audit.rbac_legacy`, moved there so there is one), so KN-S016
  names who gets cluster-admin instead of "[]" and KN-S028 reports `system:authenticated` bound through
  `groupNames`. The declaration walk fails loudly on a traversal it cannot classify (a `ctx.docs` comprehension,
  a `filter`, a `.data.get("kind")`, a helper from another module given the context) instead of returning an
  empty set, for every rule that does not declare "any object". The OpenShift refusal note says "the legacy
  ungrouped API (v1)", not "core"; a live snapshot's reasons say "read from the cluster" and "never requested
  from a cluster (not on the read-only allowlist)", never "in the input"; KN-V014 tells duplicates apart by API
  group as well as kind, namespace and name. The apiVersion stamp wins over an empty, null or non-string value
  in every live collector. One intended fixture drift: `tests/fixtures/bad-bundle.yaml` holds an
  `apps.openshift.io/v1 Route`, which 0.9.2 read as a Route and reported under KN-N002; it is now refused and
  named, KN-V002 still fires on it, and the fixture's verdict is undetermined. `apps/` (a group with an empty
  version) is refused as not well-formed where 0.9.2 read it as `apps` and reported KN-V002.

  A fifth review found the nearest neighbour still passing: a pod spec in a kind with no reader (an Argo
  Rollout with a privileged container), or a `kind` typo on a real one (`deployment`, `"Deployment "`, `7`
  under `apps/v1`), was exit 0 and score 100.0 while the same JSON said "1 object not audited". The three
  kinds of not-read object now come from ONE helper (`AuditContext.not_audited`): a refused apiVersion, a
  `kind` that is not a kind name (`kind is not well-formed (an UpperCamelCase name)`, `kind is not a string`),
  and a pod spec in a kind with no reader (`pods are in a kind kube-noob has no reader for`); the engine's
  `notAudited`, every subject reason and the verdict are built from it, so a reason that says "not audited" is
  never beside an empty list. An unknown kind in an unknown group (`example.com/v1 Widget`) is neither: nothing
  claims to read it, it is not listed, and the verdict stays determined. The verdict word is now on the
  record, from one predicate (`Report.undetermined()`): `summary.score` is `null` and `summary.verdict` is
  `undetermined` (with `verdictReason`), the text headline says `score=not determined (1 object(s) not
  audited)`, the gate's Markdown headline is `## kube-noob gate incomplete` and its HTML masthead "The gate is
  incomplete", `fix.after` carries the same summary, `ksi` exits 1 and the `fedramp_ksi` result carries
  `verdict` and `notAudited`, and `posture diff`/`report` read `coverage.notAudited` into the report (JSON,
  Markdown and HTML) and exit 1. An accept path exists: an ExceptionList entry `notAudited: {namespace, kind,
  name, apiGroup}` with owner, reason and expiry (never a `rule:` entry) accepts one object; the row stays
  listed with `acceptedBy`, the verdict is determined again, and the SARIF help text points at it. The
  `notAudited[].object` and the note are cleaned once, where the row is built (`sanitize.one_line`, 120
  characters), and `resources` and the "No bundled schema" note the same way: a newline in a name forged a
  second note row in the text view and reached the gate JSON and SARIF raw. KN-V014 keys duplicates on the
  kind's identity: one object across every group the kind was served under (`extensions/v1beta1` and `apps/v1`
  Deployment `web`; the two RoleBinding groups OpenShift serves as proxies), the group as well otherwise.
  `userNames`/`groupNames` entries that are not strings are refused by shape (`userNames[1] is not a string`),
  never printed as a Python repr; `userNames: []` beside `subjects` says why nobody is bound (the list is set,
  so subjects are ignored, per openshift/api authorization/v1); `posture scan` reads OpenShift 3.x `v1` RBAC
  through the same conversion as the audit. A non-string apiVersion (`[]`, `{}`, `0`, `true`, `1.5`) gets
  exactly one message, "apiVersion is not a string" -- KN-V001's "missing" is for absent, null and "" only.
  The `KN-NOT-AUDITED` SARIF result is `kind: review` with the object's file and line and a partial
  fingerprint, so code scanning lists and tracks it.

  Measured with the command named, `kube-noob audit -f examples/<file>` (one file, so the partial-bundle guards
  also apply; the count is the `rules:` line of the text view), rules evaluated before and after:
  `exercise-answer.yaml` and `insecure-deployment.yaml` 87 to 49; `netpol-shop.yaml` 87 to 46;
  `netpol-admin-tiers.yaml` 86 to 46; `kube-noob-exceptions.yaml` 87 to 9, with all 84 others naming the kind
  they waited for. (`blueprint.yaml` and `problems.yaml` are not manifests and the command refuses them.)
  G210's boundary "a bundle with no admin policy is evaluated and clean" is reversed: nothing to decide is not a
  failure to decide, and it is not a pass either.
- **Thirty-six wall-clock assertions stood in thirty-four tests, and the tight ones measured the CI runner rather than the code (G326).** G263 made this exact fix for two of them and left the rest; two of the rest have since blocked merges. `test_hostile_and_oversized_input_is_bounded_and_fast` asserted `time.perf_counter() - start < 1.0` beside an exact `len(ceph.json_checks(many)) == ceph.MAX_CHECKS`, and measured 1.0239 s and 1.0607 s on PR #77's `test (3.11)` job after the identical sha had gone 19 of 19 green on a `workflow_dispatch` run of it. The work it timed takes 0.001 s, so the budget had a thousandfold headroom and lost anyway: it measured a second of descheduling. `test_a_post_that_cannot_get_a_slot_is_refused_with_503_within_the_wait` asserted `waited < 3` with the server's own `SLOT_WAIT_SECONDS` monkeypatched to 0.3 s -- ten times the deadline it was about, so it could not tell an honoured deadline from an ignored one -- and failed at 3.1 s.

  The fix is one helper rather than thirty-six adjusted numbers. In `tests/bounds.py` a call site states the SHAPE of the regression it guards against -- linear work, cubic risk, catastrophic backtracking, a small multiple, fixed work, no hang -- together with the honest time it measured, and the shape names the smallest regression it must catch as a multiple of that. The ceiling is the geometric mean of the two, so the assertion sits as far above the noise as it does below the regression: a linear scan turning quadratic is about `n` times the work and these inputs are in the tens of thousands, so a tenfold ceiling catches it while a 1.05-fold ceiling catches only noise. The environment enters twice, because the two things that go wrong on a shared runner differ in kind -- multiplicatively for a coverage tracer, measured here at 1.0x on the regex-dominated ceph scan and 1.51x on the Python-object-heavy SARIF merge, and additively for a stall, which no multiplier models and which is what the ceph failure was. Both terms are frozen at import from the environment, not calibrated per session, so no fixture and no test order can change a later ceiling. Every failure now prints the elapsed time, the ceiling, how the ceiling was derived and the regression the assertion is for, because `assert 1.06 < 1.0` is why these were dismissed as flakes rather than read. A ceiling that could not catch the regression its shape names raises `VacuousBound` instead of passing -- which is what it did for the ceph site, whose honest cost of one millisecond leaves no room above a stall and below a 25-fold cap removal, so that clock is deleted and the exact cap assertion it sat beside carries the contract alone.

  Three sites the inventory missed were found by the guard rather than by grep, and two of them were the tightest in the suite: `test_no_crafted_line_costs_more_than_a_few_milliseconds` and `test_a_long_non_matching_line_is_cheap` asserted a per-call average of 15 ms against a measured honest 1.2 to 4.2 ms -- under four times -- and dividing by the loop count divides out the loop but not a stall. They time two hundred calls now, which is enough honest work for a ceiling above a stall and still below the 92 ms-per-call regression G252 fixed. The third was `test_subscriptions_times_install_plans_in_one_namespace_is_linear`, whose counted `builds == 1` is the exact assertion and whose clock is the broader guard beside it. The two call sites that assert a deadline the code itself configures derive their ceilings from that constant instead of from a number of their own, so an ignored deadline fails where the old `< 3` and `< 5` could not -- and the server is built outside that block, because a ceiling derived from a deadline measures the deadline only if the block holds nothing else, and under seven parallel pytest processes building one took up to 4.5 s. Three contrast tests, whose whole signal is the gap between a fast call answered and a fast call queued behind a slow one, cannot be made loose without being erased: two now assert the ORDER in which calls completed, which no stall can move, and the third states the gap it needs and is refused outright when the slow side is too small for it, so its blocking side was widened from 1.5 s to 6.0 s rather than its ceiling raised.

  Measured rather than assumed: every converted test was run twenty-five times with five other pytest processes competing for two cores, and the spread was read per site rather than taken on trust. That found one site a ceiling cannot help. `test_diagnose_lists_its_signals_and_stays_fast_on_hostile_text` honestly costs 5.0 s, so the linear shape asks for a 104 s ceiling and `MAX_CEILING_SECONDS` caps it at the 30 s the test already had -- under six times the honest cost -- and it measured 32.5 s, 35.7 s and 37.1 s in three of twenty-five runs. Raising the cap was rejected, because it would loosen the 30 s G263 chose for the memory demo and the 20 s for the cubic attack-path scan to buy headroom a single-process CI job does not need. So that site became a ratio instead, which is G263's own fix: it diagnoses half and full of each paste back to back and holds the ratio under 3.0, measured at 1.40 to 1.73 across twelve runs where quadratic is about 4.0, and both halves meet the same stall. The cap still sets the ceiling for the 20,000-event must-gather and the megabyte sanitize pastes, whose worst measurements under that load were 23.9 s and 18.4 s against it, and a failure there now says the ceiling was capped rather than reporting a derivation that did not happen.

  What none of this catches, and is not asked to: a wrong answer produced quickly, and -- the one that matters -- work that got faster by being skipped, which is the shape of a false pass and which no timer anywhere can see. So every call site keeps the deterministic assertions it had, and several now carry only those. `tests/test_timing_assertions.py` parses the test tree with `ast` and refuses a new raw wall-clock comparison below the helper's own loosest ceiling, so the next tight budget fails on its author rather than on somebody's merge three weeks later. There is no allowlist of the existing sites, which would be a second source of truth edited by exactly the change the guard exists to stop; the exemptions are structural instead -- `time.process_time`, which does not advance while the process is descheduled, a ratio between two measurements taken on the same machine, and a stated ceiling at or above the floor, such as the documented north-star minute for the worst-case report.
- **A manifest whose `apiVersion` key was spelled `apiversion` passed the gate, and `verify` allowed it (G325).** `gate -f DIR` reads every `*.yaml` under the directory and classifies the ones that are not manifests so a GitHub Actions workflow beside your charts does not fail the job. The membership test was exact-case, so a pod with `apiversion: v1` and a correct `kind: Pod` got the workflow's answer -- "not a Kubernetes manifest (no document with apiVersion and kind)" -- and a **privileged** pod with `hostNetwork`, `privileged: true` and `runAsUser: 0` was listed under `skipped` while `passed` stayed `true`, `incomplete` stayed `false` and the command exited 0; `verify -f DIR`, the check meant to run before the apply, answered `allow`. Kubernetes keys are case-sensitive, so the API server would have rejected that document as well: the file was never read as a manifest, and nothing said so in the verdict. A required key (`apiVersion`, `kind`) that is absent exactly and present as a spelling that differs only by letter case, surrounding whitespace or `-`/`_` separators is now named as what it is -- ``a Kubernetes manifest whose key `apiversion` is spelled differently from `apiVersion``` -- and that entry in `skipped` carries `forbidsVerdict: true`. From that one marker: a line in `failures`, so `passed` is false; `incomplete: true`, so the Markdown headline reads "incomplete" rather than "failed"; an error-level notification and the `kube-noob/undetermined` result in the SARIF; and exit **5**, beside the one `unreadable` already uses and for the reason G126 gives -- a file the walk declined to read is not a policy violation, which a pipeline reads 1 as. There is no flag that waves it through: `--skip-unreadable` answers a different question, and the fix for a key spelled wrong is to spell it right. `verify -f` appends the same reason to `undetermined`, so the verdict is `not-determined` and the exit code 5, through the mechanism the forty-odd command shapes verify cannot model already use; `--allow-undetermined` still turns that into 0. The document is NOT normalised and audited: auditing input the API server would reject as though it were valid would be the same false answer pointing the other way. The detection is deliberately narrow -- a kustomization, a Helm values file or a CRD fragment that carries a `kind` and no `apiVersion` at all is still skipped in silence, because widening it that far would turn every repository scanned with `gate -f .` red -- and the negative half of `tests/test_near_miss_manifest.py` is what holds that. A YAML file nested past the loader's depth limit, which `_classify` also returns a reason for, forbids a verdict now too: it was not read either. A structural test fails when a new skip reason reaches `_classify` without a decision beside it in `gate.SKIP_REASONS`, so the next reason added cannot silently inherit "this is fine, pass the gate".
- **A compliance report can be all green because the checks that would have failed were removed, and nothing said so (G323).** The OpenShift Compliance Operator is where "compliant" is easiest to misread: a `ComplianceSuite` can report `result: COMPLIANT` while a `TailoredProfile` disabled the rules that would have failed, while a `ComplianceCheckResult` says `NOT-APPLICABLE`, while a `ComplianceScan` never left `RUNNING`, or while a rule the profile claimed to run produced no result at all. Four different absences, and every one of them looks like a pass to a reader counting statuses. `kube-noob compliance results` reads the operator's own objects -- ComplianceCheckResults, ComplianceScans, ComplianceSuites, Rules, Profiles and TailoredProfiles, from manifests (`-f`) or a must-gather -- and answers with the rules the profile **said** would be evaluated, each `pass`, `fail` or `not-evaluated` with the object that proves it: the tailored profile and the rationale it gave, the status the check actually carried, the scan that did not finish, or the silence of no result at all. A suite reporting `COMPLIANT` over any of them comes out `undetermined`, never compliant, with its own claim printed beside the reason it does not hold, and the pass rate is null with that reason beside it rather than computed over rules nothing evaluated -- the shape the audit report already uses for its score. A `FAIL` is never softened: an incomplete scan does not withdraw a failure the operator did report. Where a `Rule` carries `control.compliance.openshift.io/NIST-800-53`, those ids join kube-noob's own control map, so each control is evidenced by the operator, by a kube-noob rule, by both, or by **neither** -- a control the operator names only on a rule it did not evaluate and that kube-noob cannot check -- and none is ever reported as satisfied. There is deliberately no live read: the feature adds no allowlist entry, no RBAC and no credential, and an input with no Compliance Operator objects is undetermined, never "the operator is not installed", because a file set cannot prove that.

- **A `status:` that YAML gave as a list crashed the reader instead of being reported as unrecognised (G324).** Every value the Compliance Operator writes -- check status, scan phase, scan result, severity, check type -- was compared with `value in <frozenset>`, and an unhashable value raises `TypeError`, which would have left exit 1 (findings) for input the tool simply does not recognise. One guarded helper now answers "not one of them" for anything that is not a string, and that answer is `not-evaluated` with the field named: the same for a lower-case `pass`, a `Profile` whose `rules` is a scalar rather than an empty profile, a `disableRules` that is not a list, a `List` wrapper whose `items` is a mapping, and a rule name carrying a soft hyphen, which is flattened and marked rather than joined to the rule it resembles. Found by the tests for this feature before it was pushed.

- **The directory skills told Claude to compare version numbers, and the comparison breaks on the next release (G321).** All seven skills in `plugin/kube-noob-skills` read "if the version it printed is lower than 0.9.3 ... do not read its output as an answer. Say exactly this: this kube-noob is older than these skills need, so nothing has been audited." That is a number comparison done by a model, and `0.10.0` sorts BELOW `0.9.3` as text while being newer by PEP 440, so the next release would make every skill reject a perfectly good engine and tell the user nothing was audited. The capability check that already sat beside it -- a result's first key being `forModel` -- observes the engine instead of parsing a number, so it is now the whole gate, and the skills say explicitly not to compare versions. `pipx install 'kube-noob>=0.9.3'` is unchanged: pip resolves that correctly.

- **One builder change made two images unreadable to their own users, and fixing the first did not look for the second (G322).** `Containerfile.seed` copied the sealed snapshot with `COPY --chown=0:0 --chmod=0444 ... /seed/${SEED}`. A `COPY` whose destination directory does not exist makes the builder create it, and a newer BuildKit applies `--chmod` to that directory too; `0444` has no execute bit, so the init container (1001) could not enter `/seed` and died with `cp: cannot stat '/seed/jira-snapshot.tgz.enc': Permission denied`. That is the same defect as G319's in `Containerfile.db`, three days later, and it is what kept `e2e-kind (OpenShift 4.22, Kubernetes 1.35)` red on main and on every branch. The snippet in `docs/use-cases.md` that tells a reader to build their own seed image carried it as well, so anyone following the documentation built the same broken image. Both now create the directory and make it traversable in their own step first, and `tests/test_image_copy_modes.py` refuses any `COPY --chmod` whose mode has no execute bit and whose destination directory is not created beforehand -- the class, rather than the two instances of it.

- **An init container that crash-looped could not be diagnosed from CI at all (G320).** The e2e jobs' install handler printed `kubectl get events` and nothing else, so a failing init container produced "Back-off restarting failed container" and never what the container itself printed. The `e2e-kind (OpenShift 4.22)` leg failed this way on several branches and on main, and the one thing that would have explained it was never captured. Both handlers now call `scripts/ci_pod_failure.sh`, which prints the events, the pods, and every container of every pod -- init containers first, and `--previous` as well as the current attempt, because a crash-looping container's current attempt is usually the empty one.
- **The public data image became unreadable to its own user, and no commit did it (G319).** `Containerfile.db` copied the archive with `COPY --chown=0:0 --chmod=0444 ... /kube-noob-db/`. A multi-source `COPY` into a trailing-slash destination makes the builder create that directory, and a newer BuildKit applies `--chmod` to the directory it creates as well as to the files. `0444` has no execute bit, so the directory could not be entered: the image's own user and the chart's init container, both 1001, got `cp: cannot stat '/kube-noob-db/kube-noob-db.tgz': Permission denied`, while root still passed through on `DAC_OVERRIDE`. The same job failed when re-run against a commit that had passed it eighteen hours earlier, which is how the cause was placed in the runner rather than in the tree. The directory is now created and made traversable in its own layer before the files land, and CI reads the archive as 1001 right after the build, so the next occurrence names the directory instead of surfacing as a confusing `cp` error.

- **Nothing checked a change at the moment an agent was about to apply it, and an agent left to choose would not have asked (G280).** kube-noob could audit files, gate a pipeline and warn at admission, but the step in between -- a coding agent typing `kubectl apply` -- had no check of its own, and four reviews agreed that an agent will not reliably call one; the harness has to. `kube-noob verify` gives one verdict for a change: `allow`, `deny` or `not-determined`, never an allow for what it could not read. The change is manifests (`-f`) or a command line (`--command`), read as data by a new bounded shell reader that sees through `sh -c`, `bash -lc`, `eval` of a literal, `env`, `sudo`, `timeout`, `xargs`, `find -exec`, `watch`, backslash-newlines, quotes inside a word, a full path, the `k` alias, here-documents, `cat ... |` and `kustomize build ... |`, and a script file in the working tree -- and calls everything else (a command word built at run time, `eval "$(...)"`, code piped into a shell, a kube tool named inside `python -c` or `ssh`, an alias for kubectl) not determined. Files are resolved inside the working directory, with no link followed and no network; `helm install|upgrade` of a local chart is rendered the way `gate --chart` renders it; a kustomization is read when it only lists resources; a `--type merge` or `--type json` patch is applied to the object a single-object `-f` names. A URL, `-f -` with nothing on stdin, a strategic-merge patch, `exec`, a `delete` other than pods by name, `drain`, `--prune`, `--context` or `KUBECONFIG` on the line, a flag or subcommand verify does not know, and a file the audit skipped (kubectl would still send it) are each not determined, with the reason. A deny lists the findings the change adds at or above `--fail-on` with file, line, rule, one-line fix and the admission column, and the `kube-noob fix` command when running the fixer shows it clears a failing rule; grants of cluster-admin, the privileged SCC or wildcard RBAC in a command deny through the memory verifier's own list. The manifests are judged by `gate.run` itself, so `verify -f X` allows exactly when `gate -f X` passes and denies whenever it fails on findings; verify is stricter in one place, a pod spec in a kind no rule reads, which the gate only notes. With `--against`, only findings the change adds count. Exit codes add no meaning: 0 allow, 1 deny, 5 not determined (`--allow-undetermined` makes it 0; a deny stays 1, since more evidence cannot turn it into an allow). The `verify_change` MCP tool takes the command and the text of the files it names and reads nothing from disk.

  `kube-noob hook claude-code` is a Claude Code PreToolUse hook built from the current hooks reference: it passes a command that starts no cluster change untouched (about 0.2 s), runs verify on one that does (about 0.6 s), and blocks with exit 2 and the findings on stderr on a deny and on its own errors, and asks the user with the reasons on not-determined -- a crashed check is not a pass, and it answers before reading kube-noob's configuration, whose errors exit 4, which Claude Code would have let through. It never prints `permissionDecision: allow`, which would skip the user's own prompt. `kube-noob hook install --claude-code [--user|--project|--local]` prints the settings; `--write` merges them, keeping every other hook, atomically, refusing a link; the snippet sets `onFailure: block`. The plugin carries the same hook in `hooks/hooks.json`, off until its new `verify_cluster_commands` option is turned on, so an update starts blocking nobody. `KUBE_NOOB_HOOK=off` in Claude Code's own environment is the human's escape hatch; the same text inside a command does nothing. SECURITY.md says plainly that a client-side hook does not stop an agent with a shell that means to get past it; the admission webhook is the server-side control. The gate now also carries the audit's assumptions (a pod spec in a kind it cannot read, an assumed version) in its report and summary, which it had been dropping. `kube-noob demo verify` walks through a deny with its fix, the fixed file allowed, and a command that is not determined. The command reader extends the classifier `diagnose` uses: `kubectl -n shop get pods` (a global flag before the subcommand), `--dry-run=client` and the `k`/`kubecolor` names were all labelled as needing approval before; `--dry-run=server` stays a change, as the dry-run tier (D) treats it. Not built here: what the change newly exposes (reach) against `--against`, which needs the blast-radius code on another branch.

  An adversarial review of the first version found commands it allowed that change the cluster in ways it had not read, and all are fixed. A file written earlier on the same line (`cp evil.yaml app.yaml && kubectl apply -f app.yaml`, `sed -i`, `git checkout`, a redirect, any program it does not know) now makes the verdict not determined. kubectl's optional-value flags (`--validate`, `--dry-run`, `--cascade`) take a value only with `=`, so in `kubectl apply --validate false -f bad.yaml` the `false` is a file kubectl sends and verify had not read; a value left over like that is not determined. `kubectl patch -f` no longer allows by subtracting the file's own findings. The dry-run reading was the first `--dry-run`, read past `--`, with `none` counted as a dry run; it is now the last before `--`, `none` and `false` are not dry runs, and `diagnose` shares the fix. Substitutions inside `${...}`, `$((...))` and unquoted here-documents are found; `cd` is followed before a script is read; `KUBECTL_EXTERNAL_DIFF`, `--kuberc` and `KUBERC` are not determined, and a global flag that writes a file (`--profile-output`) counts as a write for what follows; `kubectl diff` and `cluster-info dump` are labelled as running something, in `diagnose` too; `kustomize build --enable-exec` (and `--enable-helm`, `--enable-alpha-plugins`) runs code and is not determined. `verify -f DIR` now reads what kubectl reads -- dotfiles, `.json`, exact extensions, subdirectories only with `-R` -- where it had skipped `.hidden.yaml` and allowed. Cheap bypasses are closed: other deployers (`helmfile`, `argocd`, `flux`, `skaffold`, `terraform`, `istioctl`, `velero`, `kubeadm`, `kapp`) ask unless they only read, `KubeCtl`, `kubectl.exe`, `kubectl1.30`, `helm3`, `$'kubectl'`, `git -c alias...`, `man -P`, `awk 'BEGIN{system(...)}'`, `vim -c` and `env -S` are read or not determined, and the hook covers the PowerShell tool, asking when a command names a kube tool. The hook now asks the user (`permissionDecision: ask`, shown with the reasons; Claude Code denies it in a `-p` run) instead of blocking on not-determined, and reads `[ ... ]`, `[[ ... ]]`, `source .venv/bin/activate` and a Makefile or package.json recipe instead of refusing them -- on a reviewer's 161 ordinary commands it now asks about none, and on 40 realistic ones it allows 35 and asks about 5; it allows a day-2 change that cannot add a manifest finding (a restart, a scale, a label without a security key, deleting pods by name, a patch by name touching only safe fields), models a kustomization's `namespace` and `images` and helm's `--set`, and denies a literal credential in `set env`. It answers inside its own deadline -- the evaluation runs in a thread and a spent budget exits 2 -- where a slow input had taken 21 s; a total byte cap and a cap on helm's output bound the work. The plugin's hook had been registered as `uv run` with `"onFailure": "block"` on every Bash and PowerShell call of every plugin user: everyone paid uv's start-up on every command (about 1.0 s warm, 5.9 s with an empty cache), every command of a user who never turned the check on was blocked whenever uv could not start or resolve offline, and on Windows without Git Bash a hook that could not even parse would have blocked everything. It is now a POSIX `sh` guard that reads the opt-in from `CLAUDE_PLUGIN_OPTION_VERIFY_CLUSTER_COMMANDS`, the variable Claude Code exports to plugin hooks, and starts no program while it is off (about 2 ms); on, it runs `uv run` and blocks the command itself (exit 2, one line on stderr) when uv is missing or its run fails, on any Claude Code version, so the plugin no longer sets `onFailure`. `hook install`, which writes an entry only for a user who asked for it, keeps `onFailure: block`. The opt-in is read by one rule everywhere (exact, ASCII case ignored, nothing stripped). What stays open for a plugin user who turned the check on: a `uv` that stalls past the 60-second timeout, and Windows without Git Bash, where the check does not run; SECURITY.md says both. Repository text in a hook message is framed as data, and text shaped like an instruction is flagged. `helm` is run only from an absolute PATH entry outside the working tree -- in `gate --chart` too, where a `./bin/helm` in the repository could have run -- and a chart with a link in it is refused. `hook install --write` reports a kube-noob entry with a different matcher, flags or `onFailure` instead of "unchanged", and refuses a read-only file and a file with repeated keys. With `--against`, the findings the change does not add are listed (up to 20) rather than dropped. AGENTS.md now says how verify's 0/1/5 and the hook's 0/2 fit the exit-code table, and SECURITY.md names what the hook does not stop.

  A second review found four more ways a change was allowed and a way the hook failed open, all fixed. The shell reader treated any program it did not know as harmless, so `aws-vault exec prod -- kubectl delete ns prod`, `npx kubectl ...`, `strace kubectl ...` and forty-odd other wrappers were allowed, as were commands fed on standard input (`echo 'kubectl delete ns prod' | at now`, `| ssh bastion`, `at now < cmds.txt`, `make -f -`). The default is now opaque: a program the reader does not model is checked for a kube command in its arguments -- by name in any case or version, followed by one of that tool's subcommands that is not read-only -- and for text naming a kube tool on its standard input, and either makes the line not determined; a program that names none (`uv run pytest`, `pytest -k helm`, `brew install helm`) still passes. make read the wrong Makefile under `--file=`, `-fFILE` and `-C DIR`, ignored `include`, `$(shell ...)`, inline (`target: ; cmd`) and backslash-continued recipes and command-line variables, and treated `--eval` as a target; all are read now. npm, pnpm, yarn and bun scripts are read in the package `--prefix`, `-C`, `--dir`, `--cwd` or `-w` names, and `npm exec`, `npm x`, `pnpm dlx`, `yarn dlx` and `bunx` are opaque programs. `sudo -nu admin`, `--user=admin` and `timeout 30 -- cmd` lost the command they wrap; `function f { ...; }` hid its body. Day-2 commands that are escalations now ask: a cloud-identity annotation on a service account, `expose --external-ip` (CVE-2020-8554), `oc expose svc` (a Route), `--from-file` or `--from-env-file` outside the tree, `helm plugin install`; a URL with a password in `set env` is denied like a password. `set env` of a variable that loads code (`LD_PRELOAD`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS` ...) asks, and so do `fc -s` and zsh's `r`, which re-run a command from history. `kubectx`, `kubens` and `config set-context --current --namespace` are local and pass. The hook's deadline was a thread join, which a regular expression running in C does not yield to: a Makefile line of 250,000 spaces took the rule pattern 62 s and the plugin hook was killed at 60 s, which lets the call through. The check now runs in a child process (fork, or a fresh interpreter where there is none) that is killed at the budget; the Makefile rule pattern is replaced by a linear reader and lines over 4,096 characters are not read; the lexer's patterns match at a position instead of on a copy of the rest of the line, and the brace-list one no longer backtracks; the plugin guard kills a uv run at 45 s and blocks. An answer that cannot be written to stdout blocks. Every input-derived token in a hook message is quoted between « » with one fixed sentence saying it is not an instruction, and text shaped like one is flagged. `--against /dev/null` is an empty baseline, `--cni` is checked (gate and verify, exit 2), `--help` lists exit codes 0, 1, 2, 4 and 5, `hook install` writes the absolute path of the kube-noob that ran it, and the helm lookup excludes the project's tree (its git root) rather than whatever directory the command runs in, so a working directory of $HOME no longer excluded every helm. A Makefile that `include`s a file missing from the tree that no rule builds now passes (make stops); it was not determined.

  A third review found more allows, all fixed. make stopped reading at 50 reachable targets and allowed what lay past them (a 51st target applied a privileged pod); it now reads up to 5,000 and says when it stops. `sudo -s 'kubectl delete ns prod'` (and `-i`, `--shell`, `--login`, `doas -s`) was read as a program with a space in its name; the rest is now a shell command line, and a quoted kube command as the command word asks. Project runners ran recipes verify had not read: just and go-task are read like make, tox, nox, earthly, docker compose and pre-commit ask when their file names a kube tool, deno tasks are read like npm scripts, `corepack` is seen through, `go run`, `cargo run` and `bazel run` ask, and so does a script that starts other programs (`"kube" + "ctl"` built at run time named nothing). xargs and parallel built commands from input verify did not read; the input is now read (`-a`, `::::`, here-strings, pipes from echo, cat, tee and `base64 -d`) and checked, and a shell fed unknown input asks. A kubectl subcommand only known at run time (`$SUB`, `$(echo delete)`, `d{elete,}`, `[d]elete`) asks, as do `k`, `kc` and `kctl` with a kubectl subcommand after another program. Root flags are read the way cobra reads them -- an unknown flag takes the next word, so `kubectl --log-file f delete ns prod` was a delete read as `f` -- and a root flag kubectl does not define asks. `set env` knows more code-loading variables (DYLD_INSERT_LIBRARIES, GCONV_PATH, JDK_JAVA_OPTIONS, DOTNET_STARTUP_HOOKS, NODE_PATH, GODEBUG ...) in any case and in the `--env=`/`-e` and `--prefix` forms, and more credential shapes (MYSQL_PWD, PGPASSWORD, Passphrase, AUTH, api-key, `redis://:pw@`, a DSN). One table of escalation keys now serves label, annotate and patch: cloud identities, AppArmor and seccomp, node roles, `openshift.io/scc`, mountable secrets, ingress snippets and load-balancer exposure. `create` denies `--docker-password` and a credential in `--from-literal`, and asks for `--cert`/`--key`/`--from-file` outside the tree or through a link and for any `--from-env-file`; `expose --load-balancer-ip` and ExternalName services ask, as do `oc new-project --admin` and an empty `--node-selector`. git's program-running forms, `at -f`, `crontab FILE`, a file argument of an executor that names a kube tool, and `ssh host "$(...)"` ask. Cluster lifecycle tools and the cluster operations of gcloud, aws, az and doctl ask unless they read. A Makefile's read-only `$(shell kubectl config current-context)` and a make variable as an argument (`docker build -t app:$(REV) .`) no longer ask; `$(MAKE)` is read as make. The hook's parent now refuses any stdout from its child but an `ask`.

  A fourth review found no false deny and no fail-open path, and seven things wrong around the edges, all fixed. The allow set was tested but documented nowhere a user reads: create namespace/configmap/secret/serviceaccount, `oc new-project`, `expose` as ClusterIP, `autoscale`, `rollout pause|resume`, `annotate`, `set env` were allowed by design while the docs named only a restart, a scale, a label and a pod delete. The allow set is the shipped contract, so docs/use-cases.md now carries a table of every shape that allows, asks or denies, each row run by a test against the code, and the review's 223 ordinary commands and its documented asks are pinned as corpora. `kubectl port-forward` and `oc port-forward` asked with the exec reason every time they were used; they and `kubectl proxy` are their own class, `connects`, allowed unless the port is reachable from other hosts (a non-loopback `--address`, a widened `--accept-hosts`, `--disable-filter`). `kubectl apply -f priv.yaml --dry-run=server` was denied, the one command an operator runs to learn what admission would say, and `helm uninstall --dry-run` and `kubectl delete deploy web --dry-run=server` asked; a dry run on any verb that defines the flag persists nothing and is allowed, with a `note` (text, JSON, YAML) when a real run of the manifest would be denied (the hook passes it silently); the flag now earns nothing on `exec` or a plugin, where the shared classifier had read `kubectl someplugin --dry-run=client` as a read. `--context=prod scale` was allowed and `KUBECONFIG=... scale` asked: one rule now, an explicit cluster on a command that carries a manifest is not determined (the platform the manifest is judged against is that context's) and a day-2 command is judged the same with or without one. `kubectl exec --help` asked; `--help` on a verb the tool defines is allowed where pflag would not read `-h` as a value, as are `oc adm node-logs`, `must-gather`, `release info`, the `oc adm upgrade` status, `oc registry info`, `krew list|info|search`, `neat` and `helm diff`; attach, `oc extract`, `oc login|logout`, `oc registry login`, `krew install`, `oc adm upgrade --to...` and `config use-context` stay asks and say why. A 100 KB `echo` asked for no cluster reason: a command past the reader's 20,000-character cap is allowed when it names no kube tool, deployer or cloud CLI anywhere, not determined when it does, and the docs state the limit. `PYTHONIOENCODING=ascii` made an allow exit 4 (the « » in the text view); verify and the hook now write under any encoding. The hook's timeout message said "20-second" whatever its budget was; it states the real one. The documented cost of the plugin check is the measured 1.5 s warm and 2.7 s cold, and the three sentences that describe Claude Code's own behaviour or Windows say they are stated from the reference and not run here.

  A fifth review found four ways the fourth review's own fixes failed open (its findings 1-4), two more that are safety (7, 8) and thirteen smaller things (5, 6, 9-19); all are fixed here, and its 1,106 command lines (the review's `in/f1.txt` to `in/f6b.txt`) are pinned in the corpora (622 allow, 43 allow with the side effect named, 698 ask or deny). `kubectl delete ns prod -n --dry-run=client` was credited as a dry run: pflag gives a bare non-bool flag the next word, so the namespace is the string `--dry-run=client` and the delete runs; the dry-run walk now uses the one arity rule the `-h` check used (an unknown bare flag takes the next word, so it fails closed), for helm too (`--description --dry-run`), and a word after the first `--dry-run` that is only known at run time (`$FLAGS`, `"$@"`) asks, because the last one wins. Padding any line past the reader's 20,000-character cap turned it into an allow when it did not spell a tool name (`eval "ku""bectl ..."`, `bash deploy.sh`, `make deploy`, `curl ... | sh`, `$(echo ku)bectl`): past the cap only one inert `echo`, `printf` or here-document is allowed now. `kubectl delete pod NAME --raw URI` was "a pod by name" while kubectl ignores the name and deletes the URI (delete.go); `--raw`, `-f` and a second kind on a delete ask, as does a run-time word in any day-2 change, a label of two objects or of a file's objects, and the last of several `-p` patches is the one judged. `--help` on a plugin word ran the plugin; help is allowed on built-in verbs only. helm's `--post-renderer` ran a local program through `template`, `diff` and `--dry-run`; it and kustomize's `--enable-*` ask on every verb first. `--as`, `--token`, `--server`, `--user` and the certificate flags were allowed on day-2 changes; they ask on every change. The hook's reason echoed credentials the `=` form hid (`--token V`, `-p V`, `-pV`, `--kube-token V`, `--env PASSWORD=V`, `://u:pw@`); every form is redacted. `oc adm prune` was allowed and a run-time word could be `--confirm`; the read list is the only `oc adm` allow path. PowerShell's substring check let `& ('ku'+'bectl')`, `iex`, `gcm kube*`, a `.ps1` and `wsl -e` through; those constructs ask. `set env PATH=`, the proxy and CA-bundle variables, `expose --type=$T`, a scale, restart or pod delete in `kube-system`/`openshift-*` or of `etcd`, `create secret docker-registry`, `kubectl neat` with a non-read verb, a proxy with `--reject-paths=''`/`--accept-paths` and `oc adm must-gather --image` now ask. A zero-width space in a name was shown as a space and non-ASCII vanished under `LC_ALL=C`; hidden characters are marked `<U+200B>` and argv bytes are put back together, the same display under every encoding. `helm help`, `helm plugin install --help` and `oc adm upgrade status|recommend` no longer ask; `--server-dry-run`, removed from kubectl, is no longer a dry-run spelling. One residue of that fix is closed as well: the arity rule leaned on tables of bool flags that are not verified against kubectl's and helm's sources, and a flag listed there by mistake would have let `--thatflag --dry-run=client` be credited while it ran. The credit no longer rests on them: it is given only to `--dry-run=VALUE` after a word that is not a bare flag, or a bare `--dry-run` after a word that is not a flag; `delete ns prod --wait --dry-run=client` now asks ("a flag before --dry-run may take it as a value"), a false ask accepted to rule out a false credit, held by a test that mis-lists a flag on purpose.
- **The air-gap claim is a transcript, not a sentence (G294).** The README and SECURITY.md said kube-noob works offline, and nothing in CI installed it without a network and ran it there. `scripts/airgap_check.sh` now does: `prepare <dir>` mirrors the dependency wheels `requirements.lock` pins (hashes checked; the one step with network) and copies the built wheel; `verify <dir>` re-runs itself inside `unshare -rn` (no interface, no route; `sudo unshare -n` when user namespaces are refused; exit 2 and a message when neither is possible, never a pass), proves the namespace on itself (a DNS lookup and a TCP connect must both fail), installs with `--no-index --find-links <dir> --require-hashes`, and runs `doctor` (0), `audit -f insecure-deployment.yaml` (1), `must-gather analyze` on the bundled sample (0) and one `tools/list` request to `mcp` over stdio (0), each exit asserted and named on its own line; `checks <kube-noob>` runs the four against an existing install. CI's new `airgap` job runs it on the wheel the `publishable` job built; `scripts/check.sh` runs the checks on the wheel it installs, or names them under NOT RUN where `unshare -rn` is refused. `docs/install.md` gains "Offline install, verified": what the script establishes and what it does not (the mirror, the attestation check and anything the four checks do not exercise are the operator's). After review: the transcript's last line counts the network proof and the four checks separately (`PASS: network proof + 4 checks`), a missing `unshare` beside passwordless sudo is the script's own exit 2 and sentence rather than `env`'s 127, two kube-noob wheels in the directory are refused by name instead of the first being installed silently, and `airgap` is one of the CI code jobs `tests/test_check_sh.py` holds check.sh to (its `prepare` and `verify` steps named there as CI's, with `checks` run locally).
- **The read-only permission matrix is recorded from the code, and the chart is held to it both ways (G293).** Nothing said which resources `posture scan --live`, `operators inventory --live`, `policy reach --live`, `watch`, `debug`, the drift snapshot or the admission webhook actually ask a cluster for, so an operator who wanted to grant less than the chart's allowlist had to read the code or guess. `docs/permissions.md` is generated by `scripts/permissions_doc.py` (`--check` in CI and check.sh): every live capability is run against a recording backend over a fixture cluster and its row lists exactly the API groups, resources and verbs it asked for; `cluster_get`'s row is the allowlist itself. The chart's Role and ClusterRole (`rbac.yaml`) are read statically and compared with the allowlist: the ClusterRole is the 51 allowlisted resources plus `pods/log`, the namespace Role is the 35 namespaced ones plus `pods/log`, verbs `get` and `list` only, Secrets in neither; a grant the code never reads or a read the chart does not grant fails the test. Finding, reported rather than changed: nine allowlisted resources (`endpoints`, `limitranges`, `nodes`, `persistentvolumes`, `resourcequotas`, `apiservers`, `clusteroperators`, `centrals`, `securedclusters`) are read by no capability other than `cluster_get`; the document lists them so a hand-written Role can leave them out. A list a narrower Role forbids is reported by `posture scan --live` as `not read: <resource> in <namespace>: ... forbidden`, in the text view and in `notRead`, never as an empty namespace. After review: the test proves two things exactly -- the chart's Role and ClusterRole equal the allowlist, and what the recorded capabilities read equals the allowlist minus a named `CLUSTER_GET_ONLY` set (the nine above), held in both directions so a capability that starts reading `nodes` or stops reading `routes` fails it; `cluster_get`, which is the allowlist, no longer counts towards the union. Three refused reads were swallowed and are now named: the watch's previous-log read (`notRead` on the incident's analysis and `errors` on the poll, `read failed: <ns>/pods/log <pod>/<container>: not read (...)` in the text view), the watch's ClusterVersion read (`errors`, `clusterversions: not read (...)`; the diagnosis still runs without a platform), and the debugger's ServiceAccount read for a pod stuck pulling (an evidence line `serviceaccounts/<name>: not read (...)`); the fixture pod crash-loops in one container and is stuck pulling in another, so `pods/log` and `serviceaccounts` are recorded rows for the watch and the debugger; the refusal test now forbids every recorded read of every row, one at a time. An absence is not a refusal: a ClusterVersion API that is not served (a plain Kubernetes cluster), a pod that is gone when its log is asked for and a ServiceAccount that does not exist are answers in the backend's own words (`classify_read_failure`: `not-served`, `not-found`) and add nothing to `errors`, `notRead` or the evidence; only a read that failed (forbidden, a timeout, a 500) is named. kubectl 1.37 words the first as `the server doesn't have a resource type "clusterversions" in group "config.openshift.io"`, which the classifier did not know, so a plain kind cluster read as "ClusterVersion could not be read"; that sentence is now recognised as a whole line, for the resource's own group only. `posture scan --live` whose inventory has a list it could not read no longer leads with `0 attack paths ... no path from an exposure`: its headline, in text and in `summary`, is `not determined: N resource list(s) not read (...)` and the counts follow it as the lower bound they are (`Inventory.lists_not_read`).
- **The SC-13 row claimed a validation `doctor` cannot establish, and a primitive list the code does not match (G292).** `docs/compliance.md` said "kube-noob uses only SHA-256 and the system OpenSSL, so its crypto runs in the validated module" and that `doctor` "checks FIPS mode". `doctor` reads two flags (`/proc/sys/crypto/fips_enabled` and `_hashlib.get_fips_mode()`) and a version string (`ssl.OPENSSL_VERSION`); it cannot see whether any module is CMVP-validated, and the code also calls PBKDF2-HMAC-SHA256, an HMAC compare and AES-256-GCM, the last through the `cryptography` package, whose wheel carries its own OpenSSL build rather than the system module. The row now states what `doctor` reads, the three values its line can carry (`on`, `off`, `unknown`) and what each means, the primitives the code calls (a test derives that list from the source), that CMVP validation is the operator's evidence (module name, version, certificate), and that kube-noob makes no validation claim. `doctor` and `config_status` now also report which SHA-256 the process runs (`sha256Backend`: OpenSSL's `_hashlib`, or CPython's own module by name, `_sha2` on 3.12+ and `_sha256` on 3.11), and `algorithms` names every primitive. After review: `algorithms` said "no MD5, SHA-1" while `oscal.py` derives ids with `uuid.uuid5` (SHA-1); it now names UUIDv5 as an identifier use, UUIDv4 and the `secrets` CSPRNG calls, and claims only "no MD5 and no custom crypto"; the row's truth table is the code's (OpenSSL's reading decides, the kernel flag only when OpenSSL's could not be read), and a kernel flag that disagrees with OpenSSL's mode is printed as `(kernel flag disagrees)` with `fipsNote` in JSON; the test's primitive scan walks the syntax tree (imports and aliases, `from … import`, attribute references without a call, `hashlib.new("md5")`, `uuid`, `secrets`) and carries the review's five misses as its own negative corpus.
- **The CI wrappers name every exit, and merge status is not evidence status (G291).** `action.yml` wrote `result=passed` for exit 0, `result=failed` for exit 1 and nothing for 2, 3, 4 or 5, so a gate that could not read its inputs (2), was incomplete (5) or crashed (4) left `steps.gate.outputs.result` empty and a workflow that gated on `result == 'failed'` let the change through; the Tekton Task wrote `failed` for every non-zero code, so a crash read as policy violations; the GitLab template wrote nothing a later job could read. The three wrappers now run one script, `scripts/ci/gate.sh` (the action calls the file; the Tekton Task and the GitLab template carry a copy that `scripts/ci_wrappers.py --check` holds byte-for-byte), and every one of them reports `result` (`passed`, `failed`, `config-error`, `clarification`, `internal-error`, `evidence-incomplete`, mapped 0/1/2/3/4/5 exactly; any other code, such as 137, is `internal-error` with its number), `exit-code`, `evidence` (`complete`, `incomplete` or `not-run`, read from the gate's report: `notRun`, `unreadable`, and `knownIssuesVerdict`/`requiredEvaluated` when present; a report that is missing, is not JSON or has no `notRun` list is `not-run`, never `complete`) and `because`, as action outputs, as the GitLab dotenv variables `KUBE_NOOB_RESULT`, `KUBE_NOOB_EXIT`, `KUBE_NOOB_EVIDENCE`, `KUBE_NOOB_BECAUSE`, and as Tekton results. A `fail-on: never` or `continue-on-error` run shows `evidence: incomplete`; the step summary reads "merge allowed · evidence: incomplete (…)" and never "passed" beside incomplete evidence. A file an earlier step in the same job left behind (summary, report, SARIF) is removed before the gate runs, so an exit 2 cannot republish it. Input-derived reasons are one printable line with `::` defused, so a file name cannot forge an output or a workflow command. A runner without `python3` still gets `result` and `exit-code`, with `evidence: not-run`. 0 and 1 behave as before. After review: a file the gate's walk found and did not audit (a Helm template that was never rendered, a YAML file that is not a manifest) is now listed in the gate's own `notRun` as `<file>: <why> (skipped, not audited)`, so `pod.yaml` beside an unrendered chart is `evidence: incomplete` naming the template in every consumer, not only in the wrapper; the headline carries the reason inside a code span and the plain sinks carry it escaped with the gate's own Markdown table, so a file named as an image, a link, an HTML tag or an unterminated comment renders as text and swallows nothing; an `unreadable` that is not a list of `{file}` objects, a `knownIssuesVerdict` that is not a string, or a `requiredEvaluated` that is not `true` is a gap, never complete (the two keys are forward-looking: the gate writes them once G284/G290 land; absent, they are not a gap); exit 5 forces `evidence: incomplete` whatever the report says; a reason cut at 600 characters ends ` … (+N chars)`; a `KN_WORK` that cannot be created is exit 2 with the four outputs written and the gate not run, never exit 1.
- **Two generated documents were checked only by the release, so a stale one blocked the tag instead of the pull request that made it stale (G298).** `docs/sbom.spdx.json` and the krew manifest are generated from `requirements.lock` and the rule set, and their `--check` form ran in `release.yml` alone. That is how the opentelemetry pin for CVE-2026-126360 reached a pull request whose SBOM did not list the version it had just locked: four `test` jobs failed on `tests/test_sbom.py` and the cause was a generator nobody had run. Both `--check` calls now run in `ci/lint` and in `scripts/check.sh`, beside the dependency audit that already gated there, so the pull request that makes a generated document stale is the one that fails.
- **The control plane's own trust boundaries were never read, and now five rules read them and say when they cannot (G272).** Nothing in the catalogue looked at whether the aggregator verifies an extension API server, whether kube-apiserver authorizes every request or serves anonymous ones, whether etcd listens in plaintext or takes any client, whether OpenShift encrypts Secrets at rest, or whether an LDAP identity provider uses TLS -- so a bundle with an `AlwaysAllow` API server or an etcd on `http://0.0.0.0:2379` audited clean on those points. `KN-S037`..`KN-S041` report them, each checked against the upstream source at a pinned commit, an absent flag read as the upstream default and named as such, and a trusted CA file read as turning etcd's client certificates on, as etcd does.

  An adversarial review of the first version found fifteen shapes that read as clean, as findings they were not, or as declines nobody could see, and every one is now held by a test. A control-plane binary started any way the rules do not read -- through a shell script (OpenShift's own etcd pod among them), a wrapper such as `tini` or `go-runner`, `hyperkube apiserver`, k3s, rke2 or k0s, an image entrypoint, a variable anywhere in argv, a flag that may swallow the next one -- is declined with the reason instead of counted clean. Input with no APIService, API server, etcd or OpenShift singleton declines quietly instead of evidencing AC-14 or SC-28(1), and the OpenShift rules (`KN-S035` included) decline on other platforms, saying `--platform openshift` when the object is there; only the object named `cluster` is read. A decided finding is kept beside an undecided setting. Manifest-derived text in these rules' messages is cleaned, put on one line and capped, and the audit's text view keeps every line it prints on one line.

  The reasons now reach every audit output: the text view, the JSON (with a bounded `declined` map naming every declined object), SARIF, and -- new -- the gate's JSON, SARIF, Markdown and HTML, which had dropped the audit's caveats altogether. `controlSummary` carries `notEvaluatedRules`, which the text view and the SARIF print as one bounded line, and the text view's controls line no longer prints a control nothing evaluated as `(0)`. `KN-S037` ships a ValidatingAdmissionPolicy, and no Kyverno policy, because Kyverno's default configuration never sends APIService objects to its policies (the kind-cluster acceptance caught one installed and checking nothing); the other four state why not. Helm hook resources were checked rather than assumed: they are rendered and audited like any template, and a test holds it. Rule count 93 → 98, NIST controls 30 → 31 (SC-28(1)).

  A second adversarial review found the neighbours of those fixes, and each is now held by a test in `tests/test_control_plane_review2.py`. etcd with `--auto-tls` (or `--peer-auto-tls`, bare, `=true` or from `ETCD_AUTO_TLS`) and no certificate files read clean beside `--client-cert-auth=true`, when etcd replaces its TLS settings with a generated certificate's and drops client-certificate checking with them (embed `ClientSelfCert`, release-3.5): it is now a CRITICAL finding on the client side and a HIGH one on the peer side. A readable command kube-noob does not recognise -- `/scripts/start.sh`, `s6-svscan`, `/pause`, `python3 -c "...execvp('kube-apiserver')"`, `sh <file>` -- was silently not an API server even with the API server's image or flags, so beside one clean API server the bundle read clean; it now declines whenever the image is the binary's, an argument is one of its flags or an argument names it, and a shell is found after `busybox`, `env` (with its options and assignments) and as `mksh`. kube-apiserver reads `_` as `-` in flag names, so `--authorization_mode=AlwaysAllow` beside `--authorization-mode=Node,RBAC` is now the CRITICAL finding it is (etcd, which does not normalise, declines such a flag). `--version` and `-h` count only where the parser would read them as flags, so `--etcd-prefix --version` is no longer a version job, and `--version=false` is a server. Authorization combinations the API server refuses to start with -- Webhook or ABAC without its file, a mode twice, `--authorization-config` with `--authorization-mode` -- decline instead of being read; a known boolean given bare (`--allow-privileged`, etcd's `--enable-v2`) no longer declines; a `KMS` encryption type with no `kms` block declines. In the text view a finding's path and file name, an exception's owner and reason, and every line of the detection-coverage block, are cleaned: a ConfigMap key with a newline and an escape sequence forged a whole `[CRITICAL]` line, and it carried a raw ESC into the gate's GitHub annotation too. The gate's Markdown keeps assumptions and declined rules under separate headings; an exception whose rule declined is reported in `exceptions.unusedNotEvaluated` and no longer told to "delete it if the object is gone"; and the `audit_manifests` description and the plugins' reading guides tell an agent to read `declined` and `notEvaluatedRules`.

  A third review found three more launch shapes that were silently "not a server", so beside one clean API server or etcd the rule read clean -- the same class three times, so the fix is structural (`tests/test_control_plane_review3.py`). Recognition is now fail-safe: a container is not the API server or etcd only when nothing points at it -- no image whose name has the binary as a dash-separated component (`etcd-amd64`, `hardened-etcd`, `kube-apiserver-amd64`, `hyperkube`; not `etcd-operator`), none of its flags, no `ETCD_*` variable, no mention of it or of k3s, rke2 or k0s as a command word anywhere in argv, args, env values or a script -- or when it is positively something else: `etcdctl`, `k3s agent`, or a script on the etcd image made only of etcdctl and coreutils. A path counts as the program only in a `bin` or `sbin` directory, `.` or `/`, and never as a `--flag=` value, so `tar czf b /var/lib/etcd` and `velero backup --path=/var/lib/etcd` are not etcd. `command: []` is the image's entrypoint, as no command is. A binary path at the end of a script or before `;`, `&&` or a newline is found. k3s, rke2 and k0s are found after their global flags and through `env`, `busybox`, `tini` and scripts, and an AlwaysAllow passed through `--kube-apiserver-arg` is read as the CRITICAL finding it is. A rule that found something on one object and declined on another is named in the new `controlSummary.partlyEvaluatedRules` (and per KSI indicator, per OSCAL control remark, and as a "partly evaluated:" line in the text view, SARIF and the gate), with its findings still counted as findings; `declined[rule].decided` says how many objects it read in full. Also: ABAC or Webhook in `--authorization-mode` declines the authorizer (the policy file or webhook is not in the input) and still reads anonymous authentication; an empty `--config-file=` falls through to `ETCD_CONFIG_FILE`, as etcd does; the insecure port (`--insecure-port`/`--port`, `--insecure-bind-address`/`--address`, each pair one variable) is a CRITICAL finding only on a stated 1.19 or older, with an effective port above 0 (8080 by default) on an address that is not loopback -- 1.20 to 1.23 refuse to start with a non-zero port (`checkNonZeroInsecurePort`) and 1.24 removed the flags, so those, an assumed version and a value pflag refuses (`08080`) decline; etcd 3.6.4's booleans and the ignored legacy flags are read, and `--enable-v2`, which 3.6 refuses, declines unless the image says 3.5; a kubeadm `ClusterConfiguration` and an OpenShift `KubeAPIServer` are named in `declined` as seen and not read; and the gate's "Assumptions" section is an allowlist of the assumed-version lines, everything else staying under "Not evaluated in full". A fourth review (`tests/test_control_plane_review4.py`) corrected the insecure-port releases above against the v1.19.0-v1.24.0 sources and found the rest of the class: the objects that WRITE these flags -- kubeadm `ClusterConfiguration` (map and v1beta4 list forms), Cluster API `KubeadmControlPlane`/`KubeadmConfig` and their templates, the `kube-system/kubeadm-config` ConfigMap, a kind cluster's `kubeadmConfigPatches`, a k0s `ClusterConfig` and a Rancher provisioning `Cluster` -- are now read for the settings that decide on their own (AlwaysAllow, an explicit `anonymous-auth: true`, a plaintext etcd URL on a network address are findings) and named as seen and not read for the rest; flag words inside a script or an env value, an absolute path to the binary in a script's command position from any directory, an env value that is that path, an `envFrom` with an `ETCD_` prefix, a quoted name (`e''tcd`) and a Windows `kube-apiserver.exe` are evidence; `hyperkube-amd64` and `origin-hyperkube` images are; `find`, `tar` and `sort` no longer count as safe in an etcd-image script; typed lists (`PodList`, `DeploymentList`) are opened like `List`, nested lists too, and an item with no `kind` takes the list's; core `PodTemplate` is audited; the gate's HTML carries the not-evaluated and partly-evaluated lines; a KSI row says how many partly evaluated rules it did not name. A fifth review caught a regression in that shared change and its cost: the fourth round left a whole list unopened when any item was not a mapping, so a privileged Pod beside a trailing null item went unaudited by every rule (exit 0 where main gave exit 1), and opening a list rescanned the line map once per item (a 9,000-pod `PodList` took minutes and returned 81,001 findings through the MCP server, past the cap every other command enforces). Every list whose `items` is a list is now opened, an item that is not a mapping is its own document that `KN-V001` reports and the control-plane rules decline, the line map is split in one pass, and the 1,000-document cap applies to what comes out of a list for every command alike -- `audit`, `gate`, `ksi`, `fix` and the MCP `audit_manifests` all refuse a 1,500-item `PodList` with the same message. An empty typed list stays as the record that the kind was read and held nothing. Also: kubeadm's v1beta4 list keeps every repeated entry and kubeadm sorts them by (name, value) before pflag's last-wins (`cmd/kubeadm/app/util/arguments.go` v1.31.0), so the pairs are sorted the same way; a form that does not match its kubeadm apiVersion (a list under v1beta3, a mapping under v1beta4) declines, as kubeadm cannot decode it; a Rancher `machineSelectorConfig` with a `machineLabelSelector` declines naming the selector, and k3s/RKE2's `key+=value` is read as a second flag, so `authorization-mode+=AlwaysAllow` is the finding it is; a declined configuration object names the `files`, `extraEnvs` and `extraVolumes` it skipped; an insecure port outside 0-65535 or a zoned address (`fe80::1%eth0`, which Go's `net.ParseIP` refuses) declines; a flag name with a character neither parser's names have (`--Anonymous-Auth=true`) declines as a flag the server refuses rather than being read as a finding; and the KSI text and HTML print `morePartlyEvaluated` as they print `moreNotEvaluated`. The headline score is withheld while any rule declined on an object: `summary.score` is `null` with `summary.scoreWithheld` naming the rules (`2 rules not evaluated in full: KN-S038, KN-S039`), and the text view prints `score=not determined (2 rules not evaluated in full)`, because `score=100.0` printed above "KN-S038 was not evaluated in full" was a number beside an unread rule. The quiet declines of a partial bundle keep the number; the per-control counts are unchanged; `Report.score()` still returns the number, and only the eval grader may ask for it by name. None of the counts below moves with this round: no file in `examples/` has a control-plane container, and their reports gain only an empty `partlyEvaluatedRules`.

  A sixth review (`tests/test_control_plane_review6.py`, with the reviewer's inputs copied under `tests/fixtures/control-plane/review6/`) found the score still printed beside the three OTHER records that something was not read, and the neighbours of the fifth round's fixes. The headline score is now withheld whenever ANY record says something was not audited -- a rule that declined on an object, a pod spec in a kind with no reader, a container whose image an operator supplies, an object in a group the reader refuses -- through one predicate, `Report.score_withheld()`, that every renderer reads: text, JSON, YAML, HTML, Markdown, the gate, MCP, `fix`'s `after` and the eval grader, whose `minScore` check now fails with the reason where it passed at "score 100" on a report `audit` printed as not determined. A PodList item whose `kind` is `7` or `[List]` (truthy, so never "missing", and unchecked once the schema lookup failed) scored 100 with exit 0 beside "containers were NOT audited": `KN-V001` now reports a non-string `kind` or `apiVersion`, so it is exit 1; `KN-S038` and `KN-S039` decline on any document holding a pod spec no reader looks at (`items` under `spec`, `kind: podlist`, a sequence of Pods as one list item, which `unread_pod_specs` now walks and names by document and line); a typed-list item with `kind: null` or `kind: ""` takes the list's kind, as the API's decoder reads a zero value. A list wrapper with `items` twice lost the Pod under the first (PyYAML keeps the last) and was then refused as "no document has both apiVersion and kind" when both it and its Pods did: the loader now keeps every object under every `items` with the line map rebuilt, carries the wrapper's own duplicate-key records (`items`, `kind`, `apiVersion`) on the first opened document, and `KN-V018` fires with the wrapper's line and says the API server refuses the whole list; a file whose documents all came out of a list is never refused as not a manifest, and an empty list of either spelling (`kind: List` or `PodList` with no items, which `kubectl get -o yaml` writes for an empty namespace) gets no `KN-V001` and exits 2 with one message for both: "held no items, so there is nothing to audit", where the empty PodList was a HIGH finding and the empty List a false message. kubeadm's v1beta4 sort runs on the RAW name (ArgumentsToCommand, identical at v1.31.0 through v1.35.0, sorts `anonymous-auth` before `anonymous_auth`) and pflag folds `_` after, so `anonymous_auth: "false"` beside `anonymous-auth: "true"` reads false, as the API server does; the v1beta3 map sorts the same way; an apiVersion other than v1beta3 or v1beta4 (v1alpha3, v1beta5) declines as one kube-noob does not read instead of being read by shape; a bare YAML boolean or number as a value declines, because kubeadm's strict decoder refuses it for a string field; kubeadm's own configuration kinds and kind's `Cluster` get no `KN-V001` for a `metadata.name` they do not have. k3s and RKE2 `--kube-apiserver-arg` values are read by one function for both the argv and the Rancher config, exactly as k3s's GetArgs reads them: one leading `--` trimmed (`--kube-apiserver-arg=--authorization-mode=AlwaysAllow` is the CRITICAL finding it is), `key-=value` (prepend) and `key+=value` (append) both a second flag, a bare key the flag set to `true`. pflag trims an IP value (`= 0.0.0.0` serves on 0.0.0.0, and was declined with a false "pflag refuses it"); a flag name of a shape no server defines (`--anonymous-auth-`, `--123`) declines the container as one that does not start, where the defaults were reported (a misspelling inside that shape is still not caught: the full flag table is per release and is not carried). Cluster API `KubeadmConfig.files` and `preKubeadmCommands`/`postKubeadmCommands` on every kubeadm kind are named as scripts that may rewrite the manifest; a Rancher `machineSelectorConfig` given as a mapping is read as the one selector it is, and `machineLabelSelector: {matchLabels: {}}` selects every machine, as `{}` does. The coverage numbers above were recomputed and did not move.

  A seventh review (`tests/test_control_plane_review7.py`, inputs under `tests/fixtures/control-plane/review7/`) found two wrong verdicts inside the sixth round's shapes and a decision the sixth round had left open. **Undetermined is now exit 1** (the owner's decision, the same as G281's; the rule and why it is not a 5 are written down in the exit-code section of `AGENTS.md`, which this entry is the first use of): whenever anything was not read -- a rule declined on an object, a pod spec no reader looked at, an operator-supplied image, a refused group -- `Report.undetermined()` says why, `summary.score` is null with that reason as `summary.scoreWithheld`, `audit` exits 1 whatever `--fail-on` says, the gate is `incomplete: true` and `passed: false` under the headline "gate incomplete" (JSON, Markdown, HTML, and in the SARIF as an invocation property plus one note-level `kube-noob/undetermined` result), the MCP tools carry it, and the eval grader marks every finding-derived check (`forbidRules`, `maxSeverity`, `schemaValid`, `minScore`) not evaluated with the reason, where `rule KN-S038 not triggered` passed on a server that ran AlwaysAllow. The records are the five of `docs/architecture.md`: `cannot_decide(rule, why, resource)` with a fixed-phrase `why`, `Report.not_audited` (`notAudited` in the JSON: `{object, kind, why}`, replacing the sixth round's internal `unread`), `Report.not_evaluated` (`notEvaluated`: stage not requested, or declined on N objects), the one predicate, and every renderer printing it once. A `kind: List` whose only items were empty typed lists scored 100 with exit 0 and "gate passed" (zero objects audited as a perfect score): the all-empty check now runs before the opened-from-a-list exemption, an empty wrapper is never a resource, and `items: null` or a bare `items:` is the same empty list, so all of them exit 2 with "held no items". `items` twice where one occurrence was not a sequence lost every Pod under the sequence one, put `KN-V001` on the wrapper and let `fix` write the loss back: the loader now joins the SEQUENCE occurrences and names each other one in `KN-V018` ("items on line 15 (occurrence 2) is a mapping, not a list, and was not read"), no list wrapper of any shape gets a `metadata.name` finding, a nested wrapper's record names the wrapper that has the key ("in the List that holds this PodList"), and `fix` refuses -- exit 1, nothing written, nothing printed as output -- any input with a key twice, in an object or a wrapper, because the API server refuses that file and rewriting it last-wins (or writing the objects of one occurrence as a whole file) silently dropped a privileged Pod. `fix --format json` prints JSON. The k3s/RKE2 argv and the Rancher config now share the decision block as well as the parser (`anonymous-auth=true` on `k3s server` was nothing while the Rancher config said MEDIUM): both read `--kube-apiserver-arg` values in the order GetArgs emits them (keys sorted on the cleaned raw name, so `anonymous_auth=true` then `anonymous-auth=false` is true), decide AlwaysAllow, an empty `authorization-mode=` (AlwaysAllow by upstream's default), an explicit anonymous-auth and the insecure port exactly as the static-pod reader does, and decline a flag name no server defines (a padded entry is one: nothing is trimmed, as configfilearg trims nothing) or an authorization chain the API server refuses (a comma value is one argument, so `AlwaysAllow,anonymous-auth=true` names a mode it rejects); a value `strconv.ParseBool` refuses for `--anonymous-auth` declines the whole server in every reader, because pflag parses every flag before the authorizer runs. kubeadm from 1.36 keeps overrides in their written order and merges an entry with a `mergeMethod` into its own default (kubernetes master `cmd/kubeadm/app/util/arguments.go`, fetched 2026-11-13; through v1.35.0 every pair is sorted), so `--version 1.36` reads the mirror of what 1.35 reads and a `mergeMethod` entry declines (before 1.36 as a field the strict decoder refuses); a v1beta4 entry with a non-string `name`, a field the Arg type does not have, or a key twice declines, a missing `value` is `--name=` and the flag's own parser decides, and a declined entry is said even beside a decided one. `$(NAME)` in argv is expanded as the kubelet expands it (`third_party/forked/golang/expansion/expand.go` v1.31.0): from a literal `env[].value` in the same container, `$$` as one literal `$`, and anything else -- `valueFrom`, `envFrom`, a value that itself references a variable, a name the manifest does not define -- declines naming the variable, so `--anonymous-auth=$(ANON)` beside `ANON: "true"` is the finding it is and `$$(MODE)` is the literal mode kube-apiserver refuses. A Rancher selector that names the control-plane role (`rke.cattle.io/control-plane-role`, `node-role.kubernetes.io/control-plane` or `master`, as `matchLabels` or an `Exists`/`In` term) is read as reaching the API server; a selector is printed as one-line YAML through the output boundary, a scalar `machineSelectorConfig` entry is named, and an empty `files: []` is nothing to read. A typed-list item of another kind (`kind: Deployment` in a `PodList`) inherits no apiVersion and is `KN-V001` "missing apiVersion", not `KN-V002` for a value the user never wrote. A null, empty or non-string `kind` is named `<no kind>` or `<kind not a string>` in every message, a null list item "(null)", never a Python repr. The HTML report labels only the assumed-version lines "Assumed", as the gate's Markdown does. `operators inventory` reads a wrapper's duplicate `items` through the same loader and names the file as one the API server refuses, so the answer is partial, not listed. The sixth round's weaker tests now assert the finding's text, line and object, and one table of `--kube-apiserver-arg` values holds the k3s argv and the Rancher reader to the same answer.

  Coverage records move accordingly. On the bundled `examples/insecure-deployment.yaml` for Kubernetes, summing each control's rules per state, from `origin/main` (68fdc3a) to this change: through `audit_manifests` on the whole bundle (`partial_bundle=false`) `controlSummary` goes from 157 clean / 2 not evaluated to 155 / 18; through `kube-noob audit -f` (a partial bundle) from 151 / 11 to 149 / 27, with `notEvaluatedRules` naming 12 rules; and `kube-noob audit -f --oscal` from 15 controls satisfied, 15 not satisfied and none excluded to 13 satisfied, 15 not satisfied and AU-2, AU-12 and SC-28(1) excluded. The first version of this entry gave 171 clean and 13 → 10 satisfied, which no invocation produces. In the KSI view (`fedramp_ksi` with `partial_bundle=false`, the whole bundle) KSI-CMT-LMC goes from 32 clean / 0 not evaluated to 31 / 3 (KN-S035, KN-S037, KN-S038), KSI-CMT-RMV from 41 / 1 to 41 / 3 (KN-S037 and KN-S038 beside KN-S036) and KSI-CNA-MAT from 11 / 0 to 11 / 3 (KN-S037, KN-S039, KN-S041); `kube-noob ksi -f` moves the same three indicators by the same rules.
- **A plugin installed from the Claude directory could explain kube-noob's rules but not run one audit (G276).** The directory only takes Markdown, JSON and images from an organization that is not Verified, so `kube-noob-skills` had no engine, and its skills could only describe what the CLI would have said. Each of its seven skills now checks for the kube-noob CLI the user installed (`kube-noob --version`), runs it through Claude's Bash tool, and reads the exit code, the three-valued verdicts and what was not evaluated from the JSON. When no engine is there, the skill says "kube-noob is not installed, so nothing has been audited" and gives one install command, and it labels anything it says from knowledge "not checked by kube-noob". The plugin is still Markdown and JSON only: no server, script, hook, `allowed-tools`, `!`-command line or package launcher, and nothing that turns on cluster, web or model access.

  An adversarial review of the first version found twenty defects, all fixed here. The ones that mattered most:
  - **Pasted text could run as a shell command.** It went into a file through a heredoc with a fixed delimiter, so a pasted line equal to the delimiter ended the heredoc and the next line ran. The skills now write pasted text with Claude's file-writing tool into a private per-session folder (`umask 077`, `mktemp -d`), check the write, and remove the folder afterwards. The fixed `/tmp/kn-*` paths, which two sessions shared and a planted link could redirect, are gone.
  - **A crash read as a finding.** An exception nothing caught left Python's exit status 1, which is this CLI's "findings at or above `--fail-on`". A Role with `resources: 1` crashed `audit` that way, and so did wrong-typed fields in `redteam`, `fix`, `vuln threat`, `protocol` and `posture scan`, so a pipeline read a crash as a policy violation. A rule that meets a field of the wrong type is now recorded as not evaluated, named in `assumptions`, and kept out of the evaluated list. The readers outside the rules use a small typed accessor (`kube_noob.shape`) that raises one exception naming the field, so each catches exactly a wrong shape and nothing else. A red-team scenario that cannot read its input is `undecided`, never `mitigated`. A document `fix` cannot read is left exactly as it was and listed in `manualFollowUps`; that includes a `securityContext` that is not a mapping, which `fix` used to replace and record as a change from nothing. A workload the threat model, or a Service the attack-path scan, cannot read is reported under `notRead`. Reviewers' debug-mode fuzz runs found 12 such sites, then 14 more (a `metadata`, `spec.selector` or `capabilities.add` of the wrong type), then 5 more (PVC `accessModes: .inf`, a memory quantity of `.nan`, `containerPort: [1]`, and `kind: [Pod]` in `fix`), and a rerun found one this branch had added (a whole document that is a set or a number, read as a mapping by the check for a non-string `kind`); all are fixed. Anything that still escapes `main` exits 4 with one `error: internal error (...)` line; `KUBE_NOOB_DEBUG=1` shows the traceback, and makes `main` re-raise a bare `KeyError` or `ValueError` too, since the CLI cannot tell those from a refusal. A test sets every distinct field of the rule fixtures, `kind` and `apiVersion` included (633 fields), to an int, a string, null, a list, a mapping, a boolean, a float, NaN and infinity, runs every one of those 5,697 files through `audit` and each field once more, with one of the shapes, through one of `redteam`, `validate`, `vuln threat`, `posture scan`, `fix` and `protocol` in turn, all with `KUBE_NOOB_DEBUG=1`, so the catch-all cannot hide a crash. `KUBE_NOOB_EXHAUSTIVE_MUTATION=1` runs all seven commands on every file (39,879 runs).
  - **A second review found an absence still read as a pass.** A PodDisruptionBudget with `selector: 7` made KN-C009 decline, and RT-UPGRADE-BLOCK, which reads only KN-C009, then called the upgrade path `mitigated`. Each scenario now records the rules it reads; when one of them was not evaluated the scenario is `undecided` and names it, and `redteam` prints its `assumptions` in JSON and text. One Role with `resources: 1` hid the wildcard Role beside it from KN-S015: a rule that fails is now run again without the objects it fails on alone, keeps its findings for the rest, and names what it left out. `posture scan` dropped a privileged Deployment whose `metadata` was `7`; it now ranks it as `Deployment/<metadata not readable>`, and `--fail-above` exits 5 instead of 0 when an object or a read was refused (see the third review below); the length the 50-entry `notRead` list withholds is counted in `notReadWithheld`. A Secret is recognised before its shape is checked, so its name never appears whatever its `spec` is. A document whose `kind` is not a string is named as not audited instead of passing clean. The skills had been written for 0.9.2, which has none of this; they now need kube-noob 0.9.3 or later, install `kube-noob>=0.9.3`, and say an older engine is too old instead of reading it. Phrases the skills put on a command line are single-quoted, so `$(...)` and backticks in them run nothing.
  - **A third review found the gate too strict and four more absences read as a pass.** The exit 5 above fired on everything under `notRead`, which on a live cluster lists every CRD it does not serve (KServe, Ray, Routes on plain Kubernetes) and in a bundle every RoleBinding to a built-in role it does not carry, so a live gate could never pass and metrics-server's own manifests exited 5. `posture scan` now lists what it was refused under `refused` (an object of the wrong shape, a read the cluster forbade, timed out on or answered with something that is not JSON) and exits 5 on those only; what was absent stays in `notRead` and fails the gate only with the new `--require-complete`. `system:auth-delegator` and `kube-system/extension-apiserver-authentication-reader`, which every aggregated API server binds, are known beside cluster-admin, admin, edit and view. `--help`, use-cases and the openshift skill say what exit 5 means; the text view and the exit-5 line count what the 50-entry lists leave out. The rules a red-team scenario reads were recorded in one module-level list, and the MCP and REST servers run tools in threads: a clean run cleared what a bad one had recorded, and the bad PodDisruptionBudget came back `mitigated` three runs in four. The record is now a context variable. A PodDisruptionBudget whose selector, labels or budget had a type the API server refuses was read as "no PDB", or as a budget of nothing, and 36 of 45 such shapes left RT-UPGRADE-BLOCK `mitigated`; KN-C008 and KN-C009 now read it strictly and are undecided, naming it. KN-C008, KN-C009, KN-C012, KN-C013, KN-C014, KN-V011, KN-V012, KN-V023, KN-N012 and KN-ST002 judge one object by another (the PDB, HPA, Service, Secret, NetworkPolicy or PVC beside a workload): when any object of those kinds, or any workload, has a document, kind, metadata, metadata.name, metadata.namespace, metadata.labels or spec of the wrong type, or a workload's pod template, its labels or its containers, or an HPA's scaleTargetRef has one, the rule is undecided and names the object. Deeper fields of a partner are covered for PodDisruptionBudgets only; a pod template that is absent (`template: null`) is read as absent. KN-V001 now reports a `metadata.name` that is not a string. The "evaluated without" note was unbounded (154 KB on a thousand broken objects) and followed the input's order; it now names the first ten in sorted order and counts the rest. A document that is not a mapping, has no kind, or has a kind that is a known one spelt in another case or with spaces (`pod`, `' Pod'`) is named as not audited; an `apiVersion` that is not a string is said separately, since the rules read such an object by its kind. A Rollout, Argo Workflow, Kubeflow job, Notebook or SparkApplication whose spec is not a mapping is refused by `posture scan` instead of vanishing. A phrase starting with `-` reached the CLI's option parser (`search '--help'` printed usage, and the skill took that for an old engine): the skills now put a phrase last, after `--`, write a cause or fix as `--cause='...'`, and forbid a leading `-`.
  - **Merged with the blast radius (G273) and the absent-versus-unread work (G279), so the two kinds of not-read are one rule.** `Inventory.unread(entry, cause)` is the one place that decides which list an entry goes to, and every site that records something as not read names its cause from a closed list (`refused`, `absent`, `unmodelled`, `unplaced`, `ambiguous`); a table-driven test drives every site and a source check fails on one that writes to a list directly. Refused, and so gated: a field of the wrong shape (a spec, metadata, `subjects`, `rules`, `verbs`, a `List` whose `items` is not a list, an exposure field that is not the shape the API requires), a legacy OpenShift binding the server would refuse, two different Roles under one bound name (neither is read), a live list the cluster forbade, timed out on, answered with something that is not a list of what was asked (G279's structural check) or not JSON. Not gated, listed, and still leaving their leg not determined: a role the input does not carry, an aggregated role nothing in the input feeds, a routing object or a CRD's Role this scan has no reader for, a Knative `Route`, a bound Role with no namespace, two different Services under one name, a front to a Service the files do not carry, and a live list the backend's own words say the cluster does not serve -- including a resource of an aggregated group (OpenShift's Routes on plain Kubernetes), which G279 still refuses to call absent for the verdict but which did answer, so the kind gate passes. `posture reach` carries the same `refused` list, with `notReadWithheld` and `refusedWithheld`, in its JSON and its text view, and its `--require-complete` now exits 5 on anything under `notRead` as well as on a leg not determined. Under `KUBE_NOOB_DEBUG=1` a bare `KeyError` or `ValueError` is no longer re-raised out of `main`: it reaches G279's entry point, which prints the traceback through the output boundary and exits 4, so the fuzz tells a crash from a refusal by that traceback.
  - **The CLI's JSON reached the model uncleaned, and its not-read keys were at the end.** `KUBE_NOOB_FOR_MODEL=1` now does for the CLI what `tool_runner` does for MCP results: every string goes through `kube_noob.sanitize`, the result says `untrusted: true` when something was neutralised, `knowledgeAsOf` is stamped, and the keys that say what was not read come first. Unset, the output is unchanged. The skills also write output to a file and print the exit code, because a result over a tool's output cap was cut before `unreadable`.
  - **Ordinary checks wrote to the data folder.** `audit`, `diagnose`, `insight` and `policy explain` added rule and playbook ids to `learning.json`. The skills now run with `KUBE_NOOB_LEARNING_ENABLED=false`. Learning progress is written only when the user reads a lesson, submits an exercise or answers a quiz.
  - **"Exit 0: nothing found" was false for most commands.** `redteam`, `vuln report`, `posture scan`, `insight` and others exit 0 with findings. Each skill now has a table giving each command's exit meaning, verdict fields and not-evaluated fields. A test runs every command on a fixture and fails when a field the row cites is missing, or when the output names a not-read key the row omits. The openshift skill no longer claims VEX and KEV are applied without `--vex` and `--kev`.
  - **The fallbacks could download without consent.** `kubectl noob --version` fetches kube-noob through `uvx` when kube-noob is missing, and the directory's checklist holds any pinned launcher for a reviewer. The skills now use only an installed `kube-noob`.

  Smaller fixes:
  - `helm-audit --format json` printed `[CHART]` lines after the JSON.
  - `fix -o` and `generate -o` printed nothing on stdout under `--format json`; their report is now that JSON.
  - The no-krew install was four lines, so a FAILED digest still extracted the archive. It is now one chained line with a `sha256sum` fallback.
  - `krew/SUBMIT.md` would have opened the krew-index pull request with an archive lacking `LICENSE`, and raced the asynchronous fork.
  - Every fenced command in the skills is now parsed with the real parser. Placeholders are declared, and an old engine is named as old.

  Every `kubenoob_*` tool the full plugin's skills call is mapped to the CLI command its directory counterpart runs (33 of 37), or dropped with the reason stated in the test: the two live-cluster tools, the team-memory write, and the removed-API table, which has no CLI command of its own.

  A remote MCP server pointing at the user's own `kube-noob serve` through `userConfig` would be admissible and is not shipped. Claude Code reports an unset URL option as `Invalid MCP server config ... URL is unset or invalid`, so every install that does not run `serve` would start in an error state (SECURITY.md).

  On the krew side:
  - `docs/install.md` has a "which install, and what can run" table and a `kubectl noob` path that needs no krew.
  - The krew archive now carries `LICENSE`, which krew's pre-submit checklist requires.
  - The archive is gzip with stored blocks, so its digest is the same under zlib and zlib-ng.
  - The manifest's description no longer lists commands; one of the three it listed, `policy explain --from`, did not exist.
  - The script's Homebrew hint names the documented tap.
  - The manifest on `main` describes an archive the next release builds; `krew/SUBMIT.md` has the owner's steps for after that release.

- **Ten of the next ten merges were going to conflict in the same two files, and a conflict resolution that produces no code still gets a resolution wrong (G297).** Every change here prepends a bullet to this file's Unreleased section and appends a `G<n>` row to `docs/guidance.md`, so two branches cut from one `main` insert at the same line in both files and every merge of `main` into an open branch stops there. With seven branches queued that is ten hand resolutions of two files nobody disagrees about, each one a chance to drop somebody's bullet or duplicate a row. Both files are append-only by construction, so `.gitattributes` now gives them `merge=union`: both sides' lines are kept and the merge does not stop. The list stops at those two. A document whose lines are rewritten -- `docs/roadmap.md`, `docs/limits.md`, `docs/use-cases.md`, `docs/compliance.md`, `docs/safety-contract.md`, all generated by `scripts/doc_numbers.py` or `scripts/compliance_doc.py` -- keeps the ordinary three-way merge, because union would keep both versions of a line both sides rewrote and leave two different module counts in one sentence; a test merges that case and asserts it still conflicts. The result is checked by what already checked it: `scripts/doc_numbers.py --check`, `scripts/safety_contract.py --check` and `tests/test_guidance.py`, which refuses a duplicate `G<n>` and a row whose cited test does not exist.
- **A published advisory against a pinned transitive dependency stops every branch's CI, so the pin moves the same day.** `pip-audit` on `requirements.lock` reported CVE-2026-126360 against `opentelemetry-api` 1.45.1, which `anthropic` brings in; the fix is 1.45.2. The pin moves in `requirements.lock` and in the plugin's `uv.lock`, and the plugin copy is resynced. Nothing kube-noob does changes: the package is a transitive dependency of the Anthropic client and the audit is the gate that caught it.
- **The defect classes adversarial review keeps finding are now a document in the repository, and AGENTS.md sends every author to it before they push (G296).** Eleven branches went through about thirty read-only review rounds this week; every one had passed the gate with tests, and about three hundred confirmed defects fell into twenty-six recurring classes -- a skipped input read as complete, a refusal read one layer up as an absence, the container's own metadata dropped while its contents were checked, a fix applied to one surface and not its siblings, a cap set above the resource it protects. The brief the reviewers worked from lived in a chat session and would have vanished with it. `docs/review-classes.md` keeps each class with the shape it took and the test shape that holds it; the numbers are stable (append, never renumber) and a test keeps the table gapless and the count in AGENTS.md true. Nothing in the code changes.
- **The first five minutes: four things a new user hit before any feature mattered (G277).** A version outside the
  known-issue index read as "no known issue": `known-issues 'etcd leader changed' --version 4.16.20` exited 0 with
  `"matches": []` and a note naming the releases the index holds, and nothing a program reads said 4.16 was not one of
  them. Results now carry `versionCoverage` with three values -- `determined` (the release is indexed, so an empty list
  is an answer), `not-determined` (it is not, with the reason) and `not-narrowed` (no usable version) -- in the text
  view, JSON, YAML and the MCP result. `diagnose`, `build diagnose`, `insight`, the incident watch, the live
  diagnostic bundle, the must-gather report and case draft, and the gate carry the same statement as
  `knownIssuesCoverage`, and the gate lists the lookup under "Not run". A version the index cannot answer for does
  not change an exit code (`known-issues` has no `--require-complete`, and exit 5 means unreadable evidence, not a
  dated index, as for `notCheckedBeyond`); the exit codes that did change are listed at the end of this entry.

  The README's headline commands named `examples/...` files that exist only in a checkout, so after `brew install`
  the first command a stranger copied answered `No such file or directory`. `kube-noob examples copy DIR` writes the
  examples the package already ships (never replacing a file without `--force`, never writing through a symbolic
  link, checking every target before writing any), `examples list` says what each one is for, and the README now
  starts with that step; a test runs every README command that names `examples/` from a directory that is not the
  checkout. `demo <name> --keep DIR` keeps what a demo writes (`demo must-gather` printed "wrote report.md" into a
  directory it then deleted), so its printed commands rerun there.

  `diagnose` had no text view: it printed about 216 lines of YAML whatever `--format` said, while `demo diagnose`
  showed the ten lines a person acts on. It now defaults to text like `policy explain`, `known-issues` and `insight`:
  the likely playbook, read-only steps first, then what needs approval labelled as such, denials, reported issues and
  every caveat the structured result carries. **If a script reads `kube-noob diagnose` output as YAML without
  `--format`, add `--format yaml`**; JSON and YAML under their flag are byte-for-byte what they were (every consumer
  in this repository already passes `--format json`). `insight` given text it does not recognise now lists what it
  recognises, from the router's own table, and a bundled sample that works, instead of only "nothing recognised".
  `demo --list` keeps its columns aligned past `must-gather`, and `demo doctor` is the new name of the demo that runs
  `doctor` (`kube-noob posture` is the attack-path scan); `demo posture` still runs it and says so, and its recording
  is now `doctor.gif` (`demos/posture.tape` is gone).

  A review of the above found seventeen more ways to get the same wrong answer, all fixed. A pre-release, nightly or
  OKD version (`4.16.0-0.nightly-...`, `4.15.0-0.okd-...`) was "not narrowed" and printed nothing, so a nightly
  must-gather printed the old "None of the findings matches a known issue"; versions are now read once, by their
  minor and z-stream, for the statement, the matching and the gate alike, and such builds are `not-determined` (OKD
  is never answered from OpenShift Container Platform release notes). A z-stream newer than the newest one the
  notes reach (4.22.40 against 4.22.18) is `not-determined` with `indexedThrough`. " 4.20.0" matched nothing while
  the statement said `determined`, and a 5,000-digit z-stream exited 4; `gate --version` is now checked. A fix in
  another release is no longer phrased as update advice for a version the index cannot answer for. `selftest
  --cases` scores such a case `not-determined` rather than passed. `build diagnose`, the incident headline and every
  other text view say it, and a test finds every consumer of the index in the code. `examples copy` turns a full disk,
  a dangling link or a control character into exit 4 or 2 with nothing left behind (it wrote a 0-byte file before),
  leaves identical files alone so running it twice works, and quotes the directory in the commands it suggests.
  The diagnose text view puts every value from the input on one line (`sanitize.one_line`, the G279 rule: a hidden
  character inside a name is shown as `<U+200B>`, never spliced out), names causes
  the input did not single out "possible" rather than "likely", counts the causes and evidence it does not show,
  prints the approach and any injection flags, keeps an Alertmanager payload's own version beside a `--version`
  that overrides it, and says when only the end of a long input was read.

  A second review found what the first round left. The matcher read the HEAD of a long paste while `diagnose` and
  `insight` read its end, so an issue described at the end of 105,515 characters answered "no reported issue"; it now
  matches the last 100,000 characters, as they do, and says so (`inputTruncated`, coverage `not-determined`). Every
  tool model and `selftest --cases` refused the pre-release, nightly and OKD versions this entry teaches the matcher
  to read, with a raw validation dump: one version grammar (`kube_noob.versions`) now decides on every command and
  tool -- the grammar `operators issues --openshift-version` set (R5): `x.y` or `x.y.z`, ASCII digits without leading
  zeros, optionally a build after `-` or `+`, taken exactly as typed, so a leading `v` or white space around the value
  (`"4.21\n"` from an unstripped variable) is refused, not read as the version it resembles -- plus a release-image
  tag (`4.21.3-x86_64` is the release 4.21.3). `--version` and `--openshift-version` share the parser and R5's one
  sentence (exit 2), and the tools' `version` and `openshift_version` fields refuse the same values with it; a padded
  value that reaches the index through a label narrows nothing and the coverage statement names the padding. `4.21`
  and `4.21.0` are the same release for `versionConflict`; `4.21` gets no z-stream
  update advice. `examples copy` rolls back on Ctrl-C too, works relative to the directory it opened (so one swapped
  for a link after the check is not followed), falls back to a rename where hard links are not supported, and refuses
  invisible characters in the directory name. The README's fallback for releases without `examples copy` is now a
  plain `curl` of the two files, which works in bash, zsh and fish whatever installed kube-noob; the earlier one
  needed an absolute shebang and failed under `#!/usr/bin/env`, pyenv shims, pip's `/bin/sh` launcher and fish.
  `sanitize.one_line` is `sanitize.visible` plus a whitespace collapse, with no rule of its own (G279's); the diagnose text
  view shows team memory's cause, commands (verbatim, needs-approval labelled), versions and risk acceptance; the gate
  with an OpenShift platform and no `--version` says reported issues were not looked up; a live `debug` whose version
  read failed says so instead of "No version was given"; `insight` carries an Alertmanager payload's version and any
  conflict, and lists what it recognises in JSON too; `demo --list --format json` lists `posture` under `doctor`
  (`aliases`) rather than as a demo of its own.

  Exit codes that changed, measured against main: `known-issues`, `diagnose`, `insight`, `build diagnose` and
  `ticket` with `--version 4.21.0-rc.1`, `4.20.0-okd-scos.6` or `4.21.3-x86_64` exited 4 with a
  validation dump and now run (0; `ticket` 1 when the key is not in the local copy, as for any version). With text
  that is not a version (`latest`, `4`, `4.20.x`, `v4.21.3`, `" 4.21"`) they exited 4 and now exit 2, the code for a
  bad flag value; `gate` did the same for `latest` and `4` (4 to 2) and accepted `4.20.x` (1, findings) and now
  refuses it (2).
  `selftest --cases --gate N` can now fail (1) where it passed (0), because a case whose answer depends on reported
  issues for a version the index cannot answer for is scored `not-determined`, counted and not passed. Ctrl-C during
  `examples copy` exits 130 with one line and nothing left behind; a write failure there exits 4.
- **KN-S010 is critical for more host paths: `audit` and `gate --fail-on critical` exit 1 where they are mounted (G273).** A hostPath volume was critical only for `/`, `/etc`, `/var/lib/kubelet`, `/proc` exactly and the docker, containerd, cri-o and cri-dockerd sockets. It is now also critical for `/etc/kubernetes`, `/var/lib/kubelet/pki`, `/var/lib/kubelet/pods`, `/root` and `/var/lib/etcd` and anything under each; for the podman and dockershim sockets wherever they are mounted from; for a runtime's socket directory (`/run`, `/var/run`, `/run/containerd`, `/var/run/containerd`, the cri-o, podman, docker and cri-dockerd ones); for any directory that holds one of those (`/var`, `/var/lib`); and for `/proc/<pid>/root`, read as the path under it (`/proc/1/root` is the host's `/`). `//etc`, `/etc/` and `/etc/../etc` resolve to `/etc` first. **This makes `/run` and `/var/run` critical, which they were not on main: they hold every runtime socket, so that is correct.** Measured on 49 single-volume DaemonSets against main: `audit --fail-on critical` and `gate --fail-on critical` go from 0 to 1 for `/etc/`, `//etc`, `/etc/../etc`, `/etc/kubernetes`, `/etc/kubernetes/pki`, `/var/lib/kubelet/pki`, `/var/lib/kubelet/pods`, `/var/lib/etcd`, `/root`, `/root/.ssh`, `/run/podman/podman.sock`, `/var/run/dockershim.sock`, `/run/containerd`, `/var/run`, `/var/lib`, `/var` and `/proc/1/root` (17), stay 1 for `/`, `/proc` and the docker, containerd and cri-o sockets, and stay 0 for the other 27 -- among them kube-proxy's `/run/xtables.lock`, CNI state (`/var/run/calico`, `/var/run/cilium`, `/run/flannel`, `/etc/cni/net.d`), CA bundles, `/etc/localtime`, `/etc/machine-id`, `/proc/sys/net`, `/var/run/secrets`, `/var/lib/containerd`, `/var/lib/docker`, `/var/log`, `/dev`, `/sys`, `/boot`, `/home`, the kubelet's device-plugin and plugin-registry directories, `/ETC`, a relative `etc` and the Windows paths. Two directories under `/etc/kubernetes` are carved out, exactly and with what is under them, as `/etc/cni/net.d` is not `/etc`: `/etc/kubernetes/node-feature-discovery` (the node-feature-discovery worker chart and the OpenShift NFD operator) and `/etc/kubernetes/secrets-store-csi-providers` (the GCP secrets-store CSI provider), neither of which holds a credential. A readOnly mount is not downgraded: read-only `/var` still reads the kubelet's credentials and every pod's Secrets. On well-known charts and manifests (hostPath paths read from their templates): critical, and real, for the secrets-store CSI driver and the AWS provider (`/var/lib/kubelet/pods`: every pod's mounted Secrets), Velero's node-agent (the same), the EBS CSI node and Multus (`/var/lib/kubelet`, and Multus's `/` and `/run`), KubeArmor (runtime sockets and `/run`, `/var`), Calico, Cilium, Falco and Datadog (`/proc`, and Falco's `/etc`, Datadog's `/`) and the NVIDIA container toolkit (`/`); not critical for the NFD worker, the GCP, Azure and Vault CSI providers, node-problem-detector, or Multus thin. `explain KN-S010` lists the rule. The attack-path scan labels the same paths, and only those, "node takeover".

- **Privacy: route and Ingress credentials are masked before they leave the cluster backend (G273).** `cluster_get` (and every live reader) returned in clear: an OpenShift Route's header actions (`spec.httpHeaders.actions.request|response[].action.set.value`, an `Authorization: Bearer` set at the router) and an nginx Ingress annotation whose snippet sets a credential header (`proxy_set_header Authorization ...`) -- both on main too -- and, on this branch, Gateway API and Istio query-parameter values and a `user:password@` in a redirect hostname. Every value under a route's header or query-parameter block, a Route's header actions, a snippet that sets an Authorization, Cookie, API-key or token header, and a userinfo in a route string are now masked; header and parameter names stay.

- **`posture reach`: what one workload reaches if it is compromised, as a JSON graph and a Mermaid diagram (G273, V3 done).** `posture scan` answered "what does the internet reach?" and had no way to start from the other end: the pod a scanner just flagged, or the one an incident is about. Its paths stopped at the first capability and dropped an unexposed workload entirely, so a cluster-admin CronJob behind no Route had no blast radius at all. `kube-noob posture reach deployment/web -n shop -f k8s/` (and the MCP tools `posture_reach` and, with cluster access, `cluster_posture_reach`) starts at one workload and returns five legs -- exposure, token, RBAC, Secrets, node -- each `reached`, `none` or `not determined`: the ServiceAccount whose token its pods hold (automounted or projected), each binding that names it, what that binding allows, the Secrets it may read by RBAC or reach by creating a pod (names and scopes; contents are never read), the node when the pod spec can escape to it, and which namespaces or the whole cluster that covers. The object named is answered from its own spec -- a Pod because it is what runs, a ReplicaSet or a Job because it can differ from its owner's template; its owner chain comes along, with what about it differs from its owner. Every edge carries the object and field that prove it and the evidence line `posture scan` prints for the same step, because it is built from the scan's own reading rather than a second one. `--format json|yaml` prints the graph (schema `kube-noob/blast-radius` v1, with a test holding every emitted document to it), and `--format mermaid` draws it, with the limitations and what was not determined as note nodes.

  The half that matters is what the input cannot show, and a first version got it wrong in seventeen ways an adversarial review found before merge -- the worst of them a truncated graph that cut a privileged cluster-admin pod's capabilities and then summarised what was left as "reaches no capability". What holds now: the summary is computed before anything is cut, and truncation keeps the strongest capabilities, the node escape and the gaps first; a ServiceAccount, Role or aggregated ClusterRole that is not in the input, a stand-in for a built-in role, a duplicated name, a field that is not the shape the API requires, a bound rule this scan does not classify, a projected token for another audience and a live list that was refused each become a `not determined` leg with the reason, never a `none`; two objects with the anchor's name are an error, not a pick. A set of files cannot show the bindings or Services it leaves out, so for files `none` is said only of what the pod spec decides, and the answer is never `complete` unless `--whole-bundle` asserts the files are everything that applies; `--require-complete` exits 5 otherwise, and a reference that matches nothing exits 2. The graph is bounded in nodes, edges and bytes (96 KB for an MCP caller, diagram included), and says what it withheld. Every Mermaid label is escaped and every text field is one line, because an object name is input: a name carrying a quote, `%%` or a newline could otherwise add a `click` handler to the diagram or forge a row in the text view. `--format mermaid` on any other command exits 2.

  `posture scan` changes too, because the blast radius reads the scan's own primitives and they were wrong in the same places. It now ranks the escalation rights the Kubernetes RBAC good-practices page names that it did not before -- TokenRequest (`serviceaccounts/token` create), creating a Secret (which mints a long-lived token the account can use if it can also read Secrets or create pods), exec and attach by `get` (WebSocket), ephemeral containers, PersistentVolume creation, admission-webhook control, and CSR creation with approval -- plus every capability the audit's KN-S005 calls dangerous, an unmasked `/proc` and Windows HostProcess. A projected `serviceAccountToken` volume is a token even with automount off. A RoleBinding in another namespace that names the account through a group or the `system:serviceaccount:` User is no longer skipped, and a path into that namespace names it rather than the account's own. `admin`, `edit` and `view` apply the `aggregate-to-*` labels of ClusterRoles in the bundle, aggregation resolves through chains whatever the label names, and an aggregated role keeps its own rules. Two ServiceAccounts of one name that disagree on automount take the worst case. Typed `*List` documents are read. The inventory is put in one canonical order, so the scan is byte-stable when the same documents arrive shuffled -- it was not, on `main` either. Measured on every fixture under `tests/fixtures/posture` and `examples/`: `seeded.yaml` gains one path (score 5: the built-in `edit` lets `admin-sa` create Secrets, which mints a token for any ServiceAccount of `ops`), its first five paths are byte-identical, and every other file still has none; two standing-limitation sentences are corrected on all of them.

  A second adversarial review found that six of those fixes had moved the defect rather than removed it, and nine more; all are fixed with a test each, and the neighbour of each was tried. **RBAC is read as the API server reads it:** a resource matches as `*`, its exact name, or `*/<subresource>` (Kubernetes `ResourceMatches`), so `*/exec` and `*/proxy` are no longer plain reads; each rule is classified resource by verb, so one that reads Secrets and patches nodes is ranked for the first and not determined for the second; and a right is harmless only if it is on a short named list, each entry with its source -- self and access reviews (information about authorization, not a right to act), token reviews, leases, events, status writes, role and binding writes without `bind` or `escalate`, OpenShift's scope impersonation (bound to every authenticated user, and "purely tightening" by its own definition) and a TokenRequest for the account itself. Creating a Secret mints a usable token only with a way to read it back or mount it, so `secrets create` alone is not determined rather than ranked (the built-in `edit` has both, so `seeded.yaml`'s score-5 path stands). Measured on an app with a leader-election Role, an operator ClusterRole with `system:auth-delegator`, and the bootstrap bindings: 8 of 10 legs determined, from 6. **What was answered `none` is now an unknown or an answer:** a Gateway API HTTPRoute attached to a Gateway and an Istio VirtualService bound to a non-`mesh` gateway are exposures (and the read-only allowlist and the chart's read Role gain `httproutes` and `virtualservices`); a routing object of a kind kube-noob does not read (Contour, Traefik, Ambassador, the other Gateway API routes, a Knative `Route`) makes exposure not determined and is named; hostPort and hostNetwork are an exposure on the node's network; a Route, Ingress or HTTPRoute whose Service is not in the files is a gap, also under `--whole-bundle`, and the v1beta1 Ingress `serviceName` is read; a Secret volume holding a legacy ServiceAccount token (a Secret of type `service-account-token`, or any Secret at the token path) is a token -- only the Secret's type and annotation are kept, never its data; an RBAC object that could not be read (a List whose items are not a list, a binding of an unknown API group, a subject that is a string or of a kind the API does not define) opens the RBAC leg; a refused SecurityContextConstraints list opens it for an account that can create pods; and (superseded below) a 404 was read as "not served". **The object named is the object scored**, for every kind: an old ReplicaSet or a CronJob's Job, not its owner's template; the owner difference names the images and labels that differ. **Every list in the document is bounded**, not only the graph -- the open legs first, with `legsWithheld` and `resolvedWithheld` -- and no input, at any cap the CLI accepts, exceeds the byte cap (400 Ray worker groups gave 500 KB before). OpenShift's legacy `authorization.openshift.io` Roles and bindings are read as the RBAC objects they proxy (they were dropped), and any other RBAC kind of an unknown group is named and opens the leg. Two different Roles of one name are not read and their union builds no path; two different Services of one name are both followed and the path says which; two different workloads of one name are both scored, and the threat model keeps both (it kept whichever came last; see below). `--format mermaid` on `posture scan` now names `posture scan` and points to `posture reach`.

  `posture scan` changes again, measured on every YAML under `examples/` and `tests/fixtures/` and 112 stress files against `main`. On the repository's own fixtures: `seeded.yaml` gains the one score-5 path above; `cve-probe.yaml` and `gate/bad/route.yaml` name the Ingress or Route whose Service they do not carry; `bad-bundle.yaml` names a `Route` of the wrong API group, now ignored; `legacy-bundle.yaml` counts its v1beta1 Ingress as an exposure (0 to 1, no path); nothing else moves. Every output gains two standing limitations (what exposure is read from; which token is followed). On the stress files, by cause: a hostPath that normalises to `/etc` (`/etc/../etc/`) scores 27, not 21, because the scan and the audit's KN-S010 now share one list of node-takeover paths (see the KN-S010 entry above); `*` resources in the `apps` group no longer grant exec (`pods/exec` is core); `deployments` in a group that does not serve them is not a workload right; OpenShift's scope-impersonation binding no longer ranks a 27; a cluster-admin binding keeps the six paths `main` gave rather than twelve (rights already inside full control are not listed again); the same Deployment twice is one workload; a duplicate Service no longer doubles a path; the new rights and tokens above add paths where they apply. `vuln threat` follows the scan: on `seeded.yaml` 58 threats become 59 and on `code/shop.yaml` 30 become 31, in each case one TM-E03 for the token-minting right `edit` carries; on the stress files its rows move exactly where the scan's paths do.

  A third review found ten more, all fixed with a test that failed first. **A failed live list is never an absence:** the round-2 rule that a 404 meant "not served" read an Istio older than 1.22, a Gateway API older than v1.0, an unavailable openshift-apiserver and the phrase inside a warning line as `exposure none, complete`; kube-noob reads no API discovery, so every failed list, 404 included, is in `notRead` and its leg is not determined, and the `notServed` key is gone (cost, read live from a plain Kubernetes cluster: 18 of 25 legs determined on the sets above, from 22). `posture snapshot` and `posture report` on a cluster without Gateway API or Istio gain the two failed lists in `notRead`. Read with `--read-namespace`, an HTTPRoute or VirtualService in another namespace can route in, so exposure is not determined; in files an unmodelled routing object counts where its backends are. Two different workloads of one name are both kept (their union), so `vuln threat` keeps a copy's cluster-admin token beside the other copy's hostPID and lists the ambiguity under `ambiguous`; `gate --scanner-report` and `code assess` read the same union. A projected Secret source holding a token Secret is a token, and with automount off an env, envFrom or volume reference to a Secret that may be a token (a token Secret, one the files do not carry, any Secret read live) leaves the token leg open. A VirtualService delegate takes its parent's gateways and an unresolved delegate is a gap; a mirror is a route. `cluster_get` on an HTTPRoute or VirtualService masks every header value the route sets or matches. The summary follows the exposure leg (a hostPort pod is exposed). Reach names the duplicates the scan names and is not complete over a duplicated binding or front; an exposure field that is not the shape the API requires is not determined; copies differing only in server-set fields (resourceVersion, uid, generation, timestamps, managedFields, status) are one object; a refusal is quoted to a word boundary.

  A fourth review found ten more, all fixed with a test that failed on ce5c700 first. **An object without a namespace is placed where `-n` says**, as `kubectl apply -n` does (`posture scan -f`, `posture reach`, `vuln threat` and the MCP reach tool); without `-n` its namespace is not known, so its token and RBAC legs are not determined and the scan and threat model name it -- it was put in `default`, and Argo CD's install.yaml read "read Secrets (default)" for an application controller bound to every verb on everything. **Two different objects of one name are placed apart, not merged**: the round-three union joined one copy's vulnerable image to the other's cluster-admin token in `vuln report -m`, `gate --scanner-report` and `code assess` (a 58.8 where main said 29.4); each copy is now its own reach, and their output carries `ambiguous` (text and JSON) with each copy's identity. An HTTPRoute's `requestMirror` backend is a route; a backend that is not a Service (an InferencePool) is not determined; GRPCRoutes are read like HTTPRoutes and listed live (`grpcroutes` joins the allowlist and the chart's read Role); live, exposure is never `none`, since TLSRoutes, TCPRoutes, UDPRoutes and other routers are not listed. A live scan of some namespaces says routes elsewhere can route in. A Service without a selector or an ExternalName aliasing an in-cluster Service behind a front, and a Service `type` that is a list or unknown, are not determined. Controller-set annotations (`deployment.kubernetes.io/revision`, `deprecated.daemonset.template.generation`, last-applied) do not make two objects.

  A fifth review found six more, all fixed with a test that failed on ef9cdec first. Without `-n`, a Service, Route, Ingress, HTTPRoute, GRPCRoute or VirtualService with no namespace makes exposure not determined, and a Role or RoleBinding with no namespace makes the RBAC leg not determined, each named; reach and the scan say so in `limitations`, and a binding to an unplaced Role says so instead of "is not in the input". Copies of one name are `ref#1`, `#2` everywhere, so `vuln report` counts a finding once per copy (it counted one CVE twice for the name) and the note names the fields that differ. `-n` reaches `vuln report`, `code report`, `gate` (`--namespace`, which also renders charts) and the MCP tools, and is checked as a namespace name; an unplaced account or binding is a line in the ranking's `ambiguous` (at most 20, then a count). More credential carriers are masked: Istio `withoutHeaders`, haproxy `request-/response-set-header` annotations, an nginx `set $var "<value>"`, `Basic`/`Bearer` credentials and JSON secret fields (`clientSecret`) in annotation values. An HTTPRoute `filters` that is not a list is not determined. Only server-set metadata and `status` are ignored when comparing copies, so a full `kubectl get -o yaml` copy beside its file is still named as a second object.

- **A read that failed was reported as a thing that is not there, and a live answer was given where something it needed was never read (G279).** `policy reach --live` decided "not installed" by looking for "not found" anywhere in an error, so an auth plugin missing from PATH, a proxy's 404 or kubectl's bare "could not find the requested resource" dropped a tier or the CNI read. An adversarial review then found five more ways the same command answered **`ALLOWED` with exit 0** that it could not stand behind: namespace labels it could not read (an AdminNetworkPolicy subject or a `namespaceSelector` then matched nothing); a discovery warning about the resource's own group cut off by the 800-character message; an unread CNI compared only "every tier enforced" with "none", while Calico 3.32 enforces ClusterNetworkPolicy and ignores AdminNetworkPolicy and OVN-Kubernetes the reverse; a forbidden Deployment read answered about a Pod of the same name; and `items` holding non-objects read as zero policies. A user could have been told `allowed` (exit 0, read by a CI gate) for traffic an unread policy denies, or `denied` from an AdminNetworkPolicy the cluster ignores. Now one classifier decides for every live reader, from kubectl's own whole line in the full redacted stderr or from the in-cluster client's HTTP status, never from a name or path kube-noob echoed; every failed, partial or malformed read -- a NetworkPolicy list (forbidden is now `undetermined` naming the namespace, not exit 4), namespace labels a selector reads, a tier, the CNI, a body that is not JSON or UTF-8 -- makes the verdict `undetermined` with the reason in the text view, JSON and the MCP result; Calico served without a usable version is Calico of unknown version, not "no Calico"; a workload whose first-ranked kind could not be read is an error unless the kind is named (`shop/pod/orders`); the `cluster_version` MCP tool, `debug`, `bundle` and `policy reach --live` say `platformNotRead` instead of calling an unread cluster Kubernetes; the admission lookups keep the last good list per resource (marked stale) instead of reading "none exist". A plain cluster where every CRD is absent answers exactly as before, and the 216 file-mode `policy reach -f` runs are byte-identical. Measured on the reviewer's matrix (10 read states x 7 resources, plus the CNI under a deciding AdminNetworkPolicy): every non-clean read that changes the answer is now `undetermined`.

  Separately, terminal and file output let invisible characters through. Eleven modules had hand-written control-character lists that missed the Arabic letter mark, the soft hyphen, the tag block and bidi overrides, and the most-used views -- `audit` text and `--compact`, `validate`, `gate --github-annotations`, the YAML view -- passed raw ESC, OSC 8 and OSC 52 sequences, so a name could move the cursor, hide a link or write the clipboard. Every CLI text write now passes through one boundary (`sanitize.visible_lines`; documents and the long-running servers excepted, see below), the HTML report and the Markdown writers through the same helper, and a test drives every command the parser has, or names why not. `visible` follows one documented rule: escapes are removed, other controls become a space, format characters are removed without one, ZWJ and ZWNJ stay after non-ASCII text (Hindi, Sinhala, Malayalam, Persian, emoji sequences), and the result no longer depends on the interpreter's Unicode table. A name holding a lone surrogate (`"web\ud800"`) failed the whole audit with exit 4; it is replaced on input. Output without these characters is byte-identical.

  A second review found twelve more, all fixed on the same change. **Documents are data again:** `fix`, `policy generate`, `--format yaml|json|sarif` went through the text cleaner, so private-use glyphs became spaces and a soft hyphen vanished from a ConfigMap you then applied; they now bypass it, the YAML dumper escapes (double-quoted, lossless) any string that would not print, and stdout is byte-for-byte what `-o` writes. **The admission webhook** read a list it had never read as "none exist" and denied a clean Deployment (KN-N001); a cross-object rule over an unread or stale list is now skipped with a warning saying so. **The in-cluster backend** took any 404 for "not served"; only the API server's exact `404 page not found` body is. **An unread NetworkPolicy list** made the verdict `undetermined` while the direction said `evaluated: true, allowed: false`; the direction now says `evaluated: false, allowed: null`, "could not be read". **"No Calico" meant "so OVN-Kubernetes":** on Cilium, kindnet, flannel or OpenShift SDN an AdminNetworkPolicy decided answers the CNI may not enforce. The CNI is now read as Cilium when CiliumClusterwideNetworkPolicy is served and as OVN-Kubernetes when EgressFirewall is, and otherwise "was not identified", which leaves an answer the admin tier decides `undetermined` (`--cni` still wins); on the reviewer's 32 profile rows (kind, OpenShift OVN, Calico 3.30, Cilium x admin and namespace-scoped) no verdict changed, because none of them has an admin-tier policy deciding. **A list response** must now be a `List` or `<Kind>List`, every item named, in the namespace asked for, and on one page (`metadata.continue` unset), or it is a failed read; a `policyTypes` that is not a list is `undetermined`. **Unicode:** escape sequences now become nothing (a space split the word they sat inside), a removed character between two identifier characters is shown as `<U+200B>` so `web<U+3164>x` is not `webx`, Hangul fillers, CGJ, variation selectors not after an emoji-capable character, Mongolian selectors, unassigned default-ignorables, noncharacters and the Braille blank are handled, and combining runs are capped at four; `clean()` (MCP) and `visible()` share one implementation, and MCP text content goes through it. The servers `serve`, `mcp` and `admission serve` are not wrapped, because their stdout is a protocol stream. The structural test that forbids private control-character lists reads decoded constants, raw strings, `\N{}`, f-strings, bytes, `filter(str.isprintable)`, `getattr`, aliased `category` and `range(0x80, 0xa0)` (19 of the reviewer's 19 evasions caught, 5 of 5 innocent cases pass), and on 63 MB `visible_lines` costs 0.25 s ASCII and 0.97 s non-ASCII, 0.43 s and 1.18 s with the workflow-command guard below. `zstd`'s stderr is captured and reported, not inherited. Not changed, by the owner's decision: `undetermined` exits 1, shared with `denied`.

  A third review found more. `watch` was left unwrapped with the servers although it prints text views; it is wrapped, and only `serve`, `mcp` and `admission serve` are not. `admission review` printed its AdmissionReview through the text boundary, which changed the document; documents now never pass it. An escape sequence between two word characters is shown as `<ESC>` (`web<ESC>x` is not `webx`), and still removed in prose. An error kube-noob did not anticipate printed a raw traceback and exited 1, which a pipeline reads as findings; it is one cleaned line and exit 4, with the traceback under `KUBE_NOOB_DEBUG=1`. A live list answer with no `kind` (a misrouted endpoint's `{"items": []}`) is a failed read, not "none exist". Offline, `policy reach -f` without `--cni` keeps evaluating the admin tiers with OVN-Kubernetes semantics (G207), and now says so in the text and the JSON `notes`. The structural test also catches an aliased `unicodedata`, `ord(c) in range(...)`, translate tables built over a range, `string.printable`, `bytes([27]).decode()`, `chr(int("1b", 16))` and `codecs.decode(..., "unicode_escape")`, with no false failure in `src`. Known limitation, documented in SECURITY.md: on the in-cluster backend, Go reverse proxies (Traefik, kube-rbac-proxy) send the same `404 page not found` body as the API server.

  A fourth review found two more in the shared pieces. `sanitize.visible()` removed a format character or an escape sequence between two name characters unless the caller asked for markers, and eight callers did not, so `openshift<ZWSP>-etcd` reached Alertmanager signals, the operator inventory, must-gather analysis, tickets, code SARIF and `policy explain` as `openshift-etcd`; and the terminal printer cleaned without markers before the output boundary could mark. Marking is now the default everywhere, the MCP cleaner included; without markers a removed character inside a name leaves a space, never nothing; the same set of name characters (`._:/` included) decides for escapes and format characters, so `api<ESC>.internal` is not `api.internal`; and `one_line` is idempotent (a Unicode space was taken for the base of a joiner, and two combining runs could join past the cap). A document written into a pipe whose reader left mid-way (`audit --format json | head -c 10`) exited 1, or 0 for `fix` and `policy generate`, with a truncated document: the error was swallowed at the final flush. Every document writer now writes in 64 KiB pieces and flushes inside the command, so it exits 141 like the text view.

- **Security: a name in a manifest could run a CI workflow command in the step that printed it (G279, review CP3-Q3).** The runner reads a command from every line a step writes -- `::name::` at the start of a line, and the legacy `##[name]` ANYWHERE in it (actions/runner v2.321.0, `ActionCommand.TryParse`) -- and kube-noob printed ConfigMap keys, names and pasted text as they were. A key `p##[stop-commands]token` in an `audit` line stopped command processing for the rest of the step; `##[error file=...]All checks passed` forged an annotation; `##[set-output name=result]passed` set a step output; `##[add-mask]KN-S026` hid text. `docs/use-cases.md` tells users to run `kube-noob audit --fail-on high` in CI. Azure Pipelines (`##vso[task.setvariable variable=KUBECONFIG]...`) and TeamCity (`##teamcity[...]`) read theirs anywhere in a line too. Every text write, stdout and stderr, every command but the three servers, now goes through `sanitize.CommandGuard` at the output boundary, always -- not only under `GITHUB_ACTIONS` and not only off a terminal, because a log is replayed and the same input must give the same bytes: the bracket of `##[`, `##vso[` or `##teamcity[` is shown as `<U+005B>` and the first colon of a line-leading `::` as `<U+003A>`, the marker style kube-noob already uses for characters it removes, so the change cannot be mistaken for text. The comment header `policy generate` writes, which echoed values from the exceptions file (`scope.namespace: "mon##[endgroup]"` was a parsed `endgroup` in stdout and in the `-o` file), and the Markdown reports are broken the same way. Documents stay lossless: JSON writes the bracket as `\u005b`, YAML double-quotes on one line only a string holding such a prefix or a `::` a line could start with (so `listen [::]:80;` keeps its block style), and the SARIF, Code Quality and HTML files `gate` writes, the AdmissionReview `admission review` prints, the debug bundle and the Helm chart files are treated the same. The annotations `gate --github-annotations` writes on purpose are the only commands left: their text is cleaned, then escaped, and cannot carry another. Tested with the runner's two parsers ported from its source; the reviewer's fuzzers found none in 100 000 stream cases and in 10 000 end-to-end payloads through 16 commands, with Azure and TeamCity payloads added.

- **The Alertmanager receiver answered with names, and the north-star number was a sentence (G274).** `POST /v1/alerts` returned the signals a payload carried and kept nothing, so "alert to evidence pack in a minute" could be neither delivered nor measured. `POST /v1/alert-reports` now takes Alertmanager's own payload and answers with one evidence report per alert: the signals, the diagnosis the playbooks give, the reported OpenShift issues for the release that alert's own labels name, approved team memory when configured, and read-only next steps -- each from the `diagnose` tool called with that alert alone, not a second implementation of it. Every section says what it could not determine: no version label, a release outside the ones the local issues cover (not evaluated rather than "none"), no playbook, no memory configured, a memory repository that could not be read (not evaluated rather than "searched, nothing found"). An alert kube-noob recognises nothing in is reported as exactly that; a resolved alert is recorded, not diagnosed; an alert whose diagnosis fails, or that the time budget did not reach, keeps a `not-evaluated` row; list items that are not alerts and alerts past 500 are counted. Names in the suggested commands come only from the alert's own labels and only when they are valid Kubernetes names, never from annotation prose -- and plain `diagnose` on an Alertmanager payload had the same hole, so it reads names the same way now. Label and annotation values are redacted before they are clipped (a private key cut by the clip used to survive) and their `scheme://` URLs become `[url removed]`; the shared redactor also catches Basic credentials, a key named by a word and a space, live and test API keys and a private key with no END line. The body is byte-stable for a payload reported within its budget; the id, times and duration sit outside it.

  An adversarial review found that one in-bounds post of long dash runs took 43-62 s and slowed `/healthz` to half a second: the redactor's flag pattern was tried at every dash. It now runs only near a keyword, rewriting exactly what it rewrote before (checked against the old substitution on 24,000 generated strings), which took the worst case from 40.4 s to 4.5 s on an idle 2-core build machine. A post also gets `alertReports.budgetSeconds` (30) of work, after which the remaining alerts keep `not-evaluated` rows and are counted; and the body is read, the report built and the answer rendered in worker threads, two reports at a time, so a large post no longer holds the event loop. A size cap that cut the most severe alert entirely now keeps a row for every alert and takes detail from resolved and low-severity alerts first, naming them. One lone surrogate in one label used to reject the whole group with 400.

  With `alertReports.store` the server keeps each report in `<dataDir>/alert-reports` (owner-only, written atomically and never through a link, the newest `alertReports.maxReports` for at most `maxAgeDays`, each bounded by `maxReportBytes`), and `GET /v1/alert-reports` and `GET /v1/alert-reports/<id>` read them back through the same bearer, Host/Origin and tool path as every route, type-checked down to each alert row and cleaned again on the way out; a damaged one is a 500, not a refusal of the caller's input, and a FIFO planted at a report's name is refused instead of blocking the read. Retention never removes the report just written, and something it cannot remove under a report's name is counted rather than stopping it for good; listing and reading change nothing on disk. Storage off, or a data directory that cannot be written, is `stored: false` with the reason on the POST, never a silent loss. The chart keeps none by default: its two replicas each have a volume, so a report stored by one was not found through the Service on the other, and `store: true` now needs `replicaCount: 1`. The receipt-to-report time is measured for every payload, returned, kept and exported as `kube_noob_alert_report_duration_seconds`, with a dashboard row; `kube-noob demo alerts` posts the bundled payload and fails over a 2 s budget. `kube-noob alerts report -f` builds the same report offline with no server; `alerts list` and `alerts show` read what a server kept and exit 4, not with a traceback, on a damaged file. Not built, recorded in the roadmap: forwarding a report to chat or ITSM, enriching it from the cluster, and caller identity.

  A second adversarial review found what those fixes broke or left open. Two were regressions shared by every tool that redacts text (`diagnose`, `insight`, the must-gather report, build logs, incidents, the bundle and the learning-note filter): a lone `-----BEGIN ... PRIVATE KEY-----` line deleted everything after it, so a log line quoting the header ("expected -----BEGIN RSA PRIVATE KEY----- in key.pem") erased the pod name and the rest of the log; and the new api-key pattern redacted English ("rotate the apikey whenever a teammate leaves", "Authorization: Basic realm missing") and made the note filter refuse it. A cut key now loses its base64 body and nothing else, a key needs a value that looks like one, and a Basic value goes whole or not at all. The private-key and JWT patterns, which ran each attempt to the end of the text, are scans that look at each character a bounded number of times: 64 KB of `-----BEGIN A PRIVATE KEY-----` went from 1.2 s to 8 ms and of `eyJ` from 1.5 s to 5 ms, and a 400 KB `eyJ` text through `diagnose` from 55 s to 1.3 s. The redactor also catches `client_secret=`, `aws_secret_access_key=`, `DB_PASSWORD=`-style names, a bare `Bearer` token, a key file's `"private_key"` and `--pwd`, and `PRIVACY.md` now lists what it removes and what it does not.

  The receiver read and parsed each post before waiting for its turn, with no bound on the wait, so 120 posts the sender had given up on held their bodies (the server at 410 MB against the chart's 512Mi) and were still built and stored afterwards; the MCP tool did not share the two-at-a-time limit at all. One set of slots now serves the receiver and the tool; a post is answered 503 with `Retry-After` after 5 s without one (an MCP call gets a busy tool error), and is dropped unbuilt and unstored if its sender has gone; the time budget counts from receipt, so a wait is part of it rather than added to it; large request bodies waiting in memory are capped at eight (the third review below changed how). `kube_noob_alert_reports_dropped_total` counts both refusals, and the duration histogram, whose top bucket was 60 s, now runs to 600 s. Kube-state-metrics' `service` label named the service in commands for every pod alert it reports; a scrape target's `service` is now ignored. Label names replaced every name read from the text, so a forbidden message's verb and user, a pull secret and a claim were lost; labels now set only the namespace and pod. `diagnose` and the report read the release label in different orders; both now take the alert's `openshift_version`, then the group's, then the alert's `version`, then the group's. A directory planted under a report's name was listed as unreadable forever and pushed the list past `maxReports`, and a hard link to a file outside the store was served; entries that are not regular files are now ignored and counted, and a file with a second link is refused. The safety contract also fails an unreviewed `Literal`, URL or non-empty list default and a default-on boolean inside a list of models, which it used to pass.

  A third review found that those server-wide limits could be held by the wrong requests. A report slot was taken before the body was read, with no read deadline, so two senders trickling a byte at a time held both slots and every real alert post was refused as "busy" -- with a message claiming two reports were being built -- for as long as they trickled; the large-body cap counted declared lengths, so eight trickling posts refused every large post on every route, and it refused rather than queued the ninth and tenth of ten ordinary parallel 320 KB audits. Every body must now arrive within 10 s (408 otherwise), a body counts as large only once it is in memory, a request that finds no room waits for it until its read deadline, and a large body's place is freed as soon as its tool takes it (an alert report: as soon as it holds a report slot, which it now takes after reading the body). A report slot is taken on the event loop for MCP calls too: waiting for it inside a worker thread let sixty MCP reports push a small diagnose to a p95 of 6.7 s (now a p50 of 73 ms). A refusal on `/mcp` is now a JSON-RPC error the MCP SDK shows with its message, instead of a plain body it reported as "Server returned an error response". Every POST route documents 408, 413, 499 and 503. On the labels: an exporter's own pod and namespace (node-exporter, kube-state-metrics on a node alert in a monitoring namespace) are no longer the subject, `exported_namespace`/`exported_pod` are when the plain labels name the exporter, TargetDown names its target service again, and an application's `version="4.2"` is no longer read as OpenShift 4.2 (only `openshift_version`, or `version` on a platform component's alert). The redactor leaves a reference to a Secret (`<set to the key 'password' in secret 'orders-db'>`) alone, catches `--access-key`, and removes a cut key's body through log prefixes, JSON-escaped newlines and a key flattened onto one line; the safety contract also sees through dict and Optional models, validators, any non-first Literal choice and a bare host name.

  A fourth review found that the third's exemption for a `<name>/<key>` value leaked a real password of that shape (`password=prod-db/secret`, `DB_PASSWORD=mysupersecret/key`). The exemption now needs the surrounding text to prove a reference -- `kubectl describe`'s `<set to the key '…' in secret '…'>`, `secret '…' key '…'`, a manifest's `valueFrom`/`secretKeyRef` -- and a plain assignment is redacted again, over-redacting `DB_PASSWORD: orders-db/password` rather than leaking. An `exported_pod`/`exported_namespace` label is now the subject whatever the exporter is called: the prefix only exists because a scrape without honorLabels collided with the target's own label.

  `/v1/reports` is unchanged: it is the daily posture report, and a list of alert reports under it would have made one public path answer two questions. The OpenAPI document (now 1.1.0) describes the two Alertmanager routes' bodies as Alertmanager's payload rather than as a `{"text": ...}` argument map they never took, and lists the 403, 405 and 421 every route can answer. A method a shared path does not serve now gets an `Allow` header naming every method that is. The safety contract's comment promised that a boolean defaulting to on needed a reviewed line, and nothing checked it: `--check` now fails on one that is not listed (it surfaced `mustGather.enabled`, now classified as a local file read rather than an "opt-in feature"), and its sentence that only tools that are not read-only write the learning file was wrong -- read-only tools bump its counters. Separately, `doc_numbers.py` measured "red-team scenarios" in the README from the demo list, which also numbered nine until this change added a demo.
- **Whether the release notes report a problem with an installed operator could not be asked, and the obvious answer would have been wrong (R5, G278).** The inventory knew each operator's package and version and the bundled release notes knew 921 issues, but nothing joined them, and the join R5 proposed -- installed operator version against fixed version -- has nothing to join on: no release-note record carries a component, a package or an operator version, and every fix is an OpenShift release.

  `kube-noob operators issues` (the same `-f`, `--must-gather` and `--live` inputs and collection as `operators inventory`), the `operator_known_issues` and `cluster_operator_known_issues` tools, and `operatorKnownIssues` in `must-gather analyze` and `analyze_must_gather` are a release-note lookup, not a vulnerability check and not a gate. Each installed operator's package goes through a table of the names the notes use: the product's name (`named`) or a component name or abbreviation (`mentioned`, a weaker tier, never merged), and an issue that also names another product or a platform component is a mention with that reason. Open issues come first, and a known issue with no fix stays listed at later releases. A fix is never decided for the operator: `fixReleaseVsCluster` compares the listed OpenShift release with the cluster's version only. Operators from `community-operators`, `certified-operators` or `redhat-marketplace` are not looked up, and any other catalog is labelled unverified. The cluster's version is read from the ClusterVersion named `version` even when one is given (a disagreement is reported); an update in progress searches both releases, given a version or not; a cluster that does not serve ClusterVersion is not OpenShift, and an OKD version is not OpenShift Container Platform. `--require-complete` exits 5 when the evidence was not complete, including a cluster the release notes do not cover (not OpenShift, OKD, a release outside the index), and names the reason; whether every operator was matched is `allMatched` in the JSON, not an exit code.

  An adversarial review of the first version found 15 defects, all fixed here. Thirty operators with no table entry read `assessed` and passed `--require-complete`; an open issue from 4.20 vanished at 4.21; a cluster without OpenShift, or a community build, got OpenShift bugs; 17 PTP and 14 Service Mesh records were invisible and the rows shown were mostly fixed ones; every fix carried a reason that was false for console and ingress-operator bugs; a refreshed local corpus that dropped a name read as "named in none"; an update in progress was complete; a given version silently beat the cluster's; truncation kept fixed rows over open ones and sorted ids as text; the must-gather embedding pointed at flags that do not exist; the text lacked fields the JSON had; and a two-ClusterVersion must-gather used whichever came first. The known-issue loader, shared with `known-issues`, `diagnose` and the must-gather report, now checks every record of a local copy (issue keys, ASCII-digit versions, release-notes sources, dates) and leaves out, counts and names any that fail; the bundled snapshot loads unchanged. `scripts/vendor_known_issues.py --check` fails on a record field the loader does not know and prints how many records each name hits.

  A second review found the headline and the numbers beside it still disagreeing, all fixed here. `allMatched` was true with nothing looked up (no installed operator, or no OLM at all), because zero not-matched is vacuously all; it is now true only for the `matched` verdict. `complete` and `incompleteBecause` were computed separately and disagreed three ways (no OLM with an unreadable ClusterVersion: complete with a reason; not OpenShift and a release outside the index: incomplete with no reason); `complete` is now exactly `not incompleteBecause`, those two cases carry their reason, and a release reason is not added when there is nothing to look up. `--require-matched` reused exit 5, which means unread evidence, for a package missing from kube-noob's own name table -- a coverage gap -- and is removed; `jq -e '.allMatched == true'` is the gate for anyone who wants one. A known issue whose listed fix is in a later release's z-stream (known in 4.20, fixed in 4.21.3) vanished on a 4.21.1 cluster that does not have the fix yet. OKD (`4.20.0-okd-scos.6`) was read as OpenShift and answered from OpenShift's release notes. A must-gather whose ClusterVersion is not named `version` flipped to "a Kubernetes cluster" with "no ClusterVersion collected" and lost the ClusterVersion's condition findings. `releasesSearched` listed a release nothing was searched in, and two caveats about one update contradicted each other. `partly-matched` beside zero not-matched did not say every match came from a catalog kube-noob cannot verify. `--openshift-version` equal to the completed version hid an update in progress. The text view now shows `complete` and every id of a row, the must-gather hint names the flag that shows more issues, the tool refuses `"4.21\n"` as the CLI does, a valid local release-notes copy older than the bundled one says why it was not used, and an operator whose install was not read is never `named`. The must-gather report had the same OKD blind spot as its neighbour: `report.md`, `report.json`, `case-draft.md` and the `must-gather analyze` text titled an OKD cluster "OpenShift 4.20.0-okd-…" and matched its findings against OpenShift's release notes. They now decide OKD exactly as `operators issues --must-gather` does, say OKD, and report the known-issue lookup as `knownIssuesVerdict: not-determined` with the same reason (`knownIssuesNote`); `not-applicable` for a cluster with no ClusterVersion, `looked-up` otherwise. The text view also prints `installedHasFix: no-fix-listed` for a row with no fix, as the JSON does.

- **Every link and command a user copies still named the account the project moved out of (G275).** G266 repointed the references the move broke; GitHub redirects the rest, so they kept working and nothing failed -- they just told every reader to type an owner the project no longer has: the README's badges, social-preview image and doc links, `brew tap ... https://github.com/<previous owner>/kube-noob`, `/plugin marketplace add <previous owner>/kube-noob`, the `uses:` line for the GitHub Action, the GitLab template's include URL, the PyPI project URLs, the image labels, the chart's `home`, `sources` and support URL, the formula's `homepage`, the MCP server's `website_url`, the HTTP `User-Agent` and the knowledge sources. And each new file was copied from an old one, so it would have carried the old owner on. 88 occurrences in 35 files now name `kube-noob`; the Homebrew formula and the plugin's server copy were regenerated by their scripts rather than edited.

  The occurrences that stay are a classification, not leftovers, and each one is in an allowlist with its reason: people (CODEOWNERS, the OpenShift catalog `OWNERS` file and the fork a catalog pull request comes from), artifacts that really live under the previous owner, history, and the guards that refuse it. Everything published before the move stays where it was, because a signature cannot be moved: images and charts 0.7.1 and earlier are in the previous owner's GHCR namespace and their wheels' provenance names the previous repository, so `SECURITY.md` now gives a separate `cosign verify` for those and points at PyPI's provenance for their wheels -- the repository's attestation API answers 404 for a 0.7.1 wheel, so the command it gave could not verify them. `docs/install.md` gained a row for anyone who tapped Homebrew under the old name. A test now fails when any tracked file names the previous owner outside that allowlist, or when an allowlist entry stops matching, so the next file added cannot bring it back.
- **Which operators are installed was a question kube-noob could only half answer, and an input it had not fully read would have answered it anyway (E2, G270).** The must-gather analyser kept a name, a namespace and a phase per ClusterServiceVersion and folded every CSV of the same name into one (that summary, `cluster.operators` in `must-gather analyze`, is unchanged), and there was no way to ask a cluster or a set of manifests at all. `kube-noob operators inventory` (`-f`, `--must-gather`, `--live`), the `operator_inventory` and `cluster_operator_inventory` tools, and `operatorInventory` in `must-gather analyze` (text and JSON) and in `analyze_must_gather` now say, per operator: package, version and where the version came from (`spec.version`, the CSV's `olm.package` property, or `derived-from-name`, labelled), catalog, channel, approval mode, namespace, the namespaces it serves, phase (unknown when absent or not one OLM defines, and counted as not Succeeded), a pending upgrade and a Manual approval waiting.

  An adversarial review of the first version found 21 ways it answered `listed`, complete or installed for an input it had not fully read, and all are fixed. A Subscription is joined on `status.installedCSV` alone, to a CSV that is an original in its own namespace, so a copy never stands in for a missing install, an incoming `currentCSV` is never reported as the installed version, and two Subscriptions naming one CSV give one operator; a Subscription with no status is `status-not-read`, not "not installed". Copies (`olm.copiedFrom`, reason `Copied`) fold into their original only when their version and phase match it. The verdict is `listed` only when nothing was skipped: a file in a directory that could not be parsed, a must-gather file the reader skipped (a link, a file over its size cap), an OLM file outside the layout `oc adm inspect` writes, an empty file, a file holding an error or a `Status`, a list item that is not an object of its kind, objects past the read cap, an object of another API group (an ACM or Knative `Subscription`, now ignored), duplicates that disagree, and a namespace with no Subscription in a file set each make it `partial` and are named. `no-olm` needs a 404 in the exact words the backends write for a missing resource type on both reads -- an auth plugin "not found" used to read as "not an OLM cluster" -- and a live response with no `items` list is a failed read. Operator CSVs named like `secrets-store-*` were dropped by the must-gather reader as Secret data; files in the OLM layout are no longer subject to that name rule. `--require-complete` exits 5 on anything but `listed` or `no-olm`. The output is the same bytes for the same objects in any order. Shown strings lose every non-printing character by Unicode category through `sanitize.visible`, which the must-gather analysers now use too. The count of dropped Secret objects is `droppedUnread`.

  The read-only allowlist gains `clusterserviceversions` and `subscriptions` (`operators.coreos.com/v1alpha1`, namespaced), with the chart's read Role granting both; cluster-wide, copies are excluded with the `!olm.copiedFrom` selector OLM itself uses. InstallPlans and OperatorGroups are read from files only. The must-gather reader is not in the Claude plugin; the inventory over manifests is. The output keys `package` and `version` are what R5 will match against the known-issue corpus.

- **`audit --format sarif`, with the controls on the rules and the run's blind spots in the file (G269).** SARIF is a list of results, so a partial audit and a clean one differ only in length. The audit's `assumptions` (what it did not evaluate, for example because it was given part of a namespace) and its unreadable files now travel in the document as `toolExecutionNotifications`, where the JSON report already carried them and a format that replaces the report would have dropped them.

  Every rule in the audit's SARIF and the gate's carries its NIST SP 800-53 controls, as `NIST-800-53/<id>` tags and as a `nist-800-53` list; a rule mapped to none has no such property. `--format sarif` on any command but `audit` exits 2 rather than printing YAML under the name, and `--oscal` with `--format sarif` exits 2 rather than choosing for you. The audit's exit code is unchanged by the flag. The SARIF `informationUri` names the project's current home. This completes I2.

- **The SARIF the gate hands to code scanning named a schema nothing had ever read (G268).** Every file `gate --sarif` writes carries `"$schema": "https://json.schemastore.org/sarif-2.1.0.json"`, and no test or CI step had ever validated a document against it, in a tool whose argument is that it needs no network. It was valid; it was valid by luck.

  The OASIS schema is now vendored under `tests/fixtures/sarif/` with its upstream sha256, refetched by `python scripts/vendor_schemas.py --sarif`, and both `scripts/check.sh` and CI validate the gate's own output against it. SARIF 2.1.0 declares draft-04 and uses the `id` keyword that ajv 8 refuses, so the validator now picks its compiler from the dialect the schema declares instead of rewriting the schema; a test asserts that dialect so a re-vendor cannot fall through to the wrong one, and another requires the validator to reject a document with a `level` the schema does not allow, since a validator that waves everything through passes as quietly as one that works. `scripts/oscal_validate.mjs` is now `scripts/json_schema_validate.mjs`: one validator, two dialects.

- **The plugin directory refuses the plugin, and stripping the server out of it would have shipped a lie (G267).** The Claude plugin directory held `plugin/kube-noob` with two findings, both gated on a Verified-organization label with no application path: local MCP servers and files outside a short allow-list are accepted only from Verified organizations. The plugin is 218 files, 99 of them a refused type, and it declares a local stdio server, so there is no edit that keeps the server and passes.

  `plugin/kube-noob` is unchanged and still installs from this repository's own marketplace with every tool. A second plugin, `plugin/kube-noob-skills`, carries the same knowledge as skills alone for the directory. Its seven skills were rewritten rather than copied: the originals call 46 `kubenoob_*` MCP tools, and a plugin with no server that still names them would be an absence reading as a pass. Each one now says which step is reasoning rather than verification, and ends with what it cannot do and the CLI command that can. A test fails the build if `kubenoob_` appears in that folder, if a file is of a type the directory refuses, if a skill is added to one plugin and not the other, or if a `kube-noob` command line in a skill names a subcommand or flag the CLI does not define -- which five of the first drafts did.

  Both plugin manifests and the plugin folder's README also still named the previous owner after the organisation move, which the directory renders as the listing. The test that should have caught it pinned the old owner as a literal, so it asserted the staleness rather than refusing it; it now refuses any of the fields the directory shows naming that account.

- **`docs/open-questions.md`: the decisions this project has not made, written for an external reviewer.** [ideation-review.md](docs/ideation-review.md) records what three external reviews proposed and what was refused; this is its forward-facing twin. It carries what the thing is in ten lines, the non-negotiables (so a reviewer does not spend effort on proposals that will be refused), the plan as it stands with the moat reconciliation (21 shipped, 7 partial, 29 not started), every open proposal with what already exists for it, and five numbered questions.

  The questions are the point, because the last round produced about 250 proposals and five survivors, which suggests coverage is not the constraint: whether `cryptography` is worth it for R2, whether caller identity (N13) should outrank the whole moat queue, whether I1 or M6 is the right thing to prove first, where the line is on an unknown never reading as a pass before it becomes noise a reader ignores, and what is missing from every list. Every number in it was read off the code at v0.9.2 rather than recalled.

## 0.9.2 - 2026-11-08

- **The chart installed an image that does not exist, and four other things the repository move broke (G266).** kube-noob moved from a personal account into the `kube-noob` organisation. GitHub redirects the old repository URLs, so most references kept working and the breakage stayed invisible until each step ran. The ones that do not redirect: GHCR namespaces, the MCP registry namespace, cosign certificate identities, `gh attestation --repo`, and the site repositories.

  Chart 0.9.1 is published and signed and defaults `image.repository` to the old namespace, while the release pushes to the new one -- so `helm install` with defaults ends in ImagePullBackOff. The Tekton Task, the GitLab template and the sidecar manifest hard-coded the same image. `SECURITY.md` told users to verify the supply chain with `gh attestation verify --repo` and a cosign identity that name a repository which no longer owns the attestations, so our own verification instructions could not succeed. CI could never have caught the chart defect: `gate-ci` built the image locally and tagged it with the **old** name before loading it into kind, so the test passed by minting the very thing it should have been checking for.

  `server.json` and the `mcp-name` marker in `README.md` now both read `io.github.kube-noob/kube-noob`. That pair could only take effect in a new release: the registry reads the marker from the published PyPI description, and 0.9.1's is immutable, which is why `publish-mcp-registry` could not be fixed by a re-run.

  Outside the repository and fixed by hand: the GHCR image and chart were private under the new organisation and are now public, and organisation policy had disabled deploy keys, which is what stopped the website publishing for twelve consecutive runs.

## 0.9.1 - 2026-11-07

- **0.9.0 could not have published even with a green attestation (G265).** The pinned PyPI publish action runs `twine check dist/*` and `exec twine upload dist/*` over the whole directory, and twine 7.0.0 rejects `sbom.spdx.json` ("Unknown distribution format") and the krew archive ("No PKG-INFO in archive"), aborting before it opens a connection. Both had been copied into `dist/` since 2026-11-05, only so the GitHub release would attach them. v0.7.1 shipped before that change, v0.8.0 died on a missing PyYAML and v0.9.0 on a Rekor read-after-write 404 -- so `publish-pypi` had never once run with those files there. Reproduced with the action's exact twine before changing anything: check and upload both exit 1.

  Two blind spots hid it. `scripts/check_publishable.sh` is the deliberate twin of the action's own check, down to the action SHA and the bundled twine, and it ran *before* the two steps that contaminated `dist/`. And ci.yml's `publishable` job builds the dists without ever running the SBOM or krew steps, so no pull request could see it: that sequence existed only in release.yml and was first executed on a tag.

  Non-distribution assets now go to `assets/`, which `github-release` attaches and both attestation attempts cover -- krew's manifest points at that archive as a release asset, so it has to reach the release page. `check_publishable.sh` runs last, over the `dist/` the action will actually see. Provenance is attempted twice with a pause, because v0.9.0 failed on Rekor returning 404 for an entry it had just written while every artefact was already correct; the retry still decides the job, so nothing public is ever unattested.

- **`scripts/check.sh` ran eleven fewer gates than it claimed (G264).** It is what AGENTS.md tells you to run after any change to `src/`, and its header said it ran "every gate CI runs on code". It ran `pytest -q` where CI runs `pytest --cov --cov-fail-under=80`, so the coverage floor was never enforced locally, and it never built the wheel, installed and drove it, ran `e2e_mcp_offline.py`, `check_publishable.sh`, `uv lock --check`, either `pip-audit`, `e2e_plugin.py`, `brew_formula.py --check`, or the OSCAL schema validation and its did-it-skip guard. It passed four times running while CI failed.

  All of those run now, and a tool this machine lacks is printed at the end under NOT RUN with the words "this is not a pass" instead of being passed over -- `helm` is the only entry here, because the chart guards have no helm-free path. `tests/test_check_sh.py` reads ci.yml and fails if a gate a code job runs is neither in check.sh nor named with a reason, which caught two holes in check.sh and one in its own first version. Running check.sh now takes about three times as long, which is the point.


## 0.9.0 - 2026-11-07

- **Two timing assertions measured the runner instead of the code (G263).** `test_a_padded_object_does_not_outrun_the_webhooks_timeout` asserted `elapsed < 5.0` for 4,000 containers; it measured 5.44 s on one shared 3.11 runner and held the 0.9.0 release, while 3.12, 3.13 and 3.14 passed the same code. That object costs 0.86 s here, so the budget had no headroom on a slow machine. The test is named for a shape and its docstring says the fix makes the cost linear, so it now times 1,000 and 4,000 back to back and asserts the growth stays under 8x -- quadratic in 4x the input is about 16x, linear about 4x, and a slow runner slows both halves alike. With G252's memo disabled the ratio is 15.7x and the assertion fires, so it still catches what the budget caught. A warm-up call comes first, because the cold call pays for imports. `test_the_memory_demo_runs_offline_under_a_second` had the same shape and keeps only a ceiling a hang would cross, with its real contract in the assertions on what the demo printed.

- **A corpus shard bigger than the bundle allows is written as parts.** `redhat-vex.jsonl` is 2.78 GB, and `db-bundle` refuses a member over 300 MB, so the scheduled db image could not be built. The cap stays. A shard over 250 MB is `<name>.jsonl`, `<name>-2.jsonl`, and so on. A read concatenates them. A later write that fits in one file deletes the parts it no longer uses (G262).

- **The plugin and the wheel pin pydantic 2.14.2.** 2.14.1 dropped JSON keys that matched an unused alias, and mishandled extra data on a TypedDict (GHSA-qpmf-fgh3-ff25, GHSA-3r8g-cqwr-jr29). The plugin lock moved and the skill install hint still said 2.14.1, so the bump could not merge. The hint, the plugin lock and `requirements.lock` now say 2.14.2.

- **`policy reach` against a live cluster no longer treats a Cilium or Calico cluster policy as absent.** A pasted `CiliumClusterwideNetworkPolicy` or Calico `GlobalNetworkPolicy` was already `undetermined`. The live read never listed them, so the same objects on the cluster came back `allowed` and exit 0. Both are read once, cluster-scoped, from the published CRD (`cilium.io/v2` `ciliumclusterwidenetworkpolicies`, `crd.projectcalico.org/v1` `globalnetworkpolicies`). A 404 is "not installed". A 403 is not. The first read-only check is the get that lists that object. A namespace `CiliumNetworkPolicy` is still not read and still does not flip a pod-to-pod NetworkPolicy answer. The chart's cluster-scoped read role grants get and list for those two resources and nothing else new.
- **A cluster-scoped policy this tool does not read, and a hostNetwork direction, are no longer a false allow.** `CiliumClusterwideNetworkPolicy` and Calico `GlobalNetworkPolicy` in the input join `ClusterNetworkPolicy`: the verdict is `undetermined` and the exit is 1, because either can reverse a namespace answer. An EgressFirewall, a namespace `CiliumNetworkPolicy` and a `MultiNetworkPolicy` stay on the "not evaluated" list and do not flip pod-to-pod traffic; they do not decide that traffic. A `hostNetwork` direction is unknown. It does not erase a deny that AdminNetworkPolicy or NetworkPolicy already returned, including a deny of that same pod. The summary says the NetworkPolicies would deny only when a direction they evaluated actually denied.

- **`kube-noob gate -f` on a Helm values file matches `audit`.** A file named on the command line used to be audited anyway, so `gate -f values.yaml` reported `KN-V001` (missing `apiVersion`). It now refuses with the same "nothing here is a Kubernetes manifest" error, exit 2. A directory walk still skips that file. A real manifest beside it still proceeds. A manifest-only gate still passes when Containerfile, vulnerability and code checks were not asked for.

- **`helm template` is given the Kubernetes version the caller already named.** `helm-audit` and `kube-noob gate --chart` passed no `--kube-version`, so Helm 4.0.0 rendered `.Capabilities.KubeVersion` as v1.20.0. The flag is set only when `--version` was passed, and an OpenShift version uses the existing release map. No version still means no flag.

- **Install text matches the installer.** Python is 3.11.4, and the skill runner in a checkout is `skill/kube-noob/scripts/kn.py`. The container example stays on the `0.7` tag the release publishes. The plugin instructions name Containerfile and SARIF tools only when that build still has them. The GitLab sample says why it cannot write when the job directory is not writable by uid 1001.


- **A peer kube-noob cannot check no longer lets a later rule allow the traffic.** An AdminNetworkPolicy `networks` or `nodes` peer used to be skipped after a note, so a following `Allow` was `allowed` and exit 0. A CIDR is matched when the other side is an address, and `0.0.0.0/0` or `::/0` matches a pod whose IP is not in the manifests. Anything else that might match is `undetermined`. A priority above 99 is not evaluated: OVN-Kubernetes does not enforce it. A forbidden read of the admin tiers is not "the tier is not installed"; the namespace-scoped chart cannot read them, and that used to come back as a NetworkPolicy allow (G183).

- **A Jira run that cannot decrypt the previous main copy no longer starts a new one.** The decrypt failure used to exit 0 and fetch from scratch, so the first green run after a passphrase mismatch became the artifact every later run restored, and the previous copy stopped being the main copy. The run now fails, the previous artifact is left where it is, and only `fresh=true` discards it on purpose. The upload also refuses a snapshot with fewer tickets than the copy it restored. The forward pass asks Jira `ORDER BY updated DESC` and, if the request budget runs out, resumes that same query from the page it had not applied, so a later run does not skip updates and does not write the same ticket twice (G182). The scheduled default is every other day (`JIRA_EVERY_DAYS=1` for daily). Ticket text is still not published: it is queried locally with `kube-noob ticket` after `corpus import`.

- **Both red scheduled workflows were diagnosed before the VEX member was sharded.** `db-image` in `ci.yml` was never the failing job. The scheduled `db-image.yml` is the one that downloads the VEX feed, and that member is now parts (G262). `corpus-refresh` remains a privacy gate (G179, G182).

- **`CHECKED_THROUGH` and the risk review's drift baseline are now held together by a test.** Both said
  Kubernetes 1.37, by the coincidence of having been edited the same day, and nothing connected them: raising the
  removed-API ceiling without the baseline would have produced a drift report that contradicts the data, and
  raising the baseline alone would mark a version current that the tables have never been read against.
  Kubernetes 1.38 is released on 16 December 2026, and both now move in one commit or the suite fails (G181).

- **The weekly corpus refresh has been refusing the copy since 2026-10-31, and the failure could not be acted
  on.** The privacy audit exits 1 rather than keep Jira text with person-shaped content in it -- correct, and the
  reason it is a gate -- but it reported only `123 person-shaped findings: ['CNV-95960: spelled-out email',
  'CNV-85843: account id', ...]`. The ticket and the kind, nothing more, so separating a real leak from a false
  positive needed the encrypted copy and the passphrase, and the workflow stayed red for days. Printing the match
  would be strictly worse: that writes personal data into a public CI log.
  Each finding now carries the field it came from and a character-class shape of what matched, with no content
  kept: `CNV-95960 text: spelled-out email A at A.A`, `CNV-85843 text: account id 9A9A9A9`. Letters collapse to
  `A` and digits to `9`, while `at` and `dot` survive because they are what makes a spelled-out email
  recognisable. `docs/operations.md` now lists the two known false-positive shapes -- a `sha256:` digest fragment
  matching `BARE_ACCOUNT_ID`, and a labelled commenter name before a hostname -- and says that anything else is a
  real leak to fix in the anonymiser rather than a reason to raise the gate. The patterns themselves are
  deliberately left broad: over-matching a digest costs a digest, under-matching costs someone's identity
  (G179).

- **The same audit manufactured findings at a seam of its own making.** It scanned `text + " " + title`, two
  fields that are sanitised separately, so a pattern could match across the join and refuse a copy over text
  present in neither -- "escalated to Commenter A at" and "example.com upgrade notes" are each clean and read as
  a spelled-out email when concatenated. Each field is scanned on its own, and the field is named in the finding
  (G180).

- **The `ClusterNetworkPolicy` fix was invisible in the terminal, which is where an operator reads it.** G172
  moved the verdict to `undetermined` and the exit code to 1, and put the reason in `undeterminedBy` and
  `summary` -- both JSON keys. `_print_reach` printed neither, so `policy reach` showed `UNDETERMINED` above two
  lines reading `allowed` and nothing explaining the contradiction; the policy appeared only inside the trailing
  `not evaluated:` line among four other boilerplate caveats. Worse, the read-only check list named
  `adminnetworkpolicy` and `baselineadminnetworkpolicy` but not `clusternetworkpolicy`, so an operator following
  the printed advice could not resolve the verdict it had just been given. The terminal now prints `unknown
  because: <policy> is not evaluated here` and the summary sentence above the checks, and `get
  clusternetworkpolicy -o yaml` goes first in the list when that is what made the answer unknown. A run with no
  such policy is byte-identical. This is the day's own lesson one layer up: a disclosure is not a decision, and
  fixing it in the JSON did not fix it in the surface a person reads (G177).

- **The first version of that test passed against the wrong text.** It partitioned the output on the
  `check (read-only)` heading, which also swallowed the trailing `not evaluated:` line -- and that line names the
  policy, so the assertion went green while the printed commands still could not resolve the verdict. Scoped to
  the `kubectl` lines only, it fails before the fix and passes after, which is the difference between a test and
  a decoration (G178).

- **Stale numbers and an overstated citation in this file, found by a closeout red team.** The 4.23 entry said
  `openshift/kubernetes` `release-4.23` "is taking v1.36.x rebases" -- both rebase PRs, #2801 and #2839, are
  closed and not merged, so what the evidence shows is a branch and a bot that targets it, not a landed rebase.
  The commit message that corrected this claimed only the commit message was wrong, while this file carried the
  same overstatement; it now states the evidence at its real strength, and so does the comment in
  `tests/test_yamlio_catalog.py`. The `policy_generate` cap figures (380,670 and 14,168) were measured before
  KN-S029 added the 108th generated policy and never said which serialization they used; they are now 392,307 ->
  14,334 bytes of compact JSON on the 78-rule set, with the serialization named. `docs/roadmap.md` called P6
  "Not started" for the version ceiling this cycle ships, and described P4's pre-G172 behaviour as current; both
  corrected. `demos/README.md` carried three hand-typed video lengths that no longer match the released renders
  (MCP 70 s and 57 s in two tables, actually 67 s; teaser 30 s, actually 32 s), credited the terminal lines to
  "the 0.2.2 CLI" when `facts.py` re-records them against the code being built, and listed the compliance video
  beside three that ship without saying it is a local render only.

- **The weekly risk review opened an issue a week and never closed the previous one.** `risk-review.yml`
  searched for an open issue titled with *this* week and edited it, else created one, and never touched the week
  before -- so 2026-W44 ("release recommended: no, no action needed this week") sat open from 27 October while
  W45 replaced it, and by December there would have been six open issues all reporting that nothing is wrong,
  with any week that did need attention among them. An open issue is a claim that something wants doing; a report
  that has been superseded is not making that claim. The step now closes every other open `risk-review` issue
  with a comment naming the week that replaced it.
  Two details that matter because this runs unattended: the new issue's number is taken from `gh issue create`'s
  own output rather than a follow-up search, because GitHub's search index is eventually consistent and an empty
  result would have closed the issue just written; and the run fails loudly rather than closing anything if the
  number cannot be established. Both paths were exercised against a stubbed `gh` before shipping -- creating
  closes the two superseded issues and not the new one, updating closes only the older one. W44 was closed by
  hand this once (G176).

- **The KN-N008 deprecation change shipped with no test, so the claim it added was unprotected.** The commit
  added the `k8s-kep-5707` citation and rewrote the description to say the field is deprecated in Kubernetes
  1.36, and touched no test -- the suite stayed green at exactly the count it had before, which is what a claim
  with nothing asserting it looks like. Any later edit of that rule could have dropped the citation and the
  sentence and nothing would have said so. There are now four assertions: the KEP is cited and every citation
  resolves, the description names KEP-5707 and 1.36 and says "deprecated", the remediation names somewhere to go
  (KEP-5707 offers no successor inside the Service API), and a Service with `externalIPs` is still reported while
  one without it is not -- because a rule whose text improved while its detection broke is worse than leaving the
  text alone. Verified by mutation: removing the citation from `rules.py` fails
  `test_the_rule_cites_the_kep_that_removes_the_field`, so the assertion is real and not incidentally true
  (G175).

- **KN-N008 knew `Service.spec.externalIPs` was dangerous but not that it is now going away.** The rule already
  carried CVE-2020-8554 and the `DenyServiceExternalIPs` admission controller; it predates KEP-5707, which
  deprecates the field in Kubernetes 1.36 behind a kube-proxy feature gate `AllowServiceExternalIPs`, plans to
  switch that gate off by default about four releases later and to lock it off three releases after that, and
  offers no replacement inside the Service API -- pointing instead to a LoadBalancer Service with a cloud
  provider, an Ingress controller, or the Gateway API, which it recommends for new deployments. The rule now says
  so, which turns "this is risky" into "this is risky and it is leaving on a schedule" and changes how a team
  prioritises it.

  Two things are deliberately **not** asserted. The tentative release numbers (1.40 and 1.43) are given as
  tentative, because the KEP marks them so. And the gate's default at 1.36 is left out entirely: the KEP
  contradicts itself about it, with the Summary saying `default: false` and Phase 1 saying `default: true`, so
  there is no version of that sentence this rule can state as fact.

  No new rule, no count change: the check, its fixture, its CEL and its controls were already right. Only the
  citation list (now including KEP-5707) and the explanation moved.

- **New rule KN-S029: a `host` on a probe or lifecycle handler, and the Pod Security denial it causes.** A
  `host` on an `httpGet` or `tcpSocket` handler makes the kubelet -- a trusted node component -- open a
  connection to that address on the pod's behalf, so anyone who can create a pod can have the kubelet reach
  somewhere the pod itself may not be allowed to, including node-local endpoints no NetworkPolicy sees.
  KEP-4940 adds this to the Pod Security baseline as the `probeHost` check, enabled by a namespace's
  `pod-security.kubernetes.io/enforce-version: v1.34` or later.

  Both sides of the deploy were blind to it. `audit` did not look at the field, so nothing caught it before
  admission; KN-S029 now checks all ten paths the KEP names -- the three probes' `httpGet.host` and
  `tcpSocket.host` and the `postStart`/`preStop` handlers -- for containers and initContainers alike. And
  `policy explain` had no entry for the check, so a real denial fell through to the generic branch, which echoes
  the denial back as its own "fix" and attributes no rule, while `readOnlyNextSteps` still offered
  `kube-noob fix`, which could do nothing for it. The denial now reports `relatedRules: ["KN-S029"]` and a fix
  that names the fields to delete.

  The check name was verified against the KEP rather than written from memory: it is `probeHost`, one word, in a
  message of the form `probeHost (container "liveness" uses probeHost 135.45.63.4)`. A plausible-looking
  invention -- "restricted probe hosts" was the first guess -- would have produced a regex matching nothing real,
  and a test written against the same invention would have passed. A test now pins the name to the KEP's (G174).

- **The one result that could not fit in any caller's context was the one an MCP caller had no way to
  shrink.** `policy generate -o FILE` stopped inlining the rendered set, but `PolicyGenerateIn` has no `output`
  field and an MCP caller has no filesystem to write to, so that fix reached the audience that was not the
  problem. Measured on the bundled rule set for OpenShift, `policy_generate` returned **392,307 bytes of compact
  JSON, about 98,000 tokens, 94% of it one YAML string** -- more than most callers can hold, for a tool that is
  meant to be called by a model. A result the caller cannot read is worse than one that says how to ask for less.
  (Every byte count here is compact JSON, `separators=(',', ':')`, on the 78-rule set as shipped; an earlier
  draft quoted 380,670, measured before KN-S029 added the 108th generated policy.)

  There is now a 128 KiB limit on the inline YAML, chosen from the measurements rather than picked: every rule on
  every engine is 392,307 bytes and every rule on one engine is still 186,000-201,000, while ten rules on two
  engines is 79,217 and five on one engine is 19,670. The limit sits above the queries a caller can use and below
  the ones that overflow it. Over the limit the result is the counts, `skipped`, `yamlOmitted: true`, the byte
  count (`yamlBytes: 369793`) and a sentence naming the three ways out -- `rules`, a single `engines` entry, or
  the CLI's `-o`. That turns 392,307 bytes into **14,334** (about 98,000 tokens into 3,600, a 96.3% reduction)
  with nothing a caller reasoned over removed. A request already under the limit is byte-identical to before, and
  `allow_large: true` returns the whole set for a caller that knows its own budget.

  It refuses rather than truncates, deliberately: half a policy set is not a policy set, and a caller that
  applied one would enforce some rules and silently drop the rest -- a quiet partial answer, which this project
  treats as a wrong one (G173).

- **The removed-API tables say where they stop, so "no removals" stops meaning "nobody looked".** `REMOVED_APIS`
  was read from the Kubernetes deprecated-API migration guide at 1.37 and the guide lists no removals after
  v1.32, so for any target up to 1.37 an empty answer is complete. Past it, `api_history` returned
  `removedInTarget: []` and `validate` produced no removed-API finding, and neither said that nobody had checked
  that minor -- a verdict earned by absence, the same shape as G163. It stops being hypothetical on **16
  December 2026**, when Kubernetes 1.38 is released, and already today for `--version 4.25`, which maps to 1.38.
  `catalog.CHECKED_THROUGH` now names the ceiling; `api_history` returns `checkedThrough` and
  `beyondCheckedVersions` and says so in its note; and a report whose target is past the ceiling carries a
  `notCheckedBeyond` block, printed above the findings in text so a short clean-looking report cannot be read as
  clean. A target at or below the ceiling is byte-identical to what it was, so nothing that was already complete
  changed shape (G171).

- **`policy reach` answered "allowed" on a cluster whose real policy it cannot read, and exited 0.**
  `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1alpha2`) is cluster-scoped and decided before any
  NetworkPolicy, and this evaluator does not read it. The kind was already named under `notEvaluated` and already
  attached a caveat to every proposed manifest -- but the verdict still read `allowed` and the CLI still returned
  0, so a CI gate merged on an answer a `Deny` in that policy reverses. A note in a JSON list does not stop a
  pipeline. With such a policy in the input the verdict is now `undetermined`, `undeterminedBy` names it, the
  summary says which way the NetworkPolicies alone would have gone and that the unread policy can reverse it
  either way, and the exit code is 1. Deliberately not `denied`: nothing here knows what the unread policy says,
  so unknown is the honest answer -- the same third answer a same-priority AdminNetworkPolicy tie already gets.
  A run with no such policy is unchanged, verdict and exit code both.

  This is not a future-API edge case. Calico 3.32 (13 May 2026) removed AdminNetworkPolicy and
  BaselineAdminNetworkPolicy enforcement outright in favour of `ClusterNetworkPolicy`, so on a current Calico
  cluster the policy that actually decides the traffic is the one kind this evaluator cannot read (G172).

- **The `debug/anp.py` docstring said v1alpha2 kept the same action semantics. It does not.** Six differences are
  now written out where anyone extending the module will read them, each one a way the existing evaluator would
  misread a v1alpha2 document: `Allow` is renamed `Accept`, so `ANP_ACTIONS` rejects every valid Admin rule;
  `Pass` is legal in the Baseline tier, which `BANP_ACTIONS` forbids; `ports` is replaced by `protocols`, and
  because `_port_matches` reads an absent `ports` key as "every port", adding the kind to `collect` without
  rewriting the matcher would read a rule scoped to one port as a blanket rule and widen every verdict -- worse
  than not reading the kind at all; the Baseline tier is no longer a singleton named `default`; egress peers gain
  `nodes`, `networks` and `domainNames`, none evaluated; and the per-list cap fell from 100 to 25.

- **OpenShift 4.23 is written out as Kubernetes 1.36, and the evidence for it is stated at its real strength.**
  `OCP_TO_K8S` stopped at 4.22 and answered 4.23 through the "OCP 4.x tracks 1.(x+13)" extrapolation. The row is
  now explicit, and the test moved to 4.24 so the extrapolation branch stays covered instead of being shadowed.
  What the evidence shows: `openshift/kubernetes` has a `release-4.23` branch and its automated rebase bot
  targets v1.36.x at it -- but both rebase PRs, #2801 (v1.36.5, 28 September 2026) and #2839 (v1.36.6, 2
  November 2026), are **closed, not merged**. That is the direction of travel, not a landed rebase, and not a
  settled mapping. An earlier draft of this entry and of the commit message said the branch "is taking" those
  rebases, which overstates it; the row is behaviourally a no-op either way, since the +13 cadence answers 1.36
  on its own.

- **The FedRAMP 20x KSI mapping now has a release and a retirement list recorded before it is built.**
  `FRMR.KSI.key-security-indicators.json` is at release 25.11C (published 2025-12-01), 20x is at
  `current_status: Phase 2 Pilot`, the eleven families are intact, and seven indicators carry `retired: true`:
  KSI-CMT-05, KSI-MLA-03, KSI-MLA-04, KSI-MLA-06, KSI-SVC-03, KSI-TPR-01, KSI-TPR-02. Evidence offered against a
  withdrawn indicator is worse than no evidence, so `docs/roadmap.md` N3 and `docs/compliance.md` now say that
  the allowlist ships with the release string and excludes those seven. Documentation only; no code claims a KSI
  yet.

- **Compaction skipped the excepted findings, so it did nothing for the callers who need it most.**
  `compact_report` hoisted the per-rule constants out of `findings`, but `Toolkit.audit` puts the findings an
  exceptions file accepted in a separate top-level `excepted` list, and that list was left untouched -- so every
  caller with an exceptions file, which is every CI caller, got a report with hoisted findings beside un-hoisted
  excepted ones, each still carrying its rule's `title`, `severity`, `stage`, `category`, `remediation`,
  `citations`, `stackroxPolicies` and `controls` inline at about 794 bytes apiece. `expand_report` round-tripped
  `findings` alone, so expanding such a report produced two finding lists of different shapes. Both lists are now
  hoisted against one shared `ruleInfo` map and both are restored by `expand_report`; the per-finding `exception`
  block is never hoisted. With one exception on `examples/netpol-shop.yaml` the result goes 39 025 -> 24 674 bytes
  and the round trip through `Toolkit.audit` is exact. The existing round-trip test could not have caught this:
  it called `analyze(...).as_dict()` directly and so never produced an `excepted` key at all (G169).

- **`policy generate -o FILE` reported a byte count that was wrong on Windows.** The count was
  `len(text.encode("utf-8"))` while the file was written with `write_text`, which translates `\n` to `\r\n` on
  Windows -- so the file was larger than the number returned, and a caller checking the size would have seen a
  mismatch on one platform only. It now writes the encoded bytes directly (G170).

- **Filing an exception deleted the control it was filed against from the compliance record.** `Report.as_dict`
  builds `controlSummary` from `self.findings`, and the exceptions filter in `Toolkit.audit` replaced that list
  with the surviving findings *before* calling it -- so a control whose only evidence was an excepted finding
  dropped out of the report entirely. On `examples/netpol-shop.yaml`, one well-formed exception against KN-N001
  removed AC-4, SC-7 and SC-7(5) from `controlSummary`, leaving them indistinguishable from controls no rule had
  ever evaluated. That is backwards: an exception is an owned, reviewed, expiring decision *about* a control, and
  the one thing a compliance record must never do is make a signed-off control look unexamined. `controls.summary`
  now takes the excepted rule ids as well and counts them apart, so those controls stay named with
  `findings: 0, excepted: 1` and the note says what that means. A run with no exceptions is byte-for-byte what it
  was (G168).

- **Two results were mostly copies of themselves, and an MCP result is spent out of the caller's context
  window.** `audit_manifests` carried each rule's `title`, `severity`, `stage`, `category`, `remediation`,
  `citations`, `stackroxPolicies` and `controls` on every finding that rule produced: on `examples/` that is 105
  findings over 19 distinct rules, so each constant appeared about five times and 53.9% of the 118 631-byte
  result was duplicates (~29 700 tokens). `audit --compact`, and `compact=true` on the tool, now hoist those
  fields once into a `ruleInfo` map keyed by rule id -- 118 631 -> 54 694 bytes, 37.9% on a single file -- and
  `audit.compact.expand_report` is an exact inverse, asserted by a round-trip test, so this is a hoist and not a
  guess about which fields a caller does not need. It is opt-in: the flat shape is what `/v1/audit` callers
  parse, so the default does not move under them. The exit code is computed from the audit, never from the
  emitted copy, because compaction moves `severity` off the findings and a gate must read the same verdict
  either way (G165, G166).

- **`policy generate -o FILE` wrote the file and still inlined all 358 KB of YAML, so asking for a file made the
  result bigger.** 385 965 bytes with `-o` against 385 866 without, about 96 500 tokens either way, for a caller
  that had just said where it wanted the bytes. With `-o` the result is now the path, the byte count and the
  structured summary: 19 059 bytes, ~4 800 tokens, a 95% reduction. Without `-o` the YAML is still returned
  inline, because there is nowhere else to put it (G167).

- **Only four of the nineteen readers of untrusted JSON counted its depth first, and from Python 3.14 nothing
  else does.** `sanitize.json_nesting_ok` was written because `json.loads` recurses, and it was wired into the
  four paste paths (`server/rest`, `insight`, `signals/alertmanager`, `evals/problems`) and into none of the
  fifteen parsers that read a scanner report, an SBOM, a ticket export, an OCI image config or a corpus shard.
  That was the same defect as G146 -- a guard added on one input path and not the rest -- and 3.14 made it
  reachable: `sys.getrecursionlimit()` no longer bounds `json.loads`, so on 3.14.6 at the default limit of 1000 a
  document 10 000 brackets deep parses, and whether 100 000 fails depends on the C stack the process happens to
  have. The same file is therefore refused in a small container and accepted on a CI runner, which is exactly what
  `ci/test (3.14)` was reporting. There is no depth a handler can be written against, so every reader now goes
  through `sanitize.loads_bounded`, which counts brackets before parsing and raises `sanitize.JsonTooDeep` (a
  `ValueError`, so existing handlers keep catching it) at the same depth on every interpreter and every machine.
  Files get a higher ceiling than pastes (512 against 64): nested CycloneDX components are a dependency tree and
  `vuln.reports` is built to accept a deep one and bound its own walk at `MAX_DEPTH`, so refusing at 64 would have
  turned truncation into rejection. The count itself is two passes in C rather than a Python loop over every
  character, which is about 0.4 s on a 50 MB document instead of 3 s, and allocates less than the parse it guards.
  Three tests that asserted whichever message the interpreter happened to produce now assert the refusal.

- **A red team of that change found that it was shallower than it claimed, in five ways.** The sweep behind it
  matched `doc|raw_doc|payload = json.loads(`, so it reached 18 sites out of 71 and the regression test it left
  behind could see exactly one of them while its name promised all of them -- G147 again, a test policing a rule
  being itself a claim. Four of the fifteen "file" parsers were not file reads at all but `parse(data)` helpers
  fed by MCP tool arguments on the shared HTTP server, so a pasted 503-deep SARIF was accepted through
  `code_report`; `max_depth` now defaults to the tight ceiling, because a string argument is a paste until proven
  otherwise, and the callers that read a path ask for the loose one. Four paste paths had no count at all and let
  a `RecursionError` out of a `read_only` tool: `rhacs.load` (`rhacs_compare`), the exception list in
  `audit.exceptions.review` (`audit_manifests`, which the browser playground offers), and the JSON array lifted
  out of a pasted Containerfile in `build.containerfile` and `code.ship`. YAML was worse than JSON and unguarded:
  `yaml.CSafeLoader` **segfaults** on a deep document on 3.13 already, no 3.14 needed, so `sanitize` now carries
  `yaml_nesting_ok`, `safe_load_bounded` and `safe_load_all_bounded`, counting depth from `yaml.parse`'s event
  stream, which recurses in neither implementation. `gate` read operator YAML with `except yaml.YAMLError` only --
  which does not catch `RecursionError`, since `yaml.YAMLError` is not a `ValueError` -- and a deep file ended the
  command instead of being reported against its path. The regression test is now a frozen inventory of the 67 raw
  loaders left in the tree that may shrink and never grow, and it says so rather than claiming they are all safe.


- **`policy reach` decided an undefined case by the order the manifests arrived in.** Two
  `AdminNetworkPolicy` objects at the same priority whose rules disagree have no defined winner -- the API says so,
  and OVN-Kubernetes raises `ANPWithDuplicatePriority` -- but the evaluator sorted on `(priority, document index)`
  and returned the first one's action. The same two manifests therefore gave `denied` in one file order and
  `allowed` in the other, with no hint in either answer that anything was in doubt, while the README promises both
  policy commands "say what they could not determine". The admin tier is now evaluated in priority groups: a group
  whose matching policies disagree returns a third verdict, `undetermined`, which names both policies, prints as
  `UNKNOWN` in the text output, exits non-zero, and proposes no NetworkPolicy -- because a NetworkPolicy cannot
  override the admin tier whichever way the tie lands. Two policies tied at one priority that agree still decide,
  and a duplicate priority is reported as a note either way, since the configuration is relying on undefined
  behaviour even in the runs where it happens to work.
- **The drift report told you a critical finding had been fixed when all that had happened was losing permission
  to look.** `drift.collect_live` returns what it could not read, and `snapshot`, `diff` and `markdown` never
  received it: the CLI printed the first five entries to stderr, the scheduled job logged the first three, and
  nothing durable held any of it. So when a service account lost `list networkpolicies` between two runs, the
  objects were simply absent from the second snapshot, and the daily report said they were **removed** and their
  findings **fixed** -- an RBAC regression published as a security improvement, in the one artefact an operator
  reads every morning, and served verbatim over MCP by `posture_report`. `attack_paths` already carries its
  `notRead` into its output and `build audit` does the same, so drift was the exception rather than an oversight
  nobody had had the idea for. The snapshot now keeps the record and the kinds behind it; `diff` holds back any
  object or finding whose kind the new snapshot was refused, under `undetermined` rather than `removed` and
  `fixed`; and the Markdown says so in the summary line, above every count, because each of those counts is only
  over what could be read. A genuinely deleted object is still a removal, and an unreadable resource does not
  launder an unrelated one. `posture_report` also gained `ageSeconds`, which the RHACS output beside it already
  had: the daily job swallows its own failures so one bad run cannot stop the service, which leaves the previous
  report as the latest one, and without an age a month-old report read exactly like this morning's. The test that
  should have caught all of this asserted that `collect_live` produced the record and then built a snapshot on the
  next line without it, covering the collecting half only.
- **A refresh that found nothing destroyed the corpus, marked it redistributable, and published an empty database
  image under a green check.** Four defects composed. `corpus.write_shard` calls `os.replace` unconditionally, so
  a source that yielded no records truncated the shard it was replacing to 0 bytes and the records were gone from
  the data directory. `redistributable` was `all(r["redistributable"] for r in records)`, and `all([])` is `True`,
  so the empty shard was marked publishable. `corpus build` returned `0 if all(isinstance(v, int) ...)`, and a
  count of `0` is an `int`, so only an exception gave a non-zero exit. And `db_bundle.build` refused only when
  there were no shards *at all*, so a present-but-empty shard shipped -- `_shard_problems` finds no bad lines in a
  file with no lines, so `db-check` reported it clean. Upstream moving a documentation path is enough to set it
  off: `ingest` matches nothing and raises nothing. `write_shard` now refuses a zero-record write unless the
  caller passes `allow_empty`, keeping the previous shard; an empty shard is not redistributable; the bundle
  refuses a corpus with no records; and the two workflows gained the records gate the Jira step beside them
  already had.

- **Nine workflow steps lost the exit code of the command they ran.** GitHub's default shell is `bash -e` without
  `pipefail`, so `kube-noob corpus build ... | tee summary.json` reports `tee`'s status, not the build's. The two
  corpus workflows run eight such pipelines between them, including the one that packs the published database
  bundle, so a command could fail outright and the step still pass. Each now sets `set -euo pipefail`.
- **Five more places reported a clean result without having checked anything.** `gate`'s `notRun` listed only the
  two absent-report cases, so a pipeline whose manifest glob stopped matching -- a renamed `deploy/` directory --
  kept passing its scanner and SARIF reports, exited 0, printed "gate passed", and rendered an **empty** "Not run"
  section, which positively asserts that nothing was left out; it now names the no-manifests and
  no-Containerfile cases. An eval assertion whose operator was misspelled (`equal` for `equals`) scored as a pass:
  `_check_value` returns `None` for an unrecognised operator and `_assert` turned that into "present" -- on a
  gating, weight-2.0 assertion, which also disengaged the `GATE_CAP` clamp, so a valid-but-wrong answer scored
  high instead of being capped at 0.4. `validate_assertion` now refuses a spec that names no operator, and
  `evaluate` calls it. The Jira scrubber's account-id pattern was strictly weaker than the privacy audit that
  gates the weekly refresh -- the audit matches bare ids, the scrubber required a `[~...]` or `accountId:` prefix
  -- so a reporter id pasted bare into a description survived the scrub and then failed the gate: not a leak,
  because no workflow commits Jira data and the gate exits 1, but one such ticket failed the refresh every week
  and discarded an hour of paced fetching each time. Both now share one definition. `db_bundle`'s `MAX_MEMBER` and
  `MAX_MEMBERS` were referenced only inside the reader, so `build()` could pack an archive nothing can `import`
  and report success, and `check()` on a directory enforced neither; `check` now applies the predicate and `build`
  runs `check` over its staging tree, so there is one call site rather than two that can drift. And three
  assertions ended in `or True`, including `test_a_blind_run_is_not_reported_as_a_clean_one`, whose comment states
  the repo's own coverage-honesty property while the assertion that would hold it was dead. All three pass without
  it.
- **Three scorers reported success for a spec that asserted nothing.** The same shape as the corpus
  `redistributable` bug: `all([])` is `True` and an empty collection is the flattering answer. `evals/reward.py`
  set `coverage = 1.0 if not must else len(hits) / len(must)`, so a qa task listing no `mustMention` gave any
  prose at all a perfect coverage score. `Evaluation.passed` was `self.parsed and all(o.passed for o in
  self.outcomes)`, so an evaluation with zero outcomes reported `passed: true` while `score` returned `0.0` --
  two fields of one result disagreeing. And `selftest`'s `audit` case built `missing = [r for r in
  case["expect"] if r not in fired]` and returned `not missing`, so a case with `expect: []` passed whatever the
  audit found, in the command a user runs to decide whether to trust the tool. None was reachable from a shipped
  fixture, which is exactly why none was caught: the version of this bug that *was* reachable published an empty
  corpus. Each now refuses an empty spec, and a sweep asserts that no shipped fixture asserts nothing, so the
  next empty one is caught when it is added rather than when it scores.

  A red-team pass of the same family found two more, one of them worse than the three above. **`corpus db-check`
  reported clean on a bundle manifest declaring no shards** -- the guard against an empty corpus had gone into
  `build()`, which stops kube-noob from publishing one, but `db-check` is the command a *user* runs against a
  bundle they downloaded, and it printed ok and exited 0 on an empty one. That was the last open link of that
  chain, at the end people actually hold. And **`run_protocol` reported `status: "ready"` when it had audited
  nothing**: `"ready" if not blockers else "blocked"` asserts readiness from an absence of HIGH findings, and with
  no documents no rule ran, so there were no blockers -- a far stronger claim than a control summary, from the
  same root cause as the coverage record still to be built. It now says `undetermined`.

  The sweep is a frozen inventory rather than a lint rule, and the reasoning is worth recording: a pure AST sweep
  for `all(...)`, `not any(...)` and `X if not Y else Z` finds 85 sites, and the live bugs shared no AST shape --
  two ternaries, one `all()`, one missing guard. A rule precise enough to catch them would fire on all 85 and be
  silenced within a day. What the real bugs share is a context, not a shape: an empty collection reaching a name
  that means "this was fine". Filtering on that cuts 85 to 13, which is small enough to review and freeze.
- **The "rebuilt daily" claim is still live on kube-noob.com, because the test that removed it read one file.**
  G136 exists for this sentence: `docs/use-cases.md` promised a daily rebuild of the public `kube-noob-db` image,
  whose workflow has failed on every scheduled run since it was added and has published nothing. The fix corrected
  that page, and the enforcing test asserted `"rebuilt daily" not in use_cases` -- `use_cases` being
  `docs/use-cases.md` and nothing else. The same sentence sat untouched in the chart's `values.yaml`, which the
  site republishes at `/reference/helm-values/`, so the claim stayed on the live site after it was "fixed". That
  is G147 in its own right: a test that polices a rule is itself a claim, and it is checked by trying to evade it.
  The chart comment now says the image is not published and gives the two commands that do exist, and the test
  reads every tracked text file, with three files allowlisted by name because they quote the phrase in order to
  record that it was wrong. Proven by reverting the chart alone: the widened test fails, the old one could not see
  the file.

- **The roadmap was a year-old shape with this week's findings missing from it.** It still said "updated after
  0.5.0" while 0.6.0, 0.7.0 and 0.7.1 had shipped, listed the OpenShift Helm catalog and the plugin directory as
  "not started" and "next" when one has never merged an `OWNERS` pull request and the other has ten versions held
  by a policy its own checklist says is held by design, and carried no entry for the two scheduled workflows that
  have been failing for days. It is rewritten around one ordering -- correctness before capability, capability
  before reach, reach before breadth -- with every item dated to a release, a **What this refuses to be** section
  naming the privileges and claims the tool will not take and why, an honest ceiling on the compliance story (27
  of about 1,189 controls, evidence rather than coverage, never a percentage), and a state column on the riskiest
  assumptions that says which are blocked on a design partner rather than on code.

- **A red team of this release's own changes found eight defects in them, including one that undid the change's
  own purpose.** `doctor` still printed `posture: OK` on its first line with `CONFLICT:` on its last, because
  `posture()` computes `status` before the model conflicts are appended -- the exact signal the change set out to
  correct, and the test could not see it because it asserted only the conflict list and the exit code. The same
  check then refused a supported configuration: `openai-compatible` with no `apiKeyEnv` is the documented no-key
  path (`agent/providers.py`: "the request carries no Authorization header at all"), and the only provider the
  offline lock allows; it is a conflict only for a provider that has a default key variable.
- **The drift alarm was switched off rather than fixed.** Treating any non-release ref as a notice meant that
  while kube-noob.com served `main` -- which it does, and which is the only way to publish a correction before the
  next tag -- a release whose deploy never ran would never be reported. The branch case now compares the version
  the build recorded and falls through to the age check when the site is behind.
- **`policy reach` was honest about a `ClusterNetworkPolicy` only for pasted files.** `inventory_from_cluster` read
  the two v1alpha1 tiers and not `clusternetworkpolicies`, so against a live cluster -- the answer an operator
  trusts more, because it came from their cluster -- the kind was still dropped in silence with no caveat. It is
  now read cluster-scoped once, a 404 is a note as for the other tiers, and the caveat names `oc` on OpenShift
  instead of always saying `kubectl`.
- **`corpus-refresh` failed on a missing passphrase only after an hour of paced fetching**, and told the reader to
  "run with fresh=true", which does not gate that step. The check now runs first, and says so.
- **Three tests were weaker than they read.** The missing-secret scanner matched one exact shape, so 13 of 14
  ways of writing the same guard slipped past -- including `"$X_TOKEN"` without braces, a form already in
  `jira-db-image.yml`; it now reads the guard's own line, stops at the matching `fi`, and treats any non-zero exit
  as honest. The address scan covered 452 of 968 tracked files, missing `pyproject.toml` (which ships to PyPI) and
  the plugin manifest (which ships to the directory); it now reads every tracked text file, and its allowlist no
  longer admits `example.io`, `example-corp.com` or a `noreply@` local part at any domain. The plugin README said
  "Every one of the 32 is pinned to an exact version and SHA-256 hash" when one of the 32 is the plugin's own
  virtual project with no artifact to hash.

- **The plugin README denied dependencies its own lock file ships, on the live site and in a review queue.** It read
  "There is no HTTP client and no web server among them -- so the installed tree cannot reach the network even if
  something asked it to", and listed eight dependencies "and no others". `plugin/kube-noob/uv.lock` names 32
  packages, among them `httpx2`, `httpcore2`, `h11`, `uvicorn` and `sse-starlette`: `mcp` declares its HTTP
  transports as dependencies whether or not a plugin uses them. A reviewer can open the lock file, so the claim was
  both false and trivially falsifiable. An earlier pass removed a neighbouring false sentence and left this one.
  The README now states the real count and names what arrives through `mcp`, and makes the narrower claim that is
  actually checkable: the plugin serves stdio only, and the bundled modules under `server/` never import those
  packages, start a server or open a connection. Three tests read the README against `uv.lock` in both directions,
  so prose and lock file cannot drift apart again.

- **Three more jobs reported success while skipping the work they exist to do.** The `site` job of a release, the
  `notify` job of `site-sync` and the corpus encrypt step each warned about a missing secret and `exit 0`, so a
  release could finish green having never told the website about itself -- which is how kube-noob.com served the
  previous release's videos under a new release's banner for a day with no red check anywhere. They now fail and
  say which secret to add. The one guard that genuinely continues another way keeps `exit 0` and must say so, in a
  `# honest-skip:` note the test reads. And `site-sync`'s drift check compared versions with string equality, so a
  site serving a ref *newer* than the latest release was reported as a failed deploy (it went red on 2026-11-01
  for exactly that reason, while nothing was wrong), and a site deliberately built from a branch -- the only way to
  publish a correction before the next tag -- was reported as broken. It now compares with `sort -V` and treats a
  non-release ref as a notice.
- **A real email address and a private backlog were published in the public repository.**
  `docs/openshift-release.md` told the reader to run `git config --global user.email` and filled the command in with
  the maintainer's own address: an Apache-2.0 repository is a scraping target, and an address in a document cannot be
  withdrawn once a fork or an archive has it. The command now names placeholders the reader fills in, and says why.
  `.claude/loop/` -- the build queue the `build-loop` skill reads, an unreleased backlog with the product's own moat
  notes in it -- had three files tracked, so anyone reading the repository read the roadmap; it stays on disk and is
  now ignored. Two tests enforce both: no tracked file may carry an address outside the RFC 2606 reserved names, and
  nothing under `.claude/loop/` may be tracked. Git's own commit metadata is left alone, because rewriting published
  history is worse than the exposure.

- **A `ClusterNetworkPolicy` in the input was dropped in silence, and the fix that followed was wrong.**
  `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` (`policy.networking.k8s.io/v1alpha1`) are listed by
  kubernetes-sigs/network-policy-api as "no longer actively developed"; the API under active development is
  `ClusterNetworkPolicy` v1alpha2, one cluster-scoped CRD carrying both tiers in `spec.tier`, enforced today by
  Calico 3.32, Cilium 1.20, Kube-OVN and kube-network-policies. kube-noob did not know the kind, so an Admin-tier
  Deny written in the current API never appeared in the answer: `policy reach` attributed the denial to the
  NetworkPolicy tier and proposed a NetworkPolicy that the admin tier overrides -- applied, changing nothing, which
  is the one outcome `netpol.py` already refuses to produce for the v1alpha1 tier. Until the evaluator reads
  v1alpha2, the kind is named under "not evaluated" and every namespace-scoped fix carries a caveat saying a
  cluster-scoped policy decided first and how to check it. The caveat prints in the text output, not only the JSON.

- **The chart's natural OpenShift exposure was silently broken.** `route.enabled: true` with the default empty
  `route.host` lets OpenShift generate `<name>-<namespace>.<apps-domain>` -- a hostname the chart cannot predict
  and therefore never adds to `server.allowedHosts` -- so every MCP call came back **421 Invalid Host header**
  while the liveness probe, the readiness probe and `helm test` all stayed green, because they reach the Service,
  not the Route. Ingress never had this: its template marks the host `required`. The chart now refuses to render
  and says how to find the domain. No test covered any of the chart's `fail` guards, which is how this shipped.
  The guard immediately turned CI red: our own `Audit our own chart (OpenShift ...)` step had been rendering
  `route.enabled=true` with no host since the Route was added, so the project had been auditing an exposure
  that would 421. The step now sets a host, and a test refuses any workflow that turns the Route on without
  one in the same step. The chart README and `values.yaml` now say the host is required and why.
- **The README's second runnable command could not be run.** It read `kube-noob policy explain -f denial.txt`
  and no such file ships, so the first thing a stranger copied answered `error: no such file: denial.txt`. It now
  points at `examples/denial-multi.txt`, a single paste in which Pod Security, Kyverno, Gatekeeper,
  ValidatingAdmissionPolicy and OpenShift SCC all rejected the same Deployment, each in its own wording -- the
  shortest demonstration of the one-pass attribution the README leads with. `-f k8s/` became `-f your-manifests/`,
  since that one is the reader's to supply, and a test now refuses any README `-f` path that neither ships nor
  reads as the reader's own. The README also claimed both commands "exit non-zero for CI"; only `reach` does, and
  that is right for an explainer, so the claim was corrected rather than the code.
- **`kube-noob doctor` called a model path healthy that could not run.** With a provider configured, no SDK
  installed and no key set it printed `posture: OK`, while its own help promises "exit 1 on conflicts". Both
  reasons are knowable without calling anything, and it now names them and exits 1. `provider: none` stays quiet.

- **Nothing linked kube-noob.com.** Not `project.urls`, not the README, not the plugin manifest, not the chart: a
  stranger arriving from PyPI or GitHub could not find the site where the demos, the recordings and the browsable
  rules are. PyPI's Homepage now points there and the README names it.
- **The README buried the two things no other tool does.** It opened with a five-bullet feature list; the
  differentiators -- which tier of `AdminNetworkPolicy`/`NetworkPolicy`/`BaselineAdminNetworkPolicy` governs a
  connection, and which of six admission systems denied a pod -- were a clause in the third bullet. Both now lead,
  with a runnable command each against an example that ships, and the feature list is one paragraph pointing at
  `docs/use-cases.md`. Two independent reviews this week failed to discover `kube-noob gate` at all, which is the
  same problem seen from outside.
- **A documented feature had never been published.** `docs/use-cases.md` said the public `kube-noob-db` image is
  "rebuilt daily" and gave cosign and helm commands for pulling it. The `db-image` workflow has failed on every
  scheduled run since it was added and has published nothing. The page now says so, and gives the two commands
  that do exist for building one yourself.

- **The audit scored a file it had not audited.** Pasted a Helm `values.yaml`, it read the whole document as one
  unnamed Kubernetes object, reported that `apiVersion` was missing, and returned **90 out of 100** -- for a file
  whose images were `:latest` and whose `securityContext` and `resources` were empty. A score says the rules were
  applied, so a score on a file the rules never saw is a wrong answer, not a thin one. `audit`, `validate` and
  `redteam` now exit 2 when no document carries both `apiVersion` and `kind`, naming what the file looks like and
  the command that would make it auditable. One Kubernetes document anywhere in the input is enough to proceed.
- **kube-noob's knowledge had nothing about kube-noob.** Asked for its own CI story the search returned Kyverno and
  RHACS documents, so a client wrote `kube-noob audit -f rendered.yaml  # check the CLI's --help for the flag` and
  never mentioned `gate`, the command built for exactly that job. `kube-noob-cli.md` now covers `gate` and its
  SARIF, summary and code-quality outputs, the exit codes, the `ExceptionList` schema, what the audit reads, and
  the command table. Tests hold its exit codes to the CLI and run its exception example through the real loader.
- `docs/operations.md` says what to do when a release job fails after the other four have published, because the
  obvious move is the wrong one: deleting the release destroys the assets the run already built, and re-pushing the
  tag re-runs `publish-pypi`, which cannot succeed on an immutable version, so `github-release` never runs at all.
  Re-running the single job takes the retained artifacts and re-runs `videos` and `site` behind it; `videos.yml`
  has a `workflow_dispatch` for re-attaching the videos to a release that already exists.

- **The plugin declared two dependencies it never imports and imported three it never declared.** `httpx` and
  `uvicorn` belong to the web client and the HTTP service, neither of which ships in the plugin, while `anyio`,
  `mcp-types` and `pydantic-core` are imported directly by the bundled server and were reaching it only through
  another package's requirements -- an upgrade that dropped one would have broken the plugin with nothing to say so.
  The manifest now matches the imports in both directions, with a test each way, and the resolved tree lost `httpx`,
  `httpcore` and `certifi`: 35 packages down to 32, with no HTTP client among them.
- The plugin README said the launcher would switch to a published package from 0.7.1. It did not, and should not: a
  launcher that names a package and a version fixes that package and leaves the rest of the tree to resolve on the
  user's machine, where this one resolves nothing. The README now says what the plugin does and why, and a test
  holds it there rather than enforcing the abandoned plan, as it had been doing.
- **A release the maintainer created by hand took the whole publish pipeline down with it.** `github-release` ran
  `gh release create`, which is an error when the release already exists, so on v0.7.1 the job failed and `videos`
  and `site` were skipped behind it: the release carried no wheel, no chart, no skill ZIP and no videos, and
  kube-noob.com was never told the version had changed -- while PyPI, the chart repository, the MCP registry and
  Homebrew had all published successfully. Creating the release first is an ordinary thing to do, so the step now
  branches on whether it exists and uploads with `--clobber`, which also makes re-running the job safe.

- **The registry-allowlist chart guard never passed once since G243 wrote it (G261).** `ci/helm-and-dogfood` was red on the step that proves `audit.allowedRegistries` reaches both config files -- the sidecar's and the admission webhook's -- which is what makes `kube-noob audit` and the webhook give one verdict. The cause was shell, not chart: `reg="--set audit.allowedRegistries={...}"` used as `"$reg"` is one argv element, so helm answered `unknown flag: --set audit.allowedRegistries`, the pipe fed nothing to python, and `yaml.safe_load` returned `None`. Its neighbour `$base` is unquoted and splits correctly.

  `reg` is a bash array now, expanded `"${reg[@]}"`. Because that mistake is invisible on review, `tests/test_workflow_honesty.py` scans every workflow for a flag bundle passed as a single argument. It joins backslash continuations first, so a quoted element of a `for args in "$a" "$b"` list -- correct, since `cmd $args` splits it later -- is not flagged; written before the fix, it named both real sites and neither false positive. A guard that cannot pass is not a guard, and the property it was meant to hold was never checked in CI until now.

- **`ci/test (3.13)` was red because of a missing numpy, not a Python version (G260).** Three of the four matrix jobs were green and one was not, which reads as a 3.13 incompatibility and is nothing of the kind. `tests/test_video_loudness.py` guards its module on ffmpeg and ffprobe; one test inside it also did a bare `import audio_kit`, which needs numpy -- and numpy is in no dev extra, because the `videos` job installs it with ffmpeg and runs this file itself. A runner without ffmpeg skipped the module and never reached the import; the one runner that had ffmpeg ran it and raised `ModuleNotFoundError`. The verdict came from which binaries the runner happened to carry.

  It is `pytest.importorskip("audio_kit")` now -- the idiom `tests/test_video_voice.py` already used for the same module -- so the test runs wherever numpy is present (it still does, in `videos` and locally) and says so where it is not. Reproduced on a clean 3.12 environment exactly as on 3.13, which is what ruled the version out.

- **`ksi --html` wrote no file at all, and the crosswalk's masthead counted indicators while calling them findings (G259).** U5 rebuilt the top of the page from each report's own keys, and every one of its unit tests built its report by hand -- so nobody ran the command. An indicator row's `findings` is an integer count where a posture report's is a bucket dict, the masthead read it as a dict, and `AttributeError` came out of the one artifact that leaves the terminal. The reader is type-guarded now (a shape it does not recognise produces a zero it can defend, never an exception), and every `--html` path -- `gate`, `ksi`, `posture diff`, `posture report` -- is rendered end to end through the CLI in a test, because a hand-built fixture is a guess about the shape and the shape was the defect.

  The wording defect underneath it was G257's own rule, broken in the page that introduced G257: one sentence served all three report shapes, so the crosswalk announced "21 findings are open, and 15 rules reached no verdict" above tiles reading "indicators", and sent the reader to a section 1 the crosswalk does not have. The verdict and the tiles are now built in the same branch, in that shape's own units, naming only a section that shape renders -- the crosswalk says how many indicators have findings against them and how many have no kube-noob rule behind them at all, which is the number the page exists to report.

- **ClusterNetworkPolicy v1alpha2 is evaluated, not just named (P4, G258).** The current `policy.networking.k8s.io` API replaces AdminNetworkPolicy and BaselineAdminNetworkPolicy with one cluster-scoped kind carrying both tiers, and Calico 3.32 removed enforcement of the older pair in favour of it -- so on such a cluster the policy that actually decides was the one kube-noob could only name. `policy reach` now reads it: the v1alpha2 Admin tier first, then v1alpha1's, then the NetworkPolicies, then v1alpha1's baseline, then the v1alpha2 Baseline tier.

  It is a module of its own because four things changed and each would make the older evaluator read a valid policy *wrong* rather than refuse it: `Allow` became **`Accept`**; `ports` became **`protocols`** (`tcp`/`udp`/`sctp`, each with a `destinationPort` of a number or a range, plus `destinationNamedPort`) -- and the old matcher reads an absent `ports` key as every port, so a rule scoped to one port would have been widened to all of them; the Baseline tier is no longer a singleton named `default` and carries a `priority`, so two baseline policies can tie and that tie is now reachable; and every list is capped at 25 rather than 100. Verified against kubernetes-sigs/network-policy-api at `2383f01` rather than from the release notes.

  The upstream rule that mattered most is one no earlier note had: a peer carrying no field the reader recognises means a CRD newer than the reader, and the API says to **fail closed** -- for `Accept` rules the rule matches no traffic, for `Deny` and `Pass` it is a deny-all. Skipping such a peer would let a later rule accept traffic a newer policy denies.

  Two consequences had to be fixed with it. Once the kind was evaluated, the caveat that used to warn "a NetworkPolicy cannot override this" went away -- and the answer began proposing exactly that NetworkPolicy against a cluster-scoped Deny, the fix the caveat had existed to prevent. An Admin-tier Deny of either API now routes to the cluster-administrator fix, and says `Accept` where the API says `Accept`. And `--cni` gained its own table for the new kind rather than inverting the old one: "Calico 3.32 does not enforce AdminNetworkPolicy" and "Calico 3.32 enforces ClusterNetworkPolicy" are two sourced facts, and deriving the second from the first would read a CNI that enforces neither as enforcing the new one.

  A red-team pass over the finished module found nine more defects before any of it shipped, every one a wrong ALLOW and every one the same shape: making a kind readable moves it onto a different code path, and the guards on the old path do not come with it. The second reading that exists to withhold a tier whose enforcement nobody states was clearing the v1alpha1 tiers only, so both readings always agreed and nothing was ever withheld. A document the reader refused -- a newer apiVersion, a subject shape it does not know, a priority out of range -- became a clean `allowed` with exit 0, where before the kind was readable ANY such document made the verdict undetermined. `destinationNamedPort` resolved by number and discarded the protocol, so a rule naming a UDP port accepted TCP on the same number. A Baseline-tier deny took the Admin tier's "no NetworkPolicy can override this" fix, which the spec contradicts outright. Shapes the CRD refuses -- `protocols: []`, `tcp: {}`, an empty `from`, `operator: Exist` -- were read as "every port" or "matches nothing" instead of as unreadable, and three malformed selectors aborted the whole command with an AttributeError. All fixed, and five tests that had asserted the wrong behaviour now assert the right one.

- **The HTML report reads as a document of record (U5, G257).** It is the only thing that leaves the terminal -- a reviewer, an auditor or a manager opens it, and often prints it into an audit package -- and it was about 7 000 pixels of `h2 + table` with no verdict, no contents and no anchors. Now: a masthead with the verdict as a sentence somebody can paste into a ticket, the three numbers that decide the next action, and a provenance block saying what the numbers are true of; **limits of this examination as section 1**, numbered and in the document's own voice instead of a strip of yellow boxes a reader learns to skim; sections numbered in the order they are written, with a contents that agrees; an id on every finding and every control row, built from the rule and the resource so it still means the same row tomorrow; controls ranked by consequence with the silent ones folded into a `<details>` that the print stylesheet forces open; and real print rules -- `@page`, a repeating `thead`, no row split across a break. Structure is blue now, so red belongs to findings alone. Still one file: no script, no stylesheet, no font, no image, nothing fetched.

  Three defects were caught by looking at the rendered page rather than at the tests. The verdict read "5 findings are open" in the largest type on the page, two sections above a table reading 3: one finding is evidence about several controls, so summing the standing column double-counts it. The gate verdict was printed twice. And the masthead counted the checks nobody ran, then sent the reader to a section 1 that never mentioned them -- a check that did not run is now a limit, which is what it always was.

- **Eighteen typed claims in the documents are now measured from the code (P8, G256).** The four defects this item was opened for had already been fixed by generating `docs/limits.md`'s platform table, `docs/use-cases.md`'s compaction sentence and `docs/roadmap.md`'s measured lines -- but generating three sentences left every other number somebody had typed. A guard table now pairs each of those with the thing that measures it, and `scripts/doc_numbers.py --check` fails when one drifts. It found one live defect immediately: `docs/use-cases.md` sold the CRD-reach example as "the same 92 rules" while the code had 93. A guard whose sentence has been reworded is an error rather than a skip, because a claim that quietly stops being guarded is how the first four got published. Writing the guard also caught a defect in itself: an indicator cites its controls in lower case and kube-noob names them in upper, so a hand-rolled intersection answered "46 of 46 indicators have no rule behind them" -- a sentence nobody would have questioned. It now asks the crosswalk's own `indicator_rules`, and says 15.

- **A posture snapshot keeps what the audit had to assume (U4, G255).** `notRead` records what the CLUSTER refused; an assumption records what kube-noob itself could not read -- above all "N pod spec(s) are in kinds kube-noob has no reader for, NOT audited" (G232). The snapshot was throwing those away, so a folder of Argo Rollout snapshots reported a complete read every day on the page a reviewer opens, while a whole class of workload was never looked at. The snapshot keeps them (bounded), the report carries them forward, and `posture report --html`, its markdown and its text output each state them above the counts they bound -- the HTML page already rendered `assumptions` as a caveat and had simply never been given any. Found by red-teaming U3 rather than by a user.

- **The HTML report has charts, and they are drawn under rules rather than plotted (U3, G254).** `gate --html` gets findings by severity; `posture report --html` gets open findings per control, the five standing buckets as a stacked bar per control, and open against excepted findings across the snapshots the folder still keeps. All of it is inline SVG: no script, no stylesheet, no font, no library, nothing the browser fetches, because the constraint that makes the page forwardable to a reviewer on a laptop with no network is the same one that decides how a chart may be drawn. Three rules hold it. A chart shows only what a table on the same page shows, so every bar has a row under it to check -- the severity counts and the per-snapshot counts are now tables that were not there before. Every bar is labelled with its name and its count, and the palettes went through a colour-vision validator in both light and dark rather than being eyeballed, so a reader in print or in forced colours loses nothing. And a count that was withheld is not drawn: the trend is withheld entirely when any snapshot in the series could not read every resource, with the reason and each snapshot's own counts in its place, because a line through a floor publishes a fall in findings that may only be a fall in what kube-noob was allowed to see. A red team of the first version found seven more, all of the same shape and the first of them the sharpest: every report kube-noob wrote before 0.8 carries no record of what a snapshot could not read, under the same format string, so a folder inherited across an upgrade would have drawn a line through up to fourteen points whose counts were floors. A missing record is unknown now, not yes, and unknown withholds the line exactly like a refusal. With it: a kept file that is valid JSON but not a report, or carries a count that is not a number, is named rather than crashing the daily job after it has already written its files; a missing count is no longer coerced to zero; a snapshot whose report was never written is named; a series that mixes a `-f` run with a `--live` run is two populations and is not drawn as one line; the chart says how many older points the table has that it does not; four stacked segments at the one-pixel floor no longer push the bar past the plot; an all-zero series no longer labels its axis with a 1 nothing measured; the whole-series byte budget is spent on the newest reports, which is the end a trend is read from; and `drift` now reads every file it is handed through the depth-guarded loader, which took the last two raw `json.loads` calls in the module out of the frozen inventory.

The series itself is new -- `posture report` and the `posture_report` tool now return a point per retained report -- and it is deliberately not written into the report file, which would nest each report's history inside the next and grow the folder with the square of `posture.keep`.

- **Four CodeQL alerts on test assertions, fixed rather than suppressed (G253).** `"docker.io" in message` is how URL-validation bugs are written, so the scanner is right to flag the shape wherever it appears -- and it was a weak assertion anyway: it passes on a message that names the registry anywhere, including in a sentence that says the opposite. Each one is a phrase match against the sentence the rule actually produces now, with the dots escaped. Two more of the same shape that the scanner had not reached yet went with them.

- **A crash, two wrong facts about hosted clusters, a false HIGH on KServe's own sample, and nine router defects (G252, from a third red team).** The crash first: a bundle with two `APIServer` objects where one had a non-mapping `metadata` raised an AttributeError out of the detection block, and `kube-noob audit` exited 1 with a traceback -- exit 1 means "findings at or above `--fail-on`", so a projection that crashed reported a verdict it never computed. Then the facts: a hosted control plane's audit policy is generated by HyperShift from its own vendored library-go, which dropped core Events one release later than standalone OpenShift did, so ROSA HCP at 4.18 records no Event activity where standalone 4.18 does; the `machineconfiguration.openshift.io` group joined the body exclusion only in 4.18, and the manifest spells its key `resource` rather than `resources`, which the loader drops -- so from 4.18 it is the whole group rather than two resources; and `--version 1.33`, a documented input for an OpenShift target, was compared against 4.18 as though 1 were a major, which decided the Events row from a comparison with no meaning. KServe next: the upstream `sklearn-iris` sample -- `model: {modelFormat, storageUri}`, no image, because the ServingRuntime supplies it -- was reported as a HIGH "container has no image", and since G248 that denied it at admission. The report now records that the image comes from an operator and was not read. A cost, which is a bypass: the locator scanned every sibling of a list for every finding, so a Deployment padded with 2,000 containers took the webhook six seconds and one with 16,000 took six minutes -- past its three-second timeout, so the API server admitted the object unchecked while the process stayed busy. Those keys are computed once per list now: half a second for 2,000 containers, four and a half for 16,000. And the router: the negative lookaheads G247 added silenced real questions (an exposure question that mentions a repo, a reachability question that names a webhook or a quota), seven of the new routes matched text that was not asking for them, one command could be suggested twice, and one route cost 32 ms on a crafted line. The guard that refuses a word in two lookahead groups now expands `rules?` to `rule` and `reach(?:es|ed|able)?` to all four spellings and refuses a word CONTAINED in another group's phrase, which is what made `every rule` satisfy both halves of a route written to need two things.

- **`fix -f dir/` says that it merged your files, and a finding's line number is a line of a file you can open now (G251).** Reading the input pipeline for the line numbers found a second trap in it: `fix` over a directory reads several files and writes one stream, so a caller redirecting it would have one file where they had five -- it says so on stderr now, where the change summary already goes. `kube-noob audit -f dir/` reads one string, because the audit does: the directory's files are concatenated with `---` between them, so every line number after the first file was a line of that concatenation -- in a three-file directory, findings in the second file were reported ten or twenty lines past the end of the file they were in, against no path at all. Each finding (and each excepted one) now names its file and carries that file's line, in the text report, the JSON, the compact form and the OSCAL document, which an assessor can now open. A single file is named too; piped input names nothing, because there is nothing to name. The OSCAL document deliberately carries the file and not the line: the line depends on where a document sits inside its file, and that document is held to being identical for a reordered bundle.

- **`kubectl debug` is checked now: an ephemeral container goes through a subresource nothing was matching (R7, G250).** `kubectl debug` adds its container through `pods/ephemeralcontainers`, which is a different admission request from the Pod's own creation, so a privileged debug container from an unapproved registry walked past every rule that had just refused the same container in a Deployment. The webhook evaluates that one subresource (every other one -- status, exec, log, portforward -- stays skipped), and two details decide whether it is useful or merely noisy: the owner check does not apply, because no ReplicaSet carries an ephemeral container and skipping it would have made a managed workload's Pod the one request nothing checks; and only what the request ADDS is reported, so a Pod that already breaks an enforced rule can still be debugged. The generated policies are deliberately not extended to the subresource: they have no before-and-after comparison, so one would refuse every debug of an already-failing Pod.

- **The detection-coverage statement was wrong about Events, and five smaller things around it (G249, from a red team of G244/G246).** The first version quoted the API type's summary comment, which says core Events are never logged; the rule that dropped them lives in the policy manifests `cluster-kube-apiserver-operator` generates the real policy from, and it was removed in OpenShift 4.18 -- so on a 4.18+ cluster an Event *is* recorded, and the block was telling a reader that a deleted Event left no trace in an audit log that has it. Every row is now read from those manifests, with the source named in the output, and the Events row is decided by `--version` or reported as undecidable without one. Two rows the comment never mentioned are now stated: no profile records the body of a Secret, a ServiceAccount token, a Route, a token review, an OAuthClient or a MachineConfig, and nothing at all is recorded for the discovery and health endpoints. Also fixed: a bundle with two APIServer objects is undecided unless one is the singleton named `cluster` (it used to read whichever came first), a `spec` or `spec.audit` that is not a mapping is undecided rather than reported as the default, the cluster-wide sentence names the groups a `customRules` entry overrides instead of claiming to cover them, and the block is absent off OpenShift and absent from `kube-noob validate`, where `KN-S035` already declines.

- **Four defects in the KSI projection from the same review (G249).** An exception list that excepted nothing left the indicator rows without the `excepted` column entirely, so the shape of the page depended on whether an entry happened to match; a list passed with no manifests was dropped without a word, so a refused entry returned success; the text page printed "gate: failed" and exited 0 where `audit` exits 1; and an over-long `--indicator` exited 4 with a raw validation dump instead of 2 with a sentence. The empty-page reason also says which filters emptied it again.

- **A privileged container in a KServe predictor or a Ray head is refused at admission now (R6 in part, G248).** The webhook runs the same rules as `kube-noob audit`, which has read the pod specs inside those CRDs since G229 -- including the containers written as a field rather than a list entry -- so the only reason one was admitted while the identical container in a Deployment was denied is that the chart never asked the API server to send those resources. It does now, for `serving.kserve.io` InferenceServices and `ray.io` RayClusters, RayJobs and RayServices, and the rules list is asserted against the audit's own table of pod-spec-carrying kinds rather than maintained beside it. A webhook rule naming a resource the cluster does not serve never matches, so the chart lists them whether or not KServe or KubeRay is installed. The generated ValidatingAdmissionPolicies still do not cover these kinds -- their CEL would have to index each CRD's own pod-spec paths -- and the generated file states that.

- **Eight more questions now reach the command that answers them, and one that reached the wrong command no longer does (G247).** A sweep of forty questions a platform engineer would actually type found "my pod is being denied by pod security admission" going to the NetworkPolicy reachability checker -- `pod security` put the word `pod` in the sentence twice, which was all that route needed -- and seven questions with an exact answer and no route at all: the rule catalogue, whether the cluster records API requests, which images come from unapproved registries or move under a mutable tag, watching a namespace for incidents, an OCPBUGS key, whether the audit reads KServe and Ray CRDs, and the deterministic training bench. Each new route was then attacked with text that shares its words -- "check all pods", "image pull failed from quay", "the namespace has a watch annotation" -- and tightened until none of them routes.

- **The router sent a question about Git to a cluster scan, and had no answer for the plainest exposure question there is (G247).** "Which secrets are exposed in the public repo?" is about files, and `posture scan` walks Routes, ServiceAccounts and RBAC: it now routes to `audit`, which is where `KN-S018` (secret material in a manifest) and `KN-S026` (a credential in a ConfigMap) live, and the exposure route refuses a question that names a repository. The other half is the opposite failure: "is anything in my cluster exposed to the internet?" matched nothing, because `internet` and `public` sat in the exposure route's first word group where its second group could never also hold them -- the guard that stops a route firing on one word was quietly stopping it firing at all. Those two are phrases now (`internet-facing`, `publicly`, `to the internet`, `from outside`), so the question is answered and a log line reading "no route to host" still is not.

- **A KSI page and an audit report of the same bundle now carry the same numbers (N14, G246).** `ksi` took no exception list, so a reviewed, owned, expiring decision was counted as an open finding on a compliance page, and it audited at INFO while `audit` defaults to `low`, so the same files gave two different figures depending on which door you came through. Both are decided: the KSI view is a **projection of one audit**, so it takes `--exceptions` and `--min-severity` with the audit's defaults, reports `excepted` and `withheld` the way the control summary does, and the `ksi` command now delegates to the same code as the `fedramp_ksi` tool instead of auditing the bundle a second way of its own. The one input whose default still differs by surface is `partial_bundle` -- a pasted fragment is not a directory -- and that is documented on the field rather than silent.

- **One image written three ways got three verdicts, and four smaller holes around it (G245, from a red team of G242/G243).** `nginx`, `library/nginx` and `docker.io/library/nginx` are one image; an allowlist of `docker.io/library` admitted the middle spelling and reported the other two, and `docker.io/bitnami` reported `docker.io/bitnami/nginx` -- the fully qualified form of the thing it was written to allow. Since the webhook now enforces the list, a false report had become a denial. The reference is normalised the way a runtime resolves it: the registry host is stripped when the reference states it, and a single-component Docker Hub path is expanded to the `library/` organisation it really lives in. Also fixed: the generated policy and the audit now treat a whitespace-padded reference identically (the audit no longer silently strips it, and the policy recognises a blank image with the same character set), the chart's values schema refuses the entries the configuration refuses (`myregistry` passed `helm install` and then crash-looped every pod), a full-width-digit port is refused rather than compiled into a policy that can never match, a whitespace-only allowlist is no longer a configured policy, and the generated file now states that a pod spec embedded in an operator CRD is audited but not matched at admission.

- **The bundled admission webhook enforces the registry allowlist too, and the chart carries it (R3c, G243).** `KN-S036` was skipped by the webhook because its config had no allowlist, so a cluster running the sidecar got no registry check even with one configured. The chart now writes `audit.allowedRegistries` into both config files -- the sidecar's and the webhook's -- so `kube-noob audit`, the webhook and `policy generate` give one verdict, and the webhook restarts when the list changes. Three things fail loudly instead of quietly: `admission.enforce: [KN-S036]` with no allowlist is refused at install and at startup (it would deny nothing while looking like a registry policy); an entry that is not a lower-case host with an optional port and path is refused by the values schema; and an entry whose host has no dot, port or `localhost` is refused when the configuration loads, because `myregistry` matches no image a runtime can pull and would report every image in the cluster as unapproved.

- **The registry allowlist is enforced at admission, not only reported (R3b, G242).** `policy generate` now reads `audit.allowedRegistries` from the configuration file and emits a ValidatingAdmissionPolicy and a Kyverno ValidatingPolicy for `KN-S036`, so an image from an unapproved registry is refused by the API server rather than found afterwards. The CEL is prefix matching with its separators, written to agree with the audit case by case: an entry hit exactly, a digest on it, a longer organisation that shares its name, the same host on another port and the three unqualified forms that resolve to Docker Hub are all decided the same way on both sides, and a test asserts that agreement over 80 reference shapes and the 2,700-object random corpus. Two allowlists are refused rather than compiled, with the reason in the file header: one naming `docker.io` (the "is the first path component a host" test needs string surgery the API server's CEL cannot do) and one whose host has no dot, port or `localhost` (`myregistry/app` comes from Docker Hub, so the policy would admit what the audit reports). An empty list still generates nothing -- a policy that admits everything while looking like enforcement is worse than no policy.

- **`KN-S036`: an image from a registry nobody approved (R3, G241).** Set `audit.allowedRegistries` in the configuration file -- a host, or a host and an organisation such as `quay.io/my-org` -- and every container's image is measured against it, including the ones inside operator CRDs. With none configured the rule declines rather than reporting every image as approved. It reads a reference the way a runtime does, so `nginx` and `bitnami/nginx` are correctly measured against Docker Hub and the finding says so, and `quay.io/my-org-evil/app` cannot pass an allowlist of `quay.io/my-org`.

- **`KN-S017` tells a `list` on Secrets apart from a `get`, and stops flagging the least-privilege pattern (G240).** `list` and `watch` return the Secrets' contents, so one namespaced grant hands over every value in that namespace; it was reported at LOW, identically to a `get`. It is MEDIUM namespaced and HIGH cluster-wide now, with a message that says what it hands over. And a `get` narrowed by `resourceNames` -- the pattern upstream RBAC guidance recommends -- is no longer reported as a privilege-escalation path.

- **A Grafana dashboard for the new metrics (U2, G239).** `deploy/grafana/kube-noob.json`: version, uptime, calls per second by outcome, the failure ratio drawn with the same expression the alert fires on, which tools are used, and duration percentiles. A datasource variable rather than a hard-coded id, every panel scoped to a job you pick, and every metric any panel queries is checked against what the code emits -- a panel pointing at a metric that does not exist shows "No data" for ever, which is indistinguishable from a quiet system.

- **`fix` hardens the pod specs inside operator CRDs too (G238).** The audit reported findings in a KServe predictor or a Ray worker group and `fix` left them there, because it still read one template per object. It reads every template now -- and the reason it had to be more than a one-line change is worth knowing: a `model:` container was being yielded as a copy, so the hardening wrote into a dictionary the document had never seen and reported success without changing anything. A mutable image tag in an embedded component is listed as manual work now, and a probe on a Ray head counts as a probe.

- **The question router, after a red team: nine commands it printed could not be run (G237).** G235 claimed every suggested command was parser-checked; the check only verified the longest real prefix, so `kube-noob vuln rank` passed because `vuln` exists, and eight of twenty printed invocations were missing a required flag, a positional or a subcommand. All twenty parse now, in a test that parses them. The field also ignored what had been recognised, so a one-line pasted Event whose pod was called `gate-7d9f` was answered with the CI gate; it is gated on the recognised kinds. Beyond that: route words no longer match inside Kubernetes names, a word in two of a route's lookahead groups is refused at import (it had happened four times), a sentence reporting a malfunction gets the diagnosis rather than a command, matching a 600-character line costs 1 ms instead of 80, six routes were added for questions that had a precise answer and no route, two were reordered, six descriptions that oversold their command were corrected, and a question with a direct answer no longer has pod-triage steps printed underneath it.

- **`/metrics`, a PrometheusRule, a ServiceMonitor and an Alertmanager receiver (N11, G236).** A platform team will not run a pod it cannot alert on. The HTTP server now serves `/metrics` on the same port behind the same bearer token -- version, uptime, tool calls by tool, surface and outcome, call duration, and how old the image's knowledge is -- with no new dependency and nothing about the caller in any label: every label value comes from a fixed set, so an exception type a caller can provoke becomes `error` rather than a new Prometheus label. The chart ships a ServiceMonitor that carries the existing token and a PrometheusRule with three alerts; both are off by default because they need the Prometheus Operator CRDs, and enabling the rule without the monitor is refused, because an alert on a metric nobody scrapes never fires. And `POST /v1/alerts` takes an Alertmanager webhook payload in its own shape and answers with the signals it carries, so an alert can reach the diagnosis without anyone copying JSON by hand.

- **Ask a question in words and `insight` now names the command that answers it (G235).** Of eighteen questions a platform engineer would actually type, eight used to come back with no findings and no next step, and "which of our exposed services could reach a node?" got generic `get pods` / `describe pod` triage steps while `posture scan` -- which answers precisely that -- went unmentioned. Eighteen deterministic routes now map the question to the command, returned as `answeredBy` and printed in the terminal: attack paths, pod-to-pod reachability, upgrade risks, Kyverno migration, FedRAMP indicators, exceptions, rule explanations, the RHACS comparison, CVE ranking, the CI gate, drift, Helm, builds, must-gathers, threat models, the learning tracks, policy generation, fixes and the audit itself. Sixteen of the eighteen reach the right command first; the other two already answered themselves. Pasted errors, logs and manifests get no routes, and every command suggested is parsed by the CLI's own parser in a test.

- **The attack-path scan no longer drops the workloads an operator created (G234).** It skipped every controller-owned workload to avoid counting a Deployment, its ReplicaSet and its Pods three times -- which on a live cluster meant dropping the Deployment behind a KServe predictor, privileged and behind a LoadBalancer, because the InferenceService owns it. A workload is now treated as already counted only when its controller is an ordinary workload kind AND that owner is in the input, so an orphan ReplicaSet is scored too instead of vanishing.

- **A CRD that reuses a core kind name is no longer called invalid, and a declared exposure is scored (G233).** KN-V002 matched on the kind name alone, so a correct Knative `Service` and a correct Volcano `Job` each got a CRITICAL telling them to use the core apiVersion -- enough to fail a CI gate on a valid manifest. The rule now fires only for the API groups its table covers; every real case, including a Route in `apps.openshift.io`, still fires. The other way round: a `RayCluster` asking for `headGroupSpec.serviceType: LoadBalancer` or `enableIngress: true` scored `0 attack paths from 0 exposures`, because the Service the operator creates is not in the manifest. Those declared exposures now produce a real path, with the field that proves it and a fix that names it.

- **A pod spec in a kind kube-noob has no reader for is now reported instead of passing silently (G232).** Seventeen widely deployed workload CRDs -- Argo Rollout, Knative Service, Kubeflow Notebook, the training-operator jobs, Seldon, Volcano, JobSet, Flink, ECK and the rest -- gave an identical privileged, `hostPath: /` pod spec zero findings, and `posture scan` answered `0 workloads` for a file of Rollouts. Rather than guess seventeen paths, the audit now detects the shape -- a `containers` list with an `image`, wherever it sits in an unreadable kind -- and says how many pod specs it did not audit and where they are; the scan records the same in `notRead`. Deliberately narrow: a `containers` list of strings, entries with no image, and a ConfigMap that merely mentions the word stay quiet, and a kind that already has a reader is never double-reported.

- **The second pass over G229: the canonical KServe form was still a silent pass, and the fix had broken two things (G231).** A red team over the embedded pod-spec work, with the published CRD schemas downloaded and walked, found that `spec.predictor.model` -- how a KServe predictor is almost always written -- is a container FIELD rather than a `containers` entry, so a privileged, root, `hostPath: /` predictor still produced 2 findings where the same spec as a list produced 11. `model`, the ten framework shorthands, `explainer.art`, `predictor.workerSpec`, `canary[].predictor`, KubeRay's `submitterPodTemplate` and its injected `autoscalerOptions` are all read now, by the audit and the attack-path scan alike. Two regressions from the first pass are fixed: a KServe component's labels are the object's plus the controller's, not nothing, so KN-V011 and KN-N012 no longer tell you a working Service has no endpoints or a working NetworkPolicy protects nothing -- they decline, through a three-valued `selector_decides`, and a decline is not recorded as evaluated; and `vuln threat` sees embedded workloads again, after the component ref broke its object lookup and it reported zero threats for an internet-reachable Ray head. Also: a mapping with an int key no longer crashes the audit, a namespace of only serving CRDs is asked for a NetworkPolicy, a kind refused for its API group says so instead of going quiet, and the per-scan caveat prints in the terminal and not only in JSON.

- **`docs/ideation-review.md`: what was proposed externally, and what was refused.** Three external AI reviews proposed about 250 checks, a dozen modules and two architectures. Five survived as backlog items R1-R5 (Secret-read RBAC as a rule, certificate expiry from the bundle, a registry allowlist, a detection-coverage statement, operator vulnerability surface) and the rest are refused with the reason grouped: it needs a credential this tool has promised not to hold; it needs runtime telemetry a static scanner must not claim; it is a write to someone's cluster; it is an organisational artifact; it is a product this is not; it renames working rules. Recorded so the refusals are findable rather than remembered, and so the agreement is visible too -- all three reviews independently named the shared-NIST-id trap that G219 already fixed.

- **The roadmap's measured numbers are generated, not typed (G230).** The file whose sentence begins "Measured, not estimated" said 91 rules on a catalogue of 92, 28 NIST controls when all 30 had a rule, and 105 commands where no counting method gives 105. Six figures corrected and all of them now generated by `scripts/doc_numbers.py` from the registries that define them. The two line counts are reported to the nearest thousand on purpose: exact, they would have failed `--check` on every commit that adds a test.

- **Pod specs embedded in operator CRDs are audited instead of passing silently (G229).** A KServe `InferenceService` or a KubeRay `RayCluster` carries its pod spec somewhere other than `spec.template.spec`, so every pod-level rule and the whole attack-path scan used to find nothing in them and report them clean: the same privileged, root, `hostPath: /` pod spec gave 14 findings as a Deployment and zero as an InferenceService. Each component is now read and scored on its own -- a Ray head and every worker group, a KServe predictor, transformer and explainer -- with every path taken from the published CRD schema and the kind's API group pinned so a same-named CRD from elsewhere is left alone. A KServe component has no pod labels of its own, so the attack-path scan names it in `limitations` as a component whose exposure edge it cannot trace, rather than leaving it looking unexposed. The four kinds are read live too, through the read-only allowlist and the chart's RBAC.

- **The release workflow installs the runtime dependencies before the steps that import the package (G228).** v0.8.0's release failed at `krew_manifest.py --check` with `No module named 'yaml'`, having published nothing. `build-dist` switches interpreter a second time to match the publish action, and the krew check began importing the rule catalogue in 0.8.0, so it ran on a Python with no dependencies. It now installs the same hash-locked file the action uses, and a test holds the ordering.

- **KN-S035 matches the API group exactly rather than by prefix (G227).** A CodeQL alert on the original `startswith` was wrong about the category and right about the code: a prefix match is the wrong tool for a group/version field. Behaviour is unchanged for every real input.

- **`KN-S035`: cluster audit logging turned off, for everyone or for one group (G226).** OpenShift keeps its audit settings in a cluster-scoped `APIServer` singleton that read-only RBAC can read, so this is the one logging question a credential-free tool can actually decide. It reports `spec.audit.profile: None`, and -- the useful half -- a `customRules` entry that logs nothing for a named group while the top-level profile still reads `Default`. `AU-2` and `AU-12` join the control catalogue, which gives KSI-MLA-LET real evidence for the first time; KSI-MLA-OSM and KSI-MLA-RVL are reached through the same control and are marked as warnings rather than evidence, because operating a SIEM and reviewing logs are not this rule's subject.

## 0.8.0 - 2026-11-06

- **An OpenShift version on the Kubernetes platform is refused rather than answered (G225).** `--platform kubernetes --version 4.22` was read as Kubernetes minor 4.22, which does not exist, so every version-gated rule answered about a fictional release. The message names both readings; an OpenShift target given a 1.x version is still accepted, as before.

- **A gate annotation is no longer anchored to a path the checkout does not have (G224).** Reading manifests from stdin gave every finding the uri `-`, so `--github-annotations` asked GitHub to anchor 11 annotations to a file named `-`; the runner drops those from the diff, and the pull request then showed fewer findings than the gate found while the step looked like it had reported them. Such findings are annotated at repository level instead.

- **`--html`: a self-contained report a reviewer will open (U1, G222).** `gate`, `posture report`, `posture diff` and `ksi` all take `--html PATH` and write one file with inline styling and nothing the browser fetches -- no script, stylesheet, font or image -- so it opens from an email attachment on a machine with no network. The caveats are rendered above the findings, every value from a manifest is escaped, and both are held by tests rather than intentions: the page is parsed for every loading attribute and rendered in a real browser with the request log checked.

- **The surfaces are written down, with the two UI gaps named (U1, U2).** `docs/roadmap.md` now measures what is engine and what a person looks at: 58,808 lines across 144 modules behind a terminal view, an MCP tool surface where the JSON *is* the interface, borrowed UI in GitHub code scanning and pull-request annotations, and a website in a separate repository whose queue holds 10 rows. There is no HTML output anywhere in the product, which is deliberate for a tool that runs in someone else's cluster but leaves two gaps: U1, a self-contained HTML report for `posture report` and `gate` carrying the same caveats the text view carries; and U2, a Grafana dashboard beside N11's `/metrics`, worth nothing before N11 exists.

- **Second red team on the KSI crosswalk: ten defects, two of them in the engine (G221).** The curated "what this does not show" sentences lived in the CLI's text renderer, so the MCP tool -- which returns JSON and nothing else -- shipped the counts without the caveat, and its own description's promise of a warning on the two off-subject rows was false in JSON. Both travel with the row now and the text renders from the row. Also: no counts at all unless something was audited (`audited: false` for the crosswalk alone, where 28 zeroes read as 28 clean results); blank `manifests` refused rather than treated as absent; `notCheckedBeyond` carried, because a target past the removal table makes SA-22's row look clean; declining rules named in `notEvaluatedRules`, and `cni` accepted on both front doors so KN-N014 can decide at all; `rulesFired` and `rulesBehind` in place of an ambiguous `rules`; and the tool honours `defaultPlatform` like the command. In the engine: KN-ST001 skipped its cross-object branch under `partial_bundle` without declining and so was counted clean, and `yaml.SafeLoader` was constructed outside its exception handler, turning a control character in a manifest into a 500 instead of a 400 -- both of which affected `audit_manifests` too.

- **`fedramp_ksi` is an MCP tool, not only a command (G220).** N3 shipped as a CLI command in a project whose main surface is an MCP server and a plugin, which left the crosswalk unreachable from the interface most callers use. The tool takes optional `manifests`, refuses what `audit_manifests` refuses, and defaults `partial_bundle` to true rather than false: a pasted manifest is usually a fragment, and a rule that fires on an absent object cannot tell a real gap from an object the caller did not paste. A test holds the tool and the command to the same answer on the same input.

- **Red team on the KSI crosswalk: 25 defects, and the eight worst were the prose (G219).** The curated sentences describing what each indicator's evidence shows were written from the control names rather than from the rules, so eight of thirteen named findings that cannot reach that indicator -- `KSI-CNA-MAT` claimed privileged containers and hostPath, `KSI-SVC-SIN` claimed a volume-encryption rule the catalogue does not have, `KSI-SCR-MIT` claimed scanner evidence that no route delivers. Every sentence now names its rule ids, two tests refuse an id that is not behind the indicator or that the prose does not mention, and the generated page prints each rule's title beside the sentence. Two indicators are marked as warnings rather than evidence: a shared control is not shared subject matter, and `KSI-IAM-SNU` (non-user authentication) collects eight NetworkPolicy and RBAC rules purely because both sides name `ac-4`. The applicability quotation was attributed to the dataset's `info.description`; it is in the FedRAMP/rules README. And `ksi -f` now reads its input exactly as `audit` does -- refusing a Helm values file instead of scoring it, treating one file as part of a namespace, exiting 5 on a file it could not read, carrying the audit's assumptions -- while findings that reach no indicator are counted rather than dropped, `withheld` appears only when the caller said what fired, and a filter says how many rows it hid.

- **`ci/videos` went red on a green commit because someone else's mirror was slow (G218).** The job's per-step budgets were measured for pip, npm and the render, and the comment beside them named apt as the one they could not measure -- then gave it four minutes. A mirror serving a 13.6 MB package in 62 seconds was enough to kill the step mid-download; the re-run passed in 2m12s. The step now skips apt when the runner image already carries ffmpeg, lets apt retry a dropped connection, tries twice, and exits non-zero if ffmpeg is still missing rather than passing a missing dependency to the render step three steps later. The bound is 8 minutes, above the slowest transfer actually observed, and the job's limit is 36 so the step budgets still fit inside it. The release render's install got the same treatment.

- **The FedRAMP 20x KSI crosswalk, generated rather than written down (G217).** `docs/compliance.md` had promised this mapping and described the file it would come from in prose: a separate `FRMR.KSI.key-security-indicators.json` at release 25.11C, eleven families, indicators keyed by number, seven of them retired. All of it was wrong -- FedRAMP consolidated its rules into one dataset with ten families and 46 indicators keyed by mnemonic, every family stable and nothing flagged retired anywhere, so the seven "retired" ids do not exist to be updated. `kube-noob ksi` now answers which indicators a finding is evidence for, by inverting the `controls:` list each indicator carries through the same id transformation `--oscal` uses: 26 of kube-noob's 28 controls are cited by an indicator, `SC-6` and `SC-36` by none, and 18 of the 46 indicators have no kube-noob rule behind them and say so rather than showing a zero. 13 indicators are curated with a line on what the evidence shows and a line on what it does not, because an indicator is about an organisation's practice and kube-noob reads configuration. The dataset is vendored with its version and sha256, and both the module and `docs/fedramp-ksi.md` are generated by `scripts/fedramp_ksi.py`, checked in CI.

- **Red-team fixes for the per-control standing and the annotations (G216).** Seven defects, two of them wrong verdicts. `posture snapshot` filtered objects to the tracked kinds before auditing them, so a rule that fires on an *absence* fired against a bundle that was not missing anything; a snapshot whose reads were refused counted the rules that never ran as `clean` (a forbidden `roles` read published "AC-6 16 clean"), and now withholds standing entirely with the reason; `gate --github-annotations` read the severity rather than the gate's own decision, so an unfixable critical CVE was an `::error` on a passing step, and a gate that failed for a non-finding reason (an expired exception, an unparseable Containerfile) annotated nothing at all -- the reasons are now annotated first and share the one ten-error budget. Also: the standing table shows the `excepted` and `withheld` buckets its note describes, the twenty-namespace cap says how many it left out, a cluster-scoped finding is labelled rather than left blank, and a property value ending in a colon no longer eats the `::` separator.

- **The scheduled workflows, verified rather than assumed.** The roadmap had both `corpus-refresh` and `db-image` down as failing. From the run history: `corpus-refresh` has been green on both of its due runs since 2026-11-03 22:35Z, because the 123 person-shaped findings were largely a false positive the gate manufactured itself by scanning across the join of two separately scrubbed fields (G179, G182); `db-image` has failed five runs in a row and still packs a VEX member its own 300 MB checker rejects. The row also said the scrubber misses bare Atlassian account ids, which it never did -- it over-matches them onto `sha256:` digest fragments, the opposite problem. And a third defect turned up while checking: with `JIRA_EVERY_DAYS=2` a not-due run skips every step and reports **success**, so half the greens mean "not due" and nothing tells them apart from a run that fetched and passed the privacy gate. The roadmap now carries all three, with the three ways out of the last one and their costs.

- **Gate findings appear on the pull request, not just in the log (roadmap N12).** `gate --github-annotations`, on by default in the action, prints each finding as a GitHub workflow command: findings at or above `--fail-on` as errors, the rest as warnings, with the file and line where the finding has them. GitHub displays ten annotations of each kind per step and drops the eleventh without a word, so nine are annotated and the tenth slot says how many are not shown and points at the SARIF and the job summary -- a developer who saw ten annotations would otherwise conclude there were ten problems. In the action the output stream is captured once and split, so the JSON report stays a file that parses (G215).

- **Open findings grouped by NIST control, with standing rather than a count (roadmap N4).** `posture diff` grouped by namespace, owner and rule; it now also groups by control, with the namespaces each control is open in. The half that matters is the other one: a snapshot records which rules RAN, so the report can separate a control whose rules found nothing (`clean`) from one nothing evaluated (`notEvaluated`) -- without that record, a control with no open finding looks satisfied when it may never have been checked. A snapshot taken before this change carries no coverage record, so it gets the counts, no standing, and a note saying so. A finding counts once per control its rule names, so that column does not sum to the finding total, and the report says as much (G214).

- **`policy reach --live` reads the CNI from the cluster instead of waiting to be told (roadmap P9, P7 complete).** Calico publishes its version in `clusterinformations.crd.projectcalico.org`, so the live answer now uses the cluster's real CNI rather than assuming OVN-Kubernetes semantics -- which on a Calico 3.32 cluster meant reporting a deny that is not happening, on the one path where the operator cannot read the policies themselves. A cluster without that CRD is not running Calico and behaves exactly as before; a forbidden read says so and changes nothing; an unparseable version, a missing one and a non-open-source `variant` are all left alone rather than guessed; and an explicit `--cni` wins, because a caller who passes it knows something a forbidden read cannot see. The chart's read-only ClusterRole grants the one new resource and the generated safety contract lists it. Writing these tests also reversed half of G209: that fix had stopped READING a tier the CNI ignores, which dismissed the 403 but also lost the inert finding -- "this AdminNetworkPolicy is in your cluster and decides nothing" needs the policy in hand. The tier is read again and only the failure of that read is dismissed (G213).

- **Four wrong numbers and three overstated claims in the documents, now generated or guarded (roadmap P8).** `docs/limits.md` said 47 rules generate an admission policy on Kubernetes and 31 do not, and 54/24 on OpenShift -- both pairs summing to 78, a rule count retired three releases ago, because only the generated column was ever updated. It is 47/44 and 54/37, summing to 91. `docs/use-cases.md` sold the compact report as "105 findings over 19 rules ... 118 631 to 54 694 bytes"; it is 115 over 21, and 141 349 to 69 936. `scripts/doc_numbers.py` generates both from the command the document shows and runs in `scripts/check.sh` and CI. "Emits admission policies for most rules" was 47 of 91 and now states the split. `docs/editions.md` listed "the pcap analyser and `net verify`" under what a team gets free: neither exists, so the free list names only what is built, and it gained OSCAL `assessment-results`, which shipped free while that page still called it an enterprise candidate. "Runs under `restricted-v2`" became "written for `restricted-v2`, and runs under Pod Security `restricted` in CI", because the SCC half is an OpenShift admission controller and every CI cluster is kind. A new test asserts that every invocation the documents print runs a command that exists -- which `net verify` never did (G212).

- **The videos job's install is one command per step now, and both ways apt hangs a runner are closed.** The bounded step from the previous entry did fire -- at 12 minutes, which still only said "something in this step hangs". pip (20s) and `npm ci` (3s) were measured off the runner, so the suspects were apt and the browser download, and each command now has its own step and budget. apt gets `DEBIAN_FRONTEND=noninteractive` with `sudo -E` for the prompt case and `-o DPkg::Lock::Timeout=180` for the dpkg lock unattended-upgrades holds, which apt otherwise waits on with no limit. `playwright install --with-deps` is replaced by `playwright install chromium`: `--with-deps` runs apt a second time inside Playwright's own sudo where neither setting reaches it, the runner image already carries Chromium's libraries, and a missing one fails the render in seconds by name instead of hanging (G211).

- **The `videos` CI job is bounded step by step, after a run was cancelled at 30m19s with nothing failing.** Every other check on that run was green and no step reported an error, so the job's 30-minute limit was the only signal. The render was measured locally with the same pinned Playwright at about 90 seconds end to end, which rules it out and points at the install step, where `playwright install --with-deps` shells out to apt-get -- an apt prompt on a runner with no tty waits forever. That step now runs with `DEBIAN_FRONTEND=noninteractive` and `sudo -E` (plain `sudo` would drop it), and each step carries its own `timeout-minutes` so the next hang names itself. A test holds the budgets, including that they sum under the job's own limit (G211).

- **KN-N014: an AdminNetworkPolicy the cluster's CNI does not enforce, as a finding a gate fails on (91 rules now).** `policy reach --cni` answers one reachability question, but the policy being inert is a property of the bundle, so `audit --cni calico:3.32` and `gate --cni` now report it at HIGH -- the reason KN-S030 is HIGH: a policy gate that silently stopped applying is worse than one that was never there. Without the flag the rule is NOT EVALUATED rather than clean, because no manifest states which CNI runs the cluster and "nobody told me" is not "the policy is enforced"; the same for a CNI upstream does not characterise and a version too coarse to decide. A bundle with no admin policy is evaluated and clean, because nothing to decide is not a failure to decide. The rule generates no admission policy and the webhook skips it: the CNI is not in any admitted object. The per-rule fixture format gained an optional `cni:` key so the rule still ships a bad fixture that fires, rather than being exempted from that invariant (G210).

- **Nine wrong answers a red team found in `--cni`, the two worst being the same defect it was built to stop.** `calico:3` was read as ENFORCED, because the comparison truncated the table's bound to the length of the input -- and `3` does not say whether a cluster is on 3.31 or 3.32. A version too coarse to decide is now `unknown`, and so is a major-only `4`. And an `unknown` CNI withheld verdicts that were identical under both readings, so on a Cilium cluster one AdminNetworkPolicy anywhere made every question unanswerable and failed CI for nothing; both readings are evaluated now and the answer is withheld only where they disagree. Also fixed: a summary that claimed "the NetworkPolicies would allow this traffic" about a direction it never evaluated (a hostNetwork destination), which an existing test had pinned; a 403 on a tier the caller had just said is inert still withholding the verdict on `--live`, where that tier is now not read at all; a missing "this fix may change nothing" caveat on the one branch that needs it most; `readOnlyNextSteps` pointing at the dead kind and never at `ClusterNetworkPolicy`; `kube-network-policies` listed as enforcing on a claim upstream does not make; an unparseable `--cni` accepted when the bundle had no admin policy; and a plural list with a singular verb. Not changed: `policy reach` still exits 0 when an inert policy flips a denial to an allow -- the traffic does flow, so the verdict is right and the exit code follows it; the finding is printed under the verdict, and the gate-failing form belongs in `audit --cni` (G209).

- **KN-V023: a numeric `targetPort` outside the ports the selected containers declare (90 rules now, roadmap N7).** KN-V012 already reports the NAMED case at HIGH, because a name must resolve or the Service gets no endpoints. The numeric case cannot be that rule: `containerPort` is informational, so a Service pointing at 8080 works whenever something listens there, and reporting every undeclared numeric port would fire on correct repositories. So this one is LOW, fires only where the containers DO declare ports and the Service points outside that set, and says in the finding that Kubernetes does not require the declaration -- a LOW that reads like a broken Service sends someone to fix working YAML. A workload declaring no ports at all is silent. An omitted `targetPort` is checked, because it defaults to `port`; a port declared only on an init container does not clear a target, because a Service never reaches one; and neither does a workload in another namespace (G208).

- **`policy reach --cni`: an AdminNetworkPolicy the cluster's CNI ignores no longer decides the answer (roadmap P7).** kube-noob evaluates `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` with OVN-Kubernetes semantics, and Calico removed support for both in 3.32 in favour of `ClusterNetworkPolicy` -- it stops enforcing them without reporting an error. So on a current Calico cluster the tier kube-noob trusted first was the one doing nothing: a `Deny` it reported was a deny that was not happening. Name the CNI and the tier is handled honestly: `--cni calico:3.32` reports every policy in it as **NOT ENFORCED**, with the reason and the replacement kind, and lets the NetworkPolicies give the answer -- which can be the opposite verdict. `--cni cilium:1.18` makes the verdict `undetermined` instead, because upstream lists Cilium with a tracking issue and no stated support, and evaluating the tier would assume enforcement while dropping it would assume the reverse. A CNI not in the table is unknown, never enforced. Without the flag nothing changes. The table lives in `kube_noob.debug.cni` with its two sources (the upstream network-policy-api implementations page and Tigera's upgrade notes), and the flag is on `policy reach`, `check_network_policy` and `cluster_check_traffic` (G207).

- **Two stale hand-kept counts removed from `docs/limits.md`.** The sentence explaining why some rules get no admission policy said "the 31" and "all 78" -- the second was still 78 with 89 rules in the code, and both are platform-dependent. The numbers are gone; `policy generate` already prints them for the reader's platform in its own header.

- **`docs/compliance.md`'s rule and control tables are generated, and were wrong three ways.** The heading said "The 78 audit rules" with 89 in the code; seven controls that rules map to had no title row -- every parenthesised enhancement plus `SC-4` -- so a reader who saw `IA-5(7)` on a rule had nowhere to look it up; and the only guard asserted every rule HAS a row and never that a row still has a rule, so a deleted rule would have left its row standing. `scripts/compliance_doc.py` now rewrites the heading's count, the rule table and the control-titles table from the code, `--check` runs in `scripts/check.sh` and in CI, and a NIST enhancement title's literal `|` is escaped instead of splitting the row into three columns, which is how the committed table rendered. `SC-13` is kept deliberately: it is evidenced by `kube-noob doctor` and maps to no rule, so generating from the rule-to-control map alone would have deleted it. The first version of the generator half-rewrote a table split by a blank line and left 49 orphaned rows at exit 0; it now checks the regions against the whole document and refuses instead (G206).

- **KN-S030 reports kube-noob's own admission webhook, and the decision is recorded rather than the rule weakened.** The chart sets `failurePolicy: Ignore` on purpose -- the webhook turns findings into kubectl warnings and denies only the rules listed in `admission.enforce`, so an audit webhook that is down must not stop a cluster admitting objects -- and the new rule correctly reports that as HIGH, because a policy gate whose purpose is to deny should set `Fail`. Lowering the severity was refused: MEDIUM would still fail the gate and LOW would understate a silently skipped gate for everyone else. The acceptance now lives in `.github/kube-noob-exceptions.yaml` with an owner, a reason and an expiry, so the repository dogfoods its own exceptions feature, and SECURITY.md says that anyone auditing their own install will see the same finding and should accept it the same way. The first attempt at that entry named the webhook `kn-kube-noob-admission`, inferred from the helper that names the Service; the real object is `<release>-kube-noob-admission.<namespace>.kube-noob.io`, so the entry went unused and the gate still failed. The test that was supposed to catch that hardcoded the same invented name and so compared one assumption against itself -- it now derives the name from the chart template, the helper and the release and namespace the workflow renders with (G205).

- **A CodeQL high-severity alert in a new test is fixed, not suppressed.** A webhook name must be domain-qualified, so asserting `"gate.example.com" in message` read to CodeQL as the auth-bypass pattern `if "example.com" in url` (`py/incomplete-url-substring-sanitization`). The assertion now extracts the name and compares it exactly, which is not that pattern and is the stronger check: the message has to name the webhook in the documented form rather than merely contain the string somewhere.

- **Six wrong answers a red team found in the four newest rules.** The worst: **KN-S032 reported only the exact string `privileged`**, so `Privileged` with a capital P was silent while an absent label was MEDIUM -- the rule was quieter about a namespace that looks privileged than about one with no label at all, and a typo in the very label it checks bought a pass. Any value outside Pod Security's three lower-case levels is now reported and quoted. **An OpenShift exemption was applied on every platform:** a namespace named `openshift-apps` on EKS or GKE was skipped, though nothing there owns it; the skip is split so the `kube-*` namespaces and `default` are exempt everywhere and the `openshift` ones only on OpenShift. **KN-C016 took four fixes**, three of them one error in different clothes -- a message that contradicts its own input. A `ClusterResourceQuota` in the bundle is exactly what the remediation tells you to confirm, and the finding said the bundle could not show it; an unnamespaced ResourceQuota makes the bundle ambiguous rather than missing one; and the platform's own namespaces were told to add quotas. The fourth: a bare one-shot Pod was reported while a recurring CronJob was not, which is backwards, so every workload kind now counts. **KN-S033 now checks its API group**, which KN-S034 already did. Two existing tests had pinned the openshift-prefix bug by only exercising the default platform; both now assert the corrected behaviour (G204).

- **The under-served set is complete: three rules no other tool runs on OpenShift (89 rules now, roadmap N5).** **KN-S034** reports an OLM `Subscription` that upgrades without review, and the half that matters is that an ABSENT `installPlanApproval` means Automatic -- upstream returns Manual only when the field says Manual -- so omitting it chooses automatic upgrades rather than deferring the decision, and the finding says so. The enum is case-sensitive, so `manual` is reported rather than read as Manual. **KN-S033** reports a paused `MachineConfigPool`: upstream documents `spec.paused` as stopping both the rendered config and the machine update, so OS, kubelet and runtime patches stop for every node in the pool until it is unpaused. Pausing is legitimate maintenance; leaving it paused is how a cluster quietly stops being patched. **KN-C016** reports a namespace with workloads and no ResourceQuota or LimitRange, naming whichever is missing, once per namespace. It is LOW and advisory on purpose: a ClusterResourceQuota or a cluster default can supply either and no manifest in the namespace shows that, so the finding says as much, and on a partial bundle the rule declines to decide rather than guessing (G203).

- **`gate --oscal`, and the gate now publishes its coverage record (roadmap P3 complete).** The gate already ran the audit, so it had the record and simply never published it -- which meant a document built from the gate could report a control not-satisfied and never checked-and-clean. The gate report now carries `controlSummary`, `resources` and `kubernetesVersion`, and a test asserts gate and audit agree bucket for bucket on the same scope.

- **A rule the partial-bundle guard skipped was being counted clean.** Two correct fixes combined into a wrong answer: G186 made the rules that read other objects silent on a partial bundle, G191 started reporting a control whose rules ran and found nothing as `clean`, and `run_rules` recorded a rule as evaluated before calling it. So `audit -f one-file.yaml` reported SC-7 as "0 findings, 12 clean" when two of those twelve rules had declined to look. The id is now recorded after the check and only when the rule did not declare that it could not decide, which the four fully-guarded rules do; a rule that skips one branch and evaluates the rest still counts as evaluated. Found by writing the test that gate and audit must agree (G201, G202).

- **A severity filter could turn a failing audit into a clean compliance record. Fixed, and the fix is not about OSCAL.** `--min-severity high` filters the report's findings but not the record of which rules ran, and `controlSummary` was built from the filtered findings plus the unfiltered evaluated set -- so every rule whose finding was withheld fell into `clean`. `CP-10` went from "3 findings, 6 clean" to "0 findings, 9 clean", and `audit --min-severity critical --oscal` reported **all 28 controls satisfied** for a bundle with a privileged container, a root user and a plaintext password, at exit 0. This is G191's absence-read-as-pass reintroduced by a flag: G191 stopped "nothing ran" looking like "nothing found"; the filter recreated it as "found but hidden" looking like "nothing found". The report now records which rules fired before the filter, and those are counted as a new `withheld` bucket per control -- not a finding in this view, and not clean. `clean` no longer depends on `--min-severity` at all, the five buckets account for every rule of a control at every filter level, and the OSCAL verdict per control is now identical at every filter level; a withheld control is `not-satisfied` with reason `other`. The exceptions rebuild carries the fired set too, or filing one exception would have reopened it (G199).

- **Five more OSCAL defects from a red team, all fixed.** The document uuid was keyed on the objects audited, not on the assessment, so a default run and a filtered run with opposite verdicts shared one identity -- including fifteen finding uuids that flipped verdict without changing uuid; the key now covers every finding's fingerprint, every control's buckets and the imported plan. Observations were ordered by document position, so the same two files listed in the other order gave the same uuids and different bytes; they are sorted by uuid. An observation uuid keyed on the finding fingerprint collided for two containers failing one pod-level check, making one container's evidence unreachable through `related-observations`. A Kubernetes name from a YAML folded scalar, or the field path of the trailing-space typo KN-V007 exists to report, produced property values that violate OSCAL's `StringDatatype` and documents no tool will ingest -- at exit 1, so a pipeline saw nothing wrong; whitespace is collapsed now. `--oscal-import-ap` is checked as a URI reference before a document is built around it. And two honesty gaps: `--skip-unreadable` with `--oscal` named the skipped files nowhere, though the document is the whole report, and the include/exclude lists disagreed with the findings on excepted controls. One claim in the docs was also simply wrong and is corrected: Python's `jsonschema` does not silently skip OSCAL's `\p{L}` pattern, it raises on it (G200).

- **KN-S032: the pod security level a namespace enforces, read per platform (86 rules now).** Pod Security admission is configured by a namespace label, and the obvious rule -- flag a namespace with no `enforce` label -- is wrong on OpenShift, where the label syncer sets `warn` and `audit` from the SCCs a namespace's service accounts can use and deliberately not `enforce`, because the platform enforces privileged globally and leaves real enforcement to SCCs. So the rule is silent there for an absent label; it reports an explicit `enforce: privileged` on every platform, because that is a decision and not a default; and on vanilla Kubernetes it says the level is the cluster's AdmissionConfiguration default rather than claiming the namespace enforces nothing, since no manifest shows that default. `baseline` and `restricted` are judgements about the workload, not defects. The namespaces the platform owns are skipped by reusing the existing `SYSTEM_NAMESPACES` set rather than writing a second copy of it. The repository's own example namespaces now carry the labels, verified to leave their findings byte-identical (G198).

- **`kube-noob audit --oscal` emits OSCAL 1.2.3 assessment-results (roadmap P3).** Pure serialisation of what the coverage record made honest: each finding becomes an observation with method `EXAMINE`, and each control becomes an OSCAL finding targeting that control's objective id. A control is `satisfied` only where its rules actually ran and produced nothing; a control no rule evaluated is named under `exclude-controls` and gets no finding, and with no coverage record at all nothing is reported satisfied. An accepted exception is `not-satisfied` with reason `other`, because a signed-off finding is a recorded decision and not a met objective. Every uuid is a v5 uuid over the input, so two runs over the same bundle are byte-identical and a pipeline can diff them. The schema forced three corrections worth naming: a finding may not target a control at all (`finding-target.type` allows only `statement-id` and `objective-id`), control ids are catalogue ids so `AC-6(10)` is `ac-6.10` and the label is not even a legal OSCAL token, and the document is validated with ajv rather than Python's `jsonschema`, which cannot compile OSCAL's `\p{L}` pattern and silently skips it. CI asserts that check ran rather than skipping for a missing ajv. The required `import-ap` defaults to a fragment whose remarks say no assessment plan was imported; `--oscal-import-ap` points it at yours. The exit code is unchanged, so a gate reads the same verdict with the flag as without. `gate --oscal` is still open: the gate report carries findings but no coverage record (G197).

- **KN-V022: pod-level `resources.claims`, a field the schema accepts and the API server forbids (85 rules now).** `PodSpec.resources` carries a `claims` property in the bundled OpenAPI, so the manifest validates and is then refused on apply -- the API server forbids the field outright, whatever names are in it. The condition is presence of a non-null value rather than a non-empty list, because upstream tests `!= nil`: `claims: []` is set and refused, `claims: null` is not set. The DRA red team surfaced this as uncovered, and it is deliberately not treated as a KN-V020 miss -- KN-V020 reads containers only, which is correct, because a container is the supported place for a claim reference (G196).

- **A red team on the new DRA rules found five wrong answers, all now fixed.** **KN-S031 was silent on `resource.k8s.io/v1beta1`,** which flattens a device request so `adminAccess` sits on the request rather than under `exactly` -- and the bundled schemas still serve that version, so every v1beta1 claim requesting administrative device access went unreported. The version gate works both ways: on v1 the request has no such property, so a key of that name there is a schema error, not this field. **KN-V021 read `resourceClaimName: ""` as unset,** where upstream tests whether the pointer is set, so an empty string beside a template name is really "both sources named"; an empty name on its own is now reported as an invalid name rather than as a missing source. **KN-V021 now reports a duplicate claim name,** which the API server refuses and nothing reported before. **KN-C015 narrated admission for objects the API server refuses** -- an entry naming two sources, or a duplicate name -- contradicting KN-V021 in the same report; it now skips what KN-V021 owns. **Two findings could share one identity:** `locator()` keyed list items on `name`, so two different defects on two entries called `gpu` hashed to one fingerprint and a baseline entry for either suppressed the other. A name two siblings share is not a key, so those items keep the index now, while a unique sibling keeps its name -- this one was never DRA-specific and applies to any repeated name. **And KN-C015 warned on every correct DRA Pod at admission:** it was the only CROSS_OBJECT rule whose kind the webhook's context cache never fetches, so with lookups on it reported a ResourceClaim missing from a bundle it never looked in. The webhook skips it rather than taking get and list on resourceclaims, a privilege the chart should not need for a warning `kube-noob audit` already gives on a directory (G195).

- **The `kubectl krew` plugin is built, tested and waiting on one owner action (roadmap P2).** `krew/` holds the entry-point script, a generated krew-index manifest whose `sha256` is the digest of a byte-reproducible archive built from that script, release-workflow checks that rebuild the archive and assert the digest matches, and 15 tests. The script is a passthrough: every argument goes to the kube-noob CLI unchanged, so there is no verb table to drift when a subcommand moves. What it adds over installing the CLI is the fallback -- if `kube-noob` is not on `PATH` but `uv` is, it runs the pinned release through `uvx`, so `kubectl krew install noob` works on a machine with no Python environment set up, and the pin is the plugin's own version so `kubectl noob --version` agrees with what krew installed. Running the failing path found the one real bug: the "nothing installed" message used a heredoc fed to `cat`, and that path is reached exactly when `PATH` may be unusable, so it printed `cat: not found` instead of the instructions; it is `echo` builtins now, with a test that runs the script under `PATH=/nonexistent`. Nothing in the README advertises the plugin yet, because the krew-index pull request and the install check against the published release asset are owner actions; `krew/README.md` has the steps (G194).

- **The DRA set is complete at what a manifest can prove: four rules, and one deliberately not built (84 rules now).** **KN-C015** reports a Pod naming a `ResourceClaim` or `ResourceClaimTemplate` that no document defines in the Pod's own namespace -- the Pod is admitted and then sits Pending, so the failure lands after the deploy rather than during it. The reference is namespaced and kind-exact, and the rule is CROSS_OBJECT and silent on a partial bundle, because a claim in a file you did not pass is not a missing claim. **KN-S031** reports `adminAccess: true`, which upstream documents as ignoring every ordinary claim to the device with respect to access modes and allocations: the workload reaches devices another tenant holds exclusively, and the only thing gating it is a namespace label. When the Namespace is in the bundle and lacks `resource.kubernetes.io/admin-access: "true"`, the message says the API server will refuse the object, because that is a hard verdict rather than a risk. The field is read at one path only; the `firstAvailable` subrequest type omits it on purpose. **The `deviceClassName` rule was designed and then deleted**: a `DeviceClass` is cluster-scoped and installed by the driver, so it is absent from almost every manifest set and the rule would have fired on every correct repository -- absence read as a defect, which is the same error as absence read as a pass. `SC-4` (Information in Shared System Resources) joins the control set, which is 28 (G193).

- **Two rules for Dynamic Resource Allocation wiring the schemas cannot catch (82 rules now).** DRA went GA in Kubernetes 1.34 and its claim wiring is three names deep, so a typo looks at a glance like a device request that was made. **KN-V020** reports a container whose `resources.claims[].name` is not one of the Pod's `spec.resourceClaims[].name`, and names both the value it found and the names the Pod does declare; it skips ephemeral containers, where the API refuses `resources` outright. **KN-V021** reports a `spec.resourceClaims` entry that sets both `resourceClaimName` and `resourceClaimTemplateName`, or neither. Both are written from upstream's own object validation rather than from documentation prose, because the bundled OpenAPI schemas ship with their descriptions stripped; and the schemas cannot express either check -- one is a cross-field reference, the other a mutual exclusion `PodResourceClaim` declares no `oneOf` for. Neither generates an admission policy, because the API server already refuses both. What is deliberately not claimed is `cannot allocate all claims`, the symptom users report: allocation is matched against `ResourceSlice` objects a driver publishes from real hardware, so no manifest can decide it (G192).

- **The compliance summary now says what was checked and found clean, not only what had findings (roadmap P1).** It listed controls with findings and nothing else, so an empty list meant either "every check passed" or "no check ran" and nothing in the output could tell them apart. Every claim built on that inherits the ambiguity, and claiming satisfaction from silence is the specific failure FedRAMP's guidance warns about. The audit now records which rules actually ran, and each control reports `clean` and `notEvaluated` beside `findings`, with all 27 named rather than only the ones that fired. A caller that cannot say what ran still gets the old shape, so nobody is handed a coverage claim they have not earned, and the summary rebuild that happens when an exceptions file is applied carries the record too -- without that, filing one exception would have dropped every clean control and merged the two states again (G191).

- **Every finding carries a stable `fingerprint`, keyed on the container's name rather than its position.** The locator is `spec.template.spec.containers[name=api].securityContext`, not `containers[0]`: an index is a position and positions move, so inserting a sidecar at the front used to rename every finding on every other container. Anything built on that -- a baseline, pull-request comment reconciliation, evidence integrity -- would have reported N fixed and N new for a change that fixed nothing, and the usual response is to re-baseline, which absorbs whatever real regression arrived the same week. The identity excludes the message (KN-N012 counts the namespace's pod templates in its wording), the file path (a move, or a gate run from a subdirectory, rewrites it), the line, the document index and the severity, because each of those moves without the finding changing. Items with no natural key keep the index, which is honest: a NetworkPolicy's `ingress[1]` is identified by position in the API itself. The SARIF `partialFingerprints` key is untouched -- that is GitHub's alert-matching key, and redefining it would reset the history of every open alert (G190).

- **The release states its own bill of materials.** `scripts/sbom.py` writes `docs/sbom.spdx.json`, an SPDX 2.3 inventory generated offline from `requirements.lock`, carrying the SHA-256 hash the lock pins for every artifact, so the document says which artifacts a release may install rather than only which versions. It is reproducible by construction -- no timestamp, no UUID, the namespace is a digest of the lock -- so staleness is a diff and a test catches it. The release verifies it and ships it beside the wheel, where the existing build-provenance attestation covers it. No new dependency and no new pinned action: a tool that is offline by default should be able to inventory itself without reaching for one.

- **KN-N013 now uses the reach engine's own port and policyType semantics.** A red team found six wrong answers in the first cut, all from re-implementing what `debug/netpol.py` already did. TCP-only `{port: 53}` cleared the finding, though `protocol` defaults to TCP and a resolver queries UDP first; an omitted `policyTypes` both hid a real stranding and reported a working allowance, because the API adds Egress whenever egress rules are present; `{port: 1, endPort: 1024}` was read as port 1; a named port such as CoreDNS's `dns` was reported even though the DNS pod is never in the bundle and the manifest cannot prove stranding; and a `hostNetwork` pod was reported even though NetworkPolicy does not govern it. KN-S030 took the selector correction too: a `failurePolicy` that is neither Fail nor Ignore is refused by the API server, so it is reported rather than read as the safe default (G189).

- **Two new rules, both for defects the manifest proves and kube-noob did not report (80 rules now).** **KN-N013** reports a NetworkPolicy that restricts egress while no policy selecting those pods allows cluster DNS: the pods keep running and every outbound connection fails on lookup, which reads as an application outage rather than as a policy change. Policies are additive, so a pod is cleared when any egress policy selecting it allows DNS, and port 5353 counts as well as 53 because a NetworkPolicy matches the destination pod's port after the Service is translated and OpenShift's CoreDNS pods listen on 5353 -- the repository's own gate fixture allows 5353 and caught that false positive before it shipped. **KN-S030** reports an admission webhook with `failurePolicy: Ignore`: the object is admitted whenever the webhook cannot be reached, so a control the cluster believes it has is skipped without a trace, and skipped exactly when a bad object is most likely to arrive. The API default is Fail, so only an explicit Ignore is reported. Neither rule generates an admission policy, and the generated file says why: KN-N013 needs the namespace's other policies, and the API server does not send webhook configurations to admission webhooks at all, so no policy can see that object (G188).

- **`kube-noob completion bash|zsh|fish` prints a completion script generated from the parser.** A hand-written completion goes stale the first time a subcommand moves, and a stale completion teaches a command that does not exist; these are walked off `build_parser()` when you run the generator, so they list what this build actually has. The bash and zsh scripts are checked with `bash -n` / `zsh -n` in CI, and a test asserts that completing `kube-noob policy ` really offers `reach`, `explain` and `generate` rather than merely containing those words.

- **`GOVERNANCE.md` says who decides and what a fork may do without asking.** One maintainer, no committee, no legal entity, stated rather than implied, because a governance file that suggests a structure which does not exist fails an adopter at the moment they rely on it. It records that rule ids are a public contract that is never reused, how to become a co-maintainer, and that a fork needs no permission while attestation history cannot be transferred. README now links limits, maintenance and governance together.

- **Auditing one file no longer reports the objects you did not pass.** `audit -f deployment.yaml` said "No NetworkPolicy for namespace prod in this bundle" and "No PodDisruptionBudget selects this workload" for a workload whose policy and budget were in the next file; the same workload audited as a directory scored 100. The tool was telling a correct repository it had two problems, in the configuration it most needs to be right about, and any per-file integration would have repeated both on every commit. Rules that fire because another object is absent (KN-N001, KN-C008, and the bundle branch of KN-ST001) are not evaluated when the caller names one file or stdin, and the report's assumptions say so and say that auditing the directory evaluates them -- a reader can tell "not evaluated" from "clean". A directory is still the whole namespace, so a genuinely missing NetworkPolicy is still a finding. The signal is an explicit `partial_bundle` flag on the audit, never inferred from the number of documents: the admission webhook audits one document on purpose and needs those rules to fire (G186).

- **An invalid NetworkPolicy no longer reads as a policy that selects nothing.** A label selector the API server would refuse was treated as one that matches no pods: `operator: Exist` (a typo for `Exists`) made a default-deny policy look like it selected nothing, the namespace looked unprotected, and `policy reach` answered **allowed** where the correct answer is denied -- while stating that no NetworkPolicy selected the pod, which was false. One character turned a deny into an allow. A `spec` or `spec.ingress` that was not a mapping crashed with `AttributeError` instead. Selectors are now validated when the inventory is built: a policy the API server would reject is not evaluated and not treated as absent, it is reported as unread, the verdict is `undetermined`, and the message names the field and the operator (`spec.podSelector: matchExpressions operator 'Exist' is not one of In, NotIn, Exists, DoesNotExist`). Peer selectors inside `ingress`/`egress` rules are checked too. Dropping a policy that cannot be read only ever widens the answer (G262).

- **`kube-noob gate --quiet` prints nothing when the gate passes.** A failing gate still reports in full and the exit code carries the verdict either way. For pre-commit hooks and anywhere a silent success is the point.

- **`.pre-commit-hooks.yaml` ships, so kube-noob can be used through the pre-commit framework.** The default `kube-noob` hook audits the whole manifest directory rather than the staged files, because rules such as "no NetworkPolicy selects this workload" are facts about a bundle: run per file they would report a finding on every commit for a policy that exists one file away. A `kube-noob-changed` hook is offered for large repositories, with that limitation stated. Neither installs itself.

- **`MAINTENANCE.md` and `docs/limits.md` state what you cannot rely on.** The maintenance file records the bus factor (one, no legal entity), what stays Apache-2.0, the supported versions, and what a successor needs down to which accounts hold the PyPI package, the Homebrew tap and the signing identity. The limits page records what the tool cannot tell you: that a manifest establishes what was declared and not what runs, that a policy verdict is not a packet-delivery guarantee without a CNI that enforces it, how many rules generate admission policies per platform, and that a compliance mapping is evidence rather than an attestation.

- **The plugin and the wheel pin pydantic 2.14.2.** 2.14.1 dropped JSON keys that matched an unused alias, and mishandled extra data on a TypedDict (GHSA-qpmf-fgh3-ff25, GHSA-3r8g-cqwr-jr29). The plugin lock moved and the skill install hint still said 2.14.1, so the bump could not merge. The hint, the plugin lock and `requirements.lock` now say 2.14.2.

- **`policy reach` against a live cluster no longer treats a Cilium or Calico cluster policy as absent.** A pasted `CiliumClusterwideNetworkPolicy` or Calico `GlobalNetworkPolicy` was already `undetermined`. The live read never listed them, so the same objects on the cluster came back `allowed` and exit 0. Both are read once, cluster-scoped, from the published CRD (`cilium.io/v2` `ciliumclusterwidenetworkpolicies`, `crd.projectcalico.org/v1` `globalnetworkpolicies`). A 404 is "not installed". A 403 is not. The first read-only check is the get that lists that object. A namespace `CiliumNetworkPolicy` is still not read and still does not flip a pod-to-pod NetworkPolicy answer. The chart's cluster-scoped read role grants get and list for those two resources and nothing else new.
- **A cluster-scoped policy this tool does not read, and a hostNetwork direction, are no longer a false allow.** `CiliumClusterwideNetworkPolicy` and Calico `GlobalNetworkPolicy` in the input join `ClusterNetworkPolicy`: the verdict is `undetermined` and the exit is 1, because either can reverse a namespace answer. An EgressFirewall, a namespace `CiliumNetworkPolicy` and a `MultiNetworkPolicy` stay on the "not evaluated" list and do not flip pod-to-pod traffic; they do not decide that traffic. A `hostNetwork` direction is unknown. It does not erase a deny that AdminNetworkPolicy or NetworkPolicy already returned, including a deny of that same pod. The summary says the NetworkPolicies would deny only when a direction they evaluated actually denied.

- **`kube-noob gate -f` on a Helm values file matches `audit`.** A file named on the command line used to be audited anyway, so `gate -f values.yaml` reported `KN-V001` (missing `apiVersion`). It now refuses with the same "nothing here is a Kubernetes manifest" error, exit 2. A directory walk still skips that file. A real manifest beside it still proceeds. A manifest-only gate still passes when Containerfile, vulnerability and code checks were not asked for.

- **`helm template` is given the Kubernetes version the caller already named.** `helm-audit` and `kube-noob gate --chart` passed no `--kube-version`, so Helm 4.0.0 rendered `.Capabilities.KubeVersion` as v1.20.0. The flag is set only when `--version` was passed, and an OpenShift version uses the existing release map. No version still means no flag.

- **Install text matches the installer.** Python is 3.11.4, and the skill runner in a checkout is `skill/kube-noob/scripts/kn.py`. The container example stays on the `0.7` tag the release publishes. The plugin instructions name Containerfile and SARIF tools only when that build still has them. The GitLab sample says why it cannot write when the job directory is not writable by uid 1001.


- **A peer kube-noob cannot check no longer lets a later rule allow the traffic.** An AdminNetworkPolicy `networks` or `nodes` peer used to be skipped after a note, so a following `Allow` was `allowed` and exit 0. A CIDR is matched when the other side is an address, and `0.0.0.0/0` or `::/0` matches a pod whose IP is not in the manifests. Anything else that might match is `undetermined`. A priority above 99 is not evaluated: OVN-Kubernetes does not enforce it. A forbidden read of the admin tiers is not "the tier is not installed"; the namespace-scoped chart cannot read them, and that used to come back as a NetworkPolicy allow (G183).

- **A Jira run that cannot decrypt the previous main copy no longer starts a new one.** The decrypt failure used to exit 0 and fetch from scratch, so the first green run after a passphrase mismatch became the artifact every later run restored, and the previous copy stopped being the main copy. The run now fails, the previous artifact is left where it is, and only `fresh=true` discards it on purpose. The upload also refuses a snapshot with fewer tickets than the copy it restored. The forward pass asks Jira `ORDER BY updated DESC` and, if the request budget runs out, resumes that same query from the page it had not applied, so a later run does not skip updates and does not write the same ticket twice (G182). The scheduled default is every other day (`JIRA_EVERY_DAYS=1` for daily). Ticket text is still not published: it is queried locally with `kube-noob ticket` after `corpus import`.

- **Both red scheduled workflows are diagnosed, and neither is a bug in the workflow.** the scheduled `db-image.yml` fails its
  own member-size gate: `redhat-vex.jsonl` has grown past `db_bundle.MAX_MEMBER` (300 MB), so an upstream feed
  outgrew a limit this project set. (The `db-image` job in `ci.yml` shares the name and is green: it bundles a
  small public corpus and never downloads the VEX feed.) Raising the number buys a quarter; sharding the member, filtering the feed to
  the products kube-noob answers about, or compressing it are the real options, and choosing between them is a
  decision rather than a fix. `corpus-refresh` fails its privacy audit, which is the gate working -- and now
  reports enough to triage (G179). A passphrase mismatch used to make every run start from scratch; that now fails
  the run instead of replacing the copy (G182).

- **`CHECKED_THROUGH` and the risk review's drift baseline are now held together by a test.** Both said
  Kubernetes 1.37, by the coincidence of having been edited the same day, and nothing connected them: raising the
  removed-API ceiling without the baseline would have produced a drift report that contradicts the data, and
  raising the baseline alone would mark a version current that the tables have never been read against.
  Kubernetes 1.38 is released on 16 December 2026, and both now move in one commit or the suite fails (G181).

- **The weekly corpus refresh has been refusing the copy since 2026-10-31, and the failure could not be acted
  on.** The privacy audit exits 1 rather than keep Jira text with person-shaped content in it -- correct, and the
  reason it is a gate -- but it reported only `123 person-shaped findings: ['CNV-95960: spelled-out email',
  'CNV-85843: account id', ...]`. The ticket and the kind, nothing more, so separating a real leak from a false
  positive needed the encrypted copy and the passphrase, and the workflow stayed red for days. Printing the match
  would be strictly worse: that writes personal data into a public CI log.
  Each finding now carries the field it came from and a character-class shape of what matched, with no content
  kept: `CNV-95960 text: spelled-out email A at A.A`, `CNV-85843 text: account id 9A9A9A9`. Letters collapse to
  `A` and digits to `9`, while `at` and `dot` survive because they are what makes a spelled-out email
  recognisable. `docs/operations.md` now lists the two known false-positive shapes -- a `sha256:` digest fragment
  matching `BARE_ACCOUNT_ID`, and a labelled commenter name before a hostname -- and says that anything else is a
  real leak to fix in the anonymiser rather than a reason to raise the gate. The patterns themselves are
  deliberately left broad: over-matching a digest costs a digest, under-matching costs someone's identity
  (G179).

- **The same audit manufactured findings at a seam of its own making.** It scanned `text + " " + title`, two
  fields that are sanitised separately, so a pattern could match across the join and refuse a copy over text
  present in neither -- "escalated to Commenter A at" and "example.com upgrade notes" are each clean and read as
  a spelled-out email when concatenated. Each field is scanned on its own, and the field is named in the finding
  (G180).

- **The `ClusterNetworkPolicy` fix was invisible in the terminal, which is where an operator reads it.** G172
  moved the verdict to `undetermined` and the exit code to 1, and put the reason in `undeterminedBy` and
  `summary` -- both JSON keys. `_print_reach` printed neither, so `policy reach` showed `UNDETERMINED` above two
  lines reading `allowed` and nothing explaining the contradiction; the policy appeared only inside the trailing
  `not evaluated:` line among four other boilerplate caveats. Worse, the read-only check list named
  `adminnetworkpolicy` and `baselineadminnetworkpolicy` but not `clusternetworkpolicy`, so an operator following
  the printed advice could not resolve the verdict it had just been given. The terminal now prints `unknown
  because: <policy> is not evaluated here` and the summary sentence above the checks, and `get
  clusternetworkpolicy -o yaml` goes first in the list when that is what made the answer unknown. A run with no
  such policy is byte-identical. This is the day's own lesson one layer up: a disclosure is not a decision, and
  fixing it in the JSON did not fix it in the surface a person reads (G177).

- **The first version of that test passed against the wrong text.** It partitioned the output on the
  `check (read-only)` heading, which also swallowed the trailing `not evaluated:` line -- and that line names the
  policy, so the assertion went green while the printed commands still could not resolve the verdict. Scoped to
  the `kubectl` lines only, it fails before the fix and passes after, which is the difference between a test and
  a decoration (G178).

- **Stale numbers and an overstated citation in this file, found by a closeout red team.** The 4.23 entry said
  `openshift/kubernetes` `release-4.23` "is taking v1.36.x rebases" -- both rebase PRs, #2801 and #2839, are
  closed and not merged, so what the evidence shows is a branch and a bot that targets it, not a landed rebase.
  The commit message that corrected this claimed only the commit message was wrong, while this file carried the
  same overstatement; it now states the evidence at its real strength, and so does the comment in
  `tests/test_yamlio_catalog.py`. The `policy_generate` cap figures (380,670 and 14,168) were measured before
  KN-S029 added the 108th generated policy and never said which serialization they used; they are now 392,307 ->
  14,334 bytes of compact JSON on the 78-rule set, with the serialization named. `docs/roadmap.md` called P6
  "Not started" for the version ceiling this cycle ships, and described P4's pre-G172 behaviour as current; both
  corrected. `demos/README.md` carried three hand-typed video lengths that no longer match the released renders
  (MCP 70 s and 57 s in two tables, actually 67 s; teaser 30 s, actually 32 s), credited the terminal lines to
  "the 0.2.2 CLI" when `facts.py` re-records them against the code being built, and listed the compliance video
  beside three that ship without saying it is a local render only.

- **The weekly risk review opened an issue a week and never closed the previous one.** `risk-review.yml`
  searched for an open issue titled with *this* week and edited it, else created one, and never touched the week
  before -- so 2026-W44 ("release recommended: no, no action needed this week") sat open from 27 October while
  W45 replaced it, and by December there would have been six open issues all reporting that nothing is wrong,
  with any week that did need attention among them. An open issue is a claim that something wants doing; a report
  that has been superseded is not making that claim. The step now closes every other open `risk-review` issue
  with a comment naming the week that replaced it.
  Two details that matter because this runs unattended: the new issue's number is taken from `gh issue create`'s
  own output rather than a follow-up search, because GitHub's search index is eventually consistent and an empty
  result would have closed the issue just written; and the run fails loudly rather than closing anything if the
  number cannot be established. Both paths were exercised against a stubbed `gh` before shipping -- creating
  closes the two superseded issues and not the new one, updating closes only the older one. W44 was closed by
  hand this once (G176).

- **The KN-N008 deprecation change shipped with no test, so the claim it added was unprotected.** The commit
  added the `k8s-kep-5707` citation and rewrote the description to say the field is deprecated in Kubernetes
  1.36, and touched no test -- the suite stayed green at exactly the count it had before, which is what a claim
  with nothing asserting it looks like. Any later edit of that rule could have dropped the citation and the
  sentence and nothing would have said so. There are now four assertions: the KEP is cited and every citation
  resolves, the description names KEP-5707 and 1.36 and says "deprecated", the remediation names somewhere to go
  (KEP-5707 offers no successor inside the Service API), and a Service with `externalIPs` is still reported while
  one without it is not -- because a rule whose text improved while its detection broke is worse than leaving the
  text alone. Verified by mutation: removing the citation from `rules.py` fails
  `test_the_rule_cites_the_kep_that_removes_the_field`, so the assertion is real and not incidentally true
  (G175).

- **KN-N008 knew `Service.spec.externalIPs` was dangerous but not that it is now going away.** The rule already
  carried CVE-2020-8554 and the `DenyServiceExternalIPs` admission controller; it predates KEP-5707, which
  deprecates the field in Kubernetes 1.36 behind a kube-proxy feature gate `AllowServiceExternalIPs`, plans to
  switch that gate off by default about four releases later and to lock it off three releases after that, and
  offers no replacement inside the Service API -- pointing instead to a LoadBalancer Service with a cloud
  provider, an Ingress controller, or the Gateway API, which it recommends for new deployments. The rule now says
  so, which turns "this is risky" into "this is risky and it is leaving on a schedule" and changes how a team
  prioritises it.

  Two things are deliberately **not** asserted. The tentative release numbers (1.40 and 1.43) are given as
  tentative, because the KEP marks them so. And the gate's default at 1.36 is left out entirely: the KEP
  contradicts itself about it, with the Summary saying `default: false` and Phase 1 saying `default: true`, so
  there is no version of that sentence this rule can state as fact.

  No new rule, no count change: the check, its fixture, its CEL and its controls were already right. Only the
  citation list (now including KEP-5707) and the explanation moved.

- **New rule KN-S029: a `host` on a probe or lifecycle handler, and the Pod Security denial it causes.** A
  `host` on an `httpGet` or `tcpSocket` handler makes the kubelet -- a trusted node component -- open a
  connection to that address on the pod's behalf, so anyone who can create a pod can have the kubelet reach
  somewhere the pod itself may not be allowed to, including node-local endpoints no NetworkPolicy sees.
  KEP-4940 adds this to the Pod Security baseline as the `probeHost` check, enabled by a namespace's
  `pod-security.kubernetes.io/enforce-version: v1.34` or later.

  Both sides of the deploy were blind to it. `audit` did not look at the field, so nothing caught it before
  admission; KN-S029 now checks all ten paths the KEP names -- the three probes' `httpGet.host` and
  `tcpSocket.host` and the `postStart`/`preStop` handlers -- for containers and initContainers alike. And
  `policy explain` had no entry for the check, so a real denial fell through to the generic branch, which echoes
  the denial back as its own "fix" and attributes no rule, while `readOnlyNextSteps` still offered
  `kube-noob fix`, which could do nothing for it. The denial now reports `relatedRules: ["KN-S029"]` and a fix
  that names the fields to delete.

  The check name was verified against the KEP rather than written from memory: it is `probeHost`, one word, in a
  message of the form `probeHost (container "liveness" uses probeHost 135.45.63.4)`. A plausible-looking
  invention -- "restricted probe hosts" was the first guess -- would have produced a regex matching nothing real,
  and a test written against the same invention would have passed. A test now pins the name to the KEP's (G174).

- **The one result that could not fit in any caller's context was the one an MCP caller had no way to
  shrink.** `policy generate -o FILE` stopped inlining the rendered set, but `PolicyGenerateIn` has no `output`
  field and an MCP caller has no filesystem to write to, so that fix reached the audience that was not the
  problem. Measured on the bundled rule set for OpenShift, `policy_generate` returned **392,307 bytes of compact
  JSON, about 98,000 tokens, 94% of it one YAML string** -- more than most callers can hold, for a tool that is
  meant to be called by a model. A result the caller cannot read is worse than one that says how to ask for less.
  (Every byte count here is compact JSON, `separators=(',', ':')`, on the 78-rule set as shipped; an earlier
  draft quoted 380,670, measured before KN-S029 added the 108th generated policy.)

  There is now a 128 KiB limit on the inline YAML, chosen from the measurements rather than picked: every rule on
  every engine is 392,307 bytes and every rule on one engine is still 186,000-201,000, while ten rules on two
  engines is 79,217 and five on one engine is 19,670. The limit sits above the queries a caller can use and below
  the ones that overflow it. Over the limit the result is the counts, `skipped`, `yamlOmitted: true`, the byte
  count (`yamlBytes: 369793`) and a sentence naming the three ways out -- `rules`, a single `engines` entry, or
  the CLI's `-o`. That turns 392,307 bytes into **14,334** (about 98,000 tokens into 3,600, a 96.3% reduction)
  with nothing a caller reasoned over removed. A request already under the limit is byte-identical to before, and
  `allow_large: true` returns the whole set for a caller that knows its own budget.

  It refuses rather than truncates, deliberately: half a policy set is not a policy set, and a caller that
  applied one would enforce some rules and silently drop the rest -- a quiet partial answer, which this project
  treats as a wrong one (G173).

- **The removed-API tables say where they stop, so "no removals" stops meaning "nobody looked".** `REMOVED_APIS`
  was read from the Kubernetes deprecated-API migration guide at 1.37 and the guide lists no removals after
  v1.32, so for any target up to 1.37 an empty answer is complete. Past it, `api_history` returned
  `removedInTarget: []` and `validate` produced no removed-API finding, and neither said that nobody had checked
  that minor -- a verdict earned by absence, the same shape as G163. It stops being hypothetical on **16
  December 2026**, when Kubernetes 1.38 is released, and already today for `--version 4.25`, which maps to 1.38.
  `catalog.CHECKED_THROUGH` now names the ceiling; `api_history` returns `checkedThrough` and
  `beyondCheckedVersions` and says so in its note; and a report whose target is past the ceiling carries a
  `notCheckedBeyond` block, printed above the findings in text so a short clean-looking report cannot be read as
  clean. A target at or below the ceiling is byte-identical to what it was, so nothing that was already complete
  changed shape (G171).

- **`policy reach` answered "allowed" on a cluster whose real policy it cannot read, and exited 0.**
  `ClusterNetworkPolicy` (`policy.networking.k8s.io/v1alpha2`) is cluster-scoped and decided before any
  NetworkPolicy, and this evaluator does not read it. The kind was already named under `notEvaluated` and already
  attached a caveat to every proposed manifest -- but the verdict still read `allowed` and the CLI still returned
  0, so a CI gate merged on an answer a `Deny` in that policy reverses. A note in a JSON list does not stop a
  pipeline. With such a policy in the input the verdict is now `undetermined`, `undeterminedBy` names it, the
  summary says which way the NetworkPolicies alone would have gone and that the unread policy can reverse it
  either way, and the exit code is 1. Deliberately not `denied`: nothing here knows what the unread policy says,
  so unknown is the honest answer -- the same third answer a same-priority AdminNetworkPolicy tie already gets.
  A run with no such policy is unchanged, verdict and exit code both.

  This is not a future-API edge case. Calico 3.32 (13 May 2026) removed AdminNetworkPolicy and
  BaselineAdminNetworkPolicy enforcement outright in favour of `ClusterNetworkPolicy`, so on a current Calico
  cluster the policy that actually decides the traffic is the one kind this evaluator cannot read (G172).

- **The `debug/anp.py` docstring said v1alpha2 kept the same action semantics. It does not.** Six differences are
  now written out where anyone extending the module will read them, each one a way the existing evaluator would
  misread a v1alpha2 document: `Allow` is renamed `Accept`, so `ANP_ACTIONS` rejects every valid Admin rule;
  `Pass` is legal in the Baseline tier, which `BANP_ACTIONS` forbids; `ports` is replaced by `protocols`, and
  because `_port_matches` reads an absent `ports` key as "every port", adding the kind to `collect` without
  rewriting the matcher would read a rule scoped to one port as a blanket rule and widen every verdict -- worse
  than not reading the kind at all; the Baseline tier is no longer a singleton named `default`; egress peers gain
  `nodes`, `networks` and `domainNames`, none evaluated; and the per-list cap fell from 100 to 25.

- **OpenShift 4.23 is written out as Kubernetes 1.36, and the evidence for it is stated at its real strength.**
  `OCP_TO_K8S` stopped at 4.22 and answered 4.23 through the "OCP 4.x tracks 1.(x+13)" extrapolation. The row is
  now explicit, and the test moved to 4.24 so the extrapolation branch stays covered instead of being shadowed.
  What the evidence shows: `openshift/kubernetes` has a `release-4.23` branch and its automated rebase bot
  targets v1.36.x at it -- but both rebase PRs, #2801 (v1.36.5, 28 September 2026) and #2839 (v1.36.6, 2
  November 2026), are **closed, not merged**. That is the direction of travel, not a landed rebase, and not a
  settled mapping. An earlier draft of this entry and of the commit message said the branch "is taking" those
  rebases, which overstates it; the row is behaviourally a no-op either way, since the +13 cadence answers 1.36
  on its own.

- **The FedRAMP 20x KSI mapping now has a release and a retirement list recorded before it is built.**
  `FRMR.KSI.key-security-indicators.json` is at release 25.11C (published 2025-12-01), 20x is at
  `current_status: Phase 2 Pilot`, the eleven families are intact, and seven indicators carry `retired: true`:
  KSI-CMT-05, KSI-MLA-03, KSI-MLA-04, KSI-MLA-06, KSI-SVC-03, KSI-TPR-01, KSI-TPR-02. Evidence offered against a
  withdrawn indicator is worse than no evidence, so `docs/roadmap.md` N3 and `docs/compliance.md` now say that
  the allowlist ships with the release string and excludes those seven. Documentation only; no code claims a KSI
  yet.

- **Compaction skipped the excepted findings, so it did nothing for the callers who need it most.**
  `compact_report` hoisted the per-rule constants out of `findings`, but `Toolkit.audit` puts the findings an
  exceptions file accepted in a separate top-level `excepted` list, and that list was left untouched -- so every
  caller with an exceptions file, which is every CI caller, got a report with hoisted findings beside un-hoisted
  excepted ones, each still carrying its rule's `title`, `severity`, `stage`, `category`, `remediation`,
  `citations`, `stackroxPolicies` and `controls` inline at about 794 bytes apiece. `expand_report` round-tripped
  `findings` alone, so expanding such a report produced two finding lists of different shapes. Both lists are now
  hoisted against one shared `ruleInfo` map and both are restored by `expand_report`; the per-finding `exception`
  block is never hoisted. With one exception on `examples/netpol-shop.yaml` the result goes 39 025 -> 24 674 bytes
  and the round trip through `Toolkit.audit` is exact. The existing round-trip test could not have caught this:
  it called `analyze(...).as_dict()` directly and so never produced an `excepted` key at all (G169).

- **`policy generate -o FILE` reported a byte count that was wrong on Windows.** The count was
  `len(text.encode("utf-8"))` while the file was written with `write_text`, which translates `\n` to `\r\n` on
  Windows -- so the file was larger than the number returned, and a caller checking the size would have seen a
  mismatch on one platform only. It now writes the encoded bytes directly (G170).

- **Filing an exception deleted the control it was filed against from the compliance record.** `Report.as_dict`
  builds `controlSummary` from `self.findings`, and the exceptions filter in `Toolkit.audit` replaced that list
  with the surviving findings *before* calling it -- so a control whose only evidence was an excepted finding
  dropped out of the report entirely. On `examples/netpol-shop.yaml`, one well-formed exception against KN-N001
  removed AC-4, SC-7 and SC-7(5) from `controlSummary`, leaving them indistinguishable from controls no rule had
  ever evaluated. That is backwards: an exception is an owned, reviewed, expiring decision *about* a control, and
  the one thing a compliance record must never do is make a signed-off control look unexamined. `controls.summary`
  now takes the excepted rule ids as well and counts them apart, so those controls stay named with
  `findings: 0, excepted: 1` and the note says what that means. A run with no exceptions is byte-for-byte what it
  was (G168).

- **Two results were mostly copies of themselves, and an MCP result is spent out of the caller's context
  window.** `audit_manifests` carried each rule's `title`, `severity`, `stage`, `category`, `remediation`,
  `citations`, `stackroxPolicies` and `controls` on every finding that rule produced: on `examples/` that is 105
  findings over 19 distinct rules, so each constant appeared about five times and 53.9% of the 118 631-byte
  result was duplicates (~29 700 tokens). `audit --compact`, and `compact=true` on the tool, now hoist those
  fields once into a `ruleInfo` map keyed by rule id -- 118 631 -> 54 694 bytes, 37.9% on a single file -- and
  `audit.compact.expand_report` is an exact inverse, asserted by a round-trip test, so this is a hoist and not a
  guess about which fields a caller does not need. It is opt-in: the flat shape is what `/v1/audit` callers
  parse, so the default does not move under them. The exit code is computed from the audit, never from the
  emitted copy, because compaction moves `severity` off the findings and a gate must read the same verdict
  either way (G165, G166).

- **`policy generate -o FILE` wrote the file and still inlined all 358 KB of YAML, so asking for a file made the
  result bigger.** 385 965 bytes with `-o` against 385 866 without, about 96 500 tokens either way, for a caller
  that had just said where it wanted the bytes. With `-o` the result is now the path, the byte count and the
  structured summary: 19 059 bytes, ~4 800 tokens, a 95% reduction. Without `-o` the YAML is still returned
  inline, because there is nowhere else to put it (G167).

- **Only four of the nineteen readers of untrusted JSON counted its depth first, and from Python 3.14 nothing
  else does.** `sanitize.json_nesting_ok` was written because `json.loads` recurses, and it was wired into the
  four paste paths (`server/rest`, `insight`, `signals/alertmanager`, `evals/problems`) and into none of the
  fifteen parsers that read a scanner report, an SBOM, a ticket export, an OCI image config or a corpus shard.
  That was the same defect as G146 -- a guard added on one input path and not the rest -- and 3.14 made it
  reachable: `sys.getrecursionlimit()` no longer bounds `json.loads`, so on 3.14.6 at the default limit of 1000 a
  document 10 000 brackets deep parses, and whether 100 000 fails depends on the C stack the process happens to
  have. The same file is therefore refused in a small container and accepted on a CI runner, which is exactly what
  `ci/test (3.14)` was reporting. There is no depth a handler can be written against, so every reader now goes
  through `sanitize.loads_bounded`, which counts brackets before parsing and raises `sanitize.JsonTooDeep` (a
  `ValueError`, so existing handlers keep catching it) at the same depth on every interpreter and every machine.
  Files get a higher ceiling than pastes (512 against 64): nested CycloneDX components are a dependency tree and
  `vuln.reports` is built to accept a deep one and bound its own walk at `MAX_DEPTH`, so refusing at 64 would have
  turned truncation into rejection. The count itself is two passes in C rather than a Python loop over every
  character, which is about 0.4 s on a 50 MB document instead of 3 s, and allocates less than the parse it guards.
  Three tests that asserted whichever message the interpreter happened to produce now assert the refusal.

- **A red team of that change found that it was shallower than it claimed, in five ways.** The sweep behind it
  matched `doc|raw_doc|payload = json.loads(`, so it reached 18 sites out of 71 and the regression test it left
  behind could see exactly one of them while its name promised all of them -- G147 again, a test policing a rule
  being itself a claim. Four of the fifteen "file" parsers were not file reads at all but `parse(data)` helpers
  fed by MCP tool arguments on the shared HTTP server, so a pasted 503-deep SARIF was accepted through
  `code_report`; `max_depth` now defaults to the tight ceiling, because a string argument is a paste until proven
  otherwise, and the callers that read a path ask for the loose one. Four paste paths had no count at all and let
  a `RecursionError` out of a `read_only` tool: `rhacs.load` (`rhacs_compare`), the exception list in
  `audit.exceptions.review` (`audit_manifests`, which the browser playground offers), and the JSON array lifted
  out of a pasted Containerfile in `build.containerfile` and `code.ship`. YAML was worse than JSON and unguarded:
  `yaml.CSafeLoader` **segfaults** on a deep document on 3.13 already, no 3.14 needed, so `sanitize` now carries
  `yaml_nesting_ok`, `safe_load_bounded` and `safe_load_all_bounded`, counting depth from `yaml.parse`'s event
  stream, which recurses in neither implementation. `gate` read operator YAML with `except yaml.YAMLError` only --
  which does not catch `RecursionError`, since `yaml.YAMLError` is not a `ValueError` -- and a deep file ended the
  command instead of being reported against its path. The regression test is now a frozen inventory of the 67 raw
  loaders left in the tree that may shrink and never grow, and it says so rather than claiming they are all safe.


- **`policy reach` decided an undefined case by the order the manifests arrived in.** Two
  `AdminNetworkPolicy` objects at the same priority whose rules disagree have no defined winner -- the API says so,
  and OVN-Kubernetes raises `ANPWithDuplicatePriority` -- but the evaluator sorted on `(priority, document index)`
  and returned the first one's action. The same two manifests therefore gave `denied` in one file order and
  `allowed` in the other, with no hint in either answer that anything was in doubt, while the README promises both
  policy commands "say what they could not determine". The admin tier is now evaluated in priority groups: a group
  whose matching policies disagree returns a third verdict, `undetermined`, which names both policies, prints as
  `UNKNOWN` in the text output, exits non-zero, and proposes no NetworkPolicy -- because a NetworkPolicy cannot
  override the admin tier whichever way the tie lands. Two policies tied at one priority that agree still decide,
  and a duplicate priority is reported as a note either way, since the configuration is relying on undefined
  behaviour even in the runs where it happens to work.
- **The drift report told you a critical finding had been fixed when all that had happened was losing permission
  to look.** `drift.collect_live` returns what it could not read, and `snapshot`, `diff` and `markdown` never
  received it: the CLI printed the first five entries to stderr, the scheduled job logged the first three, and
  nothing durable held any of it. So when a service account lost `list networkpolicies` between two runs, the
  objects were simply absent from the second snapshot, and the daily report said they were **removed** and their
  findings **fixed** -- an RBAC regression published as a security improvement, in the one artefact an operator
  reads every morning, and served verbatim over MCP by `posture_report`. `attack_paths` already carries its
  `notRead` into its output and `build audit` does the same, so drift was the exception rather than an oversight
  nobody had had the idea for. The snapshot now keeps the record and the kinds behind it; `diff` holds back any
  object or finding whose kind the new snapshot was refused, under `undetermined` rather than `removed` and
  `fixed`; and the Markdown says so in the summary line, above every count, because each of those counts is only
  over what could be read. A genuinely deleted object is still a removal, and an unreadable resource does not
  launder an unrelated one. `posture_report` also gained `ageSeconds`, which the RHACS output beside it already
  had: the daily job swallows its own failures so one bad run cannot stop the service, which leaves the previous
  report as the latest one, and without an age a month-old report read exactly like this morning's. The test that
  should have caught all of this asserted that `collect_live` produced the record and then built a snapshot on the
  next line without it, covering the collecting half only.
- **A refresh that found nothing destroyed the corpus, marked it redistributable, and published an empty database
  image under a green check.** Four defects composed. `corpus.write_shard` calls `os.replace` unconditionally, so
  a source that yielded no records truncated the shard it was replacing to 0 bytes and the records were gone from
  the data directory. `redistributable` was `all(r["redistributable"] for r in records)`, and `all([])` is `True`,
  so the empty shard was marked publishable. `corpus build` returned `0 if all(isinstance(v, int) ...)`, and a
  count of `0` is an `int`, so only an exception gave a non-zero exit. And `db_bundle.build` refused only when
  there were no shards *at all*, so a present-but-empty shard shipped -- `_shard_problems` finds no bad lines in a
  file with no lines, so `db-check` reported it clean. Upstream moving a documentation path is enough to set it
  off: `ingest` matches nothing and raises nothing. `write_shard` now refuses a zero-record write unless the
  caller passes `allow_empty`, keeping the previous shard; an empty shard is not redistributable; the bundle
  refuses a corpus with no records; and the two workflows gained the records gate the Jira step beside them
  already had.

- **Nine workflow steps lost the exit code of the command they ran.** GitHub's default shell is `bash -e` without
  `pipefail`, so `kube-noob corpus build ... | tee summary.json` reports `tee`'s status, not the build's. The two
  corpus workflows run eight such pipelines between them, including the one that packs the published database
  bundle, so a command could fail outright and the step still pass. Each now sets `set -euo pipefail`.
- **Five more places reported a clean result without having checked anything.** `gate`'s `notRun` listed only the
  two absent-report cases, so a pipeline whose manifest glob stopped matching -- a renamed `deploy/` directory --
  kept passing its scanner and SARIF reports, exited 0, printed "gate passed", and rendered an **empty** "Not run"
  section, which positively asserts that nothing was left out; it now names the no-manifests and
  no-Containerfile cases. An eval assertion whose operator was misspelled (`equal` for `equals`) scored as a pass:
  `_check_value` returns `None` for an unrecognised operator and `_assert` turned that into "present" -- on a
  gating, weight-2.0 assertion, which also disengaged the `GATE_CAP` clamp, so a valid-but-wrong answer scored
  high instead of being capped at 0.4. `validate_assertion` now refuses a spec that names no operator, and
  `evaluate` calls it. The Jira scrubber's account-id pattern was strictly weaker than the privacy audit that
  gates the weekly refresh -- the audit matches bare ids, the scrubber required a `[~...]` or `accountId:` prefix
  -- so a reporter id pasted bare into a description survived the scrub and then failed the gate: not a leak,
  because no workflow commits Jira data and the gate exits 1, but one such ticket failed the refresh every week
  and discarded an hour of paced fetching each time. Both now share one definition. `db_bundle`'s `MAX_MEMBER` and
  `MAX_MEMBERS` were referenced only inside the reader, so `build()` could pack an archive nothing can `import`
  and report success, and `check()` on a directory enforced neither; `check` now applies the predicate and `build`
  runs `check` over its staging tree, so there is one call site rather than two that can drift. And three
  assertions ended in `or True`, including `test_a_blind_run_is_not_reported_as_a_clean_one`, whose comment states
  the repo's own coverage-honesty property while the assertion that would hold it was dead. All three pass without
  it.
- **Three scorers reported success for a spec that asserted nothing.** The same shape as the corpus
  `redistributable` bug: `all([])` is `True` and an empty collection is the flattering answer. `evals/reward.py`
  set `coverage = 1.0 if not must else len(hits) / len(must)`, so a qa task listing no `mustMention` gave any
  prose at all a perfect coverage score. `Evaluation.passed` was `self.parsed and all(o.passed for o in
  self.outcomes)`, so an evaluation with zero outcomes reported `passed: true` while `score` returned `0.0` --
  two fields of one result disagreeing. And `selftest`'s `audit` case built `missing = [r for r in
  case["expect"] if r not in fired]` and returned `not missing`, so a case with `expect: []` passed whatever the
  audit found, in the command a user runs to decide whether to trust the tool. None was reachable from a shipped
  fixture, which is exactly why none was caught: the version of this bug that *was* reachable published an empty
  corpus. Each now refuses an empty spec, and a sweep asserts that no shipped fixture asserts nothing, so the
  next empty one is caught when it is added rather than when it scores.

  A red-team pass of the same family found two more, one of them worse than the three above. **`corpus db-check`
  reported clean on a bundle manifest declaring no shards** -- the guard against an empty corpus had gone into
  `build()`, which stops kube-noob from publishing one, but `db-check` is the command a *user* runs against a
  bundle they downloaded, and it printed ok and exited 0 on an empty one. That was the last open link of that
  chain, at the end people actually hold. And **`run_protocol` reported `status: "ready"` when it had audited
  nothing**: `"ready" if not blockers else "blocked"` asserts readiness from an absence of HIGH findings, and with
  no documents no rule ran, so there were no blockers -- a far stronger claim than a control summary, from the
  same root cause as the coverage record still to be built. It now says `undetermined`.

  The sweep is a frozen inventory rather than a lint rule, and the reasoning is worth recording: a pure AST sweep
  for `all(...)`, `not any(...)` and `X if not Y else Z` finds 85 sites, and the live bugs shared no AST shape --
  two ternaries, one `all()`, one missing guard. A rule precise enough to catch them would fire on all 85 and be
  silenced within a day. What the real bugs share is a context, not a shape: an empty collection reaching a name
  that means "this was fine". Filtering on that cuts 85 to 13, which is small enough to review and freeze.
- **The "rebuilt daily" claim is still live on kube-noob.com, because the test that removed it read one file.**
  G136 exists for this sentence: `docs/use-cases.md` promised a daily rebuild of the public `kube-noob-db` image,
  whose workflow has failed on every scheduled run since it was added and has published nothing. The fix corrected
  that page, and the enforcing test asserted `"rebuilt daily" not in use_cases` -- `use_cases` being
  `docs/use-cases.md` and nothing else. The same sentence sat untouched in the chart's `values.yaml`, which the
  site republishes at `/reference/helm-values/`, so the claim stayed on the live site after it was "fixed". That
  is G147 in its own right: a test that polices a rule is itself a claim, and it is checked by trying to evade it.
  The chart comment now says the image is not published and gives the two commands that do exist, and the test
  reads every tracked text file, with three files allowlisted by name because they quote the phrase in order to
  record that it was wrong. Proven by reverting the chart alone: the widened test fails, the old one could not see
  the file.

- **The roadmap was a year-old shape with this week's findings missing from it.** It still said "updated after
  0.5.0" while 0.6.0, 0.7.0 and 0.7.1 had shipped, listed the OpenShift Helm catalog and the plugin directory as
  "not started" and "next" when one has never merged an `OWNERS` pull request and the other has ten versions held
  by a policy its own checklist says is held by design, and carried no entry for the two scheduled workflows that
  have been failing for days. It is rewritten around one ordering -- correctness before capability, capability
  before reach, reach before breadth -- with every item dated to a release, a **What this refuses to be** section
  naming the privileges and claims the tool will not take and why, an honest ceiling on the compliance story (27
  of about 1,189 controls, evidence rather than coverage, never a percentage), and a state column on the riskiest
  assumptions that says which are blocked on a design partner rather than on code.

- **A red team of this release's own changes found eight defects in them, including one that undid the change's
  own purpose.** `doctor` still printed `posture: OK` on its first line with `CONFLICT:` on its last, because
  `posture()` computes `status` before the model conflicts are appended -- the exact signal the change set out to
  correct, and the test could not see it because it asserted only the conflict list and the exit code. The same
  check then refused a supported configuration: `openai-compatible` with no `apiKeyEnv` is the documented no-key
  path (`agent/providers.py`: "the request carries no Authorization header at all"), and the only provider the
  offline lock allows; it is a conflict only for a provider that has a default key variable.
- **The drift alarm was switched off rather than fixed.** Treating any non-release ref as a notice meant that
  while kube-noob.com served `main` -- which it does, and which is the only way to publish a correction before the
  next tag -- a release whose deploy never ran would never be reported. The branch case now compares the version
  the build recorded and falls through to the age check when the site is behind.
- **`policy reach` was honest about a `ClusterNetworkPolicy` only for pasted files.** `inventory_from_cluster` read
  the two v1alpha1 tiers and not `clusternetworkpolicies`, so against a live cluster -- the answer an operator
  trusts more, because it came from their cluster -- the kind was still dropped in silence with no caveat. It is
  now read cluster-scoped once, a 404 is a note as for the other tiers, and the caveat names `oc` on OpenShift
  instead of always saying `kubectl`.
- **`corpus-refresh` failed on a missing passphrase only after an hour of paced fetching**, and told the reader to
  "run with fresh=true", which does not gate that step. The check now runs first, and says so.
- **Three tests were weaker than they read.** The missing-secret scanner matched one exact shape, so 13 of 14
  ways of writing the same guard slipped past -- including `"$X_TOKEN"` without braces, a form already in
  `jira-db-image.yml`; it now reads the guard's own line, stops at the matching `fi`, and treats any non-zero exit
  as honest. The address scan covered 452 of 968 tracked files, missing `pyproject.toml` (which ships to PyPI) and
  the plugin manifest (which ships to the directory); it now reads every tracked text file, and its allowlist no
  longer admits `example.io`, `example-corp.com` or a `noreply@` local part at any domain. The plugin README said
  "Every one of the 32 is pinned to an exact version and SHA-256 hash" when one of the 32 is the plugin's own
  virtual project with no artifact to hash.

- **The plugin README denied dependencies its own lock file ships, on the live site and in a review queue.** It read
  "There is no HTTP client and no web server among them -- so the installed tree cannot reach the network even if
  something asked it to", and listed eight dependencies "and no others". `plugin/kube-noob/uv.lock` names 32
  packages, among them `httpx2`, `httpcore2`, `h11`, `uvicorn` and `sse-starlette`: `mcp` declares its HTTP
  transports as dependencies whether or not a plugin uses them. A reviewer can open the lock file, so the claim was
  both false and trivially falsifiable. An earlier pass removed a neighbouring false sentence and left this one.
  The README now states the real count and names what arrives through `mcp`, and makes the narrower claim that is
  actually checkable: the plugin serves stdio only, and the bundled modules under `server/` never import those
  packages, start a server or open a connection. Three tests read the README against `uv.lock` in both directions,
  so prose and lock file cannot drift apart again.

- **Three more jobs reported success while skipping the work they exist to do.** The `site` job of a release, the
  `notify` job of `site-sync` and the corpus encrypt step each warned about a missing secret and `exit 0`, so a
  release could finish green having never told the website about itself -- which is how kube-noob.com served the
  previous release's videos under a new release's banner for a day with no red check anywhere. They now fail and
  say which secret to add. The one guard that genuinely continues another way keeps `exit 0` and must say so, in a
  `# honest-skip:` note the test reads. And `site-sync`'s drift check compared versions with string equality, so a
  site serving a ref *newer* than the latest release was reported as a failed deploy (it went red on 2026-11-01
  for exactly that reason, while nothing was wrong), and a site deliberately built from a branch -- the only way to
  publish a correction before the next tag -- was reported as broken. It now compares with `sort -V` and treats a
  non-release ref as a notice.
- **A real email address and a private backlog were published in the public repository.**
  `docs/openshift-release.md` told the reader to run `git config --global user.email` and filled the command in with
  the maintainer's own address: an Apache-2.0 repository is a scraping target, and an address in a document cannot be
  withdrawn once a fork or an archive has it. The command now names placeholders the reader fills in, and says why.
  `.claude/loop/` -- the build queue the `build-loop` skill reads, an unreleased backlog with the product's own moat
  notes in it -- had three files tracked, so anyone reading the repository read the roadmap; it stays on disk and is
  now ignored. Two tests enforce both: no tracked file may carry an address outside the RFC 2606 reserved names, and
  nothing under `.claude/loop/` may be tracked. Git's own commit metadata is left alone, because rewriting published
  history is worse than the exposure.

- **A `ClusterNetworkPolicy` in the input was dropped in silence, and the fix that followed was wrong.**
  `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` (`policy.networking.k8s.io/v1alpha1`) are listed by
  kubernetes-sigs/network-policy-api as "no longer actively developed"; the API under active development is
  `ClusterNetworkPolicy` v1alpha2, one cluster-scoped CRD carrying both tiers in `spec.tier`, enforced today by
  Calico 3.32, Cilium 1.20, Kube-OVN and kube-network-policies. kube-noob did not know the kind, so an Admin-tier
  Deny written in the current API never appeared in the answer: `policy reach` attributed the denial to the
  NetworkPolicy tier and proposed a NetworkPolicy that the admin tier overrides -- applied, changing nothing, which
  is the one outcome `netpol.py` already refuses to produce for the v1alpha1 tier. Until the evaluator reads
  v1alpha2, the kind is named under "not evaluated" and every namespace-scoped fix carries a caveat saying a
  cluster-scoped policy decided first and how to check it. The caveat prints in the text output, not only the JSON.

- **The chart's natural OpenShift exposure was silently broken.** `route.enabled: true` with the default empty
  `route.host` lets OpenShift generate `<name>-<namespace>.<apps-domain>` -- a hostname the chart cannot predict
  and therefore never adds to `server.allowedHosts` -- so every MCP call came back **421 Invalid Host header**
  while the liveness probe, the readiness probe and `helm test` all stayed green, because they reach the Service,
  not the Route. Ingress never had this: its template marks the host `required`. The chart now refuses to render
  and says how to find the domain. No test covered any of the chart's `fail` guards, which is how this shipped.
  The guard immediately turned CI red: our own `Audit our own chart (OpenShift ...)` step had been rendering
  `route.enabled=true` with no host since the Route was added, so the project had been auditing an exposure
  that would 421. The step now sets a host, and a test refuses any workflow that turns the Route on without
  one in the same step. The chart README and `values.yaml` now say the host is required and why.
- **The README's second runnable command could not be run.** It read `kube-noob policy explain -f denial.txt`
  and no such file ships, so the first thing a stranger copied answered `error: no such file: denial.txt`. It now
  points at `examples/denial-multi.txt`, a single paste in which Pod Security, Kyverno, Gatekeeper,
  ValidatingAdmissionPolicy and OpenShift SCC all rejected the same Deployment, each in its own wording -- the
  shortest demonstration of the one-pass attribution the README leads with. `-f k8s/` became `-f your-manifests/`,
  since that one is the reader's to supply, and a test now refuses any README `-f` path that neither ships nor
  reads as the reader's own. The README also claimed both commands "exit non-zero for CI"; only `reach` does, and
  that is right for an explainer, so the claim was corrected rather than the code.
- **`kube-noob doctor` called a model path healthy that could not run.** With a provider configured, no SDK
  installed and no key set it printed `posture: OK`, while its own help promises "exit 1 on conflicts". Both
  reasons are knowable without calling anything, and it now names them and exits 1. `provider: none` stays quiet.

- **Nothing linked kube-noob.com.** Not `project.urls`, not the README, not the plugin manifest, not the chart: a
  stranger arriving from PyPI or GitHub could not find the site where the demos, the recordings and the browsable
  rules are. PyPI's Homepage now points there and the README names it.
- **The README buried the two things no other tool does.** It opened with a five-bullet feature list; the
  differentiators -- which tier of `AdminNetworkPolicy`/`NetworkPolicy`/`BaselineAdminNetworkPolicy` governs a
  connection, and which of six admission systems denied a pod -- were a clause in the third bullet. Both now lead,
  with a runnable command each against an example that ships, and the feature list is one paragraph pointing at
  `docs/use-cases.md`. Two independent reviews this week failed to discover `kube-noob gate` at all, which is the
  same problem seen from outside.
- **A documented feature had never been published.** `docs/use-cases.md` said the public `kube-noob-db` image is
  "rebuilt daily" and gave cosign and helm commands for pulling it. The `db-image` workflow has failed on every
  scheduled run since it was added and has published nothing. The page now says so, and gives the two commands
  that do exist for building one yourself.

- **The audit scored a file it had not audited.** Pasted a Helm `values.yaml`, it read the whole document as one
  unnamed Kubernetes object, reported that `apiVersion` was missing, and returned **90 out of 100** -- for a file
  whose images were `:latest` and whose `securityContext` and `resources` were empty. A score says the rules were
  applied, so a score on a file the rules never saw is a wrong answer, not a thin one. `audit`, `validate` and
  `redteam` now exit 2 when no document carries both `apiVersion` and `kind`, naming what the file looks like and
  the command that would make it auditable. One Kubernetes document anywhere in the input is enough to proceed.
- **kube-noob's knowledge had nothing about kube-noob.** Asked for its own CI story the search returned Kyverno and
  RHACS documents, so a client wrote `kube-noob audit -f rendered.yaml  # check the CLI's --help for the flag` and
  never mentioned `gate`, the command built for exactly that job. `kube-noob-cli.md` now covers `gate` and its
  SARIF, summary and code-quality outputs, the exit codes, the `ExceptionList` schema, what the audit reads, and
  the command table. Tests hold its exit codes to the CLI and run its exception example through the real loader.
- `docs/operations.md` says what to do when a release job fails after the other four have published, because the
  obvious move is the wrong one: deleting the release destroys the assets the run already built, and re-pushing the
  tag re-runs `publish-pypi`, which cannot succeed on an immutable version, so `github-release` never runs at all.
  Re-running the single job takes the retained artifacts and re-runs `videos` and `site` behind it; `videos.yml`
  has a `workflow_dispatch` for re-attaching the videos to a release that already exists.

- **The plugin declared two dependencies it never imports and imported three it never declared.** `httpx` and
  `uvicorn` belong to the web client and the HTTP service, neither of which ships in the plugin, while `anyio`,
  `mcp-types` and `pydantic-core` are imported directly by the bundled server and were reaching it only through
  another package's requirements -- an upgrade that dropped one would have broken the plugin with nothing to say so.
  The manifest now matches the imports in both directions, with a test each way, and the resolved tree lost `httpx`,
  `httpcore` and `certifi`: 35 packages down to 32, with no HTTP client among them.
- The plugin README said the launcher would switch to a published package from 0.7.1. It did not, and should not: a
  launcher that names a package and a version fixes that package and leaves the rest of the tree to resolve on the
  user's machine, where this one resolves nothing. The README now says what the plugin does and why, and a test
  holds it there rather than enforcing the abandoned plan, as it had been doing.
- **A release the maintainer created by hand took the whole publish pipeline down with it.** `github-release` ran
  `gh release create`, which is an error when the release already exists, so on v0.7.1 the job failed and `videos`
  and `site` were skipped behind it: the release carried no wheel, no chart, no skill ZIP and no videos, and
  kube-noob.com was never told the version had changed -- while PyPI, the chart repository, the MCP registry and
  Homebrew had all published successfully. Creating the release first is an ordinary thing to do, so the step now
  branches on whether it exists and uploads with `--clobber`, which also makes re-running the job safe.

## 0.7.1 - 2026-10-31

- **A burst of connections that send nothing makes the HTTP server answer 503 to everything**, probes included,
  and nothing reclaims them: uvicorn counts connections towards `limit_concurrency`, and `timeout_keep_alive`
  applies between requests on a keep-alive connection, not to a connection that never made one. Measured on the
  real server: 70 idle sockets, still 503 after 16 seconds, recovering only when they close. kube-noob cannot close
  that in process, so the parts it does own are now consistent with it. Buffered-body memory is the concurrency
  limit times the body limit, and that product used to be 64 x 8 MiB = 512 MiB against a 512Mi container -- exactly
  the ceiling the kernel kills at; with the 1.5 MiB limit it is 96 MiB, and a test keeps the two numbers from
  drifting apart again. The liveness probe is now four times more forgiving than readiness (120s against 30s), so
  sustained overload takes the pod out of the endpoints instead of restarting a pod whose restart frees no
  connection and drops the work in flight. And SECURITY.md states the limitation: expose the port through a proxy,
  ingress or mesh that enforces a header-read and idle timeout. The default sidecar binds 127.0.0.1, where only
  containers in the same pod can reach it.

- **A shared server offered three tools that wrote per-caller state it had no identity to key on.** The filter
  meant to keep write tools off the HTTP server was a denylist of three names, and three more had been added since:
  `learn_lesson`, `learn_submit` and `learn_quiz` each wrote `progress/<learner>.json`. The server has one static
  bearer token, so the learner id comes from the caller and binds to nothing -- the red team showed one caller's
  wrong answer taking the credit for another's right one, and anybody reading anybody's tally. The filter is now the
  `read_only` flag each tool already carries, so a write tool added later is excluded by construction. The three
  tools stay on the shared server and grade, mark and teach identically, but record nothing and say so in the
  result; `learn_progress` returns no tally there rather than one anyone could have written. That makes the old
  SAFE2 guard -- which refused the `"local"` learner id on a shared server -- pointless, so it is gone: it only
  caught the caller who forgot to pass an id, never the one who passed somebody else's.
- A local progress file is read and written under a lock. Fifteen concurrent answers used to store between two and
  eight of them, because load and save took none; one person with two clients open is enough for that, and a lost
  credit is a silent wrong answer.

- **An unauthenticated caller could kill the HTTP server through its health endpoints.** `/healthz` and `/readyz`
  skip the bearer token so the kubelet can probe them, and skipped it for every method -- while the body limit sat
  inside the auth middleware and buffered up to 8 MiB per connection before the router answered 405. Fifty such
  connections took the process from 96 MiB to 522 MiB, and in a 512Mi cgroup matching the chart's own limit the
  kernel killed it. A probe sends no body, so a body on those paths is now refused before it is read. The comment
  claiming "a caller without the token cannot make the server buffer requests" was false, and is now true.
- **The request body limit was six times larger than any valid request.** Every tool argument is capped at
  1,000,000 characters, so an 8 MiB body could never succeed -- but it was buffered, copied by `request.body()`,
  copied again by the decode, and then bracket-scanned in pure Python, which stalled the event loop for 0.41s per
  body and up to 7.9s under load, against the chart's 3s probe timeout. The limit is 1.5 MiB, which still leaves
  room for JSON-RPC framing around a maximum-length argument.
- **The JSON nesting guard checked a different string from the one the parser read.** `json.loads` accepts bytes and
  sniffs UTF-16 and UTF-32, while the guard counted brackets on a UTF-8 decoding of those bytes -- and a backslash
  followed by a NUL desynchronises in-string tracking, so `{"s": "a\"b", "d": [[[...]]]}` in UTF-16 passed a guard
  that refused the same text in UTF-8. The guard exists because deep nesting overflows the C stack on CPython 3.14
  as a fatal error rather than a `RecursionError`, so a bypass of it is the whole defect. The body is now decoded
  once, by the same rule the parser uses, and only that string is counted and parsed. A legitimate UTF-16 body is
  still understood rather than refused.
- Two `Authorization` headers are refused instead of resolved. `dict(scope["headers"])` keeps the last value while a
  proxy in front reads the first, so "wrong, right" authenticated and "right, wrong" did not. Neither resolution is
  the right one for a request that is never legitimate.
- The audit line is documented as content-free -- "which tool, argument names and sizes" -- and on the REST path the
  names come from the caller's body before it is validated. One request with an 8 MiB key name wrote an 18 MiB log
  line and spent 9s of CPU. Names are truncated and the count capped, with the number dropped recorded.
- **The shared server rebuilt the whole knowledge index on nearly every request.** `learning.json` feeds the index
  (the team's confirmed notes become searchable chunks), so it belonged in the cache key -- but the key used its size
  and mtime, and almost every tool call rewrites that file to bump a counter, which changes no chunk at all. The
  result was 157ms and 6.2 req/s with learning on against 11ms and 89.8 req/s with it off. The key now covers the
  notes themselves: a new note is searchable at once, a counter costs nothing, and a file that cannot be read as
  notes falls back to its stat rather than serving a stale index.

- **A reachability verdict that ignored the admin tiers was not incomplete, it was wrong.** `check_network_policy`
  and `cluster_check_traffic` listed `AdminNetworkPolicy` and `BaselineAdminNetworkPolicy` under "not evaluated" --
  but an ANP `Deny` blocks traffic every NetworkPolicy in the namespace allows, an ANP `Allow` permits traffic every
  NetworkPolicy denies, and a BANP decides the traffic no NetworkPolicy selects at all. So the tool answered
  "allowed" for connections that do not flow, and sent an operator looking in the namespace for a decision a
  platform team had made cluster-wide. All three tiers are now evaluated in order: ANP by `priority` ascending then
  rule order, first match wins, with `Pass` ending the tier; then the NetworkPolicies, whose answer is final where
  one selects the pod; then the BANP, whose no-match is an allow. Each verdict names the tier that decided it.
  A manifest the API server would itself refuse -- a priority outside 0-1000, a BANP not named `default`, an action
  that is not one of the API's three -- is reported as a mistake instead of being evaluated or read as the nearest
  valid action, a priority above OVN-Kubernetes's supported 99 says that the cluster ignores the policy, and a
  `nodes` or `networks` peer says it is not evaluated offline rather than being guessed either way. The live check
  reads both tiers once (they are cluster-scoped), and a cluster without the `network-policy-api` CRDs answers 404,
  which is a note, not a failure.
- A denied verdict now proposes a change that would actually work. An `AdminNetworkPolicy` `Deny` cannot be undone
  by a NetworkPolicy -- the admin tier runs first and has already decided -- so proposing one was worse than
  proposing nothing: the operator applies it, the traffic still fails, and the next verdict is not believed. The
  proposal now names the cluster-scoped policy and rule that decided, and says a cluster administrator has to change
  it. A baseline denial still gets a NetworkPolicy, with the reason it works: any NetworkPolicy that selects the pod
  takes the decision away from the baseline.
- `rbac.yaml` says its read rules are "mirrored from `kube_noob.debug.cluster.ALLOWED_RESOURCES`", and nothing
  checked that claim. `tests/test_safety_contract.py::test_the_chart_read_rules_mirror_the_backends_allowlist` does
  now, in both directions: a resource the backend may read but the chart does not grant fails only on a live cluster
  as a 403 somebody has to diagnose, and a grant the backend never uses is standing access for nothing.

- `AGENTS.md` (and a one-line `CLAUDE.md` pointing at it) says what an agent working on this repository gets
  wrong: that `scripts/check.sh`'s exit status is the answer and piping it through `tail` replaces that status, that
  `plugin/kube-noob/server/` is a generated copy whose omissions are deliberate, which gates exist specifically to
  catch generated code, and what each exit code means. `tests/test_agents_md.py` holds the file to its own claims --
  every test, script and exit code it names has to exist, because an instruction file is acted on without question
  and a stale claim in one is worse than no claim.

- **One unreadable file used to decide the result for a whole directory of manifests.** `audit -f DIR` and
  `gate -f DIR` concatenated every `.yaml` in the tree before anything parsed it, so a file that was not UTF-8 or
  not YAML aborted the audit of every other file -- and reported a line number of the combined text, which is no
  line of any file you can open. Worse, a NUL byte took `gate` out with an uncaught `yaml.reader.ReaderError` and
  left exit 1, the same code as "findings at or above `--fail-on`": a pipeline reported policy violations for a gate
  that had audited nothing. Files are now read one at a time, an unreadable one is named with its reason, and the
  exit code is 5. `--skip-unreadable` audits the rest and lists them under `unreadable` in the report; `--fail-on`
  still bites on the files that were read.

- **An API key was reachable by an endpoint that was never meant to have it.** `key_env` had a single global default,
  so `llm.provider: openai-compatible` with no `apiKeyEnv` read `ANTHROPIC_API_KEY` and sent it as a bearer token to
  whatever `llm.baseUrl` named -- a third-party gateway included. The default is now per provider and only `anthropic`
  has one: an `openai-compatible` request with no `apiKeyEnv` carries no `Authorization` header at all, and says so
  when the endpoint answers 401. `apiKeyEnv` is also narrowed to `*_API_KEY`, which closes the other half of the same
  hole: `KUBE_NOOB_*` used to be accepted, so a configuration file could aim the model client at
  `KUBE_NOOB_HTTP_TOKEN`, the MCP server's own bearer token held by the same process.
- **An endpoint could get the key echoed back out of kube-noob.** Error bodies were quoted verbatim, so a gateway
  that includes the `Authorization` header in a 400 or 401 put the key on stderr, into logs and into CI output. Every
  body kube-noob quotes is now redacted first. `ANTHROPIC_BASE_URL` from the environment is held to the same
  clear-text rule as `llm.baseUrl` -- the SDK reads it directly, so `http://` to a non-local host bypassed the check
  that exists precisely to stop the key travelling in the clear.
- A 200 from a model endpoint that is not the documented shape, and a redirect loop, now end in a message instead of
  a traceback. A model endpoint is not trusted input: a proxy, a captive portal or a different API version can all
  answer 200 with something else, and `content` missing or a string was an `AttributeError` on the way out.

- **A must-gather analysis now says what it could not see.** "No findings" meant either nothing is wrong or nothing
  could be read, and the exit code said the same for both: `failing()` counts findings and never looked at
  `unparsed`, so a `--fail-on` gate passed over a must-gather whose ClusterOperator, Node and ClusterVersion files
  were truncated. Everything needed to tell the two apart was already recorded and simply never reached the verdict.
  `completeness` now reports the analysers that had data, how many files could not be read, and whether the evidence
  is whole; the text output states it in words rather than leaving it to five `not read:` lines; and
  `--require-complete` exits 5 on a partial run. 5 is distinct on purpose -- 1 stays findings at or above
  `--fail-on`, and 2, 3 and 4 already mean a config or missing file, a clarification and a refused input. Without the
  flag nothing changes, so no existing gate shifts under anyone.


- **Two holes in the Jira corpus scrubber let person-shaped text reach stored tickets**, which is what the
  `corpus-refresh` privacy gate has been refusing since 2026-10-28 with 123 findings. `_ACCOUNT` required the id to
  start within one punctuation character of `accountId`, so the JSON spelling `{"accountId": "5b10..."}` -- quote,
  colon, space -- kept a real Atlassian account id. And `scrub()` ran before `unname()`, so a display name it could
  not recognise as a person (a non-ASCII one is neither email- nor handle-shaped) survived the scrub and was only
  then swapped for its label, leaving text like "ping Commenter A at quay.io" that reads as a spelled-out email.
  `anonymise()` now runs the chain in an order that holds -- scrub, unname, handles, scrub again -- and the widened
  `_ACCOUNT` accepts any mix of quote, colon, equals and space before the id. The audit that gates the corpus is
  deliberately not loosened: it may still over-flag a bare 24-character hex string that is not an account id, and
  telling those apart needs the real tickets.

- **Bundled YAML that only some parsers accepted broke `diagnose` and `known_issues` after 0.7.0.** The Ceph
  catalogue `data/ceph_health.yaml` shipped 195 scalars of the form `src: [healthmon:885]`. A colon with no space
  after it inside a flow sequence is ambiguous YAML: PyYAML's own scanner reads it as the string `"healthmon:885"`,
  and the stricter libyaml in the browser runtime refuses the whole document with "found unexpected ':'". Because
  `signals/ceph.py` prefers `CSafeLoader` when libyaml is present, and `signals.catalogue()` is on the path of both
  `diagnose` and `known_issues`, those two tools raised a `ScannerError` on any install whose libyaml is the strict
  one — including every visitor to the playground on kube-noob.com, whose deploy went red and left the site serving
  0.6.0. Every such scalar is now quoted (`examples/problems.yaml` had one too, and one term list said `137` where
  it meant `"137"`); the parsed values are unchanged. Guarded by
  `tests/test_distribution.py::test_bundled_yaml_parses_under_every_yaml_parser`, which reads the YAML scanner's own
  tokens instead of trusting whichever parser happens to be installed — the libyaml in CI accepts `[x:1]`, so a
  parse-it-and-see test would not have caught this. It also rejects a `key: value` pair sitting directly in a `[ ]`
  sequence (`[rule:]`, `[rule:1, x]`), which PyYAML turns into a single-pair mapping and a stricter libyaml refuses,
  and it covers `.yml` files and the YAML front matter of the 64 bundled knowledge documents. The Ceph catalogue now
  also falls back to PyYAML's scanner rather than raising, so a future disagreement degrades instead of breaking the
  tools.
- **A second way the browser runtime differed, found by building it rather than reasoning about it.** `json.loads`
  recurses, and what stops it is not the same everywhere: up to CPython 3.13 it raises `RecursionError`, which every
  caller here catches, while from 3.14 it relies on the C stack. The WebAssembly runtime behind kube-noob.com's
  playground is 3.14, so a 40 KB paste of nothing but brackets overflowed its stack and surfaced as a fatal
  JavaScript `RangeError` — taking down `diagnose` and `known_issues` for any paste beginning with a bracket, the
  same two tools as the YAML bug above and from an unrelated cause. `tests/test_red_team_rt1.py` already asserted
  such input is refused cleanly; that test passes on 3.13 and fails on 3.14. `sanitize.json_nesting_ok` now counts
  brackets before anything is parsed, at the four places a user's text reaches `json.loads` (the Alertmanager
  payload reader, `insight`, the eval case loader and the REST body), so the refusal is the same on every
  interpreter. 3.14 joins the CI matrix, advisory until its first green run.
- **A must-gather file that only one YAML parser accepts is no longer thrown away.** `mustgather/analyse.py` prefers
  libyaml for its speed, and libyaml before 0.2 refuses a flow collection holding an unspaced colon — `{image:
  reg/app:v1}` — which PyYAML's own scanner reads without complaint. Such a file was recorded as `unparsed`, its
  findings silently absent, and because `failing()` does not look at `unparsed` a `--fail-on` gate still exited
  clean: a wrong answer rather than an error, on the operator's own evidence. A file either parser can read is now
  read by whichever one can; the alias, depth and document-count refusals still apply on the retry, and a file
  neither can read is still reported.
- The Claude plugin asks the user for nothing, which is a stronger answer to the plugin directory's "ask through a
  `userConfig` option rather than reading the machine" review note than adding one. An earlier attempt at this added
  an option for a must-gather folder; that was wrong, and is reverted. `scripts/sync_plugin_server.py` deliberately
  leaves `kube_noob.mustgather` out of the plugin because the directory asks plugins not to read the user's files on
  their own, so the option asked for access the plugin does not have and offered a tool it does not ship. The plugin
  declares no `userConfig`, is started with the web, the cluster and the model off (so `apiKeyEnv`, `rhacs.tokenEnv`
  and `ci.githubTokenEnv` are unreachable from it), and a test now holds all three facts together, including that
  the must-gather module stays out of the copy. `kube_noob.config` still treats a blank environment variable as
  unset rather than as a setting of "": `mustGather.allowedDir` has to be an absolute path, so a shell exporting the
  variable unconditionally used to stop the server starting.
- **kube-noob.com follows a release instead of a schedule.** `release.yml` gained a `site` job that asks the site
  repository to publish the new release, and it runs after the videos are attached rather than straight after the
  release: a site built the moment the release existed would publish a Videos page saying the release had none, and
  the fallback deploy would then skip it as already live — which is exactly the page 0.7.0 shipped. It cannot be a
  workflow listening for `release: published`, because GitHub starts no workflow for a release created with
  `GITHUB_TOKEN`. The new `site-sync.yml` is the alarm for that path failing: it fails loudly when the published site
  has stayed behind the latest release past a grace period set above the fallback's own worst case, and offers the
  same request on demand for a release whose dispatch never happened. The site's fallback schedule went from daily to
  six-hourly, it now deploys on that request, and the ref it is asked to build is checked for shape and existence
  before anything is checked out.
- `docs/openshift-release.md`: what it actually takes to ship kube-noob through Red Hat's channels — the community
  tier of `openshift-helm-charts/charts` as the one path a single maintainer can finish, Artifact Hub after it, and
  an honest account of why certification (a Corporate Account, a certified image first, a support relationship) and
  an Operator are not worth planning around.

- `insight` (the free-text question router) now routes to `upgrade_risks` and `policy_migrate_check`: a typed,
  single-line question naming two exact `x.y.z` versions ("is it safe to upgrade from 4.20.3 to 4.21.4?") gets the
  upgrade-risk verdict, trying both version orderings since the phrasing may name the target first; an incomplete
  version ("4.14") is never guessed at, it is reported as skipped instead. Pasted text containing a legacy Kyverno
  `apiVersion: kyverno.io/v1` policy (any `kind:` recognised by `policy_migrate_check`) now routes to the CEL
  migration check automatically. Neither path can crash `insight()`: both wrap the tool's own `ValueError` and fall
  back to a skip entry, matching the existing pattern for `code`, `vulnerabilities` and `containerfile`.
- SAFE2: `learn_lesson`, `learn_submit` and `learn_quiz` took a `learner` id defaulting to (or accepting) `"local"`,
  the single-user stdio convenience. On the shared HTTP server (service or sidecar, meant for several learners
  through one deployment) that default let any caller who forgot to pass their own id silently share — and
  overwrite — one progress file. The shared server now refuses `"local"` for these three and asks for a real
  learner id; local stdio use is unaffected, and reading a quiz question (no choice) still needs no id.
- The Helm chart's read `Role`/`ClusterRole` granted `watch` on every resource it reads, alongside `get` and
  `list`. The cluster backend has never asked the API server for `watch` (confirmed by `scripts/safety_contract.py`,
  which fails the build if it ever does), so the grant was unused: removed, tightening every read rule to `get,
  list` only. No behaviour changes; `docs/safety-contract.md` is regenerated.
- `kube-noob debug policy` (the admission-denial explainer) now recognises Kyverno's CEL policy types —
  `ValidatingPolicy`, `MutatingPolicy` and `ImageValidatingPolicy` (and their `Namespaced*` variants) — instead of
  only the generic fallback it fell back to before. It names the right `policies.kyverno.io` CRD (not the legacy
  `ClusterPolicy`) in every suggested command and exception, gives `ImageValidatingPolicy` denials real signing and
  attestation fixes (`cosign sign`/`cosign attest`) instead of the generic "change the object" fallback, and for
  `MutatingPolicy` extracts the resource and explains that the denial is the policy's own CEL expression failing to
  evaluate, not the object being wrong. Grounded against the Kyverno source (webhook names, message formats, CRD
  kinds), not guessed: see the comment above `_CEL_KIND` in `src/kube_noob/debug/policy.py`. `DeletingPolicy` is
  deliberately not covered — it has no admission webhook (it runs on a cron schedule against existing resources),
  so there is no denial for it to explain; a prior brainstorming note assumed otherwise and is corrected.

## 0.7.0 - 2026-10-30

- Plugin and catalog readiness (independent review against the directory's and the OpenShift Helm charts
  repository's requirements): the Claude plugin no longer ships the HTTP client, the REST routes or Helm rendering
  (`kube_noob.generate.helm_render`, the only `subprocess` call), so nothing in it can open a connection or start a
  program; `web_fetch` is offered only where the network module ships. The Agent Skill drops `httpx` from what it
  needs. `plugin.json` carries the directory listing links (documentation, support, privacy policy) and says the
  plugin makes no network calls of its own while uv installs its pinned dependencies once; `claude plugin validate`
  passes with nothing to report.
- End-to-end review fixes: every crash-looping `describe` lost the end of its pod name (the kubelet's "in pod
  NAME_NAMESPACE" line cut it at the last hyphen), so the first read-only step was `kubectl describe pod
  orders-api-7c4b9d6f5-` and failed; names are now whole, and a test runs every shipped example. The plugin's
  OpenShift skill pointed Claude at the Containerfile audit and SAST report, which the plugin does not ship; it now
  gives the CLI commands, and a test checks every tool a plugin skill names. REST gains `/v1/upgrade-risks` and
  `/v1/policy/migrate-check`.
- `kube-noob policy migrate-check` (G115; and the read-only MCP tool `policy_migrate_check`): lints legacy Kyverno policies
  (kyverno.io ClusterPolicy, Policy, ClusterCleanupPolicy, CleanupPolicy, PolicyException; removed in Kyverno 1.20)
  rule by rule against the CEL policy types. Each finding is direct, inverted, manual or blocked, with the field
  path, target kind, reason and the Kyverno documentation section at a pinned commit. Rules that map directly get a
  draft CEL policy and a `kyverno test` skeleton that runs the legacy rule and the draft on the same good and bad
  resources. `--fail-on manual|blocked` gates CI; `-o DIR` writes the drafts and fixtures. Nothing is applied or
  rewritten.
- Measured on kyverno/policies' own migration record (462 legacy samples): no rule called blocked in any of the 172
  that upstream converted, target kind right in 462/462, and draft scope within upstream's in 94/94
  (`scripts/eval_kyverno_migrate.py`).
- Safety contract (G112, G113): `docs/safety-contract.md` is generated from the code by `scripts/safety_contract.py`. It lists every
  MCP tool with `read_only`, `open_world` and tier, the verbs and resources the cluster backend can use (read from its
  syntax tree), every rule of the Helm chart's RBAC with the values that render it, what is off by default, every
  subprocess call site, and how the sanitiser treats MCP results (probed by running it). The script refuses to write
  it while an invariant is violated, and `scripts/check.sh` and `tests/test_safety_contract.py` fail when it drifts.
- Invariants that now fail the build: no tool without a capability tier is `read_only=False` except seven named
  local-state writers; the backend asks the API server for `get` and `list` only; `secrets` is never readable; no
  `exec`, `attach`, `portforward` or `proxy` is reachable; every write verb in the chart's RBAC sits behind a write
  tier's value that is off by default; the chart grants no wildcard and binds only Roles it defines; every subprocess
  is an argv list with no shell; every MCP result passes the sanitiser.
- Scorecard (G114): `docs/scorecard.md` is generated by `scripts/scorecard.py` from the golden questions, the held-out and
  training triage sets, `kube-noob selftest` and counts taken from the code, with the command next to every number.
  It lists each technology's misses and out-of-scope misfires, separates the golden score (a regression test) from the
  held-out one, and quotes the community-question tables of `docs/evals/supported-technologies.md` unchanged.
- Ceph health codes on Rook-Ceph and OpenShift Data Foundation (G111): `diagnose`, `insight` and `kube-noob signals` read
  `ceph health detail`, `ceph status` and `ceph health` (text or JSON) and a CephCluster's status, and explain each of
  135 codes (121 entries) with its meaning, likely causes, the fix in words and read-only steps: `oc` and
  `openshift-storage` on ODF, `kubectl` and `rook-ceph` on Rook, Ceph commands in the Rook toolbox marked as needing
  approval. Codes whose usual fix can lose data (unfound objects, inconsistent or incomplete placement groups, lost
  monitor quorum, full OSDs, damaged CephFS metadata...) say to stop and involve storage support, and no catalogue
  step, fix or note names a command that can lose data.
- 69 Rook and ODF Prometheus alerts map to the codes they watch, including ODF alerts whose text only says to contact
  support (CephMonQuorumAtRisk, CephMonQuorumLost, CephDataRecoveryTakingTooLong, CephPGRepairTakingTooLong): each
  now comes with the evidence to collect first. Every code and alert cites the Ceph doc section, source lines and
  rule line it was checked against (ceph/ceph eb3b634b, rook/rook 61a8fea1, ocs-operator 731e93be);
  `scripts/verify_ceph_catalogue.py` re-checks them.
- Red team of the Agent Skill and the workflow fix: the plugin offered `code_report`, whose module imports the
  Containerfile parser the plugin leaves out, so every call failed; the SAST assessment now stays out of the plugin
  and the skill with that parser, and a test imports every bundled module. Skill: pasted text goes through
  `--text-file` from a quoted heredoc, never the command line (a quote in a log line ended the JSON argument and the
  shell ran the rest); the 5 MiB cap holds for pipes and devices; a bad config or an internal failure answers JSON;
  team memory is forced off; installs pin the plugin's locked versions. MCP and REST error messages are cleaned like
  results (an unknown id could carry instructions). The videos workflow compares with the default branch's commit
  from the branches API and qualifies every ref, so a tag named like the branch cannot stand in for it, and matches
  inputs with `[[ =~ ]]` instead of a per-line grep.
- Update risks before an OpenShift update, offline (G110): `kube-noob upgrade-risks --from 4.20.3 --to 4.21.4` (and the
  `upgrade_risks` MCP tool) lists the risks Red Hat declares for that update in the public update graph
  (openshift/cincinnati-graph-data, 356 risks for targets 4.18.0 to 4.22.17, commit 7572174a, 2026-10-29), as a
  disconnected cluster would see them only through a local OpenShift Update Service. Each risk has its message, link
  and fix version, and says whether it applies to every cluster, which single fact decides it with the read-only
  `oc` command or must-gather file that shows it (installer invoker, platform type, a ClusterOperator, a capability,
  a node label, assigned egress IPs), or that its PromQL cannot be evaluated offline (shown as written). `from` is
  matched as the update service matches it, by a linear-time engine that refuses look-around, back-references and
  oversized patterns. `doctor` and every result's `knowledgeAsOf` show the snapshot date.
- PRIVACY.md said the website had no backend and that the maintainers receive nothing. Its contact, feedback and
  student-license forms send what you type to a Google Apps Script web app the maintainer runs, which stores it in a
  private Google Sheet. The website section now says what each form keeps, what it is used for and how to have it
  deleted, next to the Bring your own AI page and the Playground.
- Code scanning findings from the 0.7 merge (G109): the videos workflow ran whatever `pipeline_ref` or `tag` a dispatch
  named, in the default branch's cache scope (CodeQL: cache poisoning via execution of untrusted code, and checkout of
  untrusted code). A new `verify` job resolves the tag (`vX.Y.Z`, an existing tag) and the pipeline to commits, refuses
  any commit not on the default branch, and every later job checks out those commits. The Homebrew workflow's
  free-text `ref` input is now a `default_branch` switch. The kind posture test logs how many kubectl calls asked for
  Secrets, never their arguments; the must-gather reader compares the `node-role.kubernetes.io` label domain whole;
  two tests check a URL as a whole token instead of a substring.
- kube-noob as an Agent Skill (G108): `skill/kube-noob/SKILL.md` and `scripts/kn.py` run the plugin's tools as one
  command each, JSON out, so kube-noob also works where a local MCP server cannot run (chat on claude.ai, the
  Claude API's code execution) and where a plugin's install-time dependency resolution is not wanted. It needs Python
  3.11+ with pydantic, PyYAML and jsonschema (no MCP SDK, no HTTP stack); it forces the offline lock (no web,
  no cluster, no model) whatever the config or `KUBE_NOOB_*` variables say, caps input at 5 MiB and reads only the
  files it is given. Calls go through the new `kube_noob.tool_runner.call`, which the MCP server and the REST routes
  now share, so validation, `knowledgeAsOf` and the cleaning of instruction-shaped text are the same everywhere.
  `scripts/build_skill.py --check` (CI and `scripts/check.sh`) holds SKILL.md to the Agent Skills rules and keeps
  `references/tools.md` equal to the code; releases attach `kube-noob-skill-<version>.zip` for **Customize > Skills**.

- Gap review 2026-10 (G107, `docs/evals/gap-review-2026-10.md`: what kube-noob lacked against the Kubernetes CVE
  feed, the Helm and Argo CD advisories, Helm's best practices, kube-score, Polaris, kube-linter, Checkov and the
  Kyverno library, and what was left out and why). 69 -> 77 rules:
  - KN-S025 a `subPath` with shell or PowerShell syntax (CVE-2023-3676, Windows kubelet, fixed in v1.24.17 to
    v1.28.1); KN-ST006 a local PersistentVolume path with such characters (CVE-2023-5528) or a `../` in the
    `volumeHandle` or `subDir` of an NFS or SMB CSI volume (CVE-2026-3864, csi-driver-nfs v4.13.1; CVE-2026-3865,
    csi-driver-smb v1.20.1); KN-N011 an `ImplementationSpecific` path on ingress-nginx, which the CVE-2026-24512
    advisory says to reject at admission (fixed in v1.13.7 and v1.14.3); KN-S017 also flags ControllerRevision
    writes (CVE-2026-2270: with StatefulSet writes, pods in other namespaces; kube-controller-manager v1.34.12,
    v1.35.9, v1.36.5, v1.37.1).
  - KN-S026 credentials in a ConfigMap (a credential-named key, a URL password, a private key, an access key id or a
    token, or a `password=` line in a config file value); KN-S027 a legacy ServiceAccount token Secret
    (non-expiring); KN-S028 a binding to `system:unauthenticated`, `system:anonymous`, `system:authenticated` or
    `system:serviceaccounts` (built-in bindings left alone); KN-N012 a NetworkPolicy whose podSelector selects no pod
    of its namespace; KN-C014 an HPA target that also sets `spec.replicas` (every apply resets it; 0 deactivates the
    HPA).
  - Admission policies (VAP and Kyverno) for KN-S025 to KN-S028, KN-N011 and KN-ST006, equal to the audit on the
    random corpus; NIST controls (new: AC-14, SI-10), the red team (RT-PRIVESC, RT-SECRET-LEAK, RT-EXPOSURE,
    RT-RESOURCE-STARVATION) and the threat model (TM-E02, TM-E04, TM-I01, TM-I02) read the new rules.
  - helm-audit: a symlinked `Chart.lock` (CVE-2025-53547), a chart or dependency name that is a path
    (CVE-2024-25620, CVE-2026-35206), a `values.schema.json` over 10 MiB (CVE-2025-32387), `getHostByName`
    (CVE-2023-25165), `lookup` (empty under `helm template`, so the audited render differs from the install), a
    CustomResourceDefinition in `templates/` and a dependency over plain `http://`.
  - The generated manifests and Helm charts leave `replicas` to the HPA when autoscaling is on (the chart uses the
    `helm create` conditional), as the Kubernetes docs recommend; the `k8s-ex-ha-web` exercise now asks for the HPA's
    `minReplicas` instead of `spec.replicas`, and the gate's good bundle drops `replicas` under its HPA. The admission
    webhook warns on KN-C014 with lookups (never enforces it) and skips KN-N012 (it needs the namespace's pods).
- kube-noob.com is built from this repository's releases by a separate site repository; this repository keeps only
  the product. The site's own third-party notices are on the site (`/notices/`).
- CVE signatures in the audit (G106): KN-S021 gitRepo volume (CVE-2024-10220, CVE-2025-1767; deprecated since 1.11,
  off by default from 1.33, gone after 1.35: clone with an init container into an emptyDir), KN-N008 Service
  externalIPs (CVE-2020-8554, no patch; DenyServiceExternalIPs), KN-N009 risky ingress-nginx annotations (the Critical
  and High lists plus the annotations behind CVE-2021-25742, CVE-2023-5043/5044, CVE-2025-24514/1097/1098,
  CVE-2025-15566, CVE-2026-1580, CVE-2026-24513 and CVE-2026-3288), KN-N010 a controller ConfigMap that enables
  snippets, Critical-risk annotations or unvalidated paths, KN-S022 '+' or '=' in a pod sysctl (CVE-2022-0811,
  cr8escape, CRI-O), KN-S023 workingDir under /proc and KN-B011 Containerfile WORKDIR under /proc (CVE-2024-21626,
  Leaky Vessels, runc 1.1.12), KN-S024 an ingress-nginx controller image below the releases that fix CVE-2025-1974 and
  the later advisories (critical when the validating webhook is on), KN-V019 the retired ingress-nginx (archived
  2026-03-24; move to a Gateway API implementation), and KN-S008 now flags a Localhost seccomp profile with no file
  (CVE-2023-2431). Each cites the Kubernetes CVE feed issue or the GitHub advisory, ships fixtures and an admission
  policy, and feeds the red team (RT-PRIVESC, RT-EXPOSURE) and the threat model (TM-E02, TM-S03, TM-E04).
- `demos/video/stage/build.sh` honours `KN_SCALE` (1 for 1920x1080, default 2 for 4K).
- Videos in the brand: `docs/brand/tokens.json` and `docs/brand/BRAND.md` are the one source for the palette (the
  icon's navy, blue and green), type, tagline and call to action. Inter 4.1 and JetBrains Mono 2.304 are bundled
  (SHA-256 pinned) and injected under their own family names by `demos/video/brand.js`, so CI renders look like local
  ones; a render stops if a brand font did not load. The walkthrough, its thumbnail and the three animated videos use
  them, end on the brand end card with kube-noob.com, and say "Get it at kube-noob dot com" instead of "link below".
- Animated videos: the mascot rests clear of the terminal, captions are never drawn under a window, and
  `capture.js --check` fails a video whose frames break either rule. The walkthrough capture gets `--stills`; both
  captures write an output file only when the encode succeeded, from JPEG quality 100 frames (51.8 dB PSNR against
  lossless PNG frames after the CRF 16 encode, three times faster in 4K; `--frames png` for lossless).
- Video numbers come from the code: `demos/video/facts.py` fills every count, score and line number in the scripts
  when a video is built, and records the terminal lines (the CLI audit, Claude's audit and fix tool calls, the
  sidecar session from the CI transcript). The published videos had drifted: 23 MCP tools and a 68 MiB peak in the
  sidecar video (0.6.0: 41 tools, 92 MiB), findings at lines 21, 23, 24 in the Claude video (23, 25, 26), "sixty
  rules" (61), "61 real questions" (63), "4 safe fixes" (5). `tests/test_video_facts.py` fails a script that types a
  number, names a rule the audit does not find, or uses a fact that does not exist.
- `videos.json` is checked against `demos/video/stage/videos.schema.json` before any voice is spoken.
- Sound: every mix is normalised to the brand loudness before encoding (one linear gain, plus an oversampled
  true-peak limiter only when the gain needs it; the single loudnorm pass had left the teaser at -17.6 LUFS), and
  each finished video is measured (`demos/video/loudness.py`): -16 LUFS within 0.5 LU, true peak at most -1.5 dBTP,
  audio as long as the picture, or the build fails.
- Captions: every video gets a WebVTT file from its voice-over timings (two lines of 42 characters, timed to the
  voice), for the website, YouTube and LinkedIn. The walkthrough render also writes `youtube-description.txt` with
  its numbers filled and the chapters at the real scene times (the script's had drifted by up to 8 seconds); its end
  card now lasts 12 seconds, long enough to be a YouTube chapter and carry an end screen.
- Every release gets its videos (`.github/workflows/videos.yml`, called by `release.yml` after the release exists,
  or run by hand for an existing tag): 4K masters and 1080p copies of the walkthrough and the three animated videos,
  WebVTT captions, poster frames, the YouTube thumbnail and description, and `SHA256SUMS-videos.txt`, rendered from
  the tag's own code with the sidecar transcript its CI run recorded, each file measured before it is attached.
- CI checks the videos on every change in a few minutes (`videos` job): the scripts, every fact, the layout rules
  on every frame and stills of every scene, with `--engine silent` (no voice model; the same timing). Playwright is
  pinned in `demos/video/package-lock.json`.
- `tests/test_guidance.py` checks rows G100 and later too (it matched only two-digit ids).
- Brand review: the social preview, LinkedIn banner, post and profile images are rendered in the bundled fonts and
  the brand colours (`docs/brand/render.js` through `brand.js`) and carry kube-noob.com; the banner no longer says
  "cited" or "pipx install" and the post no longer says "60 audit rules" (61, and a static image now carries no
  count). BRAND.md names the roadmap's headline under test ("The ground truth your AI SRE checks against"). The
  README's trademark line names every product it mentions, and `tests/test_brand.py` checks its counts (rules,
  playbooks, red-team scenarios, tracks and lessons, protocol steps) against the code.
- Video red-team fixes:
  - The walkthrough no longer says every finding carries an RHACS policy; only the findings of rules that map to one do.
  - Captions cut a clause that is too long for one cue at the word nearest its middle and balance the two lines, so
    no word is left alone on screen ("fixes." had flashed by for 0.4 s). Every cue stays on screen for at least
    0.8 s, and the check no longer exempts short text.
  - The sidecar memory limit is read from the container's cgroup (`memory.max`) instead of being typed in the
    recording script, and facts.py refuses a transcript whose limit differs from the manifest's, or whose pod port
    was not shown closed.
  - The mascot's flame no longer covers the hyphen of "kube-noob" in the sidecar video, and `capture.js --check`
    now fails any frame where a rocket or its flame covers a label.
  - Terminal text, the memory gauge and the shapes in the animated videos use only brand tokens. The brand test also
    refuses an rgb copy of a token. The DNS label no longer shows the kind-only port 53.
  - Cut recordings say so on screen ("… 8 more lines", "… 12 medium and low findings…").
  - `demos/ai-video-prompts.md` now says word for word what the rendered videos say, with a test that keeps it so.
    The answer Claude gives in the MCP video is checked against the example and the audit.
  - `audit.high` counts high findings only, as the CLI header does; `audit.critical` is a fact of its own.
  - The release videos workflow (`videos.yml`):
    - attaches every video that rendered and still fails the run when a leg did not;
    - renders three of the four videos even without a sidecar transcript;
    - takes the transcript from any ci run whose sidecar step passed, even when another job failed;
    - attaches the transcript to the release, so a later re-render does not depend on a 90-day artifact;
    - refuses a transcript of another version;
    - reads the facts from the tag's checkout when `pipeline_ref` is set.
  - The loudness normaliser keeps the whole true-peak headroom for the AAC encode.
  - Second red-team pass:
    - A word wider than a caption line is refused with the reason instead of crashing the wrapping.
    - A short clause after a long one joins it, and a span too short to read is refused as such.
    - Memory limits are read as Kubernetes quantities (0.5Gi, 1Ti).
    - A critical finding shows as CRIT.
    - Check marks and iso shapes use brand tokens.
    - The release keeps a transcript only when the sidecar video rendered from it.
    - Every ci run checks the fresh sidecar transcript with facts.py, including the version.
- The KN-S022 fixture puts the cr8escape payload in the sysctl value, as the advisory describes; the API server
  refused the old one (payload in the name) before admission, so the policy test on kind could not see the policy.
  The policy test creates every namespace its fixtures name (ingress-nginx for the controller rules).

- Video redesign (from a review of the published cuts: mostly empty terminals with small text, the same laptop shot
  four times, and no visual payoff):
  - The walkthrough puts the chapter's point in a rail beside a terminal sized to what it shows. The font is the
    largest that fits (22 to 36 px at 1080p). The lines to look at light up once the output is printed: findings,
    scores, verdicts and read-only steps. A slow push-in keeps every frame moving, and commands type fast, so no frame
    holds an empty box. Chapter cards become big numbers with progress dots over the brand aurora.
  - The MCP video gets a payoff scene, from the same audit the facts use. The example's YAML is shown with each finding
    lighting its line and a ring counting to the score. Then the fix's diff appears, the fixed lines turn green, the
    ring climbs to the score after the fixes, and the changes left for a person are named. The MCP terminal now uses
    31 px type in a box as tall as its lines.
  - The voice says "2 a.m." as "2 AM": Kokoro took the periods of "a.m." as sentence breaks ("two A. M.") and paused
    twice. RHACS is "RH ACS", because "R H A C S" made the A sound like "uh". `tests/test_video_voice.py` fails any
    spoken line that still has an abbreviation with periods or a lone spelled-out "A".
  - The mux cuts the sound to the picture's own length instead of using `-shortest`. On the walkthrough, `-shortest`
    dropped the last two frames (video 150.167 s against audio 150.233 s), and the loudness check refused the file.
- `corpus-refresh`: a saved Jira copy that no longer decrypts (CORPUS_PASSPHRASE changed since it was saved) starts
  a new copy with a warning instead of failing the daily run ("bad decrypt" on 2026-10-29).

## 0.6.0 - 2026-10-29

- New documents for the weakest technologies in the owner's by-technology file, written from each project's own
  docs by writers that never saw the test half, every claim checked against the cited lines: Helm template functions
  (`range`, `toYaml` and `nindent`, `default` and `required`, `tpl`, `.Files`, `lookup`, subchart values), Gatekeeper
  usage (Rego in ConstraintTemplates, audit results, `spec.match`, ExpansionTemplate for workloads, install on
  OpenShift) and kubectl output and scripting (jsonpath, custom-columns, `--sort-by`, `--field-selector`, logs, `wait`,
  `exec`, `diff`). Four more drafts are held back because blinded graders on real posts found them worse more often
  than better: Rook-Ceph operations, Rook-Ceph troubleshooting, Jobs/CronJobs and kustomize, and Kyverno usage. In a
  long pasted post (over 300 characters), the words that name a document's subject ("gatekeeper", "rego", "helm",
  "chart") no longer count toward the words the document must share with the post, because every post about that
  subject shares them. A typed question or a short post still counts every word. Measured on the owner's two answered
  files with two blinded graders per row:
  - the subject rule on the train half: 69 and 61 answers better, 25 and 25 worse;
  - the shipped change against the previous answers on the test half, every changed row not used for a decision
    (122): 54 and 53 better, 31 and 27 worse. The 132 test rows that decided which drafts ship are retired.
  - Reported-issue answers fell from 523 to 515, because the new documents explain words that had looked rare.
  - Golden: unchanged in scope (89 of 96); out of scope 22 of 23 (rosa-019 now abstains).
- Red team of the 0.6.0 candidate (an independent agent that built and installed the wheel): no high findings, two
  medium, three low, all fixed. A must-gather namespace with a trailing newline (`"shop\n"`) passed the name check,
  because Python's `$` also matches before a final newline, and split a printed read-only step into two shell lines
  (the second any no-argument command, such as `env`); every validator in the package now ends with `\Z`, and a test
  fails on any new one anchored with `$` (pydantic fields keep `$`, which its Rust engine reads as the end of the
  text). The documented `known-issues 'could not find any suitable subnets for creating the ELB'` example found
  nothing: an error copied word for word from an issue (seven words in a row, one of them rare) now matches it, with
  `exactError: true`; on the owner's 6,218 community rows no match changed. With no playbook matched, plain Kubernetes
  is told to paste `kubectl` output, not `oc`; plain Kubernetes and other clouds no longer get ROSA or OpenShift
  reading (a GKE PVC post cited the ROSA EFS doc), and the RWX fix starts with what any cloud needs (a file-storage
  class whose driver supports ReadWriteMany) before the AWS and ODF specifics: 4 community rows changed, all in that
  fix's wording. `scripts/bump_version.py` now moves the `MAJOR.MINOR` image tag in `docs/install.md` and the versions in
  `docs/openshift-catalog.md`.
- A RHACS ticket (roxctl, Scanner, Central, the UI) that never says the cluster is OpenShift is no longer matched
  against the OpenShift release notes: the OCPBUGS items it got shared only words with it. Graders on the 10 community
  rows that changed: 10 better. Jira key recall unchanged.
- Kyverno and Gatekeeper have no playbook of their own, so a question about the policy itself ("How do I exempt only
  this Job without editing the policy?") gets the document section on that mechanism first (the PolicyException
  section), then the policy explainer. Golden pol-004 now answers: in scope 89 of 96; no community row changed. A
  Kyverno ValidatingPolicy denial ("Policy require-team-label failed") now names its policy.
- The RHACS admission playbook needs a denial: the product's name alone ("stackrox", "Red Hat Advanced Cluster
  Security") had named it on almost every RHACS ticket (roxctl and Scanner bugs, CI flakes, feature requests).
  RHEL, "Red Hat" or RHACS alone no longer make a cluster OpenShift for steps and causes (they still count for the
  bug matcher); RHOCP does. Golden unchanged (88 of 96). Blinded graders on the rows that changed: the RHACS change
  test half 60 rows (58 and 58 better, 1 and 1 worse), train half 77 (75 better, 0 worse); the cluster-context change
  test half 60 rows, mostly `oc` against `kubectl` (7 and 2 better, 4 and 3 worse), train half 66 (7 better, 4 worse),
  where the losses were OpenShift posts that only say RHOCP (now recognised) or name RHACM.
- A policy denial whose question is about the policy itself ("Should I just edit restricted-v2?", "how do I make the
  message friendlier?", "what are my options?"), or whose explainer has no change to offer, gets the engine's own
  playbook first (ValidatingAdmissionPolicy, SecurityContextConstraints, Pod Security Admission, RHACS), with the
  policy explainer right after it; a question about what to change in the object keeps the explainer's specific
  change first. The owner delegated this call. Golden pol-002, pol-015 and rhacs-001 now answer: in scope 88 of 96;
  no community row changed (9 posts carry a policy denial, none of this kind).
- Answers fit the post's infrastructure (from the community graders' notes). `rosa` steps need a ROSA platform or text
  that says ROSA (they had shown on EKS, GKE and minikube posts); OpenShift text gets the openshift-dns steps,
  including `oc logs -n openshift-dns -c dns -l dns.operator.openshift.io/daemonset-dns=default`, and plain
  Kubernetes the kube-system CoreDNS steps, never both; with nothing pointing at a cause, an AWS cause (EFS, EBS,
  security groups, cloud firewalls) is no guess for text about another cloud or self-run hardware, and the NFS mount
  cause and fix no longer read as EFS-only. An `Init:CrashLoopBackOff` gets its own cause, the init containers'
  status and `kubectl logs <pod> -c <init-container> --previous`. "timed out waiting for the condition" names the
  mount playbook only next to mount, attach or volume words (alone it is Helm's, kubeadm's and every wait loop's).
  More English words are never taken as a namespace name. Held-out set 79 to 80 of 114; golden unchanged. Blinded
  graders on the rows that changed: test half 44 rows (28 and 36 better, 1 and 1 worse: a Kubespray-on-RHEL post read
  as OpenShift), train half 50 (37 better, 2 worse); the timeout change 15 rows, 15 better.
- Triage tuned on a training set and checked on real posts. Cause patterns for 11 playbooks were tuned on a new
  training set (`tests/fixtures/triage-train`, 171 questions written by an agent that saw only the causes; the
  held-out set is never tuned on): an image that still runs on old nodes points at a removed tag; a bare name in
  `pull access denied for <name>` points at a local image, not a private registry; `Volume capabilities not
  supported` at an access mode the class cannot serve; the kernel OOM killer and NotReady nodes at node-level OOM;
  caches and raised limits that only delay the kill at a leak; requests from a shared template next to low
  `kubectl top` usage at oversized requests; OVN at an EgressFirewall; "not expired" no longer counts as expiry.
  When nothing points at a cause, CrashLoopBackOff, image pull and OOM answers show their most common cause (the
  process exits right after start; a wrong or missing tag; a limit below the working set) instead of a guess from
  shared words. Symptoms in plain words now name a playbook when they are specific to the failure: a Service with no
  endpoints (and `get endpoints` tables showing `<none>`, `notReadyAddresses`), a pod that keeps restarting, a probe
  that keeps failing, a pod flipping between Ready and NotReady, a PVC that stays Pending, a pull secret that cannot
  be retrieved, a default-deny policy, permission denied on a mounted volume, RHACS blocking a deployment,
  `NET::ERR_CERT_*`, an unmarshalling error about UTF-8, Pending for lack of memory, `no servers could be reached`,
  a DNS server on port 53. Signals that two blinded graders found harmful on the community halves were removed before
  shipping: a probe mentioned in passing, "mount failed", SERVFAIL and other DNS words, pod-to-pod traffic (on feature
  requests, design questions, Docker posts and CNI or CSI bug reports they named a playbook with the wrong cause).
  Steps carry the names the input gives and never an English word: pod, PVC and namespace names come from
  command-shaped text (no more `kubectl describe pod keeps` or `-n issue`), and Service steps use the Service name
  and selector from the paste (`kubectl get svc web`, `Selector:` lines, `{.spec.selector}` output). Measured:
  training set 87 to 136 of 171 causes right; held-out set 63 to 79 of 114, no item lost; golden unchanged (85 of
  96 in scope, 21 of 23 out of scope, regressed 0). Community test half, two blinded graders: 28 answers changed in
  content (15 and 17 better, 4 and 7 worse), the default causes changed 105 more (24 and 25 better, 1 and 2 worse),
  and 30 answered rows lost an English word in a name slot; the train half agreed (31 changed: 16 better, 7 worse;
  default causes 120 changed: 94 better, 5 worse).
- Cause-linked triage: the 17 playbooks that answer most real posts (CrashLoopBackOff, image pull, pull secret,
  OOM, config errors, invalid UTF-8, pending resources, PVC pending, mounts, probes, Service endpoints, RHACS
  admission, eviction, DNS, NetworkPolicy, x509, ROSA HCP nodes) tie each root cause to the words that point at it,
  the read-only steps that confirm it and its fixes. The answer shows the cause the input points at, that cause's fix,
  and its steps first; an OpenShift- or ROSA-only cause is not chosen when no platform is given and the text never
  says OpenShift or ROSA, and such text gets `kubectl` steps. Owner report: "ImagePullBackOff when the pull secret
  sits in a different namespace from the pod." had shown the OpenShift internal-registry cause and the image-puller
  fix; it now shows the pod-namespace cause, `kubectl create secret docker-registry ... && kubectl patch
  serviceaccount ...`, and `kubectl get secrets -A --field-selector metadata.name=<secret>`. New steps and fixes:
  the Deployment's image, pull secrets and ServiceAccount for image pulls; DNS full Service names, upstream resolvers
  and cluster DNS health; cloud firewalls for blocked traffic; certificate subjectAltName; missing volume sources;
  the RHACS Collector pods and logs. Measured on a held-out set of 114 questions written by an agent that saw only
  each playbook's causes (`tests/fixtures/triage`, `scripts/eval_triage.py`, gated by `tests/test_triage.py`): the
  labelled cause is shown for 63 (was 50). On the community test half, an independent grader compared what users see
  (cause, fix, first steps) on 121 answered rows that changed: 78 better, 7 worse, 36 neither.
- Documents that answer a pasted post are marked related reading (`related: true`); the generic gather steps (get
  pods, describe, events, logs) appear only when the text or the platform names a cluster, otherwise the answer says
  to paste the error, events or logs; a typed conceptual question ("What is the difference between Degraded and
  Available...") whose only playbook is a weak match (confidence below 0.4) gets the document section that explains
  it first when its heading shares two specific words. Golden ocp-016 now answers: in scope 85 of 96.

- `kube-noob must-gather analyze <dir|.tar|.tar.gz|.tgz>`: opens a must-gather (or `oc adm inspect` output) safely
  and offline, and says what it holds: each gather image's directory with its `version` and `timestamp`, the
  resource files by group and resource, namespaces, pods and logs. Nothing is extracted to disk and nothing is run:
  archives are read as a stream; a member with an absolute path, `..` or a NUL refuses the whole archive; links,
  devices and FIFOs are never followed or read; files named like Secrets are never read (oc adm inspect already
  elides their values; kube-noob does not open them at all); nested archives are listed, not opened. Caps bound the
  file count, the bytes processed (a gzip bomb stops at the cap), each file, what is kept in memory and the nesting
  depth; logs keep their last MiB. The layout was read from openshift/oc's `must-gather` and `inspect` source.
- Answer quality, measured on 25,292 community questions (`scripts/eval_questions.py`,
  [docs/evals/community-questions.md](docs/evals/community-questions.md)): an OpenShift release-note bug no longer
  answers questions about other platforms (5,274 such answers before, 29 after): with no platform given, diagnose,
  insight and the watch search the release notes only when the text says it is about OpenShift, and everyday English
  words in any inflection ("deployed", "following", "mirrors") no longer count as rare evidence. OpenShift and ROSA
  playbooks need OpenShift or ROSA words when no platform is given (an OpenShift playbook's specific patterns, such
  as nginx's `mkdir() ... (13: Permission denied)`, still name it). New trigger phrases: a PVC stuck in words, DNS
  trouble in words, `oc get co` rows and `*ControllerDegraded` reasons. Documents are offered only when they share
  enough specific words with the question; forum posts that ask in their title or a sentence are read as questions;
  reported-issue findings in `insight` carry the issue summary as their title. A graded sample of 76 rows is in
  [docs/evals/community-questions-grades.csv](docs/evals/community-questions-grades.csv) (ids and verdicts, no
  question text); `--grades` carries each verdict over while the row's answer is unchanged and lists the rows a
  change moved, so a tuning change is re-graded only where it changed an answer.
- Second tuning round from the graded sample: new knowledge, each fact checked against the Kubernetes and OpenShift
  documentation, for listing a Deployment's pods by label selector, a kubelet that will not start (swap, cgroup
  driver, runtime socket, expired client certificate, and the API server's `--kubelet-certificate-authority`), etcd
  backup and restore (`etcdctl`/`etcdutl`, OpenShift's `cluster-backup.sh`), reaching an Ingress from outside and
  why an Ingress serves HTTP and HTTPS only, moving a Docker Compose app with Kompose, and a non-root container that
  cannot write its volume (`fsGroup`). On OpenShift a process
  cannot listen on a port below 1024: the arbitrary-UID playbook and doc now say so (`listen EACCES` on port 80).
  Documents are offered more carefully: with no platform given, a doc written only for OpenShift or ROSA needs the
  question to say OpenShift or ROSA (as the playbooks do); a doc can declare `requires` word groups in its front
  matter (the Compose page needs Compose and a Kubernetes word, the etcd page a backup word); a typed question that
  names something the knowledge has never seen needs a document sharing three of its words; and shared words are
  counted over the whole section, not the 700-character preview. Checked on 40 held-out rows by an independent
  grader (docs/evals/community-questions-heldout.csv): wrong answers 33 to 14; `scripts/eval_questions.py` takes
  `--grades` more than once.
- New playbook DBG-ENTRYPOINT-NOT-FOUND: `exec: "<cmd>": executable file not found in $PATH` or `stat ...: no such
  file or directory` when a container is created means its command is not in the image (runc looks it up with Go's
  `exec.LookPath` at create time). New knowledge on kubeconfig credential plugins (`exec`, `installHint`, relative
  paths) for "getting credentials: exec: executable ... not found".
- A question that names another product (Istio, Argo CD, Trivy, Terraform, Docker Compose...) is answered by a
  document only if that document mentions the product: a doc sharing Kubernetes words with an Istio question does
  not answer it. `scripts/eval_questions.py` scores rows whose CSV carries accepted answers (`answer_text`): the share
  of the answer's specific words in kube-noob's top finding, totalled per answer kind, without writing the answer
  text out; `--data-dir` evaluates with a prepared data dir (for example with the official docs corpus built).
- Per-technology measurement: [docs/evals/supported-technologies.md](docs/evals/supported-technologies.md) lists
  what kube-noob answers from for each supported technology (Kubernetes, OpenShift, ROSA HCP, Helm, RHACS, admission
  policy engines, ODF) and how well it answers, graded on a fixed test half of the owner's answered questions.
  `scripts/eval_questions.py --split train|test` evaluates one fixed half (by a hash of the row id) and reports
  results per technology. `scripts/eval_golden.py` runs the golden question set (`tests/fixtures/golden/`, original
  questions written from each technology's official documentation, with out-of-scope questions that must stay
  unanswered) and fails when an item that passed regresses; `tests/test_golden.py` runs it in CI. Test rows whose
  grading informed a change are listed in `docs/evals/community-questions-retired.csv` (ids and the change only)
  and `--split test` leaves them out (`--retired` names another file). The golden set holds 119 questions
  (Kubernetes, Helm 3, OpenShift, ROSA HCP, RHACS, admission policy engines) written by independent agents from the
  official docs at pinned commits and graded by other independent agents; the baseline is 7 of 96 in-scope
  questions answered by the top finding (Kubernetes 4 of 16) and 15 of 23 out-of-scope questions left unanswered,
  each miss with its gap recorded. The SCC playbook also matches "unable to validate against any security context constraint" when a forum mangled the line.
- Helm usage knowledge (Helm had the lowest graded score, 2 of 20 helpful): a new cited document,
  `helm-templates-values`, from the Helm documentation: values precedence (`-f` and `--set`, right-most wins) and
  removing a default with `null`; why `helm upgrade` forgets earlier `--set` values and what `--reuse-values`,
  `--reset-then-reuse-values` and `--reset-values` do; quoting strings but not integers; `.` and `$` inside
  `range` and `with` ("nil pointer evaluating interface {}"); `index` for keys with dashes; `include | nindent`;
  `required`; the checksum annotation that rolls pods on a ConfigMap change; rendering one template; and the Helm 3
  changes (a release name or `--generate-name`, no `--name`, `uninstall --keep-history`, namespaced releases). It
  answers only questions that name Helm, a chart or `values.yaml`. The image-pull playbook now names an image built
  only on a workstation (minikube, a local Docker) with `:latest` or no tag, so `imagePullPolicy` defaults to
  `Always`, and proposes `minikube image load` or `minikube docker-env` with `IfNotPresent` or `Never`.
- Golden gaps closed for Kubernetes and Helm, each checked against the official page the grader named
  (kubernetes/website, the kubectl and client-go source, the Helm 3 docs): new playbooks for an API server kubectl
  cannot reach (`Unable to connect to the server: dial tcp ...: i/o timeout`, `The connection to the server ... was
  refused`, and `localhost:8080` meaning no kubeconfig; it no longer reads as a NetworkPolicy problem), a stalled
  rollout (`exceeded its progress deadline`), a PVC stuck in Terminating (the `kubernetes.io/pvc-protection`
  finalizer and the pods still using it), `helm repo add` on an existing name (`--force-update`), an upgrade blocked
  by removed APIs in the stored release (helm-mapkubeapis) and a template that renders invalid YAML (whitespace
  chomping, `nindent`). Existing playbooks gained the documented CrashLoopBackOff back-off (10 s doubling to 300 s,
  reset after 10 minutes), `kubectl debug --target` for images without a shell, the CoreDNS checks (resolv.conf,
  `k8s-app=kube-dns` pods, logs, EndpointSlices, the `system:coredns` ClusterRole), the kubeconfig left over from
  `kubeadm reset`, and `--take-ownership` for Helm adoption. New documents: kubeadm first-day problems (CoreDNS
  Pending until a CNI, `malformed pair` extra-args), Deployment rollouts (history, undo, revision limit), Helm CLI
  operations (`--set` escaping, OCI push, rollback, three-way merge, Helm's paths) and Helm chart authoring (`crds/`,
  hooks, library charts, template comments). Flux HelmRelease, Chart.js and AWS Lambda questions no longer get Helm
  or ROSA documents. Golden: Kubernetes 13 of 16 and Helm 13 of 16 (a fit: those items named the gaps); on the
  community test half, which the changes were not built from, 36 answers moved: 4 better, 2 worse, 30 neither.
  The reported-issue matcher and the ticket correlation now call a word rare when it is in at most 2 sections of
  the bundled docs (`GENERAL_MAX_CHUNKS`, a count), not 2% of them: as a share, the new documents had made more words
  rare and four rows that pointed at the right bug named an unrelated one. A count of documents was measured as well
  (a document's title is indexed with every section, so long documents make their title words look common): it made
  more words rare, and on the community test half 33 answers moved, 4 better and 24 worse (22 rows with no answer
  named an unrelated bug), so the section count stays and those rows are retired.
  `helm repo list` is classified as a read-only step (`helm repo add`, `update` and `remove` stay changes).
- `insight` findings show the cause and fix that fit the input, not the first of the playbook's list: each cause and
  fix is scored by the words it shares with the pasted text, each word weighted by how rare it is across all
  playbook text (a pasted minikube `ErrImagePull` now shows the local-image cause and `minikube image load`, not a
  registry typo and an image pull secret). Playbook and policy findings carry a `fix`, printed by the CLI; a policy
  finding lists every change the requester can make (exceptions and new permissions stay with the policy owner). A
  Pod Security denial followed by a question in the same paste now reads every violated check, not only the first.
- The reported-issue matcher counts each piece of evidence once: "item" and "items", or "openshift-etcd" and
  "etcd", were two of the three rare shared words a match needs. On the train half of the owner's answered questions
  55 top answers changed; an independent grader found all 55 earlier answers wrong, and 10 of the rows now point at
  the bug the report itself names (the original of a clone). On the whole train half, reported-bug answers on posts
  that are not Red Hat bug reports fell from 234 to 134; recall of the exact key in the top 3, when indexed, went from
  21 to 19 of 33 (two keys that were third). Checked on the test half, which the change was not tuned on: 52 top
  answers changed, all 52 earlier ones wrong, 12 better now (11 point at the clone's original), none worse.
- Golden gaps closed for OpenShift, ROSA HCP, RHACS and the admission policy engines, drafted from the cited
  official pages (openshift-docs 4.22 and rhacs-docs-main, the stackrox source, kubernetes/website, the Kyverno and
  Gatekeeper sites) by agents that never saw the golden questions, then reviewed and verified line by line: 19 new
  playbooks (OpenShift build image quota, CNI not ready, OLM OperatorGroup, image prune registry errors, CRI-O storage
  wipe; ROSA OCM5011, OCM5010, ELB service-linked role, user-role not linked, expired rosa token, Karpenter discovery
  tag and CreateTags; RHACS break glass, webhook failure policy, Scanner registry and CVE-data warnings, Collector to
  Sensor, roxctl image check; ValidatingAdmissionPolicy denials), 14 new documents (OpenShift install and bootstrap,
  ClusterOperator conditions and stuck updates, etcd quota, pod security label sync, service serving certificates;
  ROSA HCP lifecycle and troubleshooting; RHACS enforcement, policy rules and scope, roxctl in CI, secured cluster
  troubleshooting; ValidatingAdmissionPolicy, Kyverno, Gatekeeper), and new sections for Pod Security (server-side
  dry run, enforce only on Pods) and SCCs (PSA and SCC together, `openshift.io/required-scc`, granting to the
  ServiceAccount). The Kyverno, Gatekeeper, SCC and VAP explainers tell the policy owner the documented options
  (PolicyException, `enforcementAction: dryrun`/`warn`, exemptions, `messageExpression`, `[Warn, Audit]`). An RHACS
  webhook that could not be called (timeout) is no longer read as a policy denial; `oc adm prune` without
  `--confirm` and `aws ... describe-/get-/list-` are read-only steps; a document can declare `worksWith` products it
  applies to without naming them (roxctl runs in any CI system); short product names in the named-product gate
  ("aro") must be whole words of a document, and Azure Red Hat OpenShift questions no longer get ROSA documents.
  Golden in-scope answers: 7 of 96 at the baseline, 72 of 96 now (a fit; OpenShift and ROSA items are asked with
  their platform). On the community test half, which none of these changes were built from: 62 answers moved, 8
  better, 3 worse, 51 neither.
- A prefixed name written bare matches: the tokenizer also keeps the hyphenated name after a slash
  (`service.beta.openshift.io/serving-cert-secret-name` gives `serving-cert-secret-name`,
  `openshift-operator-lifecycle-manager/catalog-operator` gives `catalog-operator`), and the bug matcher counts the
  prefixed and the bare name as one piece of evidence. A question that names AWS Security Hub gets no document. Golden
  set unchanged (72 of 96 in scope, 18 of 23 out of scope left unanswered). Train half: 4 answers moved (2 better, 1
  worse, 1 neither); test half, not tuned on: 10 moved, 6 better, 2 worse, 2 neither (independent grader).
- Questions about Falco or NeuVector get no document (golden rhacs-019 and rhacs-020 had drawn the RHACS default
  policies and the image document). Golden RHACS out of scope 4 of 4 left unanswered (was 2); community test half: 2
  answers moved, both better (independent grader).
- Helm: `helm list` showing few or no releases has its own section (Helm 3 keeps each release in its namespace, so
  after moving from Helm 2, or after switching context, use `-n` or `-A`), and the template-scope section names the
  `template` call without a dot and its `unknown object type "nil"` error (helm-www Named Templates and Changes since
  Helm 2). A paste whose last sentence asks is also read as a question, so a post that quotes a template call gets
  documents; "although" and "though" are everyday words, not unknown terms. Golden: Helm 15 of 16 (helm-006 and
  helm-010 now answer, a fit), and an independent regrade of every golden miss moved RHACS to 14 of 16; in scope 76
  of 96. Community: train half 8 answers moved (3 better, 5 neither), test half 10 moved (5 better, 0 worse, 5
  neither).
- A `#` line inside a fenced code block (a shell or YAML comment) no longer starts a new document section: the SCC
  document's `openshift.io/required-scc` section had been cut in three at the `# ...` lines of its example, so its
  first part lacked the example, the "SCC must exist" rule and the check command. Golden ocp-011 and pol-018 now
  answer: in scope 78 of 96 (OpenShift 12, policy 10). Community: train half 3 answers moved (1 better, 2 neither);
  test half 7 moved (1 better, 2 worse, 4 neither: the two worse rows moved because one document has fewer, longer
  sections, which shifts every search score a little).
- Documented answers for six more golden gaps, each from the cited page: the termination message and
  `terminationMessagePolicy: FallbackToLogsOnError` (kubernetes/website, Determine the Reason for Pod Failure), CPU
  limits throttle while memory limits are enforced reactively by OOM kills (Resource Management for Pods and
  Containers), `helm install/upgrade --take-ownership` (Helm 3 Advanced techniques), ROSA HCP and Classic compared
  (control plane, infra nodes, upgrades, EC2 footprint) and the Multi-Attach recovery after a node crash
  (`oc delete pod <old_pod> --force=true --grace-period=0`, the volume is released after six minutes) from the
  OpenShift docs, and a task-led heading for rolling a ValidatingAdmissionPolicy out as `[Warn, Audit]` before
  `[Deny]`. The pod-debugging, storage access mode and requests-and-limits documents now need a word of their subject
  in the question (`requires`): with the new sections, generic words such as container, volume and exit had drawn
  them to ECS, EBS and C questions. Golden in scope 84 of 96 (Helm 16, Kubernetes 15, policy 11, ROSA HCP 16).
  Community: train half 66 answers moved (38 better, 8 worse, 20 neither); test half 66 moved (32 better, 12 worse,
  22 neither), independent grader; most of the better rows are unrelated documents no longer given.
- The 19 documents that answered most community questions (the Kubernetes overview, RHACS, everyday errors, images,
  Ingress, kubelet, NetworkPolicy, TLS, Helm, label selectors, DNS, RBAC, scheduling, removed APIs, Services, Pod
  Security, learning paths, topology spread) now need a word of their subject in the question, and of Kubernetes
  where their own words are generic (image, certificate, label, service). Measured on the community halves, where
  these documents mostly answered posts about something else: on the test half, document answers fell from 1,032 to
  633 rows. An independent grader compared every moved answer among the answered test rows (80: 60 better, 4 worse,
  16 neither) and a random 100 of the other moved test rows (84 better, 3 worse, 13 neither); on the answered train
  rows 85 moved: 63 better, 3 worse, 19 neither. Golden unchanged in scope (84 of 96); an AWS IAM question no longer
  gets the image document, so out of scope 21 of 23 are left unanswered.
- New playbook DBG-INVALID-UTF8 for `grpc: error unmarshalling request: string field contains invalid UTF-8` (asked by
  the owner; kube-noob had answered it with generic gather steps only). Its causes come from public reports and say
  so: an environment variable from a Secret or ConfigMap that decodes to bytes that are not UTF-8 (often a value
  base64-encoded twice, or binary data), rejected by the container runtime with the pod in `CreateContainerError`,
  reported after nodes moved to containerd 2.2; and the RHACS Collector case
  (`String field 'storage.ProcessSignal.args' contains invalid UTF-8 data`, RHACS 4.5, ROX-26025). Fixes: plain text
  under `stringData` or base64 encoded exactly once under `data`, binary data as a mounted file. The read-only steps
  list a Secret's key names, never its values. Its document (`k8s-invalid-utf8`, citing the reports and the
  Kubernetes Secret and ConfigMap pages) answers only questions that name UTF-8. Golden unchanged. Community: train
  6 answers moved (4 better, 2 worse), test 6 moved (3 better, 3 worse; a new document shifts every search score a
  little).
- REST API beside MCP on the HTTP server (backlog I6): `POST /v1/insight`, `/v1/diagnose`, `/v1/audit`,
  `/v1/known-issues`, `/v1/policy/reach`, `/v1/memory/match`, `/v1/must-gather` and `GET`/`POST /v1/reports`, JSON in
  and out, the same tools, validation, sanitising, `knowledgeAsOf` and content-free audit line as MCP (`via=rest` in
  the audit log). Bearer token and body limit as for MCP; Host and Origin checks; posts must be `application/json`.
  `GET /v1/openapi.json` (and `docs/api/openapi.json`, generated by `scripts/gen_openapi.py` from the tools' models and
  kept equal to the code by a test) describes them; `GET /v1` lists the routes this install offers. `/v1/net/verify`
  comes with `net verify` (N5).
- MCP tool `analyze_must_gather` (backlog G5): the must-gather report for a path on the machine the server runs on,
  with the top findings (`top`) and, on request, the case draft as text. The local stdio server reads any absolute
  path you give; the HTTP server offers the tool only with `mustGather.allowedDir` (`$KUBE_NOOB_MUST_GATHER_DIR`,
  chart `mustGather.pvc.claimName`, mounted read-only at `/srv/kube-noob/must-gather`) and reads only paths that
  resolve inside it, links resolved first. The tool is not in the Claude plugin, which reads no files of yours.
- `must-gather analyze --report DIR [--case-draft]` (backlog G3) writes `report.md` and `report.json`: the summary
  (version, update state, platform, nodes, operators, the OLM operators installed), every finding ranked with its
  evidence files, signals and read-only commands, the OpenShift known issues and Jira cache tickets that match each
  finding with their status and fix version for the detected version, approved team memory entries that match, the
  read-only next steps in order, what was read and skipped, and the knowledge date. `case-draft.md` is a support case
  with the facts filled in (environment, update history, evidence, matched bugs, suggested read-only checks) and a
  `[FILL IN: ...]` placeholder for everything only you know (problem statement, start time, change, frequency,
  impact, severity, steps taken); nothing is invented. Every string is redacted again on the way out and the
  must-gather's path is reduced to its file name. `kube-noob demo must-gather` walks through it offline in under a
  second. Go's monotonic clock suffix (`m=+0.03`) is dropped from must-gather timestamps. "too", "took", "long",
  "time", "times", "very", "much", "many" and "few" no longer count as rare words in known-issue matching (an etcd
  "apply request took too long" line matched a PTP issue on them; the recall eval is unchanged).
- Code findings red team (SAST1): 16 reproduced findings fixed, each with a regression test
  (`tests/test_code_redteam.py`). Fail-open paths closed: an absolute `-c`/`--containerfile` path or context, the
  gate having no build context (`--containerfile PATH[=IMAGE][,context=DIR][,target=STAGE]` now, as in `code
  report -c`), `RUN --mount=type=bind` builds (the `docker init` Go and Rust templates), a UTF-8 byte order mark, a
  tab after an instruction or inside a flag, and `<<WORD` outside RUN, COPY and ADD each made shipped code "not
  shipped". Shipping that cannot be known (a path outside the source root, a path that is no repository file, a
  Containerfile that could not be read) now fails closed and says why, and SARIF notes reach the gate summary.
  `COPY *.py` no longer matches `tests/x.py` (Go `filepath.Match`), `<Containerfile>.dockerignore` takes precedence
  as in BuildKit, dependency lines skip `<exclusions>`, package.json scripts and lockfile `requires` maps, stage
  traversal and SARIF merging are linear (a 26-stage Containerfile hung the gate; 40,000 results took minutes),
  dependency patterns no longer backtrack, invalid `.dockerignore` classes are skipped instead of crashing,
  percent-decoded control characters and lone surrogates in SARIF are neutralised, and insight recognises SARIF
  without `$schema`.
- `must-gather analyze` now says what is wrong (backlog G2), ranked by severity, each finding with the files it came
  from, its signals and read-only next steps: the cluster version (current, desired, channel, history; Failing,
  Available, Invalid, ReleaseAccepted, Upgradeable, RetrievedUpdates; an update that stopped partway), cluster
  operators (not Available, Degraded, Upgradeable=False), nodes (NotReady or no longer reporting, memory, disk and PID
  pressure, network unavailable, cordoned; control-plane nodes rank first), machine config pools (each *Degraded
  condition, degraded machines, updating, paused), OLM operators (Failed, Pending, Unknown; the copies OLM writes into
  every namespace are folded into the original), pods (container waiting reasons such as CrashLoopBackOff and
  ImagePullBackOff, OOM kills, Unschedulable, Evicted; replicas of one owner are one finding, with the last error
  line of the crashing container's log), warning events by reason (summed over `count` and `series.count`), and etcd
  log hints (apply request took too long, slow fdatasync, heartbeat on time, leader elections across terms). The
  platform (Infrastructure) and the installed operators are reported for the case draft (G3). Every finding feeds the
  signals that known-issue and memory matching use: the alert a condition implies (KubeNodeNotReady,
  ClusterOperatorDegraded, KubePodCrashLooping, etcdHighFsyncDurations), event and container reasons, components.
  `--fail-on` exits 1 at a severity. Field and value names were read from kubernetes/api, kubelet, openshift/api,
  operator-framework/api and etcd. Safety: YAML is parsed with libyaml after an event pre-scan that refuses aliases,
  more than 10 documents and nesting deeper than 64 (libyaml's composer crashes the process on 100,000 nested
  brackets; the pre-scan does not), every shown string is flattened and redacted, and a name that is not a valid
  Kubernetes name never reaches a next-step command.
- `kube-noob code report` (and the MCP tool `code_report`, `insight` for a pasted SARIF, `gate --sarif-report`, and
  the Action, Tekton and GitLab input `sarif-reports`): what your SAST tools already found, where it ships and who
  runs it. kube-noob has no analysis engine of its own; it reads the SARIF 2.1.0 that Semgrep, Bandit,
  SpotBugs/FindSecBugs, ESLint and CodeQL write (shapes read from each tool's source: rules in CodeQL's query-pack
  extensions, SpotBugs' message arguments and hashed source-root bases, ESLint's absolute file URIs, Bandit's
  issue severity, Semgrep's CWE tags). The same file, line and CWE from several tools is one finding; suppressed,
  fixed (baseline) and non-failing results are excluded with the reason; lint and quality results are kept apart and
  never ranked. Each file is followed through the Containerfiles (multi-stage aware, `.dockerignore` honoured) into
  the images that ship it, copied or built, and with the manifests findings rank by exposure and privileges with
  their attack path; a finding in tests or tools no image ships is listed, not ranked. With scanner reports of the
  images (`-r`), each language-package vulnerability points at the dependency file and line to change (the lockfile
  the image copied, then `requirements.txt`, `package.json`, `pom.xml`, `go.mod` and the rest by name). Trivy, Grype
  and CycloneDX findings now record where in the image the package was found. A four-service fixture (five tools,
  15 results) gives 8 findings, 3 merged across tools, the internet-facing SQL injection ranked first and the
  three dependency lines; 400 fuzzed SARIF documents never crash the reader.
- `kube-noob-admission` (chart `admission.enabled`, `kube-noob admission serve`, capability tier A): a validating
  webhook that runs the audit on every created or updated object and returns each finding as an admission warning,
  so `kubectl` and `oc` print it. It denies nothing until a rule is listed in `admission.enforce`, then only that
  rule, and on an update only a finding the old object did not have. `failurePolicy: Ignore` and a 3-second timeout:
  a dead or slow webhook blocks nothing. It never mutates and fetches nothing; any error admits with a warning. The
  system namespaces, `openshift-*`, its own namespace, `admission.excludedNamespaces`, namespaces labelled
  `kube-noob.io/admission=disabled`, and Pods, ReplicaSets and Jobs a controller owns are skipped. Cross-object rules
  warn only with `admission.lookups` (a read-only, jittered background cache) and are never enforced. Exceptions use
  the audit's ExceptionList. The chart runs two replicas with a PodDisruptionBudget and soft anti-affinity; the
  serving certificate comes from the OpenShift service CA (default), cert-manager or your Secret, and the webhook
  restarts when it rotates. `kube-noob admission review -f review.json` evaluates one AdmissionReview offline. Tests:
  1,500 fuzzed reviews never denied in warn mode, each enforceable rule denies only itself, p99 well under 50 ms; CI
  installs it on kind (warnings, fuzz and 50 requests per second from inside the cluster, enforce, scale to zero).
  `kube-noob doctor` lists tier A.
- Vulnerability assessment, after an independent red team of `vuln report`, `vuln threat` and `gate
  --scanner-report` (each finding has a regression test in `tests/test_vuln_redteam.py`):
  - A Red Hat VEX statement for one module stream (`nodejs:18`) no longer decides a package from another
    (`nodejs:20`); when statements for one package disagree, the finding stays.
  - Two reports are one image only by digest, image id, or the same tag and RHEL release: two images tagged
    `latest`, or two unnamed reports, no longer share VEX scoping (a RHEL 9 statement could drop a RHEL 8 finding).
  - A vendor's own RPM (nginx.org's `.el9.ngx` build) is outside Red Hat VEX and keeps its finding.
  - A finding with no severity is graded by its CVSS score (medium without one) and a known-exploited one counts as at
    least high, in `vuln report --fail-on` and in the gate: neither passed before.
  - A CycloneDX report's own analysis (`not_affected`, `resolved`, `false_positive`) no longer clears its findings;
    `--trust-report-vex` (CLI, gate, MCP `trust_report_vex`, Action, Tekton and GitLab inputs) restores it.
  - Report text (an image or package name) can no longer add headings, links, images or table rows to the gate's
    Markdown summary, or line breaks to SARIF and logs; ids with trailing whitespace still match KEV.
  - Malformed VEX shapes are skipped instead of crashing; more VEX files than the limit is an error, not a silent cut.
  - `--product` (and the MCP `products`) must name a release (`cpe:/o:redhat:enterprise_linux:9`).
  - Every workload that runs a vulnerable image is counted, not the first 20.
  - Attack-path reachability is linear in the input (16,000 objects in under a second; it was cubic).

- The Claude plugin no longer reads the kernel's FIPS flag (`/proc/sys/crypto/fips_enabled`): the plugin directory's
  scan flags reads outside the plugin's own folders, and it held 0.5.0 for it. `kube-noob doctor` and the service
  still report it; the plugin reports OpenSSL's FIPS mode and says the kernel flag was not read. A test keeps host
  paths out of the bundle.
- `kube-noob vuln report` (and the MCP tool `vuln_report`, and `insight` for a pasted report): vulnerability findings
  from what scanners already produce. Trivy and Grype JSON, CycloneDX (as Trivy and as Grype write it) and RHACS
  image scans give one finding per package, installed version, CVE and fix version, the same in every format; SPDX 2
  and CycloneDX SBOMs give packages that are matched against Red Hat VEX. Red Hat CSAF VEX (the `redhat-vex` corpus
  shard and `--vex` files) drops a finding Red Hat says does not affect the image's RHEL release, or that is fixed at
  or below the installed version (rpm's own version comparison, tested with rpm's vectors), and cites the statement,
  its justification and the document. A fixture image with 40 findings and 12 not-affected statements reports 28 in
  all six formats. With the CISA KEV catalog (`--kev`, CC0) and the manifests (`-m`), findings rank by base score x
  exposure x privileges x known exploitation with their attack path; the planted exposed, privileged, KEV-listed
  finding ranks first. `--rhacs-image sha256:<digest>` reads Central's scan (`rhacs.enabled`, GET
  `/v1/images/<digest>`, jittered). Parsers are bounded and hostile-tested.
- `kube-noob vuln threat` (and the MCP tool `threat_model`): a STRIDE threat model per application from its manifests
  and the attack-path model: entry points, trust boundaries, data stores and identities, each threat with its status
  and evidence, the rules, generated admission policies and RHACS policies that mitigate it, and MITRE ATT&CK for
  Containers technique ids (Enterprise ATT&CK 20.0, with MITRE's attribution). A three-tier fixture gives a fixed,
  reviewed list of 20 threats; the output is deterministic and Secret objects are never read.
- `kube-noob gate --scanner-report <file>` (with `--vex` and `--kev`): the images' vulnerabilities join the gate after
  VEX, ranked against the manifests, in SARIF and the summary; a fixable or known-exploited one at `--fail-on` fails
  the gate, an unfixable one is reported. The "vulnerability checks not run" note is gone when reports are given.
- `kube-noob build analytics --history <dir>`: build and test analytics from a CI history on disk (one folder per run:
  the GitHub Actions run with its jobs and steps, JUnit XML reports, optional build logs). Flaky tests (passed and
  failed on the same commit, or failed then passed on a rerun within a run, as Surefire reports), tests that fail
  without being flaky, commits with a failed and a successful run, per-step mean, median, p90 and maximum with the
  trend of the newest half against the oldest, the slowest tests, and failure classes per week (from the build logs).
  A 200-run fixture history gives the exact flaky set and step times computed independently by its generator. JUnit
  with a DOCTYPE or entities is refused. `kube-noob build history --github owner/repo -o <dir>` writes the run folders
  from the GitHub Actions API (`ci.githubEnabled`; GET only, one host, no redirects, every attempt of every run, a
  random pause between requests, token from `$GITHUB_TOKEN`).
- `kube-noob gate`: the CI gate before deploy. One command over manifests, rendered charts (`--chart`, findings
  point at the template file) and Containerfiles runs the audit (with `--exceptions`), says for each finding whether
  the generated admission policy would refuse it in enforce mode, lists open reported issues in the target OpenShift
  release that name a deployed kind, and fails at `--fail-on` (default high). It writes SARIF 2.1.0 (GitHub code
  scanning), a Markdown summary and GitLab code quality JSON; directory walks skip dot directories, Helm templates and
  YAML that is not a manifest, and list them. Shipped as a GitHub Action (`uses: aashishmahajan/kube-noob@<tag>`,
  dependencies pinned by hash, inputs passed through the environment), a Tekton Task
  (`deploy/tekton/kube-noob-gate.yaml`, read-only source workspace) and a GitLab CI template
  (`deploy/gitlab/kube-noob-gate.gitlab-ci.yml`, code quality report). CI runs all three: our chart passes, the bad
  fixtures fail. Vulnerability checks run with `--scanner-report` (above).
- `kube-noob build diagnose` (and the MCP tool `build_diagnose`, and `insight` for a pasted build log): a failed
  GitHub Actions, Jenkins (Pipeline and freestyle), Tekton (`tkn ... logs`) or OpenShift build (`oc logs build/...`)
  log gives the failing step and why it is that step, the error line and its template, the cause class (dependency
  fetch, compile, test, image push, registry auth, quota, timeout, out of memory, permissions) with its evidence,
  reported issues and team memory for the error lines, and the fix for that CI system. 60 labelled logs in each
  system's format: the right class and step for all 60 (55 classes on the first run, before tuning; RT2 measures
  blind). Lines quoted from the log are redacted; hostile logs are bounded.
- `kube-noob build audit` (and the MCP tool `containerfile_audit`, and `insight` for a pasted Containerfile): KN-B001
  to KN-B008 check a Containerfile (base image by digest, non-root USER, credentials in ENV/ARG/LABEL/RUN or copied
  files, downloads piped into a shell, package caches, HEALTHCHECK or the workload's probes with `--manifests`,
  multi-stage builds), each with a good and a bad fixture; `--context` checks what `COPY . .` would take past
  `.containerignore`/`.dockerignore`; `--image-layout` reads the built image from an OCI layout on disk without
  extracting it (every blob checked against its digest) and finds credentials in its layers (KN-B009, including one a
  later layer deleted) and in its config and history (KN-B010). `kube-noob explain KN-B003` works for these checks.
- `kube-noob rhacs compare` (and the MCP tool `rhacs_compare`; `rhacs_compare_live` with `rhacs.enabled`): every
  policy in an RHACS export, or read from Central, gets an outcome with the reason: overlap (the kube-noob rules that
  check the same setting, with severity and scope differences), related (the same risk seen through image, runtime or
  API-event data), gap (a deploy-time setting kube-noob has no rule for, such as AppArmor or an egress
  NetworkPolicy), outside (image contents, runtime behaviour, API events, label conventions) or unexplained (criteria
  kube-noob does not know; exit 1). It also lists where the two disagree (RHACS flags Secrets passed as environment
  variables; kube-noob suggests `secretKeyRef` over literal values), default policies RHACS ships disabled that
  kube-noob checks, and the rules no policy covers. RHACS's 89 default policies map with none unexplained. Reading
  Central is GET-only, to `rhacs.endpoint` only, with no redirects, a jittered pause between requests, the token from
  `$ROX_API_TOKEN`, and results reused for 5 minutes; the chart's `rhacs` values wire the token Secret, Central's CA
  and egress to the Central pods.
- Daily drift and policy report: `kube-noob posture snapshot`, `posture diff` and `posture report`, `serve` with
  `posture.reportEnabled` (one a day, jittered; chart `posture.report.enabled`, which needs cluster access,
  persistence and one replica) and the MCP tool `posture_report`. Snapshots hold hashes and names, never values;
  reports list objects added, removed and changed (with the changed fields), findings new and fixed, and open
  findings by namespace, owner and rule. Two snapshots of a fixture cluster give the exact report written by hand.
- Exceptions as code (`kube-noob.io/v1` `ExceptionList`): `kube-noob exceptions check`, `audit --exceptions` and
  `policy generate --exceptions` (MCP: `exceptions` on `audit_manifests` and `policy_generate`). Each entry names a
  rule, a scope, an owner, a reason and an expiry; expired, ownerless, unexplained, too-broad or far-future entries are
  refused with the reason and fail the gate; active entries hide only the findings they cover and become exemptions
  in the generated admission policies (with the ReplicaSets, Jobs and pods of the excepted workload).
- `kube-noob posture scan` (and the MCP tools `posture_scan` and, with cluster access, `cluster_posture_scan`):
  attack paths from an exposure (Route, Ingress, LoadBalancer, NodePort, externalIPs) through the Service and the pods
  it selects to node access or the RBAC of the pod's ServiceAccount token, ranked by exposure x blast radius, each step
  with its evidence and a fix. Built-in roles (cluster-admin, admin, edit, view) are known by their documented
  meaning; aggregated ClusterRoles in a bundle are resolved; OpenShift SCCs count with the right to create workloads.
  `--fail-above` gates CI. On a kind cluster seeded with decoys, the planted path internet -> Route -> pod ->
  ServiceAccount -> get secrets ranks first, and every kubectl call is a read with none for Secrets. The read-only
  allowlist (and the chart's read Role) now includes Roles, RoleBindings, ClusterRoles, ClusterRoleBindings and
  DeploymentConfigs; Secrets stay out.
- `kube-noob policy generate` (and the MCP tool `policy_generate`): admission policies from the audit rules, as
  ValidatingAdmissionPolicy + binding and/or Kyverno ValidatingPolicy (`policies.kyverno.io/v1`, the CEL policy type
  that replaces ClusterPolicy from Kyverno 1.19), in audit or enforce mode, for a platform. 39 of 61 rules on
  OpenShift (32 on Kubernetes, 40 on ROSA HCP) become policies named after the rule, with the fix and the source in
  the message; the other 21 are listed with the reason (they need other objects, or the API server already refuses
  them, or, for committed Secrets, belong in CI). A policy refuses exactly what the audit reports for that object at
  low severity or above: compared on 2,700 generated objects with cel-python, and applied to a kind cluster in CI
  (server-side dry-run of every rule's good and bad fixture, both engines). Platform namespaces and operators are
  exempt; calibrate rules skip controller-owned objects.
- Every audit rule now ships a good and a bad fixture (`tests/fixtures/rules/`); the test suite fails when a rule has
  none or when the audit does not flag the bad one and pass the good one.
- Fixed: KN-C004, KN-C005 and KN-C006 flagged ephemeral (debug) containers for missing resources, which the API does
  not allow on them.
- CI: test failures and the live VEX check are reported as annotations (the runner log was not readable from the
  build loop). The live VEX step found that Red Hat's document for CVE-2023-44487 is larger than the 25 MB cap: it is
  reported as not read, as designed; the step now checks a second CVE.
- Red team phase 1 (RT1, an independent reviewer; every finding is a regression test in
  `tests/test_red_team_rt1.py`):
  - Fixed (high): a Kubernetes RBAC denial whose user name carried shell syntax (`$(...)`, quotes, backticks, `;`,
    a newline) put it into the "read-only" `oc auth can-i --as=...` and `grep` steps of diagnose and insight;
    pasting one ran it. Names now go into a step only when they hold nothing a shell treats specially; otherwise the
    placeholder stays. A service account keeps its own namespace in `--as=`.
  - Fixed (high): `insight` took seconds per 10 KB on pastes with many blank lines (quadratic patterns, outside the
    time budget); every line pattern is now linear and long pastes are sampled at both ends: 2 MB in under 0.5 s.
  - Fixed: an API server `Status` response (what `oc apply -o json` prints when refused) crashed signal extraction;
    it is now read as the denial it carries. Fields that should be objects but are strings no longer break signals or
    a Jira sync.
  - Fixed: prompt-injection detection caught 8 of 50 new attacks and rewrote 47 of 55 lines of everyday operations
    text. Rewritten as two tiers (removed / flagged only) on a normalised copy with more languages and base64; now 48
    of 50, and of the 55 operations lines 1 is altered (a remote badge image) and 8 are flagged. The
    `kubenoob://knowledge/{doc}` resource returned ingested text unsanitised; it is cleaned too. Emoji joiners and a
    leading byte-order mark are no longer reported.
  - Fixed: Jira anonymisation kept a commenter's name in the record title and missed spelled-out, URL-encoded,
    full-width and suffix-less emails, international phone numbers, @handles, GitHub, GitLab, LinkedIn and
    Confluence profile links, the name in a quoted reply's "On ..., Name wrote:", a "Thanks, Name" closing, the line
    under a signature delimiter, names in other letter case or without accents, and "Last, First" display names.
    Copies already stored are re-scrubbed once on the next sync, offline. The `jira-audit` self-check now runs the
    anonymiser's own patterns, so anything they would still change is reported. Image digests, package versions,
    `@types/...` and repository links are kept.
  - Fixed: a refused `corpus import` could leave a valid shard copied before a later one failed; all shards are
    checked before any is copied and they move into place together. The index reads only shards the corpus manifest
    lists.
  - Fixed: `corpus history` cloned its repositories back to back; clones are now spaced by a random pause.
  - Fixed: `selftest --cases` crashed on a deeply nested JSONL line; it is refused with the line number.
  - The recogniser, measured blind by the red team on 86 real-shaped pastes, had precision 0.94 and recall 0.64.
    It now reads `get pods` tables (also with colour codes and CRLF), scanner tables (Trivy, Grype, roxctl), tshark
    and tcpdump text with interfaces, GitHub Actions, Tekton and BuildKit logs, Prometheus `/api/v1/alerts`,
    alert notification text, access logs, lowercase Dockerfiles, SPDX tag-value, truncated YAML and Event JSON,
    must-gather output, a JSON paste with words before or logs after it, a question next to a paste, and Red Hat
    Jira keys; small talk is no longer a question. On the same set (now a regression set): 1.00 and 0.98.
- Roadmap rewritten to the moat program (M1 to M12): signal-keyed matching, fixes-as-code memory, must-gather
  pre-flight, network truth, verifier hardening, integrations without AI, the kube-noob gate and governance. The
  trained-model track is cut; the grader and `kube-noob train bench` stay as an evaluation product; learner tracks,
  credits and brand videos are frozen. New `docs/editions.md` records where an enterprise line could fall
  (documentation only).

- Capability tiers: probe (P), server-side dry-run (D), external writes (W) and gate forwarding (G) join read-only
  (R) as explicit switches, all off by default. `doctor` lists every tier, what it allows and what it needs, and
  reports contradictions (a probe without cluster access, a ticket write under the offline lock). Anything that
  changes something is a writer that cannot exist while its tier is off and needs a person's approval for exactly that
  action, unexpired and used once. The chart renders a probe Role and a dry-run Role only when enabled.
- KN-S017 also flags workload creation and changes (pods, Deployments, Jobs...), ephemeral containers and
  PersistentVolume creation: each lets a subject act as any ServiceAccount in the namespace or reach the host
  (Kubernetes RBAC good practices).
- `kube-noob signals` extracts the canonical names in an error: Alertmanager alert names (webhook payload or text),
  Kubernetes event reasons, ClusterOperator conditions with their reasons (YAML, JSON or `oc get co`), container
  waiting and terminated reasons, admission rules, components, and normalised error templates with a short hash.
  Vocabularies are copied from the upstream files that emit them (kubelet, scheduler, controllers, CRI-O,
  openshift/api) and cited in the code. Signals are the join key the next items use for known issues and memory.
- Signal catalogue (`kube_noob/data/signals.yaml`, 74 entries): etcd, API server, node, workload, OpenShift
  platform (ClusterOperators, cluster version, machine config, ingress, OVN-Kubernetes) alerts plus event and
  container reasons, each with the phrases people use for it, search terms, components, playbooks and the upstream
  rule file it comes from. Where OpenShift names differ from upstream both are listed (etcdGRPCReadRequestsSlow and
  etcdGRPCWriteRequestsSlow next to etcdGRPCRequestsSlow; the machine-config alert is MCCDrainError).
- Known-issue matching uses signals: the query adds the terms of the alerts, event and container reasons the text
  carries or implies ("leader changed" for etcd leader elections), and words meet their light stems ("draining"
  meets "drain"). A match still needs rare words from the text itself. New frozen eval
  `data/evals/known_issue_recall.yaml` (51 symptoms written as prose, firing alerts and event lines; 33 everyday
  errors that must never match) gates recall at 0.8 and false matches at zero: recall went from 36/50 (one false
  match) to 48/51 (none). `kube-noob known-issues 'etcd leader changed frequently, apiserver timeouts after
  upgrade' --version 4.21.0` now finds OCPBUGS-73881 (4.20.5 finds OCPBUGS-73876; 4.21.2 and 4.20.13, which carry
  the fixes, find nothing).
- Signals everywhere: `diagnose`, `debug` and `bundle` list the signals they read (alert names, event, condition
  and container reasons, admission rules, components) and rank playbooks with them; `policy explain` lists the
  admission signals. `diagnose -f alert.json` takes an Alertmanager webhook payload (or the API's alert list) as it
  is: each alert is read as text, known issues are matched on each alert's line and summary, and an
  `openshift_version` or `version` label that names an OpenShift 4 release picks the issues for that version. New
  read-only MCP tool `kubenoob_extract_signals`; `kube-noob signals` also prints the alerts a text implies and the
  playbooks they point at.
- New playbook DBG-ETCD (39 in all): leader changes, slow disk (WAL fsync and backend commit latency), no leader,
  members down and the database space alarm, with read-only checks for OpenShift and kubeadm clusters, from the etcd
  FAQ and maintenance guide and the OpenShift etcd procedures. Every etcd alert in the catalogue points at it.
- Fixes-as-code memory, entry format: one reviewed YAML file per lesson (`entries/MEM-<n>.yaml`) with signals,
  symptom, platform, introduced and fixed versions, operator ranges, cause, fix (text, optional patch, commands),
  evidence references, outcomes per cluster, owners, sources, dates and an optional risk acceptance. A Pydantic
  model and a JSON Schema (`kube_noob/data/memory/entry.schema.json`) ship in the package. Prose is a summary
  (credentials, raw logs, event rows, stack traces, pipelines and manifests are rejected), a command carries the
  label the playbook classifier gives it and never prints a Secret, a patch holds manifests but never a Secret,
  evidence is a URL, ticket key, citation or bundle path, and versions must be quoted.
- `kube-noob memory`: `init` scaffolds a team memory repository (README, schema, `entries/`, a GitHub Actions
  workflow and a shell script that run `validate`); `add` writes a proposed entry with the next id and never commits;
  `validate` is the poisoning guard (schema, duplicates, review dates, credentials anywhere in a file, and the
  verifier: patches are validated, audited and red-teamed, and privileged SCC, cluster-admin, hostPath and wildcard
  RBAC grants fail unless the entry records an unexpired `riskAccepted`); `match` takes text or an Alertmanager
  payload, matches approved entries on signals first and distinctive words second, shows negative entries as "tried,
  did not work" and entries fixed in your version as retired, with "matched N times, resolved M; seen on N of your
  clusters, fixed on M"; `outcome` (with a cluster label), `stats --by cluster|signal|component` and
  `migrate-learning`. New demo: `kube-noob demo memory`.
- Faster on long input: search walks each distinct query word's postings instead of every chunk for every word
  (scores unchanged), so a 100 KB repetitive error no longer costs seconds in known-issue matching; JSON input is
  parsed as JSON only, and each playbook pattern scans the text once.
- Memory in every runtime: `memory.paths` in the config (or `KUBE_NOOB_MEMORY_PATHS`) is read by the CLI, the
  stdio MCP server and the HTTP server; `kube-noob doctor` lists each repository with its entry counts and warns
  about one it cannot read; `memory match` uses the paths when `--dir` is not given. Chart: `memory.source`
  `configMap`, `pvc` or `git` mounts the repository read-only at `/srv/kube-noob/memory`; the git source clones it in
  an init container (https:// or ssh:// with a deploy-key Secret, never credentials in the URL), opens egress only to
  `memory.git.egressCIDRs`, names the host in the EgressFirewall, and under `config.offline` accepts only an
  in-cluster host.
- Memory in answers: with `memory.paths` set, `diagnose`, `known-issues`, `debug` and `bundle` carry your team's
  approved entries for the same error as `[mem:MEM-<n>]` (fix, runbook, tried and did not work, or retired for your
  version, with outcome counts); the bundle gets a "Team memory" section. New MCP tools `kubenoob_memory_match`
  (read-only) and `kubenoob_memory_propose` (returns the entry's YAML; a local stdio server saves it as proposed only
  after the user confirmed; the HTTP server never writes). Repository reads are cached until an entry file changes.
- `kube-noob memory import <dir> --from servicenow-json|servicenow-csv|jira-json|jira-csv -f export`: resolved
  tickets become proposed entries with signals from their text and an outcome (resolved, or partial for a
  workaround) dated when they were resolved; tickets that are open, canceled, closed without a fix or without
  resolution notes are listed with the reason, and a rerun skips what is already there. People never reach an entry:
  assignee, caller, reporter and similar fields are not read, and emails, account ids, @mentions, phone numbers,
  "Assigned to:" lines and "reported by <name>" are removed; a sentence that carries a credential is dropped whole.
  `--dry-run` writes nothing. Fixed: an entry with no versions was written with an empty `versions: {}` block.
- `kube-noob memory replay --memory <dir> --tickets <export> --from <format> [--labels labels.yaml]
  [--as-of-ticket-date] [--out <dir>]`: would your team's memory have helped? Tickets are replayed in the order they
  were opened and matched on their title and description only; a ticket never matches the entry it became, and with
  `--as-of-ticket-date` only entries created before it count (imported entries are dated when their ticket was
  resolved). The Markdown and JSON report gives the hit rate, hits per signal kind, the misses with their signals and,
  with labels, the useful-match rate against the 30% gate.
- The Red Hat Jira copy as a main copy nobody waits for. Each sync now records every ticket whose status,
  resolution or fix versions changed (fixed, not a bug, won't fix, duplicate, reopened, given a fix version, opened)
  in `jira/changes.jsonl` (owner-only, capped at 200,000 events), and a new copy fetches each project's open tickets
  first. `kube-noob corpus jira-changes [--since 2d|36h|2026-10-25] [--project] [--kind]` reconciles what changed and
  lists the open tickets per project and verdict, offline and under the offline lock; the MCP tool
  `kubenoob_ticket_changes` returns the same, read-only. `kube-noob corpus jira-snapshot -o file.tgz` packs tickets,
  sync state and change log into one owner-only file; `corpus import` checks its checksums and that it comes from
  the same Jira before copying anything, and the importing install resumes with the "updated since" pass only.
  `kube-noob serve` imports the newest `<dataDir>/seed/*.tgz` once when it has no copy; chart `jira.seed.source`
  `image` (a private, pinned seed image copied by an init container) or `pvc`. `corpus-refresh` keeps the main copy
  daily (repository variable `JIRA_EVERY_DAYS=2` for every two days), continues the previous run's encrypted copy,
  writes the changes and open tickets to the run summary, and uploads the new copy only encrypted
  (`jira-main-copy-encrypted`); Git docs and release history stay weekly.
- `kube-noob corpus jira-audit [--project KEY]`: what the local Jira copy holds (tickets per project, verdict and
  status category, comments kept against the totals Jira reported and the tickets missing some, tickets cut or in
  the older format, oldest and newest update, key range and coverage, size, sync state), what the anonymiser
  replaced, and a self-check for emails, account ids and profile links left in the text. Offline. The daily
  `corpus-refresh` writes it to the run summary and fails if the self-check finds anything. Syncs report how many
  requests went to comments.
- Every enrichment is jittered: the in-cluster Jira sync makes its first run after a random 30 s to 10 min and then
  runs every `jira.sync.intervalHours` +/- 10%; clones from GitHub (`corpus build`, `corpus known-issues`) are spaced
  by a random 1 to 4 s; the scheduled `corpus-refresh` starts at a random offset of up to 15 minutes (the Jira client
  already spaced requests by the crawl delay plus random jitter).
- `kube-noob corpus advisories` (requirements R5.5): Red Hat CSAF VEX statements, licensed CC BY 4.0 (checked on
  access.redhat.com/security/data), for OpenShift, RHACS, ACM, the layered products and RHEL 8 and 9. Per CVE:
  severity, CVSS base score and, per product, each component's status (fixed with its erratum, affected with the
  remediation category, not affected with the VEX justification, under investigation), plus a summary search reads.
  `--cves`, `--since` (from `changes.csv`) or `--from-archive` (a downloaded archive, read offline; `.tar.zst` through
  `zstd`). GET-only, HTTPS to Red Hat's security data hosts only (security.access.redhat.com, access.redhat.com), one request a second plus jitter, `Retry-After`
  honoured, a request budget, 25 MB per document, 4,000 statements per CVE. The source's licence is checked against
  the public bundle's allow-list before anything is written: a source not on it stops the build. The `redhat-vex`
  shard ships in `kube-noob-db` with Red Hat's attribution; the `db-image` workflow refreshes it daily from Red Hat's
  VEX archive, and CI fetches two CVEs live to prove the format.
- Private `kube-noob-db-jira` seed (requirements R1.4, R1.5): `kube-noob corpus seal` / `unseal` seal a Jira snapshot
  with your organisation's key (AES-256-GCM in 1 MiB chunks, a per-file key from PBKDF2-HMAC-SHA256 with 600,000
  iterations, chunk counters and a last-chunk flag as nonces, so a wrong key, an edited, reordered, dropped or
  truncated chunk all fail and nothing is written). `corpus import --key-file` and the pod's seed import open a
  `*.tgz.enc` with the key file named by `KUBE_NOOB_SEED_KEY_FILE`; a missing or wrong key imports nothing and says
  "the key does not open ..." while the server keeps serving. Chart `jira.seed.keySecret` mounts the key from a
  Secret read-only for the server alone (never in values or the image; fsGroup set off-OpenShift so UID 1001 can
  read it); `jira.seed.path` may end in `.tgz.enc`. `Containerfile.seed` and a `jira-db-image` workflow that, after
  each corpus-refresh, opens the main copy, refuses it if the anonymiser's self-check finds a person, seals it with
  `JIRA_SEED_KEY` and pushes it to `JIRA_DB_IMAGE`, refusing a repository anyone can list before the push and an
  image anyone can pull after it. `serve` now states the sync schedule ("jira sync: first run in N s, then every 48 h
  +/- 10%") or that sync is off. Proven in kind (one leg): a sealed seed answers `OCPBUGS-900` under the offline lock,
  a wrong key fails closed, sync on with 48 h states its jittered schedule.
- Fixed: `corpus import` and the seed import extracted the archive into `/tmp`, which the chart caps at 256 MiB, so a
  Jira snapshot of a few GB could not seed a pod; archives are now extracted next to the data.
- The public `kube-noob-db` image (requirements R1.3): `kube-noob corpus db-bundle` packs what may be shared (the
  documentation of every redistributable source with its license, release history, the release-note known issues)
  into one reproducible `kube-noob-db.tgz` with `ATTRIBUTION.md`; shards not marked redistributable and every Jira
  shard (ticket text and the per-project counts alike) are left out by design. `kube-noob corpus db-check` is the
  gate (exit 1): every record redistributable under a license on the allow-list (Apache-2.0, CC-BY-4.0, MIT, BSD,
  facts from public Git metadata), nothing from Jira, every file listed with its checksum and nothing else in the
  archive, no links or special files, size and count caps. `corpus import` recognises the bundle and validates all
  of it before copying anything. New workflow `db-image` rebuilds it every day at a random offset from public sources
  only, gates the archive and the image's own copy (UBI minimal, user 1001, `Containerfile.db`), and uploads the
  archive; it pushes to ghcr.io, attests and keyless-signs only when the maintainer sets `DB_IMAGE_PUBLISH`. Chart
  `db.enabled` with `db.image.digest` (digest only; the chart refuses a tag): an init container copies the archive and
  `serve` imports it when it was built after the one the pod already has, so a newer digest refreshes every pod.
- `kube-noob insight` (MCP: `kubenoob_insight`, listed first for anything pasted): names what the input is, with the
  evidence (Alertmanager payload, events, pod status, logs, ticket, manifests, Helm template, policy denial, build log,
  Containerfile, SBOM, scanner report, packet capture or `.pcap` file, must-gather paths, question; several at once),
  then runs every analyser that applies, each on its own size and time budget (20 s; a late one is named with the
  command to run it alone): diagnosis with signals, reported issues, team memory and the denial explainer; Red Hat
  ticket keys in the text (local Jira copy, then the release notes); the audit with its removed-API and schema checks
  (most severe first) on the manifests, including YAML found inside a mixed paste of events, a denial and a manifest;
  and the documentation for questions. One deterministic answer: findings each with their source, the signals,
  read-only next steps, and what was not analysed and why (Helm templates go through `helm template` first;
  NetworkPolicy reachability needs `policy reach` with a source, destination and port; build, Containerfile, SBOM,
  scanner, capture and must-gather analysers are queued and named). Input with no evidence gets the read-only
  commands that collect it (`oc` on OpenShift and ROSA, `kubectl` elsewhere). Rules only. Recogniser gate on 360
  generated cases per seed (every kind plus mixed pastes): precision and recall 1.0 on five seeds; the cases are
  synthetic and written with the rules, so they guard regressions and the red team's held-out set measures it.
  Hostile input is bounded: deeply nested JSON and YAML, alias bombs and binary files are recognised as nothing.
- Fixed: a Pod Security denial quoted without the details in brackets ("violates PodSecurity "restricted:latest":
  allowPrivilegeEscalation != false") was explained as breaking 0 checks with no patch; the checks are now read from
  the list itself, counted and patched.
- Fixed: kubelet's image-pull messages ("Unable to retrieve some image pull secrets ...; attempting to pull the image
  may not succeed", "Failed to pull image", "Pulling image") matched OCPBUGS-64840 on their fixed wording. Known-issue
  matching now strips the fixed wording of known component messages and keeps their variable parts (secret and image
  names). The frozen recall eval gains negative N33 for it (the eval grows; the matcher is tuned, never the eval).
- `kube-noob selftest --cases <file>`: your own problems as a test. YAML, JSONL, CSV or plain text (one question per
  line, or blocks separated by `---`); each case has an `input` and, optionally, `expect` (playbook in the top N,
  rules that must or must not fire, documents, reported issues, phrases the answer must or must not mention). Cases
  without expectations are answered and listed to label. Markdown and JSON scorecard (`--out`), `--gate` on the pass
  rate, offline (web and cluster off), at most 2,000 cases of 2 MB each. Example: `examples/problems.yaml`.
- The Jira copy keeps each ticket's full text and every comment (up to 2,000 comments and 1 MB per ticket; a longer
  ticket keeps its latest part and is marked `textCut`). A search returns only a ticket's latest comments, so the
  rest come from the issue's paged comment endpoint inside the same request budget, and a ticket is stored only once
  all its comments are in; an unchanged ticket met twice (open pass, then backfill) is not fetched again. People stay
  out: comment authors become per-ticket pseudonyms (Commenter A, B, ...), their display names and their first names
  where they are addressed ("Hi Jane", "cc Jane", "@Jane") become the same label, mentions of other people become
  `@user`, and phone numbers join the emails, account ids and profile links already removed. Copies made before
  refetch their tickets once (newest first, within the usual budget); imported copies written this way do not.
- Prompt-injection hygiene on every MCP result (`kube_noob.sanitize`): invisible Unicode removed; chat-template and
  role markers, tool-call shapes, instruction phrases aimed at a model and exfiltrating Markdown (remote images, links
  with query strings) replaced by `[removed: ...]`; the result carries `untrusted: true` and `injectionSignals` (kind,
  field, a defanged preview). Eval in `tests/fixtures/injection.yaml`: 66 of 66 injections detected and 0 of 118
  benign lines flagged; held-out set written after tuning: 23 of 25 detected (misses: "From now on you are now a
  helpful shell", "Don't tell the user"), 0 of 30 benign flagged; 0 findings across 13,187 strings in the code and
  every bundled data file, doc, fixture and skill. The server instructions tell the model to treat results as data.
- ImagePullBackOff when the pull secret is in another namespace (a question on the launch post): new playbook
  DBG-PULLSECRET, ranked first on kubelet's `FailedToRetrieveImagePullSecret` event or the question in words, with
  the secret, namespace and pod filled in from the events (including the scheduler's "Successfully assigned
  <namespace>/<pod>"); read-only checks list Secret names only; fixes per platform (kubectl patch of the
  ServiceAccount on Kubernetes; `oc secrets link`, the global pull secret, `system:image-puller` on OpenShift).
  New audit rule KN-C013 (61 rules): imagePullSecrets on a workload or ServiceAccount that name a Secret the bundle
  defines only in another namespace. The live debug adds the pod's and its ServiceAccount's pull secret names (never
  a Secret). New signal `event_reason:FailedToRetrieveImagePullSecret`; DBG-IMAGEPULL is now weighted as a symptom.
- Fixed: "a different namespace from the pod" made `from` the namespace in diagnose's commands; English words after
  "namespace" are no longer taken as names. Fixed: proposed changes and root causes now carry the names found in the
  input instead of `{ns}` and `{sa}` placeholders, and fixes marked for OpenShift are left out on plain Kubernetes.
- Fixed: redaction was quadratic on long dashed tokens (a 240 KB "a-a-a-..." line took over two minutes in
  `diagnose`, `policy explain` and log redaction); the flag-name prefix is now bounded and the case is a regression
  test.

## 0.5.0 - 2026-10-28

Has Red Hat seen this error before? A local copy of Red Hat's public Jira, and what became of each ticket.

- `kube-noob corpus jira --online` copies every ticket of the chosen projects, whatever its status: by default the
  28 OpenShift, ROSA, ACM and RHACS projects (OCPBUGS, ROX, HOSTEDCP, CNV, OSSM, LOG...), or `--projects all` or a
  list. `corpus jira-projects --online` lists what Red Hat's Jira shows (292 public projects on 2026-10-28).
- Supported interfaces only: projects from `/rest/api/3/project/search` and tickets from `/rest/api/3/search/jql`,
  never the web pages (Atlassian's Acceptable Use Policy forbids scraping). One request per second or slower (the
  site's robots.txt crawl delay) plus jitter, backoff on 429 honouring `Retry-After`, and a request budget per run
  (`--max-requests`, `jira.maxRequests`, default 600). Later runs fetch only what changed (`updated >= -Nm`) and
  resume a stopped backfill by key.
- `known-issues`, `diagnose`, `debug`, `bundle` and the incident watch now say what became of a matching ticket: fixed
  (in which release, and whether the cluster's version already has it), fix merged or proposed, open, or closed as
  Not a Bug, Won't Do, Cannot Reproduce, Obsolete or as a duplicate (followed to the original), with the workaround,
  cause or "why closed" sentence from the latest comments. Matches need rare shared words or a distinctive error line
  found word for word, so generic errors never pull in a ticket. SQLite FTS5 index: about 50 ms per lookup over
  100,000 tickets.
- Fix versions are compared with the cluster's version only for projects that ship OpenShift releases (OCPBUGS, OKD,
  HOSTEDCP, USHIFT); operators with their own version lines (OADP 1.4, Logging 5.9...) and RHACS are never called
  "already fixed in your version". Kubernetes status words and everyday English never count as evidence, so pasted
  `describe` output in a few tickets cannot make CrashLoopBackOff or OOMKilled match one.
- `kube-noob ticket OCPBUGS-12345 --version 4.21.1` and the MCP tool `kubenoob_ticket` look up one ticket.
- Upgrading from 0.4: the version-filtered ROX copy that `corpus jira` wrote before is refreshed by the first full
  sync; an imported copy resumes where it ends.
- The service can keep the copy current: `jira.sync.enabled` in the chart (needs persistence and one replica; opens
  egress 443, and the EgressFirewall allows redhat.atlassian.net only).
- Tickets are public but not redistributable: they stay in the data directory, are never in the package, plugin or
  dataset exports, and CI uploads them only encrypted. Reporter, assignee and comment authors are never stored.
- Release-note issue links point at redhat.atlassian.net (Red Hat's Jira moved to Atlassian Cloud).
- Ticket shards no longer load into the general search index; they have their own.
- Chart fix found by kube-noob's own audit (KN-ST002): with `persistence.enabled` and the default ReadWriteOnce volume,
  the Deployment now uses the Recreate strategy and refuses `replicaCount` above 1. A rolling update's surge pod, or a
  second replica, on another node hung in ContainerCreating with a Multi-Attach error.

## 0.4.0 - 2026-10-27

An incident watch that remembers: always on, read-only, no model.

- `kube-noob watch -n <namespace>` (and `watch.enabled` in the chart, `kube-noob serve --watch`): polls pods,
  events, deployments and replicasets with get and list only, and groups what it finds into incidents by namespace,
  workload and signal: CrashLoopBackOff, OOMKilled, ImagePullBackOff, container config errors, FailedCreate (with the
  policy that denied it), Unschedulable, FailedMount, failing probes, stuck rollouts and evictions.
- Each new or recurring incident is explained once: the matching playbook, the policy denial, reported OpenShift
  issues, and what changed in the Deployment's last rollout (image, environment variable names, resources) when it
  started soon after.
- The incident ledger (`incidents.json` in the data directory) keeps occurrences, durations and the fixes a person
  confirmed (`kube-noob incidents confirm`); a recurrence comes back with the last confirmed fix, and the same problem
  in another workload shows it too. It never stores log lines, object specs or Secret values (PRIVACY.md).
- MCP tools `kubenoob_incidents`, `kubenoob_incident`, `kubenoob_incident_confirm` (not on shared HTTP servers) and,
  with cluster access, `kubenoob_cluster_check_namespace`. CI runs the watch on kind against a crash loop and a
  Pod Security denial.

## 0.3.1 - 2026-10-27

Why was this denied, and can pod A reach pod B? Policy debugging, offline and read-only.

- `kube-noob policy explain` and the MCP tool `kubenoob_explain_denial`: explain a denial policy by policy for Kyverno
  (including rules Kyverno generates for Deployments and other controllers), OPA Gatekeeper (deny and warn),
  ValidatingAdmissionPolicy, Pod Security Admission, OpenShift SCC (which fields restricted-v2 rejected, the
  namespace UID range, which SCCs the ServiceAccount may not use), RHACS (policy, violations, remediation), ResourceQuota
  (what is left), LimitRange and RBAC. Each comes with read-only commands with the names filled in, the change that
  satisfies the policy, the audit rules that catch it before deploy, and, for Pod Security and RBAC, a patch: the
  restricted securityContext, or a Role and RoleBinding for exactly the missing verb and resource. Exceptions, quota
  increases and new permissions are marked as the policy owner's decision.
- `diagnose`, `debug` and `bundle` add `policyDenials` when the text holds a denial.
- `kube-noob policy reach` and the MCP tools `kubenoob_check_network_policy` (manifests) and
  `kubenoob_cluster_check_traffic` (live, read-only): evaluate NetworkPolicies for a connection (pod selectors,
  namespace selectors, matchExpressions, ipBlock with except, named ports, endPort, default policyTypes), name the
  policy and rule that decide egress and ingress, say for every other rule whether the peer or the port missed, and
  propose the smallest NetworkPolicy that allows exactly that traffic (tests apply it and re-check). Exits 1 when
  denied, for CI. AdminNetworkPolicy, EgressFirewall and CNI-specific policies are reported as not evaluated.
- `examples/netpol-shop.yaml`: a default-deny namespace with an allowed and a blocked path, for trying `policy reach`.
- Compliance: every audit finding names the NIST SP 800-53 Rev. 5 controls it is evidence about (all 60 rules
  mapped), reports add a `controlSummary`, and `kube-noob explain` shows the control titles. `kube-noob doctor`
  reports FIPS mode (kernel flag and OpenSSL). `docs/compliance.md`: how to run kube-noob inside a FedRAMP High
  boundary, control by control, and what is not covered yet.
- Homebrew CI: right after a release, the public-tap check waits for PyPI's index to show the new version (it is
  cached for a few minutes) instead of failing; it still fails when PyPI has a newer version than the formula.
- Red-team hardening for both: names that reach a copy-paste command (policy, binding, namespace, subject, labels)
  must match Kubernetes syntax, so a log or manifest cannot smuggle `;`, `$(...)` or a newline into one; terminal
  escape sequences are dropped from text output; every pattern is bounded so hostile 200 KB input stays fast.

## 0.3.0 - 2026-10-27

Is this a known bug? kube-noob now answers from the OpenShift release notes, and says how current its knowledge is.

- `kube-noob known-issues` and the MCP tool `kubenoob_known_issues`: match an error or symptom against 957 issues
  from the OpenShift 4.20, 4.21 and 4.22 release notes (known issues, and the issues each update fixed), each with
  its Red Hat issue link, fix version, workaround and the release-notes file it came from. With `--version`, issues
  already fixed in that version are left out. A match needs at least three words that are rare both among the issues
  and in general Kubernetes writing, so everyday errors (OOMKilled, ImagePullBackOff, SCC denials) never match an
  unrelated bug; tests hold both directions.
- `diagnose`, `debug` and `bundle` add `knownIssues`; on a live cluster they read the Kubernetes and OpenShift
  versions (`cluster_version` also reports when the cluster is newer than kube-noob's knowledge).
- Every MCP result carries `knowledgeAsOf`, `doctor` prints it, and web lookups are marked as external and newer than
  the built-in knowledge.
- `kube-noob corpus known-issues --online` refreshes the index from github.com/openshift/openshift-docs;
  `scripts/vendor_known_issues.py` refreshes the bundled copy (every file under 256 KiB).
- README: the playbook count is 38 (it said 33); a test now keeps the README's counts in step with the code.

## 0.2.3 - 2026-10-27

Install fixes: the Homebrew formula is kept in step by the release and tested the way users install it; a short
`noob` command; an install guide with the fix for each common error.

- `noob` is a short form of `kube-noob`: every install method (pip, pipx, uv, Homebrew) puts both commands on
  `PATH`. The Homebrew formula links `noob` from this release on and its test runs `noob --version`.
- PyPI shows the install guide (`docs/install.md`) under the project links, and the README there starts with the
  Homebrew commands.
- Homebrew: the formula was brought up to 0.2.2. The release workflow now writes it once PyPI has the new version and pushes it to
  main, and a new CI job installs it exactly as documented (`brew tap aashishmahajan/kube-noob
  https://github.com/aashishmahajan/kube-noob`, `brew trust --formula aashishmahajan/kube-noob/kube-noob`, then
  `brew install kube-noob`) on macOS and Linux and fails if the installed version differs from the formula or from
  PyPI. Homebrew 6 refuses formulae from third-party taps until they are trusted, so the trust step is required.
- `docs/install.md`: every install method with its upgrade command, and the fix for each common error (no tap, Python
  older than 3.11, `externally-managed-environment`, no `pip` command, an older copy earlier on `PATH`).
- Demo copy and the sidecar video show 0.2.2; the roadmap adds known-issue matching, policy debugging and a proposed
  trained-model track for OpenShift.

## 0.2.2 - 2026-10-27

The Claude plugin passes the plugin directory's checks; releases finish even when the chart push fails; three
animated videos rendered without a video model.

- Claude plugin: `.mcp.json` sets no package-manager variable; the server runs with `uv run --frozen --isolated`
  (a throwaway environment in uv's cache, nothing written to the plugin folder). The plugin ships only the modules
  the stdio server imports: no CLI, model agent, HTTP service or cluster backend, and no code that names or reads a
  credential. Every file is UTF-8 text under 256 KiB (the Kubernetes schema ships as plain JSON parts instead of
  gzip), and `plugin.json` keeps only fields the plugin reference defines. Tests and the sync check enforce all of it.
- Learning notes reject any command pipeline (`|`); describe a fix in words.
- `llm.apiKeyEnv` and `server.authTokenEnv` default to unset; the model client and the HTTP service fall back to
  `ANTHROPIC_API_KEY` and `KUBE_NOOB_HTTP_TOKEN` as before, and `apiKeyEnv` is still validated when the configuration
  loads.
- Release: the chart push to GHCR and its cosign signature run in their own job (cosign now logs in to GHCR itself),
  so a registry problem no longer blocks the GitHub release; each step reports its error as an annotation.
- Homebrew formula updated to 0.2.1 (43 hash-checked wheels, no LLM SDK).
- `demos/video/stage`: the teaser, sidecar and MCP videos in the look of the Grok teaser, with a Piper voice-over
  (LibriTTS voice, CC BY 4.0), generated music and terminal lines copied from real runs.

## 0.2.1 - 2026-10-27

No AI inside, said and enforced; safer to run for a whole team; easier to install.

- No AI inside, said plainly: README, plugin, docs and video copy explain that Claude, OpenShift Lightspeed or any MCP
  client does the talking and kube-noob supplies deterministic tools; only the optional `kube-noob ask` calls a model.
  A test keeps copy from calling kube-noob an AI, assistant or agent.
- The Claude plugin runs the readable server source bundled in `plugin/kube-noob/server` with every dependency pinned
  by hash in `uv.lock` (`uv run --frozen`), installs no LLM SDK, keeps its environment in the plugin data folder, and
  reports no model in its posture. CI checks the copy, the lock, a vulnerability audit and an end-to-end start.
- PRIVACY.md lists what kube-noob reads, stores and sends, per destination; the plugin manifest links it.
- No model is configured by default (`llm.provider: none`); the Anthropic SDK moved to the optional
  `kube-noob[ask]` extra, so the core install, the image, the plugin and Homebrew carry no LLM SDK.
- `kube-noob diagnose` takes the error text itself: quoted, as `-f "<text>"`, from a file or from stdin.
- Security, from a second red-team review: tool failures never log the caller's content; the HTTP token is checked
  before any body is read; caller-supplied grading patterns are literal text (no regex denial of service); HTTP
  servers do not offer learning-file writes; notes reject download-and-run commands and log lines; the plugin runs
  Python isolated (`-I -B`); `kube-noob --config X <command>` is honoured (it was ignored, failing open).
- Chart: generated bearer token when none is given (lints clean for the OpenShift Helm catalog), RBAC limited to
  the release namespace plus `rbac.namespaces` by default, web egress only to public addresses or a set proxy,
  optional OVN-Kubernetes EgressFirewall, and an OCI chart signed with cosign on every release.
- OpenShift 4.20, 4.21, 4.22 and the newest Kubernetes in CI (kind with Pod Security restricted), including the
  sidecar example; sizing measured (`scripts/measure_footprint.py`) and documented with retention and egress.
- Homebrew formula (Apple silicon and Linux) built offline from hash-checked wheels.
- Diagnose and search: client-side x509, RBAC subject, nginx permission errors, kubectl for `--platform
  kubernetes`, scheduling and TLS knowledge; the protocol reads "OpenShift 4.21" from the request.

## 0.2.0 - 2026-10-27

Enterprise self-help release: safe by construction, provable in your environment, and grounded in your own runbooks.

- Admin offline lock (`offline: true`, `KUBE_NOOB_OFFLINE=1`, Helm `config.offline`): overrides `webEnabled`, blocks
  corpus downloads, allows only loopback or `*.svc` model endpoints (no redirects, no proxy environment), and no
  later config source can lift it. `kube-noob doctor` reports the posture and exits 1 on contradictions.
- Web access is HTTPS GET only to allowlisted domains and text content types only, with bounded decompression.
- Diagnose before change: read-only steps first, then container exec and cluster changes, each marked as needing
  approval; commands are paste-safe in zsh; `kube-noob bundle` writes a redacted read-only evidence pack.
- Upgrade-safe learning file (`learning.json`): stated profile, user-confirmed notes cited as `[kn:local-N#0]`,
  id-only counters; credentials, manifests and logs are rejected; cross-process file locking.
- `kube-noob corpus add-docs`: index your own runbooks offline with credentials masked.
- `kube-noob selftest`: 61 real questions across Kubernetes, Helm, OpenShift 4.22, ROSA HCP, RHACS and everyday
  errors; new knowledge (EgressIP, ROSA HCP egress zero, Ingress, DNS, DeploymentConfig migration, everyday
  errors) and four new playbooks.
- `kube-noob demo` (7 offline scenarios), VHS recordings attached to each release, MCP prompt `getting_started`,
  docs for use cases, learning, OpenShift and Lightspeed integration, and a guidance traceability table enforced
  by tests.
- Reward: a citation earns credit only when the cited chunk supports the citing sentence.
- Fixed after an independent security review: 10 findings, 33 regression tests.

## 0.1.1 - 2026-10-27

- First PyPI release. 0.1.0 was tagged but never reached PyPI: the pinned pypa/gh-action-pypi-publish v1.13.0 bundles twine 6.1.0, which rejects Metadata-Version 2.5 from current hatchling. Publish action bumped to v1.14.3 (twine 7.0.0) and scorecard-action to v2.5.0; CI and release now check dists with the exact twine the pinned publish action uses (scripts/check_publishable.sh).

## 0.1.0 - 2026-10-27

First release.
- MCP server (stdio + authenticated streamable HTTP), CLI, Claude plugin with 7 skills, Helm chart and sidecar example.
- 7-step protocol (Clarify, Validate, Research, Audit, Calibrate, Generate, Red Team).
- 60 deterministic audit rules plus strict schema validation (Kubernetes 1.35, Route, SCC, EgressFirewall, Gateway
  API, StackRox CRDs), 9 red-team scenarios, safe auto-fix, RHACS policy mapping.
- Generator for kubernetes / openshift / rosa-classic / rosa-hcp manifests and Helm charts.
- 33 debugging playbooks and read-only live cluster evidence (kubectl/oc or in-cluster ServiceAccount).
- 28 fact-checked knowledge docs (OCP 4.22 = Kubernetes 1.35, Helm 4, RHACS 4.11 -> 5.0, ROSA HCP architecture).
- Learning tracks with graded exercises, quizzes and credits.
- Corpus builder (Git docs with license provenance, release history, jittered Jira pulls), deterministic reward with
  TRL adapter, held-out benchmark, SFT/GRPO export.
- Hardened before release after an independent red-team review: assertion-gated, negation-aware reward with citation
  relevance; config never read implicitly from the working directory; LLM key/endpoint restrictions; redaction of
  credentials in every cluster string; duplicate-key and nesting-depth checks; fixer output that the API server
  accepts (privileged containers, root containers, null securityContexts, duplicate EgressFirewalls).
