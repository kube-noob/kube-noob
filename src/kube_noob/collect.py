"""`kube-noob collect` (G514): the read-only commands that write what `posture contain` reads, per platform.

`posture contain` gets sharper with each kind of evidence -- the manifests exported WITH Pod status (G509), the API
server's audit log, a runtime sensor's output, CloudTrail, the audit policy -- and `--evidence DIR` (G506) reads a
whole directory of them. Which command produces each one differs per platform, and an operator who does not know
them supplies less than they could: a missing kind is only listed as `notSupplied`.

This module prints, and never runs, one POSIX shell script that writes:

- ``DIR/manifests/``: one `kubectl get -o yaml` per kind the containment readers consume (``MANIFESTS``), Pods with
  their status; a kind a custom resource provides only when the cluster serves it (a 403 on a kind it does serve
  stops the script: a refused kind is not an absent one);
- ``DIR/evidence/``: only files a reader reads -- a command that produced nothing leaves nothing there, because an
  empty file is a file no reader reads, and the report would be undetermined for a file nobody meant to supply;
- ``DIR/collected-at``: when the manifests were collected, written first, for `--collected-at`;
- ``DIR/raw/``: what a command wrote before it was sorted (a Falco log with Falco's own lines in it), never read.

Every command reads: the verbs are in ``VERBS`` and `tests/test_collect.py` refuses any other. Nothing here reaches
a cluster or a cloud; running the script is the operator's decision, made in their own shell (``RUN``).
"""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kube_noob.errors import ConfigError
from kube_noob.sanitize import loads_bounded

SCHEMA = "kube-noob/collect v1"
PLATFORMS = ("kubernetes", "openshift", "eks", "aks", "gke")
DEFAULT_OUT = "kube-noob-evidence"
DEFAULT_SINCE = "24h"
#: CloudTrail's lookup reaches 90 days back; nothing here reads further.
MAX_SINCE = 90 * 86400
#: The commands the script may run against a cluster or a cloud, as `tool verb`. Every one only reads.
VERBS = (
    "kubectl get",
    "kubectl logs",
    "kubectl api-resources",
    "kubectl config current-context",
    "oc get",
    "oc logs",
    "oc api-resources",
    "oc config current-context",
    "oc adm node-logs",
    "hubble observe",
    "aws logs filter-log-events",
    "aws cloudtrail lookup-events",
    "aws eks describe-cluster",
    "az monitor log-analytics query",
    "gcloud logging read",
)
RUN = (
    "--run is not offered: collect prints the commands and runs none of them. Reading a cluster's logs, its sensors "
    "and a cloud's trail from kube-noob itself would be opt-in cluster and cloud access, a separate decision; the "
    "read-only live client `posture scan --live` uses reads workloads and RBAC only, never logs, sensor output or "
    "CloudTrail."
)

_SINCE = re.compile(r"^([1-9][0-9]{0,6})([smhd])\Z")
_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_CLUSTER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
_WORKSPACE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]\Z")
_OUT = re.compile(r"^[A-Za-z0-9._/][A-Za-z0-9._/-]{0,199}\Z")
_CLUSTER_ID = re.compile(
    r"^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9._()-]{1,90}/providers/"
    r"Microsoft\.ContainerService/managedClusters/([A-Za-z0-9][A-Za-z0-9_-]{0,62})\Z",
    re.IGNORECASE,
)

INVENTORY = "kube_noob.attack_paths.Inventory (the workloads and identities every containment reader walks)"
IDENTITY = "kube_noob.containment.identity"
NETWORK = "kube_noob.containment.network"
PEERS = "kube_noob.containment.peers"
ADMISSION = "kube_noob.containment.admission"
RUNTIME = "kube_noob.containment.runtime"


@dataclass(frozen=True)
class Manifest:
    """One kind `posture contain -f` reads, and how `kubectl get` names it."""

    resource: str
    kind: str
    reads_by: str
    namespaced: bool
    #: True: every cluster serves it and the step is required. False: a custom resource or a newer API, read only
    #: when the cluster serves it.
    builtin: bool = True
    platforms: tuple[str, ...] = PLATFORMS
    note: str = ""
    #: Collected from every namespace whatever --namespace says: a RoleBinding in another namespace can grant the
    #: reviewed ServiceAccounts a right, and leaving it out reads as their having none (rt22 H3).
    everywhere: bool = False


#: Every kind the containment readers consume, in the order the script gets them. `tests/test_collect.py` holds this
#: to the kinds the readers name (attack_paths.KINDS and _WORKLOAD_KINDS, and every kind a containment module
#: compares against), so a kind a reader starts reading fails there until it is collected or given a reason.
MANIFESTS: tuple[Manifest, ...] = (
    Manifest("namespaces", "Namespace", PEERS, False, note="namespace labels decide which peers a policy admits"),
    Manifest("nodes", "Node", NETWORK, False, note="each node's addresses: where its kubelet listens"),
    Manifest(
        "pods",
        "Pod",
        f"{INVENTORY}; {RUNTIME}",
        True,
        note="with status: without it a token used from another address reads undetermined (G509)",
    ),
    Manifest(
        "runtimeclasses.node.k8s.io",
        "RuntimeClass",
        "kube_noob.containment.harden",
        False,
        note="the handler each runtimeClassName names: an enforce seccomp profile is held to runc's floor only "
        "when the handler is runc (G530)",
    ),
    Manifest("deployments.apps", "Deployment", INVENTORY, True),
    Manifest("statefulsets.apps", "StatefulSet", INVENTORY, True),
    Manifest("daemonsets.apps", "DaemonSet", INVENTORY, True),
    Manifest("replicasets.apps", "ReplicaSet", INVENTORY, True),
    Manifest("jobs.batch", "Job", INVENTORY, True),
    Manifest("cronjobs.batch", "CronJob", INVENTORY, True),
    Manifest(
        "replicationcontrollers",
        "ReplicationController",
        f"{RUNTIME} (a pod's owner)",
        True,
        note="no reader walks its template, so one in the export leaves its workload undetermined, as it should",
    ),
    Manifest("serviceaccounts", "ServiceAccount", IDENTITY, True),
    Manifest("roles.rbac.authorization.k8s.io", "Role", IDENTITY, True, everywhere=True),
    Manifest("rolebindings.rbac.authorization.k8s.io", "RoleBinding", IDENTITY, True, everywhere=True),
    Manifest("clusterroles.rbac.authorization.k8s.io", "ClusterRole", IDENTITY, False),
    Manifest("clusterrolebindings.rbac.authorization.k8s.io", "ClusterRoleBinding", IDENTITY, False),
    Manifest(
        "secrets",
        "Secret",
        IDENTITY,
        True,
        note="only token Secrets (type kubernetes.io/service-account-token), and only their names and the "
        "ServiceAccount each names: the template writes no data, so no secret value reaches the disk",
    ),
    Manifest("networkpolicies.networking.k8s.io", "NetworkPolicy", f"{NETWORK}; {PEERS}", True),
    Manifest("services", "Service", INVENTORY, True),
    Manifest("ingresses.networking.k8s.io", "Ingress", INVENTORY, True),
    Manifest(
        "endpointslices.discovery.k8s.io",
        "EndpointSlice",
        NETWORK,
        True,
        note="only the kubernetes Service's in default: where the API server listens",
    ),
    Manifest("persistentvolumes", "PersistentVolume", PEERS, False),
    Manifest("persistentvolumeclaims", "PersistentVolumeClaim", PEERS, True),
    Manifest(
        "mutatingwebhookconfigurations.admissionregistration.k8s.io", "MutatingWebhookConfiguration", ADMISSION, False
    ),
    Manifest(
        "securitycontextconstraints.security.openshift.io",
        "SecurityContextConstraints",
        IDENTITY,
        False,
        platforms=("openshift",),
    ),
    Manifest("deploymentconfigs.apps.openshift.io", "DeploymentConfig", INVENTORY, True, platforms=("openshift",)),
    Manifest("routes.route.openshift.io", "Route", INVENTORY, True, platforms=("openshift",)),
    Manifest(
        "mutatingadmissionpolicies.admissionregistration.k8s.io", "MutatingAdmissionPolicy", ADMISSION, False, False
    ),
    Manifest(
        "mutatingadmissionpolicybindings.admissionregistration.k8s.io",
        "MutatingAdmissionPolicyBinding",
        ADMISSION,
        False,
        False,
    ),
    Manifest("adminnetworkpolicies.policy.networking.k8s.io", "AdminNetworkPolicy", NETWORK, False, False),
    Manifest(
        "baselineadminnetworkpolicies.policy.networking.k8s.io", "BaselineAdminNetworkPolicy", NETWORK, False, False
    ),
    Manifest("clusternetworkpolicies.policy.networking.k8s.io", "ClusterNetworkPolicy", NETWORK, False, False),
    Manifest("ciliumnetworkpolicies.cilium.io", "CiliumNetworkPolicy", NETWORK, True, False),
    Manifest("clusterpolicies.kyverno.io", "ClusterPolicy", ADMISSION, False, False),
    Manifest("policies.kyverno.io", "Policy", ADMISSION, True, False),
    Manifest("httproutes.gateway.networking.k8s.io", "HTTPRoute", INVENTORY, True, False),
    Manifest("grpcroutes.gateway.networking.k8s.io", "GRPCRoute", INVENTORY, True, False),
    Manifest("virtualservices.networking.istio.io", "VirtualService", INVENTORY, True, False),
    Manifest("inferenceservices.serving.kserve.io", "InferenceService", INVENTORY, True, False),
    Manifest("rayclusters.ray.io", "RayCluster", INVENTORY, True, False),
    Manifest("rayservices.ray.io", "RayService", INVENTORY, True, False),
    Manifest("rayjobs.ray.io", "RayJob", INVENTORY, True, False),
    Manifest(
        "podidentityassociations.eks.services.k8s.aws",
        "PodIdentityAssociation",
        "kube_noob.containment.assess (RC-8)",
        True,
        False,
        platforms=("eks",),
        note="the ACK controller's objects; an association made only in the AWS API is in CloudTrail's exchanges",
    ),
)
#: Groups whose every kind the admission reader counts as one that may change a pod: read whole, whatever the kinds.
WHOLE_GROUPS = ("policies.kyverno.io", "mutations.gatekeeper.sh")
#: Kinds a containment module names that are deliberately not collected, and why.
NOT_COLLECTED_KINDS: dict[str, str] = {
    "Endpoints": "the EndpointSlice of the kubernetes Service carries the same API server addresses, and the "
    "Endpoints API is deprecated",
    "EventList": "an audit log's envelope (runtime.py), not a manifest",
    "ValidatingAdmissionPolicy": "read from the audit log's annotations (a pod admitted past an audit-only policy), "
    "not from the object; no containment reader reads the object",
}

# Sources for each command template (verified 2026-12-11; cited here, never in the printed script):
# kubectl logs -l/--tail/--since: https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs
#   ("--tail ... Defaults to -1 with no selector, showing all log lines otherwise 10, if a selector is provided").
# Secret field selector `type`: https://v1-36.docs.kubernetes.io/docs/concepts/overview/working-with-objects/field-selectors/
# kubectl api-resources -o name: https://man.archlinux.org/man/extra/kubectl/kubectl-api-resources.1.en
_NAMES_ONLY_TEMPLATE = (
    '{{range .items}}---{{"\\n"}}apiVersion: v1{{"\\n"}}kind: Secret{{"\\n"}}type: {{printf "%q" .type}}{{"\\n"}}'
    'metadata:{{"\\n"}}  name: {{printf "%q" .metadata.name}}{{"\\n"}}  namespace: {{printf "%q" .metadata.namespace}}'
    '{{"\\n"}}  annotations:{{"\\n"}}    kubernetes.io/service-account.name: {{with .metadata.annotations}}'
    '{{with index . "kubernetes.io/service-account.name"}}{{printf "%q" .}}{{else}}""{{end}}{{else}}""{{end}}'
    '{{"\\n"}}{{end}}'
)
#: Every value the template writes is a Go-quoted string (printf "%q"), which YAML reads as the same double-quoted
#: string: an annotation holding a quote, a newline or a colon cannot break the document or forge a key (rt22 L1).
# Falco: https://github.com/falcosecurity/charts/blob/master/charts/falco/README.md (`falco.json_output`, default
#   false; `kubectl logs -n falco <pod>`); app.kubernetes.io/name=falco is the chart's standard name label.
# Tetragon: https://tetragon.cilium.io/docs/concepts/_print/
#   (`kubectl logs -n kube-system -l app.kubernetes.io/name=tetragon -c export-stdout`).
# Hubble: https://raw.githubusercontent.com/cilium/hubble/main/README.md (`hubble observe --since=1m ... -o json`).
# OpenShift audit logs: https://docs.redhat.com/en/documentation/openshift_container_platform/4.18/html/
#   security_and_compliance/audit-log-view (`oc adm node-logs --role=master --path=kube-apiserver/`, files audit.log).
# OVN ACL audit log: https://docs.redhat.com/en/documentation/openshift_container_platform/4.18/html/network_security/
#   logging-network-security (/var/log/ovn/acl-audit-log.log on each node; node-logs reads paths under /var/log).
# EKS: https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html (log group /aws/eks/<name>/cluster,
#   stream kube-apiserver-audit-...); https://docs.aws.amazon.com/cli/latest/reference/logs/filter-log-events.html
#   (--start-time in milliseconds, auto-pagination, events[].message).
# CloudTrail: https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/lookup-events.html (one lookup attribute,
#   EventSource allowed, Events[].CloudTrailEvent, 90 days, per Region); timestamps as Unix seconds:
#   https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-parameters-types.html.
# OIDC issuer: https://docs.aws.amazon.com/en_us/eks/latest/userguide/enable-iam-roles-for-service-accounts.html.
# AKS: https://learn.microsoft.com/en-us/azure/aks/monitor-apiserver (AzureDiagnostics, Category kube-audit, log_s;
#   kube-audit-admin excludes get and list); https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics
#   (-w workspace GUID, --analytics-query, -t ISO 8601 duration).
# GKE: https://docs.cloud.google.com/kubernetes-engine/docs/how-to/network-policy-logging (policy-action filter);
#   https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging (cloudaudit.googleapis.com; Data Access
#   logs off by default); `gcloud logging read --help` (--freshness, an absolute duration such as 86400s).
# Kubernetes audit backend: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
#   (--audit-log-path=/var/log/kubernetes/audit/audit.log, --audit-policy-file=/etc/kubernetes/audit-policy.yaml).


#: The assumption a namespace-scoped collection cannot support, whoever accepts it (rt22 H3).
RBAC_COMPLETE = "rbac-input-complete"
#: The values each platform's commands carry.
_NEEDS: dict[str, tuple[str, ...]] = {
    "eks": ("cluster",),
    "aks": ("cluster_id", "workspace"),
    "gke": ("cluster", "project"),
}
_FLAGS = {"cluster": "--cluster-name", "cluster_id": "--cluster-id", "workspace": "--workspace", "project": "--project"}
#: The most records one Log Analytics query returns (Azure Monitor service limits, Query API), and about the most
#: data: https://learn.microsoft.com/azure/azure-monitor/service-limits.
AKS_MAX_ROWS = 500_000
#: The run's own marker files, beside manifests/ and evidence/: what was collected, and that the script finished.
MARKER = "kube-noob-collect.json"
DONE = "kube-noob-collect.done"
PART = ".part"


def since_seconds(value: str) -> int:
    """`24h`, `90m`, `7d` -> seconds; refused past 90 days, as CloudTrail's lookup reaches no further."""
    m = _SINCE.match(value)
    if not m:
        raise ConfigError("--since is a whole number and one unit: s, m, h or d (24h, 90m, 7d)")
    seconds = int(m.group(1)) * _UNIT[m.group(2)]
    if seconds > MAX_SINCE:
        raise ConfigError("--since reaches at most 90d, as far back as CloudTrail's lookup does")
    return seconds


def _q(text: str) -> str:
    """One shell word in single quotes; every value is validated before it gets here, so none holds a quote."""
    if "'" in text:  # pragma: no cover -- the validators refuse it first
        raise ConfigError("a value with a quote in it cannot be written into the script")
    return f"'{text}'"


@dataclass
class _Plan:
    platform: str
    out: str
    seconds: int
    namespaces: tuple[str, ...]
    cluster: str
    cluster_id: str
    workspace: str
    project: str
    steps: list[dict[str, Any]]
    script: list[str]
    #: The object budget the printed contain command reads with, and the script stops above (rt30 L3); ``given``
    #: says whether --max-objects named it, so the command carries the flag only then.
    max_objects: int = 0
    given_max: bool = False


def _cli(platform: str) -> str:
    return "oc" if platform == "openshift" else "kubectl"


def _manifest_steps(p: _Plan) -> None:
    k = _cli(p.platform)
    for m in MANIFESTS:
        if p.platform not in m.platforms:
            continue
        scopes: list[tuple[str, str]]
        if m.resource == "endpointslices.discovery.k8s.io":
            scopes = [("-n default -l kubernetes.io/service-name=kubernetes", "")]
        elif m.namespaced and p.namespaces and not m.everywhere:
            scopes = [(f"-n {_q(ns)}", f".{ns}") for ns in p.namespaces]
        else:
            scopes = [("-A" if m.namespaced else "", "")]
        for scope, suffix in scopes:
            writes = f"manifests/{m.resource}{suffix}.yaml"
            fmt = f"-o go-template={_q(_NAMES_ONLY_TEMPLATE)}" if m.kind == "Secret" else "-o yaml"
            select = " --field-selector type=kubernetes.io/service-account-token" if m.kind == "Secret" else ""
            command = " ".join(x for x in (k, "get", m.resource, scope) if x) + f"{select} {fmt}"
            line = f'{command} > "$OUT/{writes}"'
            if not m.builtin:
                line = f'if grep -Fqx {_q(m.resource)} "$OUT/api-resources"; then {line}; fi'
            step: dict[str, Any] = {
                "kind": "manifests",
                "holds": m.kind,
                "command": command,
                "verb": f"{k} get",
                "writes": writes,
                "readsBy": f"posture contain -f: {m.reads_by}",
                "required": m.builtin,
                "inScript": True,
            }
            notes = [m.note] if m.note else []
            if m.everywhere and p.namespaces:
                notes.append("from every namespace whatever --namespace says: a binding elsewhere can grant these")
            if not m.builtin:
                notes.append("only when the cluster serves this kind; one it serves and refuses stops the script")
            if notes:
                step["note"] = "; ".join(notes)
            p.steps.append(step)
            p.script.append(line)
    groups = "|".join(g.replace(".", "[.]") for g in WHOLE_GROUPS)
    command = f'{k} get "$r" -A -o yaml'
    p.steps.append(
        {
            "kind": "manifests",
            "holds": "every kind in " + " and ".join(WHOLE_GROUPS),
            "command": command,
            "verb": f"{k} get",
            "writes": "manifests/<resource>.yaml",
            "readsBy": f"posture contain -f: {ADMISSION}",
            "required": False,
            "inScript": True,
            "note": "the admission reader counts every kind of these groups as one that may change a pod",
        }
    )
    p.script.append(
        f'for r in $(grep -E \'[.]({groups})$\' "$OUT/api-resources"); do {command} > "$OUT/manifests/$r.yaml"; done'
    )
    # posture contain refuses more than its object budget: say so here, before anything else is collected, and
    # count as the reader does -- every item of a list, and an empty list as one record (rt22 M6). The budget is
    # contain's own since G524, not the parser's 1,000 every other command shares, and --max-objects sets it for
    # the script and the command it prints alike (rt30 L3).
    from kube_noob.containment.budget import MAX_OBJECTS_CEILING

    p.script.append(
        'N=0; for f in "$OUT"/manifests/*.yaml; do if [ -s "$f" ]; then '
        "c=$(grep -c -e '^- apiVersion:' -e '^---$' \"$f\" || true); "
        '[ "$c" -gt 0 ] || c=1; N="$((N + c))"; fi; done'
    )
    p.script.append(
        f'if [ "$N" -gt {p.max_objects} ]; then echo "kube-noob collect: the manifests hold $N objects and '
        f"posture contain reads at most {p.max_objects}{'' if p.given_max else ' by default'} (--max-objects, at "
        f"most {MAX_OBJECTS_CEILING}); give --namespace for the namespaces under review (Roles, "
        'RoleBindings and cluster-wide kinds are collected whole whatever it says)" >&2; exit 1; fi'
    )


def _optional(p: _Plan, name: str, command: str, *, split: bool = False, jq: str = "") -> None:
    """One line for an optional source: what it writes goes to raw/; only lines a reader reads reach evidence/, and
    what a command that failed wrote is moved to raw/<name>.failed and never kept (rt22 M1)."""
    if split:
        raw, target = f"{name}.log", f"{name}.jsonl"
        then = f'grep \'^{{\' "$OUT/raw/{raw}" > "$OUT/raw/{target}" || true; keep {target} || true'
    elif jq:
        raw, target = f"{name}.json", f"{name}.jsonl"
        then = (
            f'if jq -c {_q(jq)} "$OUT/raw/{raw}" > "$OUT/raw/{target}"; then keep {target} || true; '
            f"else failed {target}; fi"
        )
    else:
        raw = target = f"{name}.jsonl"
        then = f"keep {target} || true"
    p.script.append(f'if {command} > "$OUT/raw/{raw}"; then {then}; else failed {raw}; fi')


def _sensor(p: _Plan, name: str, command: str, verb: str, note: str, *, split: bool = False, jq: str = "") -> None:
    p.steps.append(
        {
            "kind": "sensor-events",
            "command": command,
            "verb": verb,
            "writes": f"evidence/{name}.jsonl",
            "readsBy": "posture contain --evidence: kube_noob.containment.sensors",
            "required": False,
            "inScript": True,
            "note": note,
        }
    )
    _optional(p, name, command, split=split, jq=jq)


_KUBELET_LOGS = (
    "kubectl logs returns what the kubelet keeps for each container (its current log file, 10Mi by default): an "
    "older line has rotated out and is not read, so the window can be shorter than --since"
)


def _sensors(p: _Plan) -> None:
    k = _cli(p.platform)
    since = f"--since={p.seconds}s"
    for name, ns, label, container, what in (
        (
            "falco",
            "falco",
            "falco",
            "falco",
            "needs json_output on (the chart's falco.json_output); Falco's own "
            "log lines, which are not JSON, stay in raw/ and are not read",
        ),
        (
            "tetragon",
            "kube-system",
            "tetragon",
            "export-stdout",
            "the export-stdout container prints Tetragon's export file; a line that is not JSON stays in raw/",
        ),
    ):
        base = f"{k} logs -n {ns} -l app.kubernetes.io/name={label} -c {container} --tail=-1 {since}"
        _sensor(p, name, base, f"{k} logs", f"{what}. {_KUBELET_LOGS}", split=True)
        _sensor(
            p,
            f"{name}-previous",
            f"{base} --previous",
            f"{k} logs",
            "the container before its last restart, when there was one: what it saw before a crash or an "
            "upgrade; it fails, and is skipped, when no pod restarted",
            split=True,
        )
    _sensor(
        p,
        "hubble",
        f"hubble observe --since {p.seconds}s -o json",
        "hubble observe",
        "needs Hubble Relay reachable from this shell (hubble's own --server, or a port-forward you opened); Relay "
        "keeps a bounded ring of flows per node, so what has scrolled out is not in it",
    )
    if p.platform == "openshift":
        _sensor(
            p,
            "ovn-acl-audit",
            "oc adm node-logs -l kubernetes.io/os=linux --path=ovn/acl-audit-log.log",
            "oc adm node-logs",
            "OVN writes these only for namespaces whose network policy audit logging is on; each line names the "
            "node, and only the current file is read",
        )
    if p.platform == "gke":
        filt = (
            f'resource.type="k8s_node" AND resource.labels.cluster_name="{p.cluster}" AND '
            f'logName="projects/{p.project}/logs/policy-action"'
        )
        _sensor(
            p,
            "gke-policy-action",
            f"gcloud logging read {_q(filt)} --project={_q(p.project)} --freshness={p.seconds}s --format=json",
            "gcloud logging read",
            "Dataplane V2 network policy logging; GKE writes nothing for what its NetworkLogging object does not log",
            jq=".[]",
        )


def _step(p: _Plan, kind: str, command: str, verb: str, writes: str, reads: str, required: bool, note: str) -> None:
    p.steps.append(
        {
            "kind": kind,
            "command": command,
            "verb": verb,
            "writes": writes,
            "readsBy": reads,
            "required": required,
            "inScript": True,
            "note": note,
        }
    )


def _manual(p: _Plan, kind: str, how: str, reads: str) -> None:
    p.steps.append(
        {
            "kind": kind,
            "command": None,
            "verb": None,
            "writes": "evidence/",
            "readsBy": f"posture contain --evidence: {reads}",
            "required": False,
            "inScript": False,
            "note": how,
        }
    )


def _openshift_audit(p: _Plan, server: str, required: bool) -> None:
    """Every audit file of one API server on every control-plane node, the rotated ones too (rt22 M2): node-logs
    lists them (`<node> <file>` per line), and each is read by name."""
    name = f"{server}-audit.log"
    listing = f"oc adm node-logs --role=master --path={server}/"
    one = f'oc adm node-logs "$node" --path="{server}/$file"'
    _step(
        p,
        "audit-log",
        listing,
        "oc adm node-logs",
        f"evidence/{name}",
        f"posture contain --evidence: {RUNTIME}",
        required,
        "every audit file each control-plane node still holds (audit.log and the rotated audit-<time>.log); what "
        "the API server has already deleted is not in them, so a log that begins after collection reads undetermined",
    )
    p.steps[-1]["perFile"] = one
    files = f"$OUT/raw/{server}.files"
    # In a subshell, so a file that fails to read stops the loop with a failure even inside `if`, where set -e is
    # ignored: the loop's status is otherwise its last read's, and a node in the middle would be lost unseen.
    loop = f'( while read -r node file; do {one} >> "$OUT/raw/{name}" || exit 1; done < "{files}" )'
    if required:
        p.script += [
            f'{listing} > "$OUT/raw/{server}.list"',
            f'grep -E \' audit[^ ]*[.]log$\' "$OUT/raw/{server}.list" > "{files}"',
            loop,
            f"keep {name} {_q('is audit logging on?')}",
        ]
    else:
        p.script.append(
            f'if {listing} > "$OUT/raw/{server}.list" && grep -E \' audit[^ ]*[.]log$\' "$OUT/raw/{server}.list" '
            f'> "{files}" && {loop}; then keep {name} || true; else failed {name}; fi'
        )


def _platform_evidence(p: _Plan) -> list[dict[str, str]]:
    """The audit log, CloudTrail and the audit policy for the platform; the kinds it cannot supply, with why."""
    gaps: list[dict[str, str]] = []
    days = p.seconds
    if p.platform == "kubernetes":
        _manual(
            p,
            "audit-log",
            "on each control-plane node, the file the kube-apiserver's --audit-log-path names (in its Pod's command, "
            "which manifests/pods.yaml holds on a kubeadm cluster; /var/log/kubernetes/audit/audit.log in the "
            "Kubernetes documentation's example): copy it into evidence/. It needs node access, which no kubectl "
            "verb that only reads gives",
            RUNTIME,
        )
        _manual(
            p,
            "audit-policy",
            "the file the kube-apiserver's --audit-policy-file names (/etc/kubernetes/audit-policy.yaml in the "
            "documentation's example), from the same node: copy it into evidence/ beside the log",
            "kube_noob.containment.auditpolicy",
        )
        gaps.append(
            {
                "kind": "cloud-events",
                "reason": "kube-noob reads AWS CloudTrail exchanges (IRSA, EKS Pod Identity, ROSA with STS); a "
                "self-managed cluster federated to AWS can use --platform eks's CloudTrail step",
            }
        )
    elif p.platform == "openshift":
        _openshift_audit(p, "kube-apiserver", True)
        _openshift_audit(p, "openshift-apiserver", False)
        _openshift_audit(p, "oauth-apiserver", False)
        gaps.append(
            {
                "kind": "audit-policy",
                "reason": "OpenShift renders its audit policy from the APIServer's audit profile (oc get apiserver "
                "cluster shows spec.audit) and exports no audit.k8s.io Policy file for kube-noob to read",
            }
        )
        gaps.append(
            {
                "kind": "cloud-events",
                "reason": "only ROSA with STS exchanges tokens through AWS: run --platform eks's CloudTrail step "
                "there, and give the cluster's OIDC issuer with --cloud-cluster",
            }
        )
    elif p.platform == "eks":
        describe = f"aws eks describe-cluster --name {_q(p.cluster)} --output json"
        p.steps.append(
            {
                "kind": "context",
                "command": describe,
                "verb": "aws eks describe-cluster",
                "writes": "oidc-issuer",
                "readsBy": "posture contain --cloud-cluster (an IRSA exchange names the issuer, not the cluster), "
                "and the Region every later aws command is pinned to, from the cluster's ARN",
                "required": True,
                "inScript": True,
            }
        )
        p.script += [
            f'{describe} > "$OUT/raw/cluster.json"',
            'jq -r \'.cluster.identity.oidc.issuer\' "$OUT/raw/cluster.json" > "$OUT/oidc-issuer"',
            "REGION=$(jq -r '.cluster.arn' \"$OUT/raw/cluster.json\" | cut -d: -f4)",
        ]
        logs = (
            f'aws logs filter-log-events --region "$REGION" --log-group-name {_q("/aws/eks/" + p.cluster + "/cluster")}'
            ' --log-stream-name-prefix kube-apiserver-audit --start-time "$(( (NOW - SINCE) * 1000 ))" --output json'
        )
        _step(
            p,
            "audit-log",
            logs,
            "aws logs filter-log-events",
            "evidence/eks-audit.jsonl",
            f"posture contain --evidence: {RUNTIME}",
            True,
            "the audit stream of control plane logging, in the cluster's Region. The AWS CLI follows nextToken "
            "itself; an answer that still carries one stops the script. CloudWatch delivers events minutes late, so "
            "a log that ends before collection reads undetermined",
        )
        p.script += [
            f'{logs} > "$OUT/raw/eks-audit.json"',
            "whole eks-audit.json nextToken",
            'jq -c \'.events[]\' "$OUT/raw/eks-audit.json" > "$OUT/raw/eks-audit.jsonl"',
            f"keep eks-audit.jsonl {_q('is control plane audit logging on?')}",
        ]
        trail = (
            "aws cloudtrail lookup-events --region {region} "
            "--lookup-attributes AttributeKey=EventSource,AttributeValue=sts.amazonaws.com "
            '--start-time "$((NOW - SINCE))" --output json'
        )
        regional, global_ = trail.format(region='"$REGION"'), trail.format(region="us-east-1")
        _step(
            p,
            "cloud-events",
            regional,
            "aws cloudtrail lookup-events",
            "evidence/cloudtrail-sts.jsonl",
            "posture contain --evidence: kube_noob.containment.cloud",
            True,
            "every STS call in the cluster's Region, not only AssumeRoleWithWebIdentity: EKS Pod Identity exchanges "
            "are AssumeRole calls by pods.eks.amazonaws.com, and the reader reads both. The lookup pages 50 events at "
            "2 calls a second, so a busy account takes a while",
        )
        _step(
            p,
            "cloud-events",
            global_,
            "aws cloudtrail lookup-events",
            "evidence/cloudtrail-sts-us-east-1.jsonl",
            "posture contain --evidence: kube_noob.containment.cloud",
            False,
            "the global STS endpoint's calls, which CloudTrail records in us-east-1 whatever Region the cluster is "
            "in; skipped when the cluster is in us-east-1",
        )
        p.script += [
            f'{regional} > "$OUT/raw/cloudtrail-sts.json"',
            "whole cloudtrail-sts.json NextToken",
            'jq -c \'.Events[]\' "$OUT/raw/cloudtrail-sts.json" > "$OUT/raw/cloudtrail-sts.jsonl"',
            f"keep cloudtrail-sts.jsonl {_q('is CloudTrail on in this Region?')}",
            f'if [ "$REGION" = us-east-1 ]; then :; elif {global_} > "$OUT/raw/cloudtrail-sts-us-east-1.json"; then '
            "whole cloudtrail-sts-us-east-1.json NextToken; "
            "jq -c '.Events[]' \"$OUT/raw/cloudtrail-sts-us-east-1.json\""
            ' > "$OUT/raw/cloudtrail-sts-us-east-1.jsonl"; keep cloudtrail-sts-us-east-1.jsonl || true; '
            "else failed cloudtrail-sts-us-east-1.json; fi",
        ]
        gaps.append(
            {
                "kind": "audit-policy",
                "reason": "EKS runs its own audit policy on the control plane and exports no file of it",
            }
        )
    elif p.platform == "aks":
        where = f"AzureDiagnostics | where Category == 'kube-audit' and _ResourceId =~ '{p.cluster_id}'"
        az = f"az monitor log-analytics query -w {_q(p.workspace)} -t PT{days}S -o json --analytics-query"
        count, rows = f'{az} "{where} | count"', f'{az} "{where} | project log_s"'
        _step(
            p,
            "audit-log",
            rows,
            "az monitor log-analytics query",
            "evidence/aks-audit.jsonl",
            f"posture contain --evidence: {RUNTIME}",
            True,
            "the kube-audit category of this cluster's resource ID in Azure diagnostics mode (AzureDiagnostics.log_s "
            "holds each event whole). A count query runs first: a query returns at most "
            f"{AKS_MAX_ROWS} rows (about 100 MiB), so a longer answer stops the script rather than arrive cut short; "
            "give a shorter --since. kube-audit-admin leaves out every get and list, so a token used to read is not "
            "in it: send kube-audit. Resource-specific mode's AKSAudit table splits an event into columns, which "
            "kube-noob does not read; a storage account or Event Hub export of kube-audit is read as it is",
        )
        p.steps[-1]["countCommand"] = count
        p.script += [
            f'{count} > "$OUT/raw/aks-count.json"',
            "ROWS=$(jq -r '.[0].Count' \"$OUT/raw/aks-count.json\")",
            "printf '%s\\n' \"$ROWS\" | grep -Eqx '[0-9]+' || { echo \"kube-noob collect: the count query gave no "
            'number of rows" >&2; exit 1; }',
            f'if [ "$ROWS" -gt {AKS_MAX_ROWS} ]; then echo "kube-noob collect: $ROWS audit rows in the window, more '
            f'than the {AKS_MAX_ROWS} one Log Analytics query returns; give a shorter --since" >&2; exit 1; fi',
            f'{rows} > "$OUT/raw/aks-audit.json"',
            'jq -r \'.[].log_s\' "$OUT/raw/aks-audit.json" > "$OUT/raw/aks-audit.jsonl"',
            f"keep aks-audit.jsonl {_q('is kube-audit sent to this workspace in Azure diagnostics mode?')}",
        ]
        gaps.append({"kind": "audit-policy", "reason": "AKS runs its own audit policy and exports no file of it"})
        gaps.append(
            {
                "kind": "cloud-events",
                "reason": "kube-noob reads AWS CloudTrail; Azure workload identity's token exchanges are in Entra ID "
                "sign-in logs, which no reader here reads",
            }
        )
    elif p.platform == "gke":
        filt = (
            f'resource.type="k8s_cluster" AND resource.labels.cluster_name="{p.cluster}" AND '
            'logName:"cloudaudit.googleapis.com"'
        )
        p.steps.append(
            {
                "kind": "audit-log",
                "command": f"gcloud logging read {_q(filt)} --project={_q(p.project)} --freshness={days}s "
                "--format=json",
                "verb": "gcloud logging read",
                "writes": None,
                "readsBy": None,
                "required": False,
                "inScript": False,
                "note": "not read yet: kube-noob has no reader for Cloud Audit Logs entries (protoPayload), so the "
                "script does not collect them -- in evidence/ they would be a file no reader reads, and the report "
                "undetermined. Data Access logs (get, list) are off by default on GKE",
            }
        )
        gaps.append({"kind": "audit-log", "reason": "not read yet: GKE's Cloud Audit Logs have no reader here"})
        gaps.append(
            {
                "kind": "audit-policy",
                "reason": "GKE runs its own audit policy and exports no file of it; there is no log to describe",
            }
        )
        gaps.append(
            {
                "kind": "cloud-events",
                "reason": "kube-noob reads AWS CloudTrail; GKE Workload Identity's exchanges are in Cloud Audit Logs, "
                "which no reader here reads",
            }
        )
    return gaps


def _contain(p: _Plan) -> str:
    out = p.out
    parts = [
        "kube-noob posture contain",
        f"-f {_q(out + '/manifests')}",
        f"--evidence {_q(out + '/evidence')}",
    ]
    if any(s["kind"] == "audit-log" and s["required"] for s in p.steps):
        parts.append(f'--collected-at "$(cat {_q(out + "/collected-at")})"')
    if p.platform == "eks":
        parts.append(f"--cloud-cluster {_q(p.cluster)}")
        parts.append(f'--cloud-cluster "$(cat {_q(out + "/oidc-issuer")})"')
    if p.given_max:
        parts.append(f"--max-objects {p.max_objects}")
    return " ".join(parts)


def _out(value: str) -> str:
    """--out as one plain path, normalised (`a//b/` is `a/b`): never the root, the current directory or above it
    (rt22 L2), and never a name the script's own working directory would collide with."""
    if not _OUT.match(value):
        raise ConfigError("--out is a plain relative or absolute path: letters, digits, '.', '_', '-' and '/'")
    norm = posixpath.normpath(value)
    if norm in {"/", "."} or norm.startswith("../") or norm == ".." or "/../" in norm or norm.endswith(PART):
        raise ConfigError("--out names a new directory to write into: not /, not '.', not above it, not *.part")
    return norm


def _marker(p: _Plan) -> str:
    """The line that writes the run's marker: what was collected (the platform, cluster-wide or which namespaces)
    and when it began. `posture contain` reads the scope from it, and refuses a run that has no completion marker."""
    head = json.dumps(
        {
            "schema": SCHEMA,
            "platform": p.platform,
            "scope": "namespaces" if p.namespaces else "cluster",
            "namespaces": list(p.namespaces),
        }
    )[:-1]
    return f'printf \'%s, "startedAt": "%s"}}\\n\' {_q(head)} "$(cat "$OUT/collected-at")" > "$OUT/{MARKER}"'


def _context(p: _Plan) -> list[str]:
    """Which cluster kubectl reads, said before anything is read, and checked against the cluster named (rt22 L4)."""
    k = _cli(p.platform)
    name = p.cluster or (_CLUSTER_ID.match(p.cluster_id).group(1) if p.cluster_id else "")  # type: ignore[union-attr]
    lines = [
        f"CTX=$({k} config current-context)",
        'echo "kube-noob collect: reading the cluster of context $CTX" >&2',
    ]
    if name:
        lines.append(
            f'if ! printf \'%s\\n\' "$CTX" | grep -Fq {_q(name)}; then echo "kube-noob collect: context $CTX does '
            f'not name cluster {name}; switch to its context first" >&2; exit 1; fi'
        )
    return lines


def plan(
    platform: str,
    *,
    namespaces: list[str] | tuple[str, ...] = (),
    since: str = DEFAULT_SINCE,
    out: str = DEFAULT_OUT,
    cluster: str | None = None,
    cluster_id: str | None = None,
    workspace: str | None = None,
    project: str | None = None,
    max_objects: int | None = None,
) -> dict[str, Any]:
    """The collection plan for one platform (schema ``kube-noob/collect v1``): the script, each step, the command
    that reads the result, and each kind the platform cannot supply with the reason. Deterministic: nothing in it
    depends on the clock or on the machine."""
    if platform not in PLATFORMS:
        raise ConfigError(f"--platform is one of {', '.join(PLATFORMS)}")
    from kube_noob.containment import budget

    seconds = since_seconds(since)
    out = _out(out)
    objects, _ = budget.check(max_objects, None)
    for ns in namespaces:
        if not _DNS_LABEL.match(ns):
            raise ConfigError("--namespace is a namespace name (a DNS label)")
    needs = _NEEDS.get(platform, ())
    given = {"cluster": cluster, "cluster_id": cluster_id, "workspace": workspace, "project": project}
    for key, value in given.items():
        if key in needs and not value:
            raise ConfigError(f"--platform {platform} needs {_FLAGS[key]}")
        if key not in needs and value:
            raise ConfigError(
                f"{_FLAGS[key]} is for --platform {' or '.join(k for k, v in _NEEDS.items() if key in v)}"
            )
    if cluster and not _CLUSTER.match(cluster):
        raise ConfigError("--cluster-name is the cluster's name: letters, digits, '_', '.' and '-'")
    if cluster_id and not _CLUSTER_ID.match(cluster_id):
        raise ConfigError(
            "--cluster-id is the AKS cluster's resource ID: /subscriptions/<id>/resourceGroups/<group>/providers/"
            "Microsoft.ContainerService/managedClusters/<name>"
        )
    if workspace and not _WORKSPACE.match(workspace):
        raise ConfigError("--workspace is the Log Analytics workspace ID (a GUID)")
    if project and not _PROJECT.match(project):
        raise ConfigError("--project is a Google Cloud project ID")
    p = _Plan(
        platform,
        out,
        seconds,
        tuple(sorted(set(namespaces))),
        cluster or "",
        cluster_id or "",
        workspace or "",
        project or "",
        [],
        [],
        objects,
        max_objects is not None,
    )
    p.script += [
        "set -eu",
        "umask 077",
        f"FINAL={_q(out)}",
        f"OUT={_q(out + PART)}",
        'if [ -e "$FINAL" ] || [ -e "$OUT" ]; then echo "kube-noob collect: $FINAL or $OUT already exists; move it '
        'away first, so two collections are never read as one" >&2; exit 1; fi',
        'mkdir -p "$OUT/manifests" "$OUT/evidence" "$OUT/raw"',
        'date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/collected-at"',
        _marker(p),
        'keep() { if [ -s "$OUT/raw/$1" ]; then mv "$OUT/raw/$1" "$OUT/evidence/$1"; else echo '
        '"kube-noob collect: $1 holds nothing${2:+ ($2)}; posture contain lists its kind as not supplied" >&2; '
        "return 1; fi; }",
        'failed() { if [ -e "$OUT/raw/$1" ]; then mv "$OUT/raw/$1" "$OUT/raw/$1.failed"; fi; echo "kube-noob '
        'collect: $1 could not be read; what it wrote is in raw/$1.failed and was not kept" >&2; }',
        'whole() { if jq -e --arg k "$2" \'has($k)\' "$OUT/raw/$1" > /dev/null; then echo "kube-noob collect: '
        '$1 is one page of a longer answer (it carries $2)" >&2; exit 1; fi; }',
        *_context(p),
    ]
    if platform == "eks":
        p.script += ["NOW=$(date -u +%s)", f"SINCE={seconds}"]
    k = _cli(platform)
    p.steps.append(
        {
            "kind": "context",
            "command": f"{k} config current-context",
            "verb": f"{k} config current-context",
            "writes": None,
            "readsBy": "the script itself: the cluster it reads, said first and checked against the name given",
            "required": True,
            "inScript": True,
        }
    )
    p.steps.append(
        {
            "kind": "context",
            "command": f"{k} api-resources -o name",
            "verb": f"{k} api-resources",
            "writes": "api-resources",
            "readsBy": "the script itself: which custom kinds the cluster serves",
            "required": True,
            "inScript": True,
            "note": "discovery that fails or lists nothing stops the script: a custom kind it missed would otherwise "
            "vanish from the export without a word",
        }
    )
    p.script += [
        f'{k} api-resources -o name > "$OUT/api-resources"',
        '[ -s "$OUT/api-resources" ] || { echo "kube-noob collect: API discovery listed nothing" >&2; exit 1; }',
    ]
    _manifest_steps(p)
    _sensors(p)
    gaps = _platform_evidence(p)
    gaps += [{"kind": f"manifests:{kind}", "reason": why} for kind, why in sorted(NOT_COLLECTED_KINDS.items())]
    p.script += [
        f'date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/{DONE}"',
        'mv "$OUT" "$FINAL"',
        'echo "kube-noob collect: finished; $FINAL holds the collection" >&2',
    ]
    limits = [
        f"posture contain reads at most {p.max_objects} objects{'' if p.given_max else ' by default'} (every item of "
        "every list counts; --max-objects sets it, for the script and the command it prints alike); the script "
        "counts them and stops above that. Give "
        "--namespace for the namespaces under review: Roles, RoleBindings and "
        "cluster-scoped kinds (ClusterRoles, Nodes, webhooks) are collected whole whatever it says, and a "
        "namespace-scoped collection never lets a profile accept rbac-input-complete",
        f"the script writes into {out}{PART} and renames it to {out} as its last step, after writing {DONE}; "
        f"posture contain refuses a directory whose {MARKER} has no {DONE} beside it, so a run that stopped half-way "
        f"is never read as a whole one. It refuses to start when {out} or {out}{PART} exists",
        "run the script and the contain command from the same directory: both name the output by the path given",
        "the script stops at the first required step that fails or writes nothing, and says which; an optional one "
        "that fails is named on stderr, what it wrote is moved to raw/<name>.failed, and posture contain lists its "
        "kind as not supplied",
        "logs and trails can hold less than --since: kubectl logs reads what the kubelet still keeps, node-logs "
        "what the node still holds, Hubble its ring buffer; a log that begins after collection reads undetermined",
        "the script needs jq, and date +%s (GNU, BSD and BusyBox date have it)",
    ]
    return {
        "schema": SCHEMA,
        "platform": platform,
        "out": out,
        "since": since,
        "sinceSeconds": seconds,
        "namespaces": list(p.namespaces),
        "scope": "namespaces" if p.namespaces else "cluster",
        "readOnly": "every command the script runs reads: "
        + ", ".join(sorted({s["verb"] for s in p.steps if s["verb"]}))
        + ". None writes to the cluster or the cloud; the script writes only under "
        + out
        + PART
        + " and then "
        + out,
        "steps": p.steps,
        "script": p.script,
        "contain": _contain(p),
        "notCollected": gaps,
        "limits": limits,
        "run": RUN,
    }


RULER = "-" * 72


def render_text(pl: dict[str, Any]) -> str:
    """The plan as a person reads it: the script between two rulers, the contain command, then what is not in it."""
    lines = [
        f"kube-noob collect ({pl['schema']}): platform {pl['platform']}, into {pl['out']}, the last {pl['since']}",
        "",
        pl["readOnly"] + ".",
        "Copy the lines between the rulers into a POSIX shell, or save them to a file and run sh on it:",
        "",
        RULER,
        *pl["script"],
        RULER,
        "",
        "Then read what it wrote:",
        "",
        pl["contain"],
        "",
        "Evidence steps:",
    ]
    for s in pl["steps"]:
        if s["kind"] in {"manifests", "context"}:
            continue
        where = s["writes"] if s["inScript"] else "not in the script"
        need = "required" if s["required"] else "optional"
        lines.append(f"  {s['kind']:<14} {need:<8} {where}: {s['note']}")
        if not s["inScript"] and s["command"]:
            lines.append(f"  {'':<14} {'':<8} {s['command']}")
    manifests = [s for s in pl["steps"] if s["kind"] == "manifests"]
    lines.append(
        f"  manifests      {len([s for s in manifests if s['required']])} required and "
        f"{len([s for s in manifests if not s['required']])} optional kubectl get steps (--format json lists each, "
        "with the reader that reads it)"
    )
    lines += ["", "Not collected:"]
    lines += [f"  {g['kind']}: {g['reason']}" for g in pl["notCollected"]]
    lines += ["", "Limits:"]
    lines += [f"  - {x}" for x in pl["limits"]]
    lines += ["", pl["run"]]
    return "\n".join(lines) + "\n"


def collection(paths: list[str]) -> dict[str, Any] | None:
    """The `kube-noob collect` run the given paths were written by, from the marker in the nearest directory above
    them that carries one; None when none does. A run that did not finish -- the marker with no completion marker
    beside it, or the script's own `*.part` working directory -- is refused: a script stopped by a 403 half-way left
    some kinds unwritten and a file cut short, and read as a whole export it closes paths nothing showed closed
    (rt22 H1). Two collections in one command are refused too: their scopes and times are not one input (rt22 H2)."""
    found: dict[str, Any] | None = None
    where = ""
    for given in paths:
        if given == "-":
            continue
        p = Path(given).absolute()
        for d in [p, *p.parents]:
            if not (d / MARKER).is_file():
                continue
            if d.name.endswith(PART) or not (d / DONE).is_file():
                raise ConfigError(
                    f"'{given}' is in a collection that did not finish ({d} has {MARKER} and no {DONE}); run the "
                    "collect script again into a new directory"
                )
            try:
                data = loads_bounded((d / MARKER).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ConfigError(f"{d / MARKER} cannot be read as a collection marker ({type(exc).__name__})") from exc
            if (
                not isinstance(data, dict)
                or data.get("schema") != SCHEMA
                or data.get("scope")
                not in {
                    "cluster",
                    "namespaces",
                }
            ):
                raise ConfigError(f"{d / MARKER} is not a kube-noob collect marker this release reads")
            if found is not None and str(d) != where:
                raise ConfigError(f"the inputs come from two collections ({where} and {d}); give one")
            found, where = data, str(d)
            break
    return found


__all__ = [
    "DONE",
    "MANIFESTS",
    "MARKER",
    "PLATFORMS",
    "RUN",
    "SCHEMA",
    "VERBS",
    "collection",
    "plan",
    "render_text",
    "since_seconds",
]
