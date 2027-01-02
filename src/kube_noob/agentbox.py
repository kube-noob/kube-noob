"""``kube-noob agent-box``: a box for one agent, and whether the box holds (G769).

A short file says what an agent is for. From it come the objects that let it do that and nothing else:

- an account of its own, so that the audit log says who acted;
- a Role for each namespace, without a right that leads to more: no Secrets, no command in a pod, no login of another
  account, no grant, no guard;
- an admission policy for that account alone. Whoever may change a Deployment may run any program as the account of its
  pods, and RBAC has no word against it. Here an agent changes the image within a list, the number of pods, resources
  and probes without a command. Everything else about the pod stays as it was;
- a lane of its own at the API server, so that an agent in a loop holds up nobody;
- for an agent that runs in the cluster: a namespace that takes only restricted pods, a network closed but for what the
  file names, a limit on pods, and the pod itself.

The check reads an export of the cluster. It says what of the box is missing or different, what the account may do
beside the box, who else uses it, which network policy opens more, and which accounts it can act through.
It reads files only and applies nothing.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import impact, rights, sanitize
from kube_noob.errors import ConfigError
from kube_noob.rhacs_enforce import lit

Obj = dict[str, Any]
Atom = rights.Atom
_NAME = re.compile(r"[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?\Z")  # with the prefix it is still a name
_SPACE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_RESOURCE = re.compile(r"[a-z][a-z0-9]*(\.[a-z0-9]([-a-z0-9.]*[a-z0-9])?)?(/[a-z]+)?\Z")
_IMAGE = re.compile(r"[a-z0-9]([-a-z0-9._:/]*[a-z0-9/])?\Z")
_LABEL = re.compile(r"[A-Za-z0-9]([-A-Za-z0-9_./]*[A-Za-z0-9])?\Z")
_LABELS = {"app.kubernetes.io/managed-by": "kube-noob", "app.kubernetes.io/component": "agent-box"}
OURS = "kube-noob.com/agent"
_VERBS = {"read": ("get", "list", "watch"), "change": ("get", "patch", "update"), "create": ("create",),
          "delete": ("delete",)}  # fmt: skip
#: What runs pods, by API group. The guard is asked about these.
_RUNS = {"": ("pods", "replicationcontrollers"), "apps": ("daemonsets", "deployments", "replicasets", "statefulsets"),
         "batch": ("cronjobs", "jobs")}  # fmt: skip
#: What no box gives, and why. A name alone is a resource of any group, a group with a dot before it everything in it.
_NEVER = {
    "secrets": "a Secret holds logins of others",
    "serviceaccounts": "a token can be made for an account",
    "pods/exec": "a command in a pod runs as the account of that pod",
    "pods/attach": "a terminal in a pod is that of its account",
    "pods/ephemeralcontainers": "a container put into a pod runs as the account of that pod",
    "pods/portforward": "it goes around every network policy",
    "pods/proxy": "it goes around every network policy",
    "services/proxy": "it goes around every network policy",
    "nodes": "what is done to a node is done to all pods on it",
    "nodes/proxy": "it reaches a kubelet, which runs commands in every pod of its node",
    "namespaces": "its labels say what Pod Security asks for there",
    "networkpolicies": "a network policy is part of the box",
    "persistentvolumes": "a volume can be a directory of a node",
    ".rbac.authorization.k8s.io": "it gives rights",
    ".admissionregistration.k8s.io": "it takes guards away",
    ".certificates.k8s.io": "a signed request is a login",
    ".apiregistration.k8s.io": "it answers for the API server",
    ".apiextensions.k8s.io": "it changes what the API server knows",
    ".flowcontrol.apiserver.k8s.io": "it is part of the box",
    ".authentication.k8s.io": "it is about logins",
}  # fmt: skip
_KEYS = {"name", "namespace", "runs", "image", "images", "may", "reaches", "hours", "runtimeClass", "pods", "cpu",
         "memory"}  # fmt: skip
MOST_HOURS = 24
#: In a container: what stays as it was when an agent changes a workload
_STAYS = ("command", "args", "env", "envFrom", "volumeMounts", "volumeDevices", "lifecycle", "securityContext",
          "workingDir", "restartPolicy")  # fmt: skip
#: In a pod
_KEPT = ("serviceAccountName", "automountServiceAccountToken", "volumes", "securityContext", "hostNetwork", "hostPID",
         "hostIPC", "hostUsers", "shareProcessNamespace", "runtimeClassName", "hostAliases", "dnsConfig", "dnsPolicy",
         "nodeName", "nodeSelector", "affinity", "tolerations", "imagePullSecrets", "resourceClaims",
         "priorityClassName", "schedulerName")  # fmt: skip
_PROBES = ("livenessProbe", "readinessProbe", "startupProbe")


@dataclass
class Box:
    name: str
    space: str
    inside: bool = False
    image: str = ""
    images: list[str] = field(default_factory=list)
    #: (namespace, what, resource, group), such as ("shop", "read", "pods/log", "")
    may: list[tuple[str, str, str, str]] = field(default_factory=list)
    reaches: list[Obj] = field(default_factory=list)
    hours: int = 8
    runtime: str = ""
    pods: int = 2
    cpu: str = "1"
    memory: str = "1Gi"

    @property
    def user(self) -> str:
        return f"system:serviceaccount:{self.space}:{self.name}"

    @property
    def title(self) -> str:
        return f"kube-noob-agent-{self.name}"

    @property
    def runs_pods(self) -> bool:
        """Whether it may change or make something that runs pods."""
        return any(w in ("change", "create") and r in _RUNS.get(g, ()) for _, w, r, g in self.may)

    def atoms(self) -> set[Atom]:
        return {Atom(ns, v, g, r) for ns, what, r, g in self.may for v in _VERBS[what]}


def _bad(what: str) -> ConfigError:
    return ConfigError(f"the agent's file: {what}")


def _text(o: Obj, key: str, like: re.Pattern[str], what: str, default: str | None = None) -> str:
    v = o.get(key, default)
    if not isinstance(v, str) or not like.match(v):
        raise _bad(f"{key} has to be {what}, and is {sanitize.one_line(str(v))[:80]!r}")
    return v


def _number(o: Obj, key: str, default: int, most: int) -> int:
    v = o.get(key, default)
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= most:
        raise _bad(f"{key} is a number from 1 to {most}")
    return v


def _never(resource: str, group: str) -> str:
    """Why no box gives this, or nothing."""
    whole = resource.partition("/")[0]
    above = whole if whole in ("secrets", "serviceaccounts") else resource
    return _NEVER.get(resource) or _NEVER.get(above) or (_NEVER.get(f".{group}", "") if group else "")


def read(given: Any) -> Box:
    """The file, or a ConfigError that says what in it cannot be."""
    if not isinstance(given, dict):
        raise _bad("it is a mapping with name, namespace and may")
    if odd := sorted(str(k) for k in set(given) - _KEYS):
        raise _bad(f"it does not know {', '.join(sanitize.one_line(k)[:40] for k in odd[:5])}; it knows "
                   f"{', '.join(sorted(_KEYS))}")  # fmt: skip
    box = Box(
        _text(given, "name", _NAME, "a name of at most 53 small letters, digits and '-'"),
        _text(given, "namespace", _SPACE, "the namespace where its account lives"),
    )
    if box.space in ("default", "kube-system", "kube-public", "kube-node-lease"):
        raise _bad(f"namespace: give the agent a namespace of its own, not {box.space}")
    runs = given.get("runs", "outside")
    if runs not in ("inside", "outside"):
        raise _bad("runs is 'inside' for a pod of the cluster, or 'outside'")
    box.inside = runs == "inside"
    if box.inside:
        box.image = _text(given, "image", re.compile(r"[a-z0-9][-a-z0-9._:/]*@sha256:[0-9a-f]{64}\Z"),
                          "an image with its digest (name@sha256:...)")  # fmt: skip
    for only in ("image", "reaches", "runtimeClass", "pods", "cpu", "memory"):
        if not box.inside and only in given:
            raise _bad(f"{only} is for an agent that runs inside the cluster; this one runs outside, where Kubernetes "
                       "closes nothing around it")  # fmt: skip
    box.hours = _number(given, "hours", 8, MOST_HOURS)
    box.pods = _number(given, "pods", 2, 50)
    if "runtimeClass" in given:
        box.runtime = _text(given, "runtimeClass", _SPACE, "the name of a RuntimeClass")
    size = re.compile(r"[1-9][0-9]{0,5}(m|Mi|Gi)?\Z")
    box.cpu, box.memory = (_text(given, k, size, "a quantity", d) for k, d in (("cpu", "1"), ("memory", "1Gi")))
    images = given.get("images", [])
    if not isinstance(images, list) or len(images) > 50:
        raise _bad("images is a list of at most 50 repositories")
    for i in images:
        if not isinstance(i, str) or not _IMAGE.match(i) or "/" not in i.rstrip("/"):
            raise _bad(f"images: {sanitize.one_line(str(i))[:80]!r} is not a repository with its registry, such as "
                       "registry.example.com/shop/ or registry.example.com/shop/web")  # fmt: skip
        if ":" in i.rpartition("/")[2]:
            raise _bad(f"images: {i[:80]!r} has a tag; give the repository without one")
    box.images = sorted(set(images))
    box.may = sorted(set(_may(given.get("may"), box)))
    if box.runs_pods and not box.images:
        raise _bad("it may change or make something that runs pods, so 'images' has to say from which repositories")
    box.reaches = list(_reaches(given.get("reaches", [])))
    return box


def _may(given: Any, box: Box) -> Iterator[tuple[str, str, str, str]]:
    if not isinstance(given, list) or not given or len(given) > 100:
        raise _bad("may is a list such as [{in: shop, read: [pods, pods/log]}, {in: shop, change: [deployments.apps]}]")
    for row in given:
        if not isinstance(row, dict) or set(row) - {"in", *_VERBS} or len(row) < 2:
            raise _bad(f"each line of may has 'in' and one or more of {', '.join(_VERBS)}")
        ns = _text(row, "in", _SPACE, "one namespace")
        for what in _VERBS:
            held = row.get(what, [])
            if not isinstance(held, list):
                raise _bad(f"{what} is a list of resources")
            for r in held:
                if not isinstance(r, str) or not _RESOURCE.match(r):
                    raise _bad(f"{what}: {sanitize.one_line(str(r))[:80]!r} is not a resource such as pods, pods/log "
                               "or deployments.apps. There is no '*' here")  # fmt: skip
                whole, _, part = r.partition("/")
                plain, _, group = whole.partition(".")
                resource = f"{plain}/{part}" if part else plain
                if why := _never(resource, group):
                    raise _bad(f"{what} {r}: no box gives this, as {why}")
                if not group and any(plain in names for g, names in _RUNS.items() if g):
                    raise _bad(f"{what} {r}: say the API group too, as in {plain}."
                               f"{next(g for g, names in _RUNS.items() if plain in names)}")  # fmt: skip
                if what != "read" and ns == box.space:
                    raise _bad(f"{what} {r} in {ns}: that is where its box is, and it could open it")
                yield ns, what, resource, group
                if what == "change" and group == "apps" and resource in ("deployments", "replicasets", "statefulsets"):
                    yield ns, what, f"{resource}/scale", group  # `kubectl scale` asks for this one


def _reaches(given: Any) -> Iterator[Obj]:
    if not isinstance(given, list) or len(given) > 100:
        raise _bad("reaches is a list such as [{cidr: 10.0.0.5/32, port: 443}, {namespace: shop, port: 8080}]")
    for row in given:
        if not isinstance(row, dict) or set(row) - {"cidr", "namespace", "pods", "port"} or (
            ("cidr" in row) == ("namespace" in row)
        ):  # fmt: skip
            raise _bad("each line of reaches has a port, and either a cidr or a namespace (with pods: {label: value})")
        ports = [{"protocol": "TCP", "port": _number(row, "port", 0, 65535)}]
        if "cidr" in row:
            try:
                net = ipaddress.ip_network(str(row["cidr"]))
            except ValueError as exc:
                raise _bad(f"reaches: {sanitize.one_line(str(row['cidr']))[:60]!r} is not a network") from exc
            if net.prefixlen == 0:
                raise _bad(f"reaches: {net} is everywhere. Name the networks it needs")
            meta = ipaddress.ip_network("169.254.0.0/16" if net.version == 4 else "fe80::/10")
            if net.overlaps(meta):
                raise _bad(f"reaches: {net} holds the cloud's metadata address, which gives out the node's login")
            yield {"to": [{"ipBlock": {"cidr": str(net)}}], "ports": ports}
            continue
        ns = _text(row, "namespace", _SPACE, "one namespace")
        pods = row.get("pods")
        if pods is not None and (not isinstance(pods, dict) or not pods or not all(
            isinstance(k, str) and isinstance(v, str) and _LABEL.match(k) and _LABEL.match(v) for k, v in pods.items()
        )):  # fmt: skip
            raise _bad("pods is a mapping of labels, such as {app: web}")
        peer: Obj = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns}}}
        if pods:
            peer["podSelector"] = {"matchLabels": dict(pods)}
        yield {"to": [peer], "ports": ports}


# -- the objects -------------------------------------------------------------------------------------------------


def _meta(box: Box, name: str, space: str = "") -> Obj:
    return {"name": name, **({"namespace": space} if space else {}), "labels": {**_LABELS, OURS: box.name}}


def _role(box: Box, ns: str) -> Obj:
    rules: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    verbs: dict[tuple[str, str], set[str]] = {}
    for space, what, resource, group in box.may:
        if space == ns:
            verbs.setdefault((group, resource), set()).update(_VERBS[what])
    for (group, resource), held in verbs.items():
        rules.setdefault((group, tuple(sorted(held))), set()).add(resource)
    return {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": _meta(box, box.title, ns),
            "rules": [{"apiGroups": [g], "resources": sorted(r), "verbs": list(v)}
                      for (g, v), r in sorted(rules.items())]}  # fmt: skip


def _same(a: str, b: str, key: str) -> str:
    return f"(has({a}.{key}) ? has({b}.{key}) && {a}.{key} == {b}.{key} : !has({b}.{key}))"


def guard(box: Box) -> list[Obj]:
    """What RBAC has no word for: which parts of a workload this account may change."""
    at = ("{0}.kind == 'Pod' ? {0}.spec : {0}.kind == 'CronJob' ? {0}.spec.jobTemplate.spec.template.spec : "
          "{0}.spec.template.spec")  # fmt: skip
    about = ("{0}.kind == 'Pod' ? {0}.metadata : {0}.kind == 'CronJob' ? {0}.spec.jobTemplate.spec.template.metadata : "
             "{0}.spec.template.metadata")  # fmt: skip
    every = "({0}.containers + (has({0}.initContainers) ? {0}.initContainers : []))"
    marks = "(has({0}.labels) ? {0}.labels : {{}})"
    allowed = " || ".join(
        f"c.image.startsWith({lit(i)})" if i.endswith("/")
        else f"c.image == {lit(i)} || c.image.startsWith({lit(i + ':')}) || c.image.startsWith({lit(i + '@')})"
        for i in box.images
    )  # fmt: skip
    probes = " && ".join(
        f"({_same('c', 'o', p)} || has(c.{p}) && !has(c.{p}.exec) && !(has(c.{p}.httpGet) && has(c.{p}.httpGet.host)))"
        for p in _PROBES
    )  # fmt: skip
    strong = ("has(c.securityContext) && (has(c.securityContext.privileged) && c.securityContext.privileged || "
              "has(c.securityContext.capabilities) && has(c.securityContext.capabilities.add) && "
              "c.securityContext.capabilities.add.size() > 0)")  # fmt: skip
    host = " || ".join(f"has(variables.pod.{k}) && variables.pod.{k}" for k in ("hostNetwork", "hostPID", "hostIPC"))
    variables = [
        ("pod", at.format("object")),
        ("new", "oldObject == null"),
        ("old", f"oldObject == null ? object.spec : {at.format('oldObject')}"),
        ("idle", "!variables.new && variables.pod == variables.old"),
        ("all", every.format("variables.pod")),
        ("were", f"variables.new ? [] : {every.format('variables.old')}"),
        ("marks", marks.format(f"({about.format('object')})")),
        ("had", f"oldObject == null ? {{}} : {marks.format('(' + about.format('oldObject') + ')')}"),
        ("volumes", "has(variables.pod.volumes) ? variables.pod.volumes : []"),
        ("node", f"{host} || variables.volumes.exists(v, has(v.hostPath)) || variables.all.exists(c, {strong}) || "
                 "variables.all.exists(c, has(c.ports) && c.ports.exists(p, has(p.hostPort) && p.hostPort > 0))"),
    ]  # fmt: skip
    checks = [
        ("variables.idle || !variables.node",
         "this workload has a hold on its node (a host namespace, a hostPath, a host port or a privileged container); "
         "an agent may not change or make it"),
        ("variables.idle || variables.new || (" + " && ".join(
            _same("variables.pod", "variables.old", k) for k in _KEPT) + ")",
         "an agent may not change whom this workload runs as, its volumes, its security settings, its names or where "
         "it runs"),
        ("variables.new || variables.marks == variables.had",
         "an agent may not change the labels of the pods: network policies and services go by them"),
        ("variables.idle || variables.new || variables.all.size() == variables.were.size() && variables.all.all(c, "
         "variables.were.exists(o, o.name == c.name && " + " && ".join(
             _same("c", "o", k) for k in _STAYS) + f" && {probes}))",
         "an agent may change a container's image, resources and probes without a command; not its command, "
         "environment, mounts or security settings, and not the list of containers"),
        (f"variables.idle || variables.all.all(c, variables.were.exists(o, o.name == c.name && o.image == c.image) || "
         f"{allowed or 'false'})",
         f"an agent may use images of {', '.join(box.images) or 'no repository'} only"),
        ("!variables.new || (!has(variables.pod.serviceAccountName) || variables.pod.serviceAccountName in "
         "['', 'default']) && has(variables.pod.automountServiceAccountToken) && "
         "!variables.pod.automountServiceAccountToken",
         "what an agent makes runs as the default account, without its token: set automountServiceAccountToken: false"),
        ("!variables.new || variables.volumes.all(v, has(v.emptyDir) || has(v.configMap) || has(v.downwardAPI)) && "
         "variables.all.all(c, !(has(c.envFrom) && c.envFrom.exists(e, has(e.secretRef))) && !(has(c.env) && "
         "c.env.exists(e, has(e.valueFrom) && has(e.valueFrom.secretKeyRef))))",
         "what an agent makes may use emptyDir, configMap and downwardAPI, and no Secret or other volume"),
    ]  # fmt: skip
    policy = {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": _meta(box, box.title),
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [
                {"apiGroups": [g], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE"], "resources": list(r)}
                for g, r in _RUNS.items()]},
            "matchConditions": [{"name": "this-agent", "expression": f"request.userInfo.username == {lit(box.user)}"}],
            "variables": [{"name": n, "expression": e} for n, e in variables],
            "validations": [{"expression": e, "message": m, "reason": "Forbidden"} for e, m in checks],
        },
    }  # fmt: skip
    binding = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
               "metadata": _meta(box, box.title),
               "spec": {"policyName": box.title, "validationActions": ["Deny"]}}  # fmt: skip
    return [policy, binding]


def _lane(box: Box) -> list[Obj]:
    """A few requests at a time, and no more than that borrowed from others."""
    api = "flowcontrol.apiserver.k8s.io/v1"
    return [
        {"apiVersion": api, "kind": "PriorityLevelConfiguration", "metadata": _meta(box, box.title),
         "spec": {"type": "Limited", "limited": {
             "nominalConcurrencyShares": 2, "lendablePercent": 50, "borrowingLimitPercent": 0,
             "limitResponse": {"type": "Queue", "queuing": {"queues": 4, "handSize": 1, "queueLengthLimit": 25}}}}},
        {"apiVersion": api, "kind": "FlowSchema", "metadata": _meta(box, box.title),
         "spec": {"priorityLevelConfiguration": {"name": box.title}, "matchingPrecedence": 850,
                  "distinguisherMethod": {"type": "ByUser"},
                  "rules": [{"subjects": [{"kind": "ServiceAccount",
                                           "serviceAccount": {"name": box.name, "namespace": box.space}}],
                             "resourceRules": [{"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                                                "clusterScope": True, "namespaces": ["*"]}],
                             "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}]}]}},
    ]  # fmt: skip


def _pod(box: Box) -> Obj:
    token = {"name": "api", "projected": {"defaultMode": 288, "sources": [
        {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}},
        {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
        {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"fieldPath": "metadata.namespace"}}]}},
    ]}}  # fmt: skip
    size = {"cpu": box.cpu, "memory": box.memory, "ephemeral-storage": "2Gi"}
    return {
        "serviceAccountName": box.name, "automountServiceAccountToken": False, "enableServiceLinks": False,
        **({"runtimeClassName": box.runtime} if box.runtime else {}),
        "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "fsGroup": 65532,
                            "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "agent", "image": box.image, "resources": {"requests": size, "limits": size},
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
            "volumeMounts": [{"name": "work", "mountPath": "/work"}, {"name": "tmp", "mountPath": "/tmp"},  # noqa: S108
                             {"name": "api", "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
                              "readOnly": True}]}],
        "volumes": [{"name": "work", "emptyDir": {"sizeLimit": "1Gi"}},
                    {"name": "tmp", "emptyDir": {"sizeLimit": "256Mi"}}, token],
    }  # fmt: skip


def documents(box: Box) -> list[Obj]:
    """Everything of the box, in the order in which it can be applied. The pod comes last, when all guards stand."""
    who = [{"kind": "ServiceAccount", "name": box.name, "namespace": box.space}]
    strict = {f"pod-security.kubernetes.io/{m}": "restricted" for m in ("enforce", "audit", "warn")}
    space = _meta(box, box.space)
    space["labels"] = {**space["labels"], **strict}
    out: list[Obj] = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": space},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": _meta(box, box.name, box.space),
         "automountServiceAccountToken": False},
    ]  # fmt: skip
    # Nobody else's pods belong there, so it is closed for an agent outside as well.
    # OpenShift's DNS is in a namespace of its own, and its pods answer on another port.
    dns = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                   "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}},
                  {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "openshift-dns"}}}],
           "ports": [{"protocol": p, "port": n} for n in (53, 5353) for p in ("UDP", "TCP")]}  # fmt: skip
    names = any("namespaceSelector" in peer for r in box.reaches for peer in r["to"])
    out.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                "metadata": _meta(box, box.title, box.space),
                "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"], "ingress": [],
                         "egress": [*([dns] if names else []), *box.reaches]}})  # fmt: skip
    out.append({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": _meta(box, box.title, box.space),
                "spec": {"hard": {"pods": str(box.pods if box.inside else 0), "services.loadbalancers": "0",
                                  "services.nodeports": "0", "persistentvolumeclaims": "0"}}})  # fmt: skip
    out += guard(box) if box.runs_pods else []
    out += _lane(box)
    for ns in sorted({m[0] for m in box.may}):
        out += [_role(box, ns), {
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": _meta(box, box.title, ns),
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": box.title},
            "subjects": who}]  # fmt: skip
    if box.inside:
        labels = {"app.kubernetes.io/name": box.name, OURS: box.name}
        out.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": _meta(box, box.name, box.space),
                    "spec": {"replicas": 1, "selector": {"matchLabels": labels},
                             "template": {"metadata": {"labels": labels}, "spec": _pod(box)}}})  # fmt: skip
    return out


def told(box: Box) -> list[str]:
    """What a person should know before applying it."""
    out = [f"{box.user} may, and nothing else:"]
    for ns in sorted({m[0] for m in box.may}):
        for what in _VERBS:
            held = [f"{r}.{g}" if g else r for s, w, r, g in box.may if s == ns and w == what and "/scale" not in r]
            if held:
                out.append(f"  {what} {', '.join(held)} in {ns}")
    if box.runs_pods:
        out.append("  of a workload: its image (from " + ", ".join(box.images) + "), number of pods, resources, and "
                   "probes without a command")  # fmt: skip
    if any(r == "pods/log" or (w == "read" and r in ("events", "configmaps")) for _, w, r, _ in box.may):
        out.append("It reads text that others write (logs, events, settings). Orders can stand in it: `kube-noob hook "
                   "install` holds a change whose values come from there.")  # fmt: skip
    own = sorted({f"{r}.{g}" for _, w, r, g in box.may if w != "read" and "." in g})
    if own := [o for o in own if not o.endswith((".k8s.io",))]:
        out.append(f"Not judged: a controller acts on {', '.join(own)} with rights of its own.")
    return out


def steps(box: Box, path: str) -> list[str]:
    out = [f"kubectl apply --dry-run=server -f {path}", f"kubectl apply -f {path}"]
    if not box.inside:
        out.append(f"kubectl create token {box.name} -n {box.space} --duration={box.hours}h")
    return out


# -- does it hold ------------------------------------------------------------------------------------------------


def _key(o: Obj) -> tuple[str, str, str, str]:
    meta = o.get("metadata") if isinstance(o.get("metadata"), dict) else {}
    group = str(o.get("apiVersion") or "").rpartition("/")[0]
    return group, str(o.get("kind")), str(meta.get("namespace") or ""), str(meta.get("name") or "")  # type: ignore[union-attr]


def _differs(want: Any, have: Any, at: str = "") -> Iterator[str]:
    """Where the cluster has less or something else than the box. What it has besides is no difference here."""
    if isinstance(want, dict):
        if not isinstance(have, dict):
            yield at or "all of it"
            return
        for k, v in want.items():
            if k not in have and v in ([], {}, False, None):
                continue  # the API server leaves out what is empty
            yield from _differs(v, have.get(k), f"{at}.{k}" if at else str(k))
    elif isinstance(want, list):
        if not isinstance(have, list) or len(want) != len(have):
            yield at
            return
        for i, (w, h) in enumerate(zip(want, have, strict=True)):
            yield from _differs(w, h, f"{at}[{i}]")
    elif want != have and str(want) != str(have):
        yield at


def _usual(a: Atom) -> bool:
    """What everybody who signs in may: ask the API server about itself and about their own rights."""
    if a.url:
        return a.verb in ("get", "head") and a.url != "*" and not a.url.startswith("/logs")
    return a.verb == "create" and a.group in ("authorization.k8s.io", "authentication.k8s.io") and (
        a.resource.startswith("selfsubject"))  # fmt: skip


def _said(a: Atom) -> str:
    what = a.url or (f"{a.resource}.{a.group}" if a.group else a.resource) + (f" {a.name}" if a.name else "")
    return f"{a.verb} {what}" + (f" in {a.space}" if a.space else " everywhere" if not a.url else "")


def _finding(key: str, level: str, what: str, fix: str) -> Obj:
    return {"key": key, "level": level, "what": what, "fix": fix}


def check(box: Box, objects: Sequence[Obj], accept: Iterable[str] = ()) -> Obj:
    """Whether the cluster in the export has the box, and whether anything leads around it."""
    accept = set(accept)
    live = {_key(o): o for o in objects}
    kinds = {k[:2] for k in live}
    found: list[Obj] = []
    unknown: list[Obj] = []
    rbac = "rbac.authorization.k8s.io"

    def missing(group: str, kind: str, why: str) -> bool:
        if (group, kind) in kinds:
            return False
        name = f"{kind.lower()}s" + (f".{group}" if group else "")
        unknown.append({"key": f"no-{kind}", "what": f"no {kind} is in the files, so {why}: export {name}"})
        return True

    for o in documents(box):
        key = _key(o)
        where = f"{key[1]}/{key[3]}" + (f" in {key[2]}" if key[2] else "")
        if key not in live:
            if key[:2] in kinds:
                found.append(_finding(f"gone={key[1]}", "high", f"{where} of the box is not there", "Apply it again"))
            else:
                missing(key[0], key[1], "whether that part of the box is there is not known")
            continue
        body = {k: v for k, v in o.items() if k not in ("apiVersion", "kind", "metadata")}
        odd = list(_differs(body, live[key]))
        if key[1] == "Namespace":
            marks = (live[key].get("metadata") or {}).get("labels") or {}
            odd += list(_differs(o["metadata"]["labels"], marks, "labels"))
        if odd:
            found.append(_finding(f"changed={key[1]}", "high", f"{where} is not as in the box: {', '.join(odd[:4])}"
                                  + (f" and {len(odd) - 4} more" if len(odd) > 4 else ""), "Apply the box again, or "
                                  "change the agent's file if this is meant"))  # fmt: skip

    account = rights.Account("ServiceAccount", box.name, box.space)
    grants = [o for o in objects if _key(o)[0] == rbac]
    side = rights._Side(
        {(_key(o)[2], _key(o)[3]): o for o in grants if o["kind"] == "Role"},
        {_key(o)[3]: o for o in grants if o["kind"] == "ClusterRole"},
        {(o["kind"], _key(o)[2], _key(o)[3]): o for o in grants if o["kind"] in ("RoleBinding", "ClusterRoleBinding")},
    )  # fmt: skip
    for kind, why in (("RoleBinding", "what else it may do in a namespace is not known"),
                      ("ClusterRoleBinding", "what else it may do everywhere is not known"),
                      ("ClusterRole", "what a binding to one gives is not known")):  # fmt: skip
        missing(rbac, kind, why)
    try:
        held = side.held_by(account)
        wanted = [rights.Rule(a.space, frozenset([a.verb]), frozenset([a.group]), frozenset([a.resource]), frozenset(),
                              frozenset()) for a in box.atoms()]  # fmt: skip
        if sum(r.size for r in held) > 50_000:
            unknown.append({"key": "many-rights", "what": "its rights are too many to go through"})
            held = []
        more = sorted({a for r in held for a in r.atoms() if not _usual(a) and not any(w.covers(a) for w in wanted)},
                      key=_said)  # fmt: skip
        if more:
            high = bool(rights.power(more))
            found.append(_finding("more-rights", "high" if high else "medium", f"{box.user} may do more than the box "
                                  f"says: {', '.join(_said(a) for a in more[:5])}"
                                  + (f" and {len(more) - 5} more" if len(more) > 5 else ""),
                                  "Take the other bindings of this account away, those of its groups "
                                  f"(system:serviceaccounts, system:serviceaccounts:{box.space}, system:authenticated) "
                                  "among them"))  # fmt: skip
        for kind, name in sorted(side.absent):
            unknown.append({"key": f"no-role={name}", "what": f"{kind} {name} is bound and not in the files"})
        _through(box, objects, side, found)
    except rights._Malformed:
        unknown.append({"key": "odd-rbac", "what": "a role or a binding has a shape the API server would not take"})

    _shared(box, objects, found)
    _opened(box, objects, found, unknown)
    if not box.inside:
        unknown.append({"key": "outside", "what": "the agent runs outside the cluster: what it reaches there and who "
                        "holds its token is not in these files. `kube-noob posture tokens` says from where the token "
                        "was used"})  # fmt: skip
    for x in (*found, *unknown):
        x["accepted"] = x["key"] in accept
    left = [f for f in found if not f["accepted"]]
    open_ = [u for u in unknown if not u["accepted"] and u["key"] != "outside"]
    verdict = "open" if left else "not-determined" if open_ else "holds"
    return {"command": "agent-box", "agent": box.user, "verdict": verdict, "findings": found, "notDetermined": unknown}


def _templates(objects: Sequence[Obj]) -> Iterator[tuple[Obj, Obj]]:
    """Each workload that a person made, with the spec of its pods."""
    for o in objects:
        group, kind, _, _ = _key(o)
        meta = o.get("metadata")
        if not isinstance(meta, dict) or meta.get("ownerReferences"):
            continue
        spec: Any = o.get("spec")
        path = ((), ("jobTemplate", "spec", "template", "spec"), ("template", "spec"))[
            0 if kind == "Pod" else 1 if kind == "CronJob" else 2]  # fmt: skip
        if f"{kind.lower()}s" not in _RUNS.get(group, ()):
            continue
        for step in path:
            spec = spec.get(step) if isinstance(spec, dict) else None
        if isinstance(spec, dict):
            yield o, spec


def _through(box: Box, objects: Sequence[Obj], side: rights._Side, found: list[Obj]) -> None:
    """A new image in a workload runs as its account. Where that one can do much, so can the agent."""
    for o, spec in _templates(objects):
        group, kind, ns, name = _key(o)
        if (ns, "change", f"{kind.lower()}s", group) not in box.may:
            continue
        other = rights.account_of(spec, ns)
        gives = rights.power({a for r in side.held_by(other) if r.size <= 20_000 for a in r.atoms()})
        if gives:
            does = ", ".join(w + (f" in {s}" if s else " everywhere") for w, s in gives[:3])
            found.append(_finding(f"through={ns}/{kind}/{name}", "high", f"with a new image in {kind} {ns}/{name} it "
                                  f"acts as {other.space}/{other.name}, which may {does}",
                                  "Let the agent not change this namespace, or give that workload a smaller account "
                                  "(`kube-noob posture rights`)"))  # fmt: skip


def _shared(box: Box, objects: Sequence[Obj], found: list[Obj]) -> None:
    for o, spec in _templates(objects):
        _, kind, ns, name = _key(o)
        if ns == box.space and rights.account_of(spec, ns).name == box.name and not (
            box.inside and (kind, name) == ("Deployment", box.name)):  # fmt: skip
            found.append(_finding(f"shared={kind}/{name}", "high", f"{kind} {ns}/{name} uses the account of the agent: "
                                  "the audit log cannot tell them apart", "Give it an account of its own"))  # fmt: skip
    for o in objects:
        meta = o.get("metadata")
        notes = meta.get("annotations") if isinstance(meta, dict) else None
        if _key(o)[1] == "Secret" and o.get("type") == "kubernetes.io/service-account-token" and (
            _key(o)[2] == box.space and isinstance(notes, dict)
            and notes.get("kubernetes.io/service-account.name") == box.name
        ):  # fmt: skip
            found.append(_finding(f"old-token={_key(o)[3]}", "high", f"Secret {box.space}/{_key(o)[3]} is a token of "
                                  "the agent that never ends", "Delete the Secret"))  # fmt: skip


def _opened(box: Box, objects: Sequence[Obj], found: list[Obj], unknown: list[Obj]) -> None:
    """Network policies add up: a second one that fits the pod opens what the box closed."""
    labels = {"app.kubernetes.io/name": box.name, OURS: box.name}
    for o in objects:
        group, kind, ns, name = _key(o)
        if (group, kind, ns) != ("networking.k8s.io", "NetworkPolicy", box.space) or name == box.title:
            continue
        spec = o.get("spec") if isinstance(o.get("spec"), dict) else {}
        if not isinstance(spec, dict) or not (spec.get("egress") or spec.get("ingress")):
            continue
        hit = impact.selects(spec.get("podSelector") or {}, labels)
        if hit is None:
            unknown.append({"key": f"odd-policy={name}", "what": f"whom NetworkPolicy {ns}/{name} selects is unclear"})
        elif hit and box.inside:
            found.append(_finding(f"opened={name}", "high", f"NetworkPolicy {ns}/{name} opens more for the agent's pod "
                                  "than the box does: network policies add up", "Take it away, or put what is needed "
                                  "into the agent's file"))  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"holds": 0, "open": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    out = [f"kube-noob agent-box: {r['verdict']}", f"  the box of {r['agent']}"]
    for f in r["findings"]:
        out.append(f"{'accepted' if f['accepted'] else str(f['level']).upper()} {f['what']}")
        if not f["accepted"]:
            out += [f"  fix: {f['fix']}", f"  meant to be so? --accept {f['key']}"]
    if r["notDetermined"]:
        out.append("not determined:")
        for u in r["notDetermined"]:
            out.append(f"  - {u['what']}" + (" (accepted)" if u["accepted"] else ""))
    if r["verdict"] == "holds":
        out.append("every part of the box is there as written, and nothing in the files leads around it")
    return "\n".join(("  " if x.startswith(" ") else "") + sanitize.one_line(x.strip()) for x in out)


def example() -> str:
    """A file to begin with."""
    return _EXAMPLE


_EXAMPLE = """\
name: fixer
namespace: agent-fixer
runs: outside
may:
- in: shop
  read: [pods, pods/log, events, deployments.apps]
- in: shop
  change: [deployments.apps]
images: [registry.example.com/shop/]
hours: 8
"""


__all__ = ["Box", "check", "documents", "example", "exit_code", "guard", "read", "steps", "text", "told"]
