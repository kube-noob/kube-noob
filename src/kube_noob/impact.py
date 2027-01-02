"""``kube-noob plan``: what a kubectl, oc or helm command would stop, cut off and destroy, before it runs (G607).

``kubectl diff`` and a server-side dry run say which object changes. This says what the change does to what is
running: the pods that stop, the Services left with no ready endpoint, the routes that then go nowhere, the volumes
whose data is deleted, the disruption budgets that would block a drain, and the pods it evicts that no other node takes.

The command is read as text and never run. The objects come from a live cluster through the read-only backend (the
cluster the command itself names, never another), or from files the user exported. Secrets are never read.

The verdict is `verify`'s, with its meaning:

- ``deny``: something it read stops, is cut off, is destroyed or blocks. More evidence cannot undo that.
- ``not-determined``: nothing was seen to break, and something it needed was not read, or the command is one it does
  not model. A failed read is never an absence.
- ``allow``: everything it needed was read, and nothing that is running loses its last pod, endpoint or volume.
"""

from __future__ import annotations

import functools
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from kube_noob import podsecurity, quota
from kube_noob.debug import shell
from kube_noob.debug.steps import kube_root
from kube_noob.errors import KubeNoobError

Obj = dict[str, Any]

#: Text lists show this many names; JSON has all of them.
MAX_NAMES = 8
_REDACTED = "<redacted"

#: Every spelling kubectl accepts for the kinds this models: resource, singular and short names, and their group.
_KINDS: dict[str, tuple[str, str, str]] = {
    spelling: (plural, kind, group)
    for spellings, plural, kind, group in (
        ("pod pods po", "pods", "Pod", ""),
        ("deployment deployments deploy", "deployments", "Deployment", "apps"),
        ("statefulset statefulsets sts", "statefulsets", "StatefulSet", "apps"),
        ("daemonset daemonsets ds", "daemonsets", "DaemonSet", "apps"),
        ("replicaset replicasets rs", "replicasets", "ReplicaSet", "apps"),
        ("job jobs", "jobs", "Job", "batch"),
        ("cronjob cronjobs cj", "cronjobs", "CronJob", "batch"),
        ("service services svc", "services", "Service", ""),
        ("ingress ingresses ing", "ingresses", "Ingress", "networking.k8s.io"),
        ("persistentvolumeclaim persistentvolumeclaims pvc", "persistentvolumeclaims", "PersistentVolumeClaim", ""),
        ("namespace namespaces ns", "namespaces", "Namespace", ""),
        ("resourcequota resourcequotas quota", "resourcequotas", "ResourceQuota", ""),
        ("networkpolicy networkpolicies netpol", "networkpolicies", "NetworkPolicy", "networking.k8s.io"),
        ("serviceaccount serviceaccounts sa", "serviceaccounts", "ServiceAccount", ""),
        ("role roles", "roles", "Role", "rbac.authorization.k8s.io"),
        ("rolebinding rolebindings", "rolebindings", "RoleBinding", "rbac.authorization.k8s.io"),
        ("clusterrole clusterroles", "clusterroles", "ClusterRole", "rbac.authorization.k8s.io"),
        (
            "clusterrolebinding clusterrolebindings",
            "clusterrolebindings",
            "ClusterRoleBinding",
            "rbac.authorization.k8s.io",
        ),
        *(
            (f"{kind.lower()} {kind.lower()}s", f"{kind.lower()}s", kind, "admissionregistration.k8s.io")
            for kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration")
        ),
    )
    for spelling in spellings.split()
}

_KIND_OF = {plural: kind for plural, kind, _ in _KINDS.values()} | {
    "persistentvolumes": "PersistentVolume", "poddisruptionbudgets": "PodDisruptionBudget",
    "horizontalpodautoscalers": "HorizontalPodAutoscaler", "routes": "Route", "httproutes": "HTTPRoute",
    "priorityclasses": "PriorityClass", "configmaps": "ConfigMap", "storageclasses": "StorageClass",
    "nodes": "Node", "limitranges": "LimitRange", "adminnetworkpolicies": "AdminNetworkPolicy",
    "baselineadminnetworkpolicies": "BaselineAdminNetworkPolicy", "clusternetworkpolicies": "ClusterNetworkPolicy",
    "ciliumclusterwidenetworkpolicies": "CiliumClusterwideNetworkPolicy",
    "globalnetworkpolicies": "GlobalNetworkPolicy",
}  # fmt: skip
#: Kinds of these that are in no namespace.
_HOOKS = {"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"}
_CLUSTER_WIDE = {"Namespace", "ClusterRole", "ClusterRoleBinding", *_HOOKS}
_WORKLOADS = ("deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs")
#: What a namespace holds that this reads. Everything else in it is deleted too, and is named as not read.
_IN_NAMESPACE = (*_WORKLOADS, "pods", "services", "ingresses", "persistentvolumeclaims")


class PlanError(KubeNoobError):
    """The input itself cannot be used: a usage error, never a verdict."""


# -- the objects --------------------------------------------------------------------------------------------------


_NOT_HERE = "this cluster does not serve them, or the API server that does is down"


class World(Protocol):
    """Where objects come from. ``items`` is None when they could not be read, and the reason is in ``unread``."""

    source: str
    unread: dict[str, str]

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None: ...


class LiveWorld:
    """The cluster, through the read-only backend. Each list is read once."""

    def __init__(self, backend: Any) -> None:
        self.backend = backend
        self.source = f"the live cluster (read-only, through {backend.name})"
        self.unread: dict[str, str] = {}
        self._cache: dict[tuple[str, str | None], list[Obj] | None] = {}

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        from kube_noob.debug.cluster import classify_read_failure, list_items, read, says_not_served

        key = (resource, namespace)
        if key in self._cache:
            return self._cache[key]
        found: list[Obj] | None
        try:
            found = list_items(read(self.backend, resource, namespace=namespace), resource, namespace)
        except (KubeNoobError, ValueError) as exc:
            if classify_read_failure(resource, exc) == "not-served":
                found = []  # this cluster has no such API, so it holds none of them
            else:
                found = None
                where = f"{resource} in {namespace}" if namespace else resource
                # An aggregated API (OpenShift's Routes) that is down answers in the same words as one that is not
                # there, so it stays not read; the words are kept apart so plain Kubernetes is not a page of errors.
                self.unread[where] = _NOT_HERE if says_not_served(resource, exc) else " ".join(str(exc).split())[:200]
        self._cache[key] = found
        return found

    def one(self, resource: str, kind: str, name: str) -> list[Obj] | None:
        """One object of the cluster by its name, for an account that may not list them. It is kept as the others."""
        from kube_noob.debug.cluster import read_object

        key = (resource, name)
        if key not in self._cache:
            try:
                self._cache[key] = [read_object(self.backend, resource, kind, name)]
            except (KubeNoobError, ValueError):
                self._cache[key] = None
        return self._cache[key]


class FileWorld:
    """Objects exported to files. A file cannot say that a kind it holds none of does not exist, nor that a namespace
    it holds none of that kind in has none, so both are not read; what is there is taken as the whole of it, which the
    output says. ``complete`` is the user's word that the export holds every object of the namespaces in it; a
    namespace it holds nothing of is still not read."""

    def __init__(self, text: str, complete: bool = False) -> None:
        from kube_noob.yamlio import load_documents

        self.complete = complete
        self.source = (
            "the files given (complete, on your word: what they do not hold is taken as not there)"
            if complete
            else "the files given (taken as the whole of each kind in each namespace they hold)"
        )
        self.unread: dict[str, str] = {}
        #: The Secrets of the files by namespace and name, with the names of their keys. No value of one is kept.
        self.secrets: dict[str, dict[str, frozenset[str]]] = {}
        self._by: dict[str, list[Obj]] = {}
        plurals = {kind: plural for plural, kind in _KIND_OF.items()}
        for doc in load_documents(text):
            data = doc.data
            if not isinstance(data, dict):
                continue
            plural = plurals.get(str(data.get("kind")))
            meta = data.get("metadata")
            if data.get("kind") == "Secret" and isinstance(meta, dict) and isinstance(meta.get("name"), str):
                held = [data.get(k) for k in ("data", "stringData")]
                keys = frozenset(str(k) for d in held if isinstance(d, dict) for k in d)
                self.secrets.setdefault(_ns(data), {})[meta["name"]] = keys
            if plural is None or not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
                continue
            self._by.setdefault(plural, []).append(data)
        if not self._by:
            raise PlanError(
                "the files hold no Kubernetes object this reads (export them with `kubectl get ... -o yaml`)"
            )

    def holds(self, resource: str) -> bool:
        """Whether there is one of these in the files, asked without noting it down as not read."""
        return bool(self._by.get(resource))

    def look(self, resource: str, namespace: str | None = None) -> list[Obj]:
        """The same without noting down that there is none, for a question that does not hang on it."""
        return [o for o in self._by.get(resource, []) if namespace is None or _ns(o) == namespace]

    def knows(self, namespace: str) -> bool:
        """Whether the files hold anything of a namespace."""
        return any(_ns(o) == namespace for held in self._by.values() for o in held)

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        found = self.look(resource, namespace)
        if not found:
            if self.complete and (namespace is None or self.knows(namespace)):
                return []
            where = f"{resource} in {namespace}" if namespace else resource
            self.unread[where] = "the files hold none, which does not mean the cluster has none"
            return None
        return found


def _meta(o: Obj) -> Obj:
    m = o.get("metadata")
    return m if isinstance(m, dict) else {}


def _name(o: Obj) -> str:
    return str(_meta(o).get("name") or "")


def _ns(o: Obj) -> str:
    return str(_meta(o).get("namespace") or "default")


def _sub(o: Any, *path: str) -> Any:
    for p in path:
        o = o.get(p) if isinstance(o, dict) else None
    return o


#: The fields read of each kind and the type each must have, `[]` for each item of a list. An object that breaks one
#: is not read: `null` or a string where a list belongs would otherwise count as nothing there.
_SHAPE: dict[str, dict[str, type | tuple[type, ...]]] = {
    "": {"metadata.name": str, "metadata.namespace": str, "metadata.labels": dict, "metadata.annotations": dict,
         "metadata.ownerReferences": list, "metadata.ownerReferences[]": dict,
         "metadata.ownerReferences[].kind": str, "metadata.ownerReferences[].name": str},
    "Pod": {"spec": dict, "status": dict,
            "spec.containers": list, "spec.containers[]": dict, "spec.containers[].ports": list,
            "spec.containers[].ports[]": dict, "spec.containers[].env": list, "spec.containers[].env[]": dict,
            "spec.initContainers": list, "spec.initContainers[]": dict, "spec.initContainers[].ports": list,
            "spec.initContainers[].ports[]": dict, "spec.hostNetwork": bool, "status.podIP": str,
            "status.containerStatuses": list, "status.containerStatuses[]": dict,
            "status.containerStatuses[].state": dict, "status.containerStatuses[].state.waiting": dict,
            "status.containerStatuses[].restartCount": int, "status.initContainerStatuses": list,
            "status.initContainerStatuses[]": dict, "status.initContainerStatuses[].state": dict,
            "status.initContainerStatuses[].state.waiting": dict, "status.initContainerStatuses[].restartCount": int,
            "status.phase": str, "status.conditions": list, "status.conditions[]": dict, "spec.nodeName": str,
            "spec.volumes": list, "spec.volumes[]": dict, "spec.volumes[].persistentVolumeClaim": dict},
    "Deployment": {"spec": dict, "spec.replicas": int, "spec.strategy": dict, "spec.strategy.type": str,
                   "spec.strategy.rollingUpdate": dict, "spec.paused": bool},
    "StatefulSet": {"spec": dict, "spec.ordinals": dict, "spec.ordinals.start": int,
                    "spec.replicas": int, "spec.updateStrategy": dict, "spec.updateStrategy.type": str,
                    "spec.updateStrategy.rollingUpdate": dict, "spec.updateStrategy.rollingUpdate.partition": int,
                    "spec.volumeClaimTemplates": list, "spec.volumeClaimTemplates[]": dict,
                    "spec.persistentVolumeClaimRetentionPolicy": dict},
    "DaemonSet": {"spec": dict, "spec.updateStrategy": dict, "spec.updateStrategy.type": str,
                  "spec.updateStrategy.rollingUpdate": dict},
    "ReplicaSet": {"spec": dict, "spec.replicas": int},
    "ResourceQuota": {"spec": dict, "spec.hard": dict, "spec.scopes": list, "spec.scopes[]": str,
                      "spec.scopeSelector": dict, "status": dict, "status.hard": dict, "status.used": dict},
    "NetworkPolicy": {"spec": dict, "spec.podSelector": dict, "spec.policyTypes": list, "spec.policyTypes[]": str,
                      **{f"spec.{way}": list for way in ("ingress", "egress")}},
    "LimitRange": {"spec": dict, "spec.limits": list, "spec.limits[]": dict},
    "CronJob": {"spec": dict, "spec.suspend": bool},
    "Job": {"spec": dict, "status": dict, "status.conditions": list},
    "Service": {"spec": dict, "spec.selector": dict, "spec.type": str, "spec.publishNotReadyAddresses": bool,
                "spec.ports": list, "spec.ports[]": dict},
    "PersistentVolumeClaim": {"spec": dict, "spec.volumeName": str},
    "PersistentVolume": {"spec": dict, "spec.persistentVolumeReclaimPolicy": str, "spec.capacity": dict},
    "Node": {"spec": dict, "spec.unschedulable": bool, "spec.taints": list, "spec.taints[]": dict, "status": dict,
             "status.allocatable": dict, "status.conditions": list, "status.conditions[]": dict},
    "HorizontalPodAutoscaler": {"spec": dict, "spec.scaleTargetRef": dict},
    "PodDisruptionBudget": {"spec": dict, "spec.selector": dict, "spec.selector.matchLabels": dict,
                            "spec.selector.matchExpressions": list, "spec.selector.matchExpressions[]": dict,
                            "spec.selector.matchExpressions[].values": list,
                            "spec.selector.matchExpressions[].values[]": str, "status": dict},
    "Ingress": {"spec": dict, "spec.defaultBackend": dict, "spec.defaultBackend.service": dict,
                "spec.defaultBackend.service.name": str, "spec.rules": list, "spec.rules[]": dict,
                "spec.rules[].host": str, "spec.rules[].http": dict, "spec.rules[].http.paths": list,
                "spec.rules[].http.paths[]": dict, "spec.rules[].http.paths[].backend": dict,
                "spec.rules[].http.paths[].backend.service": dict,
                "spec.rules[].http.paths[].backend.service.name": str},
    "Route": {"spec": dict, "spec.host": str, "spec.to": dict, "spec.to.name": str, "spec.alternateBackends": list,
              "spec.alternateBackends[]": dict, "spec.alternateBackends[].name": str},
    "HTTPRoute": {"spec": dict, "spec.hostnames": list, "spec.hostnames[]": str, "spec.rules": list,
                  "spec.rules[]": dict, "spec.rules[].backendRefs": list, "spec.rules[].backendRefs[]": dict,
                  "spec.rules[].backendRefs[].name": str, "spec.rules[].backendRefs[].namespace": str},
}  # fmt: skip
for _kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"):
    _SHAPE[_kind] |= {
        "spec.template": dict, "spec.template.metadata": dict, "spec.template.metadata.labels": dict,
        "spec.template.spec": dict, "spec.template.spec.containers": list, "spec.template.spec.containers[]": dict,
        "spec.template.spec.containers[].ports": list, "spec.template.spec.initContainers": list,
        "spec.template.spec.initContainers[]": dict, "spec.template.spec.initContainers[].ports": list,
    }  # fmt: skip
_SELECTORS = ("namespaceSelector", "objectSelector")
_WEBHOOK_SHAPE: dict[str, type | tuple[type, ...]] = {
    "webhooks": list, "webhooks[]": dict, "webhooks[].name": str, "webhooks[].failurePolicy": str,
    "webhooks[].matchPolicy": str, "webhooks[].matchConditions": list, "webhooks[].clientConfig": dict,
    "webhooks[].clientConfig.url": str, "webhooks[].clientConfig.service": dict,
    "webhooks[].clientConfig.service.port": int,
    "webhooks[].clientConfig.service.name": str, "webhooks[].clientConfig.service.namespace": str,
    "webhooks[].rules": list, "webhooks[].rules[]": dict, "webhooks[].rules[].scope": str,
    **{f"webhooks[].rules[].{k}": list for k in ("operations", "apiGroups", "apiVersions", "resources")},
    **{f"webhooks[].{s}": dict for s in _SELECTORS},
    **{f"webhooks[].{s}.matchLabels": dict for s in _SELECTORS},
    **{f"webhooks[].{s}.matchExpressions": list for s in _SELECTORS},
    **{f"webhooks[].{s}.matchExpressions[]": dict for s in _SELECTORS},
    **{f"webhooks[].{s}.matchExpressions[].values": list for s in _SELECTORS},
    **{f"webhooks[].{s}.matchExpressions[].values[]": str for s in _SELECTORS},
}  # fmt: skip
_SHAPE["ValidatingWebhookConfiguration"] = _SHAPE["MutatingWebhookConfiguration"] = _WEBHOOK_SHAPE


def _malformed(o: Obj, kind: str) -> str | None:
    """The first field of the object this cannot read, by the API's own types, or None. The API server refuses all of
    these, so it is a file that was edited or cut short. Only `spec` must be there; any other field may be absent."""

    def values(path: str) -> list[Any]:
        found: list[Any] = [o]
        for step in path.split("."):
            name, each = step.removesuffix("[]"), step.endswith("[]")
            found = [v[name] for v in found if isinstance(v, dict) and v.get(name) is not None]
            if each:
                found = [x for v in found if isinstance(v, list) for x in v]
        return found

    for path, wanted in {**_SHAPE[""], **_SHAPE.get(kind, {})}.items():
        found = values(path)
        if path == "spec" and not found:
            return path
        if any(not isinstance(v, wanted) or (wanted is int and isinstance(v, bool)) for v in found):
            return path
    return None


def _strings(v: Any) -> dict[str, str]:
    return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}


def _owners(o: Obj) -> list[Obj]:
    refs = _meta(o).get("ownerReferences")
    return [r for r in refs if isinstance(r, dict)] if isinstance(refs, list) else []


def _owned_by(o: Obj, kind: str, owner: Obj) -> bool:
    uid = _meta(owner).get("uid")
    for r in _owners(o):
        if r.get("kind") == kind and r.get("name") == _name(owner):
            return not (uid and r.get("uid")) or r.get("uid") == uid
    return False


def _controller(o: Obj) -> Obj | None:
    return next((r for r in _owners(o) if r.get("controller") is True), None)


def _active(pod: Obj) -> bool:
    """Running, or on its way to it: not finished, and not already being deleted."""
    return _sub(pod, "status", "phase") not in {"Succeeded", "Failed"} and not _meta(pod).get("deletionTimestamp")


def _from_template(workload: Obj) -> Obj:
    """The pod a workload would make, as far as admission selects on it."""
    labels = _sub(workload, "spec", "template", "metadata", "labels")
    return {"metadata": {"name": _name(workload), "namespace": _ns(workload), "labels": _strings(labels)}}


def template_of(workload: Obj) -> Any:
    """The template its pods are made from. A CronJob has it in the Job it makes."""
    path = ("jobTemplate", "spec", "template") if "jobTemplate" in (_sub(workload, "spec") or {}) else ("template",)
    return _sub(workload, "spec", *path)


def _ready(pod: Obj) -> bool | None:
    conditions = _sub(pod, "status", "conditions")
    if not isinstance(conditions, list):
        # The API server makes every pod Pending, and one that has not started is not ready. With no phase either it
        # is a manifest: not known to be ready, nor known not to be.
        return False if _sub(pod, "status", "phase") == "Pending" else None
    for c in conditions:
        if isinstance(c, dict) and c.get("type") == "Ready":
            return c.get("status") == "True"
    return False


def selects(selector: Any, labels: dict[str, str]) -> bool | None:
    """Whether a policy/v1 LabelSelector selects these labels; None when it holds something this does not read. An
    empty selector selects everything and a missing one selects nothing."""
    if selector is None:
        return False
    if not isinstance(selector, dict) or set(selector) - {"matchLabels", "matchExpressions"}:
        return None
    exact = selector.get("matchLabels") or {}
    rules = selector.get("matchExpressions") or []
    if not isinstance(exact, dict) or not isinstance(rules, list):
        return None
    if any(labels.get(str(k)) != str(v) for k, v in exact.items()):
        return False
    for r in rules:
        if not isinstance(r, dict):
            return None
        key, op, values = str(r.get("key")), r.get("operator"), r.get("values") or []
        if op == "In":
            ok = labels.get(key) in values
        elif op == "NotIn":
            ok = labels.get(key) not in values
        elif op == "Exists":
            ok = key in labels
        elif op == "DoesNotExist":
            ok = key not in labels
        else:
            return None
        if not ok:
            return False
    return True


# -- the command --------------------------------------------------------------------------------------------------


@dataclass
class _Args:
    """A kubectl command line, read against the flags this models for the verb."""

    verb: str
    positional: list[str] = field(default_factory=list)
    flags: dict[str, str] = field(default_factory=dict)  # the last value given wins, as pflag sets it
    files: list[str] = field(default_factory=list)  # every -f, in their order


#: Flags that change nothing about what is affected, and whether each takes a value.
_COMMON = {"--namespace": True, "--context": True, "--output": True, "--timeout": True, "--wait": False,
           "--v": True, "--request-timeout": True, "--field-manager": True}  # fmt: skip
_SHORT = {"n": "--namespace", "o": "--output", "v": "--v", "l": "--selector"}
_FLAGS: dict[str, dict[str, bool]] = {
    "scale": {"--replicas": True, "--current-replicas": True},
    "delete": {"--grace-period": True, "--force": False, "--now": False, "--cascade": False, "--all": False,
               "--selector": True, "--ignore-not-found": False},
    "restart": {"--selector": True},
    "drain": {"--ignore-daemonsets": False, "--delete-emptydir-data": False, "--delete-local-data": False,
              "--force": False, "--grace-period": True, "--disable-eviction": False},
    "patch": {"--patch": True, "--type": True},
    "apply": {"--filename": True, "--validate": False, "--overwrite": False, "--record": False},
    "set_image": {"--record": False},
    "create": {"--hard": True, "--scopes": True, "--save-config": False},
    "label": {"--overwrite": False, "--selector": True, "--all": False, "--labels": True},
    "uninstall": {"--keep-history": False, "--description": True, "--debug": False, "--no-hooks": False},
    # --force and --force-replace make the objects anew, and a post-renderer changes them: neither is modelled.
    "upgrade": {**dict.fromkeys(("--values", "--set", "--set-string", "--set-file", "--set-json", "--set-literal",
                                 "--version", "--repo", "--history-max", "--description", "--server-side"), True),
                **dict.fromkeys(("--install", "--atomic", "--rollback-on-failure", "--wait-for-jobs", "--no-hooks",
                                 "--create-namespace", "--cleanup-on-fail", "--take-ownership", "--reuse-values",
                                 "--reset-values", "--reset-then-reuse-values", "--debug", "--devel", "--skip-crds",
                                 "--dependency-update", "--force-conflicts"), False)},
}  # fmt: skip
_FALSE = {"false", "f", "0"}


class _NotRead(Exception):
    """Why the command is one this does not model."""


def _parse(verb: str, words: list[str]) -> _Args:
    out = _Args(verb)
    known = _COMMON | _FLAGS[verb]
    own = {"patch": {"p": "--patch"}, "apply": {"f": "--filename"}, "upgrade": {"f": "--values", "i": "--install"}}
    short = _SHORT | own.get(verb, {})
    if verb in {"uninstall", "upgrade"}:
        known = {**known, "--kube-context": True}
    i = 0
    while i < len(words):
        t = words[i]
        if t == "--":
            out.positional.extend(words[i + 1 :])
            break
        if not t.startswith("-") or t == "-":
            out.positional.append(t)
            i += 1
            continue
        if t.startswith("--"):
            name, eq, value = t.partition("=")
        else:
            name, eq, value = short.get(t[1], t[:2]), "=" if len(t) > 2 else "", t[2:].removeprefix("=")
        if name not in known:
            raise _NotRead(f"it carries {name[:40]}, a flag this does not model for {verb}")
        if known[name] and not eq:
            if i + 1 >= len(words):
                raise _NotRead(f"{name} has no value")
            value, i = words[i + 1], i + 1
        out.flags[name] = value if known[name] or eq else "true"
        if name == "--filename":
            out.files += value.split(",")
        i += 1
    return out


def _on(args: _Args, flag: str) -> bool:
    return flag in args.flags and args.flags[flag].lower() not in _FALSE


@dataclass
class _Command:
    args: _Args
    context: str | None
    namespace: str | None
    stdin: str | None = None  # what `-f -` reads, when the line itself holds it


def read_command(text: str) -> _Command:
    """The one kubectl, oc or helm command on the line. Raises ``_NotRead`` with the reason otherwise."""
    line = shell.parse(text)
    if line.opaque:
        raise _NotRead(line.opaque[0])
    if len(line.commands) != 1:
        raise _NotRead(f"the line holds {len(line.commands)} commands, and one change is planned at a time")
    cmd = line.commands[0]
    tool = "kubectl" if cmd.tool in {"k", "kubecolor", "kubectl"} else cmd.tool
    if tool not in {"kubectl", "oc", "helm"}:
        raise _NotRead(f"{cmd.tool[:40]!r} is not kubectl, oc or helm")
    if cmd.via:
        raise _NotRead(f"it runs through {cmd.via[0][:40]}, which can change the kubeconfig or the identity it uses")
    if cmd.assignments:
        raise _NotRead(f"{cmd.assignments[0][:40]} is set in front of it, which can change the cluster it reaches")
    here = cmd.stdin if cmd.stdin_kind in {"heredoc", "herestring"} and not cmd.stdin_dynamic else None
    if cmd.args_from_stdin or (cmd.stdin is not None and here is None) or cmd.source is not None or cmd.cwd != "":
        raise _NotRead("it takes input this does not see")
    run_time = next((w for w in cmd.words if w.dynamic or w.glob), None)
    if run_time is not None:
        raw = run_time.raw
        # A flag is named and not shown: what follows it may be a credential.
        shown = raw if not raw.startswith("-") else raw.split("=", 1)[0] if raw.startswith("--") else raw[:2]
        raise _NotRead(f"{shown[:40]!r} is only known when the line runs")
    words = [w.text for w in cmd.words[1:]]
    if tool == "helm":
        verbs = {**dict.fromkeys(("uninstall", "delete", "un", "del"), "uninstall"), "upgrade": "upgrade"}
        at = next((i for i, w in enumerate(words) if w in verbs), -1)
        if at < 0:
            raise _NotRead("of helm's commands only `helm upgrade` and `helm uninstall` are modelled")
        args = _parse(verbs[words[at]], words[:at] + words[at + 1 :])
        return _Command(args, args.flags.get("--kube-context") or args.flags.get("--context"),
                        args.flags.get("--namespace"))  # fmt: skip
    sub, _, at, unknown = kube_root(words)
    if unknown or not sub or sub == "--":
        raise _NotRead("its subcommand could not be read")
    rest = words[:at] + words[at + 1 :]
    if sub == "rollout":
        then = next((i for i, w in enumerate(rest) if not w.startswith("-") and w == "restart"), -1)
        if then < 0:
            raise _NotRead("of `rollout` only `rollout restart` is modelled")
        sub, rest = "restart", rest[:then] + rest[then + 1 :]
    if tool == "oc" and sub == "adm":
        then = next((i for i, w in enumerate(rest) if w == "drain"), -1)
        if then < 0:
            raise _NotRead("of `oc adm` only `oc adm drain` is modelled")
        sub, rest = "drain", rest[:then] + rest[then + 1 :]
    if sub == "set":
        then = next((i for i, w in enumerate(rest) if not w.startswith("-") and w == "image"), -1)
        if then < 0:
            raise _NotRead("of `set` only `set image` is modelled")
        sub, rest = "set_image", rest[:then] + rest[then + 1 :]
    if sub not in _FLAGS or sub in {"uninstall", "upgrade"}:
        raise _NotRead(
            f"`{sub[:30]}` is not modelled (apply, patch, scale, set image, delete, rollout restart, drain, create "
            "quota, label namespace, helm upgrade and helm uninstall are)"
        )
    args = _parse(sub, rest)
    if sub == "label":
        # What a label is set to stands among the names.
        words_ = [w for w in args.positional if "=" in w or w.endswith("-")]
        names = [w for w in args.positional if w not in words_]
        if args.positional != names + words_:
            raise _NotRead("it names an object after a label, which kubectl refuses")
        args.positional = names
        args.flags["--labels"] = "\n".join(words_)
    if here is not None and args.files != ["-"]:
        raise _NotRead("it takes input this does not see")
    return _Command(args, args.flags.get("--context"), args.flags.get("--namespace"), here)


def _targets(args: _Args) -> list[tuple[str, str, str]]:
    """(plural, kind, name) for `TYPE NAME...`, `TYPE1,TYPE2 NAME` and `TYPE/NAME...`; the name is "" when `--all` or
    a selector chooses the objects."""
    pos = args.positional
    if not pos:
        raise _NotRead("it names no object")
    pairs: list[tuple[str, str]]
    if any("/" in p for p in pos):
        if not all(p.count("/") == 1 for p in pos):
            raise _NotRead("it mixes TYPE/NAME with other words")
        pairs = [(p.split("/")[0], p.split("/")[1]) for p in pos]
    else:
        many = _on(args, "--all") or "--selector" in args.flags
        if many and len(pos) > 1:
            raise _NotRead("it gives both names and --all or a selector")
        names = [""] if many else pos[1:]
        if not names:
            raise _NotRead("it names a kind and no object")
        pairs = [(t, n) for t in pos[0].split(",") for n in names]
    out = []
    for typed, name in pairs:
        short, _, suffix = typed.lower().partition(".")
        entry = _KINDS.get(short)
        # `deployments.apps` and `deployments.v1.apps` are the same resource; any other group is another API.
        if entry is None or (suffix and re.sub(r"\Av\d\w*\.?", "", suffix) != entry[2]):
            raise _NotRead(f"{typed[:60]!r} is a kind this does not model")
        out.append((entry[0], entry[1], name))
    return out


# -- the consequences ---------------------------------------------------------------------------------------------


@dataclass
class Impact:
    """What changes for what is running. Every list holds sentences about named objects."""

    deletes: list[str] = field(default_factory=list)
    stops: list[str] = field(default_factory=list)  # pods that stop and do not come back
    replaces: list[str] = field(default_factory=list)  # pods their controller recreates
    ends: list[str] = field(default_factory=list)  # workloads left with no pod
    breaks: list[str] = field(default_factory=list)  # Services and routes that lose their last ready endpoint
    interrupts: list[str] = field(default_factory=list)  # the same, until the replacement is ready
    strands: list[str] = field(default_factory=list)  # evicted pods whose replacement no node takes
    destroys: list[str] = field(default_factory=list)  # volumes whose data is deleted
    blocks: list[str] = field(default_factory=list)  # what makes the command itself fail or hang
    refuses: list[str] = field(default_factory=list)  # new pods a ResourceQuota does not let in
    fights: list[str] = field(default_factory=list)  # what something else in the cluster sets back
    undoes: list[str] = field(default_factory=list)  # what somebody changed since the last apply, and it takes back
    pushes: list[str] = field(default_factory=list)  # new pods for which the scheduler evicts others
    later: list[str] = field(default_factory=list)  # what runs now and could not be made again
    loses: list[str] = field(default_factory=list)  # accounts that pods run as, and what they may no longer do
    grants: list[str] = field(default_factory=list)  # accounts that gain a right that leads to more
    opens: list[str] = field(default_factory=list)  # pods no NetworkPolicy holds any more, and what gets in
    reduces: list[str] = field(default_factory=list)  # Services left with fewer endpoints, but some
    fails: list[str] = field(default_factory=list)  # new pods and claims that are made and wait for what is not there
    traps: list[str] = field(default_factory=list)  # nothing now, and the next restart, drain or upgrade hangs on it
    unshown: list[str] = field(default_factory=list)  # new pods, and what nothing shows about whether they start (G724)
    notes: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # what this could not read or does not model


Key = tuple[str, str]


class _Model:
    def __init__(self, world: World, args: _Args, namespace: str) -> None:
        self.w, self.args, self.ns = world, args, namespace
        self.out = Impact()
        self.stopped: dict[Key, Obj] = {}
        self.replaced: dict[Key, Obj] = {}
        self.gone: list[tuple[str, Obj]] = []  # (kind, object) deleted by the command
        self.less: list[tuple[list[Obj], int, bool]] = []  # a workload's pods, how many stop, not-ready first
        self.dark: dict[Key, bool] = {}  # Services left with nothing: for good, or until pods are replaced
        self.started: list[Obj] = []  # pods like the new ones a scale-up or a rolling restart needs
        self.rolling: list[tuple[list[Obj], int]] = []  # a workload's pods, how many ready ones are down at once
        # What `kube-noob prove` looks at afterwards (kube_noob.proof, G616):
        self.effects: list[tuple[str, str, Obj, Any]] = []  # what shows it ran: how, resource, object, wanted value
        self.turned: list[Obj] = []  # pods a rolling restart replaces one after another
        self.touched: set[str] = set()  # the namespaces it reads the Services of
        self.lost: list[Obj] = []  # volumes that are deleted
        self.kept: list[Obj] = []  # volumes released and kept
        self.sized: list[tuple[str, str, Obj, int]] = []  # resource, kind, workload and the pods it is left with
        self.evicted: list[Obj] = []  # pods a drain moves off its node
        self.stuck: dict[Key, Obj] = {}  # evicted pods whose replacement stays Pending
        self.rollouts: dict[int, str] = {}  # what `replaces` says of a restart, by its ask
        self.crowded = False  # some of the evicted pods stay Pending, and which is not known
        self.held: set[Key] = set()  # claims a pod still mounts, which are removed only when it stops
        self.refused = False  # admission would refuse the pods this needs
        self.named: list[tuple[str, Obj]] = []  # the objects the command names or selects
        self.returning: list[Obj] = []  # pods that go, and that their controllers make again
        self.asks: list[quota.Ask] = []  # the new pods this needs, by the workload that makes them
        self._found: dict[tuple[str, str | None], list[Obj] | None] = {}
        self._alters: dict[tuple[str, frozenset[tuple[str, str]]], str] = {}
        self._floor = 0  # the oldest version the API server can be of, once it is asked for
        self._sets: dict[str, dict[str, Obj]] = {}  # the ReplicaSets of a namespace by name
        self._owned: dict[str, dict[tuple[str, str], list[Obj]]] = {}
        # What `apply`, `patch` and `set image` make of objects (kube_noob.edits, G626):
        self.documents: list[Obj] = []
        self.coming: dict[Key, Obj] = {}  # Services as they will be
        self.made: dict[tuple[str, str, str], Obj] = {}  # every object of the files, by kind, namespace and name
        self.new_spaces: set[str] = set()  # and the namespaces they make
        self.pending = False  # new pods are made and stay Pending or not ready, beside those it is left with
        self.changed: dict[tuple[str, str, str], Obj] = {}  # workloads with another pod template, as they are now
        self.relabelled: list[tuple[str, Obj]] = []  # the same, as they will be
        self.leaves: dict[Key, set[Key]] = {}  # running pods each Service has now and not afterwards
        self.joins: dict[Key, set[Key]] = {}  # and the other way round
        self.gaps: set[Key] = set()  # Services that find none of the pods there are, until new ones are ready
        self.replaced_by: dict[tuple[str, str, str], Obj] = {}  # quotas and autoscalers as they will be
        self.short: dict[tuple[str, str, str], int] = {}  # workloads a quota leaves with fewer pods, and how many
        # Connections a NetworkPolicy closes or opens (kube_noob.paths, G628): from, to, and the sign of use if any.
        self.levels: dict[str, podsecurity.Policy] = {}  # namespaces that get another Pod Security level (G631)
        self.before_that: dict[str, podsecurity.Policy] = {}  # and the one each of them has now
        self.edited: dict[tuple[str, str, str], tuple[Obj | None, Obj]] = {}  # workloads: as they are, as they will be
        # Each object the command changes, as it is and as it will be, and what is not here (kube_noob.undo, G637):
        self.changes: list[tuple[str, Obj | None, Obj | None]] = []
        self.unkept: list[str] = []
        self.pushed: list[Obj] = []  # pods of a lower priority that new ones may push out (kube_noob.crowd, G638)
        self.unbound: list[Obj] = []  # accounts and the rights they lose (kube_noob.rights, G636)
        self.bound: list[Obj] = []  # and those they gain
        self.closed: list[Obj] = []
        self.wanted: dict[Key, int] = {}  # StatefulSets that get another number of replicas (kube_noob.ordered, G630)
        self.waiting: set[Key] = set()  # and those whose controller waits for a pod instead
        self.opened: list[Obj] = []

    # reading

    def need(self, resource: str, namespace: str | None, why: str) -> list[Obj]:
        found = self.items(resource, namespace)
        if found is None:
            where = f" in {namespace}" if namespace else ""
            self.miss(f"{resource}{where} could not be read, so {why}")
            return []
        return found

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        """What the world holds, without the objects that cannot be read, each of which is said."""
        key = (resource, namespace)
        if key not in self._found:
            self._found[key] = self._items(resource, namespace)
        found = self._found[key]
        then = {k[1:]: o for k, o in self.replaced_by.items() if k[0] == resource and namespace in {None, k[1]}}
        if not then or found is None:
            return found
        return [*[o for o in found if (_ns(o), _name(o)) not in then], *then.values()]

    def mask(self, o: Obj) -> Obj:
        """An object of the user's as the backend would give it, which masks and seals what looks like a credential."""
        from kube_noob.debug.cluster import masked

        if not isinstance(self.w, LiveWorld):
            return o
        return masked(o)

    def _items(self, resource: str, namespace: str | None) -> list[Obj] | None:
        found = self.w.items(resource, namespace)
        if found is None:
            return None
        kept = []
        for o in found:
            # A walk over many nodes asks the same objects again, and keeps what it found (kube_noob.rehearse).
            sound = getattr(self.w, "sound", None)
            if sound is None:
                bad = _malformed(o, _KIND_OF[resource])
            else:
                if id(o) not in sound:
                    sound[id(o)] = (o, _malformed(o, _KIND_OF[resource]))
                bad = sound[id(o)][1]
            if bad is None:
                kept.append(o)
            else:
                self.miss(f"{_KIND_OF[resource]} {_ns(o)}/{_name(o)} has a {bad} that is missing or not of its type")
        return kept

    def miss(self, why: str) -> None:
        if why not in self.out.missing:
            self.out.missing.append(why)

    def pods(self, namespace: str) -> list[Obj]:
        return self.need("pods", namespace, "which pods stop is not known")

    def pods_of(self, kind: str, owner: Obj) -> list[Obj]:
        ns = _ns(owner)
        pods = self.pods(ns)
        if kind == "Deployment":
            sets = [r for r in self.need("replicasets", ns, "which pods a Deployment runs is not known")
                    if _owned_by(r, "Deployment", owner)]  # fmt: skip
            return [p for p in pods if any(_owned_by(p, "ReplicaSet", r) for r in sets)]
        if kind == "CronJob":
            jobs = [j for j in self.need("jobs", ns, "which pods a CronJob runs is not known")
                    if _owned_by(j, "CronJob", owner)]  # fmt: skip
            return [p for p in pods if any(_owned_by(p, "Job", j) for j in jobs)]
        return [p for p in pods if _owned_by(p, kind, owner)]

    # recording

    def stop(self, pods: Iterable[Obj]) -> int:
        n = 0
        for p in pods:
            if _active(p):
                n += 1
                self.stopped[(_ns(p), _name(p))] = p
        return n

    def replace(self, pods: Iterable[Obj]) -> None:
        for p in pods:
            if _active(p):
                self.replaced[(_ns(p), _name(p))] = p

    # verbs

    def find(self, plural: str, kind: str, name: str) -> list[Obj]:
        found = self._find(plural, kind, name)
        self.named += [(plural, o) for o in found]
        return found

    def _find(self, plural: str, kind: str, name: str) -> list[Obj]:
        """The objects a target names, or [] with the reason recorded."""
        ns = None if kind in _CLUSTER_WIDE else self.ns
        found = self.need(plural, ns, f"whether {kind.lower()} {name or 'objects'} exists is not known")
        if name:
            found = [o for o in found if _name(o) == name]
            if not found and self.items(plural, ns) is not None:
                where = "" if kind in _CLUSTER_WIDE else f" in namespace {self.ns}"
                self.miss(
                    f"no {kind} named {name}{where} was found, so the command would fail or meets another cluster"
                )
            return found
        if "--selector" in self.args.flags:
            wanted = _equality(self.args.flags["--selector"])
            found = [o for o in found if all(_strings(_meta(o).get("labels")).get(k) == v for k, v in wanted.items())]
        return found

    def scale(self) -> None:
        raw = self.args.flags.get("--replicas")
        if raw is None or not re.match(r"(?:0|[1-9][0-9]{0,8})\Z", raw):
            raise _NotRead("--replicas is not a count")
        want = int(raw)
        targets = _targets(self.args)
        for plural, kind, name in targets:
            if kind not in {"Deployment", "StatefulSet", "ReplicaSet"}:
                raise _NotRead(f"scaling a {kind} is not modelled")
            for o in self.find(plural, kind, name):
                self._scale_one(kind, o, want)

    def _scale_one(self, kind: str, o: Obj, want: int, by: str = "") -> None:
        who = f"{kind} {_ns(o)}/{_name(o)}"
        have = _sub(o, "spec", "replicas")
        have = 1 if have is None else have
        if not isinstance(have, int) or isinstance(have, bool):
            self.miss(f"{who} has a replica count this cannot read")
            return
        if by:
            self.out.notes.append(f"{by} sets {who} to {want}")
        else:
            self.managed(o, who)
            self.autoscaled(kind, o, want, have)
        above = _controller(o)
        if above is not None:
            self.miss(f"{who} is owned by {above.get('kind')} {above.get('name')}, which sets its count back")
        if want < have and kind == "Deployment":
            sets = [r for r in self.items("replicasets", _ns(o)) or [] if _owned_by(r, "Deployment", o)]
            if sum(1 for r in sets if _sub(r, "spec", "replicas")) > 1:
                self.miss(
                    f"a rollout of {who} is under way, so whether its ready pods are the ones that go is not known"
                )
        if kind == "StatefulSet" and want != have:
            self.wanted[(_ns(o), _name(o))] = want
            if self._held_up_at(who, o, want, want > have):
                return
        if want != have:
            plural = next(p for p, k, _ in _KINDS.values() if k == kind)
            self.effects.append(("replicas", plural, o, want))
            self.changes.append((kind, o, {**o, "spec": {**(_sub(o, "spec") or {}), "replicas": want}}))
            if want < have:  # whether the cluster has room for more is not judged, so it is not claimed
                self.sized.append((plural, kind, o, want))
        self.touched.add(_ns(o))
        pods = [p for p in self.pods_of(kind, o) if _active(p)]
        if want >= have:
            if want > have:
                self.started += pods[:1] or [_from_template(o)]
                if above is None:
                    self._ask(kind, o, "more", pods, max(0, want - len(pods)))
                self.out.notes.append(f"{who} goes from {have} to {want}")
            return
        if want == 0:
            if self.stop(pods):
                self.out.ends.append(f"{who} is left with no pod ({len(pods)} now)")
        else:
            gone = max(0, len(pods) - want)
            self.out.reduces.append(f"{who} goes from {have} to {want} pods")
            if kind == "StatefulSet":
                from kube_noob import ordered

                self.stop(ordered.split(o, pods, want, _ordinal)[1])
            elif gone:
                self.less.append((pods, gone, True))
        if kind == "StatefulSet":
            self.retention(o, "whenScaled", [p for k, p in self.stopped.items() if k[0] == _ns(o)])

    def delete(self) -> None:
        cascade = self.args.flags.get("--cascade", "background").lower()
        if cascade not in {"true", "background", "foreground"}:
            raise _NotRead(f"--cascade={cascade[:20]} leaves the dependents behind, which is not modelled")
        for plural, kind, name in _targets(self.args):
            for o in self.find(plural, kind, name):
                if kind == "Namespace":
                    self._namespace(o)
                else:
                    self._delete_one(kind, o)
        from kube_noob import paths, rights, webhooks

        webhooks.judge(self, [(k, o, None) for k, o in self.gone if k in _HOOKS])
        rights.judge(self, [(k, o, None) for k, o in self.gone if k in rights.KINDS])
        rights.gone(self, [o for k, o in self.gone if k == "ServiceAccount"])
        paths.judge(
            self, [(f"NetworkPolicy {_ns(o)}/{_name(o)}", o, None) for k, o in self.gone if k == "NetworkPolicy"]
        )

    def _delete_one(self, kind: str, o: Obj) -> None:
        who = f"{kind} {_name(o)}" if kind in _CLUSTER_WIDE else f"{kind} {_ns(o)}/{_name(o)}"
        self.managed(o, who)
        self.effects.append(("absent", next(p for p, k, _ in _KINDS.values() if k == kind), o, None))
        if _controller(o) is None:  # its controller makes the others again
            self.changes.append((kind, o, None))
        if kind not in _CLUSTER_WIDE:
            self.touched.add(_ns(o))
        above = _controller(o)
        if kind == "Pod":
            if not _active(o):
                self.out.deletes.append(f"{who}, which is not running")
            elif above is None:
                self.stop([o])
                self.out.ends.append(f"{who} has no controller, so nothing recreates it")
            else:
                self.replace([o])
                self.returning.append(o)
                if _on(self.args, "--force") and above.get("kind") == "StatefulSet":
                    self.out.notes.append(f"{who} with --force may run twice until its node confirms the first is gone")
            return
        self.out.deletes.append(who)
        self.gone.append((kind, o))
        if kind == "Ingress" and _ingress_backends(o):
            self.out.breaks.append(f"{who} is deleted, so nothing routes {_ingress_host(o)} to its Services")
        if kind == "CronJob" and above is None:
            if _sub(o, "spec", "suspend") is True:
                self.out.notes.append(f"{who} is suspended, so no run was due")
            else:
                self.out.ends.append(f"{who} is deleted, so its schedule never runs again")
        if kind == "PersistentVolumeClaim":
            self._in_use(o)
        if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}:
            pods = self.pods_of(kind, o)
            if above is not None:
                self.replace(pods)
                self.returning += pods
                self.out.notes.append(f"{who} is owned by {above.get('kind')} {above.get('name')}, which recreates it")
            else:
                n = self.stop(pods)
                if n:
                    self.out.ends.append(f"{who} is deleted with {_count(n, 'running pod')}")
            if kind == "StatefulSet":
                self.retention(o, "whenDeleted", [p for p in pods if _active(p)])

    def _in_use(self, claim: Obj) -> None:
        """The pvc-protection finalizer holds a deleted claim until no pod mounts it, and it is gone after that."""
        users = [
            p
            for p in self.pods(_ns(claim))
            if _active(p)
            and any(
                _sub(v, "persistentVolumeClaim", "claimName") == _name(claim) for v in _sub(p, "spec", "volumes") or []
            )
        ]
        if users:
            self.held.add((_ns(claim), _name(claim)))
            self.out.breaks.append(
                f"the claim {_ns(claim)}/{_name(claim)} is mounted by {_names(users)}: it is removed as soon as that "
                "stops, and the replacement does not get this volume"
            )

    def _namespace(self, ns: Obj) -> None:
        name = _name(ns)
        if name in {"default", "kube-system", "kube-public"}:
            self.out.blocks.append(f"the API server refuses to delete namespace {name}")
            return
        self.out.deletes.append(f"namespace {name} and everything in it")
        self.effects.append(("absent", "namespaces", ns, None))
        self.unkept.append(f"namespace {name} and everything in it is deleted, and no command brings that back")
        self.touched.add(name)
        self.managed(ns, f"namespace {name}")
        workloads = 0
        for plural in _IN_NAMESPACE:
            kind = next(k for p, k, _ in _KINDS.values() if p == plural)
            for o in self.need(plural, name, f"the {plural} it deletes are not known"):
                if kind == "Pod":
                    self.stop([o])
                else:
                    self.gone.append((kind, o))
                    workloads += plural in _WORKLOADS and _controller(o) is None
        if lost := sum(ns == name for ns, _ in self.stopped):
            self.out.ends.append(
                f"namespace {name} loses {_count(lost, 'running pod')} in {_count(workloads, 'workload')}"
            )
        self.miss(
            f"the other kinds in namespace {name} (custom resources, ConfigMaps, Secrets, RBAC) are deleted too and "
            "are not listed here; deleting a custom resource can delete what its operator made outside the cluster"
        )

    def restart(self) -> None:
        for plural, kind, name in _targets(self.args):
            if kind not in {"Deployment", "StatefulSet", "DaemonSet"}:
                raise _NotRead(f"restarting a {kind} is not modelled")
            for o in self.find(plural, kind, name):
                self._restart_one(kind, o)

    def _restart_one(self, kind: str, o: Obj) -> None:
        who = f"{kind} {_ns(o)}/{_name(o)}"
        pods = [p for p in self.pods_of(kind, o) if _active(p)]
        how = _sub(o, "spec", "strategy" if kind == "Deployment" else "updateStrategy") or {}
        named = how.get("type") if isinstance(how, dict) else None
        if kind == "Deployment" and _sub(o, "spec", "paused") is True:
            self.out.blocks.append(f"{who} is paused, and kubectl refuses to restart it")
            return
        if named == "OnDelete":
            self.out.notes.append(f"{who} updates OnDelete: its pods keep running until each is deleted")
            return
        if not pods and kind != "StatefulSet":
            return
        rolling = _sub(how, "rollingUpdate") or {}
        if kind == "StatefulSet":
            from kube_noob import ordered

            pods = [p for p in pods if (_ns(p), _name(p)) not in self.stopped]  # those a smaller number takes away
            if held := rolling.get("partition"):
                held += ordered.first_ordinal(o)
                pods = [p for p in pods if _ordinal(p) >= held]
                self.out.notes.append(f"{who} has a partition: pods below ordinal {held} keep running as they are")
            wants = self.wanted.get((_ns(o), _name(o)), _sub(o, "spec", "replicas"))
            if (rolling.get("partition") or 0) >= (1 if wants is None else wants):
                return  # it reaches none of them
            if (named != "Recreate" and self._held_up(who, o, rolling)) or not pods:
                return
        if (kind, _ns(o), _name(o)) not in self.changed:
            self.unkept.append(f"a restart of {kind} {_ns(o)}/{_name(o)} leaves nothing to put back")
            self.effects.append(("restarted", next(p for p, k, _ in _KINDS.values() if k == kind), o, None))
        self.touched.add(_ns(o))
        self.turned += pods
        n = len(pods)
        down: int | None
        if named == "Recreate":
            down = n
        elif kind == "Deployment":
            down = _unavailable(rolling, _sub(o, "spec", "replicas"))
        elif kind == "DaemonSet":
            down = _daemons_down(rolling, n)
        else:
            wants = _sub(o, "spec", "replicas")
            down = _share(rolling.get("maxUnavailable"), "1", 1 if wants is None else wants, up=False)
            down = max(1, down) if down is not None else None
        if down is None:
            self.miss(f"{who} has a rolling update setting this cannot read")
            return
        asked = self._ask_rollout(kind, o, pods, named, rolling, down)
        if down >= n:
            self.replace(pods)
            return
        self.started += pods
        if kind != "StatefulSet":
            # These two take the pods that are not ready first, and count them as down.
            down = max(0, down - sum(1 for p in pods if _ready(p) is False))
        if down:
            self.rolling.append((pods, down))
        says = f"{who}: {_count(n, 'pod')}, {down or 'none'} of the ready ones down at a time"
        self.out.replaces.append(says)
        self.rollouts[id(asked)] = says

    def _held_up(self, who: str, o: Obj, rolling: Obj) -> bool:
        """Whether the update of a StatefulSet does not start, because of a pod that is broken already."""
        from kube_noob import ordered

        key, wants = (_ns(o), _name(o)), _sub(o, "spec", "replicas")
        if key in self.waiting:  # said already, of the number of replicas
            return True
        want = self.wanted.get(key, 1 if wants is None else wants)
        stay, _ = ordered.split(o, self.pods_of("StatefulSet", o), want, _ordinal)
        stop = ordered.among_those_that_stay(stay, self._on_dead_node)
        if stop is None:
            return False
        name = f"{_ns(stop.pod)}/{_name(stop.pod)}"
        if not ordered.in_order(o):
            most = _share(rolling.get("maxUnavailable"), "1", len(stay), up=False)
            going = [p for p in stay if _meta(p).get("deletionTimestamp")]
            if going:
                name = f"{_ns(going[0])}/{_name(going[0])}"
                self.miss(f"the update of {who} waits until pod {name} is gone, which is being deleted")
            elif most is None or sum(not ordered.healthy(p) for p in stay) >= max(1, most):
                self.miss(f"{who}: pod {name} is not ready, and in Kubernetes 1.35.0 to 1.35.3 its update "
                          "does not start until it is, even with Parallel")  # fmt: skip
            return False
        if not stop.lasts or self._brings_settings():
            self.miss(f"the update of {who} starts only when pod {name} is ready, which it is not now: {stop.why}")
            return False
        held = _ordinal(stop.pod) < ordered.first_ordinal(o) + (rolling.get("partition") or 0)
        how = "delete it" if not _meta(stop.pod).get("deletionTimestamp") else "remove its node or force its deletion"
        then = "" if held else f". The new template does not reach that pod either, until you {how} after the change"
        if then and stop.before is not None:
            then += f" and pod {_ns(stop.before)}/{_name(stop.before)}, which is not ready now, is"
        self.out.blocks.append(f"the update of {who} does not start: pod {name} is not ready ({stop.why}), and its "
                               f"controller waits for that before it replaces any pod{then}")  # fmt: skip
        return True

    def _held_up_at(self, who: str, o: Obj, want: int, more: bool) -> bool:
        """The same for another number of replicas. Stops the pods that do go."""
        from kube_noob import ordered

        if not ordered.in_order(o):
            return False
        stay, go = ordered.split(o, self.pods_of("StatefulSet", o), want, _ordinal)
        if not more and not go:
            return False  # there is none to remove
        gone: list[Obj] = []
        stop = ordered.among_those_that_stay(stay, self._on_dead_node)
        within = stop is not None
        if stop is None:
            gone, stop = ordered.among_those_that_go(go, self._on_dead_node)
        if stop is None:
            return False
        name = f"{_ns(stop.pod)}/{_name(stop.pod)}"
        does = "adds no pod" if more else f"stops after {_count(len(gone), 'pod')}" if gone else "removes no pod"
        if not stop.lasts or (within and self._brings_settings()):
            self.miss(f"{who} {does} until pod {name} is ready or gone, which it is not now: {stop.why}")
            return False
        self.touched.add(_ns(o))
        self.waiting.add((_ns(o), _name(o)))
        self.stop(gone)
        going = _meta(stop.pod).get("deletionTimestamp")
        then = "" if within or going else ". Delete that pod to let it go on"
        self.out.blocks.append(
            f"{who} {does}: pod {name} is not ready ({stop.why}), and its controller waits for that{then}"
        )
        return True

    def _brings_settings(self) -> bool:
        """Whether the same files hold what a container may be waiting for."""
        return any(d.get("kind") in {"ConfigMap", "Secret"} for d in self.documents)

    def _on_dead_node(self, pod: Obj) -> bool:
        """A pod that is being deleted stays until its node says that it is gone. One whose node was removed is cleared
        away by the cluster, and files need not hold the nodes, so only a node that is there and not ready counts."""
        name = _sub(pod, "spec", "nodeName")
        node = next((n for n in self.items("nodes") or [] if name and _name(n) == name), None)
        said = [c.get("status") for c in _sub(node, "status", "conditions") or [] if c.get("type") == "Ready"]
        return bool(said) and "True" not in said

    def drain(self) -> None:
        if len(self.args.positional) != 1:
            raise _NotRead("it does not name one node")
        node = self.args.positional[0].removeprefix("node/").removeprefix("nodes/")
        everywhere = self.need("pods", None, "which pods the node runs is not known")
        here = [p for p in everywhere if _sub(p, "spec", "nodeName") == node and _active(p)]
        if isinstance(self.w, FileWorld) and not self.w.complete:
            self.miss(f"files cannot show that {node} runs no other pod (--complete says they hold every pod)")
        if not here and self.items("pods") is not None:
            self.miss(f"no pod runs on a node named {node}, so either it is empty or the name is wrong")
        evicted: list[Obj] = []
        empties, bare, daemons = [], [], 0
        for p in here:
            above = _controller(p)
            if "kubernetes.io/config.mirror" in _strings(_meta(p).get("annotations")):
                continue
            if above is not None and above.get("kind") == "DaemonSet":
                daemons += 1
                continue
            evicted.append(p)
            if above is None:
                bare.append(p)
            volumes = _sub(p, "spec", "volumes")
            if isinstance(volumes, list) and any(isinstance(v, dict) and "emptyDir" in v for v in volumes):
                empties.append(p)
        if daemons and not _on(self.args, "--ignore-daemonsets"):
            self.out.blocks.append(
                f"{_count(daemons, 'DaemonSet pod')} on {node}: drain refuses without --ignore-daemonsets, after it "
                "has already cordoned the node"
            )
        if empties and not (_on(self.args, "--delete-emptydir-data") or _on(self.args, "--delete-local-data")):
            self.out.blocks.append(
                f"{_names(empties)} keep data in an emptyDir: drain refuses without --delete-emptydir-data"
            )
        elif empties:
            self.out.destroys.append(f"the emptyDir data of {_names(empties)}")
        if bare and not _on(self.args, "--force"):
            self.out.blocks.append(f"{_names(bare)} have no controller: drain refuses without --force")
        elif bare:
            self.stop(bare)
            self.out.ends.append(f"{_names(bare)} have no controller, so nothing recreates them")
        self.effects.append(("cordoned", "nodes", {"metadata": {"name": node}}, None))
        this = next((n for n in self.items("nodes") or [] if _name(n) == node), None)
        if this is not None and _sub(this, "spec", "unschedulable") is not True:
            self.changes.append(("Node", this, {**this, "spec": {**(_sub(this, "spec") or {}), "unschedulable": True}}))
        self.touched |= {_ns(p) for p in evicted}
        self.evicted = evicted
        moved = [p for p in evicted if _controller(p) is not None]
        self.replace(moved)
        self.returning += moved
        self._quota()
        # One that a quota refuses is never made, so it waits for no node.
        self._room(node, everywhere, [p for p in moved if (_ns(p), _name(p)) not in self.stopped], evicted)
        if not _on(self.args, "--disable-eviction"):
            self._budgets_block(evicted)

    def _room(self, node: str, everywhere: list[Obj], moved: list[Obj], evicted: list[Obj]) -> None:
        """Whether another node takes what the drain evicts, by the scheduler's own filters (kube_noob.room, G622)."""
        from kube_noob import room

        # A Job may be done by then, and its controller decides whether to try again.
        moved = [p for p in moved if (_controller(p) or {}).get("kind") != "Job"]
        if not moved:
            return
        nodes = self.need("nodes", None, "whether another node takes the evicted pods is not known")
        if self.items("nodes") is None:
            return
        if not any(_name(n) == node for n in nodes):
            self.miss(f"node {node} is not among the nodes that were read, so where its pods go is not known")
            return

        leaving = {(_ns(p), _name(p)) for p in evicted}
        others = [p for p in everywhere if (_ns(p), _name(p)) not in leaving]
        try:
            said = room.Room(nodes, others, node, moved, self.volumes, getattr(self.w, "sums", None)).judge()
        except room.Unknown as exc:
            self.miss(f"whether another node takes the evicted pods is not known: {exc}")
            return
        for pod, why in said.stuck:
            self.stuck[(_ns(pod), _name(pod))] = pod
            self.out.strands.append(f"{_ns(pod)}/{_name(pod)}: {why}")
        self.crowded |= bool(said.crowded)
        self.out.strands += said.crowded
        for x in said.unknown:
            self.miss(x)
        if said.preempts:
            self.out.notes.append(
                f"{', '.join(said.preempts[:MAX_NAMES])} fit only where the scheduler evicts pods of a lower priority"
            )
        if said.fits and not said.crowded:
            self.out.notes.append(
                f"{_count(said.fits, 'evicted pod')} {'has' if said.fits == 1 else 'have'} another node to go to, each "
                "taken on its own; how many volumes a node may attach is not read"
            )

    def volumes(self, pod: Obj) -> list[Obj]:
        """The bound volumes of a pod, each of which may be reached from some nodes only."""
        from kube_noob import room

        held = _sub(pod, "spec", "volumes")
        found = []
        for v in held if isinstance(held, list) else []:
            claim = _sub(v, "persistentVolumeClaim", "claimName")
            if claim is None:
                continue  # an ephemeral volume's claim goes with the pod, and the new one is made where it lands
            claims = self.items("persistentvolumeclaims", _ns(pod))
            mine = next((c for c in claims or [] if _name(c) == claim), None)
            bound = _sub(mine, "spec", "volumeName")
            if mine is None:
                raise room.Unknown(f"its claim {claim} could not be read")
            if not bound:
                continue
            volume = next((x for x in self.items("persistentvolumes") or [] if _name(x) == bound), None)
            if volume is None:
                raise room.Unknown(f"the volume of its claim {claim} could not be read")
            found.append(volume)
        return found

    def _budgets_block(self, evicted: list[Obj]) -> None:
        # The eviction API asks no budget about a pod that has not started.
        evicted = [p for p in evicted if _sub(p, "status", "phase") != "Pending"]
        budgets: dict[Key, int] = {}
        for ns in sorted({_ns(p) for p in evicted}):
            mine = [p for p in evicted if _ns(p) == ns]
            for b in self.need("poddisruptionbudgets", ns, "whether a disruption budget blocks the drain is not known"):
                hit = [p for p in mine if self._selected(b, p)]
                if not hit:
                    continue
                for p in hit:
                    budgets[(_ns(p), _name(p))] = budgets.get((_ns(p), _name(p)), 0) + 1
                hit = [p for p in hit if not leaves_unasked(b, p)]
                if not hit:
                    continue
                left = _sub(b, "status", "disruptionsAllowed")
                if not isinstance(left, int):
                    self.miss(f"PodDisruptionBudget {ns}/{_name(b)} does not say how many disruptions it allows now")
                elif left == 0:
                    never = never_allows(b)
                    self.out.blocks.append(
                        f"PodDisruptionBudget {ns}/{_name(b)} allows no disruption "
                        f"{f'at all ({never})' if never else 'now'}, so the drain hangs on {_names(hit)}"
                    )
                elif left < len(kept := [p for p in hit if (_ns(p), _name(p)) in self.stuck and _ready(p)]):
                    # Each of these takes one disruption and never gives it back.
                    self.out.blocks.append(
                        f"PodDisruptionBudget {ns}/{_name(b)} allows {left} at a time, and the replacements of "
                        f"{_names(kept)} stay Pending, so the drain hangs after the first {left}"
                    )
                elif left < len(hit):
                    self.out.notes.append(
                        f"PodDisruptionBudget {ns}/{_name(b)} allows {left} at a time, so {_names(hit)} leave in turn"
                    )

        for key in sorted(k for k, n in budgets.items() if n > 1):
            self.out.blocks.append(
                f"pod {key[0]}/{key[1]} is under {budgets[key]} PodDisruptionBudgets, and the eviction API refuses a "
                "pod with more than one"
            )

    def _selected(self, budget: Obj, pod: Obj) -> bool:
        got = selects(_sub(budget, "spec", "selector"), _strings(_meta(pod).get("labels")))
        if got is None:
            self.miss(f"PodDisruptionBudget {_ns(budget)}/{_name(budget)} has a selector this cannot read")
        return bool(got)

    def uninstall(self) -> None:
        if len(self.args.positional) != 1:
            raise _NotRead("it does not name one release")
        release = self.args.positional[0]
        found = 0
        for plural in _IN_NAMESPACE:
            kind = next(k for p, k, _ in _KINDS.values() if p == plural)
            for o in self.need(plural, self.ns, f"the release's {plural} are not known"):
                notes = _strings(_meta(o).get("annotations"))
                if notes.get("meta.helm.sh/release-name") != release:
                    continue
                if notes.get("meta.helm.sh/release-namespace", self.ns) != self.ns:
                    continue
                found += 1
                if notes.get("helm.sh/resource-policy") == "keep":
                    self.out.notes.append(f"{kind} {self.ns}/{_name(o)} is marked keep, so it stays")
                    continue
                self._delete_one(kind, o)
        if not found:
            self.miss(f"nothing in namespace {self.ns} is marked as part of release {release}")
        self.miss(
            "a release can also hold kinds this does not read (custom resources, ConfigMaps, Secrets, RBAC, "
            "cluster-wide objects) and hooks that run code"
        )

    # what follows from the pods and objects that go

    def managed(self, o: Obj, who: str) -> None:
        if by := managed_by(o):
            self.out.notes.append(f"{who} is managed by {by}, which may put it back")

    def autoscaled(self, kind: str, o: Obj, want: int, have: int) -> None:
        for h in self.items("horizontalpodautoscalers", _ns(o)) or []:
            ref = _sub(h, "spec", "scaleTargetRef") or {}
            if isinstance(ref, dict) and ref.get("kind") == kind and ref.get("name") == _name(o):
                low, high = _sub(h, "spec", "minReplicas"), _sub(h, "spec", "maxReplicas")
                low = 1 if low is None else low
                if want and isinstance(low, int) and isinstance(high, int) and not low <= want <= high:
                    self.out.fights.append(
                        f"HorizontalPodAutoscaler {_ns(h)}/{_name(h)} keeps {kind} {_ns(o)}/{_name(o)} between {low} "
                        f"and {high}, so {want} does not last"
                    )
                    continue
                does = "stops working while the count is 0" if want == 0 else "sets the count again"
                self.out.notes.append(f"HorizontalPodAutoscaler {_ns(h)}/{_name(h)} targets it and {does}")

    def retention(self, o: Obj, when: str, pods: list[Obj]) -> None:
        """A StatefulSet may delete the claims of the pods it loses (persistentVolumeClaimRetentionPolicy)."""
        if _sub(o, "spec", "persistentVolumeClaimRetentionPolicy", when) != "Delete" or not pods:
            return
        templates = _sub(o, "spec", "volumeClaimTemplates")
        prefixes = [_name(t) for t in templates if isinstance(t, dict)] if isinstance(templates, list) else []
        wanted = {f"{t}-{_name(p)}" for t in prefixes for p in pods if _owned_by(p, "StatefulSet", o)}
        for c in self.need("persistentvolumeclaims", _ns(o), "which volumes it deletes is not known"):
            if _name(c) in wanted:
                self.gone.append(("PersistentVolumeClaim", c))

    # new pods, and whether a quota lets them in (kube_noob.quota, G625)

    def _ask(self, kind: str, o: Obj, how: str, pods: list[Obj], count: int, **more: Any) -> quota.Ask:
        ask = quota.Ask(f"{kind} {_ns(o)}/{_name(o)}", kind, o, how, pods, count, **more)
        ask.template = ask.template or _sub(o, "spec", "template")
        if (before := self.changed.get((kind, _ns(o), _name(o)))) is not None and how != "more":
            ask.before = _sub(before, "spec", "template")
        if count > 0:
            self.asks.append(ask)
        return ask

    def _ask_back(self, pods: list[Obj]) -> None:
        """Pods that go, and that their controllers make again. A Job decides for itself whether to try once more, so
        it is asked only whether Pod Security would let it."""
        by: dict[tuple[str, str, str], list[Obj]] = {}
        for p in pods:
            above = _controller(p) or {}
            if _active(p):
                by.setdefault((_ns(p), str(above.get("kind")), str(above.get("name"))), []).append(p)
        for (ns, kind, name), gone in by.items():
            level = self._enforced(ns) if kind == "Job" else None
            if level is not None and level.level == "privileged":
                continue
            owner = self._workload(ns, kind, name)
            if kind == "Job" and owner is not None and _still_wanted(owner) == 0:
                continue
            made_up: Obj = {"metadata": {"namespace": ns, "name": name}}
            running = self._running(ns, _controller).get((kind, name), gone)
            self._ask(kind, owner or made_up, "swap", running, len(gone), leaves=gone)

    def _workload(self, ns: str, kind: str, name: str) -> Obj | None:
        plural = next((p for p, k, _ in _KINDS.values() if k == kind), None)
        found = self.items(plural, ns) if plural in _WORKLOADS else None
        return next((o for o in found or [] if _name(o) == name), None)

    def _running(self, ns: str, of: Callable[[Obj], Any]) -> dict[tuple[str, str], list[Obj]]:
        """The pods of a namespace that run, by the kind and name of what makes them: `_controller` for the object
        that owns them, `self._top` for the Deployment above it."""
        key = f"{ns}/{'own' if of is _controller else 'top'}"
        if key not in self._owned:
            by: dict[tuple[str, str], list[Obj]] = {}
            for p in self.pods(ns):
                above = of(p) if _active(p) else None
                if above:
                    kind, name = above[1:] if isinstance(above, tuple) else (above.get("kind"), above.get("name"))
                    by.setdefault((str(kind), str(name)), []).append(p)
            self._owned[key] = by
        return self._owned[key]

    def _ask_rollout(self, kind: str, o: Obj, pods: list[Obj], named: Any, rolling: Obj, down: int) -> quota.Ask:
        n = len(pods)
        missing: int | None = None
        everyone = self._running(_ns(o), _controller).get((kind, _name(o)), pods)
        if kind == "StatefulSet":
            wants = _sub(o, "spec", "replicas")
            missing = (1 if wants is None else wants) - len(everyone)
        elif kind == "DaemonSet":
            wants, has = _sub(o, "status", "desiredNumberScheduled"), _sub(o, "status", "currentNumberScheduled")
            missing = wants - has if isinstance(wants, int) and isinstance(has, int) else None
        unready = any(_ready(p) is False for p in everyone)
        if kind != "Deployment":
            beside = kind == "DaemonSet" and not down
            pods = sorted(pods, key=_ordinal, reverse=True)
            return self._ask(kind, o, "beside" if beside else "step", pods, n, down=down,
                             missing=missing if missing is None else max(0, missing), unready=unready,
                             needs="controllerrevisions.apps")  # fmt: skip
        if named == "Recreate":
            return self._ask(kind, o, "swap", pods, n, leaves=pods, needs="replicasets.apps")
        wants = _sub(o, "spec", "replicas")
        wants = 1 if wants is None else wants
        asked = [
            1 if (has := _sub(r, "spec", "replicas")) is None else has
            for r in self.items("replicasets", _ns(o)) or []
            if _owned_by(r, "Deployment", o)
        ]
        return self._ask(
            kind, o, "surge", pods, n, down=_unavailable(rolling, wants) or 0,
            surge=_share(rolling.get("maxSurge"), "25%", wants, up=True) or 0, replicas=wants,
            old_asked=max(sum(asked), n), rollouts=sum(1 for a in asked if a), needs="replicasets.apps",
        )  # fmt: skip

    def _quota(self) -> None:
        from kube_noob import crowd, starts

        starts.unshown_of(self, self.asks)
        own, self.asks = starts.judge(self, self._secured(self.asks)), []
        returning, self.returning = self.returning, []
        self._ask_back(returning)
        asks, self.asks = [*own, *self._secured(self.asks)], []
        crowd.judge(self, asks)
        for ns in sorted({_ns(a.workload) for a in asks}):
            found = self.need("resourcequotas", ns, "whether a quota refuses the new pods is not known")
            if found:
                self._quota_in(ns, found, [a for a in asks if _ns(a.workload) == ns])

    def _space(self, ns: str) -> Obj | None:
        """A namespace, or None when it was not read. An account of one namespace may be let to read just that one."""
        found = self.items("namespaces")
        if found is None and isinstance(self.w, LiveWorld):
            found = self.w.one("namespaces", "Namespace", ns)
        return next((n for n in found or [] if _name(n) == ns), None)

    def _enforced(self, ns: str) -> podsecurity.Policy | None:
        """The Pod Security level of a namespace as it will be, or None when its labels were not read."""
        if ns in self.levels:
            return self.levels[ns]
        space = self._space(ns)
        return None if space is None else podsecurity.policy(_strings(_meta(space).get("labels")))[0]

    def _labels_not_read(self, ns: str) -> None:
        how = f" (the files need `kubectl get namespace {ns} -o yaml` as well)" if isinstance(self.w, FileWorld) else ""
        self.miss(f"the labels of namespace {ns} were not read{how}, so whether Pod Security lets new pods in is not "
                  "known")  # fmt: skip

    def _secured(self, asks: list[quota.Ask]) -> list[quota.Ask]:
        """The asks Pod Security lets through. What it does to the others is what a full quota does."""
        out = []
        for a in asks:
            ns = _ns(a.workload)
            again = a.kind == "Job" and a.how == "swap"  # asked for this alone (`_ask_back`)
            p = self._enforced(ns)
            if p is None:
                self._labels_not_read(ns)
            if p is None or p.level == "privileged":
                out += [] if again else [a]
                continue
            state, why, made = self._lets_ask(p, a)
            if state == "refused":
                refusing = quota.Refusing(f"Pod Security {p} does not allow them: {why}")
                try:
                    x = quota.answer(refusing, a, [a.pods[0] if a.pods else {}], _ready)
                    if made:  # those below its partition
                        x = quota.Answer(False, x.left + made, x.short - made, x.old, made, x.why)
                except quota.Unknown as exc:
                    self.miss(f"{refusing.why}. What becomes of {a.who} is not known: {exc}")
                    continue
                self._refused(a, x)
                continue
            if state == "unknown":
                self.miss(f"whether Pod Security {p} lets the new pods of {a.who} in is not known: {why}")
            out += [] if again else [a]
        return out

    def _lets_ask(self, p: podsecurity.Policy, a: quota.Ask) -> tuple[str, str, int]:
        """`lets_in` for the pods of one ask, and how many of them are made before the first that is refused."""
        was = self.edited.get((a.kind, _ns(a.workload), _name(a.workload)), (None, a.workload))[0]
        template, before = a.template, a.before
        if a.how == "more" and was is not None and template_of(was) != template:
            before = template_of(was)
        if a.how != "more" or a.kind not in {"Deployment", "StatefulSet"}:
            return (*self.lets_in(p, a.kind, a.workload, template, a.pods, before, a.leaves), 0)
        if a.kind == "Deployment":
            paused = _sub(a.workload, "spec", "paused") is True
            if a.pods and (paused or before is None):
                return (*self.made_again(p, a.kind, was or a.workload, a.pods, every=True, own=not paused), 0)
            return (*self.lets_in(p, a.kind, a.workload, template, a.pods, before), 0)
        # A new pod below the partition is made as the others there were, and one above it from the template.
        held = _sub(a.workload, "spec", "updateStrategy", "rollingUpdate", "partition") or 0
        have = _sub(a.workload, "spec", "replicas")
        low = min(a.count, max(0, held - (1 if have is None else have)))
        said = []
        if low:
            kept = [q for q in a.pods if _ordinal(q) < (_sub(a.workload, "spec", "ordinals", "start") or 0) + held]
            said.append(podsecurity.next_pod(p, None, kept[0] if kept else None, oldest=self._oldest()))
        if low < a.count:
            whole: Obj = {**a.workload, "spec": {**a.workload["spec"], "updateStrategy": {}}}
            said.append(self.lets_in(p, a.kind, whole, template, a.pods, before))
        if len(said) == 2 and said[0][0] == "fine" and said[1][0] == "refused":
            return (*said[1], low)
        if len(said) == 2 and said[0][0] == "refused" and _sub(a.workload, "spec", "podManagementPolicy") == "Parallel":
            return (*(said[0] if said[1][0] == "refused" else ("unknown", "some of them are refused")), 0)
        return (*next((x for s in ("refused", "unknown") for x in said if x[0] == s), said[-1]), 0)

    def lets_in(
        self, p: podsecurity.Policy, kind: str, owner: Obj, template: Any, pods: list[Obj], before: Any = None,
        leaves: list[Obj] | None = None,
    ) -> tuple[str, str]:  # fmt: skip
        """Whether a level lets the next pod of a workload in (`podsecurity.next_pod`). ``leaves`` are the pods that
        go, when it is only about those."""
        if p.level == "privileged":
            return "fine", ""
        ns, said = _ns(owner), []
        held = _sub(owner, "spec", "updateStrategy", "rollingUpdate", "partition") if kind == "StatefulSet" else None
        if held and before is None:
            # Below its partition a pod is made again as it was.
            first = (_sub(owner, "spec", "ordinals", "start") or 0) + held
            if kept := [q for q in leaves or pods if _ordinal(q) < first]:
                said.append(podsecurity.next_pod(p, None, kept[0], oldest=self._oldest()))
                pods = [q for q in pods if _ordinal(q) >= first]
                if not [q for q in leaves or pods if _ordinal(q) >= first]:
                    return said[0]
        pod, made_so = self._evidence(kind, owner, template if before is None else before, pods)
        said.append(podsecurity.next_pod(p, template, pod, before, made_so=made_so,
                                         altered=self._altered(ns, template), oldest=self._oldest()))  # fmt: skip
        return next((x for s in ("refused", "unknown") for x in said if x[0] == s), said[-1])

    def made_again(
        self, p: podsecurity.Policy, kind: str, owner: Obj, pods: list[Obj], every: bool = False, own: bool = True
    ) -> tuple[str, str]:
        """The same for a pod that is lost now. A Deployment has its ReplicaSets make them, each from its own template,
        also while it is paused. ``every`` asks for one answer that holds for all of them, and with ``own`` for the
        template it has now as well."""
        if kind != "Deployment" or not pods:
            return self.lets_in(p, kind, owner, template_of(owner), pods)
        sets = {_name(r): r for r in self.items("replicasets", _ns(owner)) or []}
        by: dict[str, list[Obj]] = {}
        for pod in pods:
            by.setdefault(str((_controller(pod) or {}).get("name")), []).append(pod)
        said = []
        for name, held in sorted(by.items()):
            made = sets.get(name) or {"metadata": {"namespace": _ns(owner), "name": name}}
            said.append(self.lets_in(p, "ReplicaSet", made, template_of(made), held))
        if every:
            said += [self.lets_in(p, kind, owner, template_of(owner), pods)] if own else []
            if len({state for state, _ in said}) > 1:
                return "unknown", "its ReplicaSets make pods of different templates, and some of them are refused"
        return next((x for s in ("refused", "unknown") for x in said if x[0] == s), said[-1])

    def _evidence(self, kind: str, owner: Obj, template: Any, pods: list[Obj]) -> tuple[Obj | None, bool | None]:
        """One of its pods, made from this template if there is one, and whether it was (None: not known)."""
        from kube_noob import change

        def plain(of: Any) -> Any:
            out = change.plain(of or {})
            (out.get("metadata", {}).get("labels") or {}).pop("pod-template-hash", None)
            return out

        status = _sub(owner, "status") or {}
        seen, meant = status.get("observedGeneration"), _meta(owner).get("generation")
        behind = seen is not None and meant is not None and seen != meant
        sets = {_name(r): r for r in self.items("replicasets", _ns(owner)) or []} if kind == "Deployment" else {}
        same: dict[str, bool] = {}

        def made_so(pod: Obj) -> bool | None:
            above = _controller(pod) or {}
            if kind == "Job" or (kind == "ReplicaSet" and _controller(owner) is not None):
                return True  # its template cannot change, or nobody but its Deployment changes it
            if kind == "Deployment" and (made := sets.get(name := str(above.get("name")))) is not None:
                if name not in same:
                    same[name] = plain(_sub(made, "spec", "template")) == plain(template)
                return same[name]
            if behind:
                return None
            if kind == "StatefulSet":
                has = _strings(_meta(pod).get("labels")).get("controller-revision-hash")
                return has == status["updateRevision"] if has and status.get("updateRevision") else None
            if kind == "DaemonSet":
                done, wants = status.get("updatedNumberScheduled"), status.get("desiredNumberScheduled")
                return True if done and done == wants else False if done == 0 else None
            return None

        found = [(p, made_so(p)) for p in pods]
        return next((x for want in (True, None, False) for x in found if x[1] is want), (None, None))

    def _altered(self, ns: str, template: Any) -> str:
        """What changes the pods of a namespace on their way in, as far as it is seen."""
        key = ns, frozenset(_strings(_sub(template, "metadata", "labels")).items())
        if key not in self._alters:
            self._alters[key] = self._alters_now(ns, template)
        return self._alters[key]

    def _alters_now(self, ns: str, template: Any) -> str:
        if self._mutated(ns, {"metadata": _sub(template, "metadata")}):
            return podsecurity.ANYTHING
        spaces = self.items("namespaces") or [s for s in [self._space(ns)] if s is not None]
        on_openshift = any(k.startswith("openshift.io/sa.scc.") for s in spaces
                           for k in _strings(_meta(s).get("annotations")))  # fmt: skip
        return podsecurity.FILLS if on_openshift else ""

    def _oldest(self) -> int:
        """The oldest version the API server can be of: no kubelet may be newer than it."""
        if self._floor:
            return self._floor
        told = [re.match(r"v1\.([0-9]{1,4})", str(_sub(n, "status", "nodeInfo", "kubeletVersion")))
                for n in self.items("nodes") or []]  # fmt: skip
        self._floor = max((int(m[1]) for m in told if m), default=podsecurity.OLDEST)
        return self._floor

    def _next_pod(self, ns: str, template: Any, pods: list[Obj], before: Any = None) -> list[Obj]:
        def ranges() -> list[Obj]:
            got = self.items("limitranges", ns)
            if got is None:
                raise quota.Unknown(f"the LimitRanges in {ns} could not be read")
            return got

        return quota.shapes(template, pods, ranges, before)

    def _quota_in(self, ns: str, found: list[Obj], asks: list[quota.Ask]) -> None:
        leaving = [p for p in self.pods(ns) if _meta(p).get("deletionTimestamp")
                   and _sub(p, "status", "phase") not in {"Succeeded", "Failed"}]  # fmt: skip
        like = []
        try:
            q = quota.Quotas(found, leaving)
            for a in asks:
                like.append(self._next_pod(ns, a.template, a.pods, a.before))
        except quota.Unknown as exc:
            self.miss(f"whether a quota in {ns} lets the new pods in is not known: {exc}")
            return

        def waiting() -> list[str]:
            return self._waiting(ns, asks)

        said = quota.together(q, asks, like, _ready, waiting)
        for why in said.unknown:
            self.miss(why)
        if said.crowded:
            self.crowded = True
            self.out.refuses.append(f"not all of the new pods of {', '.join(a.who for a in asks)}: {said.crowded}")
            return
        for a, pods, alone in zip(asks, like, said.answers, strict=True):
            if alone is None:
                continue
            x = alone
            if x.waits:
                self.out.notes.append(
                    f"the restart of {a.who} has no room for all the pods it starts first: it gets through as its old "
                    "pods go, and the pauses between tries double, so it can take a quarter of an hour"
                )
            if x.ok and not a.pods and q.limits(pods[0]) and self._mutated(ns, pods[0]):
                self.miss(f"a mutating webhook may change what the pods of {a.who} ask for, and none of them runs to "
                          "show it, so whether a quota lets them in is not known")  # fmt: skip
            claims = _sub(a.workload, "spec", "volumeClaimTemplates") if a.how == "more" else None
            if claims:
                try:
                    got = q.claims(claims, functools.partial(self._claims_there, a, claims), a.count)
                except quota.Unknown as exc:
                    self.miss(f"whether a quota lets the claims of {a.who} in is not known: {exc}")
                    continue
                if got.n < a.count and got.n <= x.made:
                    x = quota.Answer(False, len(a.pods) + got.n, a.count - got.n, 0, got.n, got.why)
            if not x.ok:
                self._refused(a, x)

    def _claims_there(self, ask: quota.Ask, templates: Any, nth: int) -> bool:
        """Whether the claims of the nth further pod of a StatefulSet are there from before."""
        found = self.items("persistentvolumeclaims", _ns(ask.workload))
        if found is None:
            raise quota.Unknown("the claims that are there already could not be read")
        have = {_name(c) for c in found}
        first = _sub(ask.workload, "spec", "ordinals", "start") or 0
        at = first + (_sub(ask.workload, "spec", "replicas") or 0) + nth
        mine = [f"{_name(t)}-{_name(ask.workload)}-{at}" in have for t in templates]
        if any(mine) and not all(mine):
            raise quota.Unknown(f"some of the claims of its pod {at} are there and some are not")
        return all(mine)

    def _waiting(self, ns: str, asks: list[quota.Ask]) -> list[str]:
        """The workloads that run fewer pods than they ask for, besides the ones this is about."""
        mine = {(a.kind, _name(a.workload)) for a in asks}
        running = self._running(ns, _controller)
        # What a ReplicationController asks for is not read, so one that runs a pod may want more of them.
        out = [f"{k} {ns}/{n} (its size is not read)" for k, n in sorted(running)
               if k == "ReplicationController" and (k, n) not in mine]  # fmt: skip
        for o in self.need("jobs", ns, "whether a Job waits for room under the quota is not known"):
            left = _still_wanted(o)
            if left is None or left > len(running.get(("Job", _name(o)), ())):
                out.append(f"Job {ns}/{_name(o)}")
        for plural, kind in (("replicasets", "ReplicaSet"), ("statefulsets", "StatefulSet")):
            for o in self.need(plural, ns, "whether another workload waits for room under the quota is not known"):
                above = _controller(o) or {}
                if (kind, _name(o)) in mine or (above.get("kind"), above.get("name")) in mine:
                    continue
                wants = _sub(o, "spec", "replicas")
                if len(running.get((kind, _name(o)), ())) < (1 if wants is None else wants):
                    out.append(f"{kind} {ns}/{_name(o)}")
        for o in self.items("daemonsets", ns) or []:
            wants, has = _sub(o, "status", "desiredNumberScheduled"), _sub(o, "status", "currentNumberScheduled")
            if ("DaemonSet", _name(o)) not in mine and isinstance(wants, int) and wants > (has or 0):
                out.append(f"DaemonSet {ns}/{_name(o)}")
        return out

    def _mutated(self, ns: str, pod: Obj) -> bool:
        from kube_noob import webhooks

        cluster = webhooks.Cluster(self.w)
        hooks = cluster.hooks()
        labels = _strings(_meta(pod).get("labels"))
        return hooks is None or any(
            h.kind.startswith("Mutating") and cluster.starts(h, ns, labels) is not False for h in hooks
        )

    def _refused(self, a: quota.Ask, x: quota.Answer, where: str = "refuses") -> None:
        """What a quota does to one workload: how many pods it is left with, and which are gone for good. ``where`` is
        the list it is said in: a pod that waits for a node or a ConfigMap is made, and of no more use."""
        into: list[str] = getattr(self.out, where)
        self.pending |= where != "refuses"
        top = _controller(a.workload) if a.kind == "ReplicaSet" else None
        kind, name = (str(top.get("kind")), str(top.get("name"))) if top else (a.kind, _name(a.workload))
        ns, again = _ns(a.workload), "made again" if where == "refuses" else "replaced by one that gets ready"
        now = len(self._running(ns, self._top).get((kind, name), ()))
        left = self.short.get((ns, kind, name), now) + x.left - len(a.pods)
        self.short[(ns, kind, name)] = left
        if a.how == "more":
            into.append(f"{a.who} asks for {_count(now + a.count, 'pod')} and runs {left}: {x.why}")
            return
        turned = {id(p) for p in a.pods}
        self.turned = [p for p in self.turned if id(p) not in turned]
        self.rolling = [r for r in self.rolling if not any(id(p) in turned for p in r[0])]
        if (says := self.rollouts.pop(id(a), None)) in self.out.replaces:
            self.out.replaces.remove(says)
        if a.how == "swap":
            if x.short == len(a.leaves):
                for p in a.leaves:
                    self.replaced.pop((_ns(p), _name(p)), None)
                self.stop(a.leaves)
            else:
                self.less.append((a.leaves, x.short, False))
            one = _names(a.leaves) if len(a.leaves) == 1 else f"{x.short} of {_count(len(a.leaves), 'pod')} of {a.who}"
            into.append(f"{one} {'is' if x.short == 1 else 'are'} not {again}: {x.why}")
        else:
            for p in a.pods:
                self.replaced.pop((_ns(p), _name(p)), None)
            if a.kind == "StatefulSet" and x.first:
                self.stop(a.pods[:1])
            elif x.short:
                self.less.append((a.pods, x.short, True))
            after = f"stops with {x.old} old and {x.made} new pods" if a.how == "surge" else "does not get through"
            less = f", {x.short} fewer than now" if x.short else ", and the old pods keep running"
            into.append(f"the restart of {a.who} {after}{less}: {x.why}")
        if left == 0:
            self.out.ends.append(f"{kind} {ns}/{name} is left with no pod ({now} now)")

    # an edit of a quota: nothing stops now, and what is lost later may not come back

    def apply(self) -> None:
        from kube_noob import edits

        if self.args.positional:
            raise _NotRead("it names something besides its files")
        edits.apply(self, self.documents)

    def patch(self) -> None:
        from kube_noob import edits

        edits.patch(self)

    def label(self) -> None:
        from kube_noob import edits

        edits.label(self)

    def set_image(self) -> None:
        from kube_noob import edits

        edits.set_image(self)

    def create(self) -> None:
        pos = self.args.positional
        if len(pos) != 2 or (_KINDS.get(pos[0].lower()) or ("", "", ""))[1] != "ResourceQuota":
            raise _NotRead("of `create` only `create quota NAME` is modelled")
        hard = {}
        for part in filter(None, self.args.flags.get("--hard", "").split(",")):
            k, eq, v = part.partition("=")
            if not eq or not k.strip() or not v.strip():
                raise _NotRead(f"{part[:40]!r} in --hard is not a resource and an amount")
            hard[k.strip()] = v.strip()
        self.need("resourcequotas", self.ns, f"whether a quota named {pos[1]} is there already is not known")
        if any(_name(o) == pos[1] for o in self.items("resourcequotas", self.ns) or []):
            self.out.blocks.append(f"ResourceQuota {self.ns}/{pos[1]} exists already, so the API server refuses it")
            return
        scopes = [s.strip() for s in self.args.flags.get("--scopes", "").split(",") if s.strip()]
        made = {"metadata": {"name": pos[1], "namespace": self.ns}, "spec": {"hard": {}, "scopes": scopes}}
        self._edit_quota(made, hard, there=False)
        self.changes.append(("ResourceQuota", None, {**made, "spec": {"hard": hard, "scopes": scopes}}))

    def _edit_quota(self, o: Obj, hard: dict[str, Any], there: bool) -> Obj | None:
        """What an edit of a quota does. Returns the quota as it will be, or None when that is not known."""
        who, ns = f"ResourceQuota {_ns(o)}/{_name(o)}", _ns(o)
        found = self.items("resourcequotas", ns)
        if found is None:
            return None
        running = self.pods(ns)
        try:
            before = quota.Quotas(found)
            then = quota.edited(o, hard, running)
            after = quota.Quotas([then if _name(q) == _name(o) else q for q in found] + ([] if there else [then]))
        except quota.Unknown as exc:
            self.miss(f"what {who} lets in after this is not known: {exc}")
            return None
        self.managed(o, who)
        self.out.notes += [f"{who} is over its own limit then, and nothing is stopped for it: {x}"
                           for x in after.over(_name(o))]  # fmt: skip
        for kind, owner, template, pods in self._makers(ns):
            whose = f"{kind} {ns}/{_name(owner)}"
            lost = [(p, 1) for p in pods[:1]]
            level = self._enforced(ns)
            if level is not None and self.made_again(level, kind, owner, pods)[0] == "refused":
                if ns in self.before_that:
                    continue  # it comes with this command, which says so (kube_noob.edits)
                self.out.notes.append(f"{whose}: Pod Security {level} refuses its next pod, before this change as well")
                continue
            try:
                like = self._next_pod(ns, template, pods)
                got = after.fit(like, lost, 1)
                if got.n and not pods and after.limits(like[0]) and self._mutated(ns, like[0]):
                    raise quota.Unknown("a mutating webhook may change what its pods ask for, and none runs to show it")
                if got.n:
                    if kind == "Deployment" and not after.fit(like, [], 1).n and before.fit(like, [], 1).n:
                        self.out.notes.append(f"{whose} has no room for one more pod then, so an update that starts "
                                              "the new pod first does not get through")  # fmt: skip
                    continue
                already = not before.fit(like, lost, 1).n
            except quota.Unknown as exc:
                self.miss(f"whether {whose} can still make its pods after this is not known: {exc}")
                continue
            says = "its next run is refused" if kind == "CronJob" else "a pod that is lost is not made again"
            if already:
                self.out.notes.append(f"{whose}: {says}, before this change as well: {got.why}")
            else:
                self.out.later.append(f"{whose}: {says}: {got.why}")
        return then

    def _makers(self, ns: str) -> Iterable[tuple[str, Obj, Any, list[Obj]]]:
        """What makes pods in a namespace, each with its template and its pods. One that runs none makes none again."""
        for (kind, name), pods in sorted(self._running(ns, self._top).items()):
            if kind == "Job" or _controller(pods[0]) is None:
                continue
            owner = self._workload(ns, kind, name)
            if owner is None and kind in {"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet"}:
                self.miss(f"{kind} {ns}/{name} could not be read, so what its next pod asks for is not known")
            made_up: Obj = {"metadata": {"namespace": ns, "name": name}}
            yield kind, owner or made_up, _sub(owner, "spec", "template"), pods
        for o in self.need("cronjobs", ns, "whether the next run of a CronJob is let in is not known"):
            if _sub(o, "spec", "suspend") is not True:
                yield "CronJob", o, _sub(o, "spec", "jobTemplate", "spec", "template"), []

    def _top(self, pod: Obj) -> tuple[str, str, str]:
        ns, above = _ns(pod), _controller(pod) or {}
        if above.get("kind") == "ReplicaSet":
            if ns not in self._sets:
                self._sets[ns] = {_name(r): r for r in self.items("replicasets", ns) or []}
            above = _controller(self._sets[ns].get(str(above.get("name"))) or {}) or above
        return ns, str(above.get("kind")), str(above.get("name"))

    def follow(self) -> None:
        self._quota()
        if self.coming or self.relabelled:
            from kube_noob import edits

            edits.reroute(self)
        self._claims()
        self._services()
        self._floors()
        self._admission()
        for k in self.stopped:
            self.out.stops.append(f"{k[0]}/{k[1]}")
        for k in self.replaced:
            self.out.replaces.append(f"{k[0]}/{k[1]}")

    def _claims(self) -> None:
        claims = {(_ns(o), _name(o)): o for kind, o in self.gone if kind == "PersistentVolumeClaim"}
        # A generic ephemeral volume's claim is owned by its pod, and goes with it.
        for key, pod in {**self.stopped, **self.replaced}.items():
            volumes = _sub(pod, "spec", "volumes")
            if isinstance(volumes, list) and any(isinstance(v, dict) and "ephemeral" in v for v in volumes):
                for c in self.need("persistentvolumeclaims", key[0], "which volumes go with the pods is not known"):
                    if _owned_by(c, "Pod", pod):
                        claims[(_ns(c), _name(c))] = c
        if not claims:
            return
        volumes_read = self.need("persistentvolumes", None, "whether the data is deleted or kept is not known")
        by_name = {_name(v): v for v in volumes_read}
        readable = self.items("persistentvolumes") is not None
        for (ns, name), c in sorted(claims.items()):
            bound = _sub(c, "spec", "volumeName")
            if not bound:
                continue  # never bound, so it holds no data
            volume = by_name.get(str(bound))
            if volume is None:
                if readable:
                    self.miss(
                        f"the volume of claim {ns}/{name} was not found, so whether its data is kept is not known"
                    )
                continue
            size = _sub(volume, "spec", "capacity", "storage") or "unknown size"
            policy = _sub(volume, "spec", "persistentVolumeReclaimPolicy")
            if policy in {"Delete", "Retain"} and (ns, name) not in self.held:
                (self.lost if policy == "Delete" else self.kept).append(volume)
            if policy == "Delete":
                self.out.destroys.append(f"the volume of claim {ns}/{name} ({size}): its reclaim policy is Delete")
            elif policy == "Retain":
                self.out.notes.append(f"the volume of claim {ns}/{name} ({size}) is kept, but released from its claim")
            else:
                self.miss(
                    f"the volume of claim {ns}/{name} has reclaim policy {str(policy)[:20]}, which this does not model"
                )

    def _services(self) -> None:
        deleted = {(_ns(o), _name(o)) for kind, o in self.gone if kind == "Service"}
        touched = {k[0] for k in self.stopped} | {k[0] for k in self.replaced} | {k[0] for k in deleted}
        touched |= {_ns(p) for pods, _, _ in self.less for p in pods} | {
            _ns(p) for pods, _ in self.rolling for p in pods
        }
        touched |= {k[0] for k in (*self.leaves, *self.joins, *self.gaps)}
        dark: dict[Key, bool] = {}
        for ns in sorted(touched):
            pods = [p for p in self.pods(ns) if _active(p)]
            for s in self.need("services", ns, "whether a Service loses its last endpoint is not known"):
                state = self._service(s, ns, pods, (ns, _name(s)) in deleted)
                if state is not None:
                    dark[(ns, _name(s))] = state
        self.dark = dark
        for ns in sorted({k[0] for k in dark}):
            self._fronts(ns, {k[1]: v for k, v in dark.items() if k[0] == ns})

    def _service(self, s: Obj, ns: str, pods: list[Obj], deleted: bool) -> bool | None:
        """True when the Service is left with nothing, False when only until pods are replaced, None otherwise."""
        who = f"Service {ns}/{_name(s)}"
        if _sub(s, "spec", "type") == "ExternalName":
            if deleted:
                self.out.breaks.append(f"{who} is deleted; it named an outside host")
            return True if deleted else None
        selector = _strings(_sub(s, "spec", "selector"))
        if not selector:
            if deleted:
                self.out.breaks.append(f"{who} is deleted; its endpoints are set by hand")
            return True if deleted else None
        if any(_REDACTED in v for v in selector.values()):
            self.miss(f"{who} has a selector this cannot read")
            return None
        behind = [p for p in pods if selector.items() <= _strings(_meta(p).get("labels")).items()]
        any_state = _sub(s, "spec", "publishNotReadyAddresses") is True
        states = {(_ns(p), _name(p)): True if any_state else _ready(p) for p in behind}
        leaving = [k for k in states if k in self.stopped or k in self.replaced]
        shrinking = [x for x in self.less if any((_ns(p), _name(p)) in states for p in x[0])]
        rolling = [
            (sum(1 for p in x[0] if states.get((_ns(p), _name(p)))), x[1])
            for x in self.rolling
            if any((_ns(p), _name(p)) in states for p in x[0])
        ]
        away, gap = self.leaves.get((ns, _name(s)), set()), (ns, _name(s)) in self.gaps
        if not deleted and not leaving and not shrinking and not rolling and not away and not gap:
            return None
        if any(v is None for v in states.values()):
            self.miss(f"whether the pods behind {who} are ready is not recorded")
            return None
        before = sum(1 for v in states.values() if v)
        if deleted:
            if before:
                self.out.breaks.append(
                    f"{who} is deleted while {_count(before, 'pod')} {'answers' if before == 1 else 'answer'} on it"
                )
                return True
            return None
        if not before:
            return None  # it answered nobody before
        after = sum(
            1 for k, v in states.items() if v and k not in self.stopped and k not in self.stuck and k not in away
        )
        new = self.joins.get((ns, _name(s)), set())
        after += len(new)
        for group, gone, unready_first in shrinking:
            mine = [(_ns(p), _name(p)) for p in group]
            ready = sum(1 for k in mine if states.get(k))
            after -= min(ready, max(0, gone - (len(mine) - ready)) if unready_first else gone)
        if after <= 0:
            self.out.breaks.append(f"{who} loses its last ready endpoint ({before} now)")
            return True
        if gap:
            self.out.interrupts.append(f"{who} finds none of the pods that run now, until a new one is ready")
            return False
        steady = sum(1 for k, v in states.items() if v and k not in self.stopped and k not in self.replaced)
        steady -= sum(min(ready, down) for ready, down in rolling)
        if steady <= 0 and self._leave_in_turn(ns, behind):
            return None
        if steady <= 0 and (self.replaced or rolling):
            self.out.interrupts.append(f"{who} has no ready endpoint until a replacement pod is ready")
            return False
        if after < before:
            self.out.reduces.append(f"{who} goes from {before} to {after} ready endpoints")
        return None

    def _leave_in_turn(self, ns: str, behind: list[Obj]) -> bool:
        """Whether a budget keeps one of a Service's pods ready all through a drain: it wants at least one of pods that
        are all behind the Service, and the eviction API takes none below that."""
        if self.args.verb != "drain" or _on(self.args, "--disable-eviction"):
            return False
        mine = {(_ns(p), _name(p)) for p in behind}
        for b in self.items("poddisruptionbudgets", ns) or []:
            wants = _sub(b, "status", "desiredHealthy")
            if not isinstance(wants, int) or isinstance(wants, bool) or wants < 1:
                continue
            guards = [p for p in self.pods(ns) if _active(p) and selects(
                _sub(b, "spec", "selector"), _strings(_meta(p).get("labels")))]  # fmt: skip
            if guards and all((_ns(p), _name(p)) in mine for p in guards):
                return True
        return False

    def _fronts(self, ns: str, dark: dict[str, bool]) -> None:
        for resource, kind, backends, host in _FRONTS:
            for f in self.items(resource, ns) or []:
                hit = sorted(n for n in backends(f) if n in dark)
                if hit:
                    says = f"{kind} {ns}/{_name(f)} ({host(f)}) sends traffic to {', '.join(hit)}"
                    (self.out.breaks if any(dark[n] for n in hit) else self.out.interrupts).append(says)

    def _admission(self) -> None:
        """What an admission webhook does to this command, and this command to an admission webhook."""
        from kube_noob import webhooks

        if self.dark:
            found, missing = webhooks.consequences(self.w, self.dark)
            for for_good, says in found:
                (self.out.breaks if for_good else self.out.interrupts).append(says)
            for m in missing:
                self.miss(m)
        again = [*self.replaced.values(), *self.started]
        if again:
            now = webhooks.refused_now(self.w, again)
            self.out.breaks += now.refuses
            self.refused = bool(now.refuses)
            for m in now.may_refuse:
                self.miss(m)
            # Many may not list webhooks, or read the namespace of one: said, and no reason to withhold the rest.
            self.out.notes += [f"not known: {m}" for m in now.not_read]

    def _floors(self) -> None:
        """A deletion or a scale-down is not held back by a disruption budget, so going under one is said here."""
        if any(kind == "Namespace" for _, kind, _ in _safe_targets(self.args)):
            return  # the budgets go with the namespace
        for ns in sorted({k[0] for k in self.stopped} | {_ns(p) for pods, _, _ in self.less for p in pods}):
            for b in self.need("poddisruptionbudgets", ns, "whether a disruption budget is broken is not known"):
                floor, healthy = _sub(b, "status", "desiredHealthy"), _sub(b, "status", "currentHealthy")
                if not isinstance(floor, int) or not isinstance(healthy, int) or floor <= 0:
                    continue
                gone = sum(1 for p in self.stopped.values() if _ns(p) == ns and _ready(p) and self._selected(b, p))
                for pods, k, _ in self.less:
                    if pods and _ns(pods[0]) == ns and self._selected(b, pods[0]):
                        gone += k
                if gone and healthy - gone < floor <= healthy:
                    self.out.breaks.append(
                        f"PodDisruptionBudget {ns}/{_name(b)} asks for {floor} healthy pods and {healthy - gone} "
                        "remain (a budget does not stop a scale or a delete)"
                    )


def managed_by(o: Obj) -> str:
    """The GitOps tool that sets an object to what a repository says, or ""."""
    marks = {**_strings(_meta(o).get("labels")), **_strings(_meta(o).get("annotations"))}
    if "argocd.argoproj.io/tracking-id" in marks or "argocd.argoproj.io/instance" in marks:
        return "Argo CD"
    return "Flux" if any(k.endswith("toolkit.fluxcd.io/name") for k in marks) else ""


def leaves_unasked(budget: Obj, pod: Obj) -> bool:
    """Whether the eviction API lets a pod that is not ready go without taking from the budget: always with
    ``AlwaysAllow``, and else while the pods that are ready are as many as the budget wants (eviction.go, v1.35.0)."""
    if _ready(pod) is not False:
        return False
    if _sub(budget, "spec", "unhealthyPodEvictionPolicy") == "AlwaysAllow":
        return True
    healthy, wanted = (_sub(budget, "status", k) for k in ("currentHealthy", "desiredHealthy"))
    return isinstance(healthy, int) and isinstance(wanted, int) and healthy >= wanted > 0


def never_allows(budget: Obj) -> str:
    """Why a budget lets no ready pod go even when all of them are ready, or "" when it may."""
    conditions = _sub(budget, "status", "conditions")
    for c in conditions if isinstance(conditions, list) else []:
        if isinstance(c, dict) and c.get("type") == "DisruptionAllowed" and c.get("reason") == "SyncFailed":
            return f"its controller cannot work it out: {str(c.get('message'))[:120]}"
    expected, wanted = (_sub(budget, "status", k) for k in ("expectedPods", "desiredHealthy"))
    if isinstance(expected, int) and isinstance(wanted, int) and 0 < expected <= wanted:
        return f"it wants {wanted} ready and there are to be {expected}"
    return ""


def _safe_targets(args: _Args) -> list[tuple[str, str, str]]:
    if args.verb not in {"delete", "label", "patch"}:
        return []
    try:
        return _targets(args)
    except _NotRead:
        return []


def _equality(text: str) -> dict[str, str]:
    out = {}
    for part in text.split(","):
        m = re.match(r"\s*([\w./-]+)\s*==?\s*([\w.-]*)\s*\Z", part)
        if m is None:
            raise _NotRead(f"the selector {text[:40]!r} is more than key=value pairs")
        out[m.group(1)] = m.group(2)
    return out


def _ordinal(pod: Obj) -> int:
    tail = _name(pod).rsplit("-", 1)[-1]
    return int(tail) if tail.isascii() and tail.isdigit() and len(tail) < 12 else -1


def _unavailable(rolling: Any, replicas: Any) -> int | None:
    """How many pods of a Deployment a rolling update may take down at once (deployment util ResolveFenceposts: the
    surge rounds up, the unavailable down, and when both are 0 one pod may go)."""
    total = 1 if replicas is None else replicas
    if not isinstance(rolling, dict) or not isinstance(total, int):
        return None

    down = _share(rolling.get("maxUnavailable"), "25%", total, up=False)
    surge = _share(rolling.get("maxSurge"), "25%", total, up=True)
    if down is None or surge is None:
        return None
    return 1 if down == 0 and surge == 0 else down


def _share(value: Any, default: str, total: int, *, up: bool) -> int | None:
    """An IntOrString: a count, or a percentage of ``total``."""
    value = default if value is None else value
    if isinstance(value, int) and not isinstance(value, bool):
        return value if value >= 0 else None
    m = re.match(r"(\d{1,3})(%?)\Z", str(value))
    if m is None:
        return None
    if not m.group(2):
        return int(m.group(1)) if value == default else None  # the API takes "2" for no count
    share = int(m.group(1)) * total / 100
    return math.ceil(share) if up else math.floor(share)


def _daemons_down(rolling: Obj, nodes: int) -> int | None:
    """How many pods of a DaemonSet a rolling update takes down at once: both values round up, 1 by default, and with
    a surge the old pod stays until the new one is ready (daemon util UnavailableCount and SurgeCount)."""
    surge = _share(rolling.get("maxSurge"), "0", nodes, up=True)
    down = _share(rolling.get("maxUnavailable"), "1", nodes, up=True)
    if surge is None or down is None:
        return None
    return 0 if surge else max(1, down)


def _ingress_backends(o: Obj) -> set[str]:
    out = {_sub(o, "spec", "defaultBackend", "service", "name")}
    for r in _sub(o, "spec", "rules") or []:
        for p in _sub(r, "http", "paths") or []:
            out.add(_sub(p, "backend", "service", "name"))
    return {str(n) for n in out if n}


def _ingress_host(o: Obj) -> str:
    hosts = [str(r["host"]) for r in _sub(o, "spec", "rules") or [] if isinstance(r, dict) and r.get("host")]
    return ", ".join(hosts[:3]) or "any host"


def _route_backends(o: Obj) -> set[str]:
    out = {_sub(o, "spec", "to", "name")}
    out |= {_sub(b, "name") for b in _sub(o, "spec", "alternateBackends") or []}
    return {str(n) for n in out if n}


def _http_backends(o: Obj) -> set[str]:
    out = set()
    for r in _sub(o, "spec", "rules") or []:
        for b in _sub(r, "backendRefs") or []:
            if isinstance(b, dict) and b.get("kind", "Service") == "Service" and b.get("namespace", _ns(o)) == _ns(o):
                out.add(str(b.get("name")))
    return out


def _http_host(o: Obj) -> str:
    return ", ".join(str(h) for h in _sub(o, "spec", "hostnames") or ["any host"])


_FRONTS: tuple[tuple[str, str, Callable[[Obj], set[str]], Callable[[Obj], str]], ...] = (
    ("ingresses", "Ingress", _ingress_backends, _ingress_host),
    ("routes", "Route", _route_backends, lambda o: str(_sub(o, "spec", "host") or "no host")),
    ("httproutes", "HTTPRoute", _http_backends, _http_host),
)


def _still_wanted(job: Obj) -> int | None:
    """How many pods a Job runs at once now, or None when that cannot be read."""
    if _sub(job, "spec", "suspend") is True:
        return 0
    for c in _sub(job, "status", "conditions") or []:
        if isinstance(c, dict) and str(c.get("type")) in {"Complete", "Failed", "SuccessCriteriaMet", "FailureTarget"}:
            return 0
    at_once, whole, done = _sub(job, "spec", "parallelism"), _sub(job, "spec", "completions"), _sub(
        job, "status", "succeeded")  # fmt: skip
    if any(v is not None and not isinstance(v, int) for v in (at_once, whole, done)):
        return None
    at_once = 1 if at_once is None else at_once
    if whole is None and done:
        return 0  # a work queue starts no more pods once one of them succeeded
    return int(at_once if whole is None else min(at_once, whole - (done or 0)))


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _names(pods: list[Obj]) -> str:
    named = [f"{_ns(p)}/{_name(p)}" for p in pods[:3]]
    return ", ".join(named) + (f" and {len(pods) - 3} more" if len(pods) > 3 else "")


# -- the answer ---------------------------------------------------------------------------------------------------


def _shown(command: str) -> str:
    """The line as it may be printed: a credential's value never appears, by verify's own rule."""
    from kube_noob.verify import _redact

    line = shell.parse(command)
    if line.opaque or not line.commands:
        return "(a line this could not read)"
    # What a value of a chart is for is not known, so none of them is shown.
    return " ; ".join(_VALUES.sub(r"\1***", _redact(c)) for c in line.commands)[:400]


_VALUES = re.compile(r"(--(?:set(?:-string|-json|-literal|-file)?|description)(?:=|\s+))(?:'[^']*'|\"[^\"]*\"|\S+)")


#: The text of the files a command names, or a ValueError that says why one cannot be read.
Files = Callable[[list[str]], list[str]]
OpenWorld = Callable[[str | None], tuple[World, str | None, str | None]]


def plan(command: str, open_world: OpenWorld, files: Files | None = None) -> dict[str, Any]:
    """The answer for one command line. ``open_world`` takes the context the command names (None for the current
    one) and returns the objects, the context they came from and its default namespace."""
    return study(command, open_world, files)[0]


def _parsed(texts: Iterable[str]) -> list[Obj]:
    from kube_noob.yamlio import load_documents

    out = []
    for text in texts:
        try:
            docs = load_documents(text)
        except KubeNoobError:
            raise _NotRead("one of its files is not YAML this can read") from None
        if any(not isinstance(d.data, dict) for d in docs):
            raise _NotRead("one of its files holds something else than objects")
        out += [d.data for d in docs]
    return out


def _documents(cmd: _Command, files: Files | None) -> list[Obj]:
    if not cmd.args.files:
        raise _NotRead("it names no file")
    if cmd.stdin is not None:
        texts = [cmd.stdin]
    elif files is None or "-" in cmd.args.files:
        raise _NotRead("its files are not read here")
    else:
        try:
            texts = files(cmd.args.files)
        except ValueError as exc:
            raise _NotRead(str(exc)) from None
    return _parsed(texts)


def study(
    command: str, open_world: OpenWorld, files: Files | None = None, strict: bool = False,
    release: tuple[str, str] | None = None,
) -> tuple[dict[str, Any], _Model | None]:  # fmt: skip
    """``plan`` with the model behind the answer, or None when the command could not be modelled at all. ``strict``
    also asks whether the new pods start: where nothing shows it, that is no allow. ``release`` is, for `helm upgrade`,
    what the chart makes and what the release has now."""
    from kube_noob import releases
    from kube_noob.debug.cluster import keeping_applied
    from kube_noob.sanitize import visible

    out = Impact()
    context: str | None = None
    namespace: str | None = None
    source = "nothing was read"
    unread: dict[str, str] = {}
    model: _Model | None = None
    try:
        cmd = read_command(command)
        if cmd.args.verb == "upgrade" and release is None:
            raise _NotRead(releases.HOW)
        world, context, default = open_world(cmd.context)
        source, unread = world.source, world.unread
        kinds = {kind for _, kind, _ in _safe_targets(cmd.args)}
        cluster_wide = cmd.args.verb == "drain" or bool(kinds and kinds <= _CLUSTER_WIDE)
        namespace = cmd.namespace or default
        documents = _documents(cmd, files) if cmd.args.verb == "apply" else []
        placed = bool(documents) and all(d.get("kind") in _CLUSTER_WIDE or _sub(d, "metadata", "namespace")
                                         for d in documents)  # fmt: skip
        if namespace is None and not cluster_wide and not placed:
            raise _NotRead("it names no namespace and the current one is not known: add -n NAMESPACE")
        model = _Model(world, cmd.args, namespace or "default")
        out = model.out
        with keeping_applied(managers=cmd.args.verb in {"apply", "upgrade"}):
            if cmd.args.verb == "apply":
                model.documents = [model.mask(o) for o in documents]
            if cmd.args.verb == "upgrade" and release is not None:
                new, old = ([model.mask(o) for o in _parsed([text])] for text in release)
                releases.upgrade(model, new, old)
            else:
                getattr(model, cmd.args.verb)()
        model.follow()
    except _NotRead as exc:
        out.missing.insert(0, f"this command is not planned: {exc}")
        model = None
    if strict:
        out.missing += [f"whether the new pods start: {why}" for why in out.unshown]
    harm = bool(
        out.ends
        or out.breaks
        or out.interrupts
        or out.strands
        or out.destroys
        or out.blocks
        or out.refuses
        or out.pushes
        or out.later
        or out.loses
        or out.grants
        or out.opens
        or out.fights
        or out.undoes
        or out.fails
        or out.traps
    )
    verdict = "deny" if harm else ("not-determined" if out.missing else "allow")

    def clean(values: list[str]) -> list[str]:
        return [visible(v) for v in dict.fromkeys(values)]

    result = {
        "verdict": verdict,
        "command": _shown(command),
        "source": source,
        "context": context,
        "namespace": namespace,
        **{
            k: clean(getattr(out, k))
            for k in (
                "deletes",
                "ends",
                "stops",
                "replaces",
                "breaks",
                "interrupts",
                "strands",
                "destroys",
                "blocks",
                "refuses",
                "fails",
                "traps",
                "pushes",
                "later",
                "loses",
                "grants",
                "opens",
                "fights",
                "undoes",
                "reduces",
                "unshown",
                "notes",
            )
        },
        **(
            {"connections": {"closed": model.closed, "opened": model.opened}}
            if model is not None and (model.closed or model.opened)
            else {}
        ),
        **({"access": _access(model)} if model is not None and (model.unbound or model.bound) else {}),
        "notDetermined": clean(out.missing),
        "notRead": [{"what": visible(k), "why": visible(v)} for k, v in sorted(unread.items())],
        "limits": LIMITS,
    }
    return result, model


def _access(m: _Model) -> dict[str, Any]:
    from kube_noob.sanitize import visible

    def clean(row: Obj) -> Obj:
        rights = [{k: visible(v) for k, v in r.items()} for r in row["rights"]]
        return {"account": visible(row["account"]), "says": visible(row["says"]), "rights": rights}

    return {"lost": [clean(r) for r in m.unbound], "gained": [clean(r) for r in m.bound]}


LIMITS = [
    "It is a reading of one moment: anything that changes before the command runs is not in it.",
    "Clients that reach pods without a Service, and other clusters that depend on this one, are not seen.",
]


def exit_code(result: dict[str, Any]) -> int:
    """AGENTS.md's table: 1 a verdict that is not a pass, 5 none was reached."""
    return {"allow": 0, "deny": 1}.get(str(result["verdict"]), 5)


_SECTIONS = (
    ("blocks", "blocked by"),
    ("destroys", "destroys data"),
    ("breaks", "breaks"),
    ("interrupts", "interrupts"),
    ("strands", "leaves pods with no node (Pending until one that takes them is there)"),
    ("refuses", "new pods that are refused"),
    ("fails", "does not come up"),
    ("traps", "goes wrong at the next restart, drain or upgrade"),
    ("pushes", "pushes out pods of a lower priority"),
    ("later", "cannot be made again once lost"),
    ("loses", "takes away access that something running has"),
    ("grants", "gives a right that leads to more"),
    ("opens", "takes away what holds"),
    ("fights", "does not last"),
    ("undoes", "takes back what somebody changed since the last apply"),
    ("ends", "stops"),
    ("reduces", "reduces"),
    ("deletes", "deletes"),
)


def text(result: dict[str, Any]) -> str:
    lines = [f"kube-noob plan: {result['verdict']}", f"  command: {result['command']}"]
    where = f"  read from: {result['source']}"
    if result["context"]:
        where += f", context {result['context']}"
    if result["namespace"]:
        where += f", namespace {result['namespace']}"
    lines.append(where)

    def section(title: str, rows: list[str]) -> None:
        if rows:
            lines.append(f"{title}:")
            lines.extend(f"  - {r}" for r in rows[:MAX_NAMES])
            if len(rows) > MAX_NAMES:
                lines.append(f"  - and {len(rows) - MAX_NAMES} more (--format json lists all of them)")

    for key, title in _SECTIONS:
        section(title, result[key])
    section(f"pods that stop ({len(result['stops'])})", result["stops"])
    section("pods that are replaced", result["replaces"])
    if result["verdict"] == "allow":
        lines.append("nothing that is running loses its last pod, endpoint or volume")
        section("this allow is about what runs now. Whether the new pods start is not shown (exit 5 with --strict)",
                result["unshown"])  # fmt: skip
    section("not determined", result["notDetermined"])
    section("not read", [f"{r['what']}: {r['why']}" for r in result["notRead"] if r["why"] != _NOT_HERE])
    section("also", result["notes"])
    section("limits", result["limits"])
    return "\n".join(lines)
