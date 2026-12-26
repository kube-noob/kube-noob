"""Kyverno's generate rules as files, and the check that stands in for ``synchronize`` (G658).

A generate rule has Kyverno's background controller create a resource whenever a trigger appears: a NetworkPolicy
for every Namespace, a copy of a Secret. Kyverno 1.20 no longer runs the ClusterPolicy that says so, and kube-noob
has no controller and writes nothing to a cluster. So the rule becomes what it produces: for each trigger among the
manifests, or read from a cluster, the resource Kyverno 1.19.2 would have created, as a file for Git; and a check
that says which triggers lack theirs and which have one that no longer is what the rule says.

What is written is what Kyverno creates, or the rule is refused for that trigger with the construct named. Three
answers are kept apart everywhere: Kyverno generates this; Kyverno generates nothing (the trigger is not matched,
the preconditions do not hold); Kyverno has an error and generates nothing, which is its silent failure. A fourth
is not Kyverno's: it cannot be told here, and that is never counted as nothing to do.

Two readings of the trigger are worked out for every rule. Kyverno's controller holds a whole number of the
trigger as an integer, its command line as a float, and a few expressions tell the two apart (``replicas > `2```).
A rule whose result differs between them is refused.

The labels Kyverno puts on what it generates (``app.kubernetes.io/managed-by: kyverno`` and
``generate.kyverno.io/*``) are left out unless asked for: with them, a Kyverno that still runs would take the
resource for its own and delete it with the policy.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Protocol

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_vars as kv

__all__ = ["FileSource", "LiveSource", "Options", "Row", "Unread", "check", "exit_code", "materialize", "write"]

Obj = dict[str, Any]

MANAGED_BY = "app.kubernetes.io/managed-by"
PREFIX = "generate.kyverno.io/"
#: What an admission request holds beside the object, which no file of what exists says.
REQUEST_HIDDEN = ("name", "userInfo", "roles", "clusterRoles", "uid", "kind", "resource", "subResource",
                  "requestKind", "requestResource", "requestSubResource", "oldObject", "dryRun", "options")  # fmt: skip
#: The most resources one trigger may make through foreach and cloneList before the rule is refused.
MAX_PER_TRIGGER = 2_000
#: The longest file name written. A longer name is cut and told apart by a hash of the whole.
MAX_FILE_NAME = 120
_PATTERN_KEYS = ("apiVersion", "kind", "namespace", "name", "uid", "data", "clone", "cloneList")
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


class Unread(Exception):
    """Objects that could not be looked at, and why: they are in neither answer."""


class _Refused(Exception):
    """This rule on this trigger is not followed here, and why."""


class Source(Protocol):
    """Where the triggers, the sources of clones and the resources already there come from."""

    live: bool
    described: str
    passed: list[str]
    #: What a rule may want to know beside its objects and could not be read: no answer turns on it unsaid.
    missed: list[str]

    def namespaced(self, o: Obj) -> bool | None: ...

    def readings(self, o: Obj) -> list[Obj]: ...

    def triggers(self, kinds: Iterable[str]) -> list[Obj]: ...

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None: ...

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]: ...

    def space(self, name: str) -> Obj | None: ...


def _meta(o: Mapping[str, Any]) -> Obj:
    m = o.get("metadata")
    return m if isinstance(m, dict) else {}


def _where(o: Mapping[str, Any]) -> str:
    ns = _meta(o).get("namespace")
    name = _meta(o).get("name") or f"{_meta(o).get('generateName')}*"
    return f"{o.get('kind')}/{ns + '/' if ns else ''}{name}"


def _no_object(o: Any) -> str:
    """Why a document is no object of Kubernetes, or ''."""
    if not isinstance(o, dict):
        return "it is a list" if isinstance(o, list) else "it is no map"
    kind, meta = o.get("kind"), o.get("metadata")
    if not isinstance(kind, str) or not kind:
        return "it has no kind"
    if not isinstance(meta, dict):
        return f"a {kind[:63]} without metadata"
    for word in ("name", "generateName", "namespace"):
        if meta.get(word) is not None and not isinstance(meta[word], str):
            return f"a {kind[:63]} whose metadata.{word} is no text"
    return "" if meta.get("name") or meta.get("generateName") else f"a {kind[:63]} without a name"


def _scope_of(o: Any) -> Iterable[tuple[tuple[str, str], bool]]:
    """What a CustomResourceDefinition says of its kind: whether its objects are of a namespace."""
    spec = o.get("spec") if isinstance(o, dict) and o.get("kind") == "CustomResourceDefinition" else None
    names = spec.get("names") if isinstance(spec, dict) else None
    if isinstance(spec, dict) and isinstance(names, dict) and spec.get("scope") in {"Namespaced", "Cluster"}:
        yield (str(spec.get("group")), str(names.get("kind"))), spec["scope"] == "Namespaced"


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def masked(value: Any) -> bool:
    """Whether kube-noob's read of a cluster has put a mask where a value was: it shows no ConfigMap's data, no
    value that looks like a credential. What is masked is not the object, so nothing exact follows from it."""
    if isinstance(value, str):
        return "<redacted" in value or "***" in value  # the read masks inside a text too: --password=***
    if isinstance(value, dict):
        return any(masked(v) for v in value.values())
    return isinstance(value, list) and any(masked(v) for v in value)


def veiled(value: Any, what: str = "an object read from a cluster") -> Any:
    """The object with every masked part taken out and marked as held back, so that a rule which reads one is not
    followed and a rule which does not is."""
    if isinstance(value, dict):
        kept: Obj = {}
        hidden: dict[str, str] = dict(value.hidden) if isinstance(value, kv.Partial) else {}
        for key, inner in value.items():
            if (isinstance(inner, str) and masked(inner)) or (isinstance(inner, list) and _masked_item(inner)):
                hidden[key] = f"{key}, {_MASKED_PART}"
            else:
                kept[key] = veiled(inner, what)
        return kv.Partial(kept, hidden, what) if hidden else kept
    if isinstance(value, list):
        return [veiled(v, what) for v in value]
    return value


def _masked_item(items: list[Any]) -> bool:
    return any((isinstance(v, str) and masked(v)) or (isinstance(v, list) and _masked_item(v)) for v in items)


class _Masked(Exception):
    """What is there cannot be compared: the read of the cluster put a mask in its place."""


_MASKED_PART = "which kube-noob masks when it reads a cluster (it looks like a credential, or is what was applied)"
_MASKED = "kube-noob's read of a cluster masks part of this object (a value that looks like a credential)"
_HELD_BACK = "what a ConfigMap holds, which kube-noob does not read from a cluster"


class FileSource:
    """Objects from files. What is not among them is not known to be absent from a cluster."""

    live = False
    described = "the files given"

    def __init__(self, objects: Iterable[Any], namespace: str = "") -> None:
        given = list(objects)
        self.namespace = namespace
        #: The scope of a custom kind, where its CustomResourceDefinition is among the files.
        self.scopes = dict(s for o in given for s in _scope_of(o))
        self.objects: list[Obj] = []
        #: The documents that are no object, each with why: nothing is asked about them, and that has to be said.
        self.passed: list[str] = []
        self.missed: list[str] = []
        for n, o in enumerate(given, 1):
            why = _no_object(o)
            if why:
                self.passed.append(f"document {n} of the manifests is no object: {why}")
                continue
            if self.namespace and not _meta(o).get("namespace") and self.namespaced(o):
                o = {**o, "metadata": {**_meta(o), "namespace": self.namespace}}  # noqa: PLW2901
            self.objects.append(o)

    def namespaced(self, o: Obj) -> bool | None:
        """Whether an object is of a namespace, or None where neither Kubernetes nor a file says so of its kind."""
        *_, in_one, known = vap.resource_of(o)
        if known or _meta(o).get("namespace"):
            return in_one
        return self.scopes.get((str(o.get("apiVersion") or "v1").rpartition("/")[0], str(o.get("kind"))))

    def readings(self, o: Obj) -> list[Obj]:
        """The object as it may be in a cluster: twice where it names no namespace and its kind may have one."""
        if _meta(o).get("namespace") or self.namespaced(o) is not None:
            return [o]
        return [o, {**o, "metadata": {**_meta(o), "namespace": self.namespace or "default"}}]

    def triggers(self, kinds: Iterable[str]) -> list[Obj]:
        del kinds
        return self.objects

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None:
        near = [o for o in self.objects if o.get("kind") == kind and str(_meta(o).get("name")) == name
                and str(_meta(o).get("namespace") or "") == namespace]  # fmt: skip
        exact = [o for o in near if str(o.get("apiVersion") or "") == api_version]
        if len(exact) > 1:
            raise Unread(f"{kind} {namespace + '/' if namespace else ''}{name} is in the files more than once")
        if near and not exact:
            raise Unread(f"{kind} {name} is in the files under another apiVersion than {api_version}")
        return exact[0] if exact else None

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]:
        found = [o for o in self.objects if o.get("kind") == kind and str(o.get("apiVersion") or "") == api_version
                 and str(_meta(o).get("namespace") or "") == namespace]  # fmt: skip
        if not found:
            raise Unread(f"no {kind} of {namespace or 'the cluster'} is among the files, which does not say the "
                         "cluster has none")  # fmt: skip
        return found

    def space(self, name: str) -> Obj | None:
        try:
            return self.find("v1", "Namespace", "", name)
        except Unread:
            return None


class LiveSource:
    """A cluster, read-only through kube-noob's allowlist: only kinds it may read, and never a Secret."""

    live = True

    def __init__(self, world: Any) -> None:
        self.world = world
        self.described = str(world.source)
        self.passed: list[str] = []
        self.missed: list[str] = []

    @staticmethod
    def namespaced(o: Obj) -> bool | None:
        return bool(_meta(o).get("namespace"))

    @staticmethod
    def readings(o: Obj) -> list[Obj]:
        return [o]

    @staticmethod
    def plural(api_version: str, kind: str) -> str:
        from kube_noob.debug.cluster import ALLOWED_RESOURCES

        group = api_version.rpartition("/")[0]
        if kind == "Secret" and group == "":
            raise Unread("a Secret is never read from a cluster")
        known = vap.BUILT_IN.get((group, kind))
        if known is None or known[0] not in ALLOWED_RESOURCES:
            raise Unread(f"{kind} ({api_version}) is not a kind kube-noob reads from a cluster")
        if ALLOWED_RESOURCES[known[0]].group_version != api_version:
            raise Unread(f"{kind} is read from a cluster as {ALLOWED_RESOURCES[known[0]].group_version} only")
        return known[0]

    def _items(self, plural: str, namespace: str) -> list[Obj]:
        found = self.world.items(plural, namespace or None)
        if found is None:
            where = f"{plural} in {namespace}" if namespace else plural
            raise Unread(f"{plural} could not be read: {self.world.unread.get(where, 'no answer')}")
        return [o for o in found if isinstance(o, dict)]

    def triggers(self, kinds: Iterable[str]) -> list[Obj]:
        out: list[Obj] = []
        for text in sorted(set(kinds)):
            group, version, kind, sub = kc.parse_kind(text)
            if sub or "*" in kind or "?" in kind:
                raise Unread(f"the kind {text!r}, which names more than one kind or a part of one")
            fits = [(g, k) for (g, k), v in vap.BUILT_IN.items() if k == kind and group in {"*", g}
                    and version in {"*", v[2]}]  # fmt: skip
            if len(fits) != 1:
                raise Unread(f"the kind {text!r} is not one kind kube-noob reads from a cluster")
            g, k = fits[0]
            api_version = (g + "/" if g else "") + vap.BUILT_IN[(g, k)][2]
            for o in self._items(self.plural(api_version, k), ""):
                out.append({"apiVersion": api_version, "kind": k, **o})
        return out

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None:
        for o in self._items(self.plural(api_version, kind), namespace):
            if str(_meta(o).get("name")) == name and str(_meta(o).get("namespace") or "") == namespace:
                return {"apiVersion": api_version, "kind": kind, **o}
        return None

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]:
        return [{"apiVersion": api_version, "kind": kind, **o}
                for o in self._items(self.plural(api_version, kind), namespace)]  # fmt: skip

    def space(self, name: str) -> Obj | None:
        try:
            return self.find("v1", "Namespace", "", name)
        except Unread as exc:
            told = f"{exc}; a rule that asks about the labels of a namespace is not determined"
            self.missed += [] if told in self.missed else [told]
            return None


@dataclass
class Options:
    #: Write Kyverno's own labels on what is generated, as Kyverno does.
    kyverno_labels: bool = False
    #: The time of the run for ``time_now_utc()``, as RFC 3339; without it that function is not followed.
    now: str | None = None
    #: Namespaces Kyverno is configured not to look at (its resourceFilters), whose triggers generate nothing.
    skip_namespaces: tuple[str, ...] = ()
    #: The objects given are all there are of the kinds a rule looks up.
    complete: bool = False
    #: PolicyExceptions that hold.
    exceptions: tuple[Obj, ...] = ()


@dataclass
class Row:
    """One rule on one trigger."""

    policy: str
    rule: str
    trigger: str
    #: generated, nothing, error (Kyverno's own), refused (not determined here)
    outcome: str
    reason: str = ""
    objects: list[Obj] = field(default_factory=list)
    #: What is generated and not written, and from where, never its contents: a Secret always, and a ConfigMap
    #: copied from a cluster, whose data the read masks.
    unwritten: list[Obj] = field(default_factory=list)
    synchronize: bool = False
    #: The rule also runs on triggers that were there before the policy (generateExisting).
    existing: bool = False
    notes: list[str] = field(default_factory=list)


# -- one rule ----------------------------------------------------------------------------------------------------------


def _rules(policies: Iterable[Any]) -> list[tuple[Obj, Obj]]:
    out = []
    for policy in policies:
        if not kc.is_legacy(policy):
            continue
        for rule in (policy.get("spec") or {}).get("rules") or []:
            if isinstance(rule, dict) and isinstance(rule.get("generate"), dict):
                out.append((policy, rule))
    return out


def _match_kinds(rule: Obj) -> list[str]:
    kinds: list[str] = []
    match = rule.get("match") or {}
    blocks = [*(match.get("any") or []), *(match.get("all") or []), match]
    for block in blocks:
        resources = block.get("resources") if isinstance(block, dict) else None
        if isinstance(resources, dict):
            kinds += [str(k) for k in resources.get("kinds") or []]
    return kinds


def _operations(rule: Obj) -> list[list[str]]:
    match = rule.get("match") or {}
    found = []
    for block in [*(match.get("any") or []), *(match.get("all") or []), match]:
        resources = block.get("resources") if isinstance(block, dict) else None
        if isinstance(resources, dict) and resources.get("operations"):
            found.append([str(o) for o in resources["operations"]])
    return found


def _excepted(policy: Obj, rule: Obj, exceptions: Iterable[Obj]) -> str:
    """The PolicyException among the files that names this rule, if any. Whether Kyverno heeds exceptions at all,
    and from which namespace, is its configuration; the rule skips what an exception matches."""
    for exception in exceptions:
        for named in (exception.get("spec") or {}).get("exceptions") or []:
            if not isinstance(named, dict):
                continue
            policy_name = str(named.get("policyName") or "").rpartition("/")[2]
            rules = [str(r) for r in named.get("ruleNames") or []]
            if kv._wildcard(policy_name, str(_meta(policy).get("name") or "")) and any(
                kv._wildcard(r, str(rule.get("name") or "")) for r in rules
            ):
                return str(_meta(exception).get("name") or "")
    return ""


def static_refusal(policy: Obj, rule: Obj, exceptions: Iterable[Obj] = ()) -> str:
    """Why this rule is not followed for any trigger, or ''."""
    gen = rule["generate"]
    spec = policy.get("spec") or {}
    excepted = _excepted(policy, rule, exceptions)
    if excepted:
        return (f"the PolicyException {excepted[:60]!r} among the files names this rule: whether Kyverno heeds "
                "exceptions is its configuration, and the rule skips what one matches. Give its file with --exception "
                "to have it followed")  # fmt: skip
    if policy.get("kind") == "Policy":
        return "a generate rule of a namespaced Policy, which Kyverno holds to scopes it reads from the cluster's API"
    if spec.get("applyRules") == "One":
        return "applyRules: One, where a rule runs or not by what the rules before it did"
    each = gen.get("foreach")
    if each is not None and not (isinstance(each, list) and all(isinstance(e, dict) for e in each)):
        return "a foreach that is no list of maps"
    entries = [e for e in rule.get("context") or [] if isinstance(e, dict)]
    for part in each or []:
        entries += [e for e in part.get("context") or [] if isinstance(e, dict)]
    for entry in entries:
        kind = next((k for k in ("apiCall", "configMap", "imageRegistry", "globalReference", "variable") if k in entry),
                    "of no known kind")  # fmt: skip
        if kind in {"apiCall", "configMap", "variable"}:
            continue  # looked up among the objects given, when an expression names it (`kyverno_lookup`)
        told = {"imageRegistry": "which asks an image registry",
                "globalReference": "which reads Kyverno's cache"}.get(kind, "")  # fmt: skip
        return f"the context entry {str(entry.get('name'))[:40]!r} ({kind}), {told}".rstrip(", ")
    if rule.get("celPreconditions"):
        return "celPreconditions"
    if rule.get("skipBackgroundRequests") is False:
        return "skipBackgroundRequests: false, where the rule also runs on what Kyverno itself generates"
    clone, listed_kinds = gen.get("clone") or {}, (gen.get("cloneList") or {}).get("kinds")
    kinds_of = (
        (gen.get("data") is not None)
        + bool(isinstance(clone, dict) and (clone.get("name") or clone.get("namespace")))
        + (listed_kinds is not None)
        + (gen.get("foreach") is not None)
    )
    if kinds_of > 1:
        return "more than one of data, clone, cloneList and foreach, which Kyverno does not take"
    operations = _operations(rule)
    if operations and not any("CREATE" in ops for ops in operations):
        said = sorted({o for ops in operations for o in ops})
        return (f"a rule that runs on {', '.join(said)} only: something that happened, which files of what exists "
                "do not hold")  # fmt: skip
    if operations and _existing(policy, rule):
        return ("generateExisting with a match on operations: a trigger that was there before the policy is asked "
                "about with no operation at all, so whether it matches depends on when it was made")  # fmt: skip
    for part in each or [gen]:
        why = _scope(part)
        if why:
            return why
    return ""


def _scope(pattern: Obj) -> str:
    kind, api_version = pattern.get("kind"), pattern.get("apiVersion")
    if not isinstance(kind, str) or not kind or "{{" in kind or not isinstance(api_version, str):
        return ""
    group = api_version.rpartition("/")[0]
    known = vap.BUILT_IN.get((group, kind))
    if known is None:
        return ""
    if known[1] and not pattern.get("namespace"):
        return f"a {kind} without a namespace to put it in, which Kyverno does not take"
    if not known[1] and pattern.get("namespace"):
        return f"a namespace for a {kind}, which has none: Kyverno does not take it"
    return ""


def _text_field(made: Obj, key: str) -> str:
    value = made.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise kv.KyvernoError(f"generate.{key} is no text once its variables are worked out")
    return value


#: What the API server sets on an object when it takes it, which a file of the object need not hold. Read from a
#: file, such a field is not absent: it is not known, and a rule that reads it is not followed. One list, here.
#: A path names a field; ``[]`` goes through a list; ``+`` marks a list the server adds to, so that even what the
#: file holds of it is not all of it. Sources, for Kubernetes 1.35: ObjectMeta (apimachinery meta/v1 types.go, the
#: fields "populated by the system"); the defaults of pkg/apis/core/v1/defaults.go (SetDefaults_PodSpec,
#: SetDefaults_Container, SetDefaults_Service), pkg/apis/apps/v1/defaults.go, pkg/apis/batch/v1/defaults.go,
#: pkg/apis/networking/v1/defaults.go and pkg/apis/rbac/v1/defaults.go; and for a Pod the admission plugins every
#: API server runs (ServiceAccount: the account, its token volume and mounts; Priority; DefaultTolerationSeconds).
#: What a mutating webhook or the schema of a CustomResourceDefinition adds is in no list, and is a limit.
SERVER_METADATA = ("uid", "resourceVersion", "creationTimestamp", "generation", "managedFields", "selfLink")
_CONTAINER_SET = ("imagePullPolicy", "terminationMessagePath", "terminationMessagePolicy", "resources",
                  "ports[].protocol")  # fmt: skip
_TEMPLATE_SET = (
    "dnsPolicy", "restartPolicy", "schedulerName", "terminationGracePeriodSeconds", "securityContext",
    "enableServiceLinks", "serviceAccount",
    *(f"{c}[].{f}" for c in ("containers", "initContainers") for f in _CONTAINER_SET),
)  # fmt: skip
_POD_SET = (*_TEMPLATE_SET, "serviceAccountName", "nodeName", "priority", "preemptionPolicy", "+tolerations",
            "+volumes", "+containers[].volumeMounts", "+initContainers[].volumeMounts")  # fmt: skip


def _under(prefix: str, paths: Iterable[str]) -> tuple[str, ...]:
    return tuple(("+" if p.startswith("+") else "") + prefix + p.lstrip("+") for p in paths)


SERVER_SET: dict[tuple[str, str], tuple[str, ...]] = {
    ("", "Namespace"): ("spec.finalizers",),
    ("", "Pod"): _under("spec.", _POD_SET),
    ("", "Service"): ("spec.type", "spec.clusterIP", "spec.clusterIPs", "spec.sessionAffinity", "spec.ipFamilies",
                      "spec.ipFamilyPolicy", "spec.internalTrafficPolicy", "spec.ports[].protocol",
                      "spec.ports[].targetPort", "spec.ports[].nodePort"),
    ("", "Secret"): ("type",),
    ("", "PersistentVolumeClaim"): ("spec.volumeMode", "spec.storageClassName", "spec.volumeName"),
    ("", "ReplicationController"): ("spec.replicas", *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("apps", "Deployment"): ("spec.replicas", "spec.strategy", "spec.revisionHistoryLimit",
                             "spec.progressDeadlineSeconds", *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("apps", "StatefulSet"): ("spec.replicas", "spec.podManagementPolicy", "spec.updateStrategy",
                              "spec.revisionHistoryLimit", "spec.persistentVolumeClaimRetentionPolicy",
                              *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("apps", "DaemonSet"): ("spec.updateStrategy", "spec.revisionHistoryLimit",
                            *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("apps", "ReplicaSet"): ("spec.replicas", *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("batch", "Job"): ("spec.completions", "spec.parallelism", "spec.backoffLimit", "spec.completionMode",
                       "spec.suspend", "spec.selector", "spec.manualSelector", "spec.podReplacementPolicy",
                       "+spec.template.metadata.labels", *_under("spec.template.spec.", _TEMPLATE_SET)),
    ("batch", "CronJob"): ("spec.concurrencyPolicy", "spec.suspend", "spec.successfulJobsHistoryLimit",
                           "spec.failedJobsHistoryLimit",
                           *_under("spec.jobTemplate.spec.template.spec.", _TEMPLATE_SET)),
    ("networking.k8s.io", "NetworkPolicy"): ("spec.policyTypes", "spec.ingress[].ports[].protocol",
                                             "spec.egress[].ports[].protocol"),
    ("rbac.authorization.k8s.io", "RoleBinding"): ("roleRef.apiGroup", "subjects[].apiGroup"),
    ("rbac.authorization.k8s.io", "ClusterRoleBinding"): ("roleRef.apiGroup", "subjects[].apiGroup"),
}  # fmt: skip
#: The one label the API server puts on every Namespace, whatever the file says (NamespaceDefaultLabelName).
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"


def stored(obj: Obj, live: bool) -> Obj:
    """The object with what the API server is known to add to it: a Namespace from a file gets its name label."""
    if live or obj.get("kind") != "Namespace" or str(obj.get("apiVersion") or "v1") != "v1":
        return obj
    meta = _meta(obj)
    labels = meta.get("labels")
    labels = labels if isinstance(labels, dict) else {}
    return {**obj, "metadata": {**meta, "labels": {**labels, NAMESPACE_NAME_LABEL: str(meta.get("name") or "")}}}


def _without(value: Any, path: list[str], always: bool, why: str) -> Any:
    """The value with the field at the path marked as held back, where the file does not hold it."""
    if not isinstance(value, dict):
        return value
    key, each, last = path[0].removesuffix("[]"), path[0].endswith("[]"), len(path) == 1
    hidden = dict(value.hidden) if isinstance(value, kv.Partial) else None
    what = value.what if isinstance(value, kv.Partial) else "a part of the object"
    if key not in value or (last and always):
        return kv.Partial({k: v for k, v in value.items() if k != key}, {**(hidden or {}), key: why}, what)
    if last:
        return value
    inner = value[key]
    if each:
        changed: Any = [_without(v, path[1:], always, why) for v in inner] if isinstance(inner, list) else inner
    else:
        changed = _without(inner, path[1:], always, why)
    made = {**value, key: changed}
    return made if hidden is None else kv.Partial(made, hidden, what)


def _raised(value: Any, what: str) -> Any:
    """A map or a list with something held back inside it is itself only partly known, all the way up: so that
    it is not used whole with the part missing."""
    if isinstance(value, dict):
        made = {k: _raised(v, f"a part of {what}") for k, v in value.items()}
        if isinstance(value, kv.Partial):
            return kv.Partial(made, value.hidden, what)
        if any(type(v) in (kv.Partial, kv.PartialList) for v in made.values()):
            return kv.Partial(made, {}, what)
        return made
    if isinstance(value, list):
        items = [_raised(v, what) for v in value]
        if any(type(v) in (kv.Partial, kv.PartialList) for v in items):
            return kv.PartialList(items)
        return items
    return value


def held(obj: Obj, live: bool, whole: bool, what: str = "the trigger") -> Any:
    """The object as Kyverno holds it, as far as it is known here. From a file it lacks what only the API server
    puts on it (`SERVER_SET`); from a cluster it lacks what kube-noob's read leaves out or masks. What it lacks is
    marked, in the object and in every map and list around it, so that a rule which reads it is not followed."""
    obj = stored(obj, live)
    value = kv.read(_integral(obj) if whole else obj, whole=whole)
    if obj.get("kind") == "Secret" and str(obj.get("apiVersion") or "v1") == "v1":
        # What a Secret holds goes nowhere from here, a generated resource least of all.
        kept_out = dict.fromkeys(("data", "stringData"), "what a Secret holds, which kube-noob does not use")
        value = kv.Partial({k: v for k, v in value.items() if k not in kept_out}, kept_out, what)
    if live:
        if obj.get("kind") == "ConfigMap":
            gone = dict.fromkeys(("data", "binaryData"), _HELD_BACK)
            value = kv.Partial({k: v for k, v in value.items() if k not in gone}, gone, what)
        value = veiled(value, what)
        why = "metadata.managedFields, which kube-noob does not read from a cluster"
        value = _without(value, ["metadata", "managedFields"], False, why)
        return _raised(value, what)
    if not _meta(obj).get("name"):
        value = _without(value, ["metadata", "name"], False, f"the name of {what}, which the API server makes up")
    group = str(obj.get("apiVersion") or "").rpartition("/")[0]
    # A status written in a file is not the one the cluster holds, so it is held back even when it is there.
    paths = [*(f"metadata.{k}" for k in SERVER_METADATA), "+status", *SERVER_SET.get((group, str(obj.get("kind"))), ())]
    for path in paths:
        named = path.lstrip("+").replace("[]", "")
        why = f"{named} of {what}, which the API server sets and the file does not hold"
        value = _without(value, path.lstrip("+").split("."), path.startswith("+"), why)
    return _raised(value, what)


def element_context(context: Any, element: Any, index: int) -> Any:
    """The context with one element of a foreach in it, as Kyverno's controller puts it there."""
    return kv.with_element(context, element, index)


_DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?\Z")
_DNS_1035 = re.compile(r"[a-z]([-a-z0-9]*[a-z0-9])?\Z")
_DNS_SUBDOMAIN = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*\Z")
_LABEL_VALUE = re.compile(r"(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?\Z")
#: Kinds of Kubernetes whose names the API server holds to a DNS subdomain (ValidateXName in pkg/apis/*/validation);
#: a custom resource is held to the same (apiextensions). Other built-in kinds are held here to the least every
#: name must be, a path segment.
_SUBDOMAIN_KINDS = frozenset({
    "ConfigMap", "Secret", "ServiceAccount", "Pod", "PersistentVolumeClaim", "PersistentVolume", "ResourceQuota",
    "LimitRange", "Endpoints", "ReplicationController", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
    "Job", "CronJob", "NetworkPolicy", "Ingress", "PodDisruptionBudget", "HorizontalPodAutoscaler", "Node",
    "StorageClass",
})  # fmt: skip


#: How the reasons of `api_refusal` begin: what Kyverno's command line, which has no API server, cannot say.
API_REFUSES = ("the API server takes no", "no namespace is named")


def api_refusal(api_version: str, kind: str, namespace: str, name: str, policy: Obj, rule: Obj) -> str:
    """Why the API server would not take what the rule makes, as far as that is sure without one: its name, the
    namespace, and the labels Kyverno itself puts on it. Kyverno then creates nothing, and the rule fails."""
    group = api_version.rpartition("/")[0]
    shown = name[:60]
    if not name or name in {".", ".."} or "/" in name or "%" in name:
        return f"the API server takes no resource named {shown!r}"
    known = (group, kind) in vap.BUILT_IN
    if (group, kind) == ("", "Namespace"):
        fits = len(name) <= 63 and _DNS_LABEL.match(name) is not None
    elif (group, kind) == ("", "Service"):
        fits = len(name) <= 63 and _DNS_1035.match(name) is not None
    elif not known or kind in _SUBDOMAIN_KINDS:
        fits = len(name) <= 253 and _DNS_SUBDOMAIN.match(name) is not None
    else:
        fits = True  # a path segment and no more (ValidatePathSegmentName), which was looked at above
    if not fits:
        return f"the API server takes no {kind[:40]} named {shown!r}"
    if namespace and not (len(namespace) <= 63 and _DNS_LABEL.match(namespace)):
        return f"no namespace is named {namespace[:60]!r}, so nothing is created in it"
    for label, value in (
        ("rule-name", str(rule.get("name") or "")),
        ("policy-name", str(_meta(policy).get("name") or "")),
    ):
        if len(value) > 63 or not _LABEL_VALUE.match(value):
            return (f"the API server takes no label {PREFIX}{label}: {value[:60]!r}, which Kyverno puts on "
                    "everything the rule generates")  # fmt: skip
    return ""


class _Reading:
    """One rule on one trigger, with whole numbers of the trigger held one way."""

    def __init__(self, policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, whole: bool) -> None:
        self.policy, self.rule, self.trigger, self.source, self.options = policy, rule, trigger, source, options
        self.whole = whole
        self.unwritten: list[Obj] = []
        self.count = 0
        namespaced = vap.resource_of(trigger)[3]
        hidden = {name: f"request.{name}, which a request holds and a file of what exists does not"
                  for name in REQUEST_HIDDEN}  # fmt: skip
        request: Obj = {"object": held(trigger, source.live, whole)}
        if _existing(policy, rule):
            hidden["operation"] = (
                "request.operation, which is CREATE for a trigger made after the policy and empty for one that was "
                "there before it (generateExisting)"
            )
        else:
            request["operation"] = "CREATE"
        if trigger.get("kind") == "Namespace" and not namespaced:
            hidden["namespace"] = ("request.namespace of a Namespace, which is its name when it is created and empty "
                                   "when Kyverno comes to it later")  # fmt: skip
        else:
            request["namespace"] = str(_meta(trigger).get("namespace") or "")
        root_hidden = {
            "images": "the images variable, which Kyverno works out from the pod",
            "serviceAccountName": "serviceAccountName: who made the request is not in a file",
            "serviceAccountNamespace": "serviceAccountNamespace: who made the request is not in a file",
            "target": "the target variable",
        }
        self.context: Any = kv.Partial({"request": kv.Partial(request, hidden, "request")}, root_hidden, "the context")
        self.bare = self.context  # what the conditions of an exception read: Kyverno asks them before anything else
        each = rule["generate"].get("foreach") or []
        if rule.get("context") or any(part.get("context") for part in each):
            from kube_noob import kyverno_lookup as kl

            lookup = kl.Lookup(source, options.complete, options.now)
            self.context = kl.Names.of(self.context, lookup, rule.get("context"))

    # -- Kyverno's steps -----------------------------------------------------------------------------------------------

    def excepted(self) -> str:
        """The PolicyException that takes the trigger out of the rule, or ''. An error in its conditions means that it
        does not apply (``MatchesException``)."""
        from kube_noob import kyverno_exceptions as kexc

        try:
            for e in kexc.for_rule(self.options.exceptions, self.policy, str(self.rule.get("name") or "")):
                match, conditions = kexc._checked(e)
                about = f"the exception {kexc.called(e)}"
                if not _matches({"match": match}, self.trigger, self.source, about, excepting=True):
                    continue
                try:
                    if kv.holds(conditions, self.bare, "CREATE", self.options.now, all_first=True):
                        return kexc.called(e)
                except kv.KyvernoError:
                    continue
        except kc.Refused as exc:
            raise _Refused(str(exc)) from exc
        return ""

    def run(self) -> tuple[str, str, list[Obj]]:
        """(outcome, reason, objects): generated, nothing or error."""
        rule, gen = self.rule, self.rule["generate"]
        if said := self.excepted():
            return "nothing", f"the PolicyException {said} takes the trigger out of the rule", []
        try:
            if not kv.holds(rule.get("preconditions"), self.context, "CREATE", self.options.now):
                return "nothing", "the preconditions do not hold", []
        except kv.KyvernoError as exc:
            return "error", f"failed to evaluate preconditions: {exc}", []
        made: list[Obj] = []
        errors: list[str] = []
        if gen.get("foreach") is not None:
            for i, part in enumerate(gen["foreach"]):
                try:
                    elements = kv.elements(str(part.get("list") or ""), self.context, self.options.now)
                except kv.KyvernoError as exc:
                    errors.append(f"failed to evaluate foreach list {i}: {exc}")
                    continue
                for index, element in enumerate(elements):
                    if element is None:
                        continue
                    self.spend(1)
                    inner = self.element(element, index, part.get("context"))
                    try:
                        made += self.one(part, inner, part.get("preconditions"))
                    except kv.KyvernoError as exc:
                        errors.append(f"foreach {i}, element {index}: {exc}")
        else:
            try:
                made = self.one(gen, self.context, None)
            except kv.KyvernoError as exc:
                errors.append(str(exc))
        made = self.settled(made)
        if errors:
            return "error", "; ".join(errors)[:600], made
        return ("generated", "", made) if made or self.unwritten else ("nothing", "the rule makes no resource here", [])

    def element(self, element: Any, index: int, context: Any) -> Any:
        """The context of one element of a foreach, with the entries of the foreach itself."""
        if isinstance(self.context, kv.Deferred):
            return self.context.element(element, index, 0, context)
        return element_context(self.context, element, index)

    def settled(self, made: list[Obj]) -> list[Obj]:
        """One trigger that makes the same resource twice (two elements of a foreach with one name). Kyverno makes
        them one after the other. Where the rule does not synchronize the first stays. Where it does, Kyverno
        writes the later one only if its own comparison of patterns tells the two apart, and that comparison takes
        ``1000m`` for ``1`` and ``1h`` for ``60m``: so two that differ at all are refused here."""
        kept: dict[tuple[str, str, str, str], Obj] = {}
        synchronize = self.rule["generate"].get("synchronize") is True
        for o in made:
            key = _identity(o)
            if key in kept and synchronize and kept[key] != o:
                raise _Refused(
                    f"{o.get('kind')} {_meta(o).get('name')} is made twice by one trigger and not the same: which "
                    "of the two Kyverno leaves depends on whether it takes them for equal"
                )
            kept.setdefault(key, o)
        return list(kept.values())

    def spend(self, n: int) -> None:
        self.count += n
        if self.count > MAX_PER_TRIGGER:
            raise _Refused(f"more than {MAX_PER_TRIGGER} resources from one trigger")

    def one(self, pattern: Obj, context: Any, conditions: Any) -> list[Obj]:
        """``generator.generate``: one pattern over one context."""
        now = self.options.now
        if not kv.holds(conditions, context, "CREATE", now):
            return []
        document = kv.read({k: pattern[k] for k in _PATTERN_KEYS if k in pattern})
        made = kv.substitute(document, context, "CREATE", now)
        api_version, kind = _text_field(made, "apiVersion"), _text_field(made, "kind")
        namespace, name = _text_field(made, "namespace"), _text_field(made, "name")
        clone = made.get("clone") if isinstance(made.get("clone"), dict) else {}
        clone_list = made.get("cloneList") if isinstance(made.get("cloneList"), dict) else {}
        if _text_field(clone, "name"):
            found = self.clone(api_version, kind, namespace, name, _text_field(clone, "namespace"),
                               _text_field(clone, "name"))  # fmt: skip
            return [found] if found is not None else []
        kinds = clone_list.get("kinds") or []
        if kinds:
            return self.clone_list(clone_list, kinds, namespace)
        data = made.get("data")
        if data is None:
            data = {}  # a rule with no data makes the resource all the same: its name, its kind, and no more
        if not isinstance(data, dict):
            raise kv.KyvernoError("generate.data is no map once its variables are worked out")
        resource = kv.plain(data)
        if "metadata" in resource and not isinstance(resource["metadata"], dict):
            raise _Refused("generate.data whose metadata is no map")
        if not api_version or (not kind and not resource.get("kind")):
            raise _Refused("a generate rule without an apiVersion or a kind for what it makes")
        finished = self.finish(resource, api_version, kind, namespace, name)
        if finished.get("kind") == "Secret" and api_version == "v1":
            # A Secret is not written, whatever it is made of: a rule's data can hold what a variable brought.
            self.unwritten.append({"kind": "Secret", "namespace": namespace, "name": name, "copyOf": None})
            return []
        return [finished]

    def finish(self, resource: Obj, api_version: str, kind: str, namespace: str, name: str) -> Obj:
        """What Kyverno sets on the resource before it creates it: name, namespace, kind, apiVersion, its labels."""
        self.spend(1)
        resource = dict(resource)
        meta = dict(resource.get("metadata") or {})
        for key, value in (("name", name), ("namespace", namespace)):
            if value:
                meta[key] = value
            else:
                meta.pop(key, None)
        if not resource.get("kind"):
            resource["kind"] = kind
        elif kind and resource["kind"] != kind:
            # Kyverno sends it to the API of generate.kind, which takes no object of another kind.
            raise kv.KyvernoError(
                f"the API server takes no {str(resource['kind'])[:40]} where the rule creates a {kind[:40]} "
                "(the kind in data is not the kind of generate)"
            )
        resource["apiVersion"] = api_version
        refused = api_refusal(api_version, str(resource["kind"]), namespace, name, self.policy, self.rule)
        if refused:
            raise kv.KyvernoError(refused)
        self.space_takes(api_version, str(resource["kind"]), namespace)
        labels = meta.get("labels")
        if labels is not None and not (isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values())):
            raise _Refused("labels that are not all texts, which Kyverno drops when it puts its own on")
        own = self.kyverno_labels() if self.options.kyverno_labels else {}
        kept = {k: v for k, v in (labels or {}).items() if self.options.kyverno_labels or not _kyverno_label(k)}
        if kept or own:
            meta["labels"] = {**kept, **own}
        else:
            meta.pop("labels", None)
        resource["metadata"] = meta
        return resource

    def space_takes(self, api_version: str, kind: str, namespace: str) -> None:
        """A namespace that is not there, or is being deleted, takes nothing new: Kyverno's create fails."""
        if not namespace:
            return
        try:
            space = self.source.find("v1", "Namespace", "", namespace)
        except Unread as exc:
            if self.source.live:
                raise _Refused(f"the namespace {namespace} to generate into: {exc}") from exc
            return
        if space is None and self.source.live:
            raise kv.KyvernoError(f"the namespace {namespace} is not there, so nothing is created in it")
        if space is not None and _meta(space).get("deletionTimestamp"):
            raise kv.KyvernoError(f"the namespace {namespace} is being deleted and takes nothing new")

    def kyverno_labels(self) -> dict[str, str]:
        t, p = self.trigger, self.policy
        if not _meta(t).get("uid"):
            # Kyverno finds what a trigger generated by this label, and no object it made has it empty.
            raise _Refused(
                "--kyverno-labels for a trigger whose file holds no metadata.uid, which Kyverno's label carries"
            )
        group, _, version = str(t.get("apiVersion") or "").rpartition("/")
        return {
            MANAGED_BY: "kyverno",
            PREFIX + "policy-name": str(_meta(p).get("name") or ""),
            PREFIX + "policy-namespace": str(_meta(p).get("namespace") or "") if p.get("kind") == "Policy" else "",
            PREFIX + "rule-name": str(self.rule.get("name") or ""),
            PREFIX + "trigger-group": group,
            PREFIX + "trigger-kind": str(t.get("kind") or ""),
            PREFIX + "trigger-namespace": str(_meta(t).get("namespace") or ""),
            PREFIX + "trigger-uid": str(_meta(t).get("uid") or ""),
            PREFIX + "trigger-version": version,
        }

    def clone(
        self, api_version: str, kind: str, namespace: str, name: str, from_space: str, from_name: str
    ) -> Obj | None:
        """``manageClone``: the source as it is, without what belongs to the source alone."""
        if from_space == namespace and from_name == name:
            return None  # Kyverno does not clone a resource onto itself
        group = api_version.rpartition("/")[0]
        if kind == "Secret" and group == "":
            # The contents of a Secret are neither read nor written here: only that there is one to copy.
            self.spend(1)
            self.unwritten.append({"kind": "Secret", "namespace": namespace, "name": name,
                                 "copyOf": {"namespace": from_space, "name": from_name}})  # fmt: skip
            return None
        try:
            source = self.source.find(api_version, kind, from_space, from_name)
        except Unread as exc:
            raise _Refused(f"the source of the clone: {exc}") from exc
        where = f"{kind} {from_space + '/' if from_space else ''}{from_name}"
        if source is None:
            if self.source.live:
                raise kv.KyvernoError(f"source resource {where} not found")
            raise _Refused(f"the source of the clone, {where}, is not among the files")
        hides = self.source.live and masked(source)
        made = copy.deepcopy(source)
        meta = dict(_meta(made))
        if self.options.kyverno_labels:
            if not meta.get("uid"):
                raise _Refused(f"--kyverno-labels for a clone of {where}, whose file holds no metadata.uid")
            labels = dict(meta.get("labels") or {})
            version = api_version.rpartition("/")[2]
            labels.update({PREFIX + "source-group": group, PREFIX + "source-version": version,
                           PREFIX + "source-kind": kind, PREFIX + "source-namespace": from_space,
                           PREFIX + "source-uid": str(meta.get("uid") or "")})  # fmt: skip
            labels[PREFIX + "clone-source"] = ""  # Kyverno marks the source before it copies it
            meta["labels"] = labels
        if from_space != namespace and meta.get("ownerReferences") is not None:
            meta.pop("ownerReferences", None)
        for key in ("uid", "selfLink", "creationTimestamp", "managedFields", "resourceVersion"):
            meta.pop(key, None)
        made["metadata"] = meta
        finished = self.finish(made, api_version, kind, namespace, name)
        if hides:
            # Part of the source was masked when it was read (what a ConfigMap holds, what kubectl applied last,
            # a value that looks like a credential). A copy of it would be a copy of the masks, so none is written;
            # it is kept to hold what is not masked against what is there.
            copied = {"namespace": from_space, "name": from_name}
            self.unwritten.append({"kind": kind, "apiVersion": api_version, "namespace": namespace, "name": name,
                                 "copyOf": copied, "desired": finished})  # fmt: skip
            return None
        return finished

    def clone_list(self, clone_list: Obj, kinds: Any, namespace: str) -> list[Obj]:
        if not isinstance(kinds, list) or not all(isinstance(k, str) for k in kinds):
            raise kv.KyvernoError("cloneList.kinds is no list of texts")
        from_space = _text_field(clone_list, "namespace")
        selector = clone_list.get("selector")
        out: list[Obj] = []
        for text in kinds:
            api_version, _, kind = text.rpartition("/")
            if kind == "Secret" and api_version == "v1":
                raise _Refused("a cloneList of Secrets, which are not read, so which ones there are is not known")
            try:
                sources = self.source.every(api_version, kind, from_space)
            except Unread as exc:
                raise _Refused(f"the sources of the cloneList: {exc}") from exc
            for source in sorted(sources, key=lambda o: str(_meta(o).get("name"))):
                chosen = vap.selects(kv.plain(selector) if selector is not None else None, vap.labels(source))
                if chosen is None:
                    raise _Refused("a cloneList selector that is no label selector")
                if not chosen or str(_meta(source).get("namespace") or "") == namespace:
                    continue
                named = str(_meta(source).get("name"))
                found = self.clone(api_version, kind, namespace, named, from_space, named)
                if found is not None:
                    out.append(found)
        return out


def _kyverno_label(key: str) -> bool:
    return key == MANAGED_BY or key.startswith(PREFIX)


def _integral(value: Any) -> Any:
    """The object as Kubernetes decodes it from YAML: a float that is a whole number arrives as one."""
    if isinstance(value, float):
        return int(value) if abs(value) < 1e21 and value == int(value) else value
    if isinstance(value, dict):
        return {k: _integral(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_integral(v) for v in value]
    return value


def _matches(rule: Obj, trigger: Obj, source: Source, about: str = "a match", excepting: bool = False) -> bool:
    """Kyverno's ``MatchesResourceDescription`` for the trigger as a request to create it; `_Refused` if untold."""
    try:
        expression = kc.match_expression(rule, kc._Where(operation="CREATE", excepting=excepting), "")
    except kc.Refused as exc:
        raise _Refused(f"{about} with {exc}") from exc
    if expression in {"true", "false"}:
        return expression == "true"
    trigger = stored(trigger, source.live)
    where = vap.resource_of(trigger)
    space = None
    if where[3] and _meta(trigger).get("namespace"):
        space = source.space(str(_meta(trigger)["namespace"]))
    names = vap._names(vap.Request(object=trigger, namespace=space), where, None, declared=False)
    try:
        return bool(cel.evaluate(expression, names))
    except cel.Unsupported as exc:
        raise _Refused(f"{about} that reads {exc}") from exc
    except cel.CelError as exc:
        raise _Refused(f"{about} that could not be worked out: {exc}") from exc


def _answer(policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, whole: bool
            ) -> tuple[str, list[Obj], list[Obj], str]:  # fmt: skip
    reading = _Reading(policy, rule, trigger, source, options, whole)
    outcome, reason, objects = reading.run()
    return outcome, objects, reading.unwritten, reason


#: What to say of an object whose answer hangs on a namespace no file gives.
SCOPE_UNTOLD = ("no namespace in its file, and whether its kind has one is not said either: give its "
                "CustomResourceDefinition, and the namespace with -n")  # fmt: skip


def _row(policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, refusal: str) -> Row | None:
    """The rule on the trigger, or None where the rule does not look at it."""
    rows = [_row_of(policy, rule, t, source, options, refusal) for t in source.readings(trigger)]
    first, last = rows[0], rows[-1]
    if (first and (first.outcome, first.objects, first.unwritten)) == (
        last and (last.outcome, last.objects, last.unwritten)
    ):  # fmt: skip
        return first
    row = first or last
    if row is None:
        return None
    return replace(row, trigger=_where(trigger), outcome="refused", reason=SCOPE_UNTOLD, objects=[], unwritten=[])


def _row_of(policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, refusal: str) -> Row | None:
    gen = rule["generate"]
    row = Row(str(_meta(policy).get("name") or ""), str(rule.get("name") or ""), _where(trigger), "refused",
              synchronize=gen.get("synchronize") is True, existing=_existing(policy, rule))  # fmt: skip
    try:
        if not _matches(rule, trigger, source):
            return None
        if refusal:
            raise _Refused(refusal)
        if not source.live and source.namespaced(trigger) and not _meta(trigger).get("namespace"):
            raise _Refused("the trigger has no namespace in its file: say which with -n, as kubectl apply -n does")
        if _meta(trigger).get("namespace") in options.skip_namespaces or (
            trigger.get("kind") == "Namespace" and _meta(trigger).get("name") in options.skip_namespaces
        ):
            row.outcome, row.reason = "nothing", "the namespace is one Kyverno is told to leave alone"
            return row
        answers = []
        for whole in (False, True):
            answers.append(kv.at_both_ends(options.now, lambda at, whole=whole: _answer(  # type: ignore[misc]
                policy, rule, trigger, source, replace(options, now=at), whole)))  # fmt: skip
        (outcome, objects, unwritten, reason), other = answers
        if (outcome, objects, unwritten) != other[:3]:
            raise _Refused("an expression that tells a whole number held as an integer (Kyverno's controller) from "
                           "one held as a float (its command line): the two would generate differently")  # fmt: skip
        row.outcome, row.reason, row.objects, row.unwritten = outcome, reason, objects, unwritten
    except (_Refused, kv.NotFollowed) as exc:
        row.outcome, row.reason = "refused", str(exc)
    except RecursionError:
        row.outcome, row.reason = "refused", "a rule or a trigger nested too deeply to follow"
    return row


def _existing(policy: Obj, rule: Obj) -> bool:
    """Whether Kyverno generates for triggers that were there before the policy: said on the rule, or (the older
    way) on the policy where the rule says nothing."""
    said = rule["generate"].get("generateExisting")
    return (said if said is not None else (policy.get("spec") or {}).get("generateExisting")) is True


def _notes(policy: Obj, rule: Obj) -> list[str]:
    gen = rule["generate"]
    notes = []
    if not _existing(policy, rule):
        notes.append(
            "generateExisting is not set: Kyverno generates for a trigger made after the policy, and this is worked "
            "out for every trigger there is"
        )
    else:
        notes.append(
            "generateExisting: a trigger that was there before the policy is asked about with no operation, so "
            "request.operation is not followed in this rule"
        )
    if gen.get("synchronize") is True and gen.get("orphanDownstreamOnPolicyDelete") is not True:
        notes.append(
            "Kyverno deletes what this rule generated when the policy or the trigger is deleted; a file in Git "
            "stays until it is taken out"
        )
    return notes


def materialize(policies: Iterable[Any], source: Source, options: Options | None = None) -> dict[str, Any]:
    """Every generate rule on every trigger: what Kyverno 1.19.2 would generate, as a report. A PolicyException
    among the policies that is not one of ``options.exceptions`` is not carried out: the rule it names is refused."""
    from kube_noob import kyverno_exceptions as kexc

    policies = list(policies)
    options = options or Options()
    followed = {kexc.called(e) for e in options.exceptions}
    exceptions = [p for p in policies if isinstance(p, dict) and p.get("kind") == "PolicyException"
                  and str(p.get("apiVersion", "")).partition("/")[0] == "kyverno.io"
                  and kexc.called(p) not in followed]  # fmt: skip
    rules = _rules(policies)
    rows: list[Row] = []
    listed: list[Obj] = []
    unread = list(source.passed)
    for policy, rule in rules:
        refusal = static_refusal(policy, rule, exceptions)
        try:
            triggers = source.triggers(_match_kinds(rule))
        except Unread as exc:
            triggers = []
            unread.append(f"{_meta(policy).get('name')} / {rule.get('name')}: {exc}")
        matched = 0
        for trigger in triggers:
            row = _row(policy, rule, trigger, source, options, refusal)
            if row is not None:
                matched += 1
                rows.append(row)
        gen = rule["generate"]
        listed.append({
            "policy": str(_meta(policy).get("name") or ""), "rule": str(rule.get("name") or ""),
            "triggers": matched, "refused": refusal,
            "synchronize": gen.get("synchronize") is True, "generateExisting": _existing(policy, rule),
            "orphanDownstreamOnPolicyDelete": gen.get("orphanDownstreamOnPolicyDelete") is True,
            "notes": _notes(policy, rule),
        })  # fmt: skip
    _own_output(rows)
    _collisions(rows)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.outcome] = counts.get(row.outcome, 0) + 1
    # A rule that is refused and matched no trigger as it was read is still a rule nobody followed.
    idle = sum(1 for r in listed if r["refused"] and not r["triggers"])
    return {
        "summary": {
            "rules": len(rules), "rulesRefused": sum(1 for r in listed if r["refused"]), "triggers": len(rows),
            "generated": counts.get("generated", 0), "nothing": counts.get("nothing", 0),
            "errors": counts.get("error", 0), "notDetermined": counts.get("refused", 0) + len(unread) + idle,
            "objects": sum(len(r.objects) for r in rows), "notWritten": sum(len(r.unwritten) for r in rows),
            "kyvernoLabels": options.kyverno_labels, "source": source.described,
        },
        "rules": listed, "rows": rows, "unread": unread,
    }  # fmt: skip


def _identity(o: Obj) -> tuple[str, str, str, str]:
    return (str(o.get("apiVersion")), str(o.get("kind")), str(_meta(o).get("namespace") or ""),
            str(_meta(o).get("name")))  # fmt: skip


def _own_output(rows: list[Row]) -> None:
    """A trigger that is itself what a rule generates here. Kyverno's webhook leaves alone what its own controller
    made (skipBackgroundRequests), so a rule that runs on new triggers only generates nothing for it. A rule with
    generateExisting goes through every trigger there is, whoever made it, so there it cannot be told; nor where
    it only follows from a row that is itself left out."""

    def made_by(kept: list[Row]) -> set[str]:
        return {_where(o) for row in kept for o in row.objects}

    first = made_by(rows)
    own = [row for row in rows if row.trigger in first]
    surely = made_by([row for row in rows if row.trigger not in first])
    for row in own:
        row.objects, row.unwritten = [], []
        if row.trigger in surely and not row.existing:
            row.outcome = "nothing"
            row.reason = "it is itself generated here, and Kyverno does not run a rule on what it generated"
        else:
            row.outcome = "refused"
            row.reason = (
                "the trigger is itself generated here: whether Kyverno runs the rule on it depends on who made it "
                "and when (generateExisting goes through every trigger there is)"
            )


def _collisions(rows: list[Row]) -> None:
    """Two rules or triggers that make the same resource: Kyverno has the later one overwrite or fail, by timing."""
    made: dict[tuple[str, str, str, str], tuple[Row, Obj]] = {}
    for row in rows:
        for o in list(row.objects):
            first = made.setdefault(_identity(o), (row, o))
            if first[0] is not row and first[1] != o:
                for r in (row, first[0]):
                    r.outcome = "refused"
                    r.reason = (f"{o.get('kind')} {_meta(o).get('name')} is generated twice and not the same: which "
                                "one Kyverno leaves there is a matter of timing")  # fmt: skip
    for row in rows:
        if row.outcome == "refused":
            row.objects, row.unwritten = [], []


# -- the check ---------------------------------------------------------------------------------------------------------


#: What may be on a generated resource without the rule saying so, and is not held against it: what the API server
#: sets on every object, what kubectl leaves behind when it applies a file, and Kyverno's own labels.
_NOT_COMPARED = frozenset(
    {f"metadata.{k}" for k in SERVER_METADATA}
    | {"status", "metadata.deletionTimestamp", "metadata.deletionGracePeriodSeconds", "metadata.generateName",
       "metadata.annotations.kubectl.kubernetes.io/last-applied-configuration", f"metadata.labels.{MANAGED_BY}"}
)  # fmt: skip


def _holds_nothing(value: Any) -> bool:
    """Null, or a text, a list or a map with nothing in it: what the API server leaves out of an object. A false
    and a zero are not that: where the field can also be absent, absent may mean something else."""
    return value is None or (isinstance(value, str | list | dict) and len(value) == 0)


_INDEX = re.compile(r"\[[0-9]+\]")


@dataclass
class _Held:
    """What holding a generated resource against what is there has found."""

    #: Paths the API server sets for this kind where the rule is silent (`SERVER_SET`).
    server: frozenset[str] = frozenset()
    differs: str = ""
    additions: list[str] = field(default_factory=list)
    masked: list[str] = field(default_factory=list)
    alike: list[str] = field(default_factory=list)

    def left_alone(self, path: str) -> bool:
        return (
            path in _NOT_COMPARED
            or path.startswith(f"metadata.labels.{PREFIX}")
            or (_INDEX.sub("[]", path) in self.server)
        )

    def added(self, have: Any, path: str) -> None:
        """What is there and the rule does not say: named, unless it is empty or the API server's own."""
        if self.left_alone(path) or _holds_nothing(have):
            return
        if isinstance(have, dict):
            for key, value in have.items():
                self.added(value, f"{path}.{key}" if path else str(key))
        elif isinstance(have, str) and masked(have):
            self.masked.append(path)
        else:
            self.additions.append(path)

    def hold(self, wanted: Any, have: Any, path: str = "") -> None:
        if self.differs:
            return
        if (isinstance(wanted, str) and masked(wanted)) or (isinstance(have, str) and masked(have)):
            self.masked.append(path)
        elif isinstance(wanted, dict):
            if not isinstance(have, dict):
                self.differs = path or "the whole"
                return
            for key, value in wanted.items():
                where = f"{path}.{key}" if path else str(key)
                if key in have:
                    self.hold(value, have[key], where)
                elif not _holds_nothing(value):
                    self.differs = self.differs or where
            for key, value in have.items():
                if key not in wanted:
                    self.added(value, f"{path}.{key}" if path else str(key))
        elif isinstance(wanted, list):
            if not isinstance(have, list) or len(have) != len(wanted):
                self.differs = path
                return
            for i, (a, b) in enumerate(zip(wanted, have, strict=True)):
                self.hold(a, b, f"{path}[{i}]")
        elif isinstance(wanted, bool) or isinstance(have, bool) or wanted is None or have is None:
            if type(wanted) is not type(have) or wanted != have:
                self.differs = path
        elif isinstance(wanted, int | float) and isinstance(have, int | float):
            if float(wanted) != float(have):
                self.differs = path
        elif type(wanted) is not type(have):
            self.differs = path
        elif wanted != have:
            if isinstance(wanted, str) and _alike(wanted, have):
                self.alike.append(path)
            else:
                self.differs = path


def _alike(a: str, b: str) -> bool:
    """Two texts Kyverno's synchronize takes for the same: equal as durations or as quantities
    (``pkg/engine/pattern``), which is also how the API server writes a quantity back (``1000m`` as ``1``)."""
    try:
        both = kv._durations(a, b)
        if both is not None:
            return both[0] == both[1]
        first, second = kv._quantity(a), kv._quantity(b)
    except kv.NotFollowed:
        return False
    return first is not None and second is not None and first == second


def _comparable(o: Obj) -> Obj:
    """What of a generated resource is held against what is there: not what the API server makes its own."""
    meta = {k: v for k, v in _meta(o).items() if k not in SERVER_METADATA}
    labels = meta.get("labels")
    if isinstance(labels, dict):
        meta["labels"] = {k: v for k, v in labels.items() if not _kyverno_label(k)}
    notes = meta.get("annotations")
    if isinstance(notes, dict):
        meta["annotations"] = {k: v for k, v in notes.items() if "last-applied-configuration" not in k}
    return {k: v for k, v in {**o, "metadata": meta}.items() if k != "status"}


def _server_paths(api_version: str, kind: str) -> frozenset[str]:
    return frozenset(p.lstrip("+") for p in SERVER_SET.get((api_version.rpartition("/")[0], kind), ()))


STATES = ("present", "missing", "drifted", "additions", "driftedUnsynchronized", "notDetermined")


def check(report: dict[str, Any], source: Source) -> dict[str, Any]:
    """`materialize`'s report held against what is there. Each generated resource is

    - ``present``: every field the rule sets is there with that value, and nothing is there beside;
    - ``missing``;
    - ``drifted``: a field the rule sets is not there with that value;
    - ``additions``: what the rule sets is there, and so is something it does not say (an ``ingress`` on a
      default-deny). Kyverno's synchronize would have put the rule's resource back, so this fails like a drift;
    - ``driftedUnsynchronized``: either of the two under a rule without ``synchronize``, which Kyverno would have
      left, and which is said and does not fail;
    - ``notDetermined``: it is there and could not be held against the rule: a Secret, whose contents are not
      looked at; a part the read of a cluster masks.

    Nothing is ``present`` that was not compared."""
    found: list[Obj] = []
    counts = dict.fromkeys(STATES, 0)
    for row in report["rows"]:
        targets = [(o, False) for o in row.objects] + [(s, True) for s in row.unwritten]
        for o, unwritten in targets:
            ident = _identity(o)
            if unwritten:
                ident = (str(o.get("apiVersion", "v1")), str(o["kind"]), o["namespace"], o["name"])
            entry: Obj = {"policy": row.policy, "rule": row.rule, "trigger": row.trigger, "apiVersion": ident[0],
                          "kind": ident[1], "namespace": ident[2], "name": ident[3]}  # fmt: skip
            desired = o.get("desired") if unwritten else o
            try:
                have = source.find(*ident)
            except Unread as exc:
                entry.update(state="notDetermined", reason=str(exc))
            else:
                if have is None:
                    entry.update(state="missing")
                elif desired is None:
                    entry.update(state="notDetermined", reason="it is there; what a Secret holds is not looked at")
                else:
                    held_to = _Held(_server_paths(ident[0], ident[1]))
                    held_to.hold(_comparable(desired), _comparable(have))
                    entry.update(_state(held_to, row.synchronize))
            counts[entry["state"]] += 1
            found.append(entry)
    counts["notDetermined"] += report["summary"]["notDetermined"]
    return {"summary": {**report["summary"], **counts}, "resources": found, "unread": report["unread"]}


def _state(held_to: _Held, synchronize: bool) -> Obj:
    alike = ""
    if held_to.alike:
        alike = f"; {', '.join(held_to.alike[:3])} is written otherwise and is the same quantity or duration"
    if held_to.differs or held_to.additions:
        said = f"differs at {held_to.differs}" if held_to.differs else f"holds more: {', '.join(held_to.additions[:5])}"
        if not synchronize:
            return {"state": "driftedUnsynchronized",
                    "reason": f"{said}; the rule does not synchronize, so Kyverno would have left it"}  # fmt: skip
        return {"state": "drifted" if held_to.differs else "additions", "reason": said + alike}
    if held_to.masked:
        return {"state": "notDetermined",
                "reason": f"it is there, and {', '.join(held_to.masked[:3])} is masked in what kube-noob reads "
                "from a cluster, so it is not compared"}  # fmt: skip
    return {"state": "present", **({"reason": alike[2:]} if alike else {})}


def exit_code(report: dict[str, Any], checked: dict[str, Any] | None = None) -> int:
    """0 nothing is wrong; 1 a resource is missing or drifted, or Kyverno itself has an error on a trigger; 5
    neither, and something could not be determined."""
    summary = report["summary"]
    failed = summary["errors"]
    unsure = summary["notDetermined"]
    if checked is not None:
        failed += checked["summary"]["missing"] + checked["summary"]["drifted"] + checked["summary"]["additions"]
        unsure = checked["summary"]["notDetermined"]
    return 1 if failed else 5 if unsure else 0


# -- files -------------------------------------------------------------------------------------------------------------


def _slug(text: str) -> str:
    cleaned = _SAFE.sub("_", text).lstrip(".-") or "_"
    if cleaned == text and len(cleaned) <= MAX_FILE_NAME:
        return cleaned
    return cleaned[: MAX_FILE_NAME - 13] + "-" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def file_of(o: Obj) -> str:
    """The path, under the output directory, of one generated resource: its namespace, then kind and name.
    Nothing of the resource reaches the path but letters, digits, dot, dash and underscore."""
    _, kind, namespace, name = _identity(o)
    return f"{_slug(namespace) if namespace else '_cluster'}/{_slug(kind.lower())}-{_slug(name)}.yaml"


def write(report: dict[str, Any], directory: str | Path, dump: Any) -> list[str]:
    """Write each generated resource under the directory, one file each; a Secret is a note, never a manifest.

    Refuses to overwrite: a file that is there already is somebody's. Returns the paths written."""
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    base = root.resolve()
    planned: dict[str, str] = {}

    def plan(path: str, text: str, whole: str) -> None:
        # Two resources that would share a file (names that differ only in case, a kind of two groups) are told
        # apart by a hash of all that names them.
        taken = {p.lower(): p for p in planned}
        if path.lower() in taken and planned[taken[path.lower()]] != text:
            stem, dot, ending = path.partition(".")
            path = f"{stem}-{hashlib.sha256(whole.encode('utf-8', 'replace')).hexdigest()[:12]}{dot}{ending}"
        planned.setdefault(path, text)

    for row in report["rows"]:
        for o in row.objects:
            plan(file_of(o), "---\n" + dump(o), "/".join(_identity(o)))
        for s in row.unwritten:
            kind = str(s["kind"])
            path = file_of({"kind": kind, "metadata": s})[: -len(".yaml")] + f".{kind.lower()}-not-written.txt"
            src = s["copyOf"]
            of = "made from the data of the rule"
            if src and kind == "Secret":
                of = f"a copy of Secret {src['namespace']}/{src['name']}, if that one is there (it is not looked at)"
            elif src:
                of = f"a copy of {kind} {src['namespace'] + '/' if src['namespace'] else ''}{src['name']}"
            end = (
                "kube-noob does not read or write what a Secret holds. Bring it there with what holds your secrets.\n"
                if kind == "Secret"
                else "kube-noob masks part of what it reads from a cluster (what a ConfigMap holds, what was applied "
                "last, a value that looks like a credential). Give the source as a file (-f) to have the copy "
                "written.\n"
            )
            text = f"{kind} {s['namespace']}/{s['name']} is {of} (policy {row.policy}, rule {row.rule}).\n{end}"
            plan(path, text, f"{kind}/{s['namespace']}/{s['name']}")
    targets = []
    for relative in sorted(planned):
        if (base / relative).is_symlink() or (base / relative).exists():
            raise FileExistsError(str(base / relative))
        target = (base / relative).resolve()
        if base not in target.parents:
            raise ValueError(f"a path that leaves the output directory through a link: {relative[:80]!r}")
        targets.append((relative, target))
    for relative, target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Made here or not at all: "x" fails for a file, and for a link, that is there by now.
        with target.open("x", encoding="utf-8") as handle:
            handle.write(planned[relative])
    return [relative for relative, _ in targets]
