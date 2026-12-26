"""A ValidatingAdmissionPolicy and its bindings, decided here as the API server decides them (G648).

The API server answers one question for each request: does this policy, through this binding, refuse it? This answers
the same question from files: the policy, its bindings, the object, and whatever else the policy reads (the object
before the change, the namespace, a parameter object). It follows ``plugin/policy/validating`` of the API server: the
match constraints of the policy and of the binding, the match conditions, the variables, each validation, and the
failure policy for an expression that fails.

- **Not matched is said apart from allowed.** A policy that does not look at an object did not pass it.
- **What is only known in a cluster is not guessed.** Who is asking, what they may do, the labels of a namespace that
  is not in the files and a parameter object that was not given make the answer ``undetermined`` when the policy reads
  them, and only then.
- **The object is the one it is given.** The API server fills in defaults before it asks a policy, and its admission
  plugins add to a pod. ``kube_noob.filled`` does the same to a manifest first, so that the answer here is the answer
  at the door and not the answer about a file.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from kube_noob import cel

Obj = dict[str, Any]
Outcome = Literal["allowed", "denied", "warned", "audited", "not-matched", "undetermined"]

#: (API group, kind) -> (resource, namespaced, version), as an API server of Kubernetes 1.35 lists them.
BUILT_IN: dict[tuple[str, str], tuple[str, bool, str]] = {
    ("", "Pod"): ("pods", True, "v1"), ("", "Service"): ("services", True, "v1"),
    ("", "ConfigMap"): ("configmaps", True, "v1"), ("", "Secret"): ("secrets", True, "v1"),
    ("", "ServiceAccount"): ("serviceaccounts", True, "v1"), ("", "Namespace"): ("namespaces", False, "v1"),
    ("", "Node"): ("nodes", False, "v1"), ("", "PersistentVolume"): ("persistentvolumes", False, "v1"),
    ("", "PersistentVolumeClaim"): ("persistentvolumeclaims", True, "v1"),
    ("", "ReplicationController"): ("replicationcontrollers", True, "v1"),
    ("", "ResourceQuota"): ("resourcequotas", True, "v1"), ("", "LimitRange"): ("limitranges", True, "v1"),
    ("", "Endpoints"): ("endpoints", True, "v1"), ("", "Event"): ("events", True, "v1"),
    ("", "PodTemplate"): ("podtemplates", True, "v1"), ("", "Binding"): ("bindings", True, "v1"),
    ("apps", "Deployment"): ("deployments", True, "v1"), ("apps", "StatefulSet"): ("statefulsets", True, "v1"),
    ("apps", "DaemonSet"): ("daemonsets", True, "v1"), ("apps", "ReplicaSet"): ("replicasets", True, "v1"),
    ("apps", "ControllerRevision"): ("controllerrevisions", True, "v1"),
    ("batch", "Job"): ("jobs", True, "v1"), ("batch", "CronJob"): ("cronjobs", True, "v1"),
    ("autoscaling", "HorizontalPodAutoscaler"): ("horizontalpodautoscalers", True, "v2"),
    ("policy", "PodDisruptionBudget"): ("poddisruptionbudgets", True, "v1"),
    ("networking.k8s.io", "Ingress"): ("ingresses", True, "v1"),
    ("networking.k8s.io", "IngressClass"): ("ingressclasses", False, "v1"),
    ("networking.k8s.io", "NetworkPolicy"): ("networkpolicies", True, "v1"),
    ("rbac.authorization.k8s.io", "Role"): ("roles", True, "v1"),
    ("rbac.authorization.k8s.io", "RoleBinding"): ("rolebindings", True, "v1"),
    ("rbac.authorization.k8s.io", "ClusterRole"): ("clusterroles", False, "v1"),
    ("rbac.authorization.k8s.io", "ClusterRoleBinding"): ("clusterrolebindings", False, "v1"),
    ("storage.k8s.io", "StorageClass"): ("storageclasses", False, "v1"),
    ("storage.k8s.io", "CSIDriver"): ("csidrivers", False, "v1"),
    ("storage.k8s.io", "VolumeAttachment"): ("volumeattachments", False, "v1"),
    ("scheduling.k8s.io", "PriorityClass"): ("priorityclasses", False, "v1"),
    ("node.k8s.io", "RuntimeClass"): ("runtimeclasses", False, "v1"),
    ("coordination.k8s.io", "Lease"): ("leases", True, "v1"),
    ("discovery.k8s.io", "EndpointSlice"): ("endpointslices", True, "v1"),
    ("certificates.k8s.io", "CertificateSigningRequest"): ("certificatesigningrequests", False, "v1"),
    ("apiextensions.k8s.io", "CustomResourceDefinition"): ("customresourcedefinitions", False, "v1"),
    ("apiregistration.k8s.io", "APIService"): ("apiservices", False, "v1"),
    ("admissionregistration.k8s.io", "ValidatingWebhookConfiguration"):
        ("validatingwebhookconfigurations", False, "v1"),
    ("admissionregistration.k8s.io", "MutatingWebhookConfiguration"): ("mutatingwebhookconfigurations", False, "v1"),
    ("admissionregistration.k8s.io", "ValidatingAdmissionPolicy"): ("validatingadmissionpolicies", False, "v1"),
    ("admissionregistration.k8s.io", "ValidatingAdmissionPolicyBinding"):
        ("validatingadmissionpolicybindings", False, "v1"),
    ("resource.k8s.io", "ResourceClaim"): ("resourceclaims", True, "v1"),
    ("resource.k8s.io", "ResourceClaimTemplate"): ("resourceclaimtemplates", True, "v1"),
    ("resource.k8s.io", "DeviceClass"): ("deviceclasses", False, "v1"),
    ("flowcontrol.apiserver.k8s.io", "FlowSchema"): ("flowschemas", False, "v1"),
    ("flowcontrol.apiserver.k8s.io", "PriorityLevelConfiguration"): ("prioritylevelconfigurations", False, "v1"),
}  # fmt: skip
#: kind -> API group, where a built-in kind has one.
GROUP_OF = {kind: group for group, kind in BUILT_IN}


@dataclass
class Request:
    """One admission request, as far as files can describe it."""

    object: Obj | None
    old: Obj | None = None
    operation: str = "CREATE"
    subresource: str = ""
    #: The object's namespace, or None where the files do not hold it. Its labels decide a namespaceSelector.
    namespace: Obj | None = None
    #: Who asks (`request.userInfo`), or None where that is not known.
    user: Obj | None = None
    #: Asked with ``--dry-run=server``: nothing is stored, and a policy may read that.
    dry_run: bool = False
    #: With a ``subresource`` whose object is of a kind of its own (the PodExecOptions of ``pods/exec``, the Scale of
    #: ``deployments/scale``): the object it is a part of, which gives the request its resource, name and namespace.
    parent: Obj | None = None

    @property
    def target(self) -> Obj:
        return (self.old if self.object is None else self.object) or {}

    @property
    def about(self) -> Obj:
        return self.parent or self.target


@dataclass
class Violation:
    policy: str
    binding: str
    message: str
    actions: tuple[str, ...]
    expression: str = ""
    error: bool = False


@dataclass
class Decision:
    outcome: Outcome = "not-matched"
    violations: list[Violation] = field(default_factory=list)
    #: Why it could not be told, each with the policy it is about.
    unknown: list[str] = field(default_factory=list)
    #: Policies that looked at the object, whatever they said.
    matched: list[str] = field(default_factory=list)
    #: Match conditions that were false, by name: why a policy that was shown the request did not look at it.
    unmet: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def meta(o: Mapping[str, Any] | None) -> Obj:
    m = (o or {}).get("metadata")
    return m if isinstance(m, dict) else {}


def labels(o: Mapping[str, Any] | None) -> dict[str, str]:
    found = meta(o).get("labels")
    return {str(k): str(v) for k, v in found.items()} if isinstance(found, dict) else {}


def space_labels(namespace: Mapping[str, Any] | None) -> dict[str, str]:
    """A namespace's labels as the API server holds them: with the one it sets itself on every namespace, whatever
    the file says. A binding that selects a namespace by its name selects by this label."""
    have = labels(namespace)
    name = meta(namespace).get("name")
    if name:
        have["kubernetes.io/metadata.name"] = str(name)
    return have


def resource_of(o: Mapping[str, Any]) -> tuple[str, str, str, bool, bool]:
    """(group, version, resource, namespaced, known). A kind that is not built in gets the usual plural, said as a
    guess."""
    group, _, version = str(o.get("apiVersion") or "v1").rpartition("/")
    kind = str(o.get("kind") or "")
    if (group, kind) in BUILT_IN:
        resource, namespaced, _ = BUILT_IN[(group, kind)]
        return group, version, resource, namespaced, True
    low = kind.lower()
    plural = (
        low + "es" if low.endswith(("s", "x", "ch", "sh")) else low[:-1] + "ies" if low.endswith("y") else low + "s"
    )
    return group, version, plural, bool(meta(o).get("namespace")), False


# -- matching ------------------------------------------------------------------------------------------------------


def selects(selector: Any, have: Mapping[str, str]) -> bool | None:
    """A label selector against labels; None where the selector is not one."""
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return None
    wanted = selector.get("matchLabels") or {}
    rules = selector.get("matchExpressions") or []
    if not isinstance(wanted, dict) or not isinstance(rules, list):
        return None
    if any(have.get(str(k)) != str(v) for k, v in wanted.items()):
        return False
    for r in rules:
        if not isinstance(r, dict) or not isinstance(r.get("key"), str):
            return None
        key, op, values = r["key"], r.get("operator"), [str(v) for v in r.get("values") or []]
        if op == "In":
            ok = have.get(key) in values and key in have
        elif op == "NotIn":
            ok = key not in have or have[key] not in values
        elif op == "Exists":
            ok = key in have
        elif op == "DoesNotExist":
            ok = key not in have
        else:
            return None
        if not ok:
            return False
    return True


def _in(values: Any, value: str) -> bool:
    return isinstance(values, list) and ("*" in values or value in values)


#: A rule that names this kind in another version. The API server converts the object and asks the policy all the
#: same (matchPolicy: Equivalent, the default); what the converted object holds is not known here.
OTHER_VERSION = "another version"


def _rule(
    rule: Any, req: Request, where: tuple[str, str, str, bool, bool], equivalent: bool = False
) -> bool | str | None:
    """Whether one resource rule names the request. None where the kind's resource name was a guess and missed."""
    if not isinstance(rule, dict):
        return False
    group, version, resource, namespaced, known = where
    if not _in(rule.get("operations") or ["*"], req.operation):
        return False
    if not _in(rule.get("apiGroups"), group):
        return False
    other_version = not _in(rule.get("apiVersions"), version)
    if other_version and not equivalent:
        return False
    scope = rule.get("scope") or "*"
    listed = rule.get("resources")
    if not isinstance(listed, list):
        return False
    full = f"{resource}/{req.subresource}" if req.subresource else resource
    hit = any(
        r in {"*/*", full} or (r == "*" and not req.subresource)
        or (req.subresource and r in {f"{resource}/*", f"*/{req.subresource}"})
        for r in listed
    )  # fmt: skip
    if not hit:
        # A resource name that was made up from the kind cannot say that the rule is about something else.
        return None if not known and not req.subresource else False
    if scope != "*" and known and (scope == "Namespaced") != namespaced:
        return False
    names = rule.get("resourceNames")
    if names and str(meta(req.about).get("name") or "") not in names:
        return False
    return OTHER_VERSION if other_version else True


def _constraints(spec: Any, req: Request, where: tuple[str, str, str, bool, bool], out: list[str]) -> bool | None:
    """matchConstraints or matchResources. None where it could not be told, with the reason in ``out``."""
    if spec is None:
        return True
    if not isinstance(spec, dict):
        return False
    rules = spec.get("resourceRules")
    unknown = False
    equivalent = (spec.get("matchPolicy") or "Equivalent") != "Exact"
    if rules is not None:
        got = [_rule(r, req, where, equivalent) for r in rules] if isinstance(rules, list) else []
        if True not in got:
            if OTHER_VERSION in got:
                out.append(f"the policy names {req.target.get('kind')} in another version than the file's: the API "
                           "server converts the object first, and what it then holds is not known here")  # fmt: skip
                unknown = True
            elif any(g is None for g in got):
                out.append(f"the kind {req.target.get('kind')} is not one this knows the resource name of, and the "
                           "policy names its resources")  # fmt: skip
                unknown = True
            else:
                return False
    for r in spec.get("excludeResourceRules") or []:
        excluded = _rule(r, req, where, equivalent)
        if excluded is True:
            return False
        if excluded == OTHER_VERSION:
            out.append("the policy leaves out this kind in another version than the file's")
            unknown = True
    own = selects(spec.get("objectSelector"), labels(req.object))
    old = selects(spec.get("objectSelector"), labels(req.old)) if req.old is not None else False
    if own is None:
        out.append("an objectSelector that is not a label selector")
        return None
    if not own and not old:
        return False
    wanted = spec.get("namespaceSelector")
    if wanted:
        if where[2] == "namespaces" and not where[0]:
            space: Mapping[str, str] | None = space_labels(req.target)
        elif not where[3]:
            if not where[4]:
                # Whether a kind that is not Kubernetes' own lives in a namespace is not in its manifest.
                out.append(f"whether {req.target.get('kind')} lives in a namespace: the file names none, and the "
                           "policy selects by the namespace's labels")  # fmt: skip
                return None
            return None if unknown else True  # a cluster-wide object is matched whatever the selector says
        elif req.namespace is not None:
            space = space_labels(req.namespace)
        else:
            space = None
        if space is None:
            name = str(meta(req.about).get("namespace") or "default")
            only = _by_name_only(wanted)
            if only is None:
                out.append(f"the labels of the namespace {name}: the policy selects by them, and the namespace is "
                           "not in the files")  # fmt: skip
                return None
            space = {"kubernetes.io/metadata.name": name}
        hit = selects(wanted, space)
        if hit is None:
            out.append("a namespaceSelector that is not a label selector")
            return None
        if not hit:
            return False
    return None if unknown else True


def _by_name_only(selector: Any) -> bool | None:
    """True where the selector reads only the label every namespace has, with its own name."""
    if not isinstance(selector, dict):
        return None
    keys = [*(selector.get("matchLabels") or {})]
    keys += [r.get("key") for r in selector.get("matchExpressions") or [] if isinstance(r, dict)]
    return True if keys and all(k == "kubernetes.io/metadata.name" for k in keys) else None


_WORST_FIRST: tuple[Outcome, ...] = ("denied", "undetermined", "warned", "audited", "allowed")

# -- deciding ------------------------------------------------------------------------------------------------------


def _names(req: Request, where: tuple[str, str, str, bool, bool], params: Any, declared: bool = True) -> dict[str, Any]:
    target = req.about
    group, version, resource, _, _ = where
    of_group, _, of_version = str(req.target.get("apiVersion") or "v1").rpartition("/")
    kind = {"group": of_group, "version": of_version, "kind": str(req.target.get("kind") or "")}
    asked: Obj = {
        "operation": req.operation, "dryRun": req.dry_run,
        "kind": kind,
        "resource": {"group": group, "version": version, "resource": resource},
        "requestKind": dict(kind),
        "requestResource": {"group": group, "version": version, "resource": resource},
        "userInfo": req.user if req.user is not None else cel.Unknown("who makes the request"),
        "uid": cel.Unknown("the request's uid"), "options": cel.Unknown("the request's options"),
    }  # fmt: skip
    # The API server leaves out what is empty, and a policy that reads it then fails: `request.subResource == ""`.
    said = {
        "name": str(meta(target).get("name") or ""),
        "subResource": req.subresource,
        "requestSubResource": req.subresource,
        "namespace": str(meta(target).get("namespace") or ("default" if where[3] else "")),
    }
    asked.update({k: v for k, v in said.items() if v})
    space: Any = req.namespace
    if space is None:
        space = cel.Unknown("the namespace object, which is not in the files") if where[3] else None
    elif isinstance(space, dict) and meta(space).get("name"):
        space = {**space, "metadata": {**meta(space), "labels": space_labels(space)}}
    names = {
        "object": req.object, "oldObject": req.old, "request": asked, "namespaceObject": space,
        "authorizer": cel.Unknown("what the requester may do (authorizer)"),
    }  # fmt: skip
    if declared:
        names["params"] = params  # a policy without paramKind has no `params` to read
    return names


def decide(
    policy: Obj, bindings: Sequence[Obj], req: Request, params: Iterable[Obj] | None = None, complete: bool = False
) -> Decision:
    """What one policy does with one request, through each of its bindings.

    ``complete`` says that ``params`` are all the parameter objects there are, as when a cluster was read: a
    parameter that is not among them is then missing, and not merely unknown."""
    out = Decision()
    name = str(meta(policy).get("name") or "")
    spec = policy.get("spec")
    if not isinstance(spec, dict):
        out.outcome = "undetermined"
        out.unknown.append(f"{name}: the policy has no spec")
        return out
    where = resource_of(req.about)
    why: list[str] = []
    looks = _constraints(spec.get("matchConstraints") or {"resourceRules": []}, req, where, why)
    if looks is False:
        return out
    mine = [b for b in bindings if isinstance(b.get("spec"), dict) and b["spec"].get("policyName") == name]
    if not mine:
        out.notes.append(f"{name}: no binding names it, so it does nothing")
        return out
    fail_closed = (spec.get("failurePolicy") or "Fail") != "Ignore"
    worst: list[str] = []
    for b in mine:
        bname, bspec = str(meta(b).get("name") or ""), b["spec"]
        reasons = list(why)
        hit = _constraints(bspec.get("matchResources"), req, where, reasons)
        if hit is False:
            continue
        if hit is None or looks is None:
            out.unknown += [f"{name}: {r}" for r in reasons]
            worst.append("undetermined")
            continue
        chosen, missing = _params(spec, bspec, req, params, complete)
        if missing == "skip":
            continue
        if missing:
            if missing == "deny":
                actions = tuple(bspec.get("validationActions") or ["Deny"])
                why_not = "the parameter object the binding names is not there"
                out.violations.append(Violation(name, bname, why_not, actions, error=True))
                worst.append(_action(bspec))
            else:
                out.unknown.append(f"{name}: {missing}")
                worst.append("undetermined")
            continue
        for chosen_one in chosen:
            worst.append(_one(policy, name, bname, bspec, req, where, chosen_one, fail_closed, out))
    seen = [w for w in worst if w != "not-matched"]
    if seen:
        out.matched.append(name)
        # A refusal that is certain stands whatever else could not be told.
        for o in _WORST_FIRST:
            if o in seen:
                out.outcome = o
                break
    return out


def _action(bspec: Obj) -> str:
    actions = bspec.get("validationActions") or ["Deny"]
    return "denied" if "Deny" in actions else "warned" if "Warn" in actions else "audited"


def _params(
    spec: Obj, bspec: Obj, req: Request, given: Iterable[Obj] | None, complete: bool = False
) -> tuple[list[Any], str]:
    """The parameter objects of a binding, and "" or why there is none: "skip", "deny", or a sentence."""
    kind, ref = spec.get("paramKind"), bspec.get("paramRef")
    if not isinstance(kind, dict) or not isinstance(ref, dict):
        return [None], ""
    if given is None:
        return [], f"the {kind.get('kind')} that the binding names as its parameter was not given"
    space = ref.get("namespace") or (
        (meta(req.about).get("namespace") or "default") if resource_of(req.about)[3] else None
    )
    found = []
    for o in given:
        if o.get("kind") != kind.get("kind") or str(o.get("apiVersion")) != str(kind.get("apiVersion")):
            continue
        # A parameter written without a namespace is one of `default`, as it would be applied.
        own = meta(o).get("namespace") or ("default" if resource_of(o)[3] or not resource_of(o)[4] else None)
        if space and own and own != space:
            continue
        if ref.get("name"):
            if meta(o).get("name") == ref["name"]:
                found.append(o)
        elif selects(ref.get("selector") or {}, labels(o)):
            found.append(o)
    if found:
        return found, ""
    if not complete:
        # Files are not the cluster: a parameter that is not among them may well be there.
        named = ref.get("name") or "the binding selects"
        return [], f"the {kind.get('kind')} {named} that the binding takes as its parameter is not among the files"
    return [], "skip" if ref.get("parameterNotFoundAction") == "Allow" else "deny"


def _one(
    policy: Obj, name: str, bname: str, bspec: Obj, req: Request, where: tuple[str, str, str, bool, bool],
    params: Any, fail_closed: bool, out: Decision,
) -> str:  # fmt: skip
    spec = policy["spec"]
    names = _names(req, where, params, isinstance(spec.get("paramKind"), dict))
    sources = {
        str(v.get("name")): str(v.get("expression") or "")
        for v in spec.get("variables") or [] if isinstance(v, dict)
    }  # fmt: skip
    names["variables"] = cel.lazy(sources, names)
    actions = tuple(bspec.get("validationActions") or ["Deny"])
    verdict = _action(bspec)

    def unknown(why: str) -> str:
        out.unknown.append(f"{name}: {why}")
        return "undetermined"

    # Every condition is asked: one that is false means the policy does not look, whatever else failed or could not
    # be told. Only where none is false does a failure count, and then by the failure policy.
    broke: tuple[str, str] | None = None
    untold_condition = ""
    for c in spec.get("matchConditions") or []:
        expression = str(c.get("expression") if isinstance(c, dict) else c)
        try:
            got = cel.evaluate(expression, names)
        except cel.Unsupported as exc:
            untold_condition = untold_condition or str(exc)
            continue
        except cel.CelError as exc:
            broke = broke or (expression, str(exc))
            continue
        if got is not True:
            out.unmet.append(str(c.get("name") if isinstance(c, dict) else ""))
            return "not-matched"
    if untold_condition:
        return unknown(untold_condition)
    if broke is not None:
        if not fail_closed:
            return "not-matched"
        out.violations.append(Violation(name, bname, f"a match condition failed: {broke[1]}", actions, broke[0], True))
        return verdict
    failed = untold = False
    for v in spec.get("validations") or []:
        if not isinstance(v, dict):
            continue
        expression = str(v.get("expression") or "")
        try:
            got = cel.evaluate(expression, names)
            error = ""
        except cel.Unsupported as exc:
            untold = bool(unknown(str(exc)))
            continue
        except cel.CelError as exc:
            got, error = None, str(exc)
        if got is True or (error and not fail_closed):
            continue
        failed = True
        out.violations.append(Violation(name, bname, _message(v, names, expression, error), actions, expression,
                                        bool(error)))  # fmt: skip
    # A refusal that is certain stands whatever else could not be told: this binding can do no more than refuse.
    return verdict if failed else "undetermined" if untold else "allowed"


#: The longest message an API server takes from a messageExpression, in bytes: past it the policy's own words are said.
MAX_MESSAGE = 5 * 1024


def _message(v: Obj, names: Mapping[str, Any], expression: str, error: str) -> str:
    if error:
        return f"the expression failed ({error}), which refuses under failurePolicy: Fail"
    made = v.get("messageExpression")
    if isinstance(made, str):
        try:
            text = cel.evaluate(made, names)
            text = text.strip(cel.GO_SPACE) if isinstance(text, str) else ""
            if text and "\n" not in text and len(text.encode("utf-8", "surrogatepass")) <= MAX_MESSAGE:
                return text
        except (cel.CelError, cel.Unsupported):
            pass
    said = v.get("message")
    return said.strip() if isinstance(said, str) and said.strip() else f"failed expression: {expression.strip()}"


def variables(policy: Obj, req: Request, params: Any = None) -> cel.Lazy:
    """The policy's ``variables`` for one request, each worked out when it is read."""
    spec = policy.get("spec") or {}
    names = _names(req, resource_of(req.about), params, isinstance(spec.get("paramKind"), dict))
    sources = {
        str(v.get("name")): str(v.get("expression") or "")
        for v in spec.get("variables") or [] if isinstance(v, dict)
    }  # fmt: skip
    return cel.lazy(sources, names)


def decide_all(
    policies: Sequence[Obj], bindings: Sequence[Obj], req: Request, params: Iterable[Obj] | None = None
) -> Decision:
    """Every policy on one request: refused when one refuses, undetermined when none refuses and one cannot be told."""
    total = Decision()
    given = list(params) if params is not None else None
    seen: list[str] = []
    for p in policies:
        d = decide(p, bindings, req, given)
        total.violations += d.violations
        total.unknown += d.unknown
        total.matched += d.matched
        total.unmet += d.unmet
        total.notes += d.notes
        seen.append(d.outcome)
    for o in _WORST_FIRST:
        if o in seen:
            total.outcome = o
            break
    return total


#: The controllers whose pods the API server asks a policy about only when they are made, later and one by one.
_IN_SPEC = ("spec", "template")
POD_OWNERS = {"Deployment": _IN_SPEC, "StatefulSet": _IN_SPEC, "DaemonSet": _IN_SPEC, "ReplicaSet": _IN_SPEC,
              "ReplicationController": _IN_SPEC, "Job": _IN_SPEC,
              "CronJob": ("spec", "jobTemplate", "spec", "template")}  # fmt: skip


def pod_of(owner: Mapping[str, Any]) -> Obj | None:
    """The pod a controller would make, as far as its template says: what a policy for pods is asked about."""
    path = POD_OWNERS.get(str(owner.get("kind")))
    if path is None or not str(owner.get("apiVersion", "")).startswith(("apps/", "batch/", "v1")):
        return None
    at: Any = owner
    for key in path:
        at = at.get(key) if isinstance(at, dict) else None
    if not isinstance(at, dict) or not isinstance(at.get("spec"), dict):
        return None
    about = dict(at.get("metadata") or {}) if isinstance(at.get("metadata"), dict) else {}
    about.pop("name", None)
    about["generateName"] = f"{meta(owner).get('name') or ''}-"
    if meta(owner).get("namespace"):
        about["namespace"] = meta(owner)["namespace"]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": about, "spec": at["spec"]}


def admit(
    documents: Iterable[Any], policies: Sequence[Obj], bindings: Sequence[Obj], pods: bool = True,
    beside: Iterable[Any] = (),
) -> list[Obj]:  # fmt: skip
    """Each object among the documents as a request to create it, and what the policies do with it.

    A Namespace among the documents, or ``beside`` them, gives the labels a namespace selector reads; any object there
    may be the parameter a binding names. With ``pods``, the pod of each controller is asked about as well, since the
    API server asks a policy for pods about that pod and not about the Deployment."""

    def objects(given: Iterable[Any]) -> list[Obj]:
        return [d for d in given if isinstance(d, dict) and d.get("kind") and isinstance(d.get("metadata"), dict)]

    docs = objects(documents)
    known = [*docs, *objects(beside)]
    spaces = {
        str(meta(d).get("name")): d for d in known if d.get("kind") == "Namespace" and d.get("apiVersion") == "v1"
    }
    rows: list[Obj] = []
    for d in docs:
        asked = [(d, "")]
        made = pod_of(d) if pods else None
        if made is not None:
            asked.append((made, f"the pod of {d.get('kind')}/{meta(d).get('name')}"))
        for o, of in asked:
            space = spaces.get(str(meta(o).get("namespace") or ("default" if resource_of(o)[3] else "")))
            told = decide_all(policies, bindings, Request(o, namespace=space), known)
            row: Obj = {"kind": str(o.get("kind")), "name": str(meta(o).get("name") or meta(o).get("generateName")),
                        "namespace": str(meta(o).get("namespace") or ""), "outcome": told.outcome}  # fmt: skip
            if of:
                row["of"] = of
            if told.violations:
                row["refusedBy"] = [{"policy": v.policy, "binding": v.binding, "message": v.message,
                                     "actions": list(v.actions)} for v in told.violations]  # fmt: skip
            if told.unknown:
                row["notDetermined"] = list(dict.fromkeys(told.unknown))
            row["policies"] = list(told.matched)
            rows.append(row)
    return rows


__all__ = ["BUILT_IN", "Decision", "Request", "Violation", "admit", "decide", "decide_all", "pod_of", "resource_of",
           "variables"]  # fmt: skip
