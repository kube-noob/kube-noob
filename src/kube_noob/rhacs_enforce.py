"""RHACS policies as ValidatingAdmissionPolicies, so that the API server itself refuses what they are about (G692).

StackRox blocks with an admission controller of its own, which asks Central's policies. Kubernetes asks a
ValidatingAdmissionPolicy with nothing installed, also for the CONNECT that a ``kubectl exec`` is (the plugin's
handler takes ``admission.Connect``, and ``ConnectResource`` asks it before it connects). :func:`compile_policy`
writes one for a policy that it can carry over whole, and refuses every other: a policy that blocks less than the one
it is named after would look like a guard.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_objects as objects
from kube_noob import sanitize

Obj = dict[str, Any]


class CannotCarry(ValueError):
    """Why a policy has no admission policy that says the same."""


def lit(text: str) -> str:
    """A CEL string. JSON's escapes are among CEL's."""
    return json.dumps(text)


@dataclass
class Compiled:
    policy: str
    name: str
    action: str
    documents: list[Obj]
    notes: list[str] = field(default_factory=list)


_CONNECTS = {"PODS_EXEC": "pods/exec", "PODS_ATTACH": "pods/attach", "PODS_PORTFORWARD": "pods/portforward"}


def _full(pattern: str | None, subject: str) -> str:
    return "true" if pattern is None else f"{subject}.matches({lit(pattern)})"


def _one(value: str, subject: str) -> str:
    """``rhacs_engine._text_test`` in CEL."""
    negated = value.startswith("!")
    value = value[1:] if negated else value
    if value.startswith("r/"):
        rest = value[2:]
        if rest.startswith("c/"):
            said = "true" if rest == "c/" else f"{subject}.matches({lit(f'(?i:{rest[2:]})')})"
        else:
            said = _full(eng.whole_text(rest), subject)
    else:
        quoted = value.startswith('"')
        if quoted and len(value) > 1 and value.endswith('"'):
            value = value[1:-1]
            exact = len(value) > 1
        else:
            exact = False
            value = value[1:] if quoted else value
        if not value.isascii():
            raise CannotCarry("a value with letters past ASCII")
        low = f"{subject}.lowerAscii()"
        said = (f"{low} == {lit(value.lower())}" if exact else "true" if value == "*"
                else f"{low}.startsWith({lit(value.lower())})")  # fmt: skip
    return f"!({said})" if negated else said


def _joined(parts: Sequence[str], every: bool, negate: bool) -> str:
    said = (" && " if every else " || ").join(f"({p})" if len(parts) > 1 else p for p in parts)
    return f"!({said})" if negate else said


def _asks(q: eng.Query, subject: str, listed: bool = False) -> str:
    regex = eng.CRITERIA[q.name].how == "regex"
    values = [v if not regex or v.startswith("r/") else "r/" + v for v in q.values]
    if listed:
        parts = [f"{subject}.exists(g, {_one(v, 'g')})" for v in values]
    else:
        parts = [_one(v, subject) for v in values]
    return _joined(parts, q.every, q.negate)


# -- whom it is about --------------------------------------------------------------------------------------------------


def _pair(want: tuple[str | None, str | None], labels: str) -> str:
    return f"{labels}.exists(k, {_full(want[0], 'k')} && {_full(want[1], f'{labels}[k]')})"


def _scope(s: eng.Scope | None, cluster: str, labels: str) -> str:
    if s is None:
        return "true"
    parts = []
    if s.cluster_label is not None:
        raise CannotCarry("a scope by the labels of the cluster, which the API server does not know")
    if s.cluster:
        if not cluster:
            raise CannotCarry("a scope that names a cluster: say which one this is with --cluster")
        if s.cluster != cluster:
            return "false"
    if s.namespace is not None:
        parts.append(_full(s.namespace, "variables.space"))
    if s.namespace_label is not None:
        parts.append(_pair(s.namespace_label, "variables.spaceLabels"))
    if s.label is not None:
        if not labels:
            raise CannotCarry("a scope by the labels of the workload, which a request to connect does not hold")
        parts.append(_pair(s.label, labels))
    return " && ".join(parts) or "true"


def _about(p: eng.Policy, cluster: str, name: str, labels: str, notes: list[str], now: dt.datetime, pods: bool = False
           ) -> list[str]:  # fmt: skip
    """What has to hold for the policy to be about the request."""
    out = []
    if p.scopes:
        inside = [_scope(s, cluster, labels) for s in p.scopes]
        if all(x == "false" for x in inside):
            raise CannotCarry("it is about another cluster")
        if "true" not in inside:
            out.append(" || ".join(f"({x})" for x in inside if x != "false"))
    for x in p.exclusions:
        if x.broken or (x.expires is not None and x.expires < now):
            continue
        if x.expires is not None:
            notes.append(f"the exclusion {x.name or 'without a name'!r} ends on {x.expires:%Y-%m-%d}, and an admission "
                         "policy knows no dates: write this again then")  # fmt: skip
        if x.kinds:
            if not name:
                raise CannotCarry("an exclusion by the kind of the workload, which a request to connect does not say")
            out.append(f"!(object.kind in {json.dumps(list(x.kinds))})")
            continue
        where = _scope(x.scope, cluster, labels)
        if x.deployment is not None:
            if name:
                named = _full(x.deployment, name)
            elif pods:
                whole = x.deployment[1:-1]
                named = f"request.name.matches({lit(f'^{whole}(-[a-z0-9]+){{0,2}}$')})"
                notes.append(f"the exclusion {x.name!r} is held to the pod's name, up to two parts longer than the "
                             "workload's: whoever can make a pod of such a name there is left out too")  # fmt: skip
            else:
                raise CannotCarry("an exclusion of a workload by name, and a request to connect names only the pod "
                                  "(--exclude-by-pod-name)")  # fmt: skip
            where = " && ".join(w for w in (named, where) if w != "true") or "true"
        if where == "true":
            raise CannotCarry(f"the exclusion {x.name!r} leaves out everything")
        if where != "false":
            out.append(f"!({where})")
    return out


_SPACE = [
    {"name": "space", "expression": "has(request.namespace) && request.namespace != '' ? "
                                    "request.namespace : 'default'"},
    {"name": "spaceLabels", "expression": "has(namespaceObject.metadata.labels) ? namespaceObject.metadata.labels : "
                                          "{}"},
]  # fmt: skip


# -- a request to connect ----------------------------------------------------------------------------------------------


def _connect(
    p: eng.Policy, cluster: str, notes: list[str], now: dt.datetime, pods: bool
) -> tuple[list[Obj], list[str], str]:
    resources: set[str] = set()
    sections = []
    for s in p.sections:
        parts = []
        for q in s.queries:
            if q.name == "Kubernetes Resource":
                subs = [_CONNECTS[v.upper()] for v in q.values]
                if q.every and len(set(subs)) > 1:
                    raise CannotCarry("a request is on one resource, and this asks for two at once")
                resources |= set(subs)
                parts.append(f"request.subResource in {json.dumps(sorted(x.partition('/')[2] for x in subs))}")
            elif q.name == "Kubernetes User Name":
                parts.append(_asks(q, "variables.user"))
            elif q.name == "Kubernetes User Groups":
                parts.append(_asks(q, "variables.groups", listed=True))
            else:
                raise CannotCarry(f"{q.name}: a request to connect does not hold it")
        sections.append(" && ".join(f"({x})" for x in parts))
    rules = [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CONNECT"], "resources": sorted(resources)}]
    about = _about(p, cluster, "", "", notes, now, pods)
    notes.append("the kubelet's own port, and whoever has the node, connects without the API server and is not asked")
    return rules, about, " || ".join(f"({x})" for x in sections)


# -- a workload --------------------------------------------------------------------------------------------------------

_POD = {
    "Host IPC": "has(variables.pod.hostIPC) && variables.pod.hostIPC",
    "Host Network": "has(variables.pod.hostNetwork) && variables.pod.hostNetwork",
    "Host PID": "has(variables.pod.hostPID) && variables.pod.hostPID",
    "Automount Service Account Token": "!has(variables.pod.automountServiceAccountToken) || "
                                       "variables.pod.automountServiceAccountToken",
}  # fmt: skip
_POD_TEXT = {
    "Namespace": "variables.space",
    "Runtime Class": "(has(variables.pod.runtimeClassName) ? variables.pod.runtimeClassName : '')",
    "Service Account": "(has(variables.pod.serviceAccountName) && variables.pod.serviceAccountName != '' ? "
                       "variables.pod.serviceAccountName : 'default')",
}  # fmt: skip


def _flag(field_: str, default: bool = False) -> str:
    held = f"has(c.securityContext) && has(c.securityContext.{field_})"
    return f"!({held}) || c.securityContext.{field_}" if default else f"{held} && c.securityContext.{field_}"


_CONTAINER = {
    "Allow Privilege Escalation": _flag("allowPrivilegeEscalation", True),
    "Privileged Container": _flag("privileged"),
    "Read-Only Root Filesystem": _flag("readOnlyRootFilesystem"),
}
_KINDS = [
    {"apiGroups": ["apps"], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
     "resources": ["deployments", "daemonsets", "statefulsets", "replicasets"]},
    {"apiGroups": ["apps.openshift.io"], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
     "resources": ["deploymentconfigs"]},
    {"apiGroups": ["batch"], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
     "resources": ["jobs", "cronjobs"]},
    {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
     "resources": ["pods", "replicationcontrollers"]},
]  # fmt: skip
#: Whoever makes the pods of a workload that was asked about already.
_MAKERS = (
    r"^(system:serviceaccount:kube-system:(replicaset|replication|deployment|daemon-set|statefulset|job|cronjob)"
    r"-controller|system:serviceaccount:openshift-infra:deploymentconfig-controller|system:kube-controller-manager)$"
)


def _source() -> tuple[str, str]:
    """The type of a volume `v` and where it comes from, as StackRox names them."""
    kind, where = "'unknown'", "''"
    for key, (name, parts) in reversed(objects._VOLUMES.items()):
        held = [f"(has(v.{key}.{p}) ? string(v.{key}.{p}) : '')" for p in parts]
        kind = f"has(v.{key}) ? '{name}' : {kind}"
        told = " + '/' + ".join(held) or "''"
        where = f"has(v.{key}) ? {told} : {where}"
    return f"({kind})", f"({where})"


def _mounts(queries: Sequence[eng.Query], name: str) -> tuple[Obj, str]:
    """The criteria about volumes, all of which have to match in one mount: a variable with the names of the volumes
    that match, worked out once for the pod and not again for each mount, and what a container is asked."""
    kind, where = _source()
    volume, parts = ["!has(v.secret)"], [f"m.name in variables.{name}"]
    readonly = "(has(m.readOnly) && m.readOnly)"
    spread = "(has(m.mountPropagation) ? m.mountPropagation : 'None')"
    for q in queries:
        if q.name == "Volume Type":
            volume.append(_asks(q, kind))
        elif q.name == "Volume Source":
            volume.append(_asks(q, where))
        elif q.name == "Volume Destination":
            parts.append(_asks(q, "m.mountPath"))
        elif q.name == "Volume Name":
            parts.append(_asks(q, "m.name"))
        elif q.name == "Writable Mounted Volume":
            wanted = {eng._true(v) for v in q.values}
            parts.append(f"!{readonly}" if wanted == {True} else readonly)
        elif q.name == "Writable Host Mount":
            if q.label == "Volume Type":
                volume.append("has(v.hostPath)")
            else:
                parts.append(f"!{readonly}" if eng._true(q.values[0]) else readonly)
        else:
            named = {"none": "None", "bidirectional": "Bidirectional"}
            parts.append(
                _joined(
                    [f"{spread} == {lit(named[v.lower()])}" if v.lower() in named else "false" for v in q.values],
                    q.every,
                    q.negate,
                )
            )
    held = " && ".join(f"({x})" for x in volume)
    asked = " && ".join(f"({x})" for x in parts)
    return (
        {"name": name, "expression": f"variables.volumes.filter(v, {held}).map(v, v.name)"},
        f"has(c.volumeMounts) && c.volumeMounts.exists(m, {asked})",
    )


_VOLUME = frozenset({"Volume Type", "Volume Source", "Volume Destination", "Volume Name", "Writable Mounted Volume",
                     "Writable Host Mount", "Mount Propagation"})  # fmt: skip
_MAPS = {"Required Label": "variables.labels", "Required Annotation": "variables.annotations",
         "Disallowed Annotation": "variables.annotations"}  # fmt: skip


def _map(q: eng.Query, labels: str) -> str:
    there = []
    for value in q.values:
        k, _, v = value.partition("=")
        there.append(_pair((eng.whole_text(k), eng.whole_text(v)), labels))
    if q.name.startswith("Required"):  # Violated where none of them is there
        return " && ".join(f"!{x}" for x in there)
    return _joined(there, q.every, False)


def _workload(
    p: eng.Policy, cluster: str, notes: list[str], now: dt.datetime
) -> tuple[list[Obj], list[str], str, list[Obj]]:
    sections = []
    matching: list[Obj] = []
    for s in p.sections:
        pod: list[str] = []
        container: list[str] = []
        mounts = [q for q in s.queries if q.name in _VOLUME]
        if len({q.label for q in s.queries}) != len(s.queries):
            raise CannotCarry("two criteria about one field, which StackRox does not hold to one place")
        if mounts:
            made, asks = _mounts(mounts, f"volumes{len(matching)}")
            matching.append(made)
            container.append(asks)
        for q in s.queries:
            if q.name in _VOLUME:
                continue
            if q.name in _POD or q.name in _CONTAINER:
                wanted = {eng._true(v) for v in q.values}
                if len(wanted) != 1:
                    raise CannotCarry(f"{q.name}: true and false at once")
                if q.negate:
                    wanted = {not next(iter(wanted))}
                held = _POD.get(q.name) or _CONTAINER[q.name]
                (pod if q.name in _POD else container).append(held if True in wanted else f"!({held})")
            elif q.name in _POD_TEXT:
                pod.append(_asks(q, _POD_TEXT[q.name]))
            elif q.name in _MAPS:
                pod.append(_map(q, _MAPS[q.name]))
            elif q.name == "Add Capabilities":
                held = "(has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext." \
                       "capabilities.add) ? c.securityContext.capabilities.add : [])"  # fmt: skip
                caps = [f"{held}.exists(x, x.lowerAscii() == {lit(v.lower())})" for v in q.values]
                container.append(_joined(caps, q.every, False))
            elif q.name == "Container Name":
                container.append(_asks(q, "c.name"))
            else:
                raise CannotCarry(f"{q.name}: not carried over")
        parts = [f"({x})" for x in pod]
        if container or "Container Name" in s.context:
            parts.append(f"variables.containers.exists(c, {' && '.join(f'({x})' for x in container) or 'true'})")
        sections.append(" && ".join(parts))
    lists = [f"(has(variables.pod.{k}) ? variables.pod.{k} : [])"
             for k, skip in (("initContainers", p.skip_init), ("containers", p.skip_regular)) if not skip]  # fmt: skip
    if not lists:
        raise CannotCarry("it leaves out every container")
    variables = [
        {"name": "pod", "expression": "object.kind == 'Pod' ? object.spec : object.kind == 'CronJob' ? "
                                      "object.spec.jobTemplate.spec.template.spec : object.spec.template.spec"},
        {"name": "containers", "expression": " + ".join(lists)},
        {"name": "volumes", "expression": "has(variables.pod.volumes) ? variables.pod.volumes : []"},
        {"name": "annotations", "expression":
         "has(object.metadata.annotations) ? object.metadata.annotations : {}"},
        {"name": "name", "expression": "has(object.metadata.name) ? object.metadata.name : ''"},
        {"name": "labels", "expression": "has(object.metadata.labels) ? object.metadata.labels : "
                                         "{}"},
        *matching,
    ]  # fmt: skip
    about = _about(p, cluster, "variables.name", "variables.labels", notes, now)
    notes.append("Central's sensor looks at the owner of a pod and never at a pod that names one; here only the pods "
                 "that Kubernetes' own controllers make are left to their owner")  # fmt: skip
    notes.append("an update of a workload that breaks this already is refused as well")
    notes.append("containers that `kubectl debug` adds to a pod are not looked at, by Central neither")
    return _KINDS, about, " || ".join(f"({x})" for x in sections), variables


# -- the documents -----------------------------------------------------------------------------------------------------


def _name(p: eng.Policy) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", p.name.lower()).strip("-")[:40].strip("-") or "policy"
    return f"rhacs-{slug}-{hashlib.sha256((p.id + p.name).encode()).hexdigest()[:6]}"


def _used(variables: Sequence[Obj], expression: str) -> list[Obj]:
    """The variables the expression needs, with those that they need, in their order."""
    text = expression
    kept: list[Obj] = []
    for v in reversed(variables):  # Each can only use what stands before it
        if re.search(rf"\bvariables\.{v['name']}\b", text):
            kept.insert(0, v)
            text += " " + v["expression"]
    return kept


#: What Central stops of a workload with each of its actions. The last two act on what is there, however it came.
_ENFORCES = {
    "FAIL_DEPLOYMENT_CREATE_ENFORCEMENT": {"CREATE"}, "FAIL_DEPLOYMENT_UPDATE_ENFORCEMENT": {"UPDATE"},
    "SCALE_TO_ZERO_ENFORCEMENT": {"CREATE", "UPDATE"},
    "UNSATISFIABLE_NODE_CONSTRAINT_ENFORCEMENT": {"CREATE", "UPDATE"},
}  # fmt: skip


def compile_policy(
    p: eng.Policy, *, cluster: str = "", action: str = "", pods: bool = False, now: dt.datetime | None = None
) -> Compiled:
    """The policy and its binding, or :class:`CannotCarry`. Without ``action`` it denies where Central would block.

    ``pods`` takes a pod's name for that of its workload where an exclusion names one."""
    now = now or dt.datetime.now(dt.UTC)
    notes = list(p.notes)
    if dead := [n for s in p.sections for n in s.never]:
        raise CannotCarry(f"{dead[0]}: no value of it can match, so it guards nothing in Central either")
    image = [n for s in p.sections for n in s.image]
    if image:
        raise CannotCarry(f"{image[0]}: what is in an image is not known to the API server")
    if p.source in (eng.AUDIT, eng.NODE):
        raise CannotCarry("it is about the audit log" if p.source == eng.AUDIT else "it is about a node")
    if "RUNTIME" in p.stages:
        if any(eng.KUBE not in s.kinds for s in p.sections):
            raise CannotCarry("it is about what runs in a container, which no request asks for")
        what = "connect"
        rules, about, wrong = _connect(p, cluster, notes, now, pods)
        more: list[Obj] = []
    elif "DEPLOY" in p.stages:
        what = "workload"
        rules, about, wrong, more = _workload(p, cluster, notes, now)
    else:
        raise CannotCarry("it is only about the build")
    if what == "connect":
        blocks = {"CONNECT"} if "FAIL_KUBE_REQUEST_ENFORCEMENT" in p.actions else set()
    else:
        blocks = set().union(*(_ENFORCES.get(x, set()) for x in p.actions))
    acts = action or ("Deny" if blocks else "Warn")
    if not action and what == "workload" and len(blocks) == 1:
        rules = [{**r, "operations": sorted(blocks)} for r in rules]
        notes.append(f"Central blocks this only on {next(iter(blocks))}, and so does this: --action Deny takes both")
    if not action and acts == "Warn":
        notes.append("Central only alerts on this policy, so this only warns: --action Deny blocks")
    variables = [*_SPACE, *more]
    if what == "connect":
        variables += [
            {"name": "user", "expression": "has(request.userInfo.username) ? request.userInfo.username : ''"},
            {"name": "groups", "expression": "has(request.userInfo.groups) ? request.userInfo.groups : []"},
        ]  # fmt: skip
    conditions = []
    if what == "workload":
        conditions.append({"name": "not-of-a-workload", "expression":
                           "!(has(object.metadata.ownerReferences) && object.metadata.ownerReferences.size() > 0 && "
                           f"request.userInfo.username.matches({lit(_MAKERS)}))"})  # fmt: skip
    name = _name(p)
    said = f"!({' && '.join(f'({x})' for x in [*about, wrong])})"
    used = _used(variables, said)
    body = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kube-noob"},
                     "annotations": {"kube-noob.com/rhacs-policy": p.name}},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": rules},
            **({"matchConditions": conditions} if conditions else {}),
            **({"variables": used} if used else {}),
            "validations": [{
                "expression": said,
                "message": sanitize.one_line(f"RHACS policy: {p.name}")[:900],
                "reason": "Forbidden",
            }],
        },
    }  # fmt: skip
    binding = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kube-noob"}},
        "spec": {"policyName": name, "validationActions": [acts]},
    }
    return Compiled(p.name, name, acts, [body, binding], notes)


def compile_all(
    policies: Iterable[eng.Policy], *, cluster: str = "", action: str = "", pods: bool = False
) -> tuple[list[Compiled], list[Obj]]:
    done: list[Compiled] = []
    left: list[Obj] = []
    for p in policies:
        try:
            made = compile_policy(p, cluster=cluster, action=action, pods=pods)
            if any(made.name == c.name for c in done):
                raise CannotCarry("another policy here has the same name and id, and one would replace the other")
            done.append(made)
        except (CannotCarry, eng.PolicyRefused, eng.Unsettled) as exc:
            left.append({"policy": p.name, "why": str(exc)})
    return done, left
