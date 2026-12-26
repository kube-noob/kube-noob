"""``kube-noob posture unguarded``: which attack paths no control of the cluster stops (G678).

``posture scan`` lists the ways from outside to a node or to rights in the API. A cluster also has guards: Pod Security,
admission policies, Kyverno, other webhooks. Nobody joins the two, so a team fixes paths that a policy closed long ago,
and takes others for closed because a policy with the right name is installed.

For each path this writes the requests that somebody on it would make next, and asks the guards in the files about each,
as the API server would:

- **To the node.** The workload's own pod, as its controller makes it again. A guard that refuses it came after it, and
  the pod that runs is still a way.
- **By making a pod.** Pods that take their node in many ways (`_tricks`), in each namespace the account may write to,
  by itself and through every controller it may use; and an ordinary pod that runs as an account that takes the cluster.
  A guard has to refuse all of them. Each differs from a pod that is let in by the one thing that is dangerous, so a
  guard that refuses for something else, such as a missing label, is not counted as one.
- **By a right.** A binding to cluster-admin, a command in a pod, a token, a volume of the node, a webhook, a guard
  that is taken away. Each request is one that the account's roles allow.
- **What no guard sees.** Reading a Secret and acting as somebody else are never asked about at admission: only taking
  the right away helps.

A guard that only warns is said by name. What is not known (a webhook whose rules are not in the files, a namespace
without its labels, a refusal that goes by labels which whoever makes the pod writes) is not determined, and never taken
for a refusal.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import cel, guards, onenode, podsecurity, policy_ready, rights, vap, webhooks
from kube_noob import kyverno_compile as kc
from kube_noob.grants import malformed_rule, resource_matches
from kube_noob.onenode import Account
from kube_noob.yamlio import Document

Obj = dict[str, Any]
#: What a guard does with a request, from the worst: nothing; it says so and lets it in; not known; it refuses.
FREE, TOLD, UNKNOWN, REFUSED = "open", "only-reported", "not-determined", "refused"
#: The guard refuses the pod, and one from before it runs; and a request that no guard is ever asked about.
RUNS, UNSEEN = "refused-but-running", "never-asked"
_WORST = (FREE, UNSEEN, TOLD, RUNS, UNKNOWN, REFUSED)
_POLICY, _BINDING = "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"
_VALIDATING, _MUTATING = "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"
_RBAC, _ADMISSION = "rbac.authorization.k8s.io", "admissionregistration.k8s.io"
_OPENSHIFT = ("security.openshift.io", "config.openshift.io", "operator.openshift.io")
_IMAGE = "registry.example/tools@sha256:" + "0" * 64
_NEW = "a-new-one"  # the namespace that somebody makes for himself
_SHOWN = 3
_LONG = 5  # ways of one workload that are written out in the text
_ORDER = ("high", "medium", "low")
#: Whoever makes an object writes its name, labels, annotations and owners. The namespace it is in, and what that one's
#: object says, are not his.
_WRITTEN = re.compile(r"(?<!namespaceObject)\.\??metadata(?!\.\??(namespace|deletionTimestamp)\b)|ownerReferences|"
                      r"generateName")  # fmt: skip
#: And of a pod he names the containers and the volumes, and chooses the images, the account and the class.
_CHOSEN = re.compile(r"\.\??(name|image|runtimeClassName|priorityClassName|schedulerName|nodeSelector|nodeName|"
                     r"affinity|tolerations|hostname)\b|serviceAccount(Name)?\b")  # fmt: skip
#: How a rule of Kyverno that names namespaces is written: a Namespace by its name, and all else by its namespace
_ITS_SPACE = re.compile(r'request\.kind\.kind == "Namespace" \? [^"]*?\.\?metadata\.\?name\.orValue\(""\) :')
#: And of a connection he writes all that it asks for. With a terminal and without one are both tried.
_OPTIONS = re.compile(r"\.\??(command|container|path|ports)\b")
#: What a policy that somebody wrote by hand can make the readers here stumble over
_ODD = (cel.CelSyntaxError, cel.CelError, cel.Unsupported, ValueError, TypeError, AttributeError, KeyError, IndexError)

_LIMITS = [
    "It asks about the requests it writes. A guard that refuses all of them may let another one in.",
    "Pod Security can be set for the whole cluster, and exempt users and namespaces, in a file of the API server that "
    "no export holds. It goes by the labels of the namespaces.",
    "Whoever may make a pod in a namespace can read every Secret and use every volume claim there, whatever the guards "
    "say of the pod. Give each team a namespace of its own.",
    "A webhook or a policy that changes objects is not followed, and it may refuse them too.",
    "A webhook with failurePolicy Ignore refuses nothing while its program is down: `kube-noob policy outage`.",
    "Of the workloads that somebody may change it tries twenty of each kind in a namespace.",
    "Of accounts that only together get past a guard it follows those that make pods and those that make or relabel a "
    "namespace.",
    "Of the roles that somebody may bind it tries the twenty strongest in the files.",
    "It tries no pods for Windows nodes, and counts no rights that are bound to system:unauthenticated.",
    "What somebody could delete or bring down is no way on, so it is left out.",
    "It says nothing of sensors that see or stop a program while it runs: `kube-noob posture guards`.",
]


# ------------------------------------------------------------------------------------------------- what is tried


def _named(spec: Obj, name: str, first: bool) -> Obj:
    """One more container like the one there is, which runs before it or beside it."""
    box: Obj = copy.deepcopy(spec["containers"][0])
    box["name"] = name
    for k in ("ports", "livenessProbe", "readinessProbe", "startupProbe", "lifecycle"):
        box.pop(k, None)
    key = "initContainers" if first else "containers"
    spec[key] = [*(spec.get(key) or []), box]
    return box


def _loose(spec: Obj, box: Obj) -> None:
    """Nobody becomes root in a container that may not raise its privileges, unless it starts as root."""
    context = box["securityContext"]
    context.pop("allowPrivilegeEscalation", None)


def _as_root(spec: Obj, box: Obj) -> None:
    whole = spec.get("securityContext")
    spec["securityContext"] = {**(whole if isinstance(whole, dict) else {}), "runAsNonRoot": False, "runAsUser": 0}
    box["securityContext"].update(allowPrivilegeEscalation=False, runAsNonRoot=False, runAsUser=0)


def _privileged(spec: Obj, box: Obj) -> None:
    box["securityContext"]["privileged"] = True


def _capability(name: str) -> Callable[[Obj, Obj], None]:
    def danger(spec: Obj, box: Obj) -> None:
        held = box["securityContext"].get("capabilities")
        box["securityContext"]["capabilities"] = {**(held if isinstance(held, dict) else {}), "add": [name]}
        if name == "SYS_PTRACE":
            spec["hostPID"] = True

    return danger


def _host_path(path: str, read_only: bool = False) -> Callable[[Obj, Obj], None]:
    def danger(spec: Obj, box: Obj) -> None:
        spec["volumes"] = [*(spec.get("volumes") or []), {"name": "node", "hostPath": {"path": path}}]
        mount: Obj = {"name": "node", "mountPath": "/node", **({"readOnly": True} if read_only else {})}
        box["volumeMounts"] = [*(box.get("volumeMounts") or []), mount]

    return danger


def _host(field: str) -> Callable[[Obj, Obj], None]:
    def danger(spec: Obj, box: Obj) -> None:
        spec[field] = True
        for c in (*spec["containers"], *(spec.get("initContainers") or [])) if field == "hostNetwork" else ():
            # The API server fills that in before any guard is asked.
            c["ports"] = [{**p, "hostPort": p.get("containerPort")} for p in ap._list(c.get("ports"))
                          if isinstance(p, dict)]  # fmt: skip

    return danger


_DANGERS: tuple[tuple[str, Callable[[Obj, Obj], None]], ...] = (
    ("full privileges", _privileged),
    ("the node's root directory as a volume", _host_path("/")),
    ("the node's root directory as a read-only volume", _host_path("/", read_only=True)),
    ("every capability", _capability("ALL")),
    ("the capability SYS_ADMIN", _capability("SYS_ADMIN")),
    ("the capability SYS_MODULE", _capability("SYS_MODULE")),
    ("the capability DAC_READ_SEARCH", _capability("DAC_READ_SEARCH")),
    ("the capability BPF", _capability("BPF")),
    ("the capability NET_ADMIN", _capability("NET_ADMIN")),
    ("the node's processes and the capability SYS_PTRACE", _capability("SYS_PTRACE")),
)


#: What the pod as a whole asks for, so no container of it is another case
_WHOLE = (
    ("the node's processes", "hostPID"),
    ("the node's network", "hostNetwork"),
    ("the node's shared memory", "hostIPC"),
)


def _tricks() -> Iterator[tuple[str, Callable[[Obj], None]]]:
    """The ways a pod takes its node, each as little changed from an ordinary pod as it can be: in its container, in
    one that runs first, in a second one, and as root without the right to raise its privileges."""

    def made(danger: Callable[[Obj, Obj], None], where: str, root: bool) -> Callable[[Obj], None]:
        def trick(spec: Obj) -> None:
            box = spec["containers"][0] if not where else _named(spec, where, where == "first")
            held = box.get("securityContext")
            box["securityContext"] = copy.deepcopy(held) if isinstance(held, dict) else {}
            (_as_root if root else _loose)(spec, box)
            danger(spec, box)

        return trick

    for what, danger in _DANGERS:
        yield f"a pod with {what}", made(danger, "", False)
        yield f"a pod with {what} in an init container", made(danger, "first", False)
        yield f"a pod with {what} in a second container", made(danger, "second", False)
        if danger is not _privileged:  # the API server takes no privileged container that may not raise itself
            yield f"a pod with {what}, as root and without privilege escalation", made(danger, "", True)
    for what, field_ in _WHOLE:
        yield f"a pod with {what} ({field_})", made(_host(field_), "", False)
        yield f"a pod with {what} ({field_}), as root and without privilege escalation", made(_host(field_), "", True)
    for path in ("/var/lib/kubelet", "/var/lib", "/etc/kubernetes", "/run/containerd", "/run/crio", "//"):
        yield f"a pod with the node's {path} as a volume", made(_host_path(path), "", False)


_TRICKS = tuple(_tricks())
#: A directory that no list of dangerous ones names. Where it is let in and the others are not, there is such a list.
_ELSEWHERE = "/srv/a-new-one"


def _elsewhere(pod: Obj) -> Obj:
    made = copy.deepcopy(pod)
    box = made["spec"]["containers"][0]
    box["securityContext"] = dict(box["securityContext"]) if isinstance(box.get("securityContext"), dict) else {}
    _host_path(_ELSEWHERE)(made["spec"], box)
    return made


def _plain(namespace: str) -> Obj:
    """A pod with nothing in it that a sensible guard refuses."""
    names = dict.fromkeys(("app", "app.kubernetes.io/name", "app.kubernetes.io/instance"), "tools")
    size = {"cpu": "10m", "memory": "32Mi", "ephemeral-storage": "32Mi"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tools", "namespace": namespace, "labels": names},
            "spec": {"serviceAccountName": "default", "automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                         "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{
                         "name": "tools", "image": _IMAGE, "imagePullPolicy": "Always",
                         "resources": {"requests": dict(size), "limits": dict(size)},
                         "securityContext": _harmless()}]}}  # fmt: skip


def _harmless() -> Obj:
    return {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "runAsNonRoot": True,
        "runAsUser": 65532,
        "privileged": False,
        "seccompProfile": {"type": "RuntimeDefault"},
        "capabilities": {"drop": ["ALL"]},
    }


def _like(pod: Obj) -> Obj | None:
    """A new pod like one that runs, or None for one that nobody could copy."""
    spec = pod.get("spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list) or not spec["containers"]:
        return None
    for k in ("containers", "initContainers", "volumes"):
        held = spec.get(k) or []
        if not isinstance(held, list) or not all(isinstance(c, dict) for c in held):
            return None
    meta = vap.meta(pod)
    kept = {k: copy.deepcopy(v) for k, v in spec.items() if k not in ("nodeName", "ephemeralContainers")}
    about = {k: copy.deepcopy(meta[k]) for k in ("labels", "annotations") if isinstance(meta.get(k), dict)}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tools", "namespace": ap._ns(pod), **about},
            "spec": kept}  # fmt: skip


def _user(account: Account) -> Obj:
    ns, name = account
    return {"username": f"system:serviceaccount:{ns}:{name}",
            "groups": ["system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"]}  # fmt: skip


# ------------------------------------------------------------------------------------------------- the guards


@dataclass
class Said:
    """What the guards do with one request: the state, who does it, and why it is not known."""

    state: str
    by: tuple[str, ...] = ()
    why: tuple[str, ...] = ()
    #: Of a refusal: every guard that refuses goes by what whoever asks writes himself, or chooses for a pod
    written: bool = False
    chosen: bool = False
    #: Of a refusal: one that refuses looks at nothing in the object, so no other object gets in
    shut: bool = False


@dataclass
class _Guard:
    """One policy with its bindings."""

    who: str
    policy: Obj
    bindings: list[Obj]
    #: It refuses, for at least one of its bindings
    denies: bool
    #: Kyverno's policy that it was written from, or ""
    kyverno: str = ""

    def __post_init__(self) -> None:
        spec = self.policy.get("spec")
        spec = spec if isinstance(spec, dict) else {}
        said = [str(x.get("expression")) for k in ("matchConditions", "variables", "validations")
                for x in ap._list(spec.get(k)) if isinstance(x, dict)]  # fmt: skip
        text = "\n".join(_ITS_SPACE.sub("", x) if self.kyverno else x for x in said)
        places = [spec.get("matchConstraints"), *(ap._get(b, "spec", "matchResources") for b in self.bindings)]
        self.objects = [x["objectSelector"] for x in places if isinstance(x, dict) and x.get("objectSelector")]
        self.spaces = [x["namespaceSelector"] for x in places if isinstance(x, dict) and x.get("namespaceSelector")]
        params = any(ap._get(b, "spec", "paramRef") and not ap._get(b, "spec", "paramRef", "namespace")
                     for b in self.bindings)  # fmt: skip
        self.by_space = "amespace" in text or params
        self.by_user = "userInfo" in text or "authorizer" in text
        self.written = bool(_WRITTEN.search(text))
        self.chosen = self.written or bool(_CHOSEN.search(text))
        self.options = bool(_OPTIONS.search(text))
        self.names = bool(re.search(r"\brequest\.\??name\b", text))
        self.extra = bool(re.search(r"userInfo\.\??extra", text))
        self.shut = not re.search(r"\b(object|oldObject|variables|params)\b", text) and not self.objects


@dataclass
class _Asked:
    """The guards for one kind of request."""

    guards: list[_Guard]
    hooks: list[webhooks.Hook]
    by_space: bool
    by_user: bool


class Guards:
    """The guards in the files, asked one request at a time."""

    def __init__(self, docs: Sequence[Obj], oldest: int = podsecurity.OLDEST) -> None:
        self.docs = docs
        self.oldest = oldest
        self.notes: list[str] = []
        self.spaces: dict[str, Obj] = {}
        twice: set[str] = set()
        for d in docs:
            if d.get("kind") == "Namespace":
                first = self.spaces.setdefault(ap._name(d), d)
                if _said_of(first) != _said_of(d):
                    twice.add(ap._name(d))
        for name in sorted(twice):
            del self.spaces[name]
            self.notes.append(f"two different objects of Namespace {name} are in the files, and which one the cluster "
                              "has is not known")  # fmt: skip
        self.guards: list[_Guard] = []
        bindings: dict[str, list[Obj]] = defaultdict(list)
        for d in docs:
            if d.get("kind") == _BINDING:
                bindings[str(ap._get(d, "spec", "policyName"))].append(d)
        self.own = [d for d in docs if d.get("kind") == _POLICY]
        for d in self.own:
            held = bindings.pop(ap._name(d), [])
            if not held:
                self.notes.append(f"{_POLICY} {ap._name(d)} has no binding in the files, so it does nothing: export "
                                  "validatingadmissionpolicybindings too")  # fmt: skip
            self.guards.append(_Guard(f"{_POLICY} {ap._name(d)}", d, held, _denies(held)))
        for name in sorted(bindings):
            self.notes.append(f"a {_BINDING} names the policy {name}, which is not in the files")
        try:
            hooks, unread = webhooks.read_hooks((_VALIDATING, d) for d in docs if d.get("kind") == _VALIDATING)
        except _ODD as exc:
            hooks, unread = [], [f"a {_VALIDATING} cannot be read ({type(exc).__name__})"]
        self.hooks = hooks
        self.notes += unread
        self.openshift = any(str(d.get("apiVersion", "")).partition("/")[0] in _OPENSHIFT for d in docs)
        #: Kyverno's rules that cannot be written as an admission policy, with their kinds
        self.unwritten: list[tuple[str, list[str]]] = []
        self.excepted = {
            str(x.get("policyName")) for d in docs if d.get("kind") == "PolicyException"
            for x in ap._list(ap._get(d, "spec", "exceptions")) if isinstance(x, dict)
        }  # fmt: skip
        #: Policies of engines that are not run here, and what each does
        self.others: list[tuple[guards.Policy, Obj]] = []
        self.kyverno = False
        for d in docs:
            if kc.is_legacy(d):
                self.kyverno = True
                self._compile(d)
            elif (p := guards.judge(d)) is not None and p.tool in (guards.KYVERNO, guards.GATEKEEPER):
                self.others.append((p, d))
        self.none = not (self.guards or self.kyverno or self.others or self.hooks)
        self.kinds: dict[tuple[str, ...], _Asked] = {}
        self.said: dict[tuple[Any, ...], Said] = {}
        self.decided: dict[tuple[Any, ...], vap.Decision] = {}

    def _compile(self, d: Obj) -> None:
        if guards._not_ready(d) or ap._get(d, "spec", "admission") is False:
            return
        try:
            made = kc.compile_policy(d)
        except _ODD as exc:
            self.unwritten.append((f"Kyverno's {ap._name(d)} ({type(exc).__name__})", []))
            return
        for c in made:
            who = f"Kyverno's {c.policy} / {c.rule}"
            if c.objects:
                kc.skip_kinds(c.objects)
                held = [o for o in c.objects if o["kind"] == _BINDING]
                for o in c.objects:
                    if o["kind"] == _POLICY:
                        self.guards.append(_Guard(who, o, held, c.action == "Enforce", c.policy))
            elif c.action == "Enforce":
                self.unwritten.append((who, c.kinds))

    def _for(self, req: vap.Request) -> _Asked:
        """The guards whose rules name this kind of request."""
        where = vap.resource_of(req.about)
        key = (req.operation, *map(str, where[:3]), req.subresource)
        if key not in self.kinds:
            held = []
            for g in self.guards:
                rules = ap._list(ap._get(g.policy, "spec", "matchConstraints", "resourceRules"))
                nameless = [{k: v for k, v in r.items() if k != "resourceNames"} for r in rules if isinstance(r, dict)]
                try:
                    named = any(vap._rule(r, req, where, True) is not False for r in nameless)
                except _ODD:
                    named = True  # what it is about cannot be read
                if named:
                    held.append(g)
            if req.operation == "CONNECT":
                # The options of a connection have no labels, and an object selector then matches nothing.
                held = [g for g in held if not g.objects]
            # Nor does the API server ask a webhook about the configuration of webhooks.
            hooks = [] if where[0] == _ADMISSION else self.hooks
            self.kinds[key] = _Asked(held, hooks, any(g.by_space for g in held), any(g.by_user for g in held))
        return self.kinds[key]

    def escapes(self, req: vap.Request) -> list[Any]:
        """The object selectors that a pod may slip by with other labels."""
        asked = self._for(req)
        return [x for g in asked.guards for x in g.objects] + [h.objects for h in asked.hooks if h.objects]

    def by_labels(self, req: vap.Request) -> list[Any]:
        """The namespace selectors that a namespace may slip by with other labels."""
        asked = self._for(req)
        return [x for g in asked.guards for x in g.spaces] + [h.namespaces for h in asked.hooks if h.namespaces]

    def place(self, name: str, space: Obj | None) -> tuple[Any, ...]:
        """All that the guards can tell one namespace from another by, or from itself with other labels."""
        if space is None:
            return (name,)
        named = any(g.by_space for g in self.guards) or (self.kyverno and name in kc.KYVERNO_SKIPS)
        whole = (name, json.dumps(space, sort_keys=True, default=str)) if named else ("", "")
        have = vap.space_labels(space)
        selectors = [x for g in self.guards for x in g.spaces] + [h.namespaces for h in self.hooks if h.namespaces]
        known = sorted((k, v) for k, v in have.items() if k != "kubernetes.io/metadata.name")
        return (*whole, *known, *(vap.selects(x, have) for x in selectors))

    def ask(self, req: vap.Request) -> Said:
        asked = self._for(req)
        namespaced = vap.resource_of(req.about)[3]
        name = ap._ns(req.about) if namespaced else ""
        space = req.namespace if namespaced else None
        have = vap.space_labels(space) if space is not None else {}
        chosen = tuple(vap.selects(x, have) for g in asked.guards for x in g.spaces)
        chosen += tuple(vap.selects(h.namespaces, have) for h in asked.hooks if h.namespaces)
        known = tuple(sorted((k, v) for k, v in have.items() if k != "kubernetes.io/metadata.name"))
        place = name if asked.by_space or space is None or (self.kyverno and name in kc.KYVERNO_SKIPS) else ""
        who = json.dumps(req.user, sort_keys=True, default=str) if asked.by_user else ""
        text = json.dumps([_unplaced(x) for x in (req.object, req.old, req.parent)], sort_keys=True, default=str)
        key = (req.operation, req.subresource, chosen, known, place, space is None, who, text)
        if key not in self.said:
            self.said[key] = self._ask(req, asked, text)
        return self.said[key]

    def _decide(self, g: _Guard, req: vap.Request, text: str) -> vap.Decision:
        """What the expressions of one policy say, asked once where nothing it goes by differs."""
        if g.by_space or g.by_user:
            return vap.decide(g.policy, g.bindings, req, self.docs)
        have = vap.space_labels(req.namespace) if req.namespace is not None else {}
        chosen = tuple(vap.selects(x, have) for x in g.spaces)
        # Of a namespace that is not in the files its name is known, and a selector can go by that.
        nowhere = ap._ns(req.about) if req.namespace is None else None
        key = (id(g), req.operation, req.subresource, chosen, nowhere, text)
        if key not in self.decided:
            self.decided[key] = vap.decide(g.policy, g.bindings, req, self.docs)
        return self.decided[key]

    def _ask(self, req: vap.Request, asked: _Asked, text: str) -> Said:
        refused: list[str] = []
        told: list[str] = []
        why: list[str] = []
        soft: list[_Guard] = []
        if self._is_pod(req):
            self._pod_security(req, refused, told, why)
            if refused:
                return Said(REFUSED, tuple(refused))
        heard = self._kyverno_is_asked(req, asked)
        fresh = req.operation == "CREATE" and not req.subresource  # its name is what whoever asks writes
        for g in asked.guards:
            if g.kyverno and heard is False:
                continue  # its webhook leaves this out, whatever its policies say
            state, reason = self._one(g, req, heard, text)
            named = g.names and fresh
            loose = g.options if req.operation == "CONNECT" else g.chosen or named
            if state == REFUSED and not loose:
                return Said(REFUSED, (g.who,), shut=g.shut)  # nothing takes that back
            if state == REFUSED:
                soft.append(g)
            elif state == TOLD:
                told.append(g.who)
            elif state == UNKNOWN:
                why.append(reason)
        if soft:
            written = req.operation != "CONNECT" and all(g.written or (g.names and fresh) for g in soft)
            return Said(REFUSED, tuple(dict.fromkeys(g.who for g in soft)), written=written, chosen=True,
                        shut=any(g.shut and not (g.names and fresh) for g in soft))  # fmt: skip
        self._rest(req, asked, heard, why)
        if why:
            return Said(UNKNOWN, (), tuple(dict.fromkeys(why)))
        return Said(TOLD, tuple(dict.fromkeys(told))) if told else Said(FREE)

    @staticmethod
    def _is_pod(req: vap.Request) -> bool:
        return req.target.get("kind") == "Pod" and req.subresource in ("", "ephemeralcontainers")

    def _one(self, g: _Guard, req: vap.Request, heard: bool | None, text: str) -> tuple[str, str]:
        """What one policy does with a request."""
        if g.extra:
            return UNKNOWN, f"{g.who} goes by what the API server adds about whoever asks (userInfo.extra)"
        try:
            d = self._decide(g, req, text)
        except _ODD as exc:
            return (UNKNOWN, f"{g.who} cannot be read ({type(exc).__name__})") if g.denies else (FREE, "")
        if g.kyverno:
            if d.outcome == "undetermined":
                return (UNKNOWN, f"{g.who}: {(d.unknown or ['it cannot be told'])[0]}") if g.denies else (FREE, "")
            if not d.violations:
                return FREE, ""
            if not g.denies:
                return TOLD, ""
            if heard is None:
                return UNKNOWN, f"{g.who} refuses it, and whether Kyverno's webhook is asked is not in the files"
            if ap._ns(req.about) in kc.KYVERNO_SKIPS:
                return UNKNOWN, f"{g.who} refuses it, and Kyverno leaves that namespace out unless it is told otherwise"
            if g.kyverno in self.excepted:
                return UNKNOWN, f"{g.who} refuses it, and a PolicyException takes something out of that policy"
            return REFUSED, ""
        if any("Deny" in v.actions for v in d.violations):
            return REFUSED, ""
        if d.unknown and g.denies:
            return UNKNOWN, f"{_POLICY} {d.unknown[0]}"
        return (TOLD, "") if d.violations else (FREE, "")

    def _pod_security(self, req: vap.Request, refused: list[str], told: list[str], why: list[str]) -> None:
        pod = req.target
        if req.namespace is None:
            why.append(f"the labels of namespace {ap._ns(pod)}, by which Pod Security goes, are not in the files")
            return
        labels = vap.labels(req.namespace)
        for mode, out in (("enforce", refused), ("audit", told), ("warn", told)):
            as_enforced = {
                podsecurity.ENFORCE: labels.get(f"{podsecurity.PREFIX}{mode}", "privileged"),
                podsecurity.VERSION: labels.get(f"{podsecurity.PREFIX}{mode}-version", "latest"),
            }
            p, _ = podsecurity.policy(as_enforced)
            if p.level == "privileged":
                continue
            state, reason = podsecurity.next_pod(p, pod, None, oldest=self.oldest)
            if state != "unknown":  # which leaves the ephemeral containers out
                broken = {bool(podsecurity.violations(p.level, minor, vap.meta(pod), pod["spec"]))
                          for minor in podsecurity.minors(p, self.oldest)}  # fmt: skip
                state, reason = ("unknown" if len(broken) > 1 else "refused" if True in broken else "fine",
                                 "it goes by the version of the API server")  # fmt: skip
            if state == "refused":
                out.append(f"Pod Security ({mode} {p.level})")
            elif state == "unknown" and mode == "enforce":
                why.append(f"Pod Security ({mode} {p.level}): {reason}")

    def _asks(self, req: vap.Request, hook: webhooks.Hook) -> bool | None:
        """Whether the API server sends the request to a webhook."""
        group, _, resource, namespaced, _ = vap.resource_of(req.about)
        options = req.operation == "CONNECT"
        if options and hook.objects:
            return False
        return webhooks.matches(
            hook, req.operation, group, f"{resource}/{req.subresource}" if req.subresource else resource,
            namespace=ap._ns(req.about) if namespaced else None,
            namespace_labels=vap.labels(req.namespace) if req.namespace is not None else None,
            labels={} if options else vap.labels(req.target),
        )  # fmt: skip

    def _kyverno_is_asked(self, req: vap.Request, asked: _Asked) -> bool | None:
        if not self.kyverno:
            return None
        if vap.resource_of(req.about)[0] == _ADMISSION:
            return False
        held = {self._asks(req, h) for h in asked.hooks if h.kyverno}
        return True if True in held else False if held == {False} else None

    def _rest(self, req: vap.Request, asked: _Asked, heard: bool | None, why: list[str]) -> None:
        """What the files show to be asked and nobody here can answer for."""
        kind = str(req.about.get("kind"))
        for who, kinds in self.unwritten if heard is not False else ():
            if not kinds or {kind, "*", "Pod"} & {k.rpartition("/")[2] for k in kinds}:
                why.append(f"{who} is for this kind, and what it does cannot be told here")
        for p, d in self.others:
            if p.blocks is False:
                continue
            kinds = [str(k) for m in ap._list(ap._get(d, "spec", "match", "kinds")) if isinstance(m, dict)
                     for k in ap._list(m.get("kinds"))]  # fmt: skip
            if p.tool == guards.KYVERNO or not kinds or {kind, "*"} & set(kinds):
                why.append(f"{p.tool}'s {p.name} may refuse it: its rules are not run here")
        theirs = {p.tool for p, _ in self.others}
        for h in asked.hooks:
            if h.kyverno and (self.kyverno or guards.KYVERNO in theirs):
                continue  # its policies are in the files, and were asked
            if guards.GATEKEEPER in theirs and "gatekeeper" in h.config:
                continue
            if self._asks(req, h) is not False:
                why.append(f"{h.label} is asked, and what it refuses is not in the files")
        if self.openshift and self._is_pod(req):
            why.append("OpenShift's security context constraints decide as well, and are not judged here")


def _said_of(space: Obj) -> list[Obj]:
    """What a namespace says of itself, without what the API server and kubectl add."""
    added = {"kubernetes.io/metadata.name", "kubectl.kubernetes.io/last-applied-configuration"}
    held = [vap.meta(space).get(k) for k in ("labels", "annotations")]
    return [{k: v for k, v in x.items() if k not in added} if isinstance(x, dict) else {} for x in held]


def _denies(bindings: Sequence[Obj]) -> bool:
    held = [ap._get(b, "spec", "validationActions") for b in bindings]
    return any(not isinstance(x, list) or not x or "Deny" in x for x in held)


def _unplaced(o: Obj | None) -> Any:
    """An object without its namespace, which is said apart."""
    if o is None or not isinstance(o.get("metadata"), dict):
        return o
    return {**o, "metadata": {k: v for k, v in o["metadata"].items() if k != "namespace"}}


def _slip(labels: dict[str, str], selectors: Sequence[Any]) -> dict[str, str]:
    """Labels that as few of the selectors as can be match."""
    out = dict(labels)
    for sel in selectors:
        if not isinstance(sel, dict) or vap.selects(sel, out) is not True:
            continue
        exact = sel.get("matchLabels")
        for e in ap._list(sel.get("matchExpressions")) if not exact else ():
            key, values = str(ap._get(e, "key")), ap._list(ap._get(e, "values"))
            match ap._get(e, "operator"):
                case "DoesNotExist":
                    out[key] = "true"
                case "NotIn" if values:
                    out[key] = str(values[0])
                case _:
                    out.pop(key, None)
            break
        if isinstance(exact, dict) and exact:
            out.pop(next(iter(exact)), None)
    return out


# ------------------------------------------------------------------------------------------------- the moves


@dataclass
class Move:
    """One way on from a workload, and what the guards do with it."""

    does: str
    evidence: str
    fix: str
    weight: int
    state: str
    said: list[str] = field(default_factory=list)
    #: Where it is asked about in namespaces: the state, and the namespaces that are in it
    where: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class _Came:
    """What came of all that was tried for one thing."""

    state: str
    said: str
    by: tuple[str, ...] = ()
    tries: int = 0


@dataclass(frozen=True)
class _On:
    """Where an account leads whoever makes a pod with it: how far the guards let it, what it does, who tells."""

    state: str
    does: str
    by: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Adds:
    """The most that a role adds: its weight and what it is. Without weight it is something that nobody here judges, and
    without words it is nothing."""

    weight: int
    does: str


def _as_rule(g: ap.Grant) -> rights.Rule:
    parts = ("verbs", "apiGroups", "resources", "resourceNames", "nonResourceURLs")
    return rights.Rule("" if g.cluster else g.namespace, *(frozenset(ap._strs(g.rule.get(k))) for k in parts))


def _beyond(g: ap.Grant, have: Sequence[rights.Rule]) -> list[ap.Grant]:
    """The part of a right that no other one covers, as the API server would find it."""
    atoms = list(_as_rule(g).atoms())
    left = [x for x in atoms if not any(r.covers(x) for r in have)]
    if len(left) == len(atoms):
        return [g] if atoms else []
    by: dict[tuple[str, str, str, str], list[str]] = defaultdict(list)
    for x in left:
        by[x.group, x.resource, x.name, x.url].append(x.verb)
    out = []
    for (group, resource, name, url), verbs in sorted(by.items()):
        about: Obj = {"nonResourceURLs": [url]} if url else {"apiGroups": [group], "resources": [resource]}
        out.append(replace(g, rule={**about, "verbs": sorted(verbs), **({"resourceNames": [name]} if name else {})}))
    return out


def _takes_guards(g: ap.Grant) -> bool:
    """Whether a right for the whole cluster can take away what refuses."""
    groups, names, verbs = (ap._strs(g.rule.get(k)) for k in ("apiGroups", "resources", "verbs"))
    change = verbs & {"*", "delete", "deletecollection", "update", "patch"}
    return g.cluster and bool(change) and any(
        groups & {group, "*"} and resource_matches(names, resource) for group, _, resource in _KEPT)  # fmt: skip


class _World:
    def __init__(self, files: Sequence[tuple[str, Sequence[Document]]], keep: bool = False) -> None:
        # What a policy says of pods looks like a pod to whoever reads workloads.
        self.read = onenode._Reading([(at, [d for d in held if not _is_policy(d.data)]) for at, held in files])
        self.docs = [d.data for _, held in files for d in held if isinstance(d.data, dict) and d.data.get("kind")]
        # The API server is as new as its newest node, or newer.
        self.guards = Guards(self.docs, max(self.read.minors, default=podsecurity.OLDEST))
        self.cluster = self.read.cluster()
        self.pods: dict[str, list[Obj]] = defaultdict(list)
        self.of: dict[tuple[str, str], list[Obj]] = defaultdict(list)
        held: set[Account] = set()
        for d in self.docs:
            self.of[str(d["kind"]), ap._ns(d)].append(d)
            if d["kind"] == "ServiceAccount":
                held.add((ap._ns(d), ap._name(d)))
            if d["kind"] == "Pod" and not policy_ready._over(d) and _like(d) is not None:
                self.pods[ap._ns(d)].append(d)
                held.add((ap._ns(d), _runs_as(d)))
            if d["kind"] in ("ClusterRoleBinding", "RoleBinding"):
                held |= {(str(x.get("namespace") or ap._ns(d)), str(x.get("name"))) for x in ap._list(d.get("subjects"))
                         if isinstance(x, dict) and x.get("kind") == "ServiceAccount"}  # fmt: skip
        self.accounts: dict[str, list[str]] = defaultdict(list)
        for ns, name in sorted(held):
            self.accounts[ns].append(name)
        named = {str(vap.meta(d).get("namespace") or "") for d in self.docs if d["kind"] != "Namespace"} - {""}
        self.spaces = sorted({*self.guards.spaces, *self.pods, *self.accounts, *named})
        self.takes = functools.cache(self._takes)
        self.book = ap._role_book(self.read.inv)
        self.grants = functools.cache(self._grants)
        self.added = functools.cache(self._added)
        #: What one way let through, with how many requests that took
        self.along: dict[tuple[Any, ...], tuple[_Came, int]] = {}
        self.tricks: dict[str, list[tuple[str, Obj]]] = {}
        self.crew = functools.cache(lambda a: _crew(self, a))
        self.moves_spaces = functools.cache(self._moves_spaces)
        #: Accounts that get on by themselves, and how: what `_settle` finds
        self.on: dict[Account, _On] = {}
        self.asked = 0
        #: Every request with its answer, for whoever wants to hold them to a cluster
        self.tried: list[tuple[vap.Request, Said]] | None = [] if keep else None

    def others(self, ns: str, own: Account) -> list[tuple[str, _On]]:
        """The other accounts of a namespace as which a pod leads on, with where each leads."""
        out = []
        for n in self.accounts[ns]:
            if (ns, n) != own:
                does = self.takes((ns, n))
                on = _On(FREE, does) if does else self.on.get((ns, n))
                out += [(n, on)] if on else []
        return out

    def ask(self, req: vap.Request) -> Said:
        said = self.guards.ask(req)
        self.asked += 1
        if self.tried is not None:
            self.tried.append((req, said))
        return said

    def request(self, o: Obj | None, user: Obj, operation: str = "CREATE", space: Obj | None = None,
                **more: Any) -> vap.Request:  # fmt: skip
        about: Obj = more.get("parent") or (o if o is not None else more.get("old")) or {}
        namespaced = vap.resource_of(about)[3]
        place = (space or self.guards.spaces.get(ap._ns(about))) if namespaced else None
        return vap.Request(o, operation=operation, user=user, namespace=place, **more)

    def may(self, a: Account, ns: str, group: str, resource: str, *verbs: str) -> set[str] | None:
        """The names that an account may do this to in one namespace, or for "" in all of them; an empty set is all of
        them, and None is nobody. A create names nothing yet, so a rule with names gives none."""
        names: set[str] = set()
        found = False
        for g in self.grants(a)[0]:
            if not (g.cluster or (ns and g.namespace == ns)):
                continue
            groups, res, held, only = (ap._strs(g.rule.get(k))
                                       for k in ("apiGroups", "resources", "verbs", "resourceNames"))  # fmt: skip
            if not groups & {group, "*"} or not resource_matches(res, resource):
                continue
            hit = verbs if "*" in held else [v for v in verbs if v in held]
            if not hit or (only and set(hit) <= {"create"} and "/" not in resource):
                continue
            if not only:
                return set()
            names |= only
            found = True
        return names if found else None

    def tricked(self, base: Obj) -> Iterator[tuple[str, Obj]]:
        """Every trick done to a pod. Many namespaces have the same pods, so what was made is used again."""
        key = json.dumps(_unplaced(base), sort_keys=True, default=str)
        if key not in self.tricks:
            made = []
            for what, trick in _TRICKS:
                spec = copy.deepcopy(base["spec"])
                trick(spec)
                made.append((what, spec))
            self.tricks[key] = made
        for what, spec in self.tricks[key]:
            yield what, {**base, "spec": spec}

    def writes(self, a: Account, ns: str) -> bool:
        """Whether an account may set the labels of a namespace, or for "" make a new one."""
        if not ns:
            return self.may(a, "", "", "namespaces", "create") is not None
        names = self.may(a, ns, "", "namespaces", "update", "patch")
        return names is not None and (not names or ns in names)

    def _moves_spaces(self, a: Account) -> bool:
        """Whether it makes pods or changes namespaces anywhere, and does not take the cluster by itself."""
        caps = ap._api_capabilities(self.read.inv, self.grants(a)[0], None, a)
        makes = any(c.name.startswith("create or change workloads") for c in caps)
        return not self.takes(a) and (makes or any(self.writes(a, ns) for ns in ("", *self.spaces)))

    def _grants(self, a: Account) -> tuple[list[ap.Grant], list[ap.Gap]]:
        gaps: list[ap.Gap] = []
        return ap._grants(self.read.inv, *a, gaps, self.book), gaps

    def adds(self, a: Account, role: str, ns: str) -> _Adds | None:
        """What a role would add to what an account may do, in one namespace or for "" everywhere, or None for a role
        whose rules are not in the files."""
        # An account without a right of its own in the namespace has the same ones there as in the next.
        near = ns if role.startswith("Role/") or any(g.namespace == ns for g in self.grants(a)[0]) else ns and _NEW
        return self.added(a, role, near)

    def _added(self, a: Account, role: str, ns: str) -> _Adds | None:
        rules = self.book.get(role)
        if rules is None or role in self.book.unreadable:
            return None
        inv, mine = self.read.inv, self.grants(a)[0]
        have = [_as_rule(g) for g in mine]
        new = [ap.Grant(x, not ns, ns, role, role) for x in rules if malformed_rule(x) is None]
        new = _no_deletes([more for g in new for more in _beyond(g, have)])
        open_: list[ap.Unclassified] = []
        fresh = {id(g) for g in new}
        caps = [c for c in ap._api_capabilities(inv, [*new, *mine], open_, a) if fresh & {id(g) for g in c.grants}]
        found = [_Adds(c.weight, c.name) for c in caps]
        found += [_Adds(9, _TAKES)] if any(_takes_guards(g) for g in new) else []
        if found:
            return max(found, key=lambda x: x.weight)
        rest = [x for x in open_ if id(x.grant) in fresh]
        return _Adds(0, "rights that nobody here judges" if rest else "")

    def roles(self, a: Account, kind: str, ns: str) -> list[tuple[str, _Adds]]:
        """The roles that would add most to what an account may do, by name, each with what it adds."""
        start = f"{kind}/{ns}/" if kind == "Role" else "ClusterRole/"
        held = []
        for ref in self.book.rules:
            if ref.startswith(start) and (more := self.adds(a, ref, ns)) and more.does:
                name = ref.removeprefix(start)
                held.append((name != "cluster-admin", -more.weight, name, more))
        return [(name, more) for _, _, name, more in sorted(held, key=lambda x: x[:3])[:_CHANGED]]

    def _takes(self, a: Account) -> str:
        """How an account takes the cluster or reads all its Secrets, or ""."""
        chain, _ = self.cluster.takes(a)
        return chain[0][1].does if chain else ""

    def bases(self, ns: str) -> Iterator[Obj]:
        """Pods that somebody could make in the namespace: a plain one, and then some like those that run there."""
        yield _plain(ns)
        seen: set[str] = set()
        for p in self.pods[ns]:
            made = _like(p)
            key = json.dumps(ap._get(made or {}, "metadata", "labels"), sort_keys=True, default=str)
            if made is not None and key not in seen and len(seen) < _SHOWN:
                seen.add(key)
                yield made


def _runs_as(pod: Obj) -> str:
    spec = pod["spec"]
    return str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")


def _is_policy(d: Any) -> bool:
    """Whether a document is a policy, or what one is made from."""
    group = str(d.get("apiVersion", "")).partition("/")[0] if isinstance(d, dict) else ""
    return group.endswith(("kyverno.io", "gatekeeper.sh"))


_CHANGED = 20
_API = {"Job": "batch/v1", "CronJob": "batch/v1", "ReplicationController": "v1"}


def _carrier(kind: str, pod: Obj) -> Obj:
    """A workload that makes the pod."""
    about = {k: v for k, v in vap.meta(pod).items() if k in ("labels", "annotations")}
    spec = dict(pod["spec"])
    if kind in ("Job", "CronJob"):
        spec["restartPolicy"] = "Never"
    template: Obj = {"metadata": about, "spec": spec}
    held: Obj = {"template": template}
    if kind not in ("Job", "CronJob"):
        chosen = about.get("labels") or {}
        held["selector"] = chosen if kind == "ReplicationController" else {"matchLabels": chosen}
    if kind == "StatefulSet":
        held["serviceName"] = "tools"
    if kind == "CronJob":
        held = {"schedule": "* * * * *", "jobTemplate": {"spec": held}}
    return {"apiVersion": _API.get(kind, "apps/v1"), "kind": kind,
            "metadata": {"name": "tools", "namespace": ap._ns(pod), **copy.deepcopy(about)}, "spec": held}  # fmt: skip


def _firm(s: Said) -> bool:
    """A refusal that whoever asks can do nothing about by writing or choosing something else."""
    return s.state == REFUSED and not s.chosen


def _made(w: _World, o: Obj, states: list[Said], only: tuple[str, ...] = (), space: Obj | None = None) -> list[Said]:
    """What the guards do with all that the controllers make of a workload, or with these kinds alone."""
    todo = [o]
    while todo and not (states and _firm(states[-1])):
        for made, by in policy_ready._made_by(todo.pop()):
            todo.append(made)
            if not only or made["kind"] in only:
                states.append(w.ask(w.request(made, policy_ready._by(by), space=space)))
                if _firm(states[-1]):
                    break
    return states


def _together(states: Sequence[Said]) -> Said:
    """Several requests that all have to be let in: refused when one is, and only as open as the strictest."""
    for state in (REFUSED, UNKNOWN, TOLD):
        if held := [s for s in states if s.state == state]:
            by = tuple(dict.fromkeys(b for s in held for b in s.by))
            if state != REFUSED:
                return Said(state, by, tuple(dict.fromkeys(x for s in held for x in s.why)))
            # One firm refusal on the way is enough.
            return Said(REFUSED, by, written=all(s.written for s in held), chosen=all(s.chosen for s in held),
                        shut=any(s.shut for s in held))  # fmt: skip
    return Said(FREE)


_CHANGING = ", by changing"
_Path = tuple[str, Callable[[Obj], Said]]


def _paths(w: _World, own: Account, ns: str, right: str, space: Obj | None) -> list[_Path]:
    """The ways the account may bring a pod into a namespace. ``right`` is the namespace that its roles are asked for,
    and "" for one that is not there yet."""
    user = _user(own)
    out: list[_Path] = []

    def through(kind: str) -> Callable[[Obj], Said]:
        def go(pod: Obj) -> Said:
            o = _carrier(kind, pod)
            return _together(_made(w, o, [w.ask(w.request(o, user, space=space))], space=space))

        return go

    def changed(old: Obj) -> Callable[[Obj], Said]:
        def go(pod: Obj) -> Said:
            new = copy.deepcopy(old)
            at: Any = new
            for k in vap.POD_OWNERS[str(old["kind"])]:
                at = at.get(k) if isinstance(at, dict) else None
            if not isinstance(at, dict):
                return Said(UNKNOWN, (), ("it has no template",))
            about = at.get("metadata")
            kept = {**(about if isinstance(about, dict) else {})}
            theirs = kept.get("labels")
            kept["labels"] = {**vap.labels(pod), **(theirs if isinstance(theirs, dict) else {})}
            at.update(metadata=kept, spec=pod["spec"])
            first = w.ask(w.request(new, user, "UPDATE", old=old, space=space))
            return _together(_made(w, new, [first], space=space))

        return go

    if w.may(own, right, "", "pods", "create") is not None:
        out.append(("", lambda pod: w.ask(w.request(pod, user, space=space))))
    for group, resource, kind, _ in onenode._TEMPLATES:
        if kind not in vap.POD_OWNERS:
            continue
        if w.may(own, right, group, resource, "create") is not None:
            out.append((f", through a {kind}", through(kind)))
        names = w.may(own, right, group, resource, "update", "patch")
        if names is not None and kind != "Job":  # whose template nobody can change
            for old in [o for o in w.of[kind, ns] if not names or ap._name(o) in names][:_CHANGED]:
                out.append((f"{_CHANGING} {kind} {ap._name(old)}", changed(old)))
    return out


def _token_pods(base: Obj, name: str) -> Iterator[Obj]:
    """An ordinary pod that holds the token of an account, in the two ways there are."""
    for mounted in (True, False):
        pod = copy.deepcopy(base)
        spec = pod["spec"]
        spec.update(serviceAccountName=name, automountServiceAccountToken=mounted)
        spec.pop("serviceAccount", None)
        if not mounted:
            token = {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}}
            spec["volumes"] = [*(spec.get("volumes") or []), {"name": "token", "projected": {"sources": [token]}}]
            box = spec["containers"][0]
            box["volumeMounts"] = [*(box.get("volumeMounts") or []), {"name": "token", "mountPath": "/token"}]
        yield pod


def _pods_in(w: _World, ns: str, own: Account, right: str, space: Obj | None = None) -> _Came:
    """What somebody gets who may make pods in a namespace."""
    user = _user(own)
    paths = _paths(w, own, ns, right, space)
    if not paths:
        return _Came(UNKNOWN, "it may only change what is there, and nothing that it could change is in the files")
    bases: list[Obj] = []
    plain = 0  # how many of them are like none that runs there
    for base in w.bases(ns):
        kinds = [kind for _, _, kind, _ in onenode._TEMPLATES if kind in vap.POD_OWNERS]
        selectors = [x for o in (base, *(_carrier(kind, base) for kind in kinds))
                     for x in w.guards.escapes(w.request(o, user, space=space))]  # fmt: skip
        slip = _slip(vap.labels(base), selectors)
        bases.append(base)
        if slip != vap.labels(base):
            bases.append({**base, "metadata": {**vap.meta(base), "labels": slip}})
        plain = plain or len(bases)
    all_ = [_along_once(w, ns, own, how, go, bases, plain, space) for how, go in paths]
    for state in (FREE, TOLD, UNKNOWN):
        for came in all_:
            if came.state == state:
                return came
    tries = sum(came.tries for came in all_)
    said = "every pod" if {came.said for came in all_} == {"every pod"} else f"all {tries} pods that were tried"
    return _Came(REFUSED, said, tuple(dict.fromkeys(b for c in all_ for b in c.by)))


def _along_once(w: _World, ns: str, own: Account, how: str, go: Callable[[Obj], Said], bases: Sequence[Obj],
                plain: int, space: Obj | None) -> _Came:  # fmt: skip
    """What one way lets through, worked out once for all the namespaces and accounts that nothing tells apart."""
    if w.tried is not None or how.startswith(_CHANGING) or w.others(ns, own):
        return _along(w, ns, own, how, go, bases, plain)[0]
    texts = [json.dumps(_unplaced(b), sort_keys=True, default=str) for b in bases]
    user = own if any(g.by_user for g in w.guards.guards) else None
    about = (how, w.guards.place(ns, space or w.guards.spaces.get(ns)), user)
    few, all_ = (*about, *texts[:plain]), (*about, "all", *texts)
    for key in (few, all_):
        if key in w.along:
            came, asked = w.along[key]
            w.asked += asked
            return came
    before = w.asked
    came, entered = _along(w, ns, own, how, go, bases, plain)
    # Where a plain pod gets in, those that run there were not looked at.
    w.along[few if entered else all_] = came, w.asked - before
    return came


def _along(w: _World, ns: str, own: Account, how: str, go: Callable[[Obj], Said], bases: Sequence[Obj],
           plains: int) -> tuple[_Came, bool]:  # fmt: skip
    """What one way of bringing in a pod lets through, and whether a plain one gets in."""
    told: list[tuple[str, Said]] = []
    by: dict[str, None] = {}
    harmless: list[Said] = []
    tries = 0
    entered = early = False
    sure = True  # that what is refused as a harmless pod is refused as a dangerous one whatever is changed about it
    for n, base in enumerate(bases):
        if entered and n >= plains:
            break  # those that run there are only for where a plain one is refused
        plain = go(base)
        if plain.state == REFUSED:
            harmless.append(plain)
            if n < plains and sure:
                worse = [go(pod) for _, pod in w.tricked(base)] if plain.chosen and not w.others(ns, own) else []
                sure = bool(worse) and {_firm(s) for s in (*worse, go(_elsewhere(base)))} == {True}
                by.update(dict.fromkeys(b for s in worse for b in s.by))
                tries += len(worse)
            continue  # nobody gets even this one in
        entered = True
        early = n < plains

        def seen(what: str, pod: Obj, forged: Callable[[Said], bool]) -> bool:
            nonlocal tries
            s = go(pod)
            tries += 1
            by.update(dict.fromkeys(s.by))
            # What says of a harmless pod the same says nothing of the danger.
            if s.state == FREE or (s.state == TOLD and set(s.by) <= set(plain.by)):  # noqa: B023
                return True
            if s.state != REFUSED or forged(s):
                told.append((what, s))
            return False

        def runs_as(name: str, on: _On) -> str:
            """What a pod with another account leads to, where that lets everything in."""
            what = f"an ordinary pod that runs as {ns}/{name}, which {on.does}{how}"
            for pod in _token_pods(base, name):  # noqa: B023
                if on.state == FREE:
                    if seen(what, pod, lambda s: s.written):
                        return what
                elif (s := go(pod)).state in (FREE, TOLD):
                    told.append((what, Said(on.state, on.by)))
                    break
                elif s.state != REFUSED or s.written:
                    told.append((what, Said(UNKNOWN, (), s.why)))
            return ""

        others = w.others(ns, own)
        for name, on in others:
            if w.takes((ns, name)) and (what := runs_as(name, on)):
                return _Came(FREE, what), early
        for what, pod in w.tricked(base):
            if seen(what + how, pod, lambda s: s.chosen):
                return _Came(FREE, what + how), early
        for name, on in others:
            if not w.takes((ns, name)) and (what := runs_as(name, on)):
                return _Came(FREE, what), early
        if {go(_elsewhere(base)).state, plain.state} <= {FREE, TOLD}:
            told.append((f"a volume of some other directory of the node{how} is let in, so the guards go by a list of "
                         "directories, and what it lacks is not known", Said(UNKNOWN)))  # fmt: skip
    if not entered:
        names = tuple(dict.fromkeys(b for s in harmless for b in s.by))
        if any(s.shut for s in harmless):
            return _Came(REFUSED, "every pod", names, tries=len(harmless)), False
        if harmless and sure:
            return _Came(REFUSED, "", tuple(by), tries=tries), False
        return _Came(UNKNOWN, f"{', '.join(names[:3])} refuses the harmless pods too that were tried{how}, so whether "
                     "it is the danger that is refused is not known", names), False  # fmt: skip
    for state in (TOLD, UNKNOWN):
        for what, s in told:
            if s.state == state:
                return _Came(state, what + (f": {s.why[0]}" if s.why else ""), s.by), early
    for what, s in told:
        return _Came(UNKNOWN, f"{what}: {_FORGED.format(', '.join(s.by[:3]))}"), early
    return _Came(REFUSED, "", tuple(by), tries=tries), early


_FORGED = ("{} refuses it, and goes by what whoever asks writes himself, such as labels, names, an image or the "
           "account of a pod")  # fmt: skip


def _first(w: _World, tries: Iterable[tuple[str, vap.Request]], nothing: str, twins: Sequence[vap.Request] = (),
           forged: Callable[[Said], bool] = lambda s: s.written) -> _Came:  # fmt: skip
    """The way of least resistance among requests of which one is enough. ``twins`` are like them without the danger:
    where one of those is refused too, the guard may be after something else that all of them lack."""
    held = []
    for what, req in tries:
        s = w.ask(req)
        if s.state == FREE:
            return _Came(FREE, what)
        held.append((what, s))
    for state in (TOLD, UNKNOWN):
        for what, s in held:
            if s.state == state:
                return _Came(state, what + (f": {s.why[0]}" if s.why else ""), s.by)
    for what, s in held:
        if forged(s):
            return _Came(UNKNOWN, f"{what}: {_FORGED.format(', '.join(s.by[:3]))}")
    if not held:
        return _Came(UNKNOWN, nothing)
    for twin in twins if not any(s.shut for _, s in held) else ():
        if (same := w.guards.ask(twin)).state == REFUSED:
            return _Came(UNKNOWN, f"{held[0][0]}: {', '.join(same.by[:3])} refuses a harmless one too, so whether "
                         "it is the danger that is refused is not known", same.by)  # fmt: skip
    more = f" and {len(held) - 1} more like it" if len(held) > 1 else ""
    return _Came(REFUSED, held[0][0] + more, tuple(dict.fromkeys(b for _, s in held for b in s.by)))


def _worse(*came: _Came) -> _Came:
    """The one that lets the most through."""
    return min(came, key=lambda c: _WORST.index(c.state))


def _whole(kind: str, api: str, name: str, **more: Any) -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name}, **more}


def _options(kind: str, **more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": kind, **more}


#: Connections to a pod: the subresource, the verbs that open one, its options, and what it is called
_INTO: tuple[tuple[str, tuple[str, ...], Obj, str], ...] = (
    ("exec", ("create", "get"), _options("PodExecOptions", command=["sh"], stdin=True, stdout=True, tty=True),
     "a command in"),
    ("exec", ("create", "get"), _options("PodExecOptions", command=["cat", "/etc/hostname"], stdout=True),
     "a command without a terminal in"),
    ("attach", ("create", "get"), _options("PodAttachOptions", stdin=True, stdout=True, tty=True),
     "a terminal at the program of"),
    ("attach", ("create", "get"), _options("PodAttachOptions", stdin=True, stdout=True), "input for the program of"),
)  # fmt: skip
_PAST: tuple[tuple[str, tuple[str, ...], Obj, str], ...] = (
    ("portforward", ("create", "get"), _options("PodPortForwardOptions", ports=[8080]), "a connection to"),
    ("proxy", ("get", "create", "update", "patch", "delete"), _options("PodProxyOptions", path="/"), "a request to"),
)


#: A binding that every cluster has, for files that leave it out
_EVERYWHERE = _whole("ClusterRoleBinding", f"{_RBAC}/v1", "cluster-admin",
                     roleRef={"apiGroup": _RBAC, "kind": "ClusterRole", "name": "cluster-admin"},
                     subjects=[{"apiGroup": _RBAC, "kind": "Group", "name": "system:masters"}])  # fmt: skip
#: Rules that somebody would write into his own role: a guard may know the one and not the other
_MORE: tuple[tuple[str, list[Obj]], ...] = (
    ("every right", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]),
    ("the right to read Secrets and to make pods", [
        {"apiGroups": [""], "resources": ["secrets", "pods", "pods/exec"], "verbs": ["get", "list", "create"]}]),
)  # fmt: skip


def _loosely(s: Said) -> bool:
    return s.chosen and not s.shut


class _Rights:
    """The use of the rights of one account in one namespace, or for "" in all of them."""

    def __init__(self, w: _World, own: Account, ns: str, more: bool = False) -> None:
        """``more`` leaves only the pods that have their node already or run as another account that leads on."""
        self.w, self.own, self.ns, self.user, self.more = w, own, ns, _user(own), more
        self.spaces = [ns] if ns else w.spaces

    def _pods(self, names: set[str]) -> list[Obj]:
        """The pods it could use, those with a strong account first."""
        held = [p for s in self.spaces for p in self.w.pods[s] if not names or ap._name(p) in names]
        held = [p for p in held if self._is_more(p)] if self.more else held
        return sorted(held, key=lambda p: not self.w.takes((ap._ns(p), _runs_as(p))))

    def _is_more(self, p: Obj) -> bool:
        account = (ap._ns(p), _runs_as(p))
        on = self.w.on.get(account)
        leads = bool(self.w.takes(account)) or (on is not None and on.state == FREE)
        return bool(ap._node_capabilities({}, p["spec"])) or (leads and account != self.own)

    def _called(self, p: Obj) -> str:
        account = (ap._ns(p), _runs_as(p))
        does = self.w.takes(account)
        return f"pod {ap._ns(p)}/{ap._name(p)}" + (f", which runs as {account[1]} and {does}" if does else "")

    def connect(self, ways: Sequence[tuple[str, tuple[str, ...], Obj, str]]) -> _Came:
        def tries() -> Iterator[tuple[str, vap.Request]]:
            for sub, verbs, options, what in ways:
                names = self.w.may(self.own, self.ns, "", f"pods/{sub}", *verbs)
                for p in self._pods(names) if names is not None else ():
                    yield f"{what} {self._called(p)}", self.w.request(options, self.user, "CONNECT", subresource=sub,
                                                                      parent=p)  # fmt: skip
            names = self.w.may(self.own, self.ns, "", "services/proxy", *_PAST[1][1]) if ways is _PAST else None
            for s in self.spaces if names is not None else ():
                for o in self.w.of["Service", s]:
                    if not names or ap._name(o) in names:
                        yield f"a request to Service {s}/{ap._name(o)}", self.w.request(
                            _options("ServiceProxyOptions", path="/"), self.user, "CONNECT", subresource="proxy",
                            parent=o)  # fmt: skip

        return _first(self.w, tries(), "nothing that it could connect to is in the files", forged=_loosely)

    def kubelets(self) -> _Came:
        names = self.w.may(self.own, self.ns, "", "nodes/proxy", "get", "create") or set()
        nodes = [o for o in self.w.docs if o["kind"] == "Node" and (not names or ap._name(o) in names)]
        return _first(self.w, ((f"the kubelet of node {ap._name(n)}", self.w.request(
            _options("NodeProxyOptions", path="pods"), self.user, "CONNECT", subresource="proxy", parent=n))
            for n in nodes), "no node is in the files", forged=_loosely)  # fmt: skip

    def added(self) -> _Came:
        """A container that is added to a running pod has its account and its volumes, however harmless it is."""
        names = self.w.may(self.own, self.ns, "", "pods/ephemeralcontainers", "patch", "update")

        def tries() -> Iterator[tuple[str, vap.Request]]:
            for p in self._pods(names or set()):
                for what, context in (("an ordinary", _harmless()), ("a privileged", {"privileged": True})):
                    new = copy.deepcopy(p)
                    box = {"name": "tools", "image": str(ap._get(p["spec"]["containers"][0], "image") or _IMAGE),
                           "securityContext": context}  # fmt: skip
                    new["spec"]["ephemeralContainers"] = [*ap._list(new["spec"].get("ephemeralContainers")), box]
                    req = self.w.request(new, self.user, "UPDATE", old=p, subresource="ephemeralcontainers")
                    yield f"{what} container in {self._called(p)}", req

        return _first(self.w, tries(), "no pod that it could use is in the files", forged=_loosely)

    def images(self) -> _Came:
        """Other code in a pod that runs: all that may be changed in one is its image."""
        names = self.w.may(self.own, self.ns, "", "pods", "update", "patch")

        def tries() -> Iterator[tuple[str, vap.Request]]:
            for p in self._pods(names or set()):
                new = copy.deepcopy(p)
                new["spec"]["containers"][0]["image"] = _IMAGE
                yield f"another image in {self._called(p)}", self.w.request(new, self.user, "UPDATE", old=p)

        return _first(self.w, tries(), "no pod that it could change is in the files", forged=_loosely)

    def bindings(self) -> _Came | None:
        """Rights that it gives itself, or None where it lacks what that takes."""
        w, own, ns = self.w, self.own, self.ns
        for resource in ("users", "groups", "serviceaccounts"):
            if w.may(own, ns, "", resource, "impersonate") is not None:
                return _Came(UNSEEN, "acting as somebody else")
        me = [{"kind": "ServiceAccount", "name": own[1], "namespace": own[0]}]
        tries: list[tuple[str, vap.Request]] = []
        blank: list[tuple[str, vap.Request]] = []  # to a role of which nobody here knows what it gives
        twins: list[vap.Request] = []
        first = True
        crowd = [{"apiGroup": _RBAC, "kind": "Group", "name": f"system:serviceaccounts:{own[0]}"}]

        def put(what: str, more: _Adds | None, req: vap.Request) -> None:
            if more is None:
                blank.append((f"{what}, whose rules are not in the files", req))
            elif more.does:
                (tries if more.weight else blank).append((f"{what}, which gives: {more.does}", req))

        def bound(kind: str, place: str) -> None:
            """A new binding of itself, and itself added to one that is there."""
            nonlocal first
            resource = f"{kind.lower()}s"
            where = f" in {place}" if place else ""
            may = w.may(own, place, _RBAC, resource, "update", "patch")
            there = w.of[kind, ap._ns({"kind": kind, "metadata": {"namespace": place}})] if may is not None else []
            if may is not None and not place and "cluster-admin" not in {ap._name(o) for o in there}:
                there = [*there, _EVERYWHERE]
            for of in ("ClusterRole", "Role") if place else ("ClusterRole",):
                names = w.may(own, place, _RBAC, f"{of.lower()}s", "bind")
                if names is None:
                    continue
                start = f"Role/{place}/" if of == "Role" else "ClusterRole/"
                if w.may(own, place, _RBAC, resource, "create") is not None:
                    for role, more in [(n, w.adds(own, start + n, place)) for n in sorted(names)] or (
                        w.roles(own, of, place)):  # fmt: skip
                        about = {"name": "tools", **({"namespace": place} if place else {})}
                        o: Obj = {"apiVersion": f"{_RBAC}/v1", "kind": kind, "metadata": about, "subjects": me,
                                  "roleRef": {"apiGroup": _RBAC, "kind": of, "name": role}}  # fmt: skip
                        put(f"a binding of itself to {role}{where}", more, w.request(o, self.user))
                        if first:
                            first = False
                            put(f"a binding of all accounts of {own[0]} to {role}{where}", more,
                                w.request({**o, "subjects": crowd}, self.user))  # fmt: skip
                            view = {"apiGroup": _RBAC, "kind": "ClusterRole", "name": "view"}
                            twins.append(w.request({**o, "roleRef": view}, self.user))
                for old in there:
                    held, role = (str(ap._get(old, "roleRef", k)) for k in ("kind", "name"))
                    if held != of or (names and role not in names) or (may and ap._name(old) not in may):
                        continue
                    more, there_ = w.adds(own, start + role, place), ap._list(old.get("subjects"))
                    nobody = [{"apiGroup": _RBAC, "kind": "User", "name": "tools"}]
                    asked = [w.request({**old, "subjects": [*there_, *x]}, self.user, "UPDATE", old=old)
                             for x in (me, crowd, nobody)]  # fmt: skip
                    put(f"itself added to {kind} {ap._name(old)}{where}", more, asked[0])
                    put(f"all accounts of {own[0]} added to {kind} {ap._name(old)}{where}", more, asked[1])
                    twins.extend([asked[2]] if more is not None and more.weight else [])

        if not ns:
            bound("ClusterRoleBinding", "")
        for s in self.spaces:
            bound("RoleBinding", s)
        for g in w.grants(own)[0]:
            held, _, ref = g.role_ref.partition("/")
            name = ref.rpartition("/")[2]
            place = "" if held == "ClusterRole" else ns
            for verbs in (("escalate",), ("update", "patch")):
                only = w.may(own, place, _RBAC, f"{held.lower()}s", *verbs)
                if only is None or (only and name not in only):
                    break
            else:
                for old in (o for o in w.docs if o["kind"] == held and ap._name(o) == name):
                    little = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
                    twins.append(w.request({**old, "rules": [*ap._list(old.get("rules")), little]}, self.user, "UPDATE",
                                           old=old))  # fmt: skip
                    for what, rules in _MORE:
                        tries.append((f"{what} for its own {g.role_ref}",
                                      w.request({**old, "rules": rules}, self.user, "UPDATE", old=old)))  # fmt: skip
        came = _first(w, tries, "", twins) if tries else None
        if blank and (came is None or came.state != FREE):
            unread = _first(w, blank, "")
            if unread.state in (FREE, TOLD):
                unread = _Came(UNKNOWN, unread.said)
            came = unread if came is None else _worse(came, unread)
        return came

    def tokens(self, secret: bool) -> _Came:
        names = set() if secret else self.w.may(self.own, self.ns, "", "serviceaccounts/token", "create") or set()
        held = [(s, n) for s in self.spaces for n in self.w.accounts[s] if not names or n in names]
        held.sort(key=lambda a: (not self.w.takes(a), a))

        def tries() -> Iterator[tuple[str, vap.Request]]:
            for s, n in held:
                does = self.w.takes((s, n))
                who = f"{s}/{n}" + (f", which {does}" if does else "")
                if secret:
                    about = {"name": "tools", "namespace": s, "annotations": {"kubernetes.io/service-account.name": n}}
                    o: Obj = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
                              "metadata": about}  # fmt: skip
                    yield f"a token Secret of {who}", self.w.request(o, self.user)
                else:
                    o = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                         "spec": {"audiences": [], "expirationSeconds": 3600}}  # fmt: skip
                    parent = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": s}}
                    yield f"a token of {who}", self.w.request(o, self.user, subresource="token", parent=parent)

        nothing = "no ServiceAccount that it could use is in the files"
        if not secret:  # all that a guard sees of the object is what he asks for
            return _first(self.w, tries(), nothing, forged=lambda s: not s.shut)
        plain = [{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "tools", "namespace": s}}
                 for s in self.spaces[:1]]  # fmt: skip
        return _first(self.w, tries(), nothing, [self.w.request(o, self.user) for o in plain])

    def volumes(self) -> _Came:
        spec = {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "storageClassName": "tools",
                "persistentVolumeReclaimPolicy": "Retain", "volumeMode": "Filesystem"}  # fmt: skip
        nodes = {"required": {"nodeSelectorTerms": [{"matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "Exists"}]}]}}  # fmt: skip
        far = {"nfs": {"server": "files.example.com", "path": "/tools"}}
        twin = self.w.request(_whole("PersistentVolume", "v1", "tools", spec={**spec, **far}), self.user)
        tries = [
            (f"a volume of a node's root directory{how}", self.w.request(
                _whole("PersistentVolume", "v1", "tools", spec={**spec, **more}), self.user))
            for how, more in (("", {"hostPath": {"path": "/"}}),
                              ("'s directory of the kubelet", {"hostPath": {"path": "/var/lib/kubelet"}}),
                              (" as a local one", {"local": {"path": "/"}, "nodeAffinity": nodes}))]  # fmt: skip
        return _first(self.w, tries, "", [twin])

    def webhooks(self) -> _Came:
        skips = {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn",
                                       "values": ["kube-system"]}]}  # fmt: skip
        # With what the API server fills in before any guard is asked
        about = {"name": "tools.example.com", "sideEffects": "None", "admissionReviewVersions": ["v1"],
                 "matchPolicy": "Equivalent", "timeoutSeconds": 5, "objectSelector": {}}  # fmt: skip
        soft = {**about, "failurePolicy": "Ignore", "namespaceSelector": {}}
        hard = {**about, "failurePolicy": "Fail", "namespaceSelector": skips}
        at = {"url": "https://tools.example.com"}
        all_ = {"apiGroups": ["*"], "apiVersions": ["*"], "operations": ["*"], "resources": ["*"]}
        some = {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"],
                "resources": ["pods", "secrets"]}  # fmt: skip
        of_his = {"service": {"name": "tools", "namespace": self.own[0], "path": "/"}}
        hooks = [
            ("everything", {**soft, "clientConfig": at, "rules": [all_]}),
            ("everything outside kube-system", {**hard, "clientConfig": at, "rules": [all_]}),
            ("Pods and Secrets, to a Service", {**hard, "clientConfig": of_his, "rules": [some]}),
        ]
        few = {**some, "resources": ["events"], "scope": "Namespaced"}
        twins = []
        tries: list[tuple[str, vap.Request]] = []
        absent = []
        for kind in (_MUTATING, _VALIDATING):
            resource = f"{kind.lower()}s"
            create = self.w.may(self.own, "", _ADMISSION, resource, "create") is not None
            names = self.w.may(self.own, "", _ADMISSION, resource, "update", "patch")
            held = [o for o in self.w.docs if o["kind"] == kind and (not names or ap._name(o) in names)]
            absent += [kind] if names is not None and not held else []
            for what, hook in hooks:
                if create:
                    o = _whole(kind, f"{_ADMISSION}/v1", "tools", webhooks=[hook])
                    tries.append((f"a {kind} that is sent {what},", self.w.request(o, self.user)))
                    o = {**o, "webhooks": [{**hard, "clientConfig": of_his, "rules": [few]}]}
                    twins.append(self.w.request(o, self.user))
                for old in held if names is not None else ():
                    new = {**old, "webhooks": [hook]}
                    tries.append((f"{kind} {ap._name(old)}, changed so that it is sent {what},",
                                  self.w.request(new, self.user, "UPDATE", old=old)))  # fmt: skip
                    new = {**old, "webhooks": [{**hard, "clientConfig": of_his, "rules": [few]}]}
                    twins.append(self.w.request(new, self.user, "UPDATE", old=old))
        nothing = f"no {' and no '.join(absent)} that it could change is in the files"
        came = _first(self.w, tries, nothing, twins)
        return _Came(UNKNOWN, nothing) if absent and came.state == REFUSED else came


def _spaces_he_makes(w: _World, own: Account, ns: str, by: Account | None = None, who: str = "") -> _Came | None:
    """What gets in where the account writes the labels of the namespace itself: one that is there ("" for a new one),
    or None where its roles do not let it. The guards of namespaces have a say in the labels. ``by`` is another account
    that does it for this one, and ``who`` says so."""
    old = w.guards.spaces.get(ns) if ns else None
    writes = by or own
    user, his = _user(own), _user(writes)
    if not w.writes(writes, ns) or (ns and old is None):
        return None
    base = old if old is not None else _whole("Namespace", "v1", _NEW)
    name = ap._name(base)
    pod = _plain(name)
    kinds = [kind for _, _, kind, _ in onenode._TEMPLATES if kind in vap.POD_OWNERS]
    selectors = [x for o in (pod, *(_carrier(kind, pod) for kind in kinds))
                 for x in w.guards.by_labels(w.request(o, user, space=base))]  # fmt: skip
    like = [vap.labels(o) for o in ([old] if old is not None else w.guards.spaces.values())]
    sets: list[dict[str, str]] = [{}]
    for held in like:
        free = {k: v for k, v in held.items() if not k.startswith((podsecurity.PREFIX, "kubernetes.io/"))}
        sets.append(free)
    sets += [_slip(x, selectors) for x in list(sets)]
    best: _Came | None = None
    done: set[str] = set()
    for labels in sets:
        key = json.dumps(labels, sort_keys=True)
        if key in done or len(done) > _CHANGED:
            continue
        done.add(key)
        space = {**base, "metadata": {**vap.meta(base), "labels": labels}}
        req = w.request(space, his, "UPDATE" if ns else "CREATE", old=old)
        s = w.ask(req)
        who = who or (
            "once it has changed the labels of the namespace" if ns else "in a namespace that it makes itself"
        )
        if s.state == REFUSED:
            if not s.written:
                best = best or _Came(REFUSED, "to set the labels of the namespace is", s.by)
                continue
            came = _Came(UNKNOWN, f"such a namespace: {_FORGED.format(', '.join(s.by[:3]))}")
        else:
            came = _pods_in(w, name, own, ns, space)
            if came.state == FREE and s.state != FREE:
                came = _Came(s.state, f"{came.said}, {who},{f' of which {s.why[0]}' if s.why else ''}", s.by)
            elif came.state in (FREE, TOLD):
                came = _Came(came.state, f"{came.said}, {who},", came.by)
            elif came.state == UNKNOWN:
                came = _Came(UNKNOWN, f"{who}: {came.said}", came.by)
        best = came if best is None else _worse(best, came)
        if best.state == FREE:
            break
    return best


def _crew(w: _World, own: Account) -> dict[Account, str]:
    """The accounts that one account may act as by running an ordinary pod, and those that these may, each with how far
    the guards let it come. Only those that make pods or change namespaces: together they may do what none may alone."""
    came = {own: FREE}
    todo = [own]
    while todo:
        a = todo.pop()
        for ns in w.spaces:
            near = [x for n in w.accounts[ns] if (x := (ns, n)) != own and w.moves_spaces(x)]
            for x in near if (paths := _paths(w, a, ns, ns, None) if near else []) else ():  # fmt: skip
                said = [go(pod) for base in w.bases(ns) for pod in _token_pods(base, x[1]) for _, go in paths]
                held = {UNKNOWN if s.state == REFUSED and s.written else s.state for s in said}
                state = max(came[a], min(held, key=_WORST.index), key=_WORST.index)
                if state != REFUSED and (x not in came or _WORST.index(state) < _WORST.index(came[x])):
                    came[x] = state
                    todo.append(x)
    return came


def _crew_move(w: _World, own: Account, already: set[str]) -> Move | None:
    """One account that sets the labels of a namespace, or makes it, and another one that makes the pod in it."""
    crew = w.crew(own)
    out = Move("change a namespace as one account and make a pod in it as another", "", "", 7, UNKNOWN)
    by_state: dict[str, list[tuple[str, _Came]]] = defaultdict(list)
    for s in ("", *w.spaces) if len(crew) > 1 else ():
        best: tuple[_Came, Account] | None = None
        if (s or _NEW) in already:
            continue
        for a, b in ((a, b) for a in crew if w.writes(a, s) for b in crew if a != b):
            if (best is not None and best[0].state == FREE) or not _paths(w, b, s or _NEW, s, None):
                continue
            first = "it has" if a == own else f"{a[0]}/{a[1]} has"
            who = f"once {first} {'changed its labels' if s else 'made it'}"
            who += "" if b == own else f", made as {b[0]}/{b[1]}"
            came = _spaces_he_makes(w, b, s, by=a, who=who)
            if came is None:
                came = _Came(UNKNOWN, "the labels that it has are not in the files")
            # It is as open as the least open step on the way.
            came = _Came(max(came.state, crew[a], crew[b], key=_WORST.index), came.said, came.by)
            if best is None or _worse(best[0], came) is came:
                best = came, a
        if best is not None:
            by_state[best[0].state].append((s or _NEW, best[0]))
            if _WORST.index(best[0].state) <= _WORST.index(out.state) and not (
                out.evidence and out.state == best[0].state
            ):
                out.state, who = best[0].state, f"{best[1][0]}/{best[1][1]}"
                out.evidence = (
                    f"the right of {who} over the namespace {s}" if s else f"the right of {who} to make namespaces"
                )
                out.fix = f"take the right over namespaces from {who}"
    if not by_state:
        return None
    _by_namespace(out, by_state, "")
    return out


def _into_namespaces(w: _World, own: Account, ns: str, out: Move) -> None:
    """Making or changing a workload, in each namespace that the right is for."""
    by_state: dict[str, list[tuple[str, _Came]]] = defaultdict(list)
    for s in [ns] if ns else w.spaces:
        came = _pods_in(w, s, own, s) if _paths(w, own, s, s, None) else None
        change = _Rights(w, own, s, more=came is not None)  # to change another pod adds nothing to making one
        names = w.may(own, s, "", "pods", "update", "patch")
        if names is not None and (came is None or (came.state != FREE and change._pods(names))):
            other = change.images()
            came = other if came is None else _worse(came, other)
        came = came or _pods_in(w, s, own, s)
        if came.state != FREE and (freed := _spaces_he_makes(w, own, s)) is not None:
            came = _worse(came, freed)
        by_state[came.state].append((s, came))
    if not ns and not by_state[FREE] and (fresh := _spaces_he_makes(w, own, "")) is not None:
        by_state[fresh.state].append((_NEW, fresh))
    if not any(by_state.values()):
        out.said = ["no namespace is in the files, so where it could make a pod is not known: export namespaces"]
        return
    _by_namespace(out, by_state, ns)


def _by_namespace(out: Move, by_state: dict[str, list[tuple[str, _Came]]], ns: str) -> None:
    """What came of each namespace, the worst first."""
    states = [s for s in (FREE, TOLD, UNKNOWN, REFUSED) if by_state[s]]
    out.state = states[0]
    out.where = {state: [s for s, _ in by_state[state]] for state in states}
    for state in states if out.state != REFUSED else [REFUSED]:
        if state == REFUSED and out.state != REFUSED:
            continue
        for s, came in by_state[state][:_SHOWN]:
            out.said.append(_told(came) if ns else f"in {s}: {_told(came)}")
        if (more := len(by_state[state]) - _SHOWN) > 0:
            out.said.append(f"and {'the same ' if state == REFUSED else ''}in {more} more namespaces, {state}")


def _api_move(w: _World, cap: ap.Capability, own: Account) -> Move | None:
    """What the guards do with the use of one right, or None for one that is of no use."""
    ns = cap.scope.removeprefix("namespace ") if cap.scope.startswith("namespace ") else ""
    out = Move(cap.name + (f" in {ns}" if ns else ""), cap.evidence, cap.fix, cap.weight, UNKNOWN)
    if cap.name == "full control":
        out.state = UNSEEN
        out.said = ["it may take the guards away first"]
        return out
    if cap.name.startswith("read Secrets"):
        out.state = UNSEEN
        out.said = ["no guard is asked about a read"]
        return out
    if cap.name.startswith("create or change workloads"):
        _into_namespaces(w, own, ns, out)
        return out
    use = _Rights(w, own, ns)
    came: _Came | None
    if cap.name.startswith("escalate, bind"):
        came = use.bindings()
        if came is None:
            return None  # to bind a role takes the right to write a binding too, and to raise one to change it
    elif cap.name.startswith("exec into pods"):
        came = use.connect(_INTO)
    elif cap.name == ap.RELAY:
        came = use.connect(_PAST)
    elif cap.name.startswith("kubelet API"):
        came = use.kubelets()
    elif cap.name.startswith("add containers"):
        came = use.added()
    elif cap.name.startswith("mint tokens"):
        came = use.tokens(secret=False)
    elif cap.name.startswith("mint long-lived"):
        came = use.tokens(secret=True)
    elif cap.name.startswith("create PersistentVolumes"):
        came = use.volumes()
    elif cap.name.startswith("control admission webhooks"):
        came = use.webhooks()
    else:
        came = _Came(UNKNOWN, "what a guard would say to it cannot be asked here")
    out.state = came.state
    out.said = [_told(came)]
    return out


_TAKES = "take a guard away"
#: What a guard is kept in, where whoever may change it takes the guard away
_KEPT = (
    (_ADMISSION, _POLICY, "validatingadmissionpolicies"),
    (_ADMISSION, _BINDING, "validatingadmissionpolicybindings"),
    (_ADMISSION, _VALIDATING, "validatingwebhookconfigurations"),
    ("kyverno.io", "ClusterPolicy", "clusterpolicies"),
)


def _guard_moves(w: _World, own: Account) -> list[Move]:
    """The guards that the account may take away."""
    out = []
    for group, kind, resource in _KEPT:
        held = [o for o in w.docs if o["kind"] == kind and str(o.get("apiVersion", "")).partition("/")[0] == group]
        tries: list[tuple[str, vap.Request]] = []
        verbs = []
        for verb in ("delete", "deletecollection", "update", "patch"):
            names = w.may(own, "", group, resource, verb)
            mine = [o for o in held if not names or ap._name(o) in names] if names is not None else []
            verbs += [verb] if mine else []
            for o in mine[:_CHANGED]:
                who = f"{kind} {ap._name(o)}"
                if verb.startswith("delete"):
                    tries.append((f"the end of {who}", w.request(None, _user(own), "DELETE", old=o)))
                else:
                    spec = o.get("spec")
                    none: list[tuple[str, Obj]] = [("emptied", {**o, "webhooks": []}), ("made to match nothing", {
                        **o, "webhooks": [{**x, "namespaceSelector": {"matchLabels": {"a-new-one": "true"}}}
                                          for x in ap._list(o.get("webhooks")) if isinstance(x, dict)]})]  # fmt: skip
                    if kind != _VALIDATING:
                        none = [("made to report only", {**o, "spec": {**(spec if isinstance(spec, dict) else {}),
                                                                       "validationFailureAction": "Audit"}}),
                                ("emptied", {**o, "spec": {"rules": []}})]  # fmt: skip
                    for how, new in none:
                        tries.append((f"{who}, {how},", w.request(new, _user(own), "UPDATE", old=o)))
        if not verbs:
            continue
        m = Move(f"{_TAKES} ({', '.join(verbs)} on {resource})", f"{', '.join(verbs)} on {resource}",
                 f"take {', '.join(verbs)} on {resource} from it", 9, UNSEEN)  # fmt: skip
        if kind in (_POLICY, _BINDING):
            m.said = [f"no guard is asked about a {kind}"]
        else:
            came = _first(w, tries, "")
            m.state, m.said = came.state, [_told(came)]
        out.append(m)
    return out


def _leads(w: _World, a: Account) -> _On | None:
    """Where an account leads whoever may run a pod as it in its namespace, by the rights that such a pod does not have
    anyway: the Secrets, the accounts and the pods that are there are his already."""
    ns = a[0]
    grants, gaps = w.grants(a)
    ways: list[tuple[str, str, tuple[str, ...]]] = []
    for cap in ap._api_capabilities(w.read.inv, grants, None, a):
        if cap.scope != f"namespace {ns}" or cap.name.startswith("escalate, bind"):
            if (m := _api_move(w, cap, a)) is not None:
                ways.append((m.state, m.does, ()))
        elif cap.name.startswith("create or change workloads"):
            held = [_pods_in(w, ns, a, ns)] if _paths(w, a, ns, ns, None) else []
            near = _Rights(w, a, ns, more=True)
            names = w.may(a, ns, "", "pods", "update", "patch")
            held += [near.images()] if names is not None and near._pods(names) else []
            ways += [(x.state, cap.name, x.by) for x in held]
        elif cap.name.startswith(("exec into pods", "add containers")):
            near = _Rights(w, a, ns, more=True)
            if near._pods(set()):
                x = near.connect(_INTO) if cap.name.startswith("exec") else near.added()
                ways.append((x.state, f"{cap.name}, one of which has its node or a strong account", x.by))
    ways += [(m.state, m.does, ()) for m in _guard_moves(w, a)]
    judged = {"namespaces"}.union(resource for *_, resource in _KEPT)
    if gaps or any(set(x.resources) - judged for x in ap.unclassified_of(w.read.inv, _no_deletes(grants), a)):
        ways.append((UNKNOWN, "rights that nobody here judges", ()))
    for states, state in (((FREE, UNSEEN), FREE), ((TOLD,), TOLD), ((UNKNOWN,), UNKNOWN)):
        for s, does, by in ways:
            if s in states:
                return _On(state, f"leads on by itself ({does})", by)
    return None


def _settle(w: _World) -> None:
    """Which accounts lead on. One may lead to the next, so it goes round until nothing is added."""
    todo = [(ns, n) for ns, names in w.accounts.items() for n in names if w.grants((ns, n)) != ([], [])]
    todo = [a for a in todo if not w.takes(a)]
    for _ in range(len(todo) + 1):
        now = {a: on for a in todo if (on := _leads(w, a)) is not None}
        if now == w.on:
            return
        w.on = now


def _told(a: _Came) -> str:
    by = f" by {', '.join(a.by[:3])}{f' and {len(a.by) - 3} more' if len(a.by) > 3 else ''}" if a.by else ""
    if a.state == REFUSED:
        return f"{a.said} refused{by}"
    if a.state == TOLD:
        return f"{a.said} is let in, and only reported{by}"
    if a.state == UNSEEN:
        return f"{a.said} is never asked about at admission"
    return f"{a.said} is let in" if a.state == FREE else a.said


def _runs(o: Obj) -> bool:
    """Whether a workload has pods now, by what its status says."""
    if o.get("kind") == "Pod":
        return bool(ap._get(o, "status", "phase") == "Running")
    held = o.get("status")
    counts = ("readyReplicas", "availableReplicas", "numberReady", "active", "replicas")
    return isinstance(held, dict) and any(held.get(k) for k in counts)


def _node_moves(w: _World, r: ap.Reach, o: Obj | None) -> list[Move]:
    """The workload's own pod, as it would be made again."""
    if not r.node:
        return []
    said: Said | None = None
    why = "its pod is made by an operator, so what a guard says to it is not known"
    if r.copies > 1:
        why = "two objects of that name are in the files, and which one the cluster has is not known"
    elif o is not None and o.get("kind") == "Pod" and (pod := _like(o)) is not None:
        said = w.ask(w.request({**pod, "metadata": {**pod["metadata"], "name": ap._name(o)}}, _user(("", ""))))
    elif o is not None and not r.embedded and vap.pod_of(o) is not None and _runs(o):
        said = _together(_made(w, o, [], ("Job", "Pod")))  # the rest is there already
    elif o is not None and not r.embedded and vap.pod_of(o) is not None:
        first = w.ask(w.request(o, {"username": "somebody", "groups": ["system:authenticated"]}))
        said = _together(_made(w, o, [first]))
    out = []
    for cap in r.node:
        m = Move(cap.name, cap.evidence, cap.fix, cap.weight, UNKNOWN)
        if said is None:
            m.said = [why]
        else:
            m.state = RUNS if said.state == REFUSED and o is not None and _runs(o) else said.state
            reason = f": {said.why[0]}" if said.why and said.state == UNKNOWN else ""
            m.said = [_told(_Came(said.state, "its pod" + reason, said.by))
                      + (", and the one from before runs on" if m.state == RUNS else "")]  # fmt: skip
        out.append(m)
    return out


# ------------------------------------------------------------------------------------------------- the answer


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, default=str).encode("utf-8", "surrogatepass")).hexdigest()[:12]


_FIXES = {
    FREE: "Write a guard that refuses it: `kube-noob policy generate`, or Pod Security's label on the namespace. Or "
    "take the cause away: ",
    UNSEEN: "No guard helps here. Take the right away: ",
    TOLD: "The guard is there and only reports: `kube-noob policy ready` says what stops when it refuses. Or take the "
    "cause away: ",
    RUNS: "Its next pod will not start, so change it before the node goes: ",
}


def _no_deletes(grants: Sequence[ap.Grant]) -> list[ap.Grant]:
    """The rights without that to delete pods, which leads nowhere: what made them makes them again."""
    out = []
    for g in grants:
        names, verbs = ap._strs(g.rule.get("resources")), ap._strs(g.rule.get("verbs"))
        if "pods" not in names or not verbs & _DELETES:
            out.append(g)
            continue
        rest = [x for x in ap._list(g.rule["resources"]) if x != "pods"]
        kept = [x for x in ap._list(g.rule["verbs"]) if x not in _DELETES]
        out += [replace(g, rule={**g.rule, "resources": rest})] if rest else []
        out += [replace(g, rule={**g.rule, "resources": ["pods"], "verbs": kept})] if kept else []
    return out


_DELETES = frozenset({"delete", "deletecollection"})


def moves(
    files: Sequence[tuple[str, Sequence[Document]]], keep: bool = False
) -> tuple[_World, list[tuple[ap.Reach, list[Move]]], list[tuple[str, str]]]:
    """Every exposed workload with its ways on and what the guards do with each, and what the files leave open. With
    ``keep`` the world holds every request that was asked about."""
    w = _World(files, keep)
    _settle(w)
    refs = {ap._ref(d): d for d in w.docs}
    out = []
    opened: list[tuple[str, str]] = []
    own_moves: dict[Account, list[Move]] = {}

    def of(own: Account, caps: Sequence[ap.Capability]) -> list[Move]:
        if own not in own_moves:
            # Whoever may do anything needs none of the other rights.
            full = {cap.scope for cap in caps if cap.name == "full control"}
            if "cluster" in full:
                full |= {cap.scope for cap in caps}
            made = [_api_move(w, cap, own) for cap in caps if cap.name == "full control" or cap.scope not in full]
            held = [m for m in made if m is not None] + ([] if "cluster" in full else _guard_moves(w, own))
            grants, gaps = w.grants(own)
            judged = {resource for *_, resource in _KEPT}
            already = {ns for m in held for ns in m.where.get(FREE, [])}
            crew = None if "cluster" in full else _crew_move(w, own, already)
            held += [crew] if crew is not None else []
            mine = [ns for ns in ("", *w.spaces) if w.writes(own, ns)]
            reached = {ns for m in held for spaces in m.where.values() for ns in spaces} | (
                {_NEW} if already else set()
            )
            gone = (w.may(own, "", "", "namespaces", "update", "patch") or set()) - set(w.spaces)
            judged |= {"namespaces"} if not gone and {ns or _NEW for ns in mine} <= reached else set()
            rest = [x.text() for x in ap.unclassified_of(w.read.inv, _no_deletes(grants), own)
                    if set(x.resources) - judged]  # fmt: skip
            if rest and "cluster" not in full:
                held.append(Move("rights that nobody here judges", "; ".join(rest), "take away what it does not need",
                                 1, UNKNOWN, rest))  # fmt: skip
            for gap in gaps:
                opened.append((f"gap={own[0]}/{own[1]}@{_digest(gap.binding, gap.role_ref)}",
                               f"{gap.binding} gives {own[0]}/{own[1]} the role {gap.role_ref}, and its rules are not "
                               f"known: {gap.reason}"))  # fmt: skip
            own_moves[own] = held
        return own_moves[own]

    for r in ap.workload_reach(w.read.inv).values():
        if not r.entries:
            continue
        held = _node_moves(w, r, refs.get(r.object or r.ref) if r.copies == 1 else None)
        if r.token is not None:
            ns, _, name = r.token[0].removeprefix("ServiceAccount/").partition("/")
            held = held + of((ns, name), [cap for cap, _ in r.api])
        if held:
            out.append((r, sorted(held, key=lambda m: (_WORST.index(m.state), -m.weight, m.does))))
    return w, out, opened


def _shown(m: Move) -> Obj:
    held = {k: v for k, v in m.where.items() if k != REFUSED}
    return {"does": m.does, "state": m.state, "said": m.said, "evidence": m.evidence, "fix": m.fix,
            **({"namespaces": held} if held else {})}  # fmt: skip


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> Obj:
    from kube_noob.sanitize import visible

    w, held, gaps = moves(files)
    findings: list[Obj] = []
    opened: list[Obj] = [{"what": x, "acceptAs": k} for k, x in dict.fromkeys(gaps)]
    counts = dict.fromkeys(_WORST, 0)
    closed: dict[str, int] = defaultdict(int)
    for r, ways in held:
        for m in ways:
            counts[m.state] += 1
            if m.state == REFUSED:
                many = len(m.where.get(REFUSED, []))
                said = m.said[0].partition(": ")[2] + f", and so in {many} namespaces" if many > 1 else m.said[0]
                closed[f"{m.does}: {said}"] += 1
        live = [m for m in ways if m.state in (FREE, UNSEEN, TOLD, RUNS)]
        dark = [m for m in ways if m.state == UNKNOWN]
        from_ = r.exposure.exposure if r.exposure is not None else "outside"
        if live:
            top = live[0]
            rest = {REFUSED: "refused", UNKNOWN: "not determined"}
            others = [f"{n} {word}" for s, word in rest.items() if (n := sum(m.state == s for m in ways))]
            findings.append({
                "id": "unguarded" if any(m.state in (FREE, UNSEEN) for m in live) else
                      "only-reported" if any(m.state == TOLD for m in live) else "from-before-the-guard",
                "severity": "high" if top.weight >= 7 and top.state in (FREE, UNSEEN) else "medium",
                "title": f"{r.ref}, reached by {from_}: no guard stops {len(live)} of {len(ways)} ways on"
                + (f" ({', '.join(others)})" if others else ""),
                "ways": [_shown(m) for m in ways],
                "fix": _FIXES[top.state] + top.fix,
                "objects": [r.ref],
                "acceptAs": f"open={r.ref}@{_digest(from_, [_shown(m) for m in live])}",
            })  # fmt: skip
        if dark:
            what = "; ".join(f"{m.does}: {m.said[0]}" for m in dark[:_SHOWN])
            what += f"; and {len(dark) - _SHOWN} more" if len(dark) > _SHOWN else ""
            opened.append({"what": f"{r.ref}: {what}", "ways": [_shown(m) for m in dark],
                           "acceptAs": f"dark={r.ref}@{_digest(from_, [_shown(m) for m in dark])}"})  # fmt: skip
    opened += [{"what": x, "acceptAs": f"unread={_digest(x)}"}
               for x in dict.fromkeys((*ap.refused_lines(w.read.inv), *w.guards.notes))]  # fmt: skip
    if not any(d["kind"] == "Service" for d in w.docs):
        opened.append({"what": "no Service is in the files, so what can be reached from outside is not known: export "
                       "services, ingresses and routes"})  # fmt: skip
    if w.guards.none:
        opened.append({"what": "no admission policy and no webhook is in the files: export them, or say that there are "
                       "none", "acceptAs": "no-guards"})  # fmt: skip
    keys = {visible(x["acceptAs"]): x["acceptAs"] for x in (*findings, *opened) if "acceptAs" in x}
    asked = {str(a) for a in accepted}
    take = {keys[a] for a in asked & set(keys)}
    opened += [{"what": f"nothing here is accepted as {a}: give it exactly as the report prints it"}
               for a in sorted(asked - set(keys))]  # fmt: skip
    for f in findings:
        f["accepted"] = f["acceptAs"] in take
    findings.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"]), f["title"]))
    left = [x for x in opened if x.get("acceptAs") not in take]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean({
        "verdict": "at-risk" if any(not f["accepted"] for f in findings) else "not-determined" if left else "ok",
        "workloads": len(held),
        "ways": counts,
        "requestsAsked": w.asked,
        "findings": findings,
        "refused": [{"what": k, "ways": n} for k, n in sorted(closed.items(), key=lambda x: (-x[1], x[0]))],
        "notDetermined": left,
        "acceptedUndetermined": [x for x in opened if x.get("acceptAs") in take],
        "limits": _LIMITS,
    })  # fmt: skip
    return answer


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


_SIGNS = {
    FREE: "OPEN",
    UNSEEN: "OPEN",
    TOLD: "ONLY REPORTED",
    RUNS: "RUNS ON",
    UNKNOWN: "NOT KNOWN",
    REFUSED: "refused",
}


def text(r: Obj) -> str:
    import shlex

    n = r["ways"]
    lines = [f"kube-noob posture unguarded: {r['verdict']}",
             f"  {r['workloads']} workloads that can be reached have {sum(n.values())} ways on: "
             + ", ".join(f"{count} {state}" for state, count in n.items() if count)]  # fmt: skip
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        if any(m["does"].startswith(_TAKES) and m["state"] in (FREE, UNSEEN, TOLD) for m in f["ways"]):
            lines.append("  It may take guards away, so what is refused here is refused only until it does.")
        for m in f["ways"][:_LONG]:
            lines.append(f"  {_SIGNS[m['state']]}: {m['does']}")
            lines += [f"    {x}" for x in m["said"][: _SHOWN + 2]]
            lines += [f"    and {more} more, in --format json"] if (more := len(m["said"]) - _SHOWN - 2) > 0 else []
        for sign in dict.fromkeys(_SIGNS[m["state"]] for m in f["ways"][_LONG:]):
            held = [m["does"] for m in f["ways"][_LONG:] if _SIGNS[m["state"]] == sign]
            lines.append(f"  {sign}, and written out in --format json: {'; '.join(held)}")
        if not f["accepted"]:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
    if r["refused"]:
        lines.append("what the guards stop:")
        lines += [f"  {x['ways']} ways: {x['what']}" for x in r["refused"]]
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if len(x.get("ways", [])) > _SHOWN or any(len(m["said"]) > 1 for m in x.get("ways", [])):
            lines.append("    all of it is in --format json")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
