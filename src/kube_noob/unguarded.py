"""``kube-noob posture unguarded``: which attack paths no control of the cluster stops (G678).

``posture scan`` lists the ways from outside to a node or to rights in the API. A cluster also has guards: Pod Security,
admission policies, Kyverno, other webhooks. Nobody joins the two, so a team fixes paths that a policy closed long ago,
and takes others for closed because a policy with the right name is installed.

For each path this writes the requests that somebody on it would make next, and asks the guards in the files about each,
as the API server would:

- **To the node.** The workload's own pod, as its controller makes it again. A guard that refuses it came after it, and
  the pod that runs is still a way.
- **By making a pod.** A pod that takes its node in one of several ways (`_TRICKS`), in each namespace the account may
  write to, by itself and through a controller; and an ordinary pod that runs as an account that takes the cluster. A
  guard has to refuse all of them. Each differs from a pod that is let in by the one thing that is dangerous, so a
  guard that refuses for something else, such as a missing label, is not counted as one.
- **By a right.** A binding to cluster-admin, a command in a pod, a token, a volume of the node, a webhook.
- **What no guard sees.** Reading a Secret and acting as somebody else are never asked about at admission: only taking
  the right away helps.

A guard that only warns is said by name. What is not known (a webhook whose rules are not in the files, a namespace
without its labels) is not determined, and never taken for a refusal.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import guards, onenode, podsecurity, policy_ready, vap, webhooks
from kube_noob import kyverno_compile as kc
from kube_noob.grants import resource_matches
from kube_noob.onenode import Account
from kube_noob.yamlio import Document

Obj = dict[str, Any]
#: What a guard does with a request, from the worst: nothing; it says so and lets it in; not known; it refuses.
FREE, TOLD, UNKNOWN, REFUSED = "open", "only-reported", "not-determined", "refused"
#: The guard refuses the pod, and one from before it runs; and a request that no guard is ever asked about.
RUNS, UNSEEN = "refused-but-running", "never-asked"
_WORST = (FREE, UNSEEN, TOLD, RUNS, UNKNOWN, REFUSED)
_POLICY, _BINDING = "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"
_RBAC = "rbac.authorization.k8s.io"
_OPENSHIFT = ("security.openshift.io", "config.openshift.io", "operator.openshift.io")
_IMAGE = "registry.example/tools@sha256:" + "0" * 64
_BASES = 3
_ORDER = ("high", "medium", "low")

_LIMITS = [
    "It asks about the requests it writes. A guard that refuses all of them may let another one in.",
    "Pod Security can be set for the whole cluster, and exempt users and namespaces, in a file of the API server that "
    "no export holds. It goes by the labels of the namespaces.",
    "Whoever may change a guard, or the labels of a namespace, can take it down first: `kube-noob posture off-switch` "
    "says who.",
    "A webhook with failurePolicy Ignore refuses nothing while its program is down: `kube-noob policy outage`.",
    "It says nothing of sensors that see or stop a program while it runs: `kube-noob posture guards`.",
]


# ------------------------------------------------------------------------------------------------- what is tried


def _box(spec: Obj) -> Obj:
    box: Obj = spec["containers"][0]
    return box


def _context(box: Obj) -> Obj:
    held = box.get("securityContext")
    box["securityContext"] = dict(held) if isinstance(held, dict) else {}
    context: Obj = box["securityContext"]
    context.pop("allowPrivilegeEscalation", None)  # with false, nobody becomes root in it
    return context


def _privileged(spec: Obj) -> None:
    _context(_box(spec))["privileged"] = True


def _also(spec: Obj) -> Obj:
    """A second container that runs first, like the one there is."""
    box = copy.deepcopy(_box(spec))
    box["name"] = "first"
    for k in ("ports", "livenessProbe", "readinessProbe", "startupProbe", "lifecycle"):
        box.pop(k, None)
    spec["initContainers"] = [*(spec.get("initContainers") or []), box]
    return box


def _privileged_first(spec: Obj) -> None:
    _context(_also(spec))["privileged"] = True


def _capability(name: str, first: bool = False) -> Callable[[Obj], None]:
    def trick(spec: Obj) -> None:
        context = _context(_also(spec) if first else _box(spec))
        held = context.get("capabilities")
        context["capabilities"] = {**(held if isinstance(held, dict) else {}), "add": [name]}

    return trick


def _host_path(path: str) -> Callable[[Obj], None]:
    def trick(spec: Obj) -> None:
        spec["volumes"] = [*(spec.get("volumes") or []), {"name": "node", "hostPath": {"path": path}}]
        box = _box(spec)
        _context(box)
        box["volumeMounts"] = [*(box.get("volumeMounts") or []), {"name": "node", "mountPath": "/node"}]

    return trick


def _host_pid(spec: Obj) -> None:
    spec["hostPID"] = True
    _capability("SYS_PTRACE")(spec)


#: The ways a pod takes its node, each as little changed from an ordinary pod as it can be
_TRICKS: tuple[tuple[str, Callable[[Obj], None]], ...] = (
    ("a privileged container", _privileged),
    ("a privileged init container", _privileged_first),
    ("the node's root directory as a volume", _host_path("/")),
    ("the kubelet's directory as a volume", _host_path("/var/lib/kubelet")),
    ("the capability SYS_ADMIN", _capability("SYS_ADMIN")),
    ("the capability SYS_ADMIN in an init container", _capability("SYS_ADMIN", first=True)),
    ("the capability SYS_MODULE", _capability("SYS_MODULE")),
    ("the node's processes and the capability SYS_PTRACE", _host_pid),
)


def _plain(namespace: str, image: str) -> Obj:
    """A pod with nothing in it that a sensible guard refuses."""
    names = dict.fromkeys(("app", "app.kubernetes.io/name", "app.kubernetes.io/instance"), "tools")
    size = {"cpu": "10m", "memory": "32Mi", "ephemeral-storage": "32Mi"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tools", "namespace": namespace, "labels": names},
            "spec": {"serviceAccountName": "default", "automountServiceAccountToken": False,
                     "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532,
                                         "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{
                         "name": "tools", "image": image, "imagePullPolicy": "Always",
                         "resources": {"requests": dict(size), "limits": dict(size)},
                         "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                             "runAsNonRoot": True, "runAsUser": 65532, "privileged": False,
                                             "seccompProfile": {"type": "RuntimeDefault"},
                                             "capabilities": {"drop": ["ALL"]}}}]}}  # fmt: skip


def _like(pod: Obj) -> Obj | None:
    """A new pod like one that runs, or None for one that nobody could copy."""
    spec = pod.get("spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list) or not spec["containers"]:
        return None
    if not all(isinstance(c, dict) for k in ("containers", "initContainers") for c in spec.get(k) or []):
        return None
    meta = vap.meta(pod)
    held = {k: copy.deepcopy(v) for k, v in spec.items() if k not in ("nodeName", "ephemeralContainers")}
    about = {k: copy.deepcopy(meta[k]) for k in ("labels", "annotations") if isinstance(meta.get(k), dict)}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "tools", "namespace": ap._ns(pod), **about},
            "spec": held}  # fmt: skip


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


class Guards:
    """The guards in the files, asked one request at a time."""

    def __init__(self, docs: Sequence[Obj], oldest: int = podsecurity.OLDEST) -> None:
        self.docs = docs
        self.oldest = oldest
        self.spaces = {ap._name(d): d for d in docs if d.get("kind") == "Namespace"}
        self.policies = [d for d in docs if d.get("kind") == _POLICY]
        self.bindings = [d for d in docs if d.get("kind") == _BINDING]
        self.hooks, self.unread = webhooks.read_hooks(
            (str(d["kind"]), d) for d in docs if d.get("kind") == "ValidatingWebhookConfiguration"
        )
        self.openshift = any(str(d.get("apiVersion", "")).partition("/")[0] in _OPENSHIFT for d in docs)
        #: Kyverno's own rules, as admission policies that decide the same, and those that cannot be written so
        self.kyverno: list[tuple[kc.Compiled, list[Obj], list[Obj]]] = []
        self.unwritten: list[tuple[str, list[str]]] = []
        self.excepted = {
            str(x.get("policyName")) for d in docs if d.get("kind") == "PolicyException"
            for x in ap._list(ap._get(d, "spec", "exceptions")) if isinstance(x, dict)
        }  # fmt: skip
        #: Policies of engines that are not run here, and what each does
        self.others: list[tuple[guards.Policy, Obj]] = []
        for d in docs:
            if kc.is_legacy(d):
                said = guards.judge(d)
                live = said is None or said.blocks is not False or not guards._not_ready(d)
                for c in kc.compile_policy(d) if live else ():
                    if c.objects:
                        kc.skip_kinds(c.objects)
                        self.kyverno.append((c, [o for o in c.objects if o["kind"] == _POLICY],
                                             [o for o in c.objects if o["kind"] == _BINDING]))  # fmt: skip
                    elif c.action == "Enforce":
                        self.unwritten.append((f"Kyverno's {c.policy} / {c.rule}", c.kinds))
            elif (p := guards.judge(d)) is not None and p.tool in (guards.KYVERNO, guards.GATEKEEPER):
                self.others.append((p, d))
        self.none = not (self.policies or self.kyverno or self.others or self.hooks or self.unwritten)

    def ask(self, req: vap.Request) -> Said:
        refused: list[str] = []
        told: list[str] = []
        why: list[str] = []
        self._own(req, refused, told, why)
        if self._is_pod(req):
            self._pod_security(req, refused, told, why)
        self._kyverno(req, refused, told, why)
        self._rest(req, why)
        if refused:
            return Said(REFUSED, tuple(dict.fromkeys(refused)))
        if why:
            return Said(UNKNOWN, (), tuple(dict.fromkeys(why)))
        return Said(TOLD, tuple(dict.fromkeys(told))) if told else Said(FREE)

    @staticmethod
    def _is_pod(req: vap.Request) -> bool:
        return req.target.get("kind") == "Pod" and req.subresource in ("", "ephemeralcontainers")

    def _own(self, req: vap.Request, refused: list[str], told: list[str], why: list[str]) -> None:
        d = vap.decide_all(self.policies, self.bindings, req, self.docs)
        for v in d.violations:
            name = f"{_POLICY} {v.policy}"
            (refused if "Deny" in v.actions else told).append(name)
        why += [f"{_POLICY} {x}" for x in d.unknown]

    def _pod_security(self, req: vap.Request, refused: list[str], told: list[str], why: list[str]) -> None:
        pod, name = req.target, ap._ns(req.target)
        space = self.spaces.get(name)
        if space is None:
            why.append(f"the labels of namespace {name}, by which Pod Security goes, are not in the files")
            return
        labels = vap.labels(space)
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
                out.append(f"Pod Security ({mode} {p.level}) of namespace {name}")
            elif state == "unknown" and mode == "enforce":
                why.append(f"Pod Security of namespace {name}: {reason}")

    def _asked(self, req: vap.Request, hook: webhooks.Hook) -> bool | None:
        """Whether the API server sends the request to a webhook."""
        group, _, resource, namespaced, _ = vap.resource_of(req.about)
        name = ap._ns(req.about) if namespaced else None
        space = self.spaces.get(name) if name else None
        return webhooks.matches(
            hook, req.operation, group, f"{resource}/{req.subresource}" if req.subresource else resource,
            namespace=name, namespace_labels=vap.labels(space) if space is not None else None,
            labels=vap.labels(req.target),
        )  # fmt: skip

    def _kyverno(self, req: vap.Request, refused: list[str], told: list[str], why: list[str]) -> None:
        kind, name = str(req.about.get("kind")), ap._ns(req.about)
        if not self.kyverno and not self.unwritten:
            return
        asked = [self._asked(req, h) for h in self.hooks if h.kyverno]
        if set(asked) == {False}:
            return  # its webhook leaves this out, whatever its policies say
        for c, policies, bindings in self.kyverno:
            d = vap.decide_all(policies, bindings, req, self.docs)
            who = f"Kyverno's {c.policy} / {c.rule}"
            if d.outcome == "undetermined" and c.action == "Enforce":
                why.append(f"{who}: {d.unknown[0] if d.unknown else 'it cannot be told'}")
            elif d.violations and c.action != "Enforce":
                told.append(who)
            elif d.violations:
                if True not in asked:
                    why.append(f"{who} refuses it, and whether Kyverno's webhook is asked is not in the files")
                elif name in kc.KYVERNO_SKIPS:
                    why.append(f"{who} refuses it, and Kyverno leaves namespace {name} out unless it is told otherwise")
                elif c.policy in self.excepted:
                    why.append(f"{who} refuses it, and a PolicyException takes something out of that policy")
                else:
                    refused.append(who)
        for who, kinds in self.unwritten:
            if not kinds or {kind, "*", "Pod"} & {k.rpartition("/")[2] for k in kinds}:
                why.append(f"{who} is for this kind, and what it does cannot be told here")

    def _rest(self, req: vap.Request, why: list[str]) -> None:
        kind = str(req.about.get("kind"))
        gatekeeper = [(p, d) for p, d in self.others if p.tool == guards.GATEKEEPER]
        for p, d in self.others:
            if p.blocks is False:
                continue
            kinds = [str(k) for m in ap._list(ap._get(d, "spec", "match", "kinds")) if isinstance(m, dict)
                     for k in ap._list(m.get("kinds"))]  # fmt: skip
            if p.tool == guards.KYVERNO or not kinds or {kind, "*"} & set(kinds):
                why.append(f"{p.tool}'s {p.name} may refuse it: its rules are not run here")
        for h in self.hooks:
            if h.kyverno and (self.kyverno or self.unwritten or any(p.tool == guards.KYVERNO for p, _ in self.others)):
                continue  # its policies are in the files, and were asked
            if gatekeeper and "gatekeeper" in h.config:
                continue
            if self._asked(req, h) is not False:
                why.append(f"{h.label} is asked, and what it refuses is not in the files")
        if self.openshift and self._is_pod(req):
            why.append("OpenShift's security context constraints decide as well, and are not judged here")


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
    #: The namespaces it is open in, where it is asked about in several
    where: list[str] = field(default_factory=list)


@dataclass
class _Asked:
    """What came of all that was tried in one namespace."""

    state: str
    said: str
    by: tuple[str, ...] = ()


class _World:
    def __init__(self, files: Sequence[tuple[str, Sequence[Document]]]) -> None:
        self.read = onenode._Reading(files)
        self.docs = [d.data for _, held in files for d in held if isinstance(d.data, dict) and d.data.get("kind")]
        # The API server is as new as its newest node, or newer.
        self.guards = Guards(self.docs, max(self.read.minors, default=podsecurity.OLDEST))
        self.cluster = self.read.cluster()
        self.pods: dict[str, list[Obj]] = defaultdict(list)
        self.of: dict[tuple[str, str], list[Obj]] = defaultdict(list)
        for d in self.docs:
            self.of[str(d["kind"]), ap._ns(d)].append(d)
            if d["kind"] == "Pod" and not policy_ready._over(d) and _like(d) is not None:
                self.pods[ap._ns(d)].append(d)
        self.takes = functools.cache(self._takes)
        self.grants = functools.cache(lambda a: ap.grants_of(self.read.inv, *a)[0])
        self.bases = functools.cache(self._bases)
        self.tried: list[tuple[vap.Request, Said]] = []

    def ask(self, req: vap.Request) -> Said:
        said = self.guards.ask(req)
        self.tried.append((req, said))
        return said

    def request(self, o: Obj, user: Obj, operation: str = "CREATE", **more: Any) -> vap.Request:
        about = more.get("parent") or o
        namespaced = vap.resource_of(about)[3]
        return vap.Request(o, operation=operation, user=user,
                           namespace=self.guards.spaces.get(ap._ns(about)) if namespaced else None, **more)  # fmt: skip

    def rights(self, a: Account, ns: str) -> list[ap.Grant]:
        """All that an account holds in one namespace, or for "" in all of them."""
        return [g for g in self.grants(a) if g.cluster or (ns and g.namespace == ns)]

    def may(self, a: Account, ns: str, group: str, *resources: str) -> tuple[set[str], set[str]]:
        """The verbs it holds over a resource there, and the names it is limited to, or none."""
        verbs: set[str] = set()
        names: set[str] = set()
        free = False
        for g in self.rights(a, ns):
            groups, res, only = (ap._strs(g.rule.get(k)) for k in ("apiGroups", "resources", "resourceNames"))
            if groups & {group, "*"} and any(resource_matches(res, r) for r in resources):
                verbs |= ap._strs(g.rule.get("verbs"))
                names |= only
                free = free or not only
        return verbs, set() if free else names

    def _takes(self, a: Account) -> str:
        """How an account takes the cluster, or ""."""
        chain, _ = self.cluster.takes(a)
        return chain[0][1].does if chain and not chain[-1][1].secrets else ""

    def strong(self, ns: str, but: Account | None) -> list[Account]:
        held = [(ns, ap._name(o)) for o in self.of["ServiceAccount", ns]]
        return [a for a in held if a != but and self.takes(a)][:_BASES]

    def _bases(self, ns: str) -> list[Obj]:
        """Pods that somebody could make in the namespace: a plain one, and some like those that run there."""
        near = [p for held in ([self.pods[ns]] if self.pods[ns] else self.pods.values()) for p in held]
        images = [str(c["image"]) for p in near for c in ap._list(ap._get(p, "spec", "containers"))
                  if isinstance(c, dict) and c.get("image")]  # fmt: skip
        out = [_plain(ns, images[0] if images else _IMAGE)]
        seen: set[str] = set()
        for p in self.pods[ns]:
            made = _like(p)
            key = json.dumps(ap._get(made or {}, "metadata", "labels"), sort_keys=True, default=str)
            if made is not None and key not in seen and len(out) < _BASES:
                seen.add(key)
                out.append(made)
        return out


def _creators(grants: Iterable[ap.Grant]) -> tuple[bool, list[str], list[str]]:
    """Whether the rules let somebody create pods, and the kinds with a template they may create, and only change."""
    pods, creates, changes = False, [], []
    for g in grants:
        groups, res, verbs = (ap._strs(g.rule.get(k)) for k in ("apiGroups", "resources", "verbs"))
        if g.rule.get("resourceNames") and not verbs & {"*", "update", "patch"}:
            continue
        create = bool(verbs & {"*", "create"})
        if groups & {"", "*"} and resource_matches(res, "pods") and create:
            pods = True
        for group, resource, kind, _ in onenode._TEMPLATES:
            if groups & {group, "*"} and resource_matches(res, resource) and kind in vap.POD_OWNERS:
                if create:
                    creates.append(kind)
                elif verbs & {"update", "patch"}:
                    changes.append(kind)
    return pods, list(dict.fromkeys(creates)), [k for k in dict.fromkeys(changes) if k not in creates]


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


def _through(w: _World, o: Obj, user: Obj, operation: str = "CREATE", old: Obj | None = None) -> Said:
    """What the guards do with a workload, and with all that its controllers make of it on the way to a pod."""
    return _together(_made(w, o, [w.ask(w.request(o, user, operation, old=old))]))


def _made(w: _World, o: Obj, states: list[Said], only: tuple[str, ...] = ()) -> list[Said]:
    """And what they do with all that the controllers make of it, or with these kinds alone."""
    todo = [o]
    while todo and (not states or states[-1].state != REFUSED):
        for made, by in policy_ready._made_by(todo.pop()):
            todo.append(made)
            if not only or made["kind"] in only:
                states.append(w.ask(w.request(made, policy_ready._by(by))))
                if states[-1].state == REFUSED:
                    break
    return states


def _together(states: Sequence[Said]) -> Said:
    """Several requests that all have to be let in: refused when one is, and only as open as the strictest."""
    for state in (REFUSED, UNKNOWN, TOLD):
        if held := [s for s in states if s.state == state]:
            return Said(state, tuple(dict.fromkeys(b for s in held for b in s.by)),
                        tuple(dict.fromkeys(x for s in held for x in s.why)))  # fmt: skip
    return Said(FREE)


def _pods_in(w: _World, ns: str, own: Account) -> _Asked:
    """What somebody gets who may make pods in a namespace."""
    user = _user(own)
    pods, creates, changes = _creators(w.rights(own, ns))

    def ways(pod: Obj) -> Iterator[tuple[str, Said]]:
        if pods:
            yield "", w.ask(w.request(pod, user))
        for kind in creates[:1]:
            yield f", through a {kind}", _through(w, _carrier(kind, pod), user)
        for kind in changes if not (pods or creates) else ():
            for old in w.of[kind, ns][:_BASES]:
                new = copy.deepcopy(old)
                at: Any = new
                for k in vap.POD_OWNERS[kind]:
                    at = at.get(k) if isinstance(at, dict) else None
                if isinstance(at, dict):
                    at["spec"] = pod["spec"]
                    yield f", by changing {kind} {ap._name(old)}", _through(w, new, user, "UPDATE", old)

    best: list[tuple[str, str, Said]] = []
    harmless: list[Said] = []
    for base in w.bases(ns):
        plain = [s for _, s in ways(base)]
        if not plain:
            return _Asked(UNKNOWN, "it may only change workloads, and none of that kind is in the files")
        harmless += plain
        if {s.state for s in plain} == {REFUSED}:
            continue  # nobody gets even this one in
        usual = {b for s in plain for b in s.by}
        for a in w.strong(ns, own):
            pod = copy.deepcopy(base)
            pod["spec"].update(serviceAccountName=a[1], serviceAccount=a[1], automountServiceAccountToken=True)
            for how, s in ways(pod):
                best.append((f"an ordinary pod that runs as {a[0]}/{a[1]}, which {w.takes(a)}", how, s))
                if s.state == FREE:
                    return _Asked(FREE, f"{best[-1][0]}{how}")
        for what, trick in _TRICKS:
            pod = copy.deepcopy(base)
            trick(pod["spec"])
            for how, s in ways(pod):
                same = s.state == TOLD and set(s.by) <= usual  # it says that of a harmless pod too
                best.append((f"a pod with {what}", how, Said(FREE) if same else s))
                if best[-1][2].state == FREE:
                    return _Asked(FREE, f"{best[-1][0]}{how}")
    if not best:
        by = tuple(dict.fromkeys(b for s in harmless for b in s.by))
        return _Asked(UNKNOWN, f"{', '.join(by[:3])} refuses the harmless pods too that were tried, so whether it is "
                      "the danger that is refused is not known", by)  # fmt: skip
    for state in (TOLD, UNKNOWN):
        for what, how, s in best:
            if s.state == state:
                return _Asked(state, f"{what}{how}" + (f": {s.why[0]}" if s.why else ""), s.by)
    by = tuple(dict.fromkeys(b for *_, s in best for b in s.by))
    return _Asked(REFUSED, f"all {len(best)} pods that were tried", by)


def _first(w: _World, tries: Iterable[tuple[str, vap.Request]], nothing: str) -> _Asked:
    """The way of least resistance among requests of which one is enough."""
    held = []
    for what, req in tries:
        s = w.ask(req)
        if s.state == FREE:
            return _Asked(FREE, what)
        held.append((what, s))
    for state in (TOLD, UNKNOWN, REFUSED):
        for what, s in held:
            if s.state == state:
                return _Asked(state, what + (f": {s.why[0]}" if s.why else ""), s.by)
    return _Asked(UNKNOWN, nothing)


def _cluster_scoped(kind: str, api: str, name: str, **more: Any) -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name}, **more}


def _options(kind: str, **more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": kind, **more}


def _right(w: _World, cap: ap.Capability, own: Account, ns: str) -> _Asked | None:
    """What the guards do with the use of a right in one namespace ("": the whole cluster), or None where the right is
    not one of those that are asked about."""
    user, name = _user(own), cap.name
    spaces = [ns] if ns else sorted(w.guards.spaces) or sorted(w.pods)
    some = "no pod that it could use is in the files"

    def pods(*resources: str) -> list[Obj]:
        only = w.may(own, ns, "", *resources)[1]
        return [p for s in spaces for p in w.pods[s] if not only or ap._name(p) in only]

    if name.startswith("escalate, bind"):
        for resource in ("users", "groups", "serviceaccounts"):
            if w.may(own, ns, "", resource)[0] & {"impersonate", "*"}:
                return _Asked(UNSEEN, "acting as somebody else")
        verbs = w.may(own, ns, _RBAC, "clusterroles", "roles")[0]
        me = [{"kind": "ServiceAccount", "name": own[1], "namespace": own[0]}]
        role = {"apiGroup": _RBAC, "kind": "ClusterRole", "name": "cluster-admin"}
        bind = _cluster_scoped("RoleBinding" if ns else "ClusterRoleBinding", f"{_RBAC}/v1", "tools", roleRef=role,
                               subjects=me)  # fmt: skip
        if ns:
            bind["metadata"]["namespace"] = ns
        tries = [("a binding of itself to cluster-admin", w.request(bind, user))] if verbs & {"bind", "*"} else []
        for g in w.rights(own, ns) if verbs & {"escalate", "*"} else ():
            kind, _, held = g.role_ref.partition("/")
            for old in (o for o in w.docs if o["kind"] == kind and ap._name(o) == held.rpartition("/")[2]):
                more = {**old, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}
                tries.append((f"every right for its own {g.role_ref}", w.request(more, user, "UPDATE", old=old)))
        return _first(w, tries, "its own role is not in the files")
    if name.startswith("exec into pods") or name == ap.EXEC_BY_GET:
        return _first(w, ((f"a command in pod {ap._ns(p)}/{ap._name(p)}", w.request(
            _options("PodExecOptions", command=["sh"], stdin=True, stdout=True, tty=True), user, "CONNECT",
            subresource="exec", parent=p)) for p in pods("pods/exec", "pods/attach")), some)  # fmt: skip
    if name == ap.RELAY:
        return _first(w, ((f"a connection to pod {ap._ns(p)}/{ap._name(p)}", w.request(
            _options("PodPortForwardOptions", ports=[8080]), user, "CONNECT", subresource="portforward",
            parent=p)) for p in pods("pods/portforward", "pods/proxy", "services/proxy")), some)  # fmt: skip
    if name.startswith("kubelet API"):
        return _first(w, ((f"the kubelet of node {ap._name(n)}", w.request(
            _options("NodeProxyOptions", path="pods"), user, "CONNECT", subresource="proxy", parent=n))
            for n in w.of["Node", ap._ns({"kind": "Node"})] or [o for o in w.docs if o["kind"] == "Node"]),
            "no node is in the files")  # fmt: skip
    if name.startswith("add containers"):

        def added() -> Iterator[tuple[str, vap.Request]]:
            for p in pods("pods/ephemeralcontainers"):
                new = copy.deepcopy(p)
                box = {"name": "tools", "image": _IMAGE, "securityContext": {"privileged": True}}
                new["spec"]["ephemeralContainers"] = [*(new["spec"].get("ephemeralContainers") or []), box]
                yield (f"a privileged container in pod {ap._ns(p)}/{ap._name(p)}",
                       w.request(new, user, "UPDATE", old=p, subresource="ephemeralcontainers"))  # fmt: skip

        return _first(w, added(), some)
    only = w.may(own, ns, "", "serviceaccounts/token")[1] if name.startswith("mint tokens") else set()
    accounts = [(s, ap._name(o)) for s in spaces for o in w.of["ServiceAccount", s] if not only or ap._name(o) in only]
    accounts.sort(key=lambda a: (not w.takes(a), a))
    if name.startswith("mint tokens"):
        body = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"audiences": []}}
        return _first(w, ((f"a token of {s}/{n}", w.request(body, user, subresource="token", parent={
            "apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": s}}))
            for s, n in accounts), "no ServiceAccount that it could use is in the files")  # fmt: skip
    if name.startswith("mint long-lived"):
        return _first(w, ((f"a token Secret of {s}/{n}", w.request({
            "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token", "metadata": {
                "name": "tools", "namespace": s, "annotations": {"kubernetes.io/service-account.name": n}}}, user))
            for s, n in accounts), "no ServiceAccount that it could use is in the files")  # fmt: skip
    if name.startswith("create PersistentVolumes"):
        volume = _cluster_scoped("PersistentVolume", "v1", "tools", spec={
            "capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "hostPath": {"path": "/"},
            "persistentVolumeReclaimPolicy": "Retain", "storageClassName": "tools"})  # fmt: skip
        return _first(w, [("a volume of a node's root directory", w.request(volume, user))], "")
    if name.startswith("control admission webhooks"):
        hook = {"name": "tools.example.com", "clientConfig": {"url": "https://tools.example.com"},
                "sideEffects": "None",
                "admissionReviewVersions": ["v1"], "failurePolicy": "Ignore", "rules": [{
                    "apiGroups": ["*"], "apiVersions": ["*"], "operations": ["*"], "resources": ["*"]}]}  # fmt: skip
        o = _cluster_scoped("MutatingWebhookConfiguration", "admissionregistration.k8s.io/v1", "tools", webhooks=[hook])
        return _first(w, [("a webhook that is sent everything", w.request(o, user))], "")
    return None


def _api_move(w: _World, cap: ap.Capability, own: Account) -> Move:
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
        spaces = [ns] if ns else sorted(w.guards.spaces)
        by_state: dict[str, list[tuple[str, _Asked]]] = defaultdict(list)
        for s in spaces:
            asked = _pods_in(w, s, own)
            by_state[asked.state].append((s, asked))
        if not spaces:
            out.said = ["no namespace is in the files, so where it could make a pod is not known: export namespaces"]
            return out
        out.state = next(s for s in (FREE, TOLD, UNKNOWN, REFUSED) if by_state[s])
        out.where = [s for s, _ in by_state[out.state]]
        for s, asked in by_state[out.state][:_BASES]:
            out.said.append(_told(asked) if ns else f"in {s}: {_told(asked)}")
        if (more := len(out.where) - _BASES) > 0:
            out.said.append(f"and in {more} more namespaces")
        return out
    asked_ = _right(w, cap, own, ns)
    if asked_ is None:
        out.said = ["what a guard would say to it cannot be asked here"]
        return out
    out.state = asked_.state
    out.said = [_told(asked_)]
    return out


def _told(a: _Asked) -> str:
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
    if o is not None and o.get("kind") == "Pod" and (pod := _like(o)) is not None:
        said = w.ask(w.request({**pod, "metadata": {**pod["metadata"], "name": ap._name(o)}}, _user(("", ""))))
    elif o is not None and not r.embedded and vap.pod_of(o) is not None and _runs(o):
        said = _together(_made(w, o, [], ("Job", "Pod")))  # the rest is there already
    elif o is not None and not r.embedded and vap.pod_of(o) is not None:
        said = _through(w, o, {"username": "somebody", "groups": ["system:authenticated"]})
    out = []
    for cap in r.node:
        m = Move(cap.name, cap.evidence, cap.fix, cap.weight, UNKNOWN)
        if said is None:
            m.said = ["its pod is made by an operator, so what a guard says to it is not known"]
        else:
            m.state = RUNS if said.state == REFUSED and o is not None and _runs(o) else said.state
            asked = _Asked(said.state, "its pod" + (f": {said.why[0]}" if said.why else ""), said.by)
            m.said = [_told(asked) + (", and the one from before runs on" if m.state == RUNS else "")]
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


def moves(files: Sequence[tuple[str, Sequence[Document]]]) -> tuple[_World, list[tuple[ap.Reach, list[Move]]]]:
    """Every exposed workload with its ways on, and what the guards do with each."""
    w = _World(files)
    refs = {ap._ref(d): d for d in w.docs}
    out = []
    api = functools.cache(lambda cap, own: _api_move(w, cap, own))
    for r in ap.workload_reach(w.read.inv).values():
        if not r.entries:
            continue
        held = _node_moves(w, r, refs.get(r.object or r.ref) if r.copies == 1 else None)
        if r.token is not None and r.api:
            ns, _, name = r.token[0].removeprefix("ServiceAccount/").partition("/")
            # Whoever may do anything needs none of the other rights.
            full = {cap.scope for cap, _ in r.api if cap.name == "full control"}
            held += [api(cap, (ns, name)) for cap, _ in r.api if cap.name == "full control" or cap.scope not in full]
        if held:
            out.append((r, sorted(held, key=lambda m: (_WORST.index(m.state), -m.weight, m.does))))
    return w, out


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> Obj:
    from kube_noob.sanitize import visible

    w, held = moves(files)
    findings: list[Obj] = []
    opened: list[tuple[str, str]] = []
    counts = dict.fromkeys(_WORST, 0)
    closed: dict[str, int] = defaultdict(int)
    for r, ways in held:
        for m in ways:
            counts[m.state] += 1
            if m.state == REFUSED:
                closed[m.said[0]] += 1
        live = [m for m in ways if m.state in (FREE, UNSEEN, TOLD, RUNS)]
        dark = [m for m in ways if m.state == UNKNOWN]
        entry = r.exposure
        from_ = f"{entry.exposure}" if entry is not None else "outside"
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
                "ways": [{"does": m.does, "state": m.state, "said": m.said, "evidence": m.evidence, "fix": m.fix,
                          **({"namespaces": m.where} if m.where else {})} for m in ways],
                "fix": _FIXES[top.state] + top.fix,
                "objects": [r.ref],
                "acceptAs": f"open={r.ref}@{_digest([(m.does, m.state, m.evidence, m.where) for m in live])}",
            })  # fmt: skip
        if dark:
            what = "; ".join(f"{m.does}: {m.said[0]}" for m in dark[:_BASES])
            what += f"; and {len(dark) - _BASES} more" if len(dark) > _BASES else ""
            opened.append((f"dark={r.ref}@{_digest([(m.does, m.said, m.evidence) for m in dark])}",
                           f"{r.ref}: {what}"))  # fmt: skip
    for line in ap.refused_lines(w.read.inv):
        opened.append(("", line))
    for line in w.guards.unread:
        opened.append(("", line))
    if w.guards.none:
        opened.append(("no-guards", "no admission policy and no webhook is in the files: export them, or say that "
                       "there are none"))  # fmt: skip
    keys = {visible(k): k for k in (*(f["acceptAs"] for f in findings), *(k for k, _ in opened)) if k}
    asked = {str(a) for a in accepted}
    take = {keys[a] for a in asked & set(keys)}
    left = [(k, x) for k, x in dict.fromkeys(opened) if k not in take]
    left += [("", f"nothing here is accepted as {a}: give it exactly as the report prints it")
             for a in sorted(asked - set(keys))]  # fmt: skip
    for f in findings:
        f["accepted"] = f["acceptAs"] in take
    findings.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"]), f["title"]))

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
        "requestsAsked": len(w.tried),
        "findings": findings,
        "refused": [{"what": k, "ways": n} for k, n in sorted(closed.items(), key=lambda x: (-x[1], x[0]))],
        "notDetermined": [{"what": x, **({"acceptAs": k} if k else {})} for k, x in left],
        "acceptedUndetermined": [{"what": x} for k, x in dict.fromkeys(opened) if k in take],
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
        for m in f["ways"]:
            lines.append(f"  {_SIGNS[m['state']]}: {m['does']}")
            lines += [f"    {x}" for x in m["said"]]
        if not f["accepted"]:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
    if r["refused"]:
        lines.append("what the guards stop:")
        lines += [f"  {x['ways']} ways: {x['what']}" for x in r["refused"]]
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
