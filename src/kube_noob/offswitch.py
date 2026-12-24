"""``kube-noob posture off-switch``: who can switch your security tools off (G623).

Whoever gets into a cluster turns the cameras off first. That takes one request: delete the sensor's DaemonSet, empty
the ConfigMap that holds its rules, delete the policy, delete the webhook the policies are asked through, or take the
label off a namespace that Pod Security reads. Each is an ordinary right, and a deployer, an operator or a whole group
of developers often has it without anybody having meant to give it.

This finds the tools in the exported objects, lists what each one's switches are, and asks of every account, user and
group in the RBAC whether it holds one, itself or through an account it can become. The tool's own accounts and the
control plane are left out, because they have to. People who administer the cluster are named and not counted.

The accounts, their rights and what they can become are read as `posture one-node` reads them (`kube_noob.onenode`), and
the tools as `posture guards` finds them (`kube_noob.guards`).
"""

from __future__ import annotations

import re
import shlex
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import guards, limits
from kube_noob.grants import resource_matches
from kube_noob.onenode import (
    _QUESTIONS,
    GROUP,
    USER,
    Account,
    Way,
    _Cluster,
    _label,
    _Reading,
    _Rights,
    _runs_as,
    _said,
    _some,
)
from kube_noob.yamlio import Document

Obj = dict[str, Any]
POD_SECURITY = "Pod Security"
_WRITE = ("update", "patch")
_CHANGE = (*_WRITE, "delete", "deletecollection")
_ENFORCE = "pod-security.kubernetes.io/enforce"
_HOOK_GROUP = "admissionregistration.k8s.io"
_KEPT = {"kube-root-ca.crt", "openshift-service-ca.crt"}  # the cluster writes these back itself
#: The API server refuses to delete them.
_IMMORTAL = {"default", "kube-system", "kube-public"}
#: (API group, kind) -> the tool it belongs to and its resource. A Gatekeeper constraint's resource is its kind.
_POLICIES: dict[tuple[str, str], tuple[str, str]] = {
    ("cilium.io", "TracingPolicy"): (guards.TETRAGON, "tracingpolicies"),
    ("cilium.io", "TracingPolicyNamespaced"): (guards.TETRAGON, "tracingpoliciesnamespaced"),
    ("security.kubearmor.com", "KubeArmorPolicy"): (guards.KUBEARMOR, "kubearmorpolicies"),
    ("security.kubearmor.com", "KubeArmorClusterPolicy"): (guards.KUBEARMOR, "kubearmorclusterpolicies"),
    ("neuvector.com", "NvSecurityRule"): (guards.NEUVECTOR, "nvsecurityrules"),
    ("neuvector.com", "NvClusterSecurityRule"): (guards.NEUVECTOR, "nvclustersecurityrules"),
    ("neuvector.com", "NvAdmissionControlSecurityRule"): (guards.NEUVECTOR, "nvadmissioncontrolsecurityrules"),
    ("kyverno.io", "ClusterPolicy"): (guards.KYVERNO, "clusterpolicies"),
    ("kyverno.io", "Policy"): (guards.KYVERNO, "policies"),
    ("policies.kyverno.io", "ValidatingPolicy"): (guards.KYVERNO, "validatingpolicies"),
    ("policies.kyverno.io", "NamespacedValidatingPolicy"): (guards.KYVERNO, "namespacedvalidatingpolicies"),
    ("policies.kyverno.io", "ImageValidatingPolicy"): (guards.KYVERNO, "imagevalidatingpolicies"),
    ("policies.kyverno.io", "NamespacedImageValidatingPolicy"): (guards.KYVERNO, "namespacedimagevalidatingpolicies"),
    ("templates.gatekeeper.sh", "ConstraintTemplate"): (guards.GATEKEEPER, "constrainttemplates"),
    (_HOOK_GROUP, "ValidatingAdmissionPolicy"): (guards.VAP, "validatingadmissionpolicies"),
    (_HOOK_GROUP, "ValidatingAdmissionPolicyBinding"): (guards.VAP, "validatingadmissionpolicybindings"),
    ("platform.stackrox.io", "SecuredCluster"): (guards.RHACS, "securedclusters"),
    ("config.stackrox.io", "SecurityPolicy"): (guards.RHACS, "securitypolicies"),
}
_HOOKS = {
    "ValidatingWebhookConfiguration": "validatingwebhookconfigurations",
    "MutatingWebhookConfiguration": "mutatingwebhookconfigurations",
}
#: The tools that are asked through a webhook, and how their configurations are called.
_ASKED = {
    guards.KYVERNO: "kyverno",
    guards.GATEKEEPER: "gatekeeper",
    guards.NEUVECTOR: "neuvector",
    guards.RHACS: "stackrox",
}
#: What the image of a tool's own parts is called, for the accounts beside the engine: its other controllers.
_PARTS = {
    guards.FALCO: "falco",
    guards.TETRAGON: "tetragon",
    guards.KUBEARMOR: "kubearmor",
    guards.NEUVECTOR: "neuvector",
    guards.RHACS: "stackrox|rhacs|advanced-cluster-security",
    guards.KYVERNO: "kyverno",
    guards.GATEKEEPER: "gatekeeper",
}
#: Users and groups that are the control plane itself.
_SYSTEM = frozenset(
    {
        "system:masters",
        "system:admin",
        "system:apiserver",
        "system:kube-controller-manager",
        "system:kube-scheduler",
        "system:kube-proxy",
    }
)

_LIMITS = [
    "It reads rights, and not whether anybody used them: `posture contain --audit-log` reads that.",
    "A tool stops in more ways than these: an exception to a policy, a setting in its own console, a NetworkPolicy or "
    "a role that cuts it off, an operator that installs it. Those are not followed.",
    "It finds a sensor by its DaemonSet and an engine by its Deployment, by the image's name. One it does not name "
    "above was not found, and nothing is said of it.",
    "Whoever controls a node can stop the sensor on that node: `posture one-node` says what a node gives.",
]


@dataclass(frozen=True)
class Switch:
    """One object that a tool stops with."""

    tool: str
    what: str  # "DaemonSet falco/falco"
    namespace: str  # "" for an object of the whole cluster; a Namespace is asked for in itself
    group: str
    resource: str
    name: str
    verbs: tuple[str, ...] = _CHANGE


@dataclass
class _Kind:
    """The switches of one tool that one right covers, by name and by namespace."""

    first: Switch
    named: dict[str, Switch] = field(default_factory=dict)
    inside: dict[str, dict[str, Switch]] = field(default_factory=lambda: defaultdict(dict))


class _Tools:
    def __init__(self) -> None:
        self.switches: list[Switch] = []
        self.engines: dict[str, set[str]] = defaultdict(set)  # tool -> the namespaces it runs in
        #: (tool, account): the accounts a tool runs as, which hold its switches because they have to
        self.own: set[tuple[str, Account]] = set()
        self.open: list[tuple[str, str]] = []

    def names(self) -> list[str]:
        return sorted({s.tool for s in self.switches})

    def add(self, *args: Any) -> None:
        self.switches.append(Switch(*args))

    def by_right(self) -> dict[tuple[str, str, str, tuple[str, ...]], _Kind]:
        """(tool, API group, resource, verbs) -> its switches: a right is looked up, and not every switch asked."""
        out: dict[tuple[str, str, str, tuple[str, ...]], _Kind] = {}
        for s in self.switches:
            kind = out.setdefault((s.tool, s.group, s.resource, s.verbs), _Kind(s))
            kind.named.setdefault(s.name, s)
            if s.namespace:
                kind.inside[s.namespace].setdefault(s.name, s)
        return out


def _group(o: Obj) -> str:
    api = str(o.get("apiVersion") or "")
    return api.split("/", maxsplit=1)[0] if "/" in api else ""


def _shared(ns: str) -> bool:
    """A namespace that holds more than one tool's workloads, so being in it makes nothing part of the tool."""
    return ns in ("kube-system", "default") or ns.startswith("openshift-")


def _runs(o: Obj) -> tuple[str, str] | None:
    """(tool, resource) for the workload a tool runs as."""
    if o.get("kind") == "DaemonSet" and _group(o) == "apps" and (tool := guards._sensor(o)):
        return tool, "daemonsets"
    if o.get("kind") == "Deployment" and _group(o) == "apps":
        images = guards._images([o])
        for tool, image in ((guards.KYVERNO, guards._KYVERNO_IMAGE), (guards.GATEKEEPER, guards._GATEKEEPER_IMAGE)):
            if [i for i in images if image.search(i)]:
                return tool, "deployments"
    return None


def _reads(pod: Any, maps: set[str]) -> Iterator[tuple[str, str]]:
    """(resource, name) of each ConfigMap and Secret a pod gets its settings from. ``maps`` is the ConfigMaps beside it:
    a tool that reads one through the API has its name in a variable or an argument."""
    for v in ap._list(ap._get(pod, "volumes")):
        yield "configmaps", str(ap._get(v, "configMap", "name") or "")
        yield "secrets", str(ap._get(v, "secret", "secretName") or "")
        for source in ap._list(ap._get(v, "projected", "sources")):
            yield "configmaps", str(ap._get(source, "configMap", "name") or "")
            yield "secrets", str(ap._get(source, "secret", "name") or "")
    for c in [*ap._list(ap._get(pod, "containers")), *ap._list(ap._get(pod, "initContainers"))]:
        for source in ap._list(ap._get(c, "envFrom")):
            yield "configmaps", str(ap._get(source, "configMapRef", "name") or "")
            yield "secrets", str(ap._get(source, "secretRef", "name") or "")
        for e in ap._list(ap._get(c, "env")):
            yield "configmaps", str(ap._get(e, "valueFrom", "configMapKeyRef", "name") or "")
            yield "secrets", str(ap._get(e, "valueFrom", "secretKeyRef", "name") or "")
            if (value := ap._get(e, "value")) in maps:
                yield "configmaps", str(value)
        for word in ap._list(ap._get(c, "args")):
            if (value := str(word).rpartition("=")[2]) in maps:
                yield "configmaps", value


def _service(hook: Any) -> tuple[str, str]:
    """(namespace, name) of the Service a webhook asks, also when it is written as an address."""
    service = ap._get(hook, "clientConfig", "service")
    if isinstance(service, dict):
        return str(service.get("namespace") or ""), str(service.get("name") or "")
    found = re.match(
        r"https://([a-z0-9-]{1,63})\.([a-z0-9-]{1,63})\.svc[.:/]", f"{ap._get(hook, 'clientConfig', 'url')}/"
    )
    return (found[2], found[1]) if found else ("", "")


def _engine(out: _Tools, o: Obj, tool: str, resource: str, maps: set[str]) -> None:
    ns, name = ap._ns(o), ap._name(o)
    what, pod = f"{o['kind']} {ns}/{name}", ap._get(o, "spec", "template", "spec") or {}
    out.engines[tool].add(ns)
    out.own.add((tool, (ns, _runs_as(pod))))
    out.add(tool, what, ns, "apps", resource, name)
    if resource == "deployments":
        out.add(tool, what, ns, "apps", "deployments/scale", name, _WRITE)
    for held, called in sorted({x for x in _reads(pod, maps) if x[1] and x[1] not in _KEPT}):
        kind = "ConfigMap" if held == "configmaps" else "Secret"
        out.add(tool, f"{kind} {ns}/{called}", ns, "", held, called)


def _policy(out: _Tools, o: Obj) -> str:
    """Adds a policy's switches, and says whose it is."""
    group, kind, name = _group(o), str(o.get("kind")), ap._name(o)
    if group == "constraints.gatekeeper.sh":
        tool, resource = guards.GATEKEEPER, kind.lower()
        out.add(tool, f"ConstraintTemplate {resource}", "", "templates.gatekeeper.sh", "constrainttemplates", resource)
    elif held := _POLICIES.get((group, kind)):
        tool, resource = held
    else:
        return ""
    space = str(ap._get(o, "metadata", "namespace") or "")
    out.add(tool, f"{kind} {f'{space}/' if space else ''}{name}", space, group, resource, name)
    if group != _HOOK_GROUP:  # its definition goes, and every object of it with it
        crd, gone = f"{resource}.{group}", ("delete", "deletecollection")
        out.add(
            tool, f"CustomResourceDefinition {crd}", "", "apiextensions.k8s.io", "customresourcedefinitions", crd, gone
        )
    return tool


def find_tools(objects: Iterable[Obj]) -> _Tools:
    out = _Tools()
    objects = list(objects)
    maps: dict[str, set[str]] = defaultdict(set)
    for o in objects:
        if o.get("kind") == "ConfigMap":
            maps[ap._ns(o)].add(ap._name(o))
    policies: set[str] = set()
    for o in objects:
        if runs := _runs(o):
            _engine(out, o, *runs, maps[ap._ns(o)])
        elif tool := _policy(out, o):
            policies.add(tool)
        elif o.get("kind") == "Namespace" and ap._labels(o).get(_ENFORCE) in ("baseline", "restricted"):
            name = ap._name(o)
            out.add(POD_SECURITY, f"the label on Namespace {name}", name, "", "namespaces", name, _WRITE)
    asked = _webhooks(out, [o for o in objects if o.get("kind") in _HOOKS])
    for tool, spaces in sorted(out.engines.items()):
        parts = re.compile(_PARTS[tool])
        for o in objects:  # its other controllers, beside it
            pod = ap._get(o, "spec", "template", "spec")
            if pod and ap._ns(o) in spaces and [i for i in guards._images([o]) if parts.search(i)]:
                out.own.add((tool, (ap._ns(o), _runs_as(pod))))
        for ns in sorted(spaces - _IMMORTAL):
            for group, resource in (("", "namespaces"), ("project.openshift.io", "projects")):
                out.add(tool, f"Namespace {ns}", ns, group, resource, ns, ("delete",))
    for tool in (guards.KYVERNO, guards.GATEKEEPER, guards.KUBEARMOR):
        if tool in out.engines and tool not in policies:
            out.open.append((f"policies:{tool}", f"{tool} runs and the files hold no policy of it: export those too"))
        if tool in policies and tool not in out.engines:
            text = f"{tool} has policies, and what it runs as was not found in the files: export its workloads too"
            out.open.append((f"engine:{tool}", text))
        if tool in out.engines and tool in _ASKED and tool not in asked:
            text = f"the webhook {tool} is asked through is not in the files: export the webhook configurations"
            out.open.append((f"webhook:{tool}", text))
    if not [o for o in objects if o.get("kind") == "Namespace"]:
        text = "no Namespace is in the files, so what Pod Security enforces is not known: export them"
        out.open.append(("no-Namespace", text))
    return out


def _webhooks(out: _Tools, hooks: list[Obj]) -> set[str]:
    """Gives each webhook configuration to the tool it asks, and says which tools have one."""
    found = set()
    for o in hooks:
        name, resource = ap._name(o), _HOOKS[str(o["kind"])]
        services = {x for h in ap._list(o.get("webhooks")) if (x := _service(h))[0]}
        beside = [t for t in _ASKED if out.engines.get(t, set()) & {ns for ns, _ in services}]
        called = [t for t in beside if name.startswith(_ASKED[t])]
        for tool in called or [t for t in beside if not [ns for ns, _ in services if _shared(ns)]]:
            found.add(tool)
            out.add(tool, f"{o['kind']} {name}", "", _HOOK_GROUP, resource, name)
            for ns, service in sorted(services):
                out.add(tool, f"Service {ns}/{service}", ns, "", "services", service)
    return found


@dataclass
class _Hold:
    """How one tool is switched off: the rights that lead to an account, and what that one does."""

    steps: list[tuple[Account, Way]]
    last: Account
    does: str
    evidence: str

    def said(self) -> str:
        out = []
        for i, (a, does) in enumerate([*((a, w.does) for a, w in self.steps), (self.last, self.does)]):
            out.append(f"so it becomes {_label(a)}, which {does}" if i else does)
        return ", ".join(out)


class _Search:
    def __init__(self, cluster: _Cluster, tools: _Tools) -> None:
        self.cluster, self.tools = cluster, tools
        self.every = set(tools.names())
        self.kinds = tools.by_right()
        self.held: dict[tuple[tuple[int, ...], str], dict[str, tuple[Switch, ap.Grant]]] = {}
        #: What the accounts of a namespace lead to, asked once: many can have the same right over it.
        self.behind: dict[tuple[str, bool, frozenset[str]], tuple[dict[str, _Hold], list[ap.Gap]]] = {}

    def direct(self, a: Account) -> dict[str, tuple[Switch, ap.Grant]]:
        """tool -> a switch of it that the account holds by its own rights, with the grant."""
        key = self.cluster._key(a)
        if key not in self.held:
            limits.check_time("asking an account for the switches")
            parts = [self.cluster._of_binding(*x) for x in self.cluster._bindings(*key)]
            self.held[key] = self._switches(_Rights(x for rules, _ in parts for x in rules))
        return self.held[key]

    def _switches(self, r: _Rights) -> dict[str, tuple[Switch, ap.Grant]]:
        out: dict[str, tuple[Switch, ap.Grant]] = {}
        for (tool, group, resource, verbs), kind in self.kinds.items():
            for ns, rules in r.rules.items() if tool not in out else ():
                here = kind.inside.get(ns, {}) if ns else kind.named
                for x in rules if here else ():
                    if not x.groups & {group, "*"} or not resource_matches(x.resources, resource):
                        continue
                    held = [v for v in verbs if v in x.verbs or "*" in x.verbs]
                    if x.names:  # a collection has no name, so a rule with names does not grant it
                        held = [v for v in held if v != "deletecollection"]
                    s = (
                        next((here[n] for n in sorted(x.names) if n in here), None)
                        if x.names
                        else next(iter(here.values()))
                    )
                    if held and s and tool not in out:
                        out[tool] = s, x.grant
        return out

    def walk(self, a: Account, allow: frozenset[str] = frozenset()) -> tuple[dict[str, _Hold], list[ap.Gap]]:
        """tool -> how it is switched off, and the roles on the way that are not in the files."""
        return self._walk([a], allow, ask=True)

    def _group(self, w: Way, allow: frozenset[str]) -> tuple[dict[str, _Hold], list[ap.Gap]]:
        key = (w.namespace, w.running, allow)
        if key not in self.behind:
            found, gaps = self._walk(self.cluster.given(w), allow, ask=False)
            self.behind[key] = found, list(dict.fromkeys(gaps))
        return self.behind[key]

    def _walk(
        self, starts: list[Account], allow: frozenset[str], *, ask: bool
    ) -> tuple[dict[str, _Hold], list[ap.Gap]]:
        came: dict[Account, tuple[Account, Way] | None] = dict.fromkeys(starts)
        found: dict[str, _Hold] = {}
        gaps: list[ap.Gap] = []
        spent: set[tuple[str, bool]] = set()
        todo = deque(starts)
        while todo and self.every - set(found):
            a = todo.popleft()
            whole, inside, unknown = self.cluster.of(a)
            gaps += unknown
            steps, at = [], came[a]
            while at is not None:
                steps.append(at)
                at = came[at[0]]
            steps.reverse()
            if whole and not whole[0].secrets:
                for tool in self.every - set(found):
                    found[tool] = _Hold(steps, a, whole[0].does, whole[0].evidence)
                break
            for tool, (s, g) in self.direct(a).items():
                found.setdefault(tool, _Hold(steps, a, f"may {_verbs(s)} {s.what}", _said(g)))
            for w in inside:
                if w.unless and w.unless not in allow:
                    continue
                if not w.account:
                    if {(w.namespace, w.running), (w.namespace, False), ("", w.running), ("", False)} & spent:
                        continue
                    spent.add((w.namespace, w.running))
                    known = self._group(w, allow) if ask else self.behind.get((w.namespace, w.running, allow))
                    if known is not None:
                        gaps += known[1]
                        for tool, h in known[0].items():
                            found.setdefault(tool, _Hold([*steps, (a, w), *h.steps], h.last, h.does, h.evidence))
                        continue
                for b in self.cluster.given(w):
                    if b not in came:
                        came[b] = (a, w)
                        todo.append(b)
        return found, gaps


def _control_plane(a: Account, cluster: _Cluster) -> bool:
    if a[0] in (GROUP, USER):
        return a[1] in _SYSTEM
    # Every cluster binds a controller's account under the controller's name. One with another binding is judged.
    names = {ap._name(cluster.bindings[i]) for i in cluster._key(a)[0]}
    own = f"system:controller:{a[1]}"
    others = [n for n in names if n != own and not n.startswith("system::leader-locking-")]
    return a[0] == "kube-system" and own in names and not others


def _administers(a: Account, cluster: _Cluster) -> bool:
    """A user or group that may do anything: somebody has to. A way to get there is something else."""
    whole = cluster.of(a)[0]
    return a[0] in (GROUP, USER) and bool(whole) and whole[0].does == "may do anything in the cluster"


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    """``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    read = _Reading(files)
    docs = [d.data for _, held in files for d in held if isinstance(d.data, dict)]
    tools = find_tools(docs)
    cluster = read.cluster()
    search = _Search(cluster, tools)
    everyone: set[Account] = {(ns, n) for ns, names in cluster.accounts.items() for n in names}
    for kind, _ns, name in cluster.by_subject:
        as_account = name.split(":") if kind == USER and name.startswith("system:serviceaccount:") else []
        if len(as_account) == 4:
            everyone.add((as_account[2], as_account[3]))
        elif kind in (GROUP, USER) and not name.startswith("system:node:"):
            everyone.add((kind, name))
    findings: list[dict[str, Any]] = []
    asks: dict[str, set[str]] = defaultdict(set)
    admins: list[str] = []
    system: list[str] = []
    own: list[str] = []
    unsettled = read.unsettled + tools.open
    every = set(tools.names())
    for a in sorted(everyone) if tools.switches else ():
        who = _label(a)
        held, gaps = search.walk(a)
        mine = {t for t, b in tools.own if b == a}
        if set(held) & mine:
            own.append(who)
        if _control_plane(a, cluster) or _administers(a, cluster):
            (system if _control_plane(a, cluster) else admins).append(who)
            continue
        judged = {t: h for t, h in held.items() if t not in mine}
        if judged:
            findings.append(_finding(a, judged, read))
        if left := every - mine - set(held):
            for q in _QUESTIONS:
                if set(search.walk(a, frozenset([q]))[0]) & left:
                    asks[q].add(who)
            for g in {(g.binding, g.role_ref): g for g in gaps}.values():
                unsettled.append((f"{who}:{g.role_ref}", f"what {who} may do: {g.reason} ({g.binding})"))
    for q, whose in sorted(asks.items()):
        unsettled.append((q, f"{_some(sorted(whose))} {_QUESTIONS[q]}"))
    if not tools.switches:
        unsettled.append(("no-tool", "the files hold no security tool this reads, so there is nothing to switch off"))
    seen = len(read.unsettled)
    read.missing(cluster)
    unsettled += read.unsettled[seen:]
    notes = []
    for names, text in (
        (admins, "administer the whole cluster, and so these tools too: keep that list short"),
        (own, "belong to a tool and hold that tool's switches because they have to"),
        (system, "are the control plane"),
    ):
        if names:
            notes.append(f"{_some(names)} {text}")
    findings.sort(key=lambda f: (f["severity"] != "high", -len(f["tools"]), f["account"]))
    return _answer(findings, unsettled, notes, tools, set(accepted), visible)


def _finding(a: Account, held: dict[str, _Hold], read: _Reading) -> dict[str, Any]:
    workloads = sorted(read.holders.get(a, ()))
    ways = [
        {"tool": tool, "how": h.said(), "evidence": [*(w.evidence for _, w in h.steps), h.evidence]}
        for tool, h in sorted(held.items())
    ]
    if a[0] in (GROUP, USER):
        runs = "people or systems outside the cluster"
    elif workloads:
        runs = f"its token is in the pods of {_some(workloads, 3)}"
    else:
        runs = "no pod in the files holds its token"
    wide = a in ((GROUP, "system:authenticated"), (GROUP, "system:unauthenticated"), (USER, "system:anonymous"))
    wide = wide or a[1].startswith("system:serviceaccounts")
    return {
        "account": _label(a),
        "severity": "high" if workloads or wide else "medium",
        "runs": runs,
        "tools": sorted(held),
        "ways": ways,
        "fix": "Take the right away, or limit it to the namespaces and names it is for",
    }


def _verbs(s: Switch) -> str:
    if set(s.verbs) <= {"delete", "deletecollection"}:
        return "delete"
    if "scale" in s.resource:
        return "scale"
    return "change" if "delete" not in s.verbs else "change or delete"


def _answer(
    findings: list[dict[str, Any]],
    unsettled: list[tuple[str, str]],
    notes: list[str],
    tools: _Tools,
    asked: set[str],
    visible: Any,
) -> dict[str, Any]:
    keys = {f["account"] for f in findings} | {k for k, _ in unsettled}
    known = {visible(k): k for k in keys} | {k: k for k in keys}
    strange = asked - set(known)
    take = {known[a] for a in asked - strange}
    unknown = [("", f"nothing here is accepted as {a}: give it exactly as the report prints it") for a in strange]
    rows = [{**f, "accepted": f["account"] in take} for f in findings]
    rows.sort(key=lambda f: f["accepted"])
    counted = [f for f in rows if not f["accepted"]]
    left = [*sorted(unknown), *dict.fromkeys((k, w) for k, w in unsettled if k not in take)]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: dict[str, Any] = clean(
        {
            "verdict": "can-be-switched-off" if counted else "not-determined" if left else "ok",
            "tools": [
                {"tool": t, "switches": sorted({s.what for s in tools.switches if s.tool == t})} for t in tools.names()
            ],
            "findings": rows,
            "notDetermined": [{"what": w, "acceptAs": k} for k, w in left],
            "acceptedUndetermined": [{"what": w} for k, w in dict.fromkeys(unsettled) if k in take],
            "notes": notes,
            "limits": _LIMITS,
        }
    )
    return answer


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "can-be-switched-off": 1}.get(str(r["verdict"]), 5)


def _lines(title: str, rows: Iterable[str]) -> Iterator[str]:
    rows = list(rows)
    if rows:
        yield f"{title}:"
        yield from (f"  - {x}" for x in rows)


def text(r: dict[str, Any]) -> str:
    lines = [f"kube-noob posture off-switch: {r['verdict']}"]
    lines += [f"found {t['tool']}, which stops with {_some(t['switches'], 3)}" for t in r["tools"]]
    for f in r["findings"]:
        kept = f["accepted"]
        lines.append(
            f"{'kept' if kept else f['severity'].upper()} {f['account']} can switch off {', '.join(f['tools'])}"
        )
        lines.append(f"  {f['runs']}")
        for w in f["ways"]:
            lines.append(f"  {w['tool']}: it {w['how']}")
            lines += [f"    by {e}" for e in w["evidence"]]
        if kept:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['account'])}"]
    if r["notDetermined"]:
        lines.append("not determined:")
        for x in r["notDetermined"]:
            lines.append(f"  - {x['what']}")
            if x["acceptAs"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    accepted = [x["what"] for x in r["acceptedUndetermined"]]
    lines += _lines("not determined, accepted with --accept and not counted", accepted)
    lines += _lines("worth knowing, not counted", r["notes"])
    lines += _lines("limits", r["limits"])
    return "\n".join(lines)
