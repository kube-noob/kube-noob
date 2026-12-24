"""``kube-noob posture off-switch``: who can switch your security tools off (G624).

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
    hooks = _webhooks(out, [o for o in objects if o.get("kind") in _HOOKS])
    for tool, spaces in sorted(out.engines.items()):
        for ns in sorted(spaces - _IMMORTAL):
            for group, resource in (("", "namespaces"), ("project.openshift.io", "projects")):
                out.add(tool, f"Namespace {ns}", ns, group, resource, ns, ("delete",))
        # An image can be called anything. Where a tool seems to run twice, only the one that is asked is the tool.
        true = spaces if len(spaces) == 1 else {ns for t, ns in hooks if t == tool}
        parts = re.compile(_PARTS[tool])
        for o in objects:
            pod = ap._get(o, "spec", "template", "spec")
            images = [str(ap._get(c, "image")) for c in ap._list(ap._get(pod, "containers"))]
            if ap._ns(o) in true and [i for i in images if parts.search(i)]:
                out.own.add((tool, (ap._ns(o), _runs_as(pod))))
        for ns in sorted(spaces) if tool in (guards.KYVERNO, guards.GATEKEEPER) else ():
            if not maps.get(ns):
                text = f"no ConfigMap of namespace {ns} is in the files, and {tool} reads its settings from one"
                out.open.append((f"configmaps:{ns}", text))
    for tool in sorted({t for t, _ in _POLICIES.values()} - {guards.VAP}):
        if tool in out.engines and tool not in policies:
            out.open.append((f"policies:{tool}", f"{tool} runs and the files hold no policy of it: export those too"))
        if tool in policies and tool not in out.engines:
            text = f"{tool} has policies, and what it runs as was not found in the files: export its workloads too"
            out.open.append((f"engine:{tool}", text))
        if tool in out.engines and tool in (guards.KYVERNO, guards.GATEKEEPER) and tool not in {t for t, _ in hooks}:
            text = f"the validating webhook {tool} is asked through is not in the files: export the configurations"
            out.open.append((f"webhook:{tool}", text))
    if not [o for o in objects if o.get("kind") == "Namespace"]:
        text = "no Namespace is in the files, so what Pod Security enforces is not known: export them"
        out.open.append(("no-Namespace", text))
    return out


def _webhooks(out: _Tools, hooks: list[Obj]) -> set[tuple[str, str]]:
    """Gives each webhook configuration to the tool it asks. Returns (tool, namespace) of the ones that validate."""
    found = set()
    for o in hooks:
        name, resource = ap._name(o), _HOOKS[str(o["kind"])]
        services = {x for h in ap._list(o.get("webhooks")) if (x := _service(h))[0]}
        beside = [t for t in _ASKED if out.engines.get(t, set()) & {ns for ns, _ in services}]
        called = [t for t in beside if name.startswith(_ASKED[t])]
        for tool in called or [t for t in beside if not [ns for ns, _ in services if _shared(ns)]]:
            if resource == _HOOKS["ValidatingWebhookConfiguration"]:
                found |= {(tool, ns) for ns, _ in services}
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
    """Who holds a switch, by walking back from the accounts that do to the ones that can become them. One walk for each
    tool answers for every account, however long the way."""

    def __init__(self, cluster: _Cluster, tools: _Tools, everyone: Iterable[Account]) -> None:
        self.cluster, self.tools = cluster, tools
        self.every = set(tools.names())
        self.kinds = tools.by_right()
        self.held: dict[tuple[tuple[int, ...], str], dict[str, tuple[Switch, ap.Grant]]] = {}
        #: who can become an account, and who can become all accounts of a (namespace, running) at once
        self.into: dict[Account, list[tuple[Account, Way]]] = defaultdict(list)
        self.into_all: dict[tuple[str, bool], list[tuple[Account, Way]]] = defaultdict(list)
        self.all: dict[Account, None] = {}
        todo = deque(everyone)
        while todo:
            a = todo.popleft()
            if a in self.all:
                continue
            self.all[a] = None
            for w in cluster.of(a)[1]:
                if w.account:
                    self.into[w.account].append((a, w))
                    todo.append(w.account)
                else:
                    self.into_all[w.namespace, w.running].append((a, w))
        self.ways: dict[frozenset[str], dict[str, dict[Account, tuple[Account, Way] | None]]] = {}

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

    def reached(self, a: Account) -> bool:
        """Whether somebody else can become this account."""
        spaces = [(ns, running) for ns in (a[0], "") for running in (False, True)]
        return a in self.into or any(x in self.into_all for x in spaces)

    def _back(self, tool: str, allow: frozenset[str]) -> dict[Account, tuple[Account, Way] | None]:
        """Everybody who can switch the tool off -> the next account on the shortest way, or None for a holder."""
        limits.check_time("following who can become whom")
        next_: dict[Account, tuple[Account, Way] | None] = {}
        for a in self.all:
            whole = self.cluster.of(a)[0]
            if (whole and not whole[0].secrets) or tool in self.direct(a):
                next_[a] = None
        todo = deque(next_)
        done: set[tuple[str, bool]] = set()
        while todo:
            b = todo.popleft()
            before = list(self.into.get(b, ()))
            for running in (False, True):
                held = self.cluster.running if running else self.cluster.accounts
                for ns in (b[0], "") if b[1] in held.get(b[0], ()) else ():
                    if (ns, running) not in done:
                        done.add((ns, running))
                        before += self.into_all.get((ns, running), ())
            for a, w in before:
                if a not in next_ and (not w.unless or w.unless in allow):
                    next_[a] = b, w
                    todo.append(a)
        return next_

    def walk(self, a: Account, allow: frozenset[str] = frozenset()) -> dict[str, _Hold]:
        """tool -> how it is switched off."""
        if allow not in self.ways:
            self.ways[allow] = {tool: self._back(tool, allow) for tool in sorted(self.every)}
        out = {}
        for tool, next_ in self.ways[allow].items():
            if a not in next_:
                continue
            steps, at = [], a
            while (on := next_[at]) is not None:
                steps.append((at, on[1]))
                at = on[0]
            whole = self.cluster.of(at)[0]
            if whole and not whole[0].secrets:
                out[tool] = _Hold(steps, at, whole[0].does, whole[0].evidence)
            else:
                s, g = self.direct(at)[tool]
                out[tool] = _Hold(steps, at, f"may {_verbs(s)} {s.what}", _said(g))
        return out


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
    if a[1].startswith("system:"):  # everybody, nobody, or every account: none of them is a person
        return False
    return a[0] in (GROUP, USER) and bool(whole) and whole[0].does == "may do anything in the cluster"


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    """``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    read = _Reading(files)
    docs = [d.data for _, held in files for d in held if isinstance(d.data, dict)]
    tools = find_tools(docs)
    cluster = read.cluster()
    everyone: set[Account] = {(ns, n) for ns, names in cluster.accounts.items() for n in names}
    for kind, _ns, name in cluster.by_subject:
        as_account = name.split(":") if kind == USER and name.startswith("system:serviceaccount:") else []
        if len(as_account) == 4:
            everyone.add((as_account[2], as_account[3]))
        elif kind in (GROUP, USER) and not name.startswith("system:node:"):
            everyone.add((kind, name))
    search = _Search(cluster, tools, sorted(everyone))
    findings: list[dict[str, Any]] = []
    asks: dict[str, set[str]] = defaultdict(set)
    admins: list[str] = []
    system: list[str] = []
    own: list[str] = []
    unsettled = read.unsettled + tools.open
    every = set(tools.names())
    for a in sorted(search.all) if tools.switches else ():
        who = _label(a)
        held = search.walk(a)
        mine = {t for t, b in tools.own if b == a}
        if set(held) & mine:
            own.append(who)
        left = every - mine - set(held)
        if left or (every - set(held) and search.reached(a)):  # said here for whoever can become it too
            for g in {(g.binding, g.role_ref): g for g in cluster.of(a)[2]}.values():
                unsettled.append((f"{who}:{g.role_ref}", f"what {who} may do: {g.reason} ({g.binding})"))
        if _control_plane(a, cluster) or _administers(a, cluster):
            if held:
                (system if _control_plane(a, cluster) else admins).append(who)
            continue
        if judged := {t: h for t, h in held.items() if t not in mine}:
            findings.append(_finding(a, judged, read))
        for q in _QUESTIONS if left else ():
            if set(search.walk(a, frozenset([q]))) & left:
                asks[q].add(who)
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
