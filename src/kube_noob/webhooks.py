"""``kube-noob policy outage``: what the cluster does when the program behind an admission webhook is down (G613).

A webhook has two ways to fail. With ``failurePolicy: Fail`` the API server refuses every request the webhook matches:
if that includes the webhook's own pods, or DNS and networking in kube-system, the cluster cannot start what would
repair it. With ``Ignore`` the requests go through unchecked, and nothing says so. Neither shows until the day it
happens. This reads the webhook objects, the program behind each one and what it matches, and says it beforehand.

How the API server matches (kubernetes.io "Dynamic Admission Control" and the ValidatingWebhookConfiguration v1
reference, read 2026-12-23):

- ``namespaceSelector`` is matched on the labels of the object's namespace; for a Namespace, on its own labels; any
  other cluster-scoped object "never skips the webhook". ``objectSelector`` is matched on the object's labels. An empty
  or missing selector matches everything.
- ``resources``: ``*`` is every resource and no subresource, ``*/*`` is both, ``*/status`` that subresource only. The
  documentation calls ``pods/*`` "all subresources of pods"; the API server also sends pods themselves to it, as
  measured on Kubernetes 1.33, 1.34, 1.35 and 1.37 (CI run 51336803009).
- ``failurePolicy`` absent is Fail under v1 and Ignore under v1beta1; a call that times out counts as a failure.
- starting a pod is three requests: the controller creates it, the scheduler creates its ``pods/binding``, and the
  kubelet updates its ``pods/status``, without which no Service sends to it. Refusing any one is enough.
- ``matchPolicy: Equivalent``, the default, also matches a version the rule does not name, if the cluster serves the one
  it does. Which versions are served is not read, so a rule without ``v1`` or ``*`` is not settled.
- ``matchConditions`` are CEL, which this does not run: a match that depends on one is not determined.

What must not be refused is from "Admission Webhook Good Practices" (kubernetes.io) and "Optimize your webhooks"
(Google Kubernetes Engine): the webhook's own pods, kube-system, and the Leases nodes send as heartbeats.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from kube_noob.impact import (
    Key,
    Obj,
    World,
    _active,
    _count,
    _malformed,
    _meta,
    _name,
    _ns,
    _ready,
    _strings,
    _sub,
    selects,
)

if TYPE_CHECKING:
    from kube_noob.impact import _Model

CONFIGS = {
    "validatingwebhookconfigurations": "ValidatingWebhookConfiguration",
    "mutatingwebhookconfigurations": "MutatingWebhookConfiguration",
}
_NAME_LABEL = "kubernetes.io/metadata.name"
#: Kyverno marks the webhook objects it writes, and "by default will try to clean up all its webhooks when terminated
#: for helm based installations" (kyverno.io, Uninstalling Kyverno, read 2026-12-23).
_KYVERNO = ("webhook.kyverno.io/managed-by", "app.kubernetes.io/managed-by")

_SYSTEM_PODS = "starting pods in kube-system, where DNS and networking usually run"
_ITSELF = "starting its own pods, so it cannot come back by itself"
#: What nothing may refuse, as one request each: operation, group, resource, namespace (None: cluster-scoped), whether
#: the object is known to carry no label, and what stops when it is refused.
_START = (("CREATE", "pods", False), ("CREATE", "pods/binding", True), ("UPDATE", "pods/status", False))
"""The requests that start a pod: operation, resource, and whether the object sent carries no label (a Binding)."""
_OPERATIONS = frozenset({"*", "CREATE", "UPDATE", "DELETE", "CONNECT"})
_SCOPES = frozenset({None, "*", "Cluster", "Namespaced"})
#: A name that can stand in a shell command as it is. The API server allows no other; a file may hold anything.
_PLAIN_NAME = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\Z")
_VITAL: tuple[tuple[str, str, str, str | None, bool, str], ...] = (
    ("UPDATE", "coordination.k8s.io", "leases", "kube-node-lease", True, "node heartbeats, so nodes can go NotReady"),
    ("UPDATE", "coordination.k8s.io", "leases", "kube-system", True, "leader election of the control plane"),
    ("CREATE", "", "nodes", None, False, "registering a node"),
    ("UPDATE", "", "nodes/status", None, False, "node status, so a new node never becomes Ready"),
    ("CREATE", "certificates.k8s.io", "certificatesigningrequests", None, True, "certificates of the kubelets"),
)


@dataclass(frozen=True)
class Hook:
    """One entry of a webhook configuration."""

    kind: str
    config: str
    name: str
    closed: bool
    service: Key | None  # None: it is called by URL, and what answers there is not in the cluster
    port: int
    rules: tuple[Obj, ...]
    namespaces: Any
    objects: Any
    conditional: bool
    exact: bool
    kyverno: bool

    @property
    def label(self) -> str:
        return f"{self.kind} {self.config}" + ("" if self.name == self.config else f" ({self.name})")


def read_hooks(configs: Iterable[tuple[str, Obj]]) -> tuple[list[Hook], list[str]]:
    """Every webhook of these objects, and why any of them could not be read."""
    out: list[Hook] = []
    missing: list[str] = []
    for kind, o in configs:
        who = f"{kind} {_name(o)}"
        bad = _malformed(o, kind)
        if bad is not None:
            missing.append(f"{who} has a {bad} that is missing or not of its type")
            continue
        labels = _strings(_meta(o).get("labels"))
        for i, h in enumerate(o.get("webhooks") or []):
            name = str(h.get("name") or f"webhooks[{i}]")
            policy = h.get("failurePolicy")
            if policy is None:
                policy = "Ignore" if str(o.get("apiVersion")).endswith("/v1beta1") else "Fail"
            service = _sub(h, "clientConfig", "service")
            url = _sub(h, "clientConfig", "url")
            rules = tuple(h.get("rules") or ())
            known = all(set(r.get("operations") or ()) <= _OPERATIONS and r.get("scope") in _SCOPES for r in rules)
            if policy not in {"Fail", "Ignore"} or not (service or url) or not known:
                missing.append(f"{who}: webhook {name} is not one the API server accepts")
                continue
            backend = (str(service.get("namespace")), str(service.get("name"))) if service else None
            out.append(
                Hook(
                    kind,
                    _name(o),
                    name,
                    policy == "Fail",
                    backend,
                    _sub(h, "clientConfig", "service", "port") or 443,
                    rules,
                    h.get("namespaceSelector"),
                    h.get("objectSelector"),
                    bool(h.get("matchConditions")),
                    h.get("matchPolicy") == "Exact",
                    any("kyverno" in labels.get(k, "") for k in _KYVERNO),
                )
            )
    return out, missing


def _rule_matches(rule: Obj, verb: str, group: str, resource: str, namespaced: bool, exact: bool) -> bool | None:
    def has(key: str, *wanted: str) -> bool:
        values = rule.get(key)
        return isinstance(values, list) and any(w in values for w in wanted)

    plural, _, sub = resource.partition("/")
    named = (resource, f"{plural}/*", "*/*", f"*/{sub}" if sub else "*")
    scope = rule.get("scope") or "*"
    if not (
        has("operations", verb, "*")
        and has("apiGroups", group, "*")
        and has("resources", *named)
        and scope in {"*", "Namespaced" if namespaced else "Cluster"}
    ):
        return False
    if has("apiVersions", "v1", "*"):  # every request this asks about is a v1 one
        return True
    return False if exact else None


def _selector(selector: Any, labels: dict[str, str] | None, known: dict[str, str]) -> bool | None:
    """An admission selector: missing or empty matches everything. ``labels`` None means they were not read, and only
    ``known`` of them are certain."""
    if not selector:
        return True
    if labels is not None:
        return selects(selector, labels)
    keys = set(_sub(selector, "matchLabels") or {})
    keys |= {str(e.get("key")) for e in _sub(selector, "matchExpressions") or [] if isinstance(e, dict)}
    return selects(selector, known) if keys <= set(known) else None


def matches(
    hook: Hook,
    verb: str,
    group: str,
    resource: str,
    *,
    namespace: str | None,
    namespace_labels: dict[str, str] | None,
    labels: dict[str, str] | None,
) -> bool | None:
    """Whether the API server sends this request to the webhook; None when the text does not settle it."""
    asked = [_rule_matches(r, verb, group, resource, namespace is not None, hook.exact) for r in hook.rules]
    if True not in asked and None not in asked:
        return False
    by_namespace: bool | None = True  # "another cluster scoped resource ... never skips the webhook"
    if namespace is not None:
        known = {_NAME_LABEL: namespace}
        by_namespace = _selector(
            hook.namespaces, None if namespace_labels is None else {**namespace_labels, **known}, known
        )
    elif not group and resource == "namespaces":
        by_namespace = _selector(hook.namespaces, labels, {})  # a Namespace is matched on its own labels
    by_object = _selector(hook.objects, labels, {})
    if by_namespace is False or by_object is False:
        return False
    settled = True in asked and by_namespace and by_object and not hook.conditional
    return True if settled else None


@dataclass
class Backend:
    """What answers a webhook: a Service and the pods behind it."""

    key: Key | None
    ready: int | None = None  # None: not known
    nodes: set[str] = field(default_factory=set)
    pods: list[Obj] = field(default_factory=list)
    why: str = ""

    @property
    def state(self) -> str:
        if self.ready is None:
            return "unknown"
        if self.ready == 0:
            return "down"
        return "fragile" if self.why else "up"


def _any(answers: Iterable[bool | None]) -> bool | None:
    """True when one is, None when none is and one is not known."""
    seen = list(answers)
    return True if True in seen else None if None in seen else False


def backend_of(world: World, key: Key | None, port: int = 443) -> Backend:
    if key is None:
        return Backend(None, why="it is called by URL, so what answers is outside what this reads")
    out = Backend(key)
    services, pods = world.items("services", key[0]), world.items("pods", key[0])
    if services is None or pods is None:
        out.why = f"the {'Services' if services is None else 'pods'} of {key[0]} could not be read"
        return out
    service = next((s for s in services if _name(s) == key[1]), None)
    if service is None:
        out.ready, out.why = 0, "its Service does not exist"
        return out
    if _malformed(service, "Service") or any(_malformed(p, "Pod") for p in pods):
        out.why = f"an object in {key[0]} has a field that is not of its type"
        return out
    ports = _sub(service, "spec", "ports")
    if isinstance(ports, list) and ports and port not in [_sub(p, "port") for p in ports]:
        out.ready, out.why = 0, f"its Service has no port {port}, which is the one the webhook calls"
        return out
    selector = _strings(_sub(service, "spec", "selector"))
    if not selector or _sub(service, "spec", "type") == "ExternalName":
        out.why = "its Service has no selector, so its endpoints are set by hand"
        return out
    out.pods = [p for p in pods if _active(p) and selector.items() <= _strings(_meta(p).get("labels")).items()]
    states = [_ready(p) for p in out.pods]
    if None in states:
        out.why = "whether its pods are ready is not recorded"
        return out
    up = [p for p, s in zip(out.pods, states, strict=True) if s]
    out.ready = len(up)
    out.nodes = {str(_sub(p, "spec", "nodeName") or "") for p in up}
    if out.ready == 0 and out.pods and _sub(service, "spec", "publishNotReadyAddresses") is True:
        out.ready, out.why = None, "no pod is ready, and its Service sends to pods that are not"
    elif out.ready == 0:
        out.why = "no pod behind it is ready" if out.pods else "no pod is behind its Service"
    elif out.ready == 1:
        out.why = "one pod answers, so its restart or its node is enough"
    elif len(out.nodes) == 1 and "" not in out.nodes:
        out.why = f"all {out.ready} pods are on node {next(iter(out.nodes))}, so that node is enough"
    return out


@dataclass
class Refusals:
    """What a webhook that fails closed stops while nothing answers it."""

    itself: bool | None = False
    vital: list[str] = field(default_factory=list)
    namespaces: list[str] = field(default_factory=list)  # where no pod can start
    unsure: list[str] = field(default_factory=list)


class Cluster:
    """The reads this needs, once each."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.missing: list[str] = []
        found = world.items("namespaces")
        if found is None:
            self.missing.append("the namespaces could not be read, so which of them a webhook covers is not known")
        self.labels = {_name(n): _strings(_meta(n).get("labels")) for n in found or []}
        self.backends: dict[tuple[Key | None, int], Backend] = {}

    def hooks(self) -> list[Hook] | None:
        """Every webhook that could be read; None when neither kind could. What was not read is in ``missing``."""
        configs: list[tuple[str, Obj]] = []
        read = 0
        for resource, kind in CONFIGS.items():
            found = self.world.items(resource)
            if found is None:
                self.missing.append(f"the {resource} could not be read")
                continue
            read += 1
            configs += [(kind, o) for o in found]
        out, missing = read_hooks(configs)
        self.missing += missing
        return out if read else None

    def backend(self, hook: Hook) -> Backend:
        key = (hook.service, hook.port)
        if key not in self.backends:
            self.backends[key] = backend_of(self.world, *key)
        return self.backends[key]

    def starts(self, hook: Hook, namespace: str, labels: dict[str, str] | None) -> bool | None:
        """Whether starting a pod with these labels in this namespace needs the webhook's answer."""
        of = self.labels.get(namespace)
        return _any(
            matches(hook, verb, "", what, namespace=namespace, namespace_labels=of, labels={} if bare else labels)
            for verb, what, bare in _START
        )

    def starts_any(self, hook: Hook, namespace: str, pods: list[Obj]) -> bool | None:
        """The same for any of these pods; with none to read the labels of, for a pod with labels not known."""
        labels: list[dict[str, str] | None] = [_strings(_meta(p).get("labels")) for p in pods]
        return _any(self.starts(hook, namespace, found) for found in labels or [None])

    def refuses(self, hook: Hook) -> Refusals:
        out = Refusals()
        own = self.backend(hook)
        if own.key is not None:
            out.itself = self.starts_any(hook, own.key[0], own.pods)
        # First without the pods: most webhooks leave the namespace out, or have no object selector to ask about.
        verdict = self.starts(hook, "kube-system", None)
        if verdict is None:
            verdict = self.starts_any(hook, "kube-system", self.world.items("pods", "kube-system") or [])
        self._add(out, verdict, _SYSTEM_PODS)
        for verb, group, resource, namespace, bare, what in _VITAL:
            got = matches(
                hook,
                verb,
                group,
                resource,
                namespace=namespace,
                namespace_labels=self.labels.get(namespace) if namespace else None,
                labels={} if bare else None,
            )
            self._add(out, got, what)
        out.namespaces = [n for n in sorted(self.labels) if self.starts(hook, n, {}) is True]
        return out

    @staticmethod
    def _add(out: Refusals, got: bool | None, what: str) -> None:
        if got is True:
            out.vital.append(what)
        elif got is None:
            out.unsure.append(what)


def _cycles(edges: dict[Key, set[Key]]) -> list[list[Key]]:
    def reach(start: Key) -> set[Key]:
        seen: set[Key] = set()
        todo = list(edges.get(start, ()))
        while todo:
            k = todo.pop()
            if k not in seen:
                seen.add(k)
                todo += edges.get(k, ())
        return seen

    reached = {k: reach(k) for k in edges}
    groups: list[list[Key]] = []
    for k in sorted(edges):
        if k in reached[k] and not any(k in g for g in groups):
            groups.append(sorted({k, *(o for o in reached[k] if k in reached.get(o, set()))}))
    return groups


def _loops(cluster: Cluster, hooks: list[Hook]) -> tuple[list[list[Key]], list[list[Key]]]:
    """Groups of webhooks that each refuse the pods of the next, so after a full restart none of them can start: the
    certain ones, and the ones that hang on a match the text does not settle."""
    closed = [(h, h.service) for h in hooks if h.closed and h.service is not None]
    programs = {service: cluster.backend(h).pods for h, service in closed}
    certain: dict[Key, set[Key]] = {}
    possible: dict[Key, set[Key]] = {}
    for h, service in closed:
        for other, pods in programs.items():
            if other == service:
                continue
            got = cluster.starts_any(h, other[0], pods)
            if got is not False:
                possible.setdefault(service, set()).add(other)
            if got:
                certain.setdefault(service, set()).add(other)
    sure = _cycles(certain)
    return sure, [g for g in _cycles(possible) if g not in sure]


def _where(names: list[str], total: int) -> str:
    return f"starting pods in {len(names)} of {_count(total, 'namespace')}"


def outage(world: World, accepted: Iterable[str] = ()) -> dict[str, Any]:
    """The report: every webhook, what is behind it and what its outage does. ``accepted`` names webhook objects the
    user knows about, such as one the platform calls by URL: what they would refuse is shown and not held against the
    cluster. One that is down is still a risk."""
    from kube_noob.sanitize import visible

    cluster = Cluster(world)
    hooks = cluster.hooks()
    known = set(accepted)
    absent = sorted(known - {h.config for h in hooks or []})
    if absent and hooks is not None:
        cluster.missing.append(f"no webhook object is named {', '.join(absent)}, so accepting it says nothing")
    rows: list[dict[str, Any]] = []
    for h in hooks or []:
        b, r = cluster.backend(h), cluster.refuses(h) if h.closed else Refusals()
        ok = h.config in known
        if h.service is None:
            # What a URL reaches may run beside the API server and not depend on the cluster at all.
            r.unsure, r.vital = r.vital + r.unsure, []
        locks = []
        if h.closed:
            if r.itself:
                locks.append(_ITSELF)
            locks += r.vital
            if r.itself is None:
                r.unsure.insert(0, "starting its own pods")
        risk = b.state == "down" or (bool(locks) and not ok)
        # A namespaceSelector leaves out what is in a namespace, and never a cluster-scoped object.
        excluded = sorted(
            {ns for _, _, _, ns, _, what in _VITAL if ns and what in locks}
            | ({"kube-system"} if _SYSTEM_PODS in locks else set())
            | ({b.key[0]} if b.key and r.itself else set())
        )
        unscoped = [what for _, _, _, ns, _, what in _VITAL if ns is None and what in locks]
        rows.append(
            {
                "webhook": h.name,
                "object": f"{h.kind} {h.config}",
                "backend": "/".join(b.key) if b.key else "a URL",
                "state": b.state,
                "why": b.why,
                "whenDown": "refuses" if h.closed else "stops checking",
                "refuses": locks + ([_where(r.namespaces, len(cluster.labels))] if r.namespaces else []),
                "locks": bool(locks),
                "atRisk": risk,
                "notSure": r.unsure if h.closed else [],
                "accepted": ok,
                "excludeNamespaces": excluded,
                "removeFromRules": unscoped,
                "managedByKyverno": h.kyverno,
            }
        )
    sure, possible = _loops(cluster, [h for h in hooks or [] if h.config not in known])
    loops = [["/".join(k) for k in g] for g in sure]
    asked = [r for r in rows if not r["accepted"]]
    unsure = [f"{r['object']}: whether it would refuse {', '.join(r['notSure'])}" for r in asked if r["notSure"]]
    unsure += [f"{r['object']}: whether it is up ({r['why']})" for r in asked if r["state"] == "unknown"]
    unsure += [f"whether {' and '.join('/'.join(k) for k in g)} refuse each other's pods" for g in possible]
    missing = list(dict.fromkeys(cluster.missing + unsure))
    risk = bool(loops) or any(r["atRisk"] for r in rows)

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        return [clean(x) for x in v] if isinstance(v, list) else v

    return {
        "verdict": "at-risk" if risk else "not-determined" if missing or hooks is None else "ok",
        "source": world.source,
        "webhooks": [{k: clean(v) for k, v in r.items()} for r in rows],
        "loops": clean(loops),
        "notDetermined": clean(missing),
        "notRead": [{"what": visible(k), "why": visible(v)} for k, v in sorted(world.unread.items())],
        "limits": _LIMITS,
    }


def _stopped(cluster: Cluster, r: Refusals) -> list[str]:
    what = [_ITSELF] if r.itself else []
    what += r.vital
    if r.namespaces:
        what.append(_where(r.namespaces, len(cluster.labels)))
    return what


def consequences(world: World, dark: dict[Key, bool]) -> tuple[list[tuple[bool, str]], list[str]]:
    """For `kube-noob plan`: what follows when these Services lose every endpoint, for good (True) or until a
    replacement is ready (False), as (for good, sentence); and what could not be told."""
    cluster = Cluster(world)
    out: list[tuple[bool, str]] = []
    for h in cluster.hooks() or []:
        if h.service not in dark:
            continue
        who = f"{h.label}, answered by {h.service[0]}/{h.service[1]},"
        if not h.closed:
            out.append((dark[h.service], f"{who} stops checking: what it would refuse is let in and nothing says so"))
            continue
        r = cluster.refuses(h)
        what = _stopped(cluster, r)
        after = " (Kyverno removes it on a clean shutdown: then its policies silently stop)" if h.kyverno else ""
        out.append(
            (dark[h.service], f"{who} makes the API server refuse {'; '.join(what) or 'what it matches'}{after}")
        )
        # A pod it cannot start again turns an interruption into an outage.
        if r.itself and not dark[h.service]:
            out.append((True, f"{h.label} refuses the pods that would replace {h.service[0]}/{h.service[1]}"))
        own = ["starting its own pods"] if r.itself is None else []
        cluster.missing += [f"whether {h.label} would refuse {x}" for x in own + r.unsure]
    return out, cluster.missing


@dataclass
class Now:
    """What admission does today to the pods a command makes its controllers start."""

    refuses: list[str] = field(default_factory=list)
    may_refuse: list[str] = field(default_factory=list)  # it is down, and whether it matches is not settled
    not_read: list[str] = field(default_factory=list)  # whether it is down is not known


def refused_now(world: World, pods: Iterable[Obj]) -> Now:
    wanted = {(_ns(p), tuple(sorted(_strings(_meta(p).get("labels")).items()))) for p in pods}
    cluster, out = Cluster(world), Now()
    hooks = cluster.hooks()
    for h in hooks or []:
        got = {ns: cluster.starts(h, ns, dict(labels)) for ns, labels in wanted} if h.closed else {}
        b = cluster.backend(h) if _any(got.values()) is not False else None
        if b is None or b.state in {"up", "fragile"}:
            continue
        if b.state == "unknown":
            out.not_read.append(f"whether {h.label} is up, which new pods need ({b.why})")
            continue
        sure = sorted(ns for ns, v in got.items() if v)
        if sure:
            out.refuses.append(
                f"{h.label} is down ({b.why}) and refuses new pods in {', '.join(sure)}, so none that this command "
                "needs can start"
            )
        else:
            out.may_refuse.append(f"{h.label} is down ({b.why}), and whether it refuses the new pods is not settled")
    if hooks is None or cluster.missing:
        out.not_read.append("whether an admission webhook that is down would refuse the new pods")
    return out


# -- a webhook that is added, changed or deleted (G714) --------------------------------------------------------------

Edit = tuple[str, Obj | None, Obj | None]  # the kind, the object as it is and as it will be
#: Annotations by which another program fills in the CA after the apply.
_FILLS_CA = ("cert-manager.io/inject-", "service.beta.openshift.io/inject-cabundle")


class _Then:
    """The world with the webhook objects as the command leaves them."""

    def __init__(self, world: World, edits: Iterable[Edit]) -> None:
        self.world, self.source, self.unread = world, world.source, world.unread
        self.edits = list(edits)

    def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
        found = self.world.items(resource, namespace)
        if found is None or resource not in CONFIGS:
            return found
        mine = [(b, a) for k, b, a in self.edits if k == CONFIGS[resource]]
        gone = {_name(b or a or {}) for b, a in mine}
        return [*(o for o in found if _name(o) not in gone), *(a for _, a in mine if a is not None)]


def judge(m: _Model, edits: list[Edit]) -> None:
    """What the API server refuses, lets in or comes to depend on when these webhook objects change."""
    if not edits:
        return
    now, then = Cluster(m.w), Cluster(_Then(m.w, edits))
    for kind, before, after in edits:
        olds = read_hooks([(kind, before)])[0] if before is not None else []
        news, bad = read_hooks([(kind, after)]) if after is not None else ([], [])
        for why in bad:
            m.miss(why)
        if not bad:
            _let_in(m, now, kind, [h for h in olds if h.name not in {x.name for x in news}], after is None)
        raw = {str(h.get("name")): h for h in (after or {}).get("webhooks") or []}
        for h in news:
            old = next((x for x in olds if x.name == h.name), None)
            if old != h:
                _asked(m, now, then, h, old)
                _without_ca(m, h, raw.get(h.name) or {}, after or {})
    sure, _ = _loops(then, then.hooks() or [])
    were, _ = _loops(now, now.hooks() or [])
    for group in sure:
        if group not in were:
            m.out.traps.append(f"{', '.join('/'.join(k) for k in group)} refuse each other's pods: after a full "
                               "restart none of them can start")  # fmt: skip


def _let_in(m: _Model, now: Cluster, kind: str, gone: list[Hook], whole: bool) -> None:
    """Webhooks that are asked no more. One that is down and refuses everything is what somebody locked out deletes."""
    if not gone:
        return
    who = f"{kind} {gone[0].config}" + ("" if whole else f" no longer has {', '.join(h.name for h in gone)}")
    if all(now.backend(h).state == "down" for h in gone):
        does = ("the API server takes again what it refuses for that" if any(h.closed for h in gone)
                else "it checks nothing already")  # fmt: skip
        m.out.notes.append(f"{who}: nothing answers it now, so {does}")
        return
    does = ("what it puts into new objects, such as a sidecar or a default, is missing from then on"
            if kind.startswith("Mutating") else "what it would refuse is let in")  # fmt: skip
    m.out.opens.append(f"{who}{' is deleted' if whole else ''}: {does}, and nothing says so")
    if any(h.kyverno for h in gone):
        m.out.notes.append(f"Kyverno writes {kind} {gone[0].config} itself, and makes it again while it runs")


def _asked(m: _Model, now: Cluster, then: Cluster, h: Hook, old: Hook | None) -> None:
    b = then.backend(h)
    by = "/".join(h.service) if h.service else "a URL"
    comes = h.service is not None and b.state != "up" and ("Service", *h.service) in m.made
    if old is not None and (old.rules, old.namespaces, old.objects, old.conditional) != (
        h.rules, h.namespaces, h.objects, h.conditional
    ):  # fmt: skip
        m.out.notes.append(f"{h.label} is asked about other requests than before, and what it no longer checks is not "
                           "worked out")  # fmt: skip
    if not h.closed:
        if old is not None and old.closed:
            m.out.notes.append(f"{h.label} goes from Fail to Ignore: when {by} does not answer, what it would refuse "
                               "is let in")  # fmt: skip
        if b.state == "down" and not comes:
            m.out.notes.append(f"{h.label}: nothing answers it ({b.why}), so it checks nothing")
        return
    r = then.refuses(h)
    what = _stopped(then, r)
    refuses = f"the API server refuses {'; '.join(what) or 'what it matches'}"
    was: set[str] = set()
    if old is not None and old.closed:
        before = now.refuses(old)
        was = {*before.vital, *([_ITSELF] if before.itself else [])}
    locks = {*r.vital, *([_ITSELF] if r.itself else [])}
    if b.state == "down" and not comes:
        m.out.breaks.append(f"{h.label}: nothing answers it ({b.why}), so from then on {refuses}")
    elif h.service is None:
        m.miss(f"{h.label} is called by URL, and whether that answers is not known: while it does not, {refuses}")
    elif locks - was:
        up = f"{_count(b.ready, 'ready pod')} of " if b.ready else ""
        m.out.traps.append(f"{h.label} is answered by {up}{by}, and while that does not answer {refuses}")
    elif comes:
        m.miss(f"{h.label} is answered by {by}, which comes with the same files: until it answers, {refuses}")
    elif b.state == "unknown":
        m.miss(f"whether {h.label} is answered is not known ({b.why}): while it is not, {refuses}")
    else:
        m.out.notes.append(f"{h.label}: while {by} does not answer, {refuses}")
    own = ["starting its own pods"] if r.itself is None else []
    for x in [*own, *r.unsure] if h.service is not None else []:
        m.miss(f"whether {h.label} would refuse {x}")


def _without_ca(m: _Model, h: Hook, raw: Obj, whole: Obj) -> None:
    if not h.closed or h.service is None or _sub(raw, "clientConfig", "caBundle"):
        return
    if not any(k.startswith(_FILLS_CA) for k in _strings(_meta(whole).get("annotations"))):
        m.miss(f"{h.label} names no CA and has no annotation by which one is filled in: unless something does, every "
               "call to it fails and the API server refuses what it matches")  # fmt: skip


def exit_command(objects: Iterable[str]) -> list[str]:
    """`kubectl delete` for each webhook object: what lets the API server admit again. A name that is not one the API
    server allows is left out, since the line is meant to be pasted."""
    pairs = [o.partition(" ") for o in objects]
    return [f"kubectl delete {kind.lower()} {name}" for kind, _, name in pairs if _PLAIN_NAME.match(name)]


_LIMITS = [
    "It is a reading of one moment.",
    "matchConditions are not evaluated, and what answers a webhook called by URL is not seen.",
    "Other operators' namespaces are counted and not named as vital: your own cluster may need more than these.",
]


def exit_code(report: dict[str, Any]) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(report["verdict"]), 5)


def _objects_of(report: dict[str, Any], backends: list[str]) -> list[str]:
    found = [r["object"] for r in report["webhooks"] if r["backend"] in backends and r["whenDown"] == "refuses"]
    return list(dict.fromkeys(found))


def text(report: dict[str, Any]) -> str:
    lines = [f"kube-noob policy outage: {report['verdict']}", f"  read from: {report['source']}"]
    if not report["webhooks"] and report["verdict"] == "ok":
        lines.append("no admission webhook is configured")
    # Rows that say the same thing about the same program are one entry: Kyverno alone writes several.
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for r in sorted(report["webhooks"], key=lambda r: (not r["atRisk"], r["state"] != "down", r["backend"])):
        key = (r["backend"], r["state"], r["whenDown"], tuple(r["refuses"]), tuple(r["notSure"]), r["accepted"])
        groups.setdefault(key, []).append(r)
    for rows in groups.values():
        r = rows[0]
        settled = r["accepted"] or not (r["notSure"] or r["state"] == "unknown")
        mark = "RISK" if r["atRisk"] else "ok  " if settled else "?   "
        lines.append(f"{mark} {r['backend']}: {r['state']}" + (f" ({r['why']})" if r["why"] else ""))
        objects = list(dict.fromkeys(x["object"] for x in rows))
        lines.append(
            f"  webhooks: {', '.join(objects[:4])}{f' and {len(objects) - 4} more' if len(objects) > 4 else ''}"
        )
        now = r["state"] == "down"
        if r["whenDown"] == "refuses":
            lines.append(f"  {'NOW the' if now else 'if it is down, the'} API server refuses everything it matches:")
            lines.extend(f"    - {x}" for x in r["refuses"])
            lines.extend(f"    - not settled: {x}" for x in r["notSure"])
            if not r["refuses"] and not r["notSure"]:
                lines.append("    - none of it is what the cluster needs to recover")
        else:
            lines.append(
                "  NOW its check does not run, and what it would refuse is let in"
                if now
                else "  if it is down, what it checks is let in unchecked and nothing says so"
            )
        if r["managedByKyverno"] and r["whenDown"] == "refuses":
            lines.append(
                "  Kyverno removes its webhooks on a clean shutdown: then its policies stop, and nothing says so"
            )
        if r["excludeNamespaces"]:
            names = ", ".join(r["excludeNamespaces"])
            lines.append(f"  fix: leave out with its namespaceSelector: {names} (it then checks nothing there)")
        if r["removeFromRules"]:
            what = "; ".join(r["removeFromRules"])
            lines.append(f"  fix: take out of its rules, since no namespaceSelector covers them: {what}")
        if r["accepted"]:
            lines.append("  accepted with --accept: only its being down counts")
        elif r["locks"]:
            lines += [f"  if you are locked out now: {c}" for c in exit_command(objects)]
    for g in report["loops"]:
        lines.append(f"RISK {', '.join(g)} refuse each other's pods: after a full restart none of them can start")
        lines.append(f"  fix: leave out with each one's namespaceSelector: {', '.join(k.split('/')[0] for k in g)}")
        lines += [f"  if you are locked out now: {c}" for c in exit_command(_objects_of(report, g))]
    for title, rows_ in (("not determined", report["notDetermined"]), ("limits", report["limits"])):
        if rows_:
            lines.append(f"{title}:")
            lines.extend(f"  - {x}" for x in rows_[:12])
            if len(rows_) > 12:
                lines.append(f"  - and {len(rows_) - 12} more (--format json lists all of them)")
    return "\n".join(lines)
