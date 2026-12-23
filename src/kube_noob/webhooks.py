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
- ``resources``: ``*`` is every resource and no subresource, ``*/*`` is both, ``pods/*`` every subresource of pods.
- ``failurePolicy`` absent is Fail under v1 and Ignore under v1beta1; a call that times out counts as a failure.
- ``matchConditions`` are CEL, which this does not run: a match that depends on one is not determined.

What must not be refused is from "Admission Webhook Good Practices" (kubernetes.io) and "Optimize your webhooks"
(Google Kubernetes Engine): the webhook's own pods, kube-system, and the Leases nodes send as heartbeats.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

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
_VITAL: tuple[tuple[str, str, str, str | None, bool, str], ...] = (
    ("UPDATE", "coordination.k8s.io", "leases", "kube-node-lease", True, "node heartbeats, so nodes can go NotReady"),
    ("UPDATE", "coordination.k8s.io", "leases", "kube-system", True, "leader election of the control plane"),
    ("CREATE", "", "nodes", None, False, "registering a node"),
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
            if policy not in {"Fail", "Ignore"} or not (service or url):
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
                    tuple(h.get("rules") or ()),
                    h.get("namespaceSelector"),
                    h.get("objectSelector"),
                    bool(h.get("matchConditions")),
                    h.get("matchPolicy") == "Exact",
                    any("kyverno" in labels.get(k, "") for k in _KYVERNO),
                )
            )
    return out, missing


def _rule_matches(rule: Obj, verb: str, group: str, resource: str, namespaced: bool, exact: bool) -> bool:
    def has(key: str, *wanted: str) -> bool:
        values = rule.get(key)
        return isinstance(values, list) and any(w in values for w in wanted)

    plural, _, sub = resource.partition("/")
    named = (resource, f"{plural}/*", f"*/{sub}", "*/*") if sub else (resource, "*", "*/*")
    scope = rule.get("scope") or "*"
    return (
        has("operations", verb, "*")
        and has("apiGroups", group, "*")
        and has("resources", *named)
        and scope in {"*", "Namespaced" if namespaced else "Cluster"}
        # With matchPolicy Equivalent, the default, another version of the same resource matches too.
        and (not exact or has("apiVersions", "v1", "*"))
    )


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
    asked = [r for r in hook.rules if _rule_matches(r, verb, group, resource, namespace is not None, hook.exact)]
    if not asked:
        return False
    by_namespace: bool | None = True  # "another cluster scoped resource ... never skips the webhook"
    if namespace is not None:
        known = {_NAME_LABEL: namespace}
        by_namespace = _selector(
            hook.namespaces, None if namespace_labels is None else {**namespace_labels, **known}, known
        )
    by_object = _selector(hook.objects, labels, {})
    if by_namespace is False or by_object is False:
        return False
    return None if by_namespace is None or by_object is None or hook.conditional else True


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
        return "fragile" if self.ready == 1 or len(self.nodes) == 1 else "up"


def backend_of(world: World, key: Key | None) -> Backend:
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
    out.nodes = {str(_sub(p, "spec", "nodeName")) for p in up}
    if out.ready == 0:
        out.why = "no pod behind it is ready" if out.pods else "no pod is behind its Service"
    elif out.ready == 1:
        out.why = "one pod answers, so its restart or its node is enough"
    elif len(out.nodes) == 1:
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
        self.backends: dict[Key | None, Backend] = {}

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
        if hook.service not in self.backends:
            self.backends[hook.service] = backend_of(self.world, hook.service)
        return self.backends[hook.service]

    def starts(self, hook: Hook, namespace: str, labels: dict[str, str] | None) -> bool | None:
        """Whether starting a pod with these labels in this namespace goes through the webhook."""
        return matches(
            hook, "CREATE", "", "pods", namespace=namespace, namespace_labels=self.labels.get(namespace), labels=labels
        )

    def refuses(self, hook: Hook) -> Refusals:
        out = Refusals()
        own = self.backend(hook)
        if own.key is not None:
            asked = [self.starts(hook, own.key[0], _strings(_meta(p).get("labels"))) for p in own.pods]
            asked = asked or [self.starts(hook, own.key[0], None)]
            out.itself = True if True in asked else None if None in asked else False
        # First without the pods: most webhooks leave the namespace out, or have no object selector to ask about.
        verdict = self.starts(hook, "kube-system", None)
        if verdict is None:
            system = self.world.items("pods", "kube-system")
            seen = [self.starts(hook, "kube-system", _strings(_meta(p).get("labels"))) for p in system or []]
            verdict = True if True in seen else None if None in seen or not seen else False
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


def _loops(cluster: Cluster, hooks: list[Hook]) -> list[list[Key]]:
    """Groups of webhooks that each refuse the pods of the next: after a full restart none of them can start."""
    closed = [(h, h.service) for h in hooks if h.closed and h.service is not None]
    programs = {service: cluster.backends[service].pods for _, service in closed if service in cluster.backends}
    edges: dict[Key, set[Key]] = {}
    for h, service in closed:
        for other, pods in programs.items():
            if other != service and any(cluster.starts(h, other[0], _strings(_meta(p).get("labels"))) for p in pods):
                edges.setdefault(service, set()).add(other)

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


def _where(names: list[str], total: int) -> str:
    return f"starting pods in {len(names)} of {_count(total, 'namespace')}"


def outage(world: World) -> dict[str, Any]:
    """The report: every webhook, what is behind it and what its outage does."""
    from kube_noob.sanitize import visible

    cluster = Cluster(world)
    hooks = cluster.hooks()
    rows: list[dict[str, Any]] = []
    for h in hooks or []:
        b, r = cluster.backend(h), cluster.refuses(h) if h.closed else Refusals()
        locks = []
        if h.closed:
            if r.itself:
                locks.append(_ITSELF)
            locks += r.vital
            if r.itself is None:
                r.unsure.insert(0, "starting its own pods")
        risk = b.state == "down" or bool(locks)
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
                "excludeNamespaces": excluded,
                "removeFromRules": unscoped,
                "managedByKyverno": h.kyverno,
            }
        )
    loops = [["/".join(k) for k in g] for g in _loops(cluster, hooks or [])]
    unsure = [f"{r['object']}: whether it would refuse {', '.join(r['notSure'])}" for r in rows if r["notSure"]]
    unsure += [f"{r['object']}: whether it is up ({r['why']})" for r in rows if r["state"] == "unknown"]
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
        what = [_ITSELF] if r.itself else []
        what += r.vital
        if r.namespaces:
            what.append(_where(r.namespaces, len(cluster.labels)))
        after = " (Kyverno removes it on a clean shutdown: then its policies silently stop)" if h.kyverno else ""
        out.append(
            (dark[h.service], f"{who} makes the API server refuse {'; '.join(what) or 'what it matches'}{after}")
        )
        # A pod it cannot start again turns an interruption into an outage.
        if r.itself and not dark[h.service]:
            out.append((True, f"{h.label} refuses the pods that would replace {h.service[0]}/{h.service[1]}"))
        cluster.missing += [f"whether {h.label} would refuse {x}" for x in r.unsure]
    return out, cluster.missing


def refused_now(world: World, pods: Iterable[Obj]) -> tuple[list[str], bool]:
    """For `kube-noob plan`: webhooks that are down already, fail closed and match the pods a command makes their
    controllers start again; and whether the webhooks could be read."""
    wanted = {(_ns(p), tuple(sorted(_strings(_meta(p).get("labels")).items()))) for p in pods}
    cluster = Cluster(world)
    hooks = cluster.hooks()
    out = []
    for h in hooks or []:
        if not h.closed or cluster.backend(h).state != "down":
            continue
        hit = sorted({ns for ns, labels in wanted if cluster.starts(h, ns, dict(labels)) is True})
        if hit:
            out.append(
                f"{h.label} is down ({cluster.backend(h).why}) and refuses new pods in {', '.join(hit)}, so none "
                "that this command needs can start"
            )
    return out, hooks is not None and not cluster.missing


_LIMITS = [
    "It is a reading of one moment.",
    "matchConditions are not evaluated, and what answers a webhook called by URL is not seen.",
    "Other operators' namespaces are counted and not named as vital: your own cluster may need more than these.",
]


def exit_code(report: dict[str, Any]) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(report["verdict"]), 5)


def text(report: dict[str, Any]) -> str:
    lines = [f"kube-noob policy outage: {report['verdict']}", f"  read from: {report['source']}"]
    if not report["webhooks"] and report["verdict"] == "ok":
        lines.append("no admission webhook is configured")
    # Rows that say the same thing about the same program are one entry: Kyverno alone writes several.
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for r in sorted(report["webhooks"], key=lambda r: (not r["atRisk"], r["state"] != "down", r["backend"])):
        key = (r["backend"], r["state"], r["whenDown"], tuple(r["refuses"]), tuple(r["notSure"]))
        groups.setdefault(key, []).append(r)
    for rows in groups.values():
        r = rows[0]
        mark = "RISK" if r["atRisk"] else "ok  " if not r["notSure"] and r["state"] != "unknown" else "?   "
        lines.append(f"{mark} {r['backend']}: {r['state']}" + (f" ({r['why']})" if r["why"] else ""))
        objects = list(dict.fromkeys(x["object"] for x in rows))
        lines.append(
            f"  webhooks: {', '.join(objects[:4])}{f' and {len(objects) - 4} more' if len(objects) > 4 else ''}"
        )
        now = r["state"] == "down"
        if r["whenDown"] == "refuses":
            lines.append(f"  {'NOW the' if now else 'if it is down, the'} API server refuses everything it matches:")
            lines.extend(f"    - {x}" for x in r["refuses"])
            if not r["refuses"]:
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
        if r["locks"]:
            kind, _, name = r["object"].partition(" ")
            lines.append(f"  if you are locked out now: kubectl delete {kind.lower()} {name}")
    for g in report["loops"]:
        lines.append(f"RISK {' and '.join(g)} each refuse the other's pods: after a full restart neither can start")
    for title, rows_ in (("not determined", report["notDetermined"]), ("limits", report["limits"])):
        if rows_:
            lines.append(f"{title}:")
            lines.extend(f"  - {x}" for x in rows_[:12])
            if len(rows_) > 12:
                lines.append(f"  - and {len(rows_) - 12} more (--format json lists all of them)")
    return "\n".join(lines)
