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

import shlex
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import guards, limits
from kube_noob.containment.guardrails import _config_maps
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
_CHANGE = ("update", "patch", "delete", "deletecollection")
_ENFORCE = "pod-security.kubernetes.io/enforce"
_ROOT_CA = "kube-root-ca.crt"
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
    ("admissionregistration.k8s.io", "ValidatingAdmissionPolicy"): (guards.VAP, "validatingadmissionpolicies"),
    ("admissionregistration.k8s.io", "ValidatingAdmissionPolicyBinding"): (
        guards.VAP,
        "validatingadmissionpolicybindings",
    ),
    ("platform.stackrox.io", "SecuredCluster"): (guards.RHACS, "securedclusters"),
}
_HOOKS = {
    "ValidatingWebhookConfiguration": "validatingwebhookconfigurations",
    "MutatingWebhookConfiguration": "mutatingwebhookconfigurations",
}
#: Users and groups that are the control plane itself.
_SYSTEM = ("system:kube-", "system:apiserver", "system:aggregator", "system:monitoring", "system:bootstrappers")
_SYSTEM_NAMES = frozenset({"system:masters", "system:volume-scheduler", "system:admin"})

_LIMITS = [
    "It reads rights, and not whether anybody used them: `posture contain --audit-log` reads that.",
    "An exception to a policy, a setting kept in a tool's own console and a right over an operator that installs the "
    "tool switch it off as well, and are not followed.",
    "Whoever controls a node can stop the sensor on that node: `posture one-node` says what a node gives.",
    "Deleting a sensor's pod again and again blinds it for moments and is not counted.",
]


@dataclass(frozen=True)
class Switch:
    """One object that a tool stops with."""

    tool: str
    what: str  # "DaemonSet falco/falco"
    namespace: str  # "" for an object of the whole cluster
    group: str
    resource: str
    name: str
    verbs: tuple[str, ...] = _CHANGE


@dataclass
class _Tools:
    switches: list[Switch] = field(default_factory=list)
    #: The accounts a tool runs as, which hold its switches because they have to
    own: set[Account] = field(default_factory=set)
    namespaces: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))  # namespace -> its tools

    def names(self) -> list[str]:
        return sorted({s.tool for s in self.switches})


def _group(o: Obj) -> str:
    api = str(o.get("apiVersion") or "")
    return api.split("/", maxsplit=1)[0] if "/" in api else ""


def _shared(ns: str) -> bool:
    """A namespace that holds more than one tool's workloads, so being in it makes nobody part of the tool."""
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


def find_tools(objects: Iterable[Obj]) -> _Tools:
    out = _Tools()
    objects = list(objects)
    for o in objects:
        ns, name, kind = ap._ns(o), ap._name(o), str(o.get("kind"))
        if runs := _runs(o):
            tool, resource = runs
            out.namespaces[ns].add(tool)
            out.own.add((ns, _runs_as(ap._get(o, "spec", "template", "spec") or {})))
            out.switches.append(Switch(tool, f"{kind} {ns}/{name}", ns, "apps", resource, name))
            if resource == "deployments":
                scale = Switch(tool, f"{kind} {ns}/{name}", ns, "apps", "deployments/scale", name, ("update", "patch"))
                out.switches.append(scale)
            for cm in sorted(set(_config_maps(o)) - {_ROOT_CA}) if resource == "daemonsets" else ():
                out.switches.append(Switch(tool, f"ConfigMap {ns}/{cm}", ns, "", "configmaps", cm))
        elif held := _POLICIES.get((_group(o), kind)):
            tool, resource = held
            space = str(ap._get(o, "metadata", "namespace") or "")
            out.switches.append(
                Switch(tool, f"{kind} {f'{space}/' if space else ''}{name}", space, _group(o), resource, name)
            )
        elif _group(o) == "constraints.gatekeeper.sh":
            out.switches.append(Switch(guards.GATEKEEPER, f"{kind} {name}", "", _group(o), kind.lower(), name))
        elif kind == "Namespace" and ap._labels(o).get(_ENFORCE) in ("baseline", "restricted"):
            change = ("update", "patch")
            out.switches.append(
                Switch(POD_SECURITY, f"the label on Namespace {name}", "", "", "namespaces", name, change)
            )
    for o in objects:  # a webhook is a tool's when it asks a Service beside the tool
        if resource := _HOOKS.get(str(o.get("kind")), ""):
            spaces = {str(ap._get(h, "clientConfig", "service", "namespace")) for h in ap._list(o.get("webhooks"))}
            for tool in sorted({t for ns in spaces for t in out.namespaces.get(ns, ())}):
                what = f"{o['kind']} {ap._name(o)}"
                out.switches.append(Switch(tool, what, "", "admissionregistration.k8s.io", resource, ap._name(o)))
    for ns, tools in sorted(out.namespaces.items()):
        for tool in sorted(tools):
            out.switches.append(Switch(tool, f"Namespace {ns}", "", "", "namespaces", ns, ("delete",)))
    return out


def _holds(r: _Rights, s: Switch) -> ap.Grant | None:
    found = r.find(s.namespace, s.group, s.resource, *s.verbs)
    return found[0] if found and (not found[1] or s.name in found[1]) else None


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


@dataclass
class _Search:
    cluster: _Cluster
    tools: _Tools
    held: dict[tuple[tuple[int, ...], str], dict[str, tuple[Switch, ap.Grant]]] = field(default_factory=dict)

    def direct(self, a: Account) -> dict[str, tuple[Switch, ap.Grant]]:
        """tool -> the first switch of it that the account holds by its own rights, with the grant."""
        key = self.cluster._key(a)
        if key not in self.held:
            limits.check_time("asking an account for the switches")
            parts = [self.cluster._of_binding(*x) for x in self.cluster._bindings(*key)]
            r = _Rights(x for rules, _ in parts for x in rules)
            out: dict[str, tuple[Switch, ap.Grant]] = {}
            for s in self.tools.switches:
                if s.tool not in out and (g := _holds(r, s)):
                    out[s.tool] = s, g
            self.held[key] = out
        return self.held[key]

    def walk(self, start: Account, allow: frozenset[str] = frozenset()) -> tuple[dict[str, _Hold], list[ap.Gap]]:
        """tool -> how it is switched off, and the roles on the way that are not in the files."""
        came: dict[Account, tuple[Account, Way] | None] = {start: None}
        found: dict[str, _Hold] = {}
        gaps: list[ap.Gap] = []
        spent: set[tuple[str, bool]] = set()
        every = set(self.tools.names())
        todo = deque([start])
        while todo and every - set(found):
            a = todo.popleft()
            whole, inside, unknown = self.cluster.of(a)
            gaps += unknown
            steps, at = [], came[a]
            while at is not None:
                steps.append(at)
                at = came[at[0]]
            if whole and not whole[0].secrets:
                for tool in every - set(found):
                    found[tool] = _Hold(steps[::-1], a, whole[0].does, whole[0].evidence)
                break
            for tool, (s, g) in self.direct(a).items():
                found.setdefault(tool, _Hold(steps[::-1], a, f"may {_verbs(s)} {s.what}", _said(g)))
            for w in inside:
                if w.unless and w.unless not in allow:
                    continue
                if not w.account:
                    if {(w.namespace, w.running), (w.namespace, False), ("", w.running), ("", False)} & spent:
                        continue
                    spent.add((w.namespace, w.running))
                for b in self.cluster.given(w):
                    if b not in came:
                        came[b] = (a, w)
                        todo.append(b)
        return found, gaps


def _control_plane(a: Account, cluster: _Cluster) -> bool:
    if a[0] in (GROUP, USER):
        return a[1] in _SYSTEM_NAMES or a[1].startswith(_SYSTEM)
    own, _ = cluster._key(a)
    names = [ap._name(cluster.bindings[i]) for i in own]
    # Every cluster binds a controller's account under the controller's name. One with another binding is judged.
    others = [n for n in names if not n.startswith("system:")]
    return a[0] == "kube-system" and f"system:controller:{a[1]}" in names and not others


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
        if kind in (GROUP, USER) and not name.startswith(("system:serviceaccount:", "system:node:")):
            everyone.add((kind, name))
    findings: list[dict[str, Any]] = []
    asks: dict[str, set[str]] = defaultdict(set)
    admins, system, own = [], [], []
    unsettled = read.unsettled
    for a in sorted(everyone):
        who = _label(a)
        held, gaps = search.walk(a) if tools.switches else ({}, [])
        if a in tools.own or (a[0] in tools.namespaces and not _shared(a[0])):
            own += [who] if held else []
            continue
        if _control_plane(a, cluster):
            system += [who] if held else []
            continue
        whole = cluster.of(a)[0]
        if a[0] in (GROUP, USER) and whole and not whole[0].secrets:
            admins.append(who)
            continue
        if held:
            findings.append(_finding(a, held, read))
        for q in _QUESTIONS if set(held) != set(tools.names()) else ():
            if set(search.walk(a, frozenset([q]))[0]) - set(held):
                asks[q].add(who)
        if set(held) != set(tools.names()):
            for g in {(g.binding, g.role_ref): g for g in gaps}.values():
                unsettled.append((f"{who}:{g.role_ref}", f"what {who} may do: {g.reason} ({g.binding})"))
    for q, whose in sorted(asks.items()):
        unsettled.append((q, f"{_some(sorted(whose))} {_QUESTIONS[q]}"))
    if not tools.switches:
        unsettled.append(("no-tool", "the files hold no security tool this reads, so there is nothing to switch off"))
    read.missing(cluster)
    notes = []
    for names, text in (
        (admins, "administer the whole cluster, and so these tools too: keep that list short"),
        (own, "belong to a tool and hold its switches because they have to"),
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
    wide = a[1] in ("system:authenticated", "system:unauthenticated", "system:serviceaccounts", "system:anonymous")
    return {
        "account": _label(a),
        "severity": "high" if workloads or wide else "medium",
        "runs": runs,
        "tools": sorted(held),
        "ways": ways,
        "fix": "Take the right away, or limit it to the namespaces and names it is for",
    }


def _verbs(s: Switch) -> str:
    if s.verbs == ("delete",):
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
