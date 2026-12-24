"""``kube-noob posture one-node``: what somebody who takes one node gets (G622).

Whoever escapes a container onto its node reads the token of every pod there. So the cost of one escape is not the pod
it started in: it is every ServiceAccount with a pod on that node. A DaemonSet has a pod on all of them, and when its
account can take the cluster, one escape on any node is the cluster.

This reads the exported pods, workloads and RBAC and says which accounts on worker nodes take the cluster, how, and on
how many nodes they are. "Take the cluster" is one of a short list of rights, each checked with everything it needs:
``bind`` without the right to create a binding gives nothing, and so does ``escalate`` without the right to change a
role. A right inside one namespace is followed: creating pods in ``kube-system`` runs one as any account there.

It asks the RBAC reading ``posture reach`` uses (`attack_paths._role_book`), so the two read a role the same way.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.grants import malformed_rule, resource_matches
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Account = tuple[str, str]  # namespace, name
#: Every node's own identity is in this group, so what is bound to it is on every node.
NODES_GROUP = "system:nodes"
NODES: Account = ("", NODES_GROUP)
_CONTROL_PLANE = ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master")
_RBAC = "rbac.authorization.k8s.io"
_CLIENT_SIGNERS = ("kubernetes.io/kube-apiserver-client", "kubernetes.io/*")
#: Workloads whose template names the account its pods run as, with their API group.
_TEMPLATES = (
    ("apps", "deployments"),
    ("apps", "daemonsets"),
    ("apps", "statefulsets"),
    ("apps", "replicasets"),
    ("batch", "jobs"),
    ("batch", "cronjobs"),
    ("", "replicationcontrollers"),
)
_WRITE = ("create", "update", "patch")

_LIMITS = [
    "It counts tokens. The Secrets that pods on a node mount, and the images it holds, are lost with it as well.",
    "Rights over an operator's own objects, such as an Argo CD Application, can lead to the cluster and are not "
    "followed. Neither is a right to act as one named user.",
    "It does not say how likely an escape is: `kube-noob posture scan` ranks the workloads that can reach their node.",
]


@dataclass(frozen=True)
class Way:
    """One right, and what it gives."""

    does: str  # "may create pods in kube-system"
    evidence: str
    #: "" when it takes the cluster by itself, else the namespace whose accounts it gives.
    namespace: str = ""
    #: In that namespace, only the accounts of pods that run, and not every account.
    running: bool = False
    #: The one account it gives, for a token Secret or a named account.
    account: Account | None = None
    #: It reads every Secret, and does not take the cluster by that alone.
    secrets: bool = False


@dataclass
class _Rights:
    grants: list[ap.Grant]
    gaps: list[ap.Gap]

    def scopes(self) -> list[str]:
        """Where it has any right: "" is the whole cluster."""
        return sorted({"" if g.cluster else g.namespace for g in self.grants})

    def find(self, ns: str, group: str, resource: str, *verbs: str) -> tuple[ap.Grant, frozenset[str]] | None:
        """The grant that lets it do one of ``verbs`` there, and the names it is limited to (none: not limited).
        One without names is preferred. ``create`` cannot be limited by name, as the name is not known yet, so a rule
        that names objects does not grant it, except on a subresource."""
        limited: tuple[ap.Grant, frozenset[str]] | None = None
        for g in self.grants:
            if not g.cluster and g.namespace != ns:
                continue
            rule = g.rule
            groups, resources = ap._strs(rule.get("apiGroups")), ap._strs(rule.get("resources"))
            if not groups & {group, "*"} or not resource_matches(resources, resource):
                continue
            has = ap._strs(rule.get("verbs"))
            names = frozenset(ap._strs(rule.get("resourceNames")))
            held = [v for v in verbs if v in has or "*" in has]
            if names and "/" not in resource:
                held = [v for v in held if v != "create"]
            if not held:
                continue
            if not names:
                return g, names
            limited = limited or (g, names)
        return limited

    def all(self, ns: str, group: str, resource: str, *verbs: str) -> ap.Grant | None:
        """The same, for a right over every object there."""
        found = self.find(ns, group, resource, *verbs)
        return found[0] if found and not found[1] else None


def _said(*grants: ap.Grant) -> str:
    return "; and ".join(dict.fromkeys(g.evidence for g in grants))


def _as_bound(book: Any, role: str, ns: str) -> _Rights:
    """What a role gives whoever binds it to themselves: everywhere for ``ns`` "", else there."""
    rules = [x for x in book.get(role) or [] if not malformed_rule(x)]
    return _Rights([ap.Grant(x, not ns, ns, f"{role} rules[{i}]", role) for i, x in enumerate(rules)], [])


def _cluster_ways(r: _Rights, book: Any, bound: bool = False) -> Iterator[Way]:
    """The rights over the whole cluster that take it."""
    full = [
        g
        for g in r.grants
        if g.cluster and all("*" in ap._strs(g.rule.get(k)) for k in ("apiGroups", "resources", "verbs"))
        if not g.rule.get("resourceNames")
    ]
    if full:
        yield Way("may do anything in the cluster", _said(full[0]))
        return
    bind = r.find("", _RBAC, "clusterroles", "bind")
    if bind and (g := r.all("", _RBAC, "clusterrolebindings", *_WRITE)):
        if not bind[1]:
            yield Way("may bind itself to cluster-admin", _said(bind[0], g))
        for name in sorted(bind[1]) if not bound else ():
            for w in _cluster_ways(_as_bound(book, f"ClusterRole/{name}", ""), book, bound=True):
                does = f"may bind itself to ClusterRole {name}, and then {w.does}"
                yield replace(w, does=does, evidence=f"{_said(bind[0], g)}; and {w.evidence}")
    if (raised := r.all("", _RBAC, "clusterroles", "escalate")) and (
        g := r.all("", _RBAC, "clusterroles", "update", "patch")
    ):
        yield Way("may add any right to a ClusterRole", _said(raised, g))
    group = r.find("", "", "groups", "impersonate")
    beside = r.find("", "", "users", "impersonate") or r.find("", "", "serviceaccounts", "impersonate")
    if g := r.all("", "", "users", "impersonate"):
        yield Way("may act as any user (impersonate)", _said(g))
    elif group and beside and (not group[1] or "system:masters" in group[1]):  # a group needs a user beside it
        yield Way("may act as a member of system:masters (impersonate)", _said(group[0], beside[0]))
    if g := r.all("", "", "nodes/proxy", "get", "create"):
        yield Way("may run commands in every pod through the kubelets (nodes/proxy)", _said(g))
    if g := r.all("", "admissionregistration.k8s.io", "mutatingwebhookconfigurations", *_WRITE):
        yield Way("may put a webhook in front of the API server that rewrites every new pod", _said(g))
    certificates = "certificates.k8s.io"
    asks = r.all("", certificates, "certificatesigningrequests", "create")
    approves = r.all("", certificates, "certificatesigningrequests/approval", "update", "patch")
    signer = r.find("", certificates, "signers", "approve")
    if asks and approves and signer and (not signer[1] or signer[1] & set(_CLIENT_SIGNERS)):
        yield Way("may issue itself a certificate of any user", _said(asks, approves, signer[0]))
    if g := r.all("", "", "secrets", "get", "list", "watch"):
        yield Way("may read every Secret in the cluster", _said(g), secrets=True)


def _namespace_ways(
    r: _Rights, ns: str, tokens: dict[tuple[str, str], str], book: Any, bound: bool = False
) -> Iterator[Way]:
    """The rights in one namespace ("": in all of them) that give another account's token."""
    where = f"in {ns}" if ns else "in every namespace"
    if g := r.all(ns, "", "pods", "create"):
        yield Way(f"may create pods {where}, as any ServiceAccount there", _said(g), ns)
    for group, kind in _TEMPLATES:
        if g := r.all(ns, group, kind, *_WRITE):
            yield Way(f"may create or change {kind} {where}, as any ServiceAccount there", _said(g), ns)
            break
    if found := r.find(ns, "", "serviceaccounts/token", "create"):
        g, names = found
        if not names:
            yield Way(f"may ask for a token of any ServiceAccount {where}", _said(g), ns)
        elif ns:
            for name in sorted(names):
                yield Way(f"may ask for a token of {ns}/{name}", _said(g), ns, account=(ns, name))
    if found := r.find(ns, "", "serviceaccounts", "impersonate"):
        g, names = found
        if not names:
            yield Way(f"may act as any ServiceAccount {where} (impersonate)", _said(g), ns)
        elif ns:
            for name in sorted(names):
                yield Way(f"may act as {ns}/{name} (impersonate)", _said(g), ns, account=(ns, name))
    for resource, does in (
        ("pods/exec", "run commands in"),
        ("pods/attach", "attach to"),
        ("pods/ephemeralcontainers", "add a container to"),
        ("pods", "change the image of"),
    ):
        verbs = ("create",) if resource in ("pods/exec", "pods/attach") else ("update", "patch")
        if g := r.all(ns, "", resource, *verbs):
            yield Way(f"may {does} running pods {where}", _said(g), ns, running=True)
            break
    if g := r.all(ns, _RBAC, "rolebindings", *_WRITE):
        for kind in ("ClusterRole", "Role") if not bound else ():
            bind = r.find(ns, _RBAC, f"{kind.lower()}s", "bind")
            if bind and not bind[1] and kind == "ClusterRole":
                yield Way(f"may give itself any right {where}", _said(bind[0], g), ns)
                break
            if not bind or (kind == "Role" and not ns):
                continue
            prefix = f"Role/{ns}/" if kind == "Role" else "ClusterRole/"
            for role in [f"{prefix}{n}" for n in sorted(bind[1])] or [x for x in book.rules if x.startswith(prefix)]:
                for w in _namespace_ways(_as_bound(book, role, ns), ns, tokens, book, bound=True):
                    does = f"may bind itself to {role} {where}, and then {w.does}"
                    yield replace(w, does=does, evidence=f"{_said(bind[0], g)}; and {w.evidence}")
    if (raised := r.all(ns, _RBAC, "roles", "escalate")) and (g := r.all(ns, _RBAC, "roles", *_WRITE)):
        yield Way(f"may add any right to a Role {where}", _said(raised, g), ns)
    if found := r.find(ns, "", "secrets", "get", "list", "watch"):
        g, names = found
        for (held, secret), account in sorted(tokens.items()):
            if held == (ns or held) and account and (not names or secret in names):
                yield Way(f"may read Secret {held}/{secret}, a token", _said(g), held, account=(held, account))


@dataclass
class _Cluster:
    inv: ap.Inventory
    book: Any
    #: namespace -> the accounts known to be there, and those a pod runs as
    accounts: dict[str, set[str]]
    running: dict[str, set[str]]
    #: The ClusterRoles read from a cluster, which gives every object a uid
    stored: frozenset[str] = frozenset()
    #: account -> its rights
    held: dict[Account, _Rights] = field(default_factory=dict)
    ways: dict[Account, tuple[list[Way], list[Way]]] = field(default_factory=dict)

    def rights(self, a: Account) -> _Rights:
        if a not in self.held:
            gaps: list[ap.Gap] = []
            grants = (
                _group_grants(self.inv, self.book, gaps)
                if a == NODES
                else ap._grants(self.inv, *a, gaps=gaps, book=self.book)
            )
            self.held[a] = _Rights(grants, [g for g in gaps if not self._settled(g)])
        return self.held[a]

    def _settled(self, g: ap.Gap) -> bool:
        """The control plane writes an aggregated role's rules into it, so one read from a cluster has them all."""
        return g.role_ref in self.stored and g.reason.startswith(f"{g.role_ref} aggregates the rules")

    def of(self, a: Account) -> tuple[list[Way], list[Way]]:
        if a not in self.ways:
            r = self.rights(a)
            whole = sorted(_cluster_ways(r, self.book), key=lambda w: w.secrets)
            tokens = self.inv.legacy_accounts
            inside = [w for ns in r.scopes() for w in _namespace_ways(r, ns, tokens, self.book)]
            self.ways[a] = whole, inside
        return self.ways[a]

    def given(self, w: Way) -> list[Account]:
        """The accounts a right gives."""
        if w.account:
            return [w.account]
        held = self.running if w.running else self.accounts
        spaces = [w.namespace] if w.namespace else sorted(held)
        return [(ns, name) for ns in spaces for name in sorted(held.get(ns, ()))]

    def takes(self, start: Account) -> tuple[list[tuple[Account, Way]], list[ap.Gap]]:
        """The shortest chain of (account, what it does) that ends with the cluster, else the shortest one that ends
        with every Secret, or none; and every binding on the way whose role the input does not show."""
        came: dict[Account, tuple[Account, Way] | None] = {start: None}
        gaps: list[ap.Gap] = []
        spent: set[tuple[str, bool]] = set()
        secrets: list[tuple[Account, Way]] = []
        todo = deque([start])
        while todo:
            a = todo.popleft()
            whole, inside = self.of(a)
            if whole and not (whole[0].secrets and secrets):
                chain, at = [(a, whole[0])], came[a]
                while at is not None:
                    chain.append(at)
                    at = came[at[0]]
                if not whole[0].secrets:
                    return chain[::-1], []
                secrets = chain[::-1]
            gaps += self.rights(a).gaps
            for w in inside:
                if not w.account:
                    if {(w.namespace, w.running), (w.namespace, False), ("", w.running), ("", False)} & spent:
                        continue
                    spent.add((w.namespace, w.running))
                for b in self.given(w):
                    if b not in came:
                        came[b] = (a, w)
                        todo.append(b)
        return secrets, gaps


def _group_grants(inv: ap.Inventory, book: Any, gaps: list[ap.Gap]) -> list[ap.Grant]:
    """What is bound to the group every node is in. The API server gives a node its own rights without a binding, and
    only over what its pods use, so a binding here is in addition to them."""
    out = []
    for b in inv.of("RoleBinding", "ClusterRoleBinding"):
        subjects = [s for s in ap._list(b.get("subjects")) if isinstance(s, dict)]
        if not [s for s in subjects if s.get("kind") == "Group" and s.get("name") == NODES_GROUP]:
            continue
        cluster = b.get("kind") == "ClusterRoleBinding"
        raw = b.get("roleRef")
        ref: Obj = raw if isinstance(raw, dict) else {}
        ns = "" if cluster else ap._ns(b)
        role = f"Role/{ns}/{ref.get('name')}" if ref.get("kind") == "Role" else f"ClusterRole/{ref.get('name')}"
        rules = book.get(role)
        if rules is None or [r for r in rules if malformed_rule(r)]:
            gaps.append(ap.Gap(ap._ref(b), f"Group {NODES_GROUP}", "subjects", role, f"{role} is not in the input"))
            continue
        for i, rule in enumerate(rules):
            out.append(ap.Grant(rule, cluster, ns, f"{ap._ref(b)} -> {role} rules[{i}]", role))
    return out


@dataclass
class _Held:
    """Where one account's token is."""

    workloads: set[str] = field(default_factory=set)
    nodes: set[str] = field(default_factory=set)
    #: A DaemonSet none of whose pods is in the files, so on every node it may run on.
    everywhere: bool = False


def _live(o: Obj) -> bool:
    return o.get("kind") == "Pod" and bool(ap._get(o, "spec", "nodeName"))


def _idle(o: Obj, live: bool) -> bool:
    """A workload none of whose pods is in the files and that has none: asked for none, or done."""
    kind = o.get("kind")
    if kind == "Pod":
        return live
    done = kind == "Job" and bool(ap._get(o, "status", "completionTime"))
    return done or ap._get(o, "spec", "replicas") == 0


def _owner(o: Obj, present: dict[tuple[str, str, str], Obj]) -> str:
    """The workload a pod belongs to, as far up as the files show."""
    for _ in range(5):
        refs = ap.controller_refs(o)
        if not refs:
            return ap._ref(o)
        kind, name = str(refs[0].get("kind")), str(refs[0].get("name"))
        up = present.get((kind, ap._ns(o), name))
        if up is None:
            return f"{kind}/{ap._ns(o)}/{name}"
        o = up
    return ap._ref(o)


def _tokens(site: Any, inv: ap.Inventory, off: set[Account]) -> list[ap.Mount]:
    """The tokens a pod holds. A pod that runs shows what was mounted, so nothing is assumed of it."""
    found = ap._tokens(off, site.obj, site.spec, site, inv.legacy_accounts)
    if _live(site.obj):
        found = [m for m in found if not m.at.endswith(("serviceAccountName", "serviceAccount"))]
    return found


def _chain_text(chain: list[tuple[Account, Way]]) -> str:
    out = []
    for i, (a, w) in enumerate(chain):
        out.append(w.does if not i else f"so it becomes {a[0]}/{a[1]}, which {w.does}")
    return ", ".join(out)


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    """``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    docs = [d.data for _, held in files for d in held if isinstance(d.data, dict)]
    inv = ap.Inventory.from_documents(docs)
    unsettled: list[tuple[str, str]] = []
    notes: list[str] = []
    nodes = {ap._name(o): ap._labels(o) for o in docs if o.get("kind") == "Node" and o.get("apiVersion") == "v1"}
    control = {n for n, labels in nodes.items() if set(labels) & set(_CONTROL_PLANE)}
    if nodes and control == set(nodes):
        control = set()  # a cluster that runs its workloads there
        notes.append("Every node is a control-plane node, so all of them are counted")
    workers = set(nodes) - control

    sites = ap._sites(inv)
    present = {(str(s.obj.get("kind")), ap._ns(s.obj), ap._name(s.obj)): s.obj for s in sites}
    ended = {"Succeeded", "Failed"}
    live = [s for s in sites if _live(s.obj) and ap._get(s.obj, "status", "phase") not in ended]
    runs = {id(s) for s in live}
    shown = {_owner(s.obj, present) for s in live}
    off = ap._Index.build(inv, [], []).no_automount
    held: dict[Account, _Held] = defaultdict(_Held)
    running: dict[str, set[str]] = defaultdict(set)
    other_audience = 0
    for s in sites:
        spec, ns = s.spec, ap._ns(s.obj)
        running[ns].add(str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"))
        alive = _live(s.obj)
        owner = _owner(s.obj, present)
        if (alive and id(s) not in runs) or (not alive and (owner in shown or _idle(s.obj, bool(live)))):
            continue  # over, or its pods are in the files and say more
        selector = s.spec.get("nodeSelector")
        chosen = {str(k) for k in selector} if isinstance(selector, dict) else set()
        if not alive and chosen & set(_CONTROL_PLANE):
            continue
        node = str(ap._get(s.obj, "spec", "nodeName") or "") if alive else ""
        if node in control:
            continue
        for m in _tokens(s, inv, off):
            if m.audience:
                other_audience += 1
                continue
            if m.unknown:
                unsettled.append((f"{owner}:token", f"{owner}: {m.unknown}"))
            at = held[ns, m.service_account]
            at.workloads.add(owner)
            if node:
                at.nodes.add(node)
            elif s.obj.get("kind") == "DaemonSet" and chosen <= {"kubernetes.io/os", "kubernetes.io/arch"}:
                at.everywhere = True
    seen_nodes = {str(ap._get(s.obj, "spec", "nodeName")) for s in live}
    workers |= seen_nodes - control

    accounts: dict[str, set[str]] = defaultdict(set)
    objects = {(ap._ns(o), ap._name(o)) for o in inv.of("ServiceAccount")}
    bindings = inv.of("RoleBinding", "ClusterRoleBinding")
    for b in bindings:
        for subject in ap._list(b.get("subjects")):
            if isinstance(subject, dict) and subject.get("kind") == "ServiceAccount":
                ns = str(subject.get("namespace") or ap._ns(b))
                accounts[ns].add(str(subject.get("name")))
    for ns, names in running.items():
        accounts[ns] |= names
    for ns, name in objects:
        accounts[ns].add(name)
    if objects:  # a binding can name an account that does not exist: nobody can run as it
        exist = {ns for ns, _ in objects}
        accounts = {ns: {n for n in names if ns not in exist or (ns, n) in objects} for ns, names in accounts.items()}
    stored = frozenset(f"ClusterRole/{ap._name(o)}" for o in inv.of("ClusterRole") if ap._get(o, "metadata", "uid"))
    cluster = _Cluster(inv, ap._role_book(inv), dict(accounts), dict(running), stored)

    if [s for s in [NODES] if cluster.rights(s).grants or cluster.rights(s).gaps]:
        held[NODES].everywhere = True
        held[NODES].workloads.add("every node's own identity")
    findings = []
    for a in sorted(held):
        at = held[a]
        chain, gaps = cluster.takes(a)
        who = NODES_GROUP if a == NODES else f"{a[0]}/{a[1]}"
        if chain:
            findings.append(_finding(who, at, chain, workers))
            if not chain[-1][1].secrets:
                continue
        for g in {(g.binding, g.role_ref): g for g in gaps}.values():
            unsettled.append((f"{who}:{g.role_ref}", f"what {who} can become: {g.reason} ({g.binding})"))

    if not [b for b in bindings if b.get("kind") == "ClusterRoleBinding"]:
        unsettled.append(("bindings", "no ClusterRoleBinding is in the files, and every cluster has some: export them"))
    if not [b for b in bindings if b.get("kind") == "RoleBinding"]:
        unsettled.append(("bindings", "no RoleBinding is in the files, and every cluster has some: export them"))
    if not sites:
        unsettled.append(("pods", "no pod and no workload is in the files, so whose tokens are on a node is not known"))
    elif not live:
        notes.append("No running pod is in the files, so on how many nodes a workload runs is not known")
    for n in sorted(set(nodes) - control - seen_nodes) if live else ():
        unsettled.append((f"{n}:pods", f"no pod of node {n} is in the files, and every node runs some"))
    for line in dict.fromkeys([*inv.refused, *inv.rbac_unread]):
        unsettled.append(("unread", line))
    for name in sorted(inv.unplaced):
        if name.split("/")[0] in {*ap.WORKLOAD_KINDS, "RoleBinding", "Role", "ServiceAccount"}:
            unsettled.append((f"unplaced:{name}", f"{name} has no namespace, so whose it is is not known"))
    if not nodes and live:
        notes.append("No Node is in the files, so pods on control-plane nodes are counted too")
    if other_audience:
        notes.append(f"{other_audience} token(s) made for another audience than the API server are not counted")
    findings.sort(key=lambda f: (f["gives"] != "the cluster", not f["everyNode"], -len(f["nodes"]), f["account"]))
    return _answer(findings, unsettled, notes, workers, set(accepted), visible)


def _finding(who: str, at: _Held, chain: list[tuple[Account, Way]], workers: set[str]) -> dict[str, Any]:
    on = sorted(at.nodes)
    every = at.everywhere or bool(len(workers) > 1 and set(on) >= workers)
    if at.everywhere:
        where = "on every node it may run on"
    elif on:
        where = f"on {len(on)} of {len(workers)} node{'s' if len(workers) != 1 else ''}"
    else:
        where = "on each node that runs it"
    named = sorted(at.workloads)
    if who == NODES_GROUP:
        fix = f"Delete the binding to the group {NODES_GROUP}: the API server gives a node the rights it needs itself"
    elif every:
        fix = (
            "Give the part that needs this right its own Deployment and account, and leave the pod on every node "
            "without it"
        )
    else:
        fix = "Narrow the right, or keep these pods on nodes that run nothing exposed (a taint and a node selector)"
    return {
        "account": who,
        "gives": "every Secret" if chain[-1][1].secrets else "the cluster",
        "everyNode": every,
        "where": where,
        "nodes": on,
        "workloads": named,
        "how": _chain_text(chain),
        "steps": [
            {"account": NODES_GROUP if a == NODES else f"{a[0]}/{a[1]}", "does": w.does, "evidence": w.evidence}
            for a, w in chain
        ],
        "fix": fix,
    }


def _answer(
    findings: list[dict[str, Any]],
    unsettled: list[tuple[str, str]],
    notes: list[str],
    workers: set[str],
    asked: set[str],
    visible: Any,
) -> dict[str, Any]:
    known = {f["account"] for f in findings} | {k for k, _ in unsettled}
    unknown = [("", f"nothing here is accepted as {a}: give it exactly as the report prints it") for a in asked - known]
    take = asked & known
    rows = [{**f, "accepted": f["account"] in take} for f in findings]
    rows.sort(key=lambda f: f["accepted"])
    counted = [f for f in rows if not f["accepted"]]
    left = [*sorted(unknown), *dict.fromkeys((k, w) for k, w in unsettled if k not in take)]
    whole = [f for f in counted if f["gives"] == "the cluster"]
    lost = {n for f in whole for n in f["nodes"]}
    verdict = "one-node-is-enough" if whole else "one-node-reads-every-secret" if counted else ""

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: dict[str, Any] = clean(
        {
            "verdict": verdict or ("not-determined" if left else "ok"),
            "nodes": len(workers),
            "nodesThatGiveTheCluster": len(workers) if [f for f in whole if f["everyNode"]] else len(lost),
            "findings": rows,
            "notDetermined": [{"what": w, "acceptAs": k} for k, w in left],
            "acceptedUndetermined": [{"what": w} for k, w in dict.fromkeys(unsettled) if k in take],
            "notes": notes,
            "limits": _LIMITS,
        }
    )
    return answer


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "not-determined": 5}.get(str(r["verdict"]), 1)


def text(r: dict[str, Any]) -> str:
    lines = [f"kube-noob posture one-node: {r['verdict']}"]
    counted = [f for f in r["findings"] if not f["accepted"]]
    whole = [f for f in counted if f["gives"] == "the cluster"]
    if [f for f in whole if f["everyNode"]]:
        lines.append("whoever takes any one node takes the cluster")
    elif r["nodesThatGiveTheCluster"]:
        lines.append(f"{r['nodesThatGiveTheCluster']} of {r['nodes']} nodes give the cluster to whoever takes one")
    elif r["verdict"] == "ok":
        lines.append("no account on a worker node takes the cluster")
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else 'HIGH'} {f['account']} gives {f['gives']}")
        more = f" and {len(f['workloads']) - 3} more" if len(f["workloads"]) > 3 else ""
        lines.append(f"  {', '.join(f['workloads'][:3])}{more}, {f['where']}")
        lines.append(f"  it {f['how']}")
        lines += [f"    by {s['evidence']}" for s in f["steps"]]
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept '{f['account']}'"]
    if r["notDetermined"]:
        lines.append("not determined:")
        for x in r["notDetermined"]:
            lines.append(f"  - {x['what']}")
            if x["acceptAs"]:
                lines.append(f"    looked into and fine? --accept '{x['acceptAs']}'")
    for title, rows in (
        ("not determined, accepted with --accept and not counted", [x["what"] for x in r["acceptedUndetermined"]]),
        ("worth knowing, not counted", r["notes"]),
        ("limits", r["limits"]),
    ):
        if rows:
            lines.append(f"{title}:")
            lines += [f"  - {x}" for x in rows]
    return "\n".join(lines)
