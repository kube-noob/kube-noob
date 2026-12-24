"""``kube-noob posture one-node``: what somebody who takes one node gets (G622).

Whoever escapes a container onto its node reads the token of every pod there. So the cost of one escape is not the pod
it started in: it is every ServiceAccount with a pod on that node. A DaemonSet has a pod on all of them, and when its
account can take the cluster, one escape on any node is the cluster.

This reads the exported pods, workloads and RBAC and says which accounts on worker nodes take the cluster, how, and on
how many nodes they are. "Take the cluster" is one of a short list of rights, each checked with everything it needs:
``bind`` without the right to write a binding gives nothing, and so does ``escalate`` without the right to change a
role. A right inside one namespace is followed: creating pods in ``kube-system`` runs one as any account there.

It reads roles with the reader ``posture reach`` uses (`attack_paths._role_book`), so the two read one the same way.
What the files do not show is one of three things, and never a pass: a binding whose role is missing (a gap), an object
that could not be read, or a question whose answer decides about an account (`_QUESTIONS`).
"""

from __future__ import annotations

import re
import shlex
from collections import defaultdict, deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import limits
from kube_noob.audit.podspec import pod_templates
from kube_noob.grants import RBAC_GROUP, RoleBook, malformed_rule, resource_matches
from kube_noob.yamlio import Document

Obj = dict[str, Any]
#: (namespace, name) of a ServiceAccount, or (GROUP or USER, name): a namespace has no capital letter.
Account = tuple[str, str]
GROUP, USER = "Group", "User"
#: Every node's own identity is in this group, so what is bound to it is on every node.
NODES: Account = (GROUP, "system:nodes")
_MASTERS = "system:masters"  # the API server refuses this group nothing, binding or not
#: Whoever sends no credential
_NOBODY = {(USER, "system:anonymous"), (GROUP, "system:unauthenticated")}
_CONTROL_PLANE = {"node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master"}
#: OpenShift still serves roles and bindings under its older group.
_RBAC = (RBAC_GROUP, "authorization.openshift.io")
_CERTIFICATES = "certificates.k8s.io"
_WRITE = ("create", "update", "patch")
#: Workloads whose template names the account its pods run as: API group, resource, kind, and the verbs that set it.
_TEMPLATES = (
    ("apps", "deployments", "Deployment", _WRITE),
    ("apps", "daemonsets", "DaemonSet", _WRITE),
    ("apps", "statefulsets", "StatefulSet", _WRITE),
    ("apps", "replicasets", "ReplicaSet", _WRITE),
    ("batch", "cronjobs", "CronJob", _WRITE),
    ("batch", "jobs", "Job", ("create",)),  # a Job's template cannot be changed
    ("", "replicationcontrollers", "ReplicationController", _WRITE),
    ("apps.openshift.io", "deploymentconfigs", "DeploymentConfig", _WRITE),
)
#: The API server's own audiences, where it is started without others.
_OWN_AUDIENCES = {"", "https://kubernetes.default.svc", "https://kubernetes.default.svc.cluster.local"}

TOKEN_SECRETS, EXEC_BY_GET, ASKED_FOR = "token-secrets", "exec-by-get", "tokens-a-node-can-ask-for"
#: What the files can leave open and an account's answer can rest on.
_QUESTIONS = {
    TOKEN_SECRETS: "may read Secrets that could be the token of an account that takes the cluster. See which are: "
    "kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token",
    EXEC_BY_GET: "may get pods/exec, which opens a shell before Kubernetes 1.35, and the Nodes in the files do not "
    "settle the version",
    ASKED_FOR: "takes the cluster and its pods hold no token. Before Kubernetes 1.33 their node can ask for one, and "
    "the Nodes in the files do not settle the version",
}

_LIMITS = [
    "It counts tokens. The Secrets that pods on a node mount, and the images it holds, are lost with it as well.",
    "Whoever may create a pod can also try to put a privileged one on another node, and take that node. Pod Security "
    "or another admission rule decides, which this does not read: such a right is followed only to the accounts of "
    "its namespace.",
    "Rights over an operator's own objects, such as an Argo CD Application, and rights to register an API service or a "
    "validating webhook are not followed. A right to act as one named user counts what a binding gives that user, and "
    "not the groups its certificate may name.",
    "It does not say how likely an escape is: `kube-noob posture scan` ranks the workloads that can reach their node.",
]


@dataclass(frozen=True)
class Way:
    """One right, and what it gives."""

    does: str  # "may create pods in kube-system"
    evidence: str
    #: "" with no account: the whole cluster, for a way of `_cluster_ways`; every namespace, for one of
    #: `_namespace_ways`. Else the namespace whose accounts it gives.
    namespace: str = ""
    #: Only the accounts of pods that run and hold a token, and not every account.
    running: bool = False
    #: The one account it gives, for a token Secret or a named account.
    account: Account | None = None
    #: It reads every Secret, and does not take the cluster by that alone.
    secrets: bool = False
    #: The question of `_QUESTIONS` it rests on.
    unless: str = ""


@dataclass(frozen=True)
class _Rule:
    groups: frozenset[str]
    resources: set[str]
    verbs: frozenset[str]
    names: frozenset[str]
    grant: ap.Grant


def _rule(g: ap.Grant) -> _Rule:
    groups, verbs, names = (frozenset(ap._strs(g.rule.get(k))) for k in ("apiGroups", "verbs", "resourceNames"))
    return _Rule(groups, ap._strs(g.rule.get("resources")), verbs, names, g)


class _Rights:
    def __init__(self, held: Iterable[_Rule], gaps: Iterable[ap.Gap] = ()) -> None:
        self.gaps = list(gaps)
        #: namespace ("": the cluster) -> its rules
        self.rules: dict[str, list[_Rule]] = defaultdict(list)
        self.roles: set[tuple[str, str]] = set()  # (namespace or "", role) it is bound to
        for x in held:
            ns = "" if x.grant.cluster else x.grant.namespace
            self.roles.add((ns, x.grant.role_ref))
            self.rules[ns].append(x)

    def find(
        self, ns: str, group: str | tuple[str, ...], resource: str, *verbs: str
    ) -> tuple[ap.Grant, frozenset[str]] | None:
        """The grant that lets it do one of ``verbs`` there, and the names it is limited to (none: not limited).
        One without names is preferred, and else the names of every such grant are joined. ``create`` cannot be limited
        by name, as the name is not known yet, so a rule that names objects does not grant it, except on a
        subresource."""
        wanted = {"*", *((group,) if isinstance(group, str) else group)}
        first: ap.Grant | None = None
        named: set[str] = set()
        for r in (*self.rules.get("", ()), *(self.rules.get(ns, ()) if ns else ())):
            if not r.groups & wanted or not resource_matches(r.resources, resource):
                continue
            held = [v for v in verbs if v in r.verbs or "*" in r.verbs]
            if r.names and "/" not in resource:
                held = [v for v in held if v not in ("create", "deletecollection")]
            if not held:
                continue
            if not r.names:
                return r.grant, r.names
            first = first or r.grant
            named |= r.names
        return (first, frozenset(named)) if first else None

    def all(self, ns: str, group: str | tuple[str, ...], resource: str, *verbs: str) -> ap.Grant | None:
        """The same, for a right over every object there."""
        found = self.find(ns, group, resource, *verbs)
        return found[0] if found and not found[1] else None


def _said(*grants: ap.Grant) -> str:
    return "; and ".join(dict.fromkeys(g.evidence for g in grants))


def _label(a: Account) -> str:
    return f"{a[0].lower()} {a[1]}" if a[0] in (GROUP, USER) else f"{a[0]}/{a[1]}"


def _where(ns: str) -> str:
    return f"in {ns}" if ns else "in every namespace"


@dataclass
class _Cluster:
    inv: ap.Inventory
    book: RoleBook
    #: namespace -> the accounts known to be there, and those whose token a pod holds
    accounts: dict[str, set[str]]
    running: dict[str, set[str]]
    #: (namespace, pod) -> its account, for the pods that hold a token
    pods: dict[tuple[str, str], str]
    #: (kind, namespace, name) of the workloads in the files
    workloads: set[tuple[str, str, str]]
    #: namespace -> the accounts a binding names and that do not exist
    dangling: dict[str, set[str]]
    #: The minor versions of the kubelets in the files
    minors: set[int]
    #: How an account is bound (`_key`) -> its ways to the cluster, its ways to others, its gaps. Accounts bound alike
    #: share one, or a group bound in every namespace would cost each account all of them.
    ways: dict[tuple[tuple[int, ...], str], tuple[list[Way], list[Way], list[ap.Gap]]] = field(default_factory=dict)
    bound: dict[tuple[int, str], tuple[list[_Rule], list[ap.Gap]]] = field(default_factory=dict)
    behind: dict[tuple[str, bool, frozenset[str]], list[ap.Gap] | None] = field(default_factory=dict)

    def __post_init__(self) -> None:
        #: The ClusterRoles read from a cluster, which gives every object a uid
        self.stored = {f"ClusterRole/{ap._name(o)}" for o in self.inv.of("ClusterRole") if _uid(o)}
        self.any: list[Obj] = []  # bindings with a subject that cannot be read
        self.by_subject: dict[tuple[str, str, str], list[int]] = defaultdict(list)
        self.bindings = {id(b): b for b in self.inv.of("RoleBinding", "ClusterRoleBinding")}
        for i, b in self.bindings.items():
            subjects = b.get("subjects")
            if subjects is not None and not isinstance(subjects, list):
                self.any.append(b)
                continue
            readable = [x for x in subjects or () if ap._subject_readable(x)]
            if len(readable) < len(subjects or ()):
                self.any.append(b)
            for x in readable:
                ns = str(x.get("namespace") or ap._ns(b)) if x["kind"] == "ServiceAccount" else ""
                self.by_subject[x["kind"], ns, x["name"]].append(i)

    def before(self, minor: int) -> bool | None:
        """Whether the cluster is older than Kubernetes 1.``minor``, or None when the files do not settle it. The API
        server is as new as its newest kubelet, but a virtual kubelet makes its version up: so they have to agree."""
        older = {m < minor for m in self.minors}
        return older.pop() if len(older) == 1 else None

    def _key(self, a: Account) -> tuple[tuple[int, ...], str]:
        """The bindings that name the account itself, and the namespace whose group is bound beside them, if one is."""
        named = [(a[0], "", a[1])]
        if a[0] not in (GROUP, USER):
            named = [("ServiceAccount", *a), (USER, "", f"system:serviceaccount:{a[0]}:{a[1]}")]
        own = tuple(sorted({i for x in named for i in self.by_subject.get(x, ())}))
        if a in _NOBODY:
            return own, _MASTERS  # no group is bound beside these: they are not system:authenticated
        if a[0] in (GROUP, USER):
            return own, USER
        return own, a[0] if (GROUP, "", f"system:serviceaccounts:{a[0]}") in self.by_subject else ""

    def _bindings(self, own: tuple[int, ...], ns: str) -> Iterator[tuple[int, str]]:
        """Each binding, with the group it is reached through."""
        yield from ((i, "") for i in own)
        seen = set(own)
        if ns == _MASTERS:
            return
        accounts = [] if ns == USER else ["system:serviceaccounts", *([f"system:serviceaccounts:{ns}"] if ns else [])]
        for g in ("system:authenticated", *accounts):
            for i in self.by_subject.get((GROUP, "", g), ()):
                if i not in seen:
                    seen.add(i)
                    yield i, f" (group {g})"

    def _of_binding(self, i: int, how: str) -> tuple[list[_Rule], list[ap.Gap]]:
        if (i, how) not in self.bound:
            b, gaps = self.bindings[i], list[ap.Gap]()
            ns = "" if b.get("kind") == "ClusterRoleBinding" else ap._ns(b)
            self.bound[i, how] = self.role(_role_of(b), ns, gaps, f"{ap._ref(b)}{how} -> "), gaps
        return self.bound[i, how]

    def role(self, role: str, ns: str, gaps: list[ap.Gap], by: str = "") -> list[_Rule]:
        """What a role gives whoever is bound to it, everywhere for ``ns`` "" and else there. What the files do not
        show of it goes to ``gaps``."""
        rules = self.book.get(role)
        why = f"{role} is not in the input" if rules is None else self.book.open.get(role, "")
        bad = next((m for r in rules or () if (m := malformed_rule(r))), "")
        if bad:
            why = f"a rule of {role} {bad}"
        if why:
            gap = ap.Gap(by.removesuffix(" -> ") or role, "", "", role, why)
            gaps += [] if self._settled(gap) else [gap]
        return [
            _rule(ap.Grant(r, not ns, ns, f"{by}{role} rules[{i}]", role))
            for i, r in enumerate(rules or ())
            if not malformed_rule(r)
        ]

    def _settled(self, g: ap.Gap) -> bool:
        """The control plane writes an aggregated role's rules into it, so one read from a cluster has them all."""
        return g.role_ref in self.stored and g.reason.startswith(f"{g.role_ref} aggregates the rules")

    def of(self, a: Account) -> tuple[list[Way], list[Way], list[ap.Gap]]:
        """The ways of an account to the cluster, its ways to other accounts, and the roles of it that are not known."""
        if a == (GROUP, _MASTERS):
            return [Way("may do anything in the cluster", f"the API server refuses {_MASTERS} nothing")], [], []
        key = self._key(a)
        if key not in self.ways:
            limits.check_time("following the rights of an account")
            parts = [self._of_binding(*x) for x in self._bindings(*key)]
            r = _Rights((x for rules, _ in parts for x in rules), (g for _, gaps in parts for g in gaps))
            whole = sorted(self.cluster_ways(r), key=lambda w: w.secrets)
            done = bool(whole) and not whole[0].secrets
            inside = [] if done else [w for ns in sorted(r.rules) for w in self.namespace_ways(r, ns)]
            self.ways[key] = whole, inside, r.gaps
        return self.ways[key]

    def bindable(self, r: _Rights, kind: str, ns: str) -> Iterator[tuple[str, str, str]]:
        """Each role it may bind to itself by writing a ``kind`` (clusterrolebindings, or rolebindings in ``ns``), as
        (role or "" for any ClusterRole, where it then holds, evidence)."""
        writes = r.find(ns, _RBAC, kind, *_WRITE)
        if not writes:
            return
        for roles in ("clusterroles",) if kind == "clusterrolebindings" else ("clusterroles", "roles"):
            binds = r.find(ns, _RBAC, roles, "bind")
            if not binds:
                continue
            evidence = _said(binds[0], writes[0])
            if writes[1]:  # it may only add itself to those bindings
                for b in self.inv.of("ClusterRoleBinding" if kind == "clusterrolebindings" else "RoleBinding"):
                    at = "" if kind == "clusterrolebindings" else ap._ns(b)
                    role = _role_of(b)
                    if (
                        ap._name(b) not in writes[1]
                        or (ns and at != ns)
                        or (roles == "roles") != role.startswith("Role/")
                    ):
                        continue
                    if not binds[1] or role.rpartition("/")[2] in binds[1]:
                        yield role, at, evidence
            elif roles == "clusterroles":
                yield from ((f"ClusterRole/{n}", ns, evidence) for n in sorted(binds[1]))
                if not binds[1]:
                    yield "", ns, evidence
            else:
                for role in sorted(self.book.rules):
                    if not role.startswith(f"Role/{ns}/" if ns else "Role/"):
                        continue
                    if not binds[1] or role.rpartition("/")[2] in binds[1]:
                        yield role, role.split("/")[1], evidence

    def cluster_ways(self, r: _Rights, bound: bool = False) -> Iterator[Way]:
        """The rights that take the cluster by themselves, and reading every Secret. ``bound``: these are the rights of
        a role somebody can bind, and no second binding is followed."""
        for x in r.rules.get("", ()):
            if "*" in x.groups and "*" in x.resources and "*" in x.verbs and not x.names:
                yield Way("may do anything in the cluster", _said(x.grant))
                return
        for role, _ns, evidence in self.bindable(r, "clusterrolebindings", ""):
            if not role:
                yield Way("may bind itself to cluster-admin", evidence)
            elif not bound:
                yield from self._through(r, role, "", evidence, whole=True)
        raises, writes = (
            r.find("", _RBAC, "clusterroles", "escalate"),
            r.find("", _RBAC, "clusterroles", "update", "patch"),
        )
        if raises and writes:
            limited = [x[1] for x in (raises, writes) if x[1]]
            mine = {role.removeprefix("ClusterRole/") for ns, role in r.roles if not ns}
            if not limited or frozenset.intersection(*limited) & mine:
                yield Way("may add any right to a ClusterRole", _said(raises[0], writes[0]))
        if g := r.all("", "", "users", "impersonate"):
            yield Way("may act as any user (impersonate)", _said(g))
        if (g := r.all("", "", "groups", "impersonate")) and (user := self._somebody(r)):
            yield Way(f"may act as a member of {_MASTERS} (impersonate)", _said(g, user))
        if g := r.all("", "", "nodes/proxy", "get", "create"):
            yield Way("may run commands in every pod through the kubelets (nodes/proxy)", _said(g))
        if found := r.find("", "admissionregistration.k8s.io", "mutatingwebhookconfigurations", *_WRITE):
            which = f" {', '.join(sorted(found[1]))}" if found[1] else "s"
            does = f"may write the MutatingWebhookConfiguration{which}, and so rewrite every new pod"
            yield Way(does, _said(found[0]))
        if by := self._signs(r, "kubernetes.io/kube-apiserver-client"):
            yield Way("may issue itself a certificate of any user", by)
        if g := r.all("", "", "secrets", "get", "list", "watch"):
            yield Way("may read every Secret in the cluster", _said(g), secrets=True)

    def _somebody(self, r: _Rights) -> ap.Grant | None:
        """The grant to act as some user or account, which a group is only taken beside."""
        for ns in ("", *sorted(r.rules)):
            for what in ("users", "serviceaccounts"):
                if found := r.find(ns, "", what, "impersonate"):
                    return found[0]
        return None

    def _signs(self, r: _Rights, signer: str) -> str:
        """Why it may have a certificate request of its own approved by that signer, or ""."""
        asks = r.all("", _CERTIFICATES, "certificatesigningrequests", "create")
        approves = r.all("", _CERTIFICATES, "certificatesigningrequests/approval", "update", "patch")
        by = r.find("", _CERTIFICATES, "signers", "approve")
        if asks and approves and by and (not by[1] or by[1] & {signer, "kubernetes.io/*"}):
            return _said(asks, approves, by[0])
        return ""

    def _through(self, r: _Rights, role: str, ns: str, evidence: str, *, whole: bool) -> Iterator[Way]:
        """What it can do once it has bound itself to ``role``."""
        then = _Rights(self.role(role, ns, r.gaps))
        for w in self.cluster_ways(then, bound=True) if whole else self.namespace_ways(then, ns, bound=True):
            does = f"may bind itself to {role} {_where(ns) if ns else 'in the whole cluster'}, and then {w.does}"
            yield replace(w, does=does, evidence=f"{evidence}; and {w.evidence}")

    def namespace_ways(self, r: _Rights, ns: str, bound: bool = False) -> Iterator[Way]:
        """The rights in one namespace ("": in all of them) that give another account's token."""
        where = _where(ns)
        if g := r.all(ns, "", "pods", "create"):
            yield Way(f"may create pods {where}, as any ServiceAccount there", _said(g), ns)
        for group, resource, kind, verbs in _TEMPLATES:
            found = r.find(ns, group, resource, *verbs)
            if found and not found[1]:
                yield Way(f"may create or change {resource} {where}, as any ServiceAccount there", _said(found[0]), ns)
                break
            for k, at, name in sorted(self.workloads) if found else ():
                if k == kind and at == (ns or at) and found and name in found[1]:
                    yield Way(f"may change {kind} {at}/{name}, to run as any ServiceAccount there", _said(found[0]), at)
        if g := r.all(ns, "", "serviceaccounts", "create"):
            runs = [r.all(ns, "", "pods", "create"), r.all(ns, "", "serviceaccounts/token", "create")]
            runs += [r.all(ns, group, resource, "create") for group, resource, _, _ in _TEMPLATES]
            use = next((x for x in runs if x), None)
            for at in ([ns] if ns else sorted(self.dangling)) if use else ():
                for name in sorted(self.dangling.get(at, ())):
                    does = f"may create ServiceAccount {at}/{name}, which a binding waits for, and run as it"
                    yield Way(does, _said(g, use) if use else "", at, account=(at, name))
        if found := r.find(ns, "", "serviceaccounts/token", "create"):
            yield from self._named(found, ns, "may ask for a token of {}")
        if found := r.find(ns, "", "serviceaccounts", "impersonate"):
            yield from self._named(found, ns, "may act as {} (impersonate)")
        yield from self._into_pods(r, ns)
        for role, at, evidence in self.bindable(r, "rolebindings", ns):
            if not role:
                yield Way(f"may give itself any right {where}", evidence, ns)
            elif not bound:
                yield from self._through(r, role, at, evidence, whole=False)
        if not ns:
            for role, _at, evidence in self.bindable(r, "clusterrolebindings", "") if not bound else ():
                if role:
                    yield from self._through(r, role, "", evidence, whole=False)
            if self._somebody(r):
                for kind, what in ((USER, "users"), (GROUP, "groups")):
                    found = r.find("", "", what, "impersonate")
                    for name in sorted(found[1]) if found else ():
                        does = f"may act as {_label((kind, name))} (impersonate)"
                        yield Way(does, _said(found[0]) if found else "", account=(kind, name))
            if by := self._signs(r, "kubernetes.io/kube-apiserver-client-kubelet"):
                yield Way(
                    "may issue itself the certificate of any node, which has the tokens of its pods", by, running=True
                )
        raises, writes = r.find(ns, _RBAC, "roles", "escalate"), r.find(ns, _RBAC, "roles", "update", "patch")
        if raises and writes:
            for at, role in sorted(r.roles):  # a Role it is bound to
                name = role.rpartition("/")[2]
                free = all(not x[1] or name in x[1] for x in (raises, writes))
                if free and at and at == (ns or at) and role.startswith("Role/"):
                    yield Way(f"may add any right to {role}, which it has", _said(raises[0], writes[0]), at)
        if found := r.find(ns, "", "secrets", "get", "list", "watch"):
            g, names = found
            if not names and (makes := r.all(ns, "", "secrets", "create")):
                yield Way(f"may make a token Secret of any ServiceAccount {where} and read it", _said(makes, g), ns)
            for (at, secret), account in sorted(self.inv.legacy_accounts.items()):
                if at == (ns or at) and account and (not names or secret in names):
                    yield Way(f"may read Secret {at}/{secret}, a token", _said(g), at, account=(at, account))
            # Whatever Secrets the files hold, only somebody who listed them knows that they are all of them.
            yield Way(f"may read Secrets {where}", _said(g), ns, unless=TOKEN_SECRETS)

    def _named(self, found: tuple[ap.Grant, frozenset[str]], ns: str, does: str) -> Iterator[Way]:
        g, names = found
        if not names:
            yield Way(does.format(f"any ServiceAccount {_where(ns)}"), _said(g), ns)
            return
        for at in [ns] if ns else sorted(self.accounts):
            for name in sorted(names & self.accounts.get(at, set())):
                yield Way(does.format(f"{at}/{name}"), _said(g), at, account=(at, name))

    def _into_pods(self, r: _Rights, ns: str) -> Iterator[Way]:
        for resource, does, verbs in (
            ("pods/exec", "run commands in", ("create",)),
            ("pods/attach", "attach to", ("create",)),
            ("pods/ephemeralcontainers", "add a container to", ("update", "patch")),
            ("pods", "change the image of", ("update", "patch")),
            ("pods/exec", "run commands in", ("get",)),
            ("pods/attach", "attach to", ("get",)),
        ):
            found = r.find(ns, "", resource, *verbs)
            by_get = verbs == ("get",)
            old = self.before(35) if by_get else True
            if not found or old is False:
                continue
            unless = EXEC_BY_GET if old is None else ""
            before = " (get is enough before Kubernetes 1.35)" if by_get else ""
            if not found[1]:
                said = f"may {does} running pods {_where(ns)}{before}"
                yield Way(said, _said(found[0]), ns, running=True, unless=unless)
                if not unless:
                    return
                continue
            for (at, pod), name in sorted(self.pods.items()):
                if at == (ns or at) and pod in found[1]:
                    said = f"may {does} pod {at}/{pod}{before}"
                    yield Way(said, _said(found[0]), at, account=(at, name), unless=unless)

    def given(self, w: Way) -> list[Account]:
        """The accounts a right gives."""
        if w.account:
            return [w.account]
        held = self.running if w.running else self.accounts
        spaces = [w.namespace] if w.namespace else sorted(held)
        return [(ns, name) for ns in spaces for name in sorted(held.get(ns, ()))]

    def takes(
        self, start: Account, allow: frozenset[str] = frozenset()
    ) -> tuple[list[tuple[Account, Way]], list[ap.Gap]]:
        """The shortest chain of (account, what it does) that ends with the cluster, else the shortest one that ends
        with every Secret, or none; and every binding on the way whose role the input does not show. ``allow`` is the
        open questions whose worse answer is taken."""
        return self._walk([start], allow, ask=True)

    def _nothing(self, w: Way, allow: frozenset[str]) -> list[ap.Gap] | None:
        """The gaps met behind all the accounts of a namespace when none of them leads anywhere, or None when one
        does. Asked once for each namespace: many accounts can have the same right over it."""
        key = (w.namespace, w.running, allow)
        if key not in self.behind:
            chain, gaps = self._walk(self.given(w), allow, ask=False)
            self.behind[key] = None if chain else list(dict.fromkeys(gaps))
        return self.behind[key]

    def _walk(
        self, starts: list[Account], allow: frozenset[str], *, ask: bool
    ) -> tuple[list[tuple[Account, Way]], list[ap.Gap]]:
        came: dict[Account, tuple[Account, Way] | None] = dict.fromkeys(starts)
        gaps: list[ap.Gap] = []
        spent: set[tuple[str, bool]] = set()
        secrets: list[tuple[Account, Way]] = []
        todo = deque(starts)
        while todo:
            a = todo.popleft()
            whole, inside, unknown = self.of(a)
            if whole and not (whole[0].secrets and secrets):
                chain, at = [(a, whole[0])], came[a]
                while at is not None:
                    chain.append(at)
                    at = came[at[0]]
                if not whole[0].secrets:
                    return chain[::-1], []
                secrets = chain[::-1]
            gaps += unknown
            for w in inside:
                if w.unless and w.unless not in allow:
                    continue
                if not w.account:  # every running account is a known one, so the wider of the two covers both
                    if {(w.namespace, w.running), (w.namespace, False), ("", w.running), ("", False)} & spent:
                        continue
                    spent.add((w.namespace, w.running))
                    known = self._nothing(w, allow) if ask else self.behind.get((w.namespace, w.running, allow))
                    if known is not None:
                        gaps += known
                        continue
                for b in self.given(w):
                    if b not in came:
                        came[b] = (a, w)
                        todo.append(b)
        return secrets, gaps


def _kubelet_minor(o: Obj) -> int | None:
    found = re.match(r"v?1\.(\d+)", str(ap._get(o, "status", "nodeInfo", "kubeletVersion") or ""))
    return int(found[1]) if found else None


def _uid(o: Obj) -> bool:
    return bool(ap._get(o, "metadata", "uid"))


def _role_of(b: Obj) -> str:
    raw = b.get("roleRef")
    ref: Obj = raw if isinstance(raw, dict) else {}
    if ref.get("kind") == "Role" and b.get("kind") == "RoleBinding":
        return f"Role/{ap._ns(b)}/{ref.get('name')}"
    return f"ClusterRole/{ref.get('name')}"


@dataclass
class _Held:
    """Where one account's token is."""

    workloads: set[str] = field(default_factory=set)
    nodes: set[str] = field(default_factory=set)
    #: A DaemonSet none of whose pods is in the files, so on every node it may run on.
    everywhere: bool = False
    #: Every one of its pods holds no token, and its node can ask for one.
    asked: bool = True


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
    """The tokens a pod holds. A pod that runs shows its volumes, so nothing is assumed of it, and the kubelet writes
    them to the node whether a container mounts them or not."""
    found = ap._tokens(off, site.obj, site.spec, site, inv.legacy_accounts)
    if not _live(site.obj):
        return found
    found = [m for m in found if not m.at.endswith(("serviceAccountName", "serviceAccount"))]
    ns, sa = ap._ns(site.obj), _runs_as(site.spec)
    for v in ap._list(site.spec.get("volumes")):
        for source in ap._list(ap._get(v, "projected", "sources")):
            token = ap._get(source, "serviceAccountToken")
            if isinstance(token, dict):
                found.append(ap.Mount(sa, "", "", str(token.get("audience") or "")))
        if account := inv.legacy_accounts.get((ns, str(ap._get(v, "secret", "secretName")))):
            found.append(ap.Mount(account, "", ""))
    return found


def _runs_as(spec: Obj) -> str:
    return str(spec.get("serviceAccountName") or spec.get("serviceAccount") or "default")


def _chain_text(chain: list[tuple[Account, Way]]) -> str:
    out = []
    for i, (a, w) in enumerate(chain):
        out.append(w.does if not i else f"so it becomes {_label(a)}, which {w.does}")
    return ", ".join(out)


class _Reading:
    """The files, and what they show of the pods on worker nodes."""

    def __init__(self, files: Sequence[tuple[str, Sequence[Document]]]) -> None:
        self.unsettled: list[tuple[str, str]] = []
        self.notes: list[str] = []
        docs: list[Obj] = []
        for path, held in files:
            for d in held:
                at = f"{path}:{d.start_line}"
                if not isinstance(d.data, dict) or not isinstance(d.data.get("kind"), str):
                    self.unsettled.append((f"unread:{at}", f"{at} is no Kubernetes object: it has no kind"))
                elif ap._get(d.data, "metadata", "namespace") in (GROUP, USER):
                    self.unsettled.append((f"unread:{at}", f"{at} is in a namespace no cluster can have"))
                else:
                    docs.append(d.data)
        self.inv = ap.Inventory.from_documents(docs)
        #: Workloads of a kind the inventory leaves out: their pods say what they hold, where the files have them.
        self.others = [
            ap._ref(o) for o in docs if o["kind"] not in ap.KINDS and pod_templates(Document(index=0, data=o))
        ]
        nodes = {ap._name(o): o for o in docs if o.get("kind") == "Node" and o.get("apiVersion") == "v1"}
        self.nodes = set(nodes)
        self.minors = {m for o in nodes.values() if (m := _kubelet_minor(o)) is not None}
        self.control = {n for n, o in nodes.items() if set(ap._labels(o)) & _CONTROL_PLANE}
        self.alone = bool(nodes) and self.control == self.nodes
        if self.alone:  # a cluster that runs its workloads there
            self.control = set()
            self.notes.append("Every node is a control-plane node, so all of them are counted")
        self.held: dict[Account, _Held] = defaultdict(_Held)
        self.running: dict[str, set[str]] = defaultdict(set)
        #: account -> the workloads whose pods hold its token, on any node
        self.holders: dict[Account, set[str]] = defaultdict(set)
        self.pods: dict[tuple[str, str], str] = {}
        self.sites = ap._sites(self.inv)
        self.live = [
            s
            for s in self.sites
            if _live(s.obj) and str(ap._get(s.obj, "status", "phase")) not in ("Succeeded", "Failed")
        ]
        self.workers = self.nodes - self.control | {self._node(s) for s in self.live} - self.control
        self._place()

    @staticmethod
    def _node(site: Any) -> str:
        return str(ap._get(site.obj, "spec", "nodeName") or "")

    def _place(self) -> None:
        present = {(str(s.obj.get("kind")), ap._ns(s.obj), ap._name(s.obj)): s.obj for s in self.sites}
        runs = {id(s) for s in self.live}
        shown = {_owner(s.obj, present) for s in self.live}
        off = ap._Index.build(self.inv, [], []).no_automount
        other_audience = 0
        for s in self.sites:
            ns, alive = ap._ns(s.obj), id(s) in runs
            owner = _owner(s.obj, present)
            if not alive and (_live(s.obj) or owner in shown or _idle(s.obj, bool(self.live))):
                continue  # over, or its pods are in the files and say more
            tokens = _tokens(s, self.inv, off)
            own = [m for m in tokens if m.audience in _OWN_AUDIENCES]
            other_audience += len(tokens) - len(own)
            for m in own:
                self.holders[ns, m.service_account].add(owner)
            if alive or not self.live:
                self.running[ns] |= {m.service_account for m in own}
            if alive and own:
                self.pods[ns, ap._name(s.obj)] = own[0].service_account
            node = self._node(s) if alive else ""
            selector = s.spec.get("nodeSelector")
            chosen = {str(k) for k in selector} if isinstance(selector, dict) else set()
            if node in self.control:
                continue
            if not alive and not self.alone and chosen & _CONTROL_PLANE:
                self.notes.append(f"{owner} asks for a control-plane node, so it is not counted")
                continue
            for m in own:
                if m.unknown:
                    self.unsettled.append((f"{owner}:token", f"{owner}: {m.unknown}"))
            asked = not own
            for name in {m.service_account for m in own} or ({_runs_as(s.spec)} if asked else set()):
                at = self.held[ns, name]
                at.workloads.add(owner)
                at.asked = at.asked and asked
                if node:
                    at.nodes.add(node)
                elif s.obj.get("kind") == "DaemonSet" and chosen <= {"kubernetes.io/os", "kubernetes.io/arch"}:
                    at.everywhere = True
        if other_audience:
            self.notes.append(
                f"{other_audience} token(s) made for another audience than the API server are not counted"
            )

    def accounts(self) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
        """The accounts of each namespace, and those that only a binding names. Nobody can run as an account that does
        not exist: so where the files hold a namespace's accounts, only those and the ones pods run as count."""
        objects: dict[str, set[str]] = defaultdict(set)
        for o in self.inv.of("ServiceAccount"):
            objects[ap._ns(o)].add(ap._name(o))
        out: dict[str, set[str]] = defaultdict(set)
        for s in self.sites:
            out[ap._ns(s.obj)].add(_runs_as(s.spec))
        for held in (objects, self.running):
            for ns, names in held.items():
                out[ns] |= names
        for o in self.inv.of("Role", "RoleBinding"):
            out[ap._ns(o)].add("default")
        named: dict[str, set[str]] = defaultdict(set)
        for b in self.inv.of("RoleBinding", "ClusterRoleBinding"):
            for subject in ap._list(b.get("subjects")):
                if not ap._subject_readable(subject):
                    continue
                if subject["kind"] == "ServiceAccount":
                    named[str(subject.get("namespace") or ap._ns(b))].add(subject["name"])
                elif subject["kind"] == GROUP and subject["name"].startswith("system:serviceaccounts:"):
                    out[subject["name"].split(":", 2)[2]].add("default")
        for ns, names in named.items():
            if ns not in objects:
                out[ns] |= names
        every = {ns: names | {"default"} for ns, names in out.items()}
        return every, {ns: left for ns, names in named.items() if (left := names - every.get(ns, set()))}

    def cluster(self) -> _Cluster:
        workloads = {(k, ap._ns(o), ap._name(o)) for _, _, k, _ in _TEMPLATES for o in self.inv.of(k)}
        accounts, dangling = self.accounts()
        book, running = ap._role_book(self.inv), dict(self.running)
        return _Cluster(self.inv, book, accounts, running, self.pods, workloads, dangling, self.minors)

    def missing(self, cluster: _Cluster) -> None:
        """What the files should hold and do not, and what could not be read. Asked last: following the rights reads
        more."""
        inv, say = self.inv, self.unsettled
        unreadable = [
            f"{ap._ref(b)}: a subject of it cannot be read, so whom it binds is not known" for b in cluster.any
        ]
        for kind in ("ClusterRoleBinding", "RoleBinding"):
            if not inv.of(kind):
                say.append((f"no-{kind}", f"no {kind} is in the files, and every cluster has some: export them"))
        if not self.sites:
            say.append(
                ("no-pods", "no pod and no workload is in the files, so whose tokens are on a node is not known")
            )
        elif not self.live:
            self.notes.append("No running pod is in the files, so on how many nodes a workload runs is not known")
        for n in sorted(self.nodes - self.control - {self._node(s) for s in self.live}) if self.live else ():
            say.append((f"no-pods:{n}", f"no pod of node {n} is in the files, and every node runs some"))
        shown = {
            f"{ref.get('kind')}/{ap._ns(s.obj)}/{ref.get('name')}"
            for s in self.live
            for ref in ap._list(ap._get(s.obj, "metadata", "ownerReferences"))
            if isinstance(ref, dict)
        }
        unranked = [x for x in inv.not_read if "not ranked" in x and not self.live]
        unranked += [f"{x}: a workload of a kind this does not read" for x in self.others if x not in shown]
        for line in dict.fromkeys([*unreadable, *inv.refused, *inv.rbac_unread, *unranked]):
            say.append((f"unread:{line.split(': ')[0].split(' (')[0]}", line))
        for name in sorted(inv.unplaced):
            if name.split("/")[0] in {*ap.WORKLOAD_KINDS, "RoleBinding", "Role", "ServiceAccount"}:
                say.append((f"no-namespace:{name}", f"{name} has no namespace, so whose it is is not known"))
        if not self.nodes and self.live:
            self.notes.append("No Node is in the files, so pods on control-plane nodes are counted too")


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    """``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    read = _Reading(files)
    cluster = read.cluster()
    for kind, _ns, name in list(cluster.by_subject):  # a node's own identity, and the group they are all in
        if (kind, name) == NODES:
            read.held[NODES].everywhere = True
            read.held[NODES].workloads.add("every node's own identity")
        elif kind == USER and name.startswith("system:node:") and (n := name.split(":", 2)[2]) not in read.control:
            read.held[USER, name].nodes.add(n)
            read.held[USER, name].workloads.add("the node's own identity")
    findings: list[dict[str, Any]] = []
    asks: dict[str, set[str]] = defaultdict(set)
    for a in sorted(read.held):
        at, who = read.held[a], _label(a)
        no_token = at.asked and a[0] not in (GROUP, USER)
        if no_token and cluster.before(33) is False:
            continue  # its node may only ask for a token the pod is given
        chain, gaps = cluster.takes(a)
        if chain and no_token and cluster.before(33) is None:
            asks[ASKED_FOR].add(who)
            continue
        if chain:
            findings.append(_finding(a, at, chain, read.workers, no_token))
        else:
            for q in (TOKEN_SECRETS, EXEC_BY_GET, ""):
                worse = cluster.takes(a, frozenset([q] if q else [TOKEN_SECRETS, EXEC_BY_GET]))[0]
                if worse and not worse[-1][1].secrets:
                    asks[q or TOKEN_SECRETS].add(who)
                    break
        if chain and not chain[-1][1].secrets:
            continue
        for g in {(g.binding, g.role_ref): g for g in gaps}.values():
            read.unsettled.append((f"{who}:{g.role_ref}", f"what {who} can become: {g.reason} ({g.binding})"))
    for q, whose in sorted(asks.items()):
        read.unsettled.append((q, f"{_some(sorted(whose))} {_QUESTIONS[q]}"))
    read.missing(cluster)
    findings.sort(key=lambda f: (f["gives"] != "the cluster", not f["everyNode"], -len(f["nodes"]), f["account"]))
    return _answer(findings, read.unsettled, read.notes, read.workers, set(accepted), visible)


def _some(names: list[str], most: int = 5) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _finding(a: Account, at: _Held, chain: list[tuple[Account, Way]], workers: set[str], asked: bool) -> dict[str, Any]:
    on = sorted(at.nodes)
    every = at.everywhere or bool(len(workers) > 1 and set(on) >= workers)
    if at.everywhere:
        where = "on every node it may run on"
    elif on:
        where = f"on {len(on)} of {len(workers)} node{'s' if len(workers) != 1 else ''}"
    else:
        where = "on each node that runs it"
    if asked:
        where += "; it holds no token, and before Kubernetes 1.33 its node can ask for one"
    named = sorted(at.workloads)
    if a[0] == GROUP:
        fix = f"Delete the binding to the {_label(a)}: the API server gives a node the rights it needs itself"
    elif a[0] == USER:
        fix = f"Delete the binding to {a[1]}: the API server gives a node the rights it needs itself"
    elif [w for w in named if w.startswith("DaemonSet/")]:
        fix = (
            "Give the part that needs this right its own Deployment and account, and leave the pod on every node "
            "without it"
        )
    else:
        fix = "Narrow the right, or keep these pods on nodes that run nothing exposed (a taint and a node selector)"
    return {
        "account": _label(a),
        "gives": "every Secret" if chain[-1][1].secrets else "the cluster",
        "everyNode": every,
        "where": where,
        "nodes": on,
        "workloads": named,
        "how": _chain_text(chain),
        "steps": [{"account": _label(b), "does": w.does, "evidence": w.evidence} for b, w in chain],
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
    keys = {f["account"] for f in findings} | {k for k, _ in unsettled}
    known = {visible(k): k for k in keys} | {k: k for k in keys}  # what is printed is cleaned
    missing = asked - set(known)
    unknown = [("", f"nothing here is accepted as {a}: give it exactly as the report prints it") for a in missing]
    take = {known[a] for a in asked - missing}
    rows = [{**f, "accepted": f["account"] in take} for f in findings]
    rows.sort(key=lambda f: f["accepted"])
    counted = [f for f in rows if not f["accepted"]]
    left = [*sorted(unknown), *dict.fromkeys((k, w) for k, w in unsettled if k not in take)]
    whole = [f for f in counted if f["gives"] == "the cluster"]
    lost = {n for f in whole for n in f["nodes"]}
    #: None where a workload's nodes are not in the files
    give = len(lost) if all(f["nodes"] for f in whole) else None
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
            "nodesThatGiveTheCluster": len(workers) if workers and [f for f in whole if f["everyNode"]] else give,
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
        kept = " that you did not accept" if r["findings"] else ""
        lines.append(f"no account on a worker node{kept} takes the cluster")
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else 'HIGH'} {f['account']} gives {f['gives']}")
        more = f" and {len(f['workloads']) - 3} more" if len(f["workloads"]) > 3 else ""
        lines.append(f"  {', '.join(f['workloads'][:3])}{more}, {f['where']}")
        lines.append(f"  it {f['how']}")
        lines += [f"    by {s['evidence']}" for s in f["steps"]]
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['account'])}"]
    if r["notDetermined"]:
        lines.append("not determined:")
        for x in r["notDetermined"]:
            lines.append(f"  - {x['what']}")
            if x["acceptAs"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    for title, rows in (
        ("not determined, accepted with --accept and not counted", [x["what"] for x in r["acceptedUndetermined"]]),
        ("worth knowing, not counted", r["notes"]),
        ("limits", r["limits"]),
    ):
        if rows:
            lines.append(f"{title}:")
            lines += [f"  - {x}" for x in rows]
    return "\n".join(lines)
