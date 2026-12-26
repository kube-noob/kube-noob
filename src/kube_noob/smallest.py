"""``kube-noob posture rights``: which rights an account holds and does not use, and the smaller role that still does
its work (G683).

Scanners say that an account has too many rights, and nobody takes them away, because nobody can say what breaks. The
audit log has every request that an account made. This holds it against what the account may do, writes the role that is
left, and says what a log cannot tell:

- **Rights that no request shows.** The API server, a kubelet or a program of the cluster asks for some rights by
  itself: ``use`` of a SecurityContextConstraints, ``bind`` and ``escalate``, an owner's ``finalizers``, ``create`` for
  an apply that makes something new, the metrics of a kubelet. These are kept, or added where a request shows that they
  were asked.
- **What the audit policy leaves out.** Nobody's request for a kind is in the log: then nobody can say who needs it.
- **Who gives rights away** has to hold all that it gives, so nothing is proposed for it.
- **What was not watched.** A log of a day, a workload that did not start in it, a CronJob that did not run: then the
  answer is not determined and no file is written for that account.

Every request of the log is held against the new role before it is written down. It reads files only and changes
nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any

from kube_noob import accounts, onenode, rights
from kube_noob import attack_paths as ap
from kube_noob.containment import runtime
from kube_noob.errors import ConfigError
from kube_noob.grants import RBAC_GROUP
from kube_noob.rights import Account, Atom, Rule
from kube_noob.yamlio import Document

Obj = dict[str, Any]
#: kind, namespace, name
Ref = tuple[str, str, str]
_ACCOUNT = "system:serviceaccount:"
_PLAIN = frozenset(rights._VERBS)
_AUTHN = "authentication.k8s.io"
#: What a kubelet serves, and asks the API server about by a SubjectAccessReview
_KUBELET = frozenset(
    f"nodes/{x}" for x in ("metrics", "stats", "log", "proxy", "configz", "healthz", "pods", "spec", "checkpoint")
)
#: A client asks for these over a connection that it upgrades. Kubernetes asks for `create` as well since 1.35.
_UPGRADED = frozenset({"pods/exec", "pods/attach", "pods/portforward"})
_GIVES = frozenset({"roles", "clusterroles", "rolebindings", "clusterrolebindings"})
_PLATFORM = re.compile(r"kube-.*|openshift(-.*)?|gke-.*|gmp-.*|calico-.*|tigera-.*")
_ORDER = ("high", "medium", "low")
#: Parts of a kind that a client asks for with a request of its own. Any other is a question of somebody's program.
_PARTS = frozenset({"exec", "attach", "portforward", "proxy", "log", "status", "scale", "eviction", "binding", "token",
                    "ephemeralcontainers", "resize", "approval", "finalize", "instantiate", "rollback", "webhooks",
                    "clone", "instantiatebinary", "details", "secrets", "generate"})  # fmt: skip
_READS = frozenset({"get", "list", "watch"})
#: What many audit policies leave out, and what programs ask of it
_OFTEN = {("", "events"): ("create", "patch"), ("events.k8s.io", "events"): ("create", "patch"),
          ("coordination.k8s.io", "leases"): ("get", "create", "update")}  # fmt: skip
#: Rights that an account may hold by name. More than these takes minutes, and nobody wrote them.
MAX_ATOMS = 20_000
#: After a start the log has to go on for so long, or for --days if that is less.
_SETTLES = timedelta(hours=1)
#: Who writes a binding again after it was changed by hand: a label or a note, and what to say
_WRITERS = (("annotations", "meta.helm.sh/release-name", "Helm release"), ("labels", "olm.owner", "the operator"),
            ("annotations", "argocd.argoproj.io/tracking-id", "Argo CD application"),
            ("labels", "argocd.argoproj.io/instance", "Argo CD application"),
            ("labels", "kustomize.toolkit.fluxcd.io/name", "Flux kustomization"),
            ("labels", "helm.toolkit.fluxcd.io/name", "Flux Helm release"),
            ("labels", "kubernetes.io/bootstrapping", "Kubernetes itself, for"))  # fmt: skip
_SHOWN = 6

_LIMITS = [
    "It knows what the account did while the log was written. Work that comes once a quarter, a failure that has not "
    "happened yet, a replica that waits for its turn as leader and a namespace that does not exist yet are not in it.",
    "A program that is given fewer rights can fail in a way that it reports nowhere. Watch the log for its refusals "
    "after the change, and keep the file that takes it back.",
    "Other programs ask the API server whether an account may do something: a kubelet, a proxy of metrics, "
    "the registry of OpenShift, operators. Such a question is read where the log holds its body, at level Request.",
    "A kind for which nobody's request is in the log is taken for one that the audit policy leaves out, and rights on "
    "it are kept. A policy that leaves out the requests of one account alone is not noticed.",
    "Outside OpenShift the admission plugin OwnerReferencesPermissionEnforcement, which is off unless somebody turned "
    "it on, asks for an owner's finalizers, and a wildcard that is taken away held them.",
    "A program that asks for all of its rights at once (SelfSubjectRulesReview) may act on one that it never uses, and "
    "an admission policy's binding asks for its parameter: neither is seen.",
    "An admission policy can ask about rights by itself (`authorizer` in CEL). Rights with a verb that Kubernetes does "
    "not have are kept for that.",
]


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, default=str).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _some(names: Sequence[str]) -> str:
    more = f" and {len(names) - _SHOWN} more" if len(names) > _SHOWN else ""
    return ", ".join(names[:_SHOWN]) + more


def _at(item: Any, *path: str) -> Any:
    for k in path:
        item = item.get(k) if isinstance(item, dict) else None
    return item


def _account(user: str) -> Account | None:
    if not user.startswith(_ACCOUNT) or user.count(":") != 3:
        return None
    return Account("ServiceAccount", user.split(":")[3], user.split(":")[2])


@dataclass
class Did:
    """What one account asked for and was let do."""

    #: right -> how often
    asked: dict[Atom, int] = field(default_factory=lambda: defaultdict(int))
    #: right that no line shows -> why it is needed
    beside: dict[Atom, str] = field(default_factory=dict)
    #: groups that it acted as, which everybody who signs in is in: the API server puts them there by itself, too
    maybe: set[Atom] = field(default_factory=set)
    #: right that it, or a program that is no kubelet, asked about -> why. The log need not hold the answer, and a
    #: question is no use of it
    wonders: dict[Atom, str] = field(default_factory=dict)
    #: The same as beside, on OpenShift. A request that succeeded without it did not need it
    owners: dict[Atom, str] = field(default_factory=dict)
    #: It wrote roles or bindings
    gives: bool = False
    #: It asked whether it may do anything with something
    wide: bool = False
    #: It asked about rights of its own, and the log does not hold which
    asks: bool = False
    #: pod -> its first request
    pods: dict[str, datetime | None] = field(default_factory=dict)
    refused: int = 0


@dataclass
class Trail:
    did: dict[Account, Did] = field(default_factory=lambda: defaultdict(Did))
    #: Who asked whether somebody may do something, and the log does not hold about what
    unread: set[str] = field(default_factory=set)
    #: A kubelet's question is in the log, whether or not with its body
    kubelets: bool = False
    #: What anybody asked for: a group and a resource, whether to read it, and "" for paths
    seen: set[tuple[str, str, bool]] = field(default_factory=set)
    openshift: bool = False
    log: accounts._Log = field(default_factory=accounts._Log)
    #: kind -> resource, as far as the log shows both
    kinds: dict[str, str] = field(default_factory=dict)

    def plural(self, kind: str) -> str:
        if kind in self.kinds:
            return self.kinds[kind]
        low = kind.lower()
        if low.endswith(("s", "x", "ch", "sh")):
            return f"{low}es"
        return f"{low[:-1]}ies" if re.search("[^aeiou]y$", low) else f"{low}s"

    def left_out(self, a: Atom) -> bool:
        """Whether nobody's request for that kind is in the log. The controllers of Kubernetes watch every kind, so a
        kind that is there and is not in the log is one that the audit policy leaves out."""
        if a.url:
            return ("", "", True) not in self.seen
        resource = a.resource.partition("/")[0]
        groups = {g for g, r, _ in self.seen if r == resource} if a.group == "*" else {a.group}
        if resource in ("events", "leases"):  # somebody writes them all the time, and nobody has to read them
            groups &= {"", "coordination.k8s.io"} if a.group == "*" else groups
            return not any((g, resource, False) in self.seen for g in groups)
        if any((g, resource, True) in self.seen for g in groups):
            return False
        return a.verb in _READS or not any((g, resource, False) in self.seen for g in groups)


def _allowed(e: runtime.Event) -> bool:
    """The right was asked for and held, whatever came of the request after that."""
    return e.decision == "allow" or (e.decision != "forbid" and e.code not in (401, 403))


def _atom(e: runtime.Event, verb: str = "", named: bool = True) -> Atom:
    """What the API server asked its authorizer. A create does not say the name of what it makes."""
    if not e.resource:
        return Atom("", verb or e.verb, "", "", "", e.uri.partition("?")[0] or "/")
    resource = f"{e.resource}/{e.sub}" if e.sub else e.resource
    nameless = (e.verb == "create" and not e.sub) or e.verb == "deletecollection" or not named
    return Atom(e.ns, verb or e.verb, e.group, resource, "" if nameless else e.name)


def _acts(item: Obj) -> Iterable[Atom]:
    """The rights to act as somebody else."""
    who = item.get("impersonatedUser")
    if not isinstance(who, dict):
        return
    name = who.get("username")
    if isinstance(name, str) and name:
        if held := _account(name):
            yield Atom(held.space, "impersonate", "", "serviceaccounts", held.name)
        else:
            yield Atom("", "impersonate", "", "users", name)
    for group in who.get("groups") or () if isinstance(who.get("groups"), list) else ():
        if isinstance(group, str):
            yield Atom("", "impersonate", "", "groups", group)
    if isinstance(who.get("uid"), str) and who["uid"]:
        yield Atom("", "impersonate", _AUTHN, "uids", who["uid"])
    extra = who.get("extra")
    for key, values in extra.items() if isinstance(extra, dict) else ():
        for value in values if isinstance(values, list) else ():
            yield Atom("", "impersonate", _AUTHN, f"userextras/{str(key).lower()}", str(value))


def _review(t: Trail, e: runtime.Event, item: Obj) -> None:
    """Somebody asked whether an account may do something: a kubelet, a proxy before metrics, an API of its own, or the
    account about itself."""
    own = e.resource == "selfsubjectaccessreviews"
    if e.group != "authorization.k8s.io" or not (
        own or e.resource in ("subjectaccessreviews", "localsubjectaccessreviews")
    ):
        return
    kubelet = e.user.startswith("system:node:")
    t.kubelets = t.kubelets or kubelet
    spec = _at(item, "requestObject", "spec") or _at(item, "responseObject", "spec")
    user = e.user if own else _at(spec, "user")
    if not isinstance(spec, dict) or not isinstance(user, str):
        if not own:
            t.unread.add("the kubelets" if kubelet else e.user)
        elif who := _account(e.user):
            t.did[who].asks = True
        return
    who = _account(user)
    if who is None or _at(item, "responseObject", "status", "allowed") is False:
        return
    asks, path = spec.get("resourceAttributes"), _at(spec, "nonResourceAttributes", "path")
    if isinstance(asks, dict):
        part = {k: str(asks.get(k) or "") for k in ("namespace", "verb", "group", "resource", "subresource", "name")}
        resource = part["resource"] + (f"/{part['subresource']}" if part["subresource"] else "")
        atom = Atom(part["namespace"], part["verb"], part["group"], resource, part["name"])
    elif isinstance(path, str):
        atom = Atom("", str(_at(spec, "nonResourceAttributes", "verb") or ""), "", "", "", path)
    else:
        return
    by = "it asked the API server whether it may" if own else (
        f"{'a kubelet' if kubelet else e.user} asked the API server about it")  # fmt: skip
    if "*" in (atom.verb, atom.group, atom.resource):  # whether it may do anything is no need for that
        t.did[who].wide = t.did[who].wide or own
    else:
        (t.did[who].beside if kubelet else t.did[who].wonders).setdefault(atom, by)


def read_log(lines: Iterable[str]) -> Trail:
    """What each account asked for and was let do."""
    t = Trail()

    def each(e: runtime.Event, item: Obj) -> None:
        if item.get("stage") == "RequestReceived":
            return
        t.seen.add((e.group, e.resource, not e.resource or e.verb in _READS))
        t.openshift = t.openshift or e.group.endswith(".openshift.io")
        kind = _at(item, "requestObject", "kind")
        if isinstance(kind, str) and e.resource and not e.sub:
            t.kinds.setdefault(kind, e.resource)
        other = e.user != e.authenticated  # somebody acts as the one whose rights are asked
        if (e.code is None or e.code < 400) and not (other and e.resource.startswith("selfsubject")):
            _review(t, e, item)
        if other and (first := _account(e.authenticated)):  # it is written down after it was allowed
            for a in _acts(item):
                everybody = a.resource == "groups" and (a.name in rights._WIDE or a.name.startswith(f"{rights._SAS}:"))
                if everybody:
                    t.did[first].maybe.add(a)
                else:
                    t.did[first].beside.setdefault(a, "it acted as somebody else")
        who = _account(e.user)
        if who is None or (other and e.resource.startswith("selfsubject")):
            return
        did = t.did[who]
        if e.pod not in did.pods:
            did.pods[e.pod] = e.when
        if not _allowed(e):
            did.refused += 1
            return
        did.asked[_atom(e)] += 1
        _hidden(t, did, e, item)

    t.log = accounts.read_log(lines, each)
    return t


def _hidden(t: Trail, did: Did, e: runtime.Event, item: Obj) -> None:
    """The rights that the API server asked for beside the one of the request."""
    if e.verb in ("update", "patch") and e.code == 201:
        did.beside.setdefault(_atom(e, "create"), "an apply or an update made something new")
    resource = f"{e.resource}/{e.sub}" if e.sub else e.resource
    if resource in _UPGRADED and e.verb == "get":
        did.beside.setdefault(_atom(e, "create"), "Kubernetes 1.35 and later ask for it beside get")
    writes = e.verb in ("create", "update", "patch")
    if e.group == RBAC_GROUP and e.resource in _GIVES and writes:
        did.gives = True
    if writes and e.resource in ("validatingadmissionpolicies", "mutatingadmissionpolicies"):
        param = _at(item, "requestObject", "spec", "paramKind")
        if isinstance(param, dict) and isinstance(param.get("kind"), str):
            group = str(param.get("apiVersion") or "").rpartition("/")[0]
            a = Atom("", "get", group, t.plural(param["kind"]))
            did.beside.setdefault(a, "the API server asks for it when a policy has parameters of that kind")
    owners = _at(item, "requestObject", "metadata", "ownerReferences")
    for o in owners if isinstance(owners, list) and writes else ():
        if not isinstance(o, dict) or not isinstance(o.get("kind"), str):
            continue
        if e.verb != "create" and not e.sub:
            did.owners.setdefault(_atom(e, "delete"), "OpenShift asks for it when an owner is written")
        if o.get("blockOwnerDeletion") is True:
            group = str(o.get("apiVersion") or "").rpartition("/")[0]
            a = Atom(e.ns, "update", group, f"{t.plural(o['kind'])}/finalizers", str(o.get("name") or ""))
            did.owners.setdefault(a, "OpenShift asks for it when an owner may not be deleted first")


# -- what it holds ----------------------------------------------------------------------------------------------------


@dataclass
class Held:
    """A binding that names the account, and what it gives."""

    ref: Ref
    binding: Obj
    rules: list[Rule]


class _Roles:
    """The roles and bindings of an export."""

    def __init__(self, objects: Iterable[Any]) -> None:
        roles: dict[tuple[str, str], Obj] = {}
        wide: dict[str, Obj] = {}
        bindings: dict[Ref, Obj] = {}
        self.known: set[str] = set()
        #: What the API server would not hold
        self.wrong: list[str] = []
        for o in objects:
            kind, meta = _at(o, "kind"), _at(o, "metadata")
            if (
                kind not in rights.KINDS
                or not isinstance(meta, dict)
                or not str(o.get("apiVersion")).startswith(RBAC_GROUP)
            ):
                continue
            self.known.add(kind)
            name, ns = str(meta.get("name")), str(meta.get("namespace") or "")
            if kind == "Role":
                roles[ns, name] = o
            elif kind == "ClusterRole":
                wide[name] = o
            else:
                bindings[kind, "" if kind == "ClusterRoleBinding" else ns, name] = o
        self.side = rights._Side(roles, wide, bindings)
        #: account -> its bindings; name of a group -> the same
        self.by: dict[Account, list[Ref]] = defaultdict(list)
        self.group: dict[str, list[Ref]] = defaultdict(list)
        for key, b in sorted(bindings.items()):
            try:
                if not isinstance(b.get("roleRef"), dict):
                    raise rights._Malformed
                self.side.rules_by(key)
                subjects = dict.fromkeys(rights._subjects(b, key[1]))
            except rights._Malformed:
                self.wrong.append(" ".join(x for x in key if x))
                continue
            for x in subjects:
                if x.kind == "Group":
                    self.group[x.name].append(key)
                else:
                    self.by[x].append(key)

    def absent(self, key: Ref) -> str:
        """The role of a binding, if it is not in the files."""
        b = self.side.bindings[key]
        return "" if self.side.role_of(b, key) else f"{_at(b, 'roleRef', 'kind')} {_at(b, 'roleRef', 'name')}"

    def of(self, account: Account) -> tuple[list[Held], list[Rule], list[str]]:
        """What names the account, what it has by a group, and the roles that are not in the files."""
        own = [Held(k, self.side.bindings[k], self.side.rules_by(k)) for k in self.by.get(account, ())]
        by_group = [k for g in sorted(account.groups) for k in self.group.get(g, ())]
        group = [r for k in by_group for r in self.side.rules_by(k)]
        return own, group, [x for k in (*self.by.get(account, ()), *by_group) if (x := self.absent(k))]


def _kept(rule: Rule, t: Trail) -> Iterable[tuple[Atom, str]]:
    """The rights of a rule whose use no request shows. A wildcard names none, but for what logs often leave out."""
    for a in rule.atoms():
        _, sub, part = a.resource.partition("/")
        if a.verb == "impersonate":
            continue  # the request that is made as somebody else says so
        if a.url:
            if t.unread or t.left_out(a):
                yield a, "the log does not say who asked for paths"
        elif a.resource == "*":
            for (group, resource), verbs in _OFTEN.items():
                for verb in verbs if a.group in ("*", group) else ():
                    left = Atom(a.space, verb, group, resource, a.name)
                    if a.verb in ("*", verb) and t.left_out(left):
                        yield left, f"the audit policy leaves out {resource}"
        elif part == "finalizers":
            if a.verb in ("*", "update"):
                yield (
                    replace(a, verb="update"),
                    "asked for beside other requests where owners are guarded, as on OpenShift",
                )
        elif a.verb not in (*_PLAIN, "*"):
            yield a, f"no request shows whether it needs {a.verb}"
        elif a.resource in _KUBELET:
            if t.unread or not t.kubelets:
                yield a, "a kubelet asks about it, and the log does not say for whom"
        elif sub and part not in _PARTS:
            yield a, "it is no part that a client asks for, so another program asks about it"
        else:
            for verb in (a.verb,) if a.verb != "*" or t.left_out(replace(a, verb="create")) else sorted(_READS):
                if t.left_out(replace(a, verb="create" if verb == "*" else verb)):
                    does = "read" if verb in _READS else "write"
                    yield replace(a, verb=verb), f"nobody's request to {does} {a.resource} is in the log"


@dataclass
class Smaller:
    """What is left of the rights of an account."""

    account: Account
    held: list[Held]
    did: Did
    #: What of it is taken away: not a binding that this command wrote before and that is what it needs
    away: list[Held] = field(default_factory=list)
    #: right -> why it is in the new role
    need: dict[Atom, str] = field(default_factory=dict)
    #: The ones of these for which no request speaks
    kept: set[Atom] = field(default_factory=set)
    #: What these let it do
    hidden: list[tuple[str, str]] = field(default_factory=list)
    #: What it holds and would not hold any more
    unused: list[Atom] = field(default_factory=list)
    #: What it can do in every namespace, and did in some
    wide: list[tuple[str, str]] = field(default_factory=list)
    spaces: list[str] = field(default_factory=list)
    #: What the account can do by what it did not use, each with a namespace or "" for all
    power: list[tuple[str, str]] = field(default_factory=list)
    objects: list[Obj] = field(default_factory=list)
    #: Why the log cannot say that this is all that it needs
    waits: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    #: What it holds is not known, or too much to look at
    dark: bool = False


def _bare(a: Atom) -> Atom:
    return Atom(a.space, a.verb, a.group, a.resource, "", a.url)


def _power(atoms: Iterable[Atom]) -> list[tuple[str, str]]:
    """The rights that lead to more. To give one role away can be as much as to give any."""
    return rights.power([replace(a, name="") if a.verb in ("bind", "escalate") else a for a in atoms])


def _shrink(own: list[Held], group: list[Rule], did: Did, t: Trail,
            narrow: bool) -> tuple[dict[Atom, str], set[Atom]]:  # fmt: skip
    """The rights that it needs of those that name it, each with the reason, and those that no request speaks for."""
    need: dict[Atom, str] = {}
    rules = [r for h in own for r in h.rules]

    def take(a: Atom, why: str, named: bool = False) -> None:
        """Under the rule that allows it, so with the space and the names of that one. Of two, the narrower one."""
        if any(r.covers(a) for r in group):
            return
        found = [r for r in rules if r.covers(a) and (r.names or not named)]
        if found:
            r = min(found, key=lambda r: (not r.space, not r.names))
            space = a.space if narrow and not a.url else r.space
            need.setdefault(Atom(space, a.verb, a.group, a.resource, a.name if r.names else "", a.url), why)

    times: dict[Atom, int] = defaultdict(int)
    for a, n in did.asked.items():
        times[_bare(a)] += n
    for a in did.asked:
        n = times[_bare(a)]
        take(a, f"{n} request{'s' if n != 1 else ''}")
        if a.verb in ("list", "watch"):  # one program does the one and then the other, and the log can hold one of them
            take(replace(a, verb="watch" if a.verb == "list" else "list"), f"goes with {a.verb}")
    for a, why in (*did.beside.items(), *(did.owners.items() if t.openshift else ())):
        take(a, why)
    for a in did.maybe:
        take(a, "it acted as somebody of that group", named=True)
    sure = set(need)
    for a, why in did.wonders.items():
        take(a, why)
    for r in rules:
        for a, why in _kept(r, t):
            take(a, why)
    return need, set(need) - sure


def _as_rules(need: Iterable[Atom]) -> list[Rule]:
    """One rule for each right, to ask what they cover."""
    none: frozenset[str] = frozenset()
    return [Rule("", frozenset([a.verb]), none, none, none, frozenset([a.url])) if a.url else
            Rule(a.space, frozenset([a.verb]), frozenset([a.group]), frozenset([a.resource]),
                 frozenset([a.name]) if a.name else none, none) for a in need]  # fmt: skip


def _lost(own: list[Held], group: list[Rule], need: Iterable[Atom]) -> list[Atom]:
    """What it holds and the new rights do not hold whole. A wildcard of which it used a part is among them."""
    by: dict[tuple[str, str], list[Rule]] = defaultdict(list)
    for r in _as_rules(need):
        by[next(iter(r.verbs)), next(iter(r.resources), "")].append(r)
    out: dict[Atom, None] = {}
    for a in (a for h in own for r in h.rules for a in r.atoms()):
        near = by.get((a.verb, a.resource), ())
        if not any(r.covers(a) for r in near) and not any(r.covers(a) for r in group):
            out[a] = None
    return list(out)


def _rules_of(need: Iterable[Atom]) -> dict[str, list[Obj]]:
    """Rights as rules, by namespace: those with the same verbs are written together."""
    verbs: dict[tuple[str, str, str, str, str], set[str]] = defaultdict(set)
    for a in need:
        verbs[a.space, a.group, a.resource, a.name, a.url].add(a.verb)
    named: dict[tuple[str, str, str, tuple[str, ...]], set[str]] = defaultdict(set)
    out: dict[str, list[Obj]] = defaultdict(list)
    paths: dict[tuple[str, ...], list[str]] = defaultdict(list)
    order = list(rights._VERBS)

    def sort(held: Iterable[str]) -> tuple[str, ...]:
        return tuple(sorted(held, key=lambda v: (order.index(v) if v in order else len(order), v)))

    for (space, group, resource, name, url), held in verbs.items():
        if url:
            paths[sort(held)].append(url)
        else:
            named[space, group, resource, sort(held)].add(name)
    together: dict[tuple[str, str, tuple[str, ...], tuple[str, ...]], list[str]] = defaultdict(list)
    for (space, group, resource, held_), names in named.items():
        together[space, group, held_, () if "" in names else tuple(sorted(names))].append(resource)
    for (space, group, held_, names_), resources in sorted(together.items()):
        rule: Obj = {"apiGroups": [group], "resources": sorted(resources), "verbs": list(held_)}
        if names_:
            rule["resourceNames"] = list(names_)
        out[space].append(rule)
    for held_, urls in sorted(paths.items()):
        out[""].append({"nonResourceURLs": sorted(urls), "verbs": list(held_)})
    return dict(out)


def _name(account: Account, *rules: Any) -> str:
    """A name that fits, and is another one for another account or for other rules: the same one again would be a
    binding that is still in use."""
    return f"{account.name[:40].rstrip('-.')}-used-{_digest(account.space, account.name, *rules)[:8]}"


def _objects(account: Account, need: Iterable[Atom], roles: _Roles) -> list[Obj]:
    out: list[Obj] = []
    for space, rules in sorted(_rules_of(need).items()):
        kind = "Role" if space else "ClusterRole"

        def other(name: str, space: str = space, rules: list[Obj] = rules) -> bool:
            """Somebody changed what this command wrote under that name."""
            held = roles.side.roles.get((space, name)) if space else roles.side.cluster_roles.get(name)
            return held is not None and held.get("rules") != rules

        name = next(n for i in range(100) if not other(n := _name(account, rules, *([i] if i else []))) or i == 99)
        meta: Obj = {"name": name, **({"namespace": space} if space else {})}
        api = f"{RBAC_GROUP}/v1"
        out.append({"apiVersion": api, "kind": kind, "metadata": meta, "rules": rules})
        subject = {"kind": "ServiceAccount", "name": account.name, "namespace": account.space}
        out.append({"apiVersion": api, "kind": f"{kind}Binding", "metadata": dict(meta), "subjects": [subject],
                    "roleRef": {"apiGroup": RBAC_GROUP, "kind": kind, "name": name}})  # fmt: skip
    return out


def _holds(objects: Iterable[Obj], group: list[Rule], did: Did) -> list[Atom]:
    """The requests of the log that the new rights would refuse. There are none, or there is a mistake here."""
    rules = [r for o in objects if "rules" in o
             for r in rights._rules(o, str(_at(o, "metadata", "namespace") or ""))] + group  # fmt: skip
    # Everybody who signs in may ask about himself.
    did_ = (a for a in (*did.asked, *did.beside) if not a.resource.startswith("selfsubject"))
    return [a for a in did_ if not any(r.covers(a) for r in rules)]


# -- whether the log is enough ----------------------------------------------------------------------------------------


def _short(log: accounts._Log, least: timedelta) -> str:
    """Why the log cannot say what an account needs, whichever it is."""
    if "page" in log.notes:
        return "the audit log is one page of a longer answer, and the rest is not in it"
    if not log.times and log.notes:
        return "the audit log is AKS's kube-audit-admin, which leaves out every get and list. Export kube-audit"
    if not log.times:
        return "the audit log holds no event"
    if not log.reads:
        return "the audit log holds no read by an account, so its policy may drop them"
    longest = max(end - start for start, end in log.stretches())
    if longest < least:
        days, asks = longest / timedelta(days=1), least / timedelta(days=1)
        return f"the audit log covers {days:.1f} days without an hour missing, and --days asks for {asks:g}"
    return ""


class _Work:
    """What runs as each account, and whether the log has a start of it."""

    def __init__(self, files: Sequence[tuple[str, Sequence[Document]]], t: Trail, settles: timedelta) -> None:
        read = onenode._Reading(files)
        self.pods = bool(read.live)
        self.spaces = {ap._ns(s.obj) for s in read.sites}
        self.replicasets = any(_at(d.data, "kind") == "ReplicaSet" for _, docs in files for d in docs)
        self.owners: dict[Account, dict[str, bool]] = defaultdict(dict)
        stretches = t.log.stretches()

        def seen(at: datetime | None) -> bool:
            return at is not None and any(start <= at and at + settles <= end for start, end in stretches)

        for ((ns, name), owner), held in accounts._holders(read).items():
            ran = any(seen(ran) and start <= began for began, ran in held.started
                      for start, end in stretches if began <= end)  # fmt: skip
            self.owners[Account("ServiceAccount", name, ns)][owner] = ran
        for d in (d for _, docs in files for d in docs):
            o = d.data
            if (
                not isinstance(o, dict)
                or not isinstance(o.get("kind"), str)
                or o["kind"] == "Pod"
                or ap.controller_refs(o)
            ):
                continue
            for spec in _pod_specs(o):
                if spec.get("automountServiceAccountToken") is False:
                    continue
                name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
                account = Account("ServiceAccount", str(name), ap._ns(o))
                ref = ap._ref(o)
                if o["kind"] == "Job" and seen(runtime._time(_at(o, "status", "startTime"))):
                    self.owners[account][ref] = True
                elif o["kind"] == "CronJob":
                    self.owners[account][ref] = self._ran(o, t.did.get(account), seen)
                else:
                    self.owners[account].setdefault(ref, False)

    @staticmethod
    def _ran(o: Obj, did: Did | None, seen: Callable[[datetime | None], bool]) -> bool:
        """A pod of it asked for something, or its last run was in the log."""
        pods = re.compile(re.escape(ap._name(o)) + r"-\d{8,}(-.*)?")
        asked = [when for pod, when in did.pods.items() if pods.fullmatch(pod)] if did else []
        return any(map(seen, (*asked, runtime._time(_at(o, "status", "lastScheduleTime")))))

    def waits(self, account: Account) -> list[str]:
        held = self.owners.get(account, {})
        late = sorted(owner for owner, started in held.items() if not started)
        cron = [x for x in late if x.startswith("CronJob/")]
        late = [x for x in late if x not in cron]
        out = []
        if late:
            out.append(f"{_some(late)}: no start of it is in the log with an hour after it, and a program asks for "
                       "most at its start. Restart it and keep the log")  # fmt: skip
            if not self.replicasets and any(x.startswith("Deployment/") for x in late):
                out.append("no ReplicaSet is in the files, which say whose a pod is")
        if cron:
            out.append(f"{_some(cron)}: no run of it is in the log")
        if not self.pods:
            out.append("no running pod is in the files, so what runs as it is not known")
        return out


def _pod_specs(o: Obj) -> Iterable[Obj]:
    """The pod templates of any kind of workload."""
    for path in (("template", "spec"), ("jobTemplate", "spec", "template", "spec"), ("workloadRef", "spec")):
        spec = _at(o, "spec", *path)
        if isinstance(spec, dict) and isinstance(spec.get("containers"), list):
            yield spec


# -- the report -------------------------------------------------------------------------------------------------------


def wanted(names: Iterable[str]) -> set[Account]:
    out = set()
    for n in names:
        ns, slash, name = n.partition("/")
        if not slash or not ns or not name or "/" in name:
            raise ConfigError(f"--for takes NAMESPACE/ACCOUNT, not {n!r}")
        out.add(Account("ServiceAccount", name, ns))
    return out


def _writer(binding: Obj) -> str:
    for where, key, what in _WRITERS:
        if isinstance(name := _at(binding, "metadata", where, key), str) and name:
            return f"{what} {name.partition(':')[0]}"
    return ""


def _look(account: Account, roles: _Roles, t: Trail, work: _Work, short: str, narrow: bool) -> Smaller | None:
    own, group, absent = roles.of(account)
    if not absent and not any(h.rules for h in own):
        return None
    did = t.did.get(account) or Did()
    s = Smaller(account, own, did)
    if absent:
        s.waits.append(f"{_some(sorted(set(absent)))} is not in the files, so what it allows is not known")
        s.dark = True
    if sum(r.size for h in own for r in h.rules) > MAX_ATOMS:
        s.waits.append(f"its roles name more than {MAX_ATOMS} rights, one by one, and are not looked at")
        s.dark = True
        return s
    s.need, s.kept = _shrink(own, group, did, t, narrow)
    s.objects = _objects(account, s.need, roles)
    new = {(o["kind"], str(o["metadata"].get("namespace") or ""), o["metadata"]["name"]) for o in s.objects}
    s.away = [h for h in own if h.ref not in new]
    there = {h.ref[1:] for h in own if h.ref in new}
    s.unused = _lost(own, group, s.need)
    left = _power(s.need)
    s.power = [p for p in _power([a for h in own for r in h.rules for a in r.atoms()]) if p not in left]
    if not narrow:
        few, _ = _shrink(own, group, did, t, True)
        small = _power(few)
        s.wide = [p for p in left if not p[1] and p not in small]
        s.spaces = sorted({a.space for a in few if a.space and a not in s.need})
    if short:
        s.waits.append(short)
    if did.gives:
        s.waits.append("it writes roles or bindings, and the API server lets nobody give a right that he does not "
                       "hold: what it may still have to give is not known")  # fmt: skip
    if did.asks:
        s.waits.append("it asked the API server about rights of its own, and the log does not hold which: some "
                       "programs stop when they lack one. Write selfsubjectaccessreviews at level Request")  # fmt: skip
    if not did.asked and not did.beside:
        s.waits.append("the log holds no request of it. kube-noob posture accounts says whether its token can go")
    s.waits += work.waits(account)
    if missed := _holds(s.objects, group, did):
        s.waits.append(f"the files do not allow all that it did, such as {rights.phrase(missed, 2)}: they are of "
                       "another time than the log, or a right comes from elsewhere")  # fmt: skip
    s.objects = [o for o in s.objects  # what an earlier run wrote is there and stays
                 if (str(o["metadata"].get("namespace") or ""), o["metadata"]["name"]) not in there]  # fmt: skip
    if any("*" in r.verbs or "*" in r.resources for h in own for r in h.rules):
        s.notes.append("It holds a wildcard, which also allows what no request shows, such as the use of a "
                       "SecurityContextConstraints, the metrics of a kubelet or a kind that the audit policy "
                       "leaves out. Add what you know that it needs")  # fmt: skip
    if did.wide:
        s.notes.append("It asked the API server whether it may do anything (*) with something, and would now be told "
                       "no. Look at what it does then")  # fmt: skip
    if s.kept:
        s.hidden = _power(s.kept)
        lets = f"{_where(s.hidden)}, by " if s.hidden else ""
        s.notes.append(f"Kept, and no request shows whether it uses them: {lets}{rights.phrase(s.kept)}")
    if t.unread:
        s.notes.append(f"{_some(sorted(t.unread))} asked the API server about the rights of accounts, and the log does "
                       "not say which: a right that only such a program asks about looks unused. An audit policy with "
                       "level Request for subjectaccessreviews tells")  # fmt: skip
    if account not in work.owners:
        s.notes.append("Nothing in the files runs as it, so its token is used from elsewhere, or by what comes and goes"
                       if account.space in work.spaces else
                       "No pod of its namespace is in the files. Was the namespace exported?")  # fmt: skip
    if any(not r.names and "groups" in r.resources and "impersonate" in r.verbs for h in own for r in h.rules) and (
        did.maybe and not any(a.resource == "groups" for a in s.need)
    ):  # fmt: skip
        s.notes.append("It acted as somebody, and the API server adds system:authenticated by itself: if it sends that "
                       "group, it needs the right to act as groups")  # fmt: skip
    if s.spaces:
        s.notes.append(f"It holds rights in every namespace, and used some of them in {_some(s.spaces)} alone: "
                       "--narrow writes them for these")  # fmt: skip
    if group:
        s.notes.append("Rights that it has by a group stay as they are")
    return s


def _count(atoms: Iterable[Atom]) -> int:
    return len({_bare(a) for a in atoms})


def _where(power: Sequence[tuple[str, str]]) -> str:
    by: dict[str, list[str]] = defaultdict(list)
    for words, space in power:
        by[space].append(words)
    rows = [
        f"{', '.join(words)}{f' in {space}' if space else ' in the whole cluster'}"
        for space, words in sorted(by.items())
    ]
    return "; ".join(rows[:_SHOWN]) + (
        f"; and more in {len(rows) - _SHOWN} other namespaces" if len(rows) > _SHOWN else ""
    )


def _patch(where: str, ops: list[Obj]) -> str:
    import shlex

    return f"{where} --type=json -p {shlex.quote(json.dumps(ops))}"


def _steps(bindings: Iterable[tuple[Ref, Obj]], accounts: set[Account]) -> list[str]:
    """The commands that take the old rights away, once the new ones are there. Those of a binding are one command,
    since a place in its list of subjects is another one after the first is gone. A name can begin with a dash, so it is
    written behind its kind. Nothing is taken that changed since the export."""
    import shlex

    out = []
    for (kind, ns, name), binding in bindings:
        subjects = binding.get("subjects") or []
        mine = [i for i, x in enumerate(subjects) if set(rights._subjects({"subjects": [x]}, ns)) & accounts]
        what = shlex.join([f"{kind.lower()}/{name}", *(["-n", ns] if ns else [])])
        if len(mine) == len(subjects):
            ops: list[Obj] = [{"op": "test", "path": "/subjects", "value": subjects},
                              {"op": "remove", "path": "/subjects"}]  # fmt: skip
            out.append(f"{_patch(f'kubectl patch {what}', ops)} && kubectl delete {what}")
            continue
        ops = [{"op": op, "path": f"/subjects/{i}", **({"value": subjects[i]} if op == "test" else {})}
               for i in reversed(mine) for op in ("test", "remove")]  # fmt: skip
        out.append(_patch(f"kubectl patch {what}", ops))
    return out


def _bare_binding(b: Obj) -> Obj:
    """As it was applied, without what the API server writes into it."""
    keep = ("name", "namespace", "labels", "annotations", "ownerReferences")
    meta = {k: v for k, v in b["metadata"].items() if k in keep}
    whole = {**b, "metadata": meta}
    return {k: whole[k] for k in ("apiVersion", "kind", "metadata", "roleRef", "subjects") if k in whole}


def _of_groups(roles: _Roles, only: set[Account]) -> Iterable[Obj]:
    """Rights that come to every account of a namespace or of the cluster, by a group. No log says who needs them."""
    look = set().union(*(a.groups for a in only)) if only else set()
    for group, keys in sorted(roles.group.items()):
        if not group.startswith(rights._SAS) and group not in rights._WIDE:
            continue
        if (only and group not in look) or (not only and _PLATFORM.fullmatch(group.removeprefix(f"{rights._SAS}:"))):
            continue
        for key in keys:
            if sum(r.size for r in roles.side.rules_by(key)) > MAX_ATOMS or roles.absent(key):
                yield {"what": f"{' '.join(x for x in key if x)} gives rights to everybody in {group}, and its role "
                       "is not in the files or too large to look at"}  # fmt: skip
                continue
            if power := _power([a for r in roles.side.rules_by(key) for a in r.atoms()]):
                ref = " ".join(x for x in key if x)
                yield {"id": "rights-by-group", "objects": [ref], "severity": _level(power),
                       "title": f"{ref} gives rights to everybody in {group}",
                       "why": f"It lets each of them {_where(power)}. Name the accounts that need it instead",
                       "steps": [], "acceptAs": f"group={_digest(key, group, power)}"}  # fmt: skip


def _level(power: Sequence[tuple[str, str]]) -> str:
    return "high" if any(not space for _, space in power) else "medium" if power else "low"


def report(files: Sequence[tuple[str, Sequence[Document]]], t: Trail, only: set[Account], days: float = 7,
           whole: bool = False, accepted: Iterable[str] = (),
           narrow: bool = False) -> tuple[Obj, dict[str, str]]:  # fmt: skip
    """The report, and the files with the new rights of the accounts that the log says enough about."""
    from kube_noob.detections import _answer

    roles = _Roles(d.data for _, docs in files for d in docs if isinstance(d.data, dict))
    least = timedelta(days=days)
    work = _Work(files, t, min(_SETTLES, least))
    everybody = list(_of_groups(roles, only))
    findings = [x for x in everybody if "id" in x]
    opened = [x for x in everybody if "id" not in x]
    if missing := sorted(rights.KINDS - roles.known):
        opened.append({"what": f"no {' and no '.join(missing)} is in the files, so what accounts hold is not known. "
                       "Export roles,clusterroles,rolebindings,clusterrolebindings"})  # fmt: skip
    if roles.wrong:
        opened.append({"what": f"{_some(roles.wrong)}: the binding or its role holds something that the API "
                       "server would not take, and is not looked at"})  # fmt: skip
    short = _short(t.log, least)
    if t.log.unread and not short:
        short = f"{t.log.unread} lines of the audit log cannot be read, and may hold what it used"
    named = {a for a in roles.by if a.kind == "ServiceAccount"}
    left = sorted((a for a in named if a not in only and _PLATFORM.fullmatch(a.space)), key=str)
    rows: list[Obj] = []
    ready: dict[str, Smaller] = {}
    for account in sorted(only or named - set(left), key=str):
        s = _look(account, roles, t, work, short, narrow)
        label = f"{account.space}/{account.name}"
        if s is None:
            if account in only:
                opened.append({"what": f"{label}: no binding in the files gives it a right"})
            continue
        title = f"{label} holds {_held_count(s)} and used {_rights(_count({*s.did.asked, *s.did.beside}))}"
        whole_ = (sorted(map(str, s.unused)), [h.ref for h in s.away], s.power, s.wide, sorted(map(str, s.kept)))
        key = f"rights={_digest(label, *whole_)}"
        if not s.dark and not s.unused and not s.wide and not s.hidden:
            rows.append(_row(s, "small"))
        elif s.waits:
            rows.append(_row(s, "wait"))
            more = "but whether it needs more is not known: " if s.unused else ""
            opened.append({"what": f"{title}, {more}{'; '.join(s.waits)}", "acceptAs": key})
        elif not s.unused and not s.wide:
            rows.append(_row(s, "kept"))
            opened.append({"what": f"{label} can {_where(s.hidden)}, and no request shows whether it uses that",
                           "acceptAs": key})  # fmt: skip
        elif not s.unused:
            rows.append(_row(s, "wide"))
            findings.append({"id": "rights-wide", "severity": "medium", "objects": [label],
                             "title": f"{label} can {_where(s.wide)}, and used it in {_some(s.spaces)}",
                             "why": "--narrow writes a role for these namespaces alone", "steps": [],
                             "acceptAs": key})  # fmt: skip
        else:
            rows.append(_row(s, "ready"))
            ready[label] = s
            why = f"What it did not use lets it {_where(s.power)}" if s.power else (
                f"It did not use, or not all of: {rights.phrase(s.unused)}")  # fmt: skip
            findings.append({"id": "rights-unused", "severity": _level([*s.power, *s.hidden]),
                             "objects": [label], "title": title,
                             "why": why, "steps": _steps([(h.ref, h.binding) for h in s.away], {account}),
                             "acceptAs": key})  # fmt: skip
    if ready and not whole:
        findings = [f for f in findings if f["id"] != "rights-unused"]
        opened.append({"what": f"{_some(list(ready))}: a smaller role is ready, if the log holds the requests of every "
                       "API server. Each writes its own: check that, and say so with --every-api-server"})  # fmt: skip
    times = t.log.stretches()
    r = _answer(findings, opened, accepted, {
        "accounts": rows, "left": [f"{a.space}/{a.name}" for a in left],
        "from": f"{times[0][0]:%Y-%m-%dT%H:%M:%SZ}" if times else "",
        "to": f"{times[-1][1]:%Y-%m-%dT%H:%M:%SZ}" if times else "", "limits": _LIMITS})  # fmt: skip
    keys = {f["acceptAs"] for f in r["findings"] if f["id"] == "rights-unused" and not f["accepted"]}
    wanted_ = {f["objects"][0] for f in findings if f["acceptAs"] in keys}
    return r, _files([s for label, s in ready.items() if label in wanted_])


def _held_count(s: Smaller) -> str:
    if sum(r.size for h in s.held for r in h.rules) > MAX_ATOMS:
        return f"more than {MAX_ATOMS} rights"
    atoms = [a for h in s.held for r in h.rules for a in r.atoms()]
    return "a wildcard" if any("*" in (a.verb, a.resource, a.group) for a in atoms) else _rights(_count(atoms))


def _rights(n: int) -> str:
    return f"{n} right{'' if n == 1 else 's'}"


def _row(s: Smaller, state: str) -> Obj:
    writers = sorted({f"{h.ref[0]} {h.ref[2]} is written by {w}, which puts it back: change it there"
                      for h in s.held if (w := _writer(h.binding))})  # fmt: skip
    return {
        "account": f"{s.account.space}/{s.account.name}", "state": state,
        "bindings": [f"{k} {f'{ns}/' if ns else ''}{n}" for k, ns, n in (h.ref for h in s.held)],
        "holds": _held_count(s), "used": _count({*s.did.asked, *s.did.beside}), "refused": s.did.refused,
        "needs": [{**row, "why": s.need[a], "shown": a not in s.kept}
                  for a in sorted(s.need, key=_sorting) for row in rights._listed([a])],
        "unused": rights._listed(s.unused), "unusedPower": [{"can": w, "namespace": ns} for w, ns in s.power],
        "waits": s.waits, "notes": [*s.notes, *writers], "objects": s.objects,
        "steps": _steps([(h.ref, h.binding) for h in s.away], {s.account})}  # fmt: skip


def _sorting(a: Atom) -> tuple[str, ...]:
    return a.space, a.group, a.resource, a.name, a.url, a.verb


def text(r: Obj) -> str:
    import shlex

    lines = [
        f"kube-noob posture rights: {r['verdict']}" + (f", by a log from {r['from']} to {r['to']}" if r["from"] else "")
    ]
    by = {row["account"]: row for row in r["accounts"]}
    for f in r["findings"]:
        lines += [f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}", f"    {f['why']}"]
        if f["accepted"]:
            continue
        lines += [f"    note: {n}" for n in by.get(f["objects"][0], {"notes": []})["notes"]]
        lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    if small := [x["account"] for x in r["accounts"] if x["state"] == "small"]:
        lines.append(f"nothing to take away from: {_some(small)}")
    for x in r["accounts"]:
        if x["state"] not in ("ready", "wide"):
            lines += [f"  {x['account']}: {n}" for n in x["notes"] if n.startswith(("Kept", "It holds rights in"))]
    if r["left"]:
        lines.append(f"not looked at, as parts of the platform: {len(r['left'])} accounts, such as {_some(r['left'])}. "
                     "Name one with --for")  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    meant to be so? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])


def _files(ready: list[Smaller]) -> dict[str, str]:
    """The new rights, what takes the old ones away, and the way back."""
    from kube_noob.detections import _count as counted
    from kube_noob.yamlio import dump_documents

    if not ready:
        return {}
    head = f"# Written by kube-noob posture rights for {counted(len(ready), 'account')}. Read it before you use it.\n"
    bindings = {h.ref: h.binding for s in ready for h in s.away}
    objects = [o for s in ready for o in s.objects]
    steps = _steps(bindings.items(), {s.account for s in ready})
    there = ["kubectl get -f 1-new-rights.yaml > /dev/null || { echo 'apply 1-new-rights.yaml first' >&2; exit 1; }"]
    away = [
        "#!/bin/sh",
        "# Takes the old rights away, after kubectl apply -f 1-new-rights.yaml.",
        "set -u",
        'cd "$(dirname "$0")" || exit 1',
        *(there if objects else []),
        "failed=0",
        "no() { echo 'not done: it is gone, or was changed since the export' >&2; failed=1; }",
        *(f"{{ {step}; }} || no" for step in steps),
        "exit $failed",
    ]
    return {
        "1-new-rights.yaml": head
        + (
            dump_documents(objects)
            if objects
            else "# There is nothing to add: what they need is in the cluster, or comes to them by a group.\n"
        ),
        "2-take-away.sh": "\n".join(away) + "\n",
        "3-way-back.yaml": f"{head}# kubectl auth reconcile -f 3-way-back.yaml gives the old rights again, and then\n"
        "# kubectl delete -f 1-new-rights.yaml takes the new ones away.\n"
        + dump_documents([_bare_binding(b) for b in bindings.values()]),
    }


def exit_code(r: Obj) -> int:
    from kube_noob import detections

    return detections.exit_code(r)
