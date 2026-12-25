"""Who loses access and who gains power by a change to RBAC, for `kube-noob plan` (G636).

`kubectl delete rolebinding` and an edited Role report success, and what breaks shows later as a 403 in some
controller's log. The diff shows rules; what counts is what each account may still do when every other binding it has,
its groups' included, is taken into account. This works that out for each account the change is about, before and after:

- the rules are matched as the API server matches them: `VerbMatches`, `APIGroupMatches`, `ResourceMatches` and
  `ResourceNameMatches` of pkg/apis/rbac/v1/evaluation_helpers.go, and `appliesToUser` of
  pkg/registry/rbac/validation/rule.go, all read at v1.35.0;
- a ClusterRole with an `aggregationRule` gets the rules of the ClusterRoles its selectors match, written there by a
  controller. So taking a label off one role takes rights from everybody bound to another.

RBAC only ever allows, so a right is lost when no rule that is left covers it. Losing one is a break where pods run as
the account and hold its token. Somebody who signs in from outside is not seen, and that is said.
"""

from __future__ import annotations

import itertools
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from kube_noob import impact
from kube_noob.grants import RBAC_GROUP, malformed_rule
from kube_noob.impact import _active, _count, _name, _ns, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]
#: kind, the object as it is, the object as it will be
Edit = tuple[str, Obj | None, Obj | None]

KINDS = {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
CLUSTER_WIDE = {"ClusterRole", "ClusterRoleBinding"}
#: Rules times what each names. A role past this is not one that a person wrote.
MAX_ATOMS = 200_000
MAX_LISTED = 500
_VERBS = ("get", "list", "watch", "create", "update", "patch", "delete", "deletecollection")
_SAS, _SIGNED_IN = "system:serviceaccounts", "system:authenticated"
#: Groups that everybody is in, or everybody with an account of the cluster.
_WIDE = {_SAS, _SIGNED_IN, "system:unauthenticated"}
_NOBODY = "system:anonymous"
_CHANGES = ("create", "update", "patch")
_MAKES_PODS = ("pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers", "jobs",
               "cronjobs")  # fmt: skip


@dataclass(frozen=True)
class Atom:
    """One thing a rule allows. ``space`` is "" for the whole cluster, ``name`` "" for every object."""

    space: str
    verb: str
    group: str
    resource: str
    name: str = ""
    url: str = ""


@dataclass(frozen=True)
class Rule:
    space: str
    verbs: frozenset[str]
    groups: frozenset[str]
    resources: frozenset[str]
    names: frozenset[str]
    urls: frozenset[str]

    def covers(self, a: Atom) -> bool:
        if self.space and self.space != a.space:
            return False
        if a.verb not in self.verbs and "*" not in self.verbs:
            return False
        if a.url:
            # A path is asked of the whole cluster, so only a rule for all of it answers.
            return not self.space and any(
                u in ("*", a.url) or (u.endswith("*") and a.url.startswith(u.rstrip("*"))) for u in self.urls
            )
        if a.group not in self.groups and "*" not in self.groups:
            return False
        if self.names and a.name not in self.names:
            return False
        if a.resource in self.resources or "*" in self.resources:
            return True
        _, sub, part = a.resource.partition("/")
        return bool(sub) and f"*/{part}" in self.resources

    def atoms(self) -> Iterator[Atom]:
        for v, g, r, n in itertools.product(self.verbs, self.groups, self.resources, self.names or {""}):
            yield Atom(self.space, v, g, r, n)
        if not self.space:
            for v, u in itertools.product(self.verbs, self.urls):
                yield Atom("", v, "", "", "", u)

    @property
    def size(self) -> int:
        named = len(self.groups) * len(self.resources) * max(1, len(self.names))
        return len(self.verbs) * (named + len(self.urls))


@dataclass(frozen=True)
class Account:
    """Somebody a binding names: a ServiceAccount by namespace and name, a User or a Group by name."""

    kind: str
    name: str
    space: str = ""

    @property
    def user(self) -> str:
        return f"system:serviceaccount:{self.space}:{self.name}" if self.kind == "ServiceAccount" else self.name

    @property
    def groups(self) -> set[str]:
        """The groups the API server puts it in. Those a sign-in brings are not known here."""
        if self.kind == "ServiceAccount":
            return {_SAS, f"{_SAS}:{self.space}", _SIGNED_IN}
        if self.kind == "User":
            return {"system:unauthenticated"} if self.name == _NOBODY else {_SIGNED_IN}
        if self.name.startswith(f"{_SAS}:"):
            return {self.name, _SAS, _SIGNED_IN}
        return {self.name} | ({_SIGNED_IN} if self.name != "system:unauthenticated" else set())

    def __str__(self) -> str:
        return f"ServiceAccount {self.space}/{self.name}" if self.space else f"{self.kind} {self.name}"


class _Malformed(Exception):
    """An object that the API server would not hold."""


def _strs(v: Any) -> frozenset[str]:
    if v is not None and (not isinstance(v, list) or not all(isinstance(x, str) for x in v)):
        raise _Malformed
    return frozenset(v or ())


def _rules(role: Obj | None, space: str) -> list[Rule]:
    out = []
    held = (role or {}).get("rules")
    if held is not None and not isinstance(held, list):
        raise _Malformed
    for r in held or ():
        if malformed_rule(r):
            raise _Malformed
        parts = ("verbs", "apiGroups", "resources", "resourceNames", "nonResourceURLs")
        out.append(Rule(space, *(_strs(r.get(k)) for k in parts)))
    return out


@dataclass
class _Side:
    """The RBAC objects of the cluster, as they are or as they will be."""

    roles: dict[tuple[str, str], Obj]
    cluster_roles: dict[str, Obj]
    bindings: dict[tuple[str, str, str], Obj]
    #: a binding's key -> its rules, worked out once
    _held: dict[tuple[str, str, str], list[Rule]] = field(default_factory=dict)
    #: roles that a binding names, and that are not there
    absent: set[tuple[str, str]] = field(default_factory=set)

    def aggregate(self) -> set[str]:
        """What the aggregation controller writes: until nothing changes, as one role can feed the next."""
        moved: set[str] = set()
        for _ in range(len(self.cluster_roles) + 1):
            again = False
            for name, role in sorted(self.cluster_roles.items()):
                selectors = _sub(role, "aggregationRule", "clusterRoleSelectors")
                if not isinstance(selectors, list):
                    continue
                rules: list[Any] = []
                for s in selectors:
                    for other, o in sorted(self.cluster_roles.items()):
                        hit = other != name and impact.selects(s, impact._strings(_sub(o, "metadata", "labels")))
                        if hit is None:
                            raise _Malformed
                        if hit:
                            rules += [r for r in o.get("rules") or [] if r not in rules]
                if rules != (role.get("rules") or []):
                    self.cluster_roles[name] = {**role, "rules": rules}
                    moved.add(name)
                    again = True
            if not again:
                break
        return moved

    def role_of(self, binding: Obj, key: tuple[str, str, str]) -> Obj | None:
        ref = binding.get("roleRef")
        if not isinstance(ref, dict):
            raise _Malformed
        name = str(ref.get("name"))
        return self.cluster_roles.get(name) if ref.get("kind") == "ClusterRole" else self.roles.get((key[1], name))

    def rules_by(self, key: tuple[str, str, str]) -> list[Rule]:
        if key not in self._held:
            role = self.role_of(self.bindings[key], key)
            if role is None:
                self.absent.add((str(_ref(self.bindings[key])[1]), str(_ref(self.bindings[key])[2])))
            self._held[key] = _rules(role, key[1])
        return self._held[key]

    def held_by(self, account: Account) -> list[Rule]:
        return [r for key, b in self.bindings.items() if applies(b, key[1], account) for r in self.rules_by(key)]


def _subjects(binding: Obj, space: str) -> list[Account]:
    held = binding.get("subjects")
    if held is not None and not isinstance(held, list):
        raise _Malformed
    out = []
    for s in held or ():
        if not isinstance(s, dict) or not isinstance(s.get("name"), str):
            raise _Malformed
        kind, name = s.get("kind"), s["name"]
        if kind == "ServiceAccount":
            if where := str(s.get("namespace") or space):
                out.append(Account(kind, name, where))
        elif kind == "User" and name.startswith("system:serviceaccount:") and name.count(":") == 3:
            out.append(Account("ServiceAccount", name.split(":")[3], name.split(":")[2]))
        elif kind in {"User", "Group"}:
            out.append(Account(kind, name))
    return out


def applies(binding: Obj, space: str, account: Account) -> bool:
    return any(s == account or (s.kind == "Group" and s.name in account.groups) for s in _subjects(binding, space))


# -- the change ------------------------------------------------------------------------------------------------


def judge(m: _Model, edits: Sequence[Edit]) -> None:
    try:
        if edits:
            _Change(m, edits).run()
    except _Malformed:
        m.miss("a role or a binding holds something that is not of its type, so who loses or gains access is not known")


def refused(who: str, before: Obj | None, after: Obj) -> str:
    """Why the API server does not take the object, or ""."""
    if before is not None and "roleRef" in after and _ref(before) != _ref(after):
        why = "the role of a binding cannot be changed (delete the binding and make it again)"
        return f"the API server refuses {who}: {why}"
    return ""


def _ref(binding: Obj) -> tuple[Any, ...]:
    ref = binding.get("roleRef")
    ref = ref if isinstance(ref, dict) else {}
    return ref.get("apiGroup") or RBAC_GROUP, ref.get("kind"), ref.get("name")


def said(kind: str, o: Obj) -> str:
    return f"{kind} {_name(o)}" if kind in CLUSTER_WIDE else f"{kind} {_ns(o)}/{_name(o)}"


class _Change:
    def __init__(self, m: _Model, edits: Sequence[Edit]) -> None:
        self.m, self.edits = m, edits

    def run(self) -> None:
        m = self.m
        why = "who loses or gains access is not known"
        held = {r: m.need(r, None, why) for r in ("roles", "clusterroles", "rolebindings", "clusterrolebindings")}
        if any(m.items(r, None) is None for r in held):
            return
        self.now = _Side(
            {(_ns(o), _name(o)): o for o in held["roles"]},
            {_name(o): o for o in held["clusterroles"]},
            {("RoleBinding", _ns(o), _name(o)): o for o in held["rolebindings"]}
            | {("ClusterRoleBinding", "", _name(o)): o for o in held["clusterrolebindings"]},
        )
        self.then = _Side(dict(self.now.roles), dict(self.now.cluster_roles), dict(self.now.bindings))
        self.touched: set[tuple[str, str, str]] = set()  # the bindings that change
        moved: set[tuple[str, str, str]] = set()  # and the roles, by kind, namespace and name
        for kind, before, after in self.edits:
            o = after or before or {}
            key = (kind, "" if kind in CLUSTER_WIDE else _ns(o), _name(o))
            side: dict[Any, Obj] = self.then.bindings
            at: Any = key
            if kind in {"Role", "ClusterRole"}:
                side, at = (self.then.roles, key[1:]) if kind == "Role" else (self.then.cluster_roles, key[2])
                moved.add(key)
            else:
                self.touched.add(key)
            if after is None:
                side.pop(at, None)
            else:
                side[at] = after
        fed = self.then.aggregate() if any(k == "ClusterRole" for k, *_ in self.edits) else set()
        moved |= {("ClusterRole", "", n) for n in fed}
        for side_ in (self.now, self.then):
            for key, b in side_.bindings.items():
                _, kind, name = _ref(b)
                if (str(kind), key[1] if kind == "Role" else "", name) in moved:
                    self.touched.add(key)
        self._dangling()
        for name in sorted(fed - {_name(a or {}) for k, _, a in self.edits if k == "ClusterRole"}):
            m.out.notes.append(f"ClusterRole {name} collects the rules of others by label, and changes with this")
        for a in self._accounts():
            self._compare(a)
        if not getattr(m.w, "complete", True):  # files, and nobody said that they hold everything
            for side_ in (self.now, self.then):
                for kind, name in sorted(side_.absent):
                    m.miss(f"{kind} {name} is not in the files, so what its bindings give is not known")

    def _dangling(self) -> None:
        """A binding to a role that is not there is taken, and gives nothing."""
        for key in sorted(self.touched & self.then.bindings.keys()):
            b = self.then.bindings[key]
            if self.then.role_of(b, key) is None:
                _, kind, name = _ref(b)
                who = said(key[0], b)
                if key in self.now.bindings and self.now.role_of(self.now.bindings[key], key) is not None:
                    self.m.out.notes.append(f"{who} stays and names a {kind} {name} that is gone: a new one of that "
                                            "name gives its rules to the same accounts")  # fmt: skip
                else:
                    self.m.out.notes.append(f"{who} names a {kind} {name} that is not there, so it gives nothing yet")

    def _accounts(self) -> list[Account]:
        """Everybody the change is about. A group of ServiceAccounts is also each of those that pods run as."""
        found: set[Account] = set()
        for side in (self.now, self.then):
            for key in self.touched & side.bindings.keys():
                found.update(_subjects(side.bindings[key], key[1]))
        self.users: dict[Account, list[Obj]] = defaultdict(list)
        self.runs: dict[Account, list[str]] = defaultdict(list)
        groups = {a.name for a in found if a.kind == "Group"}
        broad = bool(groups & {_SAS, _SIGNED_IN})
        spaces = {a.space for a in found if a.kind == "ServiceAccount"}
        spaces |= {g.split(":", 2)[2] for g in groups if g.startswith(f"{_SAS}:")}
        why = "whether something that runs loses access is not known"
        for ns in [None] if broad else sorted(spaces):
            for p in self.m.need("pods", ns, why):
                if _active(p):
                    self.users[account_of(p.get("spec"), _ns(p))].append(p)
            for c in self.m.need("cronjobs", ns, why):
                spec = _sub(c, "spec", "jobTemplate", "spec", "template", "spec")
                if _sub(c, "spec", "suspend") is not True:
                    self.runs[account_of(spec, _ns(c))].append(f"CronJob {_ns(c)}/{_name(c)}")
        for a in [*self.users, *self.runs]:
            if a.groups & groups:
                found.add(a)
        return sorted(found, key=lambda a: (a.kind != "ServiceAccount", a.space, a.name))

    def _compare(self, a: Account) -> None:
        def given(side: _Side) -> list[Rule]:
            keys = [k for k in sorted(self.touched & side.bindings.keys()) if applies(side.bindings[k], k[1], a)]
            return [r for k in keys for r in side.rules_by(k)]

        had, has = given(self.now), given(self.then)
        if sum(r.size for r in {*had, *has}) > MAX_ATOMS:
            self.m.miss(f"the rules of {a} name more than {MAX_ATOMS} things, so what it loses is not worked out")
            return
        if a == Account("Group", "system:masters"):
            return  # the API server asks no role about it
        before, after = self.now.held_by(a), self.then.held_by(a)
        lost = {x for r in had for x in r.atoms() if not any(q.covers(x) for q in after)}
        new = {x for r in has for x in r.atoms() if not any(q.covers(x) for q in before)}
        if lost:
            self._loses(a, lost, after)
        if new:
            self._gains(a, new)

    def _loses(self, a: Account, lost: set[Atom], after: list[Rule]) -> None:
        out, what = self.m.out, phrase(lost)
        self.m.unbound.append({"account": str(a), "says": what, "rights": _listed(lost)})
        kept = sorted({r.space for r in after if r.space for x in lost if not x.space
                       and r.covers(Atom(r.space, x.verb, x.group, x.resource, x.name))})  # fmt: skip
        others = " and others" if len(kept) > 3 else ""
        but = f" (it still may in {', '.join(kept[:3])}{others}, by a binding there)" if kept else ""
        if a.kind != "ServiceAccount":
            self.m.miss(f"{a} may no longer {what}{but}: whether somebody signs in with it and needs that is not seen")
            return
        pods = self.users.get(a, [])
        held = [p for p in pods if holds_token(p)]
        if held:
            out.loses.append(f"{a} may no longer {what}{but}, and {_count(len(held), 'pod')} "
                             f"{'runs' if len(held) == 1 else 'run'} as it ({impact._names(held)})")  # fmt: skip
        elif self.runs.get(a):
            out.loses.append(f"{a} may no longer {what}{but}, and {self.runs[a][0]} runs as it")
        elif pods:
            out.notes.append(f"{a} may no longer {what}{but}. The pods that run as it hold no token of it")
        else:
            self.m.miss(f"{a} may no longer {what}{but}: no pod runs as it now, and one that uses its token from "
                        "outside is not seen")  # fmt: skip

    def _gains(self, a: Account, new: set[Atom]) -> None:
        self.m.bound.append({"account": str(a), "says": phrase(new), "rights": _listed(new)})
        everybody = (a.kind == "Group" and a.name in _WIDE) or a.name == _NOBODY
        strong = [w for w in power(new) if w[1] in {"", "kube-system"} or everybody]
        if a.kind == "ServiceAccount" and self._by_group(a):
            return  # said of the group
        if strong:
            where = "in kube-system" if all(w[1] for w in strong) else "in every namespace"
            self.m.out.grants.append(f"{a} may {'; and '.join(dict.fromkeys(w[0] for w in strong))} {where}")
        elif everybody:
            self.m.out.grants.append(f"{a}, which is everybody, may {phrase(new)}")
        else:
            self.m.out.notes.append(f"{a} also may {phrase(new)}")

    def _by_group(self, a: Account) -> bool:
        """Whether it gains by its groups alone."""
        keys = self.touched & self.then.bindings.keys()
        return not any(s == a for k in keys for s in _subjects(self.then.bindings[k], k[1]))


def account_of(spec: Any, space: str) -> Account:
    spec = spec if isinstance(spec, dict) else {}
    name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
    return Account("ServiceAccount", str(name), space)


def holds_token(pod: Obj) -> bool:
    """Whether a token of its account is mounted. Admission writes the volume into the pod where it is not turned off,
    and an older cluster mounts a Secret, whose kind is not read here: that counts as one."""
    volumes = _sub(pod, "spec", "volumes")
    for v in volumes if isinstance(volumes, list) else []:
        sources = _sub(v, "projected", "sources")
        if any(
            isinstance(s, dict) and "serviceAccountToken" in s for s in (sources if isinstance(sources, list) else [])
        ):
            return True
        if "-token-" in str(_sub(v, "secret", "secretName") or ""):
            return True
    return False


def gone(m: _Model, accounts: Sequence[Obj]) -> None:
    """Deleted ServiceAccounts: a token names the account it was made for by its uid, so it ends with it."""
    for sa in accounts:
        a = Account("ServiceAccount", _name(sa), _ns(sa))
        why = f"what runs as {a} is not known"
        pods = [p for p in m.need("pods", a.space, why) if _active(p) and account_of(p.get("spec"), a.space) == a]
        held = [p for p in pods if holds_token(p)]
        if held:
            run = f"{_count(len(held), 'pod')} that {'runs' if len(held) == 1 else 'run'} as it ({impact._names(held)})"
            m.out.loses.append(f"{a} is deleted, and the API server refuses the token of {run}, also when a new one of "
                               "that name is made")  # fmt: skip
        if a.name == "default":
            m.out.notes.append(f"{a} is made again by its controller, as another account of the same name")
            continue
        for who in dict.fromkeys("/".join(m._top(p)[1:]) for p in pods if impact._controller(p)):
            m.out.later.append(f"{who} of {a.space}: a pod that is lost is not made again: {a} is gone")
        for c in m.need("cronjobs", a.space, why):
            if account_of(_sub(c, "spec", "jobTemplate", "spec", "template", "spec"), a.space) == a:
                m.out.later.append(f"CronJob {a.space}/{_name(c)}: its next run gets no pod: {a} is gone")
        m.out.notes.append(f"bindings that name {a} stay, and a new account of that name gets their rights")


# -- in words --------------------------------------------------------------------------------------------------


def _listed(atoms: Iterable[Atom]) -> list[dict[str, str]]:
    """The same for a program: one right each, "" for a namespace that is every one and a name that is any."""
    rows = sorted(atoms, key=lambda a: (a.space, a.group, a.resource, a.name, a.url, a.verb))[:MAX_LISTED]
    return [{"namespace": a.space, "verb": a.verb, "path": a.url} if a.url else
            {"namespace": a.space, "verb": a.verb, "apiGroup": a.group, "resource": a.resource, "name": a.name}
            for a in rows]  # fmt: skip


def _verbs(verbs: Iterable[str]) -> str:
    held = set(verbs)
    if "*" in held:
        return "do anything with"
    return ", ".join(sorted(held, key=lambda v: (_VERBS.index(v) if v in _VERBS else len(_VERBS), v)))


def _thing(a: Atom) -> str:
    if a.url:
        return f"the path {a.url}"
    if a.resource == "*":
        return "everything" if a.group == "*" else f"every kind of {a.group or 'the core API'}"
    return f"{a.resource}{f'.{a.group}' if a.group not in {'', '*'} else ''}{f' {a.name}' if a.name else ''}"


def phrase(atoms: Iterable[Atom], most: int = 5) -> str:
    """`get, list configmaps, secrets in shop; and create pods/exec in shop`."""
    by_thing: dict[tuple[str, str], set[str]] = defaultdict(set)
    for a in atoms:
        by_thing[(a.space, _thing(a))].add(a.verb)
    by_verbs: dict[tuple[str, str], list[str]] = defaultdict(list)
    for (space, thing), verbs in sorted(by_thing.items()):
        by_verbs[(space, _verbs(verbs))].append(thing)
    parts = []
    for (space, does), things in sorted(by_verbs.items()):
        more = f" and {len(things) - 6} more" if len(things) > 6 else ""
        parts.append(f"{does} {', '.join(things[:6])}{more}{f' in {space}' if space else ''}")
    return "; and ".join(parts[:most]) + (f"; and {len(parts) - most} more" if len(parts) > most else "")


def power(atoms: Iterable[Atom]) -> list[tuple[str, str]]:
    """The rights that lead to more, each with its namespace or "" for the whole cluster."""
    atoms = list(atoms)
    out: list[tuple[str, str]] = []

    def has(space: str, verbs: Iterable[str], groups: Iterable[str], resources: Iterable[str]) -> bool:
        asks = [Atom(space, v, g, r) for v in verbs for g in groups for r in resources]
        return any(r.space == space and r.covers(x) for x in asks for r in rules)

    none: frozenset[str] = frozenset()
    rules = [Rule(a.space, frozenset([a.verb]), frozenset([a.group]), frozenset([a.resource]), none, none)
             for a in atoms if not a.url and not a.name]  # fmt: skip
    for space in sorted({a.space for a in atoms if not a.url}):
        if any(a.space == space and (a.verb, a.group, a.resource) == ("*", "*", "*") for a in atoms):
            out.append(("do anything", space))
            continue
        for words, verbs, groups, resources in (
            ("read every Secret", ("get", "list", "watch"), ("",), ("secrets",)),
            ("make pods, and so run as any account there", _CHANGES, ("", "apps", "batch"), _MAKES_PODS),
            ("run commands in pods", ("create", "get"), ("",), ("pods/exec", "pods/attach")),
            ("run commands in pods", ("update", "patch"), ("",), ("pods/ephemeralcontainers",)),
            ("make tokens for any account there", ("create",), ("",), ("serviceaccounts/token",)),
            ("give rights it does not have", ("escalate", "bind"), (RBAC_GROUP,), ("roles", "clusterroles")),
            ("act as somebody else", ("impersonate",), ("",), ("users", "groups", "serviceaccounts")),
            ("reach every kubelet", ("get", "create"), ("",), ("nodes/proxy",)),
            ("change what is asked before every change", (*_CHANGES, "delete"),
             ("admissionregistration.k8s.io",), ("validatingwebhookconfigurations", "mutatingwebhookconfigurations")),
        ):  # fmt: skip
            if words not in [w for w, s in out if s == space] and has(space, verbs, groups, resources):
                out.append((words, space))
    return out


__all__ = ["CLUSTER_WIDE", "KINDS", "gone", "judge", "refused"]
