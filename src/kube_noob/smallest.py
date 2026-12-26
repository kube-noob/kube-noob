"""``kube-noob posture rights``: which rights an account holds and does not use, and the smaller role that still does
its work (G683).

Scanners say that an account has too many rights, and nobody takes them away, because nobody can say what breaks. The
audit log has every request that an account made. This holds it against what the account may do, writes the role that is
left, and says what a log cannot tell:

- **Rights that no request shows.** The API server and the kubelets ask for some rights by themselves and write no
  line for it: ``use`` of a SecurityContextConstraints, ``bind`` and ``escalate``, an owner's ``finalizers``,
  ``create`` for an apply that makes something new or for a command in a pod, and the metrics of a kubelet, which it
  asks the API server about. These are kept, or added where the request shows that they were asked.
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
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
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
#: Who writes a binding again after it was changed by hand: a label or a note, and what to say
_WRITERS = (("annotations", "meta.helm.sh/release-name", "Helm release"), ("labels", "olm.owner", "the operator"),
            ("annotations", "argocd.argoproj.io/tracking-id", "Argo CD application"),
            ("labels", "argocd.argoproj.io/instance", "Argo CD application"),
            ("labels", "kustomize.toolkit.fluxcd.io/name", "Flux kustomization"),
            ("labels", "helm.toolkit.fluxcd.io/name", "Flux Helm release"))  # fmt: skip
_SHOWN = 6

_LIMITS = [
    "It knows what the account did while the log was written. Work that comes once a quarter, a failure that has not "
    "happened yet and a namespace that does not exist yet are not in it.",
    "A program that is given fewer rights can fail in a way that it reports nowhere. Watch the log for its refusals "
    "after the change, and keep the file that takes it back.",
    "Rights that come to an account by a group, such as those of every account, are left alone and named.",
    "An admission policy can ask about rights by itself (`authorizer` in CEL), and an operator of its own can, too. "
    "Rights with a verb that Kubernetes does not have are kept for that.",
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

    #: right -> how often, or 0 for one that the API server asked about beside another
    asked: dict[Atom, int] = field(default_factory=lambda: defaultdict(int))
    #: right that no line shows -> why it is needed
    beside: dict[Atom, str] = field(default_factory=dict)
    #: It wrote roles or bindings
    gives: bool = False
    pods: set[str] = field(default_factory=set)
    refused: int = 0


@dataclass
class Trail:
    did: dict[Account, Did] = field(default_factory=lambda: defaultdict(Did))
    #: Who asked whether somebody may do something, and the log does not hold about what
    unread: set[str] = field(default_factory=set)
    log: accounts._Log = field(default_factory=accounts._Log)
    #: kind -> resource and group, as far as the log shows both
    kinds: dict[str, tuple[str, str]] = field(default_factory=dict)


def _allowed(e: runtime.Event) -> bool:
    """The right was asked for and held, whatever came of the request after that."""
    return e.decision != "forbid" and e.code not in (401, 403)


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
        if isinstance(group, str) and group not in rights._WIDE and not group.startswith("system:serviceaccounts:"):
            yield Atom("", "impersonate", "", "groups", group)
    if isinstance(who.get("uid"), str) and who["uid"]:
        yield Atom("", "impersonate", _AUTHN, "uids", who["uid"])
    extra = who.get("extra")
    for key, values in extra.items() if isinstance(extra, dict) else ():
        for value in values if isinstance(values, list) else ():
            yield Atom("", "impersonate", _AUTHN, f"userextras/{str(key).lower()}", str(value))


def _review(t: Trail, e: runtime.Event, item: Obj) -> None:
    """Somebody else asked whether an account may do something: a kubelet, a proxy before metrics, an API of its own."""
    if e.resource not in ("subjectaccessreviews", "localsubjectaccessreviews") or e.group != "authorization.k8s.io":
        return
    spec = _at(item, "requestObject", "spec") or _at(item, "responseObject", "spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("user"), str):
        t.unread.add("the kubelets" if e.user.startswith("system:node:") else e.user)
        return
    who = _account(spec["user"])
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
    by = "a kubelet" if e.user.startswith("system:node:") else e.user
    t.did[who].beside.setdefault(atom, f"{by} asked the API server about it")


def read_log(lines: Iterable[str]) -> Trail:
    """What each account asked for and was let do."""
    t = Trail()

    def each(e: runtime.Event, item: Obj) -> None:
        if item.get("stage") == "RequestReceived":
            return
        kind = _at(item, "requestObject", "kind")
        if isinstance(kind, str) and e.resource and not e.sub:
            t.kinds.setdefault(kind, (e.resource, e.group))
        if e.code is None or e.code < 400:
            _review(t, e, item)
        if (first := _account(e.authenticated)) and e.user != e.authenticated and e.code != 403:
            for a in _acts(item):
                t.did[first].beside.setdefault(a, "it acted as somebody else")
        who = _account(e.user)
        if who is None:
            return
        did = t.did[who]
        did.pods.add(e.pod)
        if not _allowed(e):
            did.refused += 1
            return
        did.asked[_atom(e)] += 1
        if e.verb in ("update", "patch") and e.code == 201:
            did.beside.setdefault(_atom(e, "create"), "an apply or an update made something new")
        resource = f"{e.resource}/{e.sub}" if e.sub else e.resource
        if resource in _UPGRADED and e.verb == "get":
            did.beside.setdefault(_atom(e, "create"), "Kubernetes 1.35 and later ask for it beside get")
        if e.group == RBAC_GROUP and e.resource in _GIVES and e.verb in ("create", "update", "patch"):
            did.gives = True
        owners = _at(item, "requestObject", "metadata", "ownerReferences")
        for o in owners if isinstance(owners, list) else ():
            if isinstance(o, dict) and o.get("blockOwnerDeletion") is True and isinstance(o.get("kind"), str):
                group = str(o.get("apiVersion") or "").rpartition("/")[0]
                resource = t.kinds.get(o["kind"], ("", ""))[0] or f"{o['kind'].lower()}s"
                a = Atom(e.ns, "update", group, f"{resource}/finalizers", str(o.get("name") or ""))
                did.beside.setdefault(a, "OpenShift asks for it when an owner may not be deleted first")

    t.log = accounts.read_log(lines, each)
    return t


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

    def of(self, account: Account) -> tuple[list[Held], list[Rule], list[str]]:
        """What names the account, what it has by a group, and the roles that are not in the files."""
        own: list[Held] = []
        group: list[Rule] = []
        absent: list[str] = []
        for key, b in sorted(self.side.bindings.items()):
            if not rights.applies(b, key[1], account):
                continue
            if self.side.role_of(b, key) is None:
                absent.append(f"{_at(b, 'roleRef', 'kind')} {_at(b, 'roleRef', 'name')}")
            rules = self.side.rules_by(key)
            if account in rights._subjects(b, key[1]):
                own.append(Held(key, b, rules))
            else:
                group += rules
        return own, group, absent


def _kept(rule: Rule) -> Iterable[tuple[Atom, str]]:
    """The rights of a rule whose use no request shows, by name. A wildcard names none."""
    for a in rule.atoms():
        if a.url or "*" in (a.verb, a.resource):
            continue
        if a.verb not in _PLAIN and a.verb != "impersonate":
            yield a, f"no request shows whether it needs {a.verb}"
        elif a.resource.endswith("/finalizers"):
            yield a, "asked for beside other requests where owners are guarded, as on OpenShift"


def _by_others(rule: Rule) -> Iterable[Atom]:
    """The rights that a kubelet or a proxy asks about, and that no request of the account shows."""
    return (a for a in rule.atoms() if a.url or a.resource in _KUBELET)


@dataclass
class Smaller:
    """What is left of the rights of an account."""

    account: Account
    held: list[Held]
    did: Did
    #: right -> why it is in the new role
    need: dict[Atom, str] = field(default_factory=dict)
    unused: list[Atom] = field(default_factory=list)
    #: What the account can do by what it did not use, each with a namespace or "" for all
    power: list[tuple[str, str]] = field(default_factory=list)
    objects: list[Obj] = field(default_factory=list)
    #: Why the log cannot say that this is all that it needs
    waits: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _bare(a: Atom) -> Atom:
    return Atom(a.space, a.verb, a.group, a.resource, "", a.url)


def _shrink(own: list[Held], group: list[Rule], did: Did, unread: set[str]) -> tuple[dict[Atom, str], list[Atom]]:
    """The rights that it needs of those that name it, and the ones that nothing shows a use of."""
    need: dict[Atom, str] = {}
    rules = [r for h in own for r in h.rules]

    def take(a: Atom, why: str) -> bool:
        """Under the rule that allows it, so with the space and the names of that one."""
        if any(r.covers(a) for r in group):
            return True
        # The narrowest one: of its namespace before the one for all of them.
        found = sorted((r for r in rules if r.covers(a)), key=lambda r: (not r.space, bool(r.names)))
        for r in found[:1]:
            need.setdefault(Atom(r.space, a.verb, a.group, a.resource, a.name if r.names else "", a.url), why)
        return bool(found)

    times: dict[Atom, int] = defaultdict(int)
    for a, n in did.asked.items():
        times[_bare(a)] += n
    for a in did.asked:
        n = times[_bare(a)]
        take(a, f"{n} request{'s' if n != 1 else ''}")
        if a.verb in ("list", "watch"):  # one program does the one and then the other, and the log can hold one of them
            other = "watch" if a.verb == "list" else "list"
            take(Atom(a.space, other, a.group, a.resource, a.name), f"goes with {a.verb}")
    for a, why in did.beside.items():
        take(a, why)
    for r in rules:
        for a, why in _kept(r):
            take(a, why)
        for a in _by_others(r) if unread else ():
            take(a, "somebody else asks about it, and the log does not say of whom")
    unused = []
    for r in rules:
        for a in r.atoms():
            if not any(_touches(a, n) for n in need):
                unused.append(a)
    return need, list(dict.fromkeys(unused))


def _touches(held: Atom, need: Atom) -> bool:
    """Whether a right that is needed is, or is part of, one that is held."""
    if held.space != need.space or held.verb not in ("*", need.verb) or bool(held.url) != bool(need.url):
        return False
    if held.url:
        return held.url == need.url or (held.url.endswith("*") and need.url.startswith(held.url.rstrip("*")))
    if held.group not in ("*", need.group) or (held.name and held.name != need.name):
        return False
    _, sub, part = need.resource.partition("/")
    return held.resource in ("*", need.resource) or (bool(sub) and held.resource == f"*/{part}")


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


def _name(account: Account) -> str:
    """A name that fits, and is another one for another account."""
    whole = f"{account.space}-{account.name}-used"
    return whole if len(whole) <= 63 else f"{whole[:50].rstrip('-.')}-{_digest(whole)}"


def _objects(account: Account, need: Iterable[Atom]) -> list[Obj]:
    out: list[Obj] = []
    for space, rules in sorted(_rules_of(need).items()):
        meta: Obj = {"name": _name(account), **({"namespace": space} if space else {})}
        kind = "Role" if space else "ClusterRole"
        api = f"{RBAC_GROUP}/v1"
        out.append({"apiVersion": api, "kind": kind, "metadata": meta, "rules": rules})
        out.append({"apiVersion": api, "kind": f"{kind}Binding", "metadata": dict(meta),
                    "roleRef": {"apiGroup": RBAC_GROUP, "kind": kind, "name": meta["name"]},
                    "subjects": [{"kind": "ServiceAccount", "name": account.name,
                                  "namespace": account.space}]})  # fmt: skip
    return out


def _holds(objects: Iterable[Obj], group: list[Rule], did: Did) -> list[Atom]:
    """The requests of the log that the new rights would refuse. There are none, or there is a mistake here."""
    rules = [r for o in objects if "rules" in o
             for r in rights._rules(o, str(_at(o, "metadata", "namespace") or ""))] + group  # fmt: skip
    return [a for a in (*did.asked, *did.beside) if not any(r.covers(a) for r in rules)]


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

    def __init__(self, read: onenode._Reading, log: accounts._Log) -> None:
        self.owners: dict[Account, dict[str, bool]] = defaultdict(dict)
        stretches = log.stretches()

        def seen(t: datetime | None) -> bool:
            return t is not None and any(start <= t <= end for start, end in stretches)

        for ((ns, name), owner), at in accounts._holders(read).items():
            self.owners[Account("ServiceAccount", name, ns)][owner] = any(seen(began) for began, _ in at.started)
        for o in read.inv.objects.get("CronJob", ()):
            spec = _at(o, "spec", "jobTemplate", "spec", "template", "spec")
            if not isinstance(spec, dict):
                continue
            account = Account("ServiceAccount", str(spec.get("serviceAccountName") or "default"), ap._ns(o))
            last = runtime._time(_at(o, "status", "lastScheduleTime"))
            self.owners[account][ap._ref(o)] = seen(last)

    def waits(self, account: Account) -> list[str]:
        held = self.owners.get(account, {})
        late = sorted(owner for owner, started in held.items() if not started)
        cron = [x for x in late if x.startswith("CronJob/")]
        late = [x for x in late if x not in cron]
        out = []
        if late:
            out.append(f"{_some(late)} did not start while the log was written, and a program asks for most at its "
                       "start: restart it and keep the log")  # fmt: skip
        if cron:
            out.append(f"{_some(cron)} did not run while the log was written")
        return out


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


def _look(account: Account, roles: _Roles, t: Trail, work: _Work, short: str) -> Smaller | None:
    own, group, absent = roles.of(account)
    did = t.did.get(account) or Did()
    if not own or not any(h.rules for h in own):
        return None
    s = Smaller(account, own, did)
    s.need, s.unused = _shrink(own, group, did, t.unread)
    s.objects = _objects(account, s.need)
    s.power = [p for p in rights.power([a for h in own for r in h.rules for a in r.atoms()])
               if p not in rights.power(s.need)]  # fmt: skip
    if absent:
        s.waits.append(f"{_some(sorted(set(absent)))} is not in the files, so what it allows is not known")
    if short:
        s.waits.append(short)
    if did.gives:
        s.waits.append("it writes roles or bindings, and the API server lets nobody give a right that he does not "
                       "hold: what it may still have to give is not known")  # fmt: skip
    if not did.asked and not did.beside:
        s.waits.append("the log holds no request of it. kube-noob posture accounts says whether its token can go")
    s.waits += work.waits(account)
    if missed := _holds(s.objects, group, did):
        s.waits.append(f"the files do not allow all that it did, such as {rights.phrase(missed, 2)}: they are of "
                       "another time than the log, or a right comes from elsewhere")  # fmt: skip
    wild = [r for h in own for r in h.rules if "*" in r.verbs or "*" in r.resources]
    if wild:
        s.notes.append("It holds a wildcard, which also allows what no request shows, such as the use of a "
                       "SecurityContextConstraints. Add what you know that it needs")  # fmt: skip
    if t.unread and any(True for h in own for r in h.rules for _ in _by_others(r)):
        s.notes.append(f"{_some(sorted(t.unread))} asked the API server about the rights of accounts, and the log does "
                       "not say which: rights on kubelets and paths are kept. An audit policy with level Request for "
                       "subjectaccessreviews tells")  # fmt: skip
    if account not in work.owners:
        s.notes.append(
            "Nothing in the files runs as it, so its token is used from elsewhere, or by what comes and goes"
        )
    if group:
        s.notes.append("Rights that it has by a group stay as they are")
    return s


def _count(atoms: Iterable[Atom]) -> int:
    return len({_bare(a) for a in atoms})


def _where(power: Sequence[tuple[str, str]]) -> str:
    by: dict[str, list[str]] = defaultdict(list)
    for words, space in power:
        by[space].append(words)
    return "; ".join(f"{', '.join(words)}{f' in {space}' if space else ' in the whole cluster'}"
                     for space, words in sorted(by.items())[:_SHOWN])  # fmt: skip


def _steps(bindings: Iterable[tuple[Ref, Obj]], accounts: set[Account]) -> list[str]:
    """The commands that take the old rights away, once the new ones are there. Those of a binding are one command,
    since a place in its list of subjects is another one after the first is gone."""
    import shlex

    out = []
    for (kind, ns, name), binding in bindings:
        subjects = binding.get("subjects") or []
        mine = [i for i, x in enumerate(subjects) if set(rights._subjects({"subjects": [x]}, ns)) & accounts]
        where = ["-n", ns] if ns else []
        if len(mine) == len(subjects):
            out.append(shlex.join(["kubectl", "delete", kind.lower(), name, *where]))
            continue
        patch = [{"op": op, "path": f"/subjects/{i}", **({"value": subjects[i]} if op == "test" else {})}
                 for i in reversed(mine) for op in ("test", "remove")]  # fmt: skip
        out.append(shlex.join(["kubectl", "patch", kind.lower(), name, *where, "--type=json", "-p", json.dumps(patch)]))
    return out


def _bare_binding(b: Obj) -> Obj:
    """As it was applied, without what the API server writes into it."""
    meta = {k: v for k, v in (b.get("metadata") or {}).items() if k in ("name", "namespace", "labels", "annotations")}
    return {
        k: v
        for k, v in {**b, "metadata": meta}.items()
        if k in ("apiVersion", "kind", "metadata", "roleRef", "subjects")
    }


def report(files: Sequence[tuple[str, Sequence[Document]]], t: Trail, only: set[Account], days: float = 7,
           whole: bool = False, accepted: Iterable[str] = ()) -> Obj:  # fmt: skip
    from kube_noob.detections import _answer

    objects = [d.data for _, docs in files for d in docs if isinstance(d.data, dict)]
    roles = _Roles(objects)
    read = onenode._Reading(files)
    work = _Work(read, t.log)
    findings: list[Obj] = []
    opened: list[Obj] = []
    if missing := sorted({"ClusterRole", "ClusterRoleBinding", "RoleBinding"} - roles.known):
        opened.append({"what": f"no {' and no '.join(missing)} is in the files, so what accounts hold is not known. "
                       "Export roles,clusterroles,rolebindings,clusterrolebindings"})  # fmt: skip
    short = _short(t.log, timedelta(days=days))
    named = {
        s for key, b in roles.side.bindings.items() for s in rights._subjects(b, key[1]) if s.kind == "ServiceAccount"
    }
    left = sorted((a for a in named if a not in only and _PLATFORM.fullmatch(a.space)), key=str)
    look = sorted(only or named - set(left), key=str)
    rows: list[Obj] = []
    for account in look:
        s = _look(account, roles, t, work, short)
        label = f"{account.space}/{account.name}"
        if s is None:
            if account in only:
                opened.append({"what": f"{label}: no binding in the files names it"})
            continue
        if not s.unused:
            rows.append(_row(s, "small"))
            continue
        title = f"{label} holds {_held_count(s)} and used {_rights(_count({*s.did.asked, *s.did.beside}))}"
        why = (
            f"What it did not use lets it {_where(s.power)}"
            if s.power
            else f"It did not use: {rights.phrase(s.unused)}"
        )
        key = f"rights={_digest(label, sorted(map(str, s.unused)), sorted(map(str, s.need)))}"
        ready = not s.waits
        rows.append(_row(s, "ready" if ready else "wait"))
        if ready:
            level = "high" if any(not space for _, space in s.power) else "medium" if s.power else "low"
            if whole:
                findings.append({"id": "rights-unused", "severity": level, "objects": [label], "title": title,
                                 "why": why,
                                 "steps": _steps([(h.ref, h.binding) for h in s.held], {account}),
                                 "acceptAs": key})  # fmt: skip
        else:
            opened.append(
                {"what": f"{title}, but whether it needs more is not known: {'; '.join(s.waits)}", "acceptAs": key}
            )
    ready_ = [r for r in rows if r["state"] == "ready"]
    if ready_ and not whole:
        opened.append({"what": f"{_some([r['account'] for r in ready_])}: a smaller role is ready, if the log holds "
                       "the requests of every API server. Each writes its own: check that, and say so with "
                       "--every-api-server"})  # fmt: skip
    times = t.log.stretches()
    return _answer(findings, opened, accepted, {
        "accounts": rows, "left": [f"{a.space}/{a.name}" for a in left],
        "from": f"{times[0][0]:%Y-%m-%dT%H:%M:%SZ}" if times else "",
        "to": f"{times[-1][1]:%Y-%m-%dT%H:%M:%SZ}" if times else "", "limits": _LIMITS})  # fmt: skip


def _held_count(s: Smaller) -> str:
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
        "needs": [{**row, "why": s.need[a]} for a in sorted(s.need, key=_sorting) for row in rights._listed([a])],
        "unused": rights._listed(s.unused), "unusedPower": [{"can": w, "namespace": ns} for w, ns in s.power],
        "waits": s.waits, "notes": [*s.notes, *writers], "objects": s.objects,
        "steps": _steps([(h.ref, h.binding) for h in s.held], {s.account}),
        "before": [_bare_binding(h.binding) for h in s.held]}  # fmt: skip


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
        lines += [f"    note: {n}" for n in by[f["objects"][0]]["notes"]]
        lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    if small := [x["account"] for x in r["accounts"] if x["state"] == "small"]:
        lines.append(f"used all that they hold: {_some(small)}")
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


def written(r: Obj) -> dict[str, str]:
    """The files of --output-dir: the new rights, what takes the old ones away, and the way back. For accounts that the
    log says enough about, and that nobody accepted as they are."""
    from kube_noob.detections import _count as counted
    from kube_noob.yamlio import dump_documents

    ready = {f["objects"][0] for f in r["findings"] if not f["accepted"]}
    rows = [x for x in r["accounts"] if x["account"] in ready]
    if not rows:
        return {}
    head = f"# Written by kube-noob posture rights for {counted(len(rows), 'account')}. Read it before you use it.\n"
    bindings: dict[Ref, Obj] = {}
    for b in (b for x in rows for b in x["before"]):
        bindings[b["kind"], str(_at(b, "metadata", "namespace") or ""), str(_at(b, "metadata", "name"))] = b
    accounts_ = wanted(x["account"] for x in rows)
    away = [
        "#!/bin/sh",
        "# Run it after 1-new-rights.yaml was applied.",
        "set -eu",
        *_steps(bindings.items(), accounts_),
    ]
    return {
        "1-new-rights.yaml": head + dump_documents([o for x in rows for o in x["objects"]]),
        "2-take-away.sh": "\n".join(away) + "\n",
        "3-way-back.yaml": f"{head}# kubectl auth reconcile -f 3-way-back.yaml gives the old rights again, and then\n"
        "# kubectl delete -f 1-new-rights.yaml takes the new ones away.\n" + dump_documents(list(bindings.values())),
    }


def exit_code(r: Obj) -> int:
    from kube_noob import detections

    return detections.exit_code(r)
