"""``kube-noob posture first-seen``: what an account did that it never did before (G680).

A stolen token is let in: its rights are its rights. What gives a thief away is that the account does something it has
never done, and most accounts of a cluster do the same few things every day. This reads an audit log of the past, keeps
what each account did, and says what in a newer log is not among it:

- **A deed** is a verb and a kind of object, and where: reading the Secrets of its own namespace is another deed than
  reading those of every namespace, and one Secret by name another than all of them.
- **Only deeds an attacker has a use for are findings**: a command in a container, a token for another account, a
  Secret, a grant, a guard taken away. The table is ``_weigh``. Other new things are counted.
- **A request that was refused** is one as well, a step lower, and one that was always refused and is let in now is new.
- The account is the one that logged in. Acting as somebody it never acted as is new too.

What the past holds is taken for usual: somebody who was there already is not found. It reads files only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from kube_noob import accounts, sanitize
from kube_noob.containment import runtime
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
#: A verb, a kind of object with its API group, and a subresource; for a path that is no object, the verb and the path
Deed = tuple[str, str, str]
_HEAD = "kube-noob first-seen"
_ACCOUNT, _NODE = "system:serviceaccount:", "system:node:"
#: So many things of one sort are kept of an account.
MANY = 50
#: In so many namespaces, and the account does it wherever it is asked to. A part of the cluster is still told apart.
ANYWHERE = 5
#: Three digits or more are a number that somebody counts up: pr-1234, and the 1234 is not what is new about it.
_COUNTED = re.compile(r"\d{3,}")
_READ, _READ_ALL, _CONNECT, _TRIED = "read", "read all", "connect", "try"
_CONNECTS = frozenset({"exec", "attach", "portforward", "proxy"})
#: Programs that a person types into. The token of an application in one of them has left its application.
_BY_HAND = re.compile(r"(?i)(kubectl|oc)[-_.]?v?[\d.]*(exe)?|curl|wget|python-requests|k9s|helm|httpie|lens|busybox")
_SHOWN = 8
#: In so many lines of any cluster somebody reads something.
_ENOUGH = 100
_ORDER = ("high", "medium", "low")
_LOWER = {"high": "medium", "medium": "low", "low": "low"}

_WORKLOADS = {"daemonsets.apps", "deployments.apps", "statefulsets.apps", "replicasets.apps", "jobs.batch",
              "cronjobs.batch", "replicationcontrollers"}  # fmt: skip
_GRANTS = ("roles.rbac.authorization.k8s.io", "clusterroles.rbac.authorization.k8s.io",
           "rolebindings.rbac.authorization.k8s.io", "clusterrolebindings.rbac.authorization.k8s.io",
           "groups.user.openshift.io", "securitycontextconstraints.security.openshift.io")  # fmt: skip
#: API groups in which guards are kept
_GUARDS = ("admissionregistration.k8s.io", "apiregistration.k8s.io", "kyverno.io", "gatekeeper.sh",
           "policies.kubewarden.io", "platform.stackrox.io", "falco.org")  # fmt: skip
_NETWORK = ("networkpolicies.networking.k8s.io", "adminnetworkpolicies.policy.networking.k8s.io",
            "baselineadminnetworkpolicies.policy.networking.k8s.io", "clusternetworkpolicies.policy.networking.k8s.io",
            "ciliumnetworkpolicies.cilium.io", "ciliumclusterwidenetworkpolicies.cilium.io",
            "networkpolicies.projectcalico.org", "globalnetworkpolicies.projectcalico.org",
            "egressfirewalls.k8s.ovn.org")  # fmt: skip
_KEEPS = {"namespaces", "persistentvolumeclaims", "persistentvolumes"}


def _weigh(deed: Deed, place: str) -> tuple[str, str] | None:
    """How much a deed is worth to an attacker and for what, or None where it is not in the table."""
    act, kind, sub = deed
    if act == _TRIED or kind.startswith("/"):
        return None
    writes = act not in (_READ, _READ_ALL, _CONNECT)
    if act == _CONNECT:
        return {
            "pods/exec": ("high", "runs a command in a container"),
            "pods/attach": ("high", "takes over the terminal of a container"),
            "nodes/proxy": ("high", "reaches a kubelet, which runs commands in every pod of its node"),
            "pods/portforward": ("medium", "opens a way to a port of a pod"),
            "pods/proxy": ("medium", "opens a way to a port of a pod"),
            "services/proxy": ("medium", "opens a way to a service"),
        }.get(f"{kind}/{sub}")
    if kind == "secrets":
        if act == _READ_ALL:
            return ("high", "gets every Secret there")
        return ("medium", "gets what is in a Secret") if act == _READ else ("medium", "can plant or change a login")
    if kind == "selfsubjectrulesreviews.authorization.k8s.io":
        return "medium", "asks for the list of its own rights, as somebody who does not know them"
    if not writes:
        return None
    if sub == "ephemeralcontainers":
        return "high", "puts a container into a running pod"
    if (kind, sub) == ("serviceaccounts", "token"):
        return "high", "makes a login for another account"
    if kind == "certificatesigningrequests.certificates.k8s.io":
        if sub == "status":
            return None
        return ("high", "approves a login") if sub == "approval" else ("medium", "asks for a login that lasts")
    if sub in ("status", "scale"):
        return None
    if kind in _GRANTS:
        return "high", "changes who may do what"
    if kind.endswith(_GUARDS):
        return "high", "changes what guards the cluster"
    if kind.endswith(_NETWORK):
        return "medium", "changes which connections are let through"
    if kind == "events" and act.startswith("delete"):
        return "high", "removes traces"
    if kind == "events.events.k8s.io" and act.startswith("delete"):
        return "high", "removes traces"
    if act == "deletecollection" or (act == "delete" and kind in _KEEPS and not sub):
        return "medium", "removes what may not come back"
    if (kind, sub) == ("pods", "binding"):
        return "medium", "puts a pod on a node of its choice"
    if sub:
        return None
    if kind == "pods" and act != "delete":
        return "medium", "runs a program of its choice"
    if kind in _WORKLOADS and act != "delete":
        return ("high", "runs a program on every node") if kind == "daemonsets.apps" else (
            "medium", "runs a program of its choice")  # fmt: skip
    if kind == "namespaces" and act != "delete":
        return "medium", "can change what Pod Security asks for there"
    if kind == "configmaps" and _is_system(place):
        return "high", "changes the settings of a part of the cluster"
    if kind in ("nodes", "persistentvolumes"):
        return "medium", "changes a node or a disk that every namespace shares"
    return None


def _is_system(place: str) -> bool:
    ns = place.partition("/")[0]
    return ns == "kube-system" or ns.startswith("openshift-")


def _shape(name: str) -> str:
    return _COUNTED.sub("#", name)


def _account(e: runtime.Event) -> str:
    who = e.authenticated or e.user
    if who.startswith(_NODE):
        return f"{_NODE}*"  # one node does what all do
    if who.startswith(_ACCOUNT):
        return _shape(who)
    return who or "nobody"


def _deed(e: runtime.Event) -> tuple[Deed, str]:
    """What a request does, and where: a namespace, a namespace and a name, or "" for everywhere."""
    if not e.resource:
        path = e.uri.partition("?")[0]
        return (e.verb, "/" + "/".join(path.split("/")[1:3]), ""), ""
    kind = f"{e.resource}.{e.group}" if e.group else e.resource
    reads = e.verb in ("get", "list", "watch")
    if e.sub in _CONNECTS and e.resource in ("pods", "services", "nodes"):
        act = _CONNECT
    elif reads:
        act = _READ if e.verb == "get" or e.name else _READ_ALL
    else:
        act = _TRIED if e.dry_run else e.verb
    place = _shape(e.ns)
    if kind == "secrets" and act == _READ:
        place = f"{place}/{_shape(e.name)}"
    return (act, kind, e.sub), place


def _begun(item: Obj) -> bool:
    """A line that was written before the answer was known. Another one follows."""
    return item.get("stage") == "RequestReceived"


def _controller(who: str) -> bool:
    """A part of Kubernetes that does its few things in whatever namespace there is work."""
    return (
        who == f"{_NODE}*" or who.startswith(("system:kube-", f"{_ACCOUNT}kube-system:")) or who == "system:apiserver"
    )


def _refused(e: runtime.Event) -> bool:
    return e.decision == "forbid" or e.code in (401, 403)


@dataclass
class _Known:
    """What one account did."""

    lines: int = 0
    first: str = ""
    last: str = ""
    #: deed -> where, for what was let in and for what was refused
    done: dict[Deed, set[str]] = field(default_factory=dict)
    refused: dict[Deed, set[str]] = field(default_factory=dict)
    programs: set[str] = field(default_factory=set)
    acted: set[str] = field(default_factory=set)

    def seen(self, when: datetime | None) -> None:
        self.lines += 1
        if when is not None:
            at = when.isoformat()
            self.first = min(self.first or at, at)
            self.last = max(self.last, at)

    def has(self, deed: Deed, place: str, refused: bool) -> bool:
        return self._in(self.done, deed, place) or (refused and self._in(self.refused, deed, place))

    @staticmethod
    def _in(held: dict[Deed, set[str]], deed: Deed, place: str) -> bool:
        where = held.get(deed, set())
        if place in where or "" in where:
            return True
        if place and not _is_system(place) and len({w.partition("/")[0] for w in where}) >= ANYWHERE:
            return True
        if len(where) > MANY and place.partition("/")[0] in {w.partition("/")[0] for w in where}:
            return True
        if deed == (_READ, "secrets", ""):  # who reads all of them there has read this one
            every = held.get((_READ_ALL, "secrets", ""), set())
            return "" in every or place.partition("/")[0] in every
        return False

    def add(self, deed: Deed, place: str, refused: bool) -> None:
        where = (self.refused if refused else self.done).setdefault(deed, set())
        # Names of Secrets are many. A namespace is kept however many there are.
        if (
            len(where) <= MANY
            or "/" not in place
            or place.partition("/")[0] not in {w.partition("/")[0] for w in where}
        ):
            where.add(place)


@dataclass
class Past:
    """What a log of the past holds."""

    accounts: dict[str, _Known] = field(default_factory=dict)
    first: datetime | None = None
    last: datetime | None = None
    lines: int = 0
    unread: int = 0
    #: A read is in it, so reads were written down
    reads: bool = False

    def of(self, who: str) -> _Known:
        return self.accounts.setdefault(who, _Known())

    def at(self, when: datetime | None) -> None:
        if when is not None:
            self.first = min(self.first or when, when)
            self.last = max(self.last or when, when)


def _program(item: Obj) -> str:
    agent = item.get("userAgent")
    return re.split(r"[/ (]", agent, maxsplit=1)[0][:80] if isinstance(agent, str) else ""


def _acts(e: runtime.Event, item: Obj) -> str:
    acted = item.get("impersonatedUser")
    if not isinstance(acted, dict):
        return ""
    groups = acted.get("groups")
    held = sorted(str(g) for g in groups if g != "system:authenticated") if isinstance(groups, list) else []
    return f"{acted.get('username')}" + (f" in {', '.join(held)}" if held else "")


def _when(e: runtime.Event, item: Obj) -> datetime | None:
    """When the API server received a request. A watch ends hours after that."""
    return runtime._time(item.get("requestReceivedTimestamp")) or e.when


def _note(past: Past, e: runtime.Event, item: Obj) -> None:
    known = past.of(_account(e))
    when = _when(e, item)
    past.at(when)
    past.lines += 1
    known.seen(when)
    deed, place = _deed(e)
    known.add(deed, place, _refused(e))
    if len(known.programs) <= MANY:
        known.programs.add(_program(item))
    if (acts := _acts(e, item)) and len(known.acted) <= MANY:
        known.acted.add(acts)


def learn(lines: Iterable[str], until: datetime | None = None, past: Past | None = None) -> Past:
    """What each account did, out of an audit log up to a time, or out of what ``save`` wrote."""
    from kube_noob import limits

    out = past or Past()
    rest = iter(limits.timed_lines(lines, "reading the log of the past"))
    first = next(rest, "")
    if first.startswith('{"' + _HEAD):
        _load(first, rest, out)
        return out

    def each(e: runtime.Event, item: Obj) -> None:
        when = _when(e, item)
        if _begun(item) or (until is not None and (when is None or when >= until)):
            return
        _note(out, e, item)

    def whole() -> Iterator[str]:
        yield first
        yield from rest

    read = accounts.read_log(whole(), each)
    out.reads = out.reads or read.reads or _reads(out)
    out.unread += read.unread
    return out


def _reads(past: Past) -> bool:
    """Whether reads were written down. A log without those has them of nobody."""
    return any(d[0] in (_READ, _READ_ALL) for k in past.accounts.values() for d in (*k.done, *k.refused))


# ------------------------------------------------------------------------------------------------- keeping it


def save(past: Past) -> str:
    """One line for all of it and one for each account. It holds names of accounts, namespaces and Secrets."""
    head = {_HEAD: 1, "first": past.first and past.first.isoformat(), "last": past.last and past.last.isoformat(),
            "lines": past.lines, "reads": past.reads}  # fmt: skip
    out = [json.dumps(head)]
    for who, k in sorted(past.accounts.items()):
        out.append(json.dumps({
            "account": who, "lines": k.lines, "first": k.first, "last": k.last,
            "done": [[*d, sorted(w)] for d, w in sorted(k.done.items())],
            "refused": [[*d, sorted(w)] for d, w in sorted(k.refused.items())],
            "programs": sorted(k.programs), "acted": sorted(k.acted)}))  # fmt: skip
    return "\n".join(out) + "\n"


def _load(first: str, rest: Iterable[str], out: Past) -> None:
    def deeds(rows: Any, held: dict[Deed, set[str]]) -> None:
        for act, kind, sub, where in rows:
            held.setdefault((str(act), str(kind), str(sub)), set()).update(str(w) for w in where)

    try:
        head = sanitize.loads_bounded(first)
        if head[_HEAD] != 1:
            raise ValueError("it is of another version")
        for at in (head["first"], head["last"]):
            out.at(runtime._time(at))
        out.lines += int(head["lines"])
        out.reads = out.reads or head["reads"] is True
        for line in rest:
            if line.strip():
                o = sanitize.loads_bounded(line)
                k = out.of(str(o["account"]))
                k.lines += int(o["lines"])
                k.first = min(x for x in (k.first, str(o["first"])) if x) if k.first or o["first"] else ""
                k.last = max(k.last, str(o["last"]))
                deeds(o["done"], k.done)
                deeds(o["refused"], k.refused)
                k.programs |= {str(x) for x in o["programs"]}
                k.acted |= {str(x) for x in o["acted"]}
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ConfigError(f"what was saved of the past cannot be read ({type(exc).__name__}): make it again") from exc


# ------------------------------------------------------------------------------------------------- the answer

_WEEK = timedelta(days=6, hours=12)
_LIMITS = [
    "What the past holds is taken for usual. Somebody who used an account before the past ends is not found in it.",
    "It sees only what the audit policy wrote: a request that the policy does not log at all is not in the log, and "
    "nothing in the log says so.",
    "A thief who does only what the account does every day does nothing new. `posture tokens` goes by where a token is "
    "used from.",
    "All nodes are one account here, and names that differ only in a number of three digits or more are one name. An "
    f"account that does a thing in {ANYWHERE} namespaces is taken to do it in any but those of the cluster itself, and "
    "Kubernetes' own parts and the accounts of kube-system in all.",
]


@dataclass
class _New:
    """One thing that is new, and how it gets into the past once somebody has said that it is fine."""

    level: str
    what: str
    why: str
    keep: Callable[[_Known], None]
    at: str = ""
    #: The requests, each of which can have several lines
    audits: set[str] = field(default_factory=set)


#: Kinds that are in no namespace
_WIDE = {"nodes", "namespaces", "persistentvolumes", "clusterroles", "clusterrolebindings"}


def _said(deed: Deed, place: str, e: runtime.Event) -> str:
    act, kind, sub = deed
    of = f"{kind}/{sub}" if sub else kind
    if act == _READ_ALL:
        wide = "" if kind.partition(".")[0] in _WIDE else " of every namespace"
        return f"reads all {of}" + (f" in {e.ns}" if place else wide)
    name = "/".join(x for x in (e.ns, e.name) if x)
    return f"{ {_READ: 'reads', _CONNECT: 'opens'}.get(act, act) } {of} {name}".strip()


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts).encode("utf-8", "surrogatepass")).hexdigest()[:12]


@dataclass
class _Judged:
    past: Past
    after: datetime | None = None
    #: What is new, for each account, and what else was, which nobody has much use for
    new: dict[str, dict[tuple[Any, ...], _New]] = field(default_factory=dict)
    other: dict[str, set[tuple[Any, ...]]] = field(default_factory=dict)
    #: The log without what is new in it
    now: Past = field(default_factory=Past)
    old: int = 0
    unjudged: int = 0

    def event(self, e: runtime.Event, item: Obj) -> None:
        if _begun(item):
            return
        when = _when(e, item)
        if when is not None and (when < self.after if self.after else self.past.last and when <= self.past.last):
            self.old += 1
            return
        who, (deed, place), refused = _account(e), _deed(e), _refused(e)
        known, own = self.past.accounts.get(who) or _Known(), self.now.of(who)
        self.now.at(when)
        self.now.lines += 1
        own.seen(when)

        def found(key: tuple[Any, ...], level: str, what: str, why: str, keep: Callable[[_Known], None]) -> None:
            held = self.new.setdefault(who, {})
            if key not in held:
                held[key] = _New(level, what, why, keep, when.isoformat() if when else "")
            held[key].audits.add(e.request[0])

        if acts := _acts(e, item):
            if acts in known.acted or len(known.acted) > MANY:
                own.acted.add(acts)
            else:
                level = "high" if "system:" in acts else "medium"
                found(("as", acts), _LOWER[level] if refused else level, f"acts as {acts}",
                      "takes the rights of another account" + (": refused" if refused else ""),
                      lambda k: k.acted.add(acts))  # fmt: skip
        program = _program(item)
        if who.startswith(_ACCOUNT) and _BY_HAND.fullmatch(program) and program not in known.programs:
            found(("with", program), "medium", f"comes with {program}",
                  "the token of an application in a tool for people", lambda k: k.programs.add(program))  # fmt: skip
        elif len(own.programs) <= MANY:
            own.programs.add(program)
        if known.has(deed, place, refused) or (deed in known.done and place and _controller(who)):
            own.add(deed, place, refused)
        elif deed[0] in (_READ, _READ_ALL) and not self.past.reads:
            self.unjudged += 1
        elif weight := _weigh(deed, place):
            level, why = weight
            if deed in known.done and place and not _is_system(place):
                level = _LOWER[level]  # it does this, and not there
            if refused:
                level, why = _LOWER[level], f"{why}: refused"
            elif known.has(deed, place, True):
                why += ": it was always refused until now"
            found((*deed, place, refused), level, _said(deed, place, e), why, lambda k: k.add(deed, place, refused))
        else:
            own.add(deed, place, refused)
            self.other.setdefault(who, set()).add((deed, place, refused))


def report(past: Past, lines: Iterable[str], accepted: Iterable[str] = (), after: datetime | None = None,
           same: bool = False) -> tuple[Obj, Past]:  # fmt: skip
    """What is new in a log, and the past together with all of the log that is no open finding. ``same``: the past was
    read from this very log."""
    from kube_noob import limits
    from kube_noob.detections import _answer, _count

    j = _Judged(past, after)
    read = accounts.read_log(limits.timed_lines(lines, "looking for what is new in the log"), j.event)
    findings: list[Obj] = []
    asked = {str(a) for a in accepted}
    for who, held in j.new.items():
        known = past.accounts.get(who)
        things = sorted(held.values(), key=lambda n: (_ORDER.index(n.level), n.at))
        key = f"first={_digest(who, sorted(map(str, held)))}"
        since = f"in {_count(known.lines, 'line')} since {known.first[:16]}" if known else "it is not in the past"
        findings.append({
            "id": "first-seen", "severity": things[0].level, "objects": [who],
            "title": f"{who}: {_count(len(held), 'thing')} that it never did before ({since})",
            "new": [{"what": n.what, "why": n.why, "severity": n.level, "times": len(n.audits), "first": n.at,
                     "auditIDs": sorted(n.audits)[:100]} for n in things], "acceptAs": key})  # fmt: skip
        if sanitize.visible(key) in asked:
            for n in things:
                n.keep(j.now.of(who))
    opened: list[Obj] = []
    if not past.lines:
        opened.append({"what": "the past holds no audit event, so everything in the log would be new"})
        findings = []
    if j.unjudged:
        opened.append({"what": f"{_count(j.unjudged, 'read')} of the log not judged: the past holds no read of "
                       "anybody, so it did not write them down", "acceptAs": "reads-not-in-the-past"})  # fmt: skip
    if j.old and not same:
        opened.append({"what": f"{_count(j.old, 'line')} of the log not judged: as old as the past or older",
                       "acceptAs": "older-lines"})  # fmt: skip
    if past.reads and j.now.lines >= _ENOUGH and not _reads(j.now) and not any(
            k[0] in (_READ, _READ_ALL) for held in j.new.values() for k in held):  # fmt: skip
        opened.append({"what": "the log holds no read of anybody and the past does, so the log does not write them "
                       "down", "acceptAs": "no-reads"})  # fmt: skip
    if not j.now.lines:
        opened.append({"what": "the log holds no audit event from after the past"})
    if runtime._ADMIN_ONLY in read.notes:
        opened.append({"what": "the log is AKS's kube-audit-admin, which leaves out every get and list: export "
                       "kube-audit", "acceptAs": "no-reads"})  # fmt: skip
    if "page" in read.notes:
        opened.append({"what": "the log is one page of a longer answer (it carries a next token): the rest is not in "
                       "it", "acceptAs": "one-page"})  # fmt: skip
    if read.unread:
        opened.append({"what": f"{_count(read.unread, 'line')} of the log cannot be read",
                       "acceptAs": f"lines={read.unread}"})  # fmt: skip
    span = [past.first and past.first.isoformat(), past.last and past.last.isoformat()]
    out = _answer(findings, opened, accepted, {
        "past": {"from": span[0], "to": span[1], "events": past.lines, "accounts": len(past.accounts),
                 "short": bool(past.first and past.last and past.last - past.first < _WEEK),
                 "unread": past.unread},
        "log": {"events": j.now.lines, "accounts": len(j.now.accounts)},
        "otherNew": {who: len(x) for who, x in sorted(j.other.items())}, "limits": _LIMITS})  # fmt: skip
    return out, _joined(past, j.now)


def _joined(past: Past, now: Past) -> Past:
    for who, k in now.accounts.items():
        into = past.of(who)
        into.lines += k.lines
        into.first = min((x for x in (into.first, k.first) if x), default="")
        into.last = max(into.last, k.last)
        for held, more in ((into.done, k.done), (into.refused, k.refused)):
            for deed, where in more.items():
                held.setdefault(deed, set()).update(where)
        into.programs |= k.programs
        into.acted |= k.acted
    past.lines += now.lines
    past.reads = past.reads or _reads(now)
    past.at(now.first)
    past.at(now.last)
    return past


def write(path: Path, past: Past) -> None:
    from kube_noob import receipt

    if path.exists():
        with path.open(encoding="utf-8", errors="replace") as f:
            if not f.read(len(_HEAD) + 2).startswith('{"' + _HEAD):
                raise ConfigError(f"{path} is there already, and is no past that this saved: give another name")
    receipt.write_text(path, save(past))


def text(r: Obj) -> str:
    import shlex

    from kube_noob.detections import _count

    p, log = r["past"], r["log"]
    lines = [f"kube-noob posture first-seen: {r['verdict']}",
             f"  the past: {_count(p['events'], 'line')} of {_count(p['accounts'], 'account')}"
             + (f", {p['from'][:16]} to {p['to'][:16]}" if p["from"] else "")
             + (": less than a week, so what is done once a week looks new" if p["short"] else ""),
             f"  the log: {_count(log['events'], 'line')} of {_count(log['accounts'], 'account')}"]  # fmt: skip
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        for n in f["new"][:_SHOWN]:
            times = f", {n['times']} times" if n["times"] > 1 else ""
            lines.append(f"    {n['first'][:19]} {n['what'][:200]}{times}: {n['why']}")
        if len(f["new"]) > _SHOWN:
            lines.append(f"    and {len(f['new']) - _SHOWN} more, in --format json")
        if not f["accepted"]:
            lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    if o := r["otherNew"]:
        lines.append(f"also new, and of little use to an attacker: {_count(sum(o.values()), 'thing')} by "
                     f"{_count(len(o), 'account')}, in --format json")  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])


def exit_code(r: Obj) -> int:
    from kube_noob import detections

    return detections.exit_code(r)
