"""``kube-noob posture accounts``: rights that wait for an account, and API tokens nobody uses (G642).

**Rights that wait.** A RoleBinding may name a ServiceAccount that does not exist, and Kubernetes says nothing: a chart
was removed and left its binding, or a name was mistyped. Whoever may create an account in that namespace then gets the
rights, and the built-in roles ``edit`` and ``admin`` may (kubernetes v1.35.0, bootstrappolicy, ``editRules``). When the
namespace does not exist either, it is whoever may create one.

**Tokens nobody uses.** Most pods get a token of their account and never call the API server. With its audit log this
says which: a workload is told only when a pod of it started in a stretch of the log without an hour missing and ran for
a day of it, because many programs ask once, at their start, and only when the log is known to hold every API server's
requests, because each writes its own. A request made with a pod's token names the pod, so two workloads that share an
account are told apart.

It follows rights with the reader of ``posture one-node``, and reads files only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import onenode, sanitize
from kube_noob.onenode import _OWN_AUDIENCES, GROUP, USER, Account, _chain_text, _Cluster, _owner, _Reading, _tokens
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_PREFIX, _GROUPS = "system:serviceaccount:", "system:serviceaccounts:"
#: Namespaces every OpenShift has. There nobody but the platform makes one whose name starts with openshift-.
_OPENSHIFT = {"openshift", "openshift-config", "openshift-infra"}
#: OpenShift lets nobody ask for a project whose name starts so.
_NO_PROJECT = ("openshift-", "kubernetes-", "kube-")
_LEAST = timedelta(days=1)
_HOUR = timedelta(hours=1)
#: Events are kept by the ten minutes, so that a log of any length takes little memory
_STEP = 600
#: What OpenShift gives every account of a namespace (system:image-puller): to pull its images, and nothing else
_PULLS = "imagestreams/layers"
_ORDER = ("high", "medium", "low")

_LIMITS = [
    "A binding can wait on purpose: an operator or a chart that is still to be installed makes its account later.",
    "A token is used too when a pod shows it to something else than the API server, such as Vault or a proxy that asks "
    "who it is. That leaves a TokenReview in the log, made by whoever asked, and not a request of the pod.",
    "A program that needs the API server once a month looks unused in the log of a week, and one that makes only "
    "requests the audit policy leaves out, such as Events or health checks, looks unused in any.",
    "An hour that is missing from the log of one API server is not noticed when another one has it.",
]


def _some(names: list[str]) -> str:
    return onenode._some(names, 3)


@dataclass
class _Log:
    #: ten minutes -> their first and last event
    times: dict[int, tuple[datetime, datetime]] = field(default_factory=dict)
    events: int = 0
    unread: int = 0
    #: account -> the pods its requests name; "" for a request that names none
    asked: dict[Account, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: A read by some account is in it, so reads are written down.
    reads: bool = False
    #: Who asked whose a token is
    reviewers: set[str] = field(default_factory=set)
    #: What an export says of itself: one page of more, or a category that leaves reads out
    notes: set[str] = field(default_factory=set)

    def stretches(self) -> list[tuple[datetime, datetime]]:
        """The times in which no hour is missing, each as (its first event, its last)."""
        out: list[tuple[datetime, datetime]] = []
        for _, (first, last) in sorted(self.times.items()):
            if out and first - out[-1][1] <= _HOUR:
                out[-1] = out[-1][0], last
            else:
                out.append((first, last))
        return out


_STRING = r'"[^"\\]*+(?:\\.[^"\\]*+)*+"'
#: What parts an object, and what is a level further down: runs of brackets are one step, since whoever sends a body
#: chooses how many it has. A quote alone is one that nothing closes, and is tried once.
_PARTS = re.compile(rf'{_STRING}|[{{}}\[\],:"]', re.DOTALL)
_DEEP = re.compile(rf'{_STRING}|[{{\[]++|[}}\]]++|"', re.DOTALL)
_BODIES = ('"requestObject"', '"responseObject"')


def _members(text: str) -> dict[str, str] | None:
    """The members of the object that a text is, by their names as they are written, each as its text."""
    parts: dict[str, str] = {}
    depth, key, start, at = 0, "", -1, 0
    while m := (_PARTS if depth < 2 else _DEEP).search(text, at):
        t, at = m[0], m.end()
        if t == '"':
            return None  # cut inside of a text
        if t[0] in "{[":
            depth += len(t)
        elif t[0] in "}]":
            down = min(len(t), depth - 1) or 1  # one after the other where the outermost ends
            at = m.start() + down
            if depth == 1:
                if start >= 0:
                    if key in parts:
                        return None
                    parts[key] = text[start : m.start()]
                return parts if not text[at:].strip() else None
            depth -= down
        elif depth == 1:
            if t == "," and start >= 0:
                if key in parts:
                    return None
                parts[key], start = text[start : m.start()], -1
            elif t == ":" and start < 0:
                start = at
            elif start < 0:
                key = t
    return None


def without_objects(text: str) -> Obj | None:
    """An event without the objects that make it unreadable. The API server writes the body of a patch as it was
    sent, so whoever sends one can nest it deeper than anybody reads, name a key twice, or give a number of ten
    thousand digits. What he did, to what and as whom is in the rest."""
    parts = _members(text) if text.startswith("{") else None
    if parts is None:
        return None
    event: Obj = {}
    bad = False
    for name, raw in parts.items():
        body = name in _BODIES
        try:
            event[str(sanitize.loads_bounded(name))] = sanitize.loads_bounded(
                raw, object_pairs_hook=sanitize.unique_keys if body else None
            )
        except (ValueError, RecursionError):
            if not body:
                return None
            bad = True
    notes = event.get("annotations")
    event["annotations"] = {**(notes if isinstance(notes, dict) else {}), sanitize.UNREADABLE: "true"}
    return event if bad else None


def events(text: str, notes: set[str]) -> Iterator[tuple[Obj | None, bool]]:
    """The events in one line of a log, and whether something in each cannot be read. None is no event."""
    from kube_noob.containment import runtime

    start = text.find("{")
    try:
        body = sanitize.loads_bounded(text[start:]) if start >= 0 else None
    except (ValueError, RecursionError):
        body = without_objects(text[start:].strip())
    for item in runtime._unwrapped(body, notes=notes, rescue=without_objects):
        if not isinstance(item, dict) or not isinstance(item.get("verb"), str) or "auditID" not in item:
            yield None, True
        else:
            said = item.get("annotations")
            yield item, isinstance(said, dict) and sanitize.UNREADABLE in said


def read_log(lines: Iterable[str], each: Callable[[Any, Obj], None] | None = None) -> _Log:
    """An audit log, one event a line, in any of the wrappings `posture contain` reads. ``each`` is given every event,
    with what the log holds of it."""
    from kube_noob.containment import runtime

    log = _Log()
    for line in lines:
        text = line.strip()
        if not text:
            continue
        said: set[str] = set()
        held = list(events(text, said))
        log.notes |= said
        partial = runtime._ADMIN_ONLY in said
        for item, bad in held:
            log.unread += bad
            if item is None:
                continue
            e = runtime._event(item)
            log.events += 1
            if each is not None:
                each(e, item)
            who = e.authenticated or e.user
            if e.resource == "tokenreviews":
                log.reviewers.add("a kubelet" if who.startswith("system:node:") else who)
            if who.startswith(_PREFIX):
                ns, _, name = who.removeprefix(_PREFIX).partition(":")
                log.asked[ns, name].add(e.token[1])
                log.reads = log.reads or (e.verb in ("get", "list", "watch") and not partial)
            when = runtime._time(item.get("requestReceivedTimestamp")) or e.when
            if when is None or not 1971 < when.year < 9000:
                log.unread += 1  # it says who asked and not when
                continue
            if partial:
                continue  # it is a use, and no proof that a read would have been written then
            step = int(when.timestamp() // _STEP)
            first, last = log.times.get(step, (when, when))
            log.times[step] = min(first, when), max(last, when)
    return log


# -- rights that wait ------------------------------------------------------------------------------------------------


@dataclass
class _Known:
    """Which accounts and namespaces the files show, and where they show all of them."""

    accounts: dict[str, set[str]]
    namespaces: set[str]

    def missing(self, ns: str, name: str) -> str | None:
        """ "account" or "namespace" for what does not exist, "" when it is there, None when the files do not say.

        Every namespace has an account named default, so an export that lacks it lacks others too."""
        held = self.accounts.get(ns, set())
        if name in held or (name == "" and (held or ns in self.namespaces)):
            return ""
        if "default" in held:
            return "account"
        if ns in self.namespaces or held or "default" not in self.namespaces:
            return None
        return "namespace"


def _account_known(files: Sequence[tuple[str, Sequence[Document]]], read: _Reading) -> _Known:
    accounts: dict[str, set[str]] = defaultdict(set)
    for o in read.inv.of("ServiceAccount"):
        accounts[ap._ns(o)].add(ap._name(o))
    names = {
        ap._name(d.data)
        for _, docs in files
        for d in docs
        if isinstance(d.data, dict) and d.data.get("kind") == "Namespace" and d.data.get("apiVersion") == "v1"
    }
    return _Known(dict(accounts), names)


def _names(subject: Any, ns: str) -> Account | None:
    """(namespace, account) a subject stands for; an account of "" is every one of the namespace."""
    if not ap._subject_readable(subject):
        return None
    kind, name = subject["kind"], subject["name"]
    if kind == "ServiceAccount":
        return str(subject.get("namespace") or ns), name
    if kind == GROUP and name.startswith(_GROUPS) and name != _GROUPS:
        return name.removeprefix(_GROUPS), ""
    if kind == USER and name.startswith(_PREFIX) and name.count(":") == 3:
        where, _, who = name.removeprefix(_PREFIX).partition(":")
        return where, who
    return None


def _anybody_makes_namespaces(inv: ap.Inventory) -> str:
    """The binding that lets everybody who signs in make a project, as OpenShift has it."""
    for b in inv.of("ClusterRoleBinding"):
        if ap._get(b, "roleRef", "name") != "self-provisioners" and ap._get(b, "roleRef", "name") != "self-provisioner":
            continue
        for s in ap._list(b.get("subjects")):
            if isinstance(s, dict) and s.get("kind") == GROUP and str(s.get("name")).startswith("system:authenticated"):
                return ap._ref(b)
    return ""


def _waiting(read: _Reading, cluster: _Cluster, known: _Known, notes: list[str]) -> Iterable[tuple[str, Obj]]:
    """(what `--accept` takes, the finding), or (the same, {"open": why}) for what the files do not settle."""
    named: dict[Account, dict[str, Obj]] = defaultdict(dict)
    system: set[str] = set()
    openshift = known.namespaces | set(known.accounts) >= _OPENSHIFT
    for b in [*read.inv.of("ClusterRoleBinding"), *read.inv.of("RoleBinding")]:
        for subject in ap._list(b.get("subjects")):
            a = _names(subject, ap._ns(b) if b.get("kind") == "RoleBinding" else "")
            if a is None or known.missing(*a) == "":
                continue
            if a[0] == "kube-system" or (openshift and a[0].startswith("openshift-")):
                system.add(f"{a[0]}/{a[1] or '*'}")
            else:
                named[a][ap._ref(b)] = b
    if system:
        notes.append(
            f"Rights wait for {onenode._some(sorted(system), 20)}, in namespaces where only somebody who runs the "
            "cluster should be able to create an account. Kubernetes and OpenShift bind such accounts themselves"
        )
    projects = _anybody_makes_namespaces(read.inv)
    unseen: dict[str, set[str]] = defaultdict(set)
    for (ns, name), bindings in sorted(named.items()):
        lacks = known.missing(ns, name)
        if lacks is None:
            unseen[ns] |= set(bindings)
            continue
        yield _finding(ns, name, bindings, lacks, projects, cluster)
    for ns, refs in sorted(unseen.items()):
        why = f"whether the accounts {_some(sorted(refs))} names in namespace {ns or '(none given)'} exist: the files "
        why += (
            "do not hold all accounts of that namespace. Export them: kubectl get serviceaccounts,namespaces -A -o yaml"
        )
        yield f"accounts:{ns}@{_digest(*sorted(refs))}", {"open": why}


def _digest(*parts: str) -> str:
    """What was looked at, in the text to accept it by: with another binding or role it is another thing."""
    return hashlib.sha256("\0".join(parts).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _only_pulls(rule: Any) -> bool:
    """Judged by the rule, because whoever may write roles can give one of that name more."""
    return isinstance(rule, dict) and rule.get("verbs") == ["get"] and rule.get("resources") == [_PULLS]


def _rules(rules: Any) -> str:
    return json.dumps(rules, sort_keys=True, default=str)


def _finding(
    ns: str, name: str, bindings: dict[str, Obj], lacks: str, projects: str, cluster: _Cluster
) -> tuple[str, Obj]:
    a: Account = (ns, name) if name else (GROUP, f"{_GROUPS}{ns}")
    chain, gaps = cluster.takes(a)
    who = f"{ns}/{name}" if name else f"every account of namespace {ns}"
    roles = {
        x: f"{ap._get(b, 'roleRef', 'kind') or 'role'} {ap._get(b, 'roleRef', 'name')}" for x, b in bindings.items()
    }
    open_to_all = lacks == "namespace" and bool(projects) and ns != "default" and not ns.startswith(_NO_PROJECT)
    severity = "high" if chain else "medium" if gaps or open_to_all else "low"
    if lacks == "account":
        how = f"Whoever may create accounts in namespace {ns} gets it; the built-in roles edit and admin may."
    elif open_to_all:
        how = f"The namespace does not exist, and {projects} lets everybody who signs in create it."
    else:
        how = "The namespace does not exist, so whoever may create one gets it."
    gives = f"That account {_chain_text(chain)}." if chain else ""
    if gaps and not chain:
        gives = f"What it gives is not in the files: {gaps[0].reason}."
    given = {x: _rules(cluster.book.get(onenode._role_of(b))) for x, b in bindings.items()}
    refs, roled = sorted(bindings), _some(sorted(set(roles.values())))
    return f"waiting={ns}/{name or '*'}@{_digest(ns, name, gives, *(f'{x}={roles[x]}={given[x]}' for x in refs))}", {
        "id": "rights-waiting",
        "severity": severity,
        "title": f"{who} does not exist, and {len(refs)} binding(s) give it rights ({roled})",
        "detail": f"{how} {gives}".strip(),
        "fix": f"Delete {_some(refs)}, or create the account if something still needs it.",
        "objects": refs,
    }


# -- tokens nobody uses ----------------------------------------------------------------------------------------------


@dataclass
class _Holder:
    pods: set[str] = field(default_factory=set)
    #: (when the pod came to its node, when the last of its containers started), of the pods that run
    started: list[tuple[datetime, datetime]] = field(default_factory=list)


def _started(pod: Obj) -> tuple[datetime, datetime] | None:
    """None for a pod that waits, for an image for example: it never ran, so it cannot have asked."""
    from kube_noob.containment.runtime import _time

    began = _time(ap._get(pod, "status", "startTime"))
    held = ap._list(ap._get(pod, "status", "containerStatuses"))
    ran = [_time(ap._get(c, "state", k, "startedAt")) for c in held for k in ("running", "terminated")]
    each = [t for t in ran if t]
    if began is None or not each or len(each) < len(ap._list(ap._get(pod, "spec", "containers"))):
        return None
    return began, max(began, *each)


def _holders(read: _Reading) -> dict[tuple[Account, str], _Holder]:
    """(account, workload) -> its running pods that hold a token for the API server."""
    present = {(str(s.obj.get("kind")), ap._ns(s.obj), ap._name(s.obj)): s.obj for s in read.sites}
    off = ap._Index.build(read.inv, [], []).no_automount
    out: dict[tuple[Account, str], _Holder] = defaultdict(_Holder)
    for s in read.live:
        for m in _tokens(s, read.inv, off):
            if m.audience not in _OWN_AUDIENCES:
                continue
            at = out[(ap._ns(s.obj), m.service_account), _owner(s.obj, present)]
            at.pods.add(ap._name(s.obj))
            if ran := _started(s.obj):
                at.started.append(ran)
    return dict(out)


def _rights(cluster: _Cluster, a: Account) -> tuple[str, str, str]:
    """(severity, what the token is good for, a digest of all of it). Rights every account of the cluster has make no
    token worth more than another, unless they take the cluster."""
    chain, gaps = cluster.takes(a)
    grants, _ = ap.grants_of(cluster.inv, *a)
    mine = f"subject Group {_GROUPS}{a[0]}"
    own = [
        g
        for g in grants
        if not g.subject.startswith("subject Group ") or (g.subject == mine and not _only_pulls(g.rule))
    ]
    digest = _digest(*sorted(f"{g.role_ref}={g.namespace}={_rules(g.rule)}" for g in own))
    if chain:
        return "high", f"The account {_chain_text(chain)}.", digest
    if own:
        return "medium", f"The account holds {_some(sorted({g.role_ref for g in own}))}.", digest
    if gaps:
        return "low", f"What the account may do is not in the files: {gaps[0].reason}.", digest
    return "", "", ""


def _cannot_say(read: _Reading, log: _Log, holders: Any) -> str:
    """Why the files cannot show that a token is unused, whichever it is."""
    if not holders:
        why = "with a token for the API server " if read.live else ""
        return f"no running pod {why}is in the files. Add kubectl get pods -A -o yaml"
    if "page" in log.notes:
        return "the audit log is one page of a longer answer, and the rest is not in it"
    if not log.times and log.notes:
        return "the audit log is AKS's kube-audit-admin, which leaves out every get and list. Export kube-audit"
    if not log.times:
        return "the audit log holds no event"
    if not log.reads:
        return "the audit log holds no read by an account, so its policy may drop them"
    longest = max(end - start for start, end in log.stretches())
    if longest < _LEAST:
        hours = longest / _HOUR
        return f"the audit log covers {hours:.1f} hours without one missing, and a day is the least"
    return ""


def _unused(read: _Reading, cluster: _Cluster, log: _Log, whole: bool, notes: list[str]) -> Iterable[tuple[str, Obj]]:
    holders = _holders(read)
    if why := _cannot_say(read, log, holders):
        yield "", {"open": f"which tokens are unused: {why}"}
        return
    stretches = log.stretches()
    shown = {(ap._ns(s.obj), ap._name(s.obj)) for s in read.live}
    powerless = 0
    late: list[str] = []
    rows: list[tuple[str, Obj]] = []
    for (a, owner), at in sorted(holders.items()):
        asked = log.asked.get(a, set())
        # A request that names no pod, or one that is gone, can be of any workload of the account.
        if asked & at.pods or any(not p or (a[0], p) not in shown for p in asked):
            continue
        severity, good, all_of_it = _rights(cluster, a)
        seen = [end - ran for start, end in stretches for began, ran in at.started if start <= began and ran <= end]
        if not severity:
            powerless += 1
        elif not seen or max(seen) < _LEAST:
            late.append(owner)
        else:
            days = f"{max(seen).days} day{'s' if max(seen).days != 1 else ''}"
            found = {
                "id": "token-unused",
                "severity": severity,
                "title": f"{owner} holds a token of {a[0]}/{a[1]} and sent no request with it in {days}",
                "detail": f"{good} Whoever gets into one of its {len(at.pods)} pod(s) has the token.",
                "fix": "Set automountServiceAccountToken: false in its pod template, after you checked that it does "
                "not show the token to something else.",
                "objects": [owner],
            }
            rows.append((f"unused={owner}@{a[0]}/{a[1]}@{_digest(owner, *a, good, all_of_it)}", found))
    if rows and not whole:
        why = f"{_some([str(r['objects'][0]) for _, r in rows])}: no request with the token is in the log. Each API "
        why += "server writes its own: give the log of all of them, and say so with --every-api-server"
        yield f"log:api-servers@{_digest(*(k for k, _ in rows))}", {"open": why}
    else:
        yield from rows
    for owner in late:
        why = f"{owner} sent no request with its token, and the log does not hold a start of it with a day after it: a "
        yield f"unused:{owner}", {"open": why + "program that asks once, at its start, is not seen"}
    if powerless:
        notes.append(f"{powerless} workload(s) hold a token they did not use, of an account with no rights of its own")
    if log.reviewers and (rows or late):
        who = _some(sorted(log.reviewers))
        notes.append(f"{who} asked the API server whose a token is: a pod may show its token there")


# -- the report ------------------------------------------------------------------------------------------------------


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    log: _Log | None = None,
    accepted: Iterable[str] = (),
    *,
    every_api_server: bool = False,
) -> Obj:
    """``every_api_server``: the caller checked that the log holds the requests of all of them. ``accepted`` is what
    somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    read = _Reading(files)
    cluster = read.cluster()
    notes: list[str] = []
    found = list(_waiting(read, cluster, _account_known(files, read), notes))
    if log is not None:
        found += _unused(read, cluster, log, every_api_server, notes)
    for kind in ("ClusterRoleBinding", "RoleBinding"):
        if not read.inv.of(kind):
            found.append(
                (f"no-{kind}", {"open": f"no {kind} is in the files, and every cluster has some: export them"})
            )
    unread = [f"{ap._ref(b)}: a subject of it cannot be read, so whom it binds is not known" for b in cluster.any]
    for line in dict.fromkeys(
        [*unread, *read.inv.rbac_unread, *(w for k, w in read.unsettled if k.startswith("unread:"))]
    ):
        found.append((f"unread:{line.split(': ')[0].split(' (')[0]}", {"open": line}))
    for name in sorted(read.inv.unplaced):
        if name.split("/")[0] in ("RoleBinding", "ServiceAccount"):
            found.append((f"no-namespace:{name}", {"open": f"{name} has no namespace, so whose it is is not known"}))
    if log is not None and log.unread:
        why = f"{log.unread} line(s) of the audit log are no audit event, or do not say when it was"
        found.append((f"log:unread={log.unread}", {"open": why}))
    keys = [k for k, _ in found if k]
    shown = {visible(k): k for k in keys} | {k: k for k in keys}  # what is printed is cleaned
    asked = {str(a) for a in accepted}
    take = {shown[a] for a in asked & set(shown)}
    rows = [{**f, "acceptAs": k, "accepted": k in take} for k, f in found if "open" not in f]
    rows.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"]), f["id"], f["title"]))
    opened = dict.fromkeys((k, f["open"]) for k, f in found if "open" in f)
    left = [{"what": w, **({"acceptAs": k} if k else {})} for k, w in opened if k not in take]
    left += [
        {"what": f"nothing here is accepted as {a}: give it exactly as the report prints it"}
        for a in sorted(asked - set(shown))
    ]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    counted = [f for f in rows if not f["accepted"]]
    times = log.stretches() if log else []
    said = ["No audit log is given, so which tokens are unused is not looked at. Give it with --audit-log."]
    answer: Obj = clean(
        {
            "verdict": "at-risk" if counted else "not-determined" if left else "ok",
            "bindings": len(read.inv.of("RoleBinding", "ClusterRoleBinding")),
            "auditLog": None
            if log is None
            else {
                "events": log.events,
                "from": times[0][0].isoformat() if times else None,
                "to": times[-1][1].isoformat() if times else None,
            },
            "findings": rows,
            "notDetermined": left,
            "acceptedUndetermined": [{"what": w} for k, w in opened if k in take],
            "notes": notes,
            "limits": [*(said if log is None else _LIMITS[1:]), _LIMITS[0]],
        }
    )
    return answer


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    import shlex

    lines = [f"kube-noob posture accounts: {r['verdict']}", f"{r['bindings']} binding(s) read"]
    if held := r["auditLog"]:
        lines[-1] += f", {held['events']} request(s) in the audit log from {held['from']} to {held['to']}"
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  {f['detail']}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {x['what']}")
            if "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += ["worth knowing, not counted:", *(f"  - {n}" for n in r["notes"])] if r["notes"] else []
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
