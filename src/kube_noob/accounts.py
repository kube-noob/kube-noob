"""``kube-noob posture accounts``: rights that wait for an account, and API tokens nobody uses (G642).

**Rights that wait.** A RoleBinding may name a ServiceAccount that does not exist, and Kubernetes says nothing: a chart
was removed and left its binding, or a name was mistyped. Whoever may create an account in that namespace then gets the
rights, and the built-in roles ``edit`` and ``admin`` may (kubernetes v1.35.0, bootstrappolicy, ``editRules``). When the
namespace does not exist either, it is whoever may create one.

**Tokens nobody uses.** Most pods get a token of their account and never call the API server. With its audit log this
says which: a workload is told only when a pod of it started while the log was written, because many programs ask once,
at their start, and only when the log is known to hold every API server's requests, because each writes its own. A
request made with a pod's token names the pod, so two workloads that share an account are told apart.

It follows rights with the reader of ``posture one-node``, and reads files only.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob import onenode, sanitize
from kube_noob.onenode import _OWN_AUDIENCES, GROUP, USER, Account, _chain_text, _Cluster, _owner, _Reading, _tokens
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_PREFIX, _GROUPS = "system:serviceaccount:", "system:serviceaccounts:"
#: Whoever can create accounts here runs the cluster already.
_SYSTEM = ("kube-", "openshift-")
_LEAST = timedelta(days=1)
#: How long a program may take to ask for the first time
_STARTING = timedelta(hours=1)
_ORDER = ("high", "medium", "low")
#: What every account may do, bound or not
_EVERYBODY = {"system:discovery", "system:basic-user", "system:public-info-viewer", "basic-user"}

_LIMITS = [
    "A binding can wait on purpose: an operator or a chart that is still to be installed makes its account later.",
    "A token is used too when a pod shows it to something else than the API server, such as Vault or a proxy that asks "
    "who it is. That leaves a TokenReview in the log, made by whoever asked, and not a request of the pod.",
    "A program that needs the API server once a month looks unused in the log of a week.",
]


def _some(names: list[str]) -> str:
    return onenode._some(names, 3)


@dataclass
class _Log:
    first: datetime | None = None
    last: datetime | None = None
    events: int = 0
    unread: int = 0
    #: account -> the pods its requests name; "" for a request that names none
    asked: dict[Account, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: A read by some account is in it, so reads are written down.
    reads: bool = False
    #: Who asked whose a token is
    reviewers: set[str] = field(default_factory=set)


def read_log(lines: Iterable[str]) -> _Log:
    """An audit log, one event a line, in any of the wrappings `posture contain` reads."""
    from kube_noob.containment import runtime

    log = _Log()
    for line in lines:
        text = line.strip()
        if not text:
            continue
        start = text.find("{")
        try:
            body = sanitize.loads_bounded(text[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            body = None
        for item in runtime._unwrapped(body):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str) or "auditID" not in item:
                log.unread += 1
                continue
            e = runtime._event(item)
            when = runtime._time(item.get("requestReceivedTimestamp")) or e.when
            if when is None or not 1971 < when.year < 9000:
                log.unread += 1
                continue
            log.events += 1
            log.first = when if log.first is None else min(log.first, when)
            log.last = when if log.last is None else max(log.last, when)
            who = e.authenticated or e.user
            if e.resource == "tokenreviews" and not who.startswith("system:node:"):
                log.reviewers.add(who)
            if not who.startswith(_PREFIX):
                continue
            ns, _, name = who.removeprefix(_PREFIX).partition(":")
            log.asked[ns, name].add(e.token[1])
            log.reads = log.reads or e.verb in ("get", "list", "watch")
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


def _known(files: Sequence[tuple[str, Sequence[Document]]], read: _Reading) -> _Known:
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
    if kind == GROUP and name.startswith(_GROUPS):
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
    named: dict[Account, list[Obj]] = defaultdict(list)
    built_in = 0
    for b in [*read.inv.of("ClusterRoleBinding"), *read.inv.of("RoleBinding")]:
        for subject in ap._list(b.get("subjects")):
            a = _names(subject, ap._ns(b) if b.get("kind") == "RoleBinding" else "")
            if a is None or known.missing(*a) == "":
                continue
            if ap._labels(b).get("kubernetes.io/bootstrapping") == "rbac-defaults":
                built_in += 1
            elif b not in named[a]:
                named[a].append(b)
    if built_in:
        notes.append(f"{built_in} binding(s) Kubernetes makes itself name accounts it creates when it needs them")
    projects = _anybody_makes_namespaces(read.inv)
    unseen: dict[str, set[str]] = defaultdict(set)
    for (ns, name), bindings in sorted(named.items()):
        lacks = known.missing(ns, name)
        if lacks is None:
            unseen[ns] |= {ap._ref(b) for b in bindings}
            continue
        yield _finding(ns, name, bindings, lacks, projects, cluster)
    for ns, refs in sorted(unseen.items()):
        some = ", ".join(sorted(refs)[:3])
        why = f"whether the accounts {some} names in namespace {ns or '(none given)'} exist: the files do not hold "
        why += "all accounts of that namespace. Export them: kubectl get serviceaccounts,namespaces -A -o yaml"
        yield f"accounts:{ns}", {"open": why}


def _finding(ns: str, name: str, bindings: list[Obj], lacks: str, projects: str, cluster: _Cluster) -> tuple[str, Obj]:
    a: Account = (ns, name) if name else (GROUP, f"{_GROUPS}{ns}")
    chain, gaps = cluster.takes(a)
    who = f"{ns}/{name}" if name else f"every account of namespace {ns}"
    roles = [f"{ap._get(b, 'roleRef', 'kind') or 'role'!s} {ap._get(b, 'roleRef', 'name')}" for b in bindings]
    open_to_all = lacks == "namespace" and projects and not ns.startswith((*_SYSTEM, "default"))
    if ns.startswith(_SYSTEM):
        severity = "low"
    elif chain:
        severity = "high"
    else:
        severity = "medium" if gaps or open_to_all else "low"
    if lacks == "account":
        how = f"Whoever may create accounts in namespace {ns} gets it; the built-in roles edit and admin may."
    elif open_to_all:
        how = f"The namespace does not exist, and {projects} lets everybody who signs in create it."
    else:
        how = "The namespace does not exist, so whoever may create one gets it."
    if ns.startswith(_SYSTEM):
        how += " Only somebody who runs the cluster should be able to, so this is tidying up."
    gives = f"That account {_chain_text(chain)}." if chain else ""
    if gaps and not chain:
        gives = f"What it gives is not in the files: {gaps[0].reason}."
    refs = [ap._ref(b) for b in bindings]
    key = f"waiting={ns}/{name or '*'}"
    return key, {
        "id": "rights-waiting",
        "severity": severity,
        "title": f"{who} does not exist, and {len(refs)} binding(s) give it rights ({_some(sorted(set(roles)))})",
        "detail": f"{how} {gives}".strip(),
        "fix": f"Delete {_some(refs)}, or create the account if something still needs it.",
        "objects": refs,
    }


# -- tokens nobody uses ----------------------------------------------------------------------------------------------


@dataclass
class _Holder:
    pods: set[str] = field(default_factory=set)
    started: list[datetime] = field(default_factory=list)


def _holders(read: _Reading) -> dict[tuple[Account, str], _Holder]:
    """(account, workload) -> its running pods that hold a token for the API server."""
    from kube_noob.containment.runtime import _time

    present = {(str(s.obj.get("kind")), ap._ns(s.obj), ap._name(s.obj)): s.obj for s in read.sites}
    off = ap._Index.build(read.inv, [], []).no_automount
    out: dict[tuple[Account, str], _Holder] = defaultdict(_Holder)
    for s in read.live:
        for m in _tokens(s, read.inv, off):
            if m.audience not in _OWN_AUDIENCES:
                continue
            at = out[(ap._ns(s.obj), m.service_account), _owner(s.obj, present)]
            at.pods.add(ap._name(s.obj))
            if began := _time(ap._get(s.obj, "status", "startTime")):
                at.started.append(began)
    return dict(out)


def _rights(cluster: _Cluster, a: Account) -> tuple[str, str]:
    """(severity, what the token is good for) by the bindings that name the account."""
    chain, gaps = cluster.takes(a)
    if chain:
        return "high", f"The account {_chain_text(chain)}."
    grants, _ = ap.grants_of(cluster.inv, *a)
    own = sorted({g.role_ref for g in grants if g.role_ref.rpartition("/")[2] not in _EVERYBODY})
    if own:
        return "medium", f"The account holds {_some(own)}."
    return ("low", f"What the account may do is not in the files: {gaps[0].reason}.") if gaps else ("", "")


def _unused(read: _Reading, cluster: _Cluster, log: _Log, whole: bool, notes: list[str]) -> Iterable[tuple[str, Obj]]:
    holders = _holders(read)
    ask = "which tokens are unused: "
    if not holders:
        why = "no running pod with a token is in the files" if read.live else "no running pod is in the files"
        yield "log:no-pods", {"open": f"{ask}{why}. Add kubectl get pods -A -o yaml"}
        return
    if log.first is None or log.last is None or not log.reads:
        why = "holds no event" if log.first is None else "holds no read by an account, so its policy may drop them"
        yield "log:reads", {"open": f"{ask}the audit log {why}"}
        return
    span = log.last - log.first
    if span < _LEAST:
        hours = span.total_seconds() / 3600
        yield "log:short", {"open": f"{ask}the audit log covers {hours:.1f} hours, and a day is the least"}
        return
    shown = {(ap._ns(s.obj), ap._name(s.obj)) for s in read.live}
    powerless = 0
    late: list[str] = []
    rows: list[tuple[str, Obj]] = []
    for (a, owner), at in sorted(holders.items()):
        asked = log.asked.get(a, set())
        # A request that names no pod, or one that is gone, can be of any workload of the account.
        if asked & at.pods or any(not p or (a[0], p) not in shown for p in asked):
            continue
        severity, good = _rights(cluster, a)
        if not severity:
            powerless += 1
        elif not any(log.first <= began <= log.last - _STARTING for began in at.started):
            late.append(owner)
        else:
            days = f"{span.days} day{'s' if span.days != 1 else ''}"
            found = {
                "id": "token-unused",
                "severity": severity,
                "title": f"{owner} holds a token of {a[0]}/{a[1]} and sent no request with it in {days}",
                "detail": f"{good} Whoever gets into one of its {len(at.pods)} pod(s) has the token.",
                "fix": "Set automountServiceAccountToken: false in its pod template, after you checked that it does "
                "not show the token to something else.",
                "objects": [owner],
            }
            rows.append((f"unused={owner}@{a[0]}/{a[1]}", found))
    if rows and not whole:
        why = f"{_some([str(r['objects'][0]) for _, r in rows])}: no request with the token is in the log. Each API "
        why += "server writes its own: give the log of all of them, and say so with --every-api-server"
        yield "log:api-servers", {"open": why}
    else:
        yield from rows
    for owner in late:
        why = f"{owner} sent no request with its token, and none of its pods started while the log was written: a "
        yield f"unused:{owner}", {"open": why + "program that asks once, at its start, is not seen"}
    if powerless:
        notes.append(f"{powerless} workload(s) hold a token they did not use and that gives nothing")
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
    found = list(_waiting(read, cluster, _known(files, read), notes))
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
        found.append(("log:unread", {"open": f"{log.unread} line(s) of the audit log are no audit event"}))
    shown = {visible(k): k for k, _ in found} | {k: k for k, _ in found}  # what is printed is cleaned
    asked = {str(a) for a in accepted}
    take = {shown[a] for a in asked & set(shown)}
    rows = [{**f, "acceptAs": k, "accepted": k in take} for k, f in found if "open" not in f]
    rows.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"]), f["id"], f["title"]))
    opened = dict.fromkeys((k, f["open"]) for k, f in found if "open" in f)
    left = [{"what": w, "acceptAs": k} for k, w in opened if k not in take]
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
    said = ["No audit log is given, so which tokens are unused is not looked at. Give it with --audit-log."]
    answer: Obj = clean(
        {
            "verdict": "at-risk" if counted else "not-determined" if left else "ok",
            "bindings": len(read.inv.of("RoleBinding", "ClusterRoleBinding")),
            "auditLog": None
            if log is None
            else {
                "events": log.events,
                "from": log.first.isoformat() if log.first else None,
                "to": log.last.isoformat() if log.last else None,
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
