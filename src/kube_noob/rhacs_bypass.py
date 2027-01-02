"""Who went around RHACS's admission controller, on what, since when, and what it would have said (G693).

A workload with the annotation ``admission.stackrox.io/break-glass`` is let through without a policy being asked.
StackRox counts it in a metric and writes a line into the log of its own pod. One of its policies, "Emergency
Deployment Annotation", alerts that the annotation is there. Nothing says who set it, for how long, what was changed
under it and which policies it went past, and every later change of that workload is let through as well. This reads
the annotation where it is now (manifests or an export) and where it came from (the API server's audit log), and asks
the policies that were not.

The admission controller also lets some callers and some namespaces through by itself. Those are told apart.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from kube_noob import re2, sanitize
from kube_noob import rhacs_objects as obj
from kube_noob import rhacs_run as run

Obj = dict[str, Any]
Ref = tuple[str, str, str]

#: The policy that is about the annotation itself.
ITS_OWN = "Emergency Deployment Annotation"
KEY = "admission.stackrox.io/break-glass"
#: Until when, by the policy of `rhacs break-glass` (G742). StackRox does not know it
UNTIL = "kube-noob.com/break-glass-until"
#: StackRox's own pattern. It has no end and a dot for any letter, so `kubeshop` is a namespace of the system to it.
_SYSTEM = re.compile(r"^kube.|^openshift.*|^redhat.*|^istio-system\Z")
_USERS = frozenset({"system:kube-scheduler", "system:kube-controller-manager", "system:kube-proxy"})
_RESOURCES = {
    ("apps", "deployments"): "Deployment", ("apps", "daemonsets"): "DaemonSet", ("apps", "statefulsets"): "StatefulSet",
    ("apps", "replicasets"): "ReplicaSet", ("", "replicationcontrollers"): "ReplicationController",
    ("batch", "jobs"): "Job", ("batch", "cronjobs"): "CronJob", ("", "pods"): "Pod",
    ("apps.openshift.io", "deploymentconfigs"): "DeploymentConfig",
}  # fmt: skip
_CHANGES = frozenset({"create", "update", "patch", "delete", "deletecollection"})


def system_namespace(name: str) -> bool:
    """``kubernetes.IsSystemNamespace``: where the admission controller lets everything through."""
    return name != "openshift-operators" and _SYSTEM.match(name) is not None


def _waved_through(user: str, groups: Sequence[str]) -> bool:
    """Whether StackRox asks no policy because of who asks."""
    account = user.removeprefix("system:serviceaccount:").partition(":")[0]
    return (user in _USERS or "system:nodes" in groups
            or (user.startswith("system:serviceaccount:") and system_namespace(account)))  # fmt: skip


@dataclass
class Bypass:
    """One time that the annotation was on a workload, from when it came to when it went."""

    kind: str
    namespace: str
    name: str
    #: What it says: a ticket, a reason, or nothing
    value: str = ""
    by: str = ""
    acting: str = ""
    how: str = ""
    since: str = ""
    #: Changes that were let through while it was there, with who made them
    changes: list[Obj] = field(default_factory=list)
    ended: str = ""
    ended_by: str = ""
    why_ended: str = ""
    #: It is on the workload in the files that were given
    now: bool | None = None
    #: The last that is known of the workload itself, to ask the policies about
    body: Obj | None = None
    #: The log begins when it was there already
    before: bool = False
    again: bool = False

    @property
    def open(self) -> bool:
        return self.now is True or (self.now is None and not self.ended)


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _text(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _annotation(o: Any) -> str | None:
    held = _dict(_dict(_dict(o).get("metadata")).get("annotations"))
    return _text(held[KEY]) if KEY in held else None  # A null is an empty text to Kubernetes, and it counts


#: Any, since they stand beside the text of the annotation
_SAME: Any = object()
_DARK: Any = object()


def _after(e: Obj) -> Any:
    """The annotation after this request: its text, None for none, _SAME where the request leaves it as it is, and
    _DARK where the log does not hold what was sent."""
    answer = e.get("responseObject")
    if isinstance(answer, dict) and isinstance(answer.get("metadata"), dict) and answer.get("kind") != "Status":
        return _annotation(answer)
    return _sent(e)


def _sent(e: Obj) -> Any:
    """What the request itself says of the annotation."""
    sent = e.get("requestObject")
    if e.get("verb") != "patch":
        return _annotation(sent) if isinstance(sent, dict) and sent.get("metadata") else _DARK
    if isinstance(sent, list):
        path = "/metadata/annotations"
        found: Any = _SAME
        for step in map(_dict, sent):
            at, op, value = _text(step.get("path")), step.get("op"), step.get("value")
            if op == "test":
                continue
            if op in ("copy", "move"):
                source = _text(step.get("from"))
                if op == "move" and source == f"{path}/{KEY.replace('/', '~1')}":
                    found = None
                elif _over(at, path) or (op == "move" and _over(source, path)):
                    return _DARK  # What was there is not in the request
                continue
            if at == f"{path}/{KEY.replace('/', '~1')}":
                found = None if op == "remove" else _text(value)
            elif at in (path, "/metadata", ""):
                held = value if at == path else _dict(value).get("annotations") if at == "/metadata" else _dict(
                    _dict(value).get("metadata")).get("annotations")  # fmt: skip
                found = _text(_dict(held)[KEY]) if op != "remove" and KEY in _dict(held) else None
        return found
    if isinstance(sent, dict):
        held = _dict(sent.get("metadata")).get("annotations", _SAME)
        if held is None or (isinstance(held, dict) and KEY in held and held[KEY] is None):
            return None
        return _SAME if held is _SAME or KEY not in _dict(held) else _annotation(sent)
    return _DARK


def _over(at: str, path: str) -> bool:
    """Whether a step of a JSON patch at this place can bring or take the annotation."""
    return path.startswith(at) or at == f"{path}/{KEY.replace('/', '~1')}"


@dataclass
class _Read:
    #: Requests on workloads of which the log does not hold the answer
    waiting: int = 0
    #: Deletions of all workloads that a selector finds, which the log does not list
    some: int = 0
    undated: int = 0
    seen: dict[Ref, list[Bypass]] = field(default_factory=dict)
    #: Changes of which the log does not say whether they set it, by who made them
    dark: dict[tuple[str, str], int] = field(default_factory=dict)
    waved: dict[tuple[str, str], int] = field(default_factory=dict)
    events: int = 0
    changes: int = 0
    unread: int = 0
    first: str = ""
    last: str = ""


def _read(lines: Iterable[str]) -> _Read:
    from kube_noob import accounts, limits

    out = _Read()
    told: set[tuple[Any, ...]] = set()
    pending: set[tuple[Any, ...]] = set()
    #: Workloads that are known to have been without it
    clean: set[Ref] = set()

    kept: list[tuple[str, int, Obj]] = []

    def each(_: Any, e: Obj) -> None:
        """Keep what changes a workload: several files, or one that several API servers wrote, are in no order."""
        ref = _dict(e.get("objectRef"))
        when = _text(e.get("requestReceivedTimestamp"))
        if when:
            out.first, out.last = min(out.first or when, when), max(out.last, when)
        if (_text(ref.get("apiGroup")), _text(ref.get("resource"))) in _RESOURCES and e.get("verb") in _CHANGES:
            out.undated += not when
            kept.append((when, len(kept), e))

    def follow(e: Obj, count: int) -> None:
        ref = _dict(e.get("objectRef"))
        kind = _RESOURCES.get((_text(ref.get("apiGroup")), _text(ref.get("resource"))))
        verb, when = _text(e.get("verb")), _text(e.get("requestReceivedTimestamp"))
        if kind is None or verb not in _CHANGES or ref.get("subresource") not in (None, "", "scale"):
            return
        code = _dict(e.get("responseStatus")).get("code")
        at_all = (e.get("auditID"), when, kind, ref.get("namespace"), ref.get("name"), verb)
        if e.get("stage") not in (None, "ResponseComplete"):
            pending.add(at_all)
            return
        pending.discard(at_all)
        if isinstance(code, int) and code >= 400:
            return
        answer = _dict(e.get("responseObject"))
        name = _text(ref.get("name")) or _text(_dict(answer.get("metadata")).get("name"))
        one = (e.get("auditID"), when, kind, ref.get("namespace"), name, verb)
        asked = parse_qs(urlsplit(_text(e.get("requestURI"))).query, keep_blank_values=True)
        if one in told or asked.get("dryRun"):
            return
        sent = _dict(e.get("requestObject"))
        if obj._tracked({"metadata": _dict((answer or sent).get("metadata"))}):
            return  # StackRox looks at its owner and never at what this one says
        if not name:  # The API server makes the name, and this log does not hold its answer
            name = f"{_text(_dict(sent.get('metadata')).get('generateName')) or '?'}* (request {count})"
        told.add(one)
        out.changes += 1
        who, groups = _text(_dict(e.get("user")).get("username")), _dict(e.get("user")).get("groups")
        acting = _text(_dict(e.get("impersonatedUser")).get("username"))
        if acting:
            groups = _dict(e.get("impersonatedUser")).get("groups")
        space = _text(ref.get("namespace"))
        at: Ref = (kind, space, name)
        if verb == "deletecollection" and (asked.get("labelSelector") or asked.get("fieldSelector")):
            out.some += 1
            return
        if verb.startswith("delete"):
            for (k, s, n), held in out.seen.items():
                if k == kind and s == space and (n == name or verb == "deletecollection") and not held[-1].ended:
                    held[-1].ended, held[-1].ended_by = when, who
                    held[-1].why_ended = "the workload was deleted"
            return
        listed = [g for g in groups if isinstance(g, str)] if isinstance(groups, list) else []
        if system_namespace(space) or space == "stackrox" or _waved_through(acting or who, listed):
            key = (acting or who, "its namespace" if system_namespace(space) or space == "stackrox" else "who asks")
            out.waved[key] = out.waved.get(key, 0) + 1
        now = _SAME if ref.get("subresource") == "scale" else _after(e)
        held = out.seen.get(at, [])
        current = held[-1] if held and not held[-1].ended else None
        if now is _DARK:
            out.dark[who, kind] = out.dark.get((who, kind), 0) + 1
            clean.discard(at)
            return
        body = answer if answer.get("spec") else _dict(e.get("requestObject")) if verb != "patch" else {}
        step = {"by": who, "actingAs": acting, "verb": verb, "at": when, "with": _agent(e)}
        fresh = verb == "create" or at in clean or (verb == "patch" and isinstance(_sent(e), str))
        if now is not _SAME:
            clean.discard(at)
        if now is None:
            clean.add(at)
            if current is not None:
                current.ended, current.ended_by, current.why_ended = when, who, "the annotation was taken away"
            return
        if current is None:
            if now is _SAME:
                return
            current = Bypass(kind, space, name, now, before=True)
            if fresh:  # Else it can have been there before, and who changed the rest did not set it
                current = Bypass(kind, space, name, now, who, acting, f"{verb} with {_agent(e)}", when)
            out.seen.setdefault(at, []).append(current)
        elif now is not _SAME:
            current.value = now
        current.changes.append(step)
        if body:
            current.body = {"apiVersion": _version(kind), "kind": kind, **body}

    log = accounts.read_log(limits.timed_lines(lines, "looking for the annotation"), each)
    for _, count, e in sorted(kept, key=lambda x: x[:2]):
        follow(e, count)
    out.events, out.unread, out.waiting = log.events, log.unread, len(pending)
    return out


def _version(kind: str) -> str:
    group = next(g for (g, _), k in _RESOURCES.items() if k == kind)
    return f"{group}/v1" if group else "v1"


def _agent(e: Obj) -> str:
    return _text(e.get("userAgent")).partition(" ")[0][:60] or "an unnamed client"


def report(ps: run.Policies, objects: Sequence[Any], log: Iterable[str] | None, *, ticket: str = "", cluster: str = "",
           now: dt.datetime | None = None) -> Obj:  # fmt: skip
    """``ticket`` is a pattern that the annotation's text has to match to count as accounted for."""
    now = now or dt.datetime.now(dt.UTC)
    read = _read(log) if log is not None else _Read()
    there: dict[Ref, Obj] = {}
    unread: list[Obj] = []
    for o in objects:
        kind = obj.kind_of(o)
        if kind not in obj.WORKLOADS:
            continue
        meta = _dict(o.get("metadata"))
        if obj._tracked(o):
            continue
        there[kind, _text(meta.get("namespace")) or "default", _text(meta.get("name"))] = o
    rows = [b for held in read.seen.values() for b in held]
    for at, o in there.items():
        value = _annotation(o)
        held = read.seen.get(at)
        last = held[-1] if held else None
        if value is None:
            if last is not None and not last.ended:
                last.now, last.why_ended = False, "it is gone in the files, and the log does not say who took it away"
            continue
        if last is None or last.ended:
            last = Bypass(*at, before=True, again=last is not None)
            rows.append(last)
        last.now, last.value, last.body = True, value, o
    out = []
    asked = [p for p in ps.held if "DEPLOY" in p.stages]
    for b in rows:
        row: Obj = {
            "workload": f"{b.kind}/{b.name}", "namespace": b.namespace, "open": b.open, "text": b.value,
            "by": b.by or None, "actingAs": b.acting or None, "how": b.how or None, "since": b.since or None,
            "changesLetThrough": len(b.changes), "changedBy": sorted({c["by"] for c in b.changes}),
            "ended": b.ended or None, "endedBy": b.ended_by or None, "whyEnded": b.why_ended or None,
        }  # fmt: skip
        if b.since and (hours := _hours(b.since, b.ended or read.last)) is not None:
            row["hours"], row["atLeast"] = hours, not b.ended  # An open one lasts as long as there is evidence of it
        if until := _text(_dict(_dict(_dict(b.body).get("metadata")).get("annotations")).get(UNTIL)):
            left = _hours(now.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), until)
            row["until"], row["over"] = until, left is None or left <= 0
        if ticket:
            row["accountedFor"] = re2.matches(ticket, b.value[:1000])
        if b.before:
            seen = "it is there again, and the log does not show who set it" if b.again else ""
            seen = seen or "it was there before the first change that the log shows"
            row["note"] = "who set it is in the audit log" if log is None else seen
        if b.body is not None:
            row["past"], row["pastUndetermined"] = _past(asked, b.body, objects, now, cluster)
        else:
            row["pastUnknown"] = "the log does not hold the workload as it was"
        out.append(row)
    out.sort(key=lambda r: (not r["open"], r["since"] or "", r["namespace"], r["workload"]))
    spaces = sorted({s for _, s, _ in there if system_namespace(s)})
    opened = [f"{n} change(s) of a {kind} by {who}: the log does not hold what was sent, so not whether it set the "
              "annotation" for (who, kind), n in sorted(read.dark.items())]  # fmt: skip
    if log is not None and not read.events:
        opened.append("the log holds no audit event")
    elif log is not None and not read.changes and not there:
        opened.append("the log holds no change of a workload, and no manifests were given")
    if read.waiting:
        opened.append(f"{read.waiting} change(s) of a workload of which the log holds no answer")
    if read.some:
        opened.append(f"{read.some} deletion(s) of all workloads that a selector finds: the log does not say which")
    if read.undated:
        opened.append(f"{read.undated} change(s) of a workload without a time, which can stand in the wrong order")
    if read.unread:
        opened.append(f"{read.unread} line(s) of the audit log cannot be read")
    waved = [{"who": who, "because": why, "changes": n} for (who, why), n in sorted(read.waved.items())]
    limits = ["RHACS can be set to heed no annotation (disableBypass): then these were asked about after all"]
    if log is None:
        limits.append("without --audit-log only what is there now is told, and not who set it or what is gone")
    if not objects:
        limits.append("without -f an annotation that was set before the log begins is not known")
    return {
        "command": "rhacs bypasses",
        "summary": {"open": sum(r["open"] for r in out), "ended": sum(not r["open"] for r in out),
                    "changesLetThrough": sum(r["changesLetThrough"] for r in out),
                    "withoutTicket": sum(not r.get("accountedFor", True) for r in out),
                    "workloads": len(there), "requests": read.events},
        "bypasses": out,
        "neverAsked": waved,
        "namespacesNeverBlocked": spaces,
        "log": {"from": read.first or None, "to": read.last or None} if log is not None else None,
        "notDetermined": opened, "notRead": unread, "limits": limits,
    }  # fmt: skip


def _hours(start: str, stop: str) -> float | None:
    try:
        a, b = (dt.datetime.fromisoformat(x.replace("Z", "+00:00")) for x in (start, stop))
        return round((b - a).total_seconds() / 3600, 1)
    except (ValueError, TypeError):
        return None


def _past(asked: list[Any], body: Obj, objects: Sequence[Any], now: dt.datetime, cluster: str) -> tuple[list[Obj], int]:
    """What the deploy-time policies say of the workload that they were not asked about."""
    around = [o for o in objects if obj.kind_of(o) in obj.AROUND]
    got = run.check(run.Policies(held=asked), [body, *around], now=now, cluster=cluster)
    past = []
    for r in got["results"]:
        if r["result"] == "violated" and r["policy"] != ITS_OWN:
            past.append({"policy": r["policy"], "severity": r["severity"], "wouldHaveBlocked": any(
                "refuses" in w or "scales" in w or "unschedulable" in w for w in r["centralWould"])})  # fmt: skip
    return past, got["summary"]["undetermined"]


def exit_code(r: Obj) -> int:
    s = r["summary"]
    if s["open"] or s["withoutTicket"]:
        return 1
    if r["notDetermined"] or r["notRead"] or not (s["workloads"] or s["requests"]):
        return 5
    return 0


def text(r: Obj) -> str:
    s = r["summary"]
    out = [f"{s['open']} open break-glass, {s['ended']} ended, {s['changesLetThrough']} changes let through unasked"]
    for b in r["bypasses"]:
        state = "OPEN" if b["open"] else "ended"
        lasted = f", {'at least ' if b['atLeast'] else ''}{b['hours']:g} hours" if b.get("hours") else ""
        out.append(f"{state}: {b['workload']} in {b['namespace']}{lasted}")
        acting = f" acting as {b['actingAs']}" if b["actingAs"] else ""
        by = f"{b['by']}{acting}, {b['how']}, {b['since']}" if b["by"] else b.get("note") or "not known"
        out.append(f"    set by: {by}")
        said = b["text"] or "nothing"
        out.append(f"    it says: {said}" + ("" if b.get("accountedFor", True) else " (no ticket)"))
        if b.get("until") and b["open"]:
            out.append(f"    until: {b['until']}" + (", which is over: take the annotation away" if b["over"] else ""))
        if b["changesLetThrough"] > 1:
            out.append(f"    let through: {b['changesLetThrough']} changes by {', '.join(b['changedBy'][:5])}")
        if b["whyEnded"]:
            who = f" by {b['endedBy']}, {b['ended']}" if b["endedBy"] else ""
            out.append(f"    ended: {b['whyEnded']}{who}")
        if "past" in b:
            hard = [p["policy"] for p in b["past"] if p["wouldHaveBlocked"]]
            soft = [p["policy"] for p in b["past"] if not p["wouldHaveBlocked"]]
            if hard:
                out.append(f"    would have been blocked by: {'; '.join(hard)}")
            if soft:
                out.append(f"    went past, alert only: {'; '.join(soft[:6])}"
                           + (f" and {len(soft) - 6} more" if len(soft) > 6 else ""))  # fmt: skip
            if b["pastUndetermined"]:
                out.append(f"    not determined for {b['pastUndetermined']} policies")
        else:
            out.append(f"    what it went past is not known: {b['pastUnknown']}")
    for w in r["neverAsked"][:10]:
        out.append(f"never asked, because of {w['because']}: {w['changes']} changes by {w['who'] or '?'}")
    if r["namespacesNeverBlocked"]:
        out.append(f"never blocked, by name: {', '.join(r['namespacesNeverBlocked'][:20])}")
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)
