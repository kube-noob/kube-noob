"""``kube-noob policy ready``: may this policy go from warning to refusing, and what stops when it does (G673).

Most admission policies start on Warn and Audit, and stay there, because nobody can say what would break. Two things
together answer it:

- **What was tried.** Under ``Audit`` the API server writes each request that a ValidatingAdmissionPolicy would refuse
  into its audit log. No such line in a week is worth something only when the log is known to be whole: it holds every
  API server's requests, no hour is missing, and the week began after the policy was last changed.
- **What is there.** A workload that nobody touched in that week leaves no line. On the day after the switch it can no
  longer be scaled, and when its node is drained its Pods are not made again. So each object in the files is asked
  about: as an update that changes nothing, and as the Pod that its controller makes.

Only both together make a policy ready. It reads files, and prints the command that switches.
"""

from __future__ import annotations

import json
import shlex
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from kube_noob import accounts, running, vap
from kube_noob.containment import runtime
from kube_noob.receipt import digest_of
from kube_noob.sanitize import loads_bounded
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_POLICY, _BINDING = "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"
_WRITES = ("create", "update", "patch")
_DAY, _HOUR = timedelta(days=1), timedelta(hours=1)
_SOMEBODY: Obj = {"username": "somebody", "groups": ["system:authenticated"]}
_MAKERS = {
    "Deployment": "replicaset-controller",
    "ReplicaSet": "replicaset-controller",
    "StatefulSet": "statefulset-controller",
    "DaemonSet": "daemon-set-controller",
    "Job": "job-controller",
    "CronJob": "job-controller",
    "ReplicationController": "replication-controller",
}

_LIMITS = [
    "It judges ValidatingAdmissionPolicies. Kyverno and Gatekeeper write what they would refuse into reports of their "
    "own.",
    "A log says what was tried in its time. A job that runs once a quarter is only seen among the objects.",
    "An update is asked about as one that changes nothing. A webhook that changes the object first is not known here.",
    "That the logs are those of every API server is your word (--every-api-server), and so is that the files hold "
    "every object the policy looks at (--complete).",
]


@dataclass
class _Failure:
    when: datetime
    who: str
    verb: str
    what: str  # resource namespace/name


@dataclass
class _Seen:
    log: accounts._Log | None = None
    failed: dict[str, list[_Failure]] = field(default_factory=lambda: defaultdict(list))  # by binding
    nameless: int = 0  # annotations that do not say which binding
    written: dict[str, datetime] = field(default_factory=dict)  # the last write of a resource


def read_log(lines: Iterable[str]) -> _Seen:
    seen = _Seen()

    def each(e: runtime.Event, item: Obj) -> None:
        if e.when is None or e.verb not in _WRITES or "dryRun=All" in e.uri:
            return
        seen.written[e.resource] = max(seen.written.get(e.resource, e.when), e.when)
        notes = item.get("annotations")
        if not isinstance(notes, dict) or runtime._VAP_FAILURE not in notes or (e.code or 200) >= 400:
            return
        value = notes[runtime._VAP_FAILURE]
        try:
            rows = loads_bounded(value) if isinstance(value, str) else None
        except (ValueError, RecursionError):
            rows = None
        for row in rows if isinstance(rows, list) and rows else [None]:
            binding = row.get("binding") if isinstance(row, dict) else None
            if not isinstance(binding, str) or not binding:
                seen.nameless += 1
                continue
            name = e.name or _made(item) or "(no name)"
            seen.failed[binding].append(
                _Failure(e.when, e.user, e.verb, f"{e.resource} {e.ns + '/' if e.ns else ''}{name}")
            )

    seen.log = accounts.read_log(lines, each)
    return seen


def _made(item: Obj) -> str:
    """The name of what was made, where the log holds the answer."""
    name = running._sub(item, "responseObject", "metadata", "name")
    return name if isinstance(name, str) else ""


def _changed(o: Obj) -> datetime | None:
    """When somebody last wrote it. Its status is no change."""
    meta = vap.meta(o)
    times = [_time(meta.get("creationTimestamp"))]
    for m in meta.get("managedFields") or []:
        if isinstance(m, dict) and m.get("subresource") != "status":
            times.append(_time(m.get("time")))
    return max((t for t in times if t), default=None)


def _time(value: Any) -> datetime | None:
    return runtime._time(value) if isinstance(value, str) else None


def _resources(policy: Obj) -> set[str]:
    out: set[str] = set()
    rules = running._sub(policy, "spec", "matchConstraints", "resourceRules")
    for r in rules if isinstance(rules, list) else []:
        held = r.get("resources") if isinstance(r, dict) else None
        out |= {str(x) for x in held if "/" not in str(x)} if isinstance(held, list) else set()
    return out


@dataclass
class _Answer:
    """What is known of one binding."""

    hits: list[tuple[str, str, str]] = field(default_factory=list)  # kind of finding, the object, the message
    why: dict[str, str] = field(default_factory=dict)  # what is not known, with what has to stay so to be accepted
    asked: int = 0
    first: datetime | None = None


def _ask(policy: Obj, binding: Obj, objects: Sequence[Obj], spaces: dict[str, Obj], out: _Answer) -> None:
    """What the binding would do with what is there, if it refused."""
    strict = {**binding, "spec": {**binding["spec"], "validationActions": ["Deny"]}}

    def decide(req: vap.Request, kind: str, what: str) -> None:
        d = vap.decide(policy, [strict], req, objects)
        if d.outcome == "not-matched":
            return
        out.asked += 1
        if d.outcome == "denied":
            out.hits.append((kind, what, d.violations[0].message))
        elif d.outcome == "undetermined":
            for u in dict.fromkeys(d.unknown):
                out.why.setdefault(f"whether it refuses {what}: {u.partition(': ')[2] or u}", "")

    for o in objects:
        kind, meta = str(o.get("kind")), vap.meta(o)
        if kind in (_POLICY, _BINDING):
            continue
        owned = any(isinstance(r, dict) and r.get("controller") is True for r in meta.get("ownerReferences") or [])
        inside = f"{meta['namespace']}/" if meta.get("namespace") else ""
        what = f"{kind} {inside}{meta.get('name')}"
        space = spaces.get(str(meta.get("namespace") or "default"))
        if not owned:
            decide(vap.Request(o, old=o, operation="UPDATE", namespace=space, user=_SOMEBODY), "change", what)
        pod = vap.pod_of(o)
        if pod is not None and not owned:
            maker = {"username": f"system:serviceaccount:kube-system:{_MAKERS.get(kind, 'job-controller')}",
                     "groups": ["system:serviceaccounts", "system:serviceaccounts:kube-system"]}  # fmt: skip
            decide(vap.Request(pod, namespace=space, user=maker), "pods", what)


def _watched(policy: Obj, binding: Obj, seen: _Seen | None, days: int, every: bool, out: _Answer) -> list[_Failure]:
    """What the log says since the policy is as it is, and why that is not enough. Returns what would be refused."""
    bname = str(vap.meta(binding).get("name"))
    if seen is None or seen.log is None:
        out.why["no audit log is given, so what was tried is not known (--audit-log)"] = ""
        return []
    if "Audit" not in (binding["spec"].get("validationActions") or []):
        patch = json.dumps({"spec": {"validationActions": ["Warn", "Audit"]}}, separators=(",", ":"))
        out.why[
            "it does not write to the audit log, so nobody can count what it would refuse. First: kubectl patch "
            f"validatingadmissionpolicybinding {shlex.quote(bname)} --type merge -p '{patch}'"
        ] = ""
        return []
    changed = [t for t in (_changed(policy), _changed(binding)) if t]
    if len(changed) < 2:
        out.why["the files do not say when it was last changed: export both from the cluster"] = ""
        return []
    since = max(changed)
    failed = [f for f in seen.failed.get(bname, []) if f.when >= since]
    if not every:
        out.why["each API server writes a log of its own: are these the logs of every one (--every-api-server)?"] = ""
    if seen.nameless:
        out.why[f"{seen.nameless} lines say that some policy failed, and not which"] = str(seen.nameless)
    if seen.log.unread:
        out.why[f"{seen.log.unread} lines of the log could not be read"] = str(seen.log.unread)
    # What was refused last begins the time anew: since then somebody may have repaired it.
    start = max([since, *(f.when for f in failed)])
    spans = [(max(a, start), b) for a, b in seen.log.stretches() if b > start]
    # The last one: what was tried in a gap after a quiet week is not known either.
    held = spans[-1][1] - spans[-1][0] if spans else timedelta()
    out.first = start
    short = held < days * _DAY
    if short and not failed:
        out.why[
            f"the log ends with {_long(held)} without an hour missing since it was last changed "
            f"({start:%Y-%m-%d %H:%M} UTC), and {days} days are asked for (--days)"
        ] = ""
    looked = _resources(policy)
    last = max((at for r, at in seen.written.items() if r in looked or "*" in looked), default=since)
    if last <= start:
        out.why["the log holds no write of anything it looks at since then: does the audit policy leave them out?"] = ""
    return failed if short else []


def _long(t: timedelta) -> str:
    return f"{t // _DAY} days" if t >= 2 * _DAY else f"{t // _HOUR} hours"


def _tried(failed: Sequence[_Failure]) -> list[str]:
    groups: dict[tuple[str, str], list[_Failure]] = defaultdict(list)
    for f in failed:
        groups[f.what, f.who].append(f)
    rows = sorted(groups.items(), key=lambda x: (-len(x[1]), x[0]))
    return [f"{what} by {who} ({len(held)} times, last {max(f.when for f in held):%Y-%m-%d %H:%M})"
            for (what, who), held in rows]  # fmt: skip


def _finding(name: str, bname: str, a: _Answer, tried: list[str]) -> Obj:
    pods = sorted({w for k, w, _ in a.hits if k == "pods"})
    change = sorted({w for k, w, _ in a.hits if k == "change"} - set(pods))
    parts = []
    if pods:
        parts.append(f"The Pods of {running._some(pods)} would not be made again after a drain, and it could not be "
                     "scaled or patched.")  # fmt: skip
    if change:
        parts.append(f"{running._some(change)} could no longer be changed.")
    if tried:
        parts.append(f"It would have refused {running._some(tried)}.")
    says = sorted({m for _, _, m in a.hits})
    if says:
        parts.append(f"It says: {says[0][:200]}")
    fix = "Repair them, or exempt them by name in the policy, and ask again."
    if name.startswith("kube-noob-"):
        fix = (
            "Repair them, or write the policy with `kube-noob policy generate --spare-existing`, which refuses only "
            "what a change adds, and ask again."
        )
    title = f"{name} is not ready to refuse: it would stop {len(set(pods) | set(change))} objects that are there"
    if tried:
        title += f" and {len(tried)} that somebody tried"
    key = f"stops={bname}@{digest_of([pods, change, sorted(t.partition(' (')[0] for t in tried)])[7:19]}"
    return running._finding("stops", "high" if pods else "medium", title, " ".join(parts), fix, [], key) | {
        "policy": name, "binding": bname, "pods": pods, "changes": change, "tried": tried,
    }  # fmt: skip


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    seen: _Seen | None,
    days: int = 7,
    every: bool = False,
    complete: bool = False,
    accepted: Iterable[str] = (),
) -> Obj:
    from kube_noob.sanitize import visible

    left = running._Report()
    objects = [o for o in running._objects(files, left) if isinstance(o.get("metadata"), dict)]
    policies = {str(vap.meta(o).get("name")): o for o in objects if o.get("kind") == _POLICY}
    spaces = {str(vap.meta(o).get("name")): o for o in objects if o.get("kind") == "Namespace"}
    held = {vap.resource_of(o)[2] for o in objects}
    rows, found, notes = [], [], []
    bound = set()
    for b in (o for o in objects if o.get("kind") == _BINDING):
        bname, spec = str(vap.meta(b).get("name")), b.get("spec")
        if not isinstance(spec, dict):
            left.open(f"the binding {bname} has no spec", bname)
            continue
        name = str(spec.get("policyName"))
        bound.add(name)
        policy = policies.get(name)
        if policy is None:
            left.open(f"the policy {name} that {bname} binds is not in the files", bname, f"open={bname}")
            continue
        if "Deny" in (spec.get("validationActions") or ["Deny"]):
            rows.append({"policy": name, "binding": bname, "state": "refuses already"})
            continue
        a = _Answer()
        failed = _watched(policy, b, seen, days, every, a)
        _ask(policy, b, objects, spaces, a)
        looked = _resources(policy)
        lacks = sorted(looked - held - {"*"})
        if not a.asked:
            a.why["the files hold nothing it looks at, so what is there is not known: export "
                  f"{','.join(sorted(looked))} too"] = ""  # fmt: skip
        elif not complete and (lacks or "*" in looked):
            some = ", ".join(lacks) or "every kind there is"
            a.why[f"the files hold none of {some}, which it looks at as well: is there none (--complete)?"] = some
        tried = _tried(failed)
        if a.hits or tried:
            found.append(_finding(name, bname, a, tried))
        for x, of in a.why.items():
            left.open(f"{name}: {x}", bname, f"open={bname}@{digest_of([x, of])[7:19]}")
        state = "not ready" if a.hits or tried else "not determined" if a.why else "ready"
        row: Obj = {"policy": name, "binding": bname, "state": state, "objects": a.asked}
        if state == "ready":
            patch = json.dumps({"spec": {"validationActions": ["Deny", "Audit"]}}, separators=(",", ":"))
            row["quietSince"] = f"{a.first:%Y-%m-%dT%H:%M:%SZ}" if a.first else None
            row["next"] = (
                f"kubectl patch validatingadmissionpolicybinding {shlex.quote(bname)} --type merge -p '{patch}'"
            )
            if running._sub(policy, "spec", "failurePolicy") == "Ignore":
                notes.append(
                    f"{name} has failurePolicy Ignore: where its expression fails, it lets the request through"
                )
        rows.append(row)
    for name in sorted(set(policies) - bound):
        notes.append(f"{name} has no binding in the files, so it does nothing")
    if not rows and not left.unsettled:
        left.open(f"no {_BINDING} is in the files: export them with their policies", "-")
    known = {f["acceptAs"] for f in found} | {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for x in sorted(asked - known):
        left.open(f"nothing here is accepted as {x}: give it exactly as the report prints it", "-")
    take = asked & known
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in take}
    counted = [f for f in found if f["acceptAs"] not in take]
    found.sort(key=lambda f: (f["acceptAs"] in take, f["severity"] != "high", f["binding"]))

    def clean(v: Any) -> Any:
        return visible(v) if isinstance(v, str) else [clean(x) for x in v] if isinstance(v, list) else v

    return {
        "verdict": "not-ready" if counted else "not-determined" if open_ else "ready",
        "days": days,
        "bindings": [{k: clean(v) for k, v in r.items()} for r in rows],
        "findings": [{k: clean(v) for k, v in f.items() if k != "containers"} | {"accepted": f["acceptAs"] in take}
                     for f in found],
        "notDetermined": running._rows(open_, visible),
        "acceptedUndetermined": running._rows({k: v for k, v in left.unsettled.items() if k[1] in take}, visible),
        "notes": [visible(n) for n in notes],
        "limits": _LIMITS,
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"ready": 0, "not-ready": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    lines = [f"kube-noob policy ready: {r['verdict']}"]
    for b in r["bindings"]:
        lines.append(
            f"{b['state']}: {b['policy']}" + (f" (binding {b['binding']})" if b["binding"] != b["policy"] else "")
        )
        if "next" in b:
            lines.append(f"  {b['objects']} questions about what is there, and nothing refused since {b['quietSince']}")
            lines.append(f"  switch it on: {b['next']}")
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
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
