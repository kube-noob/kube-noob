"""``kube-noob policy ready``: may this policy go from warning to refusing, and what stops when it does (G673).

Most admission policies start on Warn and Audit, and stay there, because nobody can say what would break. Two things
together answer it:

- **What was tried.** Under ``Audit`` the API server writes a request that a ValidatingAdmissionPolicy would refuse into
  its audit log. It writes one policy per request, the first that fails, so a request that broke another policy may have
  broken this one as well. No such line in a week is worth something only when the log is known to be whole, and when
  the week began after the policy, its binding and its parameters were last changed.
- **What is there.** A workload that nobody touched in that week leaves no line. On the day after the switch it can no
  longer be scaled, and when its node is drained its Pods are not made again. So each object in the files is asked
  about: as an update that changes nothing, and as what its controller makes, asked by that controller's own account.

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
_THEIRS = {"validatingadmissionpolicies": _POLICY, "validatingadmissionpolicybindings": _BINDING}
_WRITES = ("create", "update", "patch")
_DAY, _HOUR = timedelta(days=1), timedelta(hours=1)
_ACCOUNT = "system:serviceaccount:kube-system:"
#: Who makes the Pods of each kind, and who changes its sets
_MAKERS = {
    "Deployment": "replicaset-controller",
    "ReplicaSet": "replicaset-controller",
    "StatefulSet": "statefulset-controller",
    "DaemonSet": "daemon-set-controller",
    "Job": "job-controller",
    "CronJob": "job-controller",
    "ReplicationController": "replication-controller",
}
_ABOVE = {"Deployment": "deployment-controller", "CronJob": "cronjob-controller"}
_NOTES = {
    "page": "an export of the log is one page of more",
    runtime._ADMIN_ONLY: "an export of the log leaves out what is read, so which hours are missing is not known",
}

_LIMITS = [
    "It judges ValidatingAdmissionPolicies. Kyverno and Gatekeeper write what they would refuse into reports of their "
    "own.",
    "That the logs are those of every API server is your word (--every-api-server). Give each server's whole log: a "
    "day that is missing from one of them is not noticed when another one has it.",
    "That the files hold every object the policy looks at is your word too (--complete).",
    "A log says what was tried in its time. What runs once a quarter is only seen among the objects.",
    "What is there is asked about as an update that changes nothing and as what its controller makes. A delete, a "
    "connect and a subresource such as scale are only seen in the log, and so is what an operator makes of an object "
    "of its own.",
    "A Pod that runs is taken as it is. For a workload without one, only the account and the owner are filled in, and "
    "not what else the API server or a webhook writes into a Pod.",
]


@dataclass
class _Failure:
    when: datetime
    who: str
    what: str  # resource namespace/name
    resource: str
    binding: str


@dataclass
class _Seen:
    log: accounts._Log | None = None
    failed: list[_Failure] = field(default_factory=list)
    nameless: int = 0  # annotations that do not say which binding
    written: dict[str, datetime] = field(default_factory=dict)  # the last write of a resource that went through
    touched: dict[tuple[str, str], datetime] = field(default_factory=dict)  # the same by resource and name


def read_log(lines: Iterable[str]) -> _Seen:
    seen = _Seen()

    def each(e: runtime.Event, item: Obj) -> None:
        if e.when is None or not 1971 < e.when.year < 9000 or (e.code or 0) >= 400:
            return
        # Before the answer is there, a line holds no annotation of a policy.
        if e.verb in _WRITES and e.code and item.get("stage") in (None, "ResponseComplete") and "dryRun" not in e.uri:
            seen.written[e.resource] = max(seen.written.get(e.resource, e.when), e.when)
            if e.sub != "status":
                at = e.resource, e.name
                seen.touched[at] = max(seen.touched.get(at, e.when), e.when)
        notes = item.get("annotations")
        if not isinstance(notes, dict) or runtime._VAP_FAILURE not in notes:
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
            what = f"{e.verb} {e.resource}{f'/{e.sub}' if e.sub else ''} {f'{e.ns}/' if e.ns else ''}{name}"
            seen.failed.append(_Failure(e.when, e.user, what, e.resource, binding))

    seen.log = accounts.read_log(lines, each)
    return seen


def _made(item: Obj) -> str:
    """The name of what was made, where the log holds the answer."""
    name = running._sub(item, "responseObject", "metadata", "name")
    return name if isinstance(name, str) else ""


def _changed(o: Obj) -> datetime | None:
    """When somebody last wrote it, None where the file does not say. Its status is no change. An export without
    managedFields says only when it was made, which is enough for the first generation of it."""
    meta = vap.meta(o)
    made = _time(meta.get("creationTimestamp"))
    fields = meta.get("managedFields")
    if not isinstance(fields, list) or not fields:
        return made if meta.get("generation") == 1 else None
    times = [_time(m.get("time")) for m in fields if isinstance(m, dict) and m.get("subresource") != "status"]
    return max((t for t in [made, *times] if t), default=None)


def _time(value: Any) -> datetime | None:
    return runtime._time(value) if isinstance(value, str) else None


def _resources(policy: Obj) -> set[str]:
    out: set[str] = set()
    rules = running._sub(policy, "spec", "matchConstraints", "resourceRules")
    for r in rules if isinstance(rules, list) else []:
        held = r.get("resources") if isinstance(r, dict) else None
        out |= {str(x).partition("/")[0] for x in held} if isinstance(held, list) else set()
    return out


def _parameters(policy: Obj, objects: Sequence[Obj]) -> list[Obj]:
    kind = running._sub(policy, "spec", "paramKind")
    if not isinstance(kind, dict):
        return []
    return [o for o in objects if o.get("kind") == kind.get("kind") and o.get("apiVersion") == kind.get("apiVersion")]


@dataclass
class _Answer:
    """What is known of one binding."""

    made: dict[str, str] = field(default_factory=dict)  # what would not be made again, with what the policy says
    change: dict[str, str] = field(default_factory=dict)  # what could no longer be changed
    why: dict[str, str] = field(default_factory=dict)  # what is not known, with what has to stay so to be accepted
    asked: int = 0
    first: datetime | None = None


def _name(o: Obj) -> str:
    meta = vap.meta(o)
    space = f"{meta['namespace']}/" if meta.get("namespace") else ""
    return f"{o.get('kind')} {space}{meta.get('name')}"


def _owner(o: Obj) -> Obj | None:
    refs = vap.meta(o).get("ownerReferences")
    held = [r for r in refs if isinstance(r, dict) and r.get("controller") is True] if isinstance(refs, list) else []
    return held[0] if held else None


def _by(account: str) -> Obj:
    return {
        "username": f"{_ACCOUNT}{account}",
        "groups": ["system:serviceaccounts", "system:serviceaccounts:kube-system"],
    }


def _child(owner: Obj, kind: str, api: str, spec: Obj, about: Any = None, name: str = "") -> Obj:
    """An object as the controller of ``owner`` writes it."""
    meta = vap.meta(owner)
    ref = {"apiVersion": owner.get("apiVersion"), "kind": owner.get("kind"), "name": meta.get("name"),
           "uid": meta.get("uid") or "0", "controller": True, "blockOwnerDeletion": True}  # fmt: skip
    held = {k: v for k, v in about.items() if k in ("labels", "annotations")} if isinstance(about, dict) else {}
    held |= {"name": name or f"{meta.get('name')}-0", "namespace": meta.get("namespace") or "default"}
    return {"apiVersion": api, "kind": kind, "metadata": {**held, "ownerReferences": [ref]}, "spec": spec}


def _made_by(o: Obj, runs: bool) -> list[tuple[Obj, str]]:
    """What the controllers make of a workload, each with the account that asks. The Pod only where none runs."""
    kind, spec = str(o.get("kind")), o.get("spec")
    if not isinstance(spec, dict):
        return []
    out: list[tuple[Obj, str]] = []
    template = spec.get("template")
    if kind == "Deployment" and isinstance(template, dict):
        held = {k: spec[k] for k in ("replicas", "selector", "template") if k in spec}
        out.append((_child(o, "ReplicaSet", "apps/v1", held, template.get("metadata")), _ABOVE[kind]))
    if kind == "CronJob" and isinstance(job := spec.get("jobTemplate"), dict) and isinstance(job.get("spec"), dict):
        out.append((_child(o, "Job", "batch/v1", job["spec"], job.get("metadata")), _ABOVE[kind]))
    claims = spec.get("volumeClaimTemplates") if kind == "StatefulSet" else None
    for c in claims if isinstance(claims, list) else []:
        if isinstance(c, dict) and isinstance(c.get("spec"), dict):
            claim = _child(o, "PersistentVolumeClaim", "v1", c["spec"], c.get("metadata"),
                           f"{vap.meta(c).get('name')}-{vap.meta(o).get('name')}-0")  # fmt: skip
            del claim["metadata"]["ownerReferences"]
            out.append((claim, _MAKERS[kind]))
    pod = vap.pod_of(o) if not runs else None
    if pod is not None:
        inside = {"serviceAccountName": "default", "serviceAccount": "default", **pod["spec"]}
        out.append((_child(o, "Pod", "v1", inside, pod["metadata"]), _MAKERS[kind]))
    return out


def _over(o: Obj) -> bool:
    """A Pod or a Job that is done, and one on its way out: nobody makes it again."""
    if vap.meta(o).get("deletionTimestamp"):
        return True
    if o.get("kind") == "Pod":
        return running._sub(o, "status", "phase") in ("Succeeded", "Failed")
    held = running._sub(o, "status", "conditions") if o.get("kind") == "Job" else None
    return any(isinstance(c, dict) and c.get("type") in ("Complete", "Failed") and c.get("status") == "True"
               for c in held or [] if isinstance(held, list))  # fmt: skip


class _World:
    """The objects, by who owns them."""

    def __init__(self, objects: Sequence[Obj]) -> None:
        self.objects = [o for o in objects if o.get("kind") not in (_POLICY, _BINDING)]
        self.spaces = {str(vap.meta(o).get("name")): o for o in objects if o.get("kind") == "Namespace"}
        self.at = {(str(o.get("kind")), str(vap.meta(o).get("namespace") or "default"), str(vap.meta(o).get("name"))): o
                   for o in self.objects}  # fmt: skip
        self.pods: dict[int, list[Obj]] = defaultdict(list)  # by the workload at the top
        self.top: dict[int, Obj | None] = {}
        for o in self.objects:
            top = self.above(o)
            self.top[id(o)] = top
            if o.get("kind") == "Pod" and top is not None and not _over(o):
                self.pods[id(top)].append(o)

    def above(self, o: Obj) -> Obj | None:
        """The workload that made it, where the files hold it and it is of a kind whose Pods are asked about."""
        at, seen = o, 0
        while (owner := _owner(at)) and seen < 5:
            space = str(vap.meta(at).get("namespace") or "default")
            held = self.at.get((str(owner.get("kind")), space, str(owner.get("name"))))
            if held is None or held.get("kind") not in vap.POD_OWNERS:
                return None if at is o else at
            at, seen = held, seen + 1
        return None if at is o else at


def _ask(policy: Obj, binding: Obj, world: _World, parameters: Sequence[Obj], out: _Answer) -> None:
    """What the binding would do with what is there, if it refused."""
    strict = {**binding, "spec": {**binding["spec"], "validationActions": ["Deny"]}}

    def decide(o: Obj, told: dict[str, str], what: str, user: Obj | None, old: Obj | None = None) -> None:
        space = world.spaces.get(str(vap.meta(o).get("namespace") or "default"))
        req = vap.Request(o, old=old, operation="UPDATE" if old else "CREATE", namespace=space, user=user)
        try:
            d = vap.decide(policy, [strict], req, parameters)
        except (TypeError, AttributeError, KeyError, ValueError, IndexError) as exc:
            out.why[f"it could not be read ({type(exc).__name__}), or {what} could not"] = ""
            return
        if d.outcome == "not-matched":
            return
        out.asked += 1
        if d.outcome == "denied":
            told.setdefault(what, d.violations[0].message)
        elif d.outcome == "undetermined":
            for u in dict.fromkeys(d.unknown):
                out.why.setdefault(f"whether it refuses {what}: {u.partition(': ')[2] or u}", "")

    for o in world.objects:
        if vap.meta(o).get("deletionTimestamp"):
            continue
        kind, top = str(o.get("kind")), world.top[id(o)]
        owner = _owner(o)
        if kind == "Pod" and owner:
            if _over(o):
                continue
            # As its controller made it, before it had a node.
            fresh = {**o, "metadata": {k: v for k, v in vap.meta(o).items() if k not in ("uid", "resourceVersion")}}
            fresh = {k: v for k, v in fresh.items() if k != "status"}
            if isinstance(o.get("spec"), dict):
                fresh["spec"] = {k: v for k, v in o["spec"].items() if k != "nodeName"}
            maker = _MAKERS.get(str(owner.get("kind")))
            decide(fresh, out.made, _name(top or o), _by(maker) if maker else None)
            continue
        # Who changes it is not known, but for what a controller of Kubernetes made.
        by = _ABOVE.get(str(owner.get("kind"))) if owner else None
        decide(o, out.change, _name(top or o), _by(by) if by else None, old=o)
        if top is None and not _over(o):
            for child, account in _made_by(o, bool(world.pods.get(id(o)))):
                decide(child, out.made, _name(o), _by(account))


def _watched(
    policy: Obj, binding: Obj, parameters: Sequence[Obj], seen: _Seen | None, newest: datetime | None, days: int,
    every: bool, out: _Answer,
) -> list[_Failure]:  # fmt: skip
    """What the log says since the policy is as it is, and why that is not enough. Returns what would be refused."""
    names = {k: str(vap.meta(o).get("name")) for k, o in ((_POLICY, policy), (_BINDING, binding))}
    bname = names[_BINDING]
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
    changed = [_changed(o) for o in (policy, binding, *parameters)]
    if None in changed:
        out.why[
            "the files do not say when it, its binding or its parameters were last changed: export them with "
            "--show-managed-fields"
        ] = ""
        return []
    # A field that is taken away leaves no time in the object, and the log has the request.
    touched = [at for (what, name), at in seen.touched.items() if name == names.get(_THEIRS.get(what, ""))]
    touched += [at for (what, _), at in seen.touched.items() if what in {vap.resource_of(p)[2] for p in parameters}]
    since = max([t for t in changed if t] + touched)
    looked = _resources(policy)
    failed = [f for f in seen.failed if f.binding == bname and f.when >= since]
    behind = [f for f in seen.failed if f.binding != bname and f.when >= since and looked & {f.resource, "*"}]
    log = seen.log
    if not every:
        out.why["each API server writes a log of its own: are these the logs of every one (--every-api-server)?"] = ""
    if seen.nameless:
        out.why[f"{seen.nameless} lines say that some policy failed, and not which"] = str(seen.nameless)
    if log.unread:
        out.why[f"{log.unread} lines of the log could not be read"] = str(log.unread)
    for note in sorted(log.notes):
        out.why[_NOTES.get(note, f"the log says of itself: {note}")] = note
    # What was refused last begins the time anew: since then somebody may have repaired it.
    start = max([since, *(f.when for f in (*failed, *behind))])
    spans = [(max(a, start), b) for a, b in log.stretches() if b > start]
    # The last one: what was tried in a gap after a quiet week is not known either.
    held = spans[-1][1] - spans[-1][0] if spans else timedelta()
    out.first = start
    short = held < days * _DAY
    if short and behind and max(f.when for f in behind) > max([since, *(f.when for f in failed)]):
        last = max(behind, key=lambda f: f.when)
        out.why[
            f"{len(behind)} requests broke another policy, last {last.what} on {last.when:%Y-%m-%d %H:%M} UTC, and the "
            f"API server writes only the first one that a request breaks. {days} days without one are asked for"
        ] = last.what
    elif short and not failed:
        out.why[
            f"the log ends with {_long(held)} without an hour missing since it was last changed "
            f"({start:%Y-%m-%d %H:%M} UTC), and {days} days are asked for (--days)"
        ] = ""
    ends = max((b for _, b in log.stretches()), default=None)
    if ends and newest and newest - ends > _HOUR:
        out.why[
            f"the log ends on {ends:%Y-%m-%d %H:%M} UTC, and the files are of {newest:%Y-%m-%d %H:%M} UTC or later: "
            "what was tried in between is not known"
        ] = ""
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


def _finding(name: str, bname: str, a: _Answer, tried: list[str], spec: Any) -> Obj:
    made, change = sorted(a.made), sorted(a.change)
    parts = []
    if made:
        parts.append(f"What the controllers make for {running._some(made)}, its Pods among it, would be refused, so it "
                     "would not come back after a drain or a restart.")  # fmt: skip
    if change:
        parts.append(f"{running._some(change)} could no longer be changed, scaled or patched.")
    if tried:
        parts.append(f"It would have refused {running._some(tried)}.")
    says = sorted({*a.made.values(), *a.change.values()})
    if says:
        parts.append(f"It says: {says[0][:200]}")
    fix = "Repair them, or exempt them by name in the policy, and ask again."
    if name.startswith("kube-noob-"):
        fix = (
            "Repair them, or write the policy with `kube-noob policy generate --spare-existing`, which refuses only "
            "what a change adds, and ask again."
        )
    title = f"{name} is not ready to refuse: it would stop {len({*made, *change})} objects that are there"
    if tried:
        title += f" and {len(tried)} that somebody tried"
    seen = [a.made, a.change, sorted(t.partition(" (")[0] for t in tried), spec]
    key = f"stops={bname}@{digest_of(seen)[7:19]}"
    return running._finding("stops", "high" if made else "medium", title, " ".join(parts), fix, [], key) | {
        "policy": name, "binding": bname, "made": made, "changes": change, "tried": tried,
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
    world = _World(objects)
    held = {vap.resource_of(o)[2] for o in world.objects}
    stamps = [_time(vap.meta(o).get("creationTimestamp")) for o in objects]
    newest = max((t for t in stamps if t), default=None)
    rows, found, notes = [], [], []
    bound = set()
    for b in (o for o in objects if o.get("kind") == _BINDING):
        bname, spec = str(vap.meta(b).get("name")), b.get("spec")
        actions = spec.get("validationActions") if isinstance(spec, dict) else None
        if not isinstance(spec, dict) or not isinstance(actions or [], list):
            left.open(f"the binding {bname} could not be read", bname, f"open={bname}")
            continue
        name = str(spec.get("policyName"))
        bound.add(name)
        policy = policies.get(name)
        if policy is None or not isinstance(policy.get("spec"), dict):
            left.open(f"the policy {name} that {bname} binds is not in the files", bname, f"open={bname}")
            continue
        if "Deny" in (actions or ["Deny"]):
            rows.append({"policy": name, "binding": bname, "state": "refuses already"})
            continue
        a, parameters, looked = _Answer(), _parameters(policy, world.objects), _resources(policy)
        failed = _watched(policy, b, parameters, seen, newest, days, every, a)
        _ask(policy, b, world, parameters, a)
        here = held if "*" in looked else looked & held
        if not here:
            a.why["the files hold nothing it looks at, so what is there is not known: export "
                  f"{','.join(sorted(looked))} too"] = ""  # fmt: skip
        elif not complete:
            a.why["do the files hold every object it looks at, of every namespace (--complete)?"] = ""
        quiet = sorted(x for x in here if seen and seen.log and a.first and x not in seen.written)
        if quiet and not failed:
            what = ", ".join(quiet)
            a.why[
                f"the log holds no write of {what}: did nobody write one, or does the audit policy leave them out?"
            ] = what
        tried = _tried(failed)
        if a.made or a.change or tried:
            found.append(_finding(name, bname, a, tried, [policy["spec"], spec]))
        for x, of in a.why.items():
            left.open(f"{name}: {x}", bname, f"open={bname}@{digest_of([x, of, policy['spec'], spec])[7:19]}")
        state = "not ready" if a.made or a.change or tried else "not determined" if a.why else "ready"
        row: Obj = {"policy": name, "binding": bname, "state": state, "asked": a.asked}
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
    ends = max((b for _, b in seen.log.stretches()), default=None) if seen and seen.log else None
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
        "logEnds": f"{ends:%Y-%m-%dT%H:%M:%SZ}" if ends else None,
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
            lines.append(
                f"  asked {b['asked']} times about what is there, and nothing refused from {b['quietSince']} "
                f"to {r['logEnds']}"
            )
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
