"""``kube-noob policy images``: the API server itself refuses images with holes, and no webhook is asked (G698).

It turns scan reports into a ValidatingAdmissionPolicy and a ConfigMap with one entry for each image, by digest. The API
server decides alone, so there is nothing that can be down, slow or bypassed when it is. Three things make that hard,
and each was tried on an API server (scripts/image_gate_test.py):

- **A policy has no clock.** But the server writes ``creationTimestamp`` before it asks the policies, and overwrites
  what a client put there, so for an object that is made it is the time of now. For one that is changed the newest entry
  of ``managedFields`` is, and a client that empties it is refused instead of believed. So an exemption ends by itself.
- **A tag says nothing** of what will be pulled, so an image without a digest cannot be judged and is refused, unless
  tags are allowed and told.
- **What runs today** has to be able to start again on another node. An image that runs and would be refused gets a
  period of grace with an end, and is listed with who has to act. Without the list of what runs, only a policy that
  warns is written.

A change that leaves the images of an object as they were is never held, so nothing that is there is frozen.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from kube_noob import running, sanitize
from kube_noob.vuln import coverage
from kube_noob.vuln.reports import SEVERITY_RANK, Finding, ScanReport

Obj = dict[str, Any]
NAME = "kube-noob-images"
NAMESPACE = "kube-noob"
MAX_BYTES = 950_000  # of a ConfigMap, whose limit is 1 MiB with everything
_DIGEST = re.compile(r"sha256:([0-9a-f]{64})\Z")
_RATED = {"critical", "high", "medium", "low", "negligible", "none"}
#: Namespaces without which the cluster does not stand up
SPARED = ("kube-system",)
RULES = {
    "exploited": "a hole that is used in attacks",
    "critical": "a critical hole",
    "critical-fixable": "a critical hole that has a fix",
    "high": "a high or critical hole",
    "high-fixable": "a high or critical hole that has a fix",
}
LIMITS = [
    "Whoever may change the ConfigMap or the policy decides what runs. Ask with: kubectl auth can-i update configmaps",
    "Without the ConfigMap or its namespace nothing new starts outside kube-system. To take it all away, delete the "
    "binding first: kubectl delete validatingadmissionpolicybinding kube-noob-images",
    "What has no pod now, such as a CronJob or a Deployment at zero, is only looked at when it is in --running too.",
    "A policy is asked when an object is made or changed. What runs already goes on.",
    "A static pod is started by the kubelet from a file on the node, and no policy is asked.",
    "The images of a kind of its own (an Argo Rollout, a Knative Service) are asked about when its pods are made.",
]


class GateError(ValueError):
    """Input from which no policy can be written."""


@dataclass(frozen=True)
class Exemption:
    """One image or one hole that is let through, by whom and until when."""

    owner: str
    ticket: str
    until: datetime
    reason: str = ""
    digest: str = ""
    cve: str = ""


@dataclass
class Verdict:
    digest: str
    label: str
    state: str  # ok | deny | exempt | unknown
    why: str = ""
    until: datetime | None = None
    owner: str = ""
    ticket: str = ""
    runs: list[str] = field(default_factory=list)


def _when(text: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    if re.fullmatch(r"\d{4}-\d\d-\d\d", str(text).strip()):
        at += timedelta(days=1)  # a day counts to its end
    return at.astimezone(UTC).replace(microsecond=0)


def _z(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def exemptions(docs: Iterable[Any], now: datetime, most_days: int) -> tuple[list[Exemption], list[str]]:
    """The exemptions of a file, and the ones that are over. One that says less than who, why and until when is
    refused: it is what makes exemptions live forever."""
    out: list[Exemption] = []
    over: list[str] = []
    rows: list[Any] = []
    for d in docs:
        held = d.get("exemptions") if isinstance(d, dict) else d
        if not isinstance(held, list):
            raise GateError("the exemptions are no list (exemptions: [...])")
        rows += held
    for i, r in enumerate(rows, 1):
        if not isinstance(r, dict):
            raise GateError(f"exemption {i}: not a list of fields")
        known = {"image", "vulnerability", "owner", "ticket", "until", "reason"}
        if odd := sorted(set(map(str, r)) - known):
            raise GateError(f"exemption {i}: a field it does not have: {', '.join(odd)[:100]}")
        said = {k: str(r.get(k) or "").strip() for k in known}
        for k in ("owner", "ticket", "until"):
            if not said[k]:
                raise GateError(f"exemption {i}: it does not say {k}")
        until = _when(said["until"])
        if until is None:
            raise GateError(f"exemption {i}: until is no day (2027-01-31) and no time")
        m = _DIGEST.search(said["image"])
        cve = said["vulnerability"].upper()
        if bool(said["image"]) == bool(cve):
            raise GateError(f"exemption {i}: give either an image or a vulnerability")
        if said["image"] and not m:
            raise GateError(f"exemption {i}: the image has no digest, and a tag can be another image tomorrow")
        what = said["image"] or cve
        if until <= now:
            over.append(f"{what[:120]}: the exemption of {said['owner'][:60]} ended on {_z(until)}")
            continue
        if until - now > timedelta(days=most_days):
            raise GateError(f"exemption {i}: {what[:120]} is let through for more than {most_days} days")
        out.append(Exemption(said["owner"], said["ticket"], until, said["reason"], m[1] if m else "", cve))
    return out, over


def _breaks(f: Finding, rules: Sequence[str], exploited: frozenset[str]) -> str:
    rank = SEVERITY_RANK.get(f.severity, 0)
    if "exploited" in rules and (f.known_exploited or f.cve in exploited):
        return "exploited"
    for name in rules:
        level, _, fixable = name.partition("-")
        if level in ("critical", "high") and rank >= SEVERITY_RANK[level] and (not fixable or f.fix_versions):
            return name
    return ""


def _unrated(f: Finding, rules: Sequence[str]) -> bool:
    """A hole that nobody has rated can be one that a rule refuses."""
    levels = [r for r in rules if r != "exploited"]
    return f.severity not in _RATED and any(f.fix_versions or not r.endswith("-fixable") for r in levels)


def digests(r: ScanReport) -> set[str]:
    return {m[1] for d in r.image.digests if (m := _DIGEST.search(d))}


def _doubts(r: ScanReport) -> list[str]:
    """Why a report with nothing in it does not say that there is nothing."""
    scan = coverage.of_report("", r)
    out = [*r.incomplete, scan.blind, scan.unsure, f"{scan.ended} gets no more advisories" if scan.ended else ""]
    if r.unread:
        out.append(f"{r.unread} entries were not read as findings")
    if r.sbom and not r.findings:
        out.append("this is a list of packages and no scan")
    return [x for x in out if x]


def judge(
    reports: Sequence[ScanReport],
    rules: Sequence[str],
    exempt: Sequence[Exemption],
    exploited: frozenset[str] = frozenset(),
    ages: Sequence[datetime | None] = (),
    max_age: timedelta | None = None,
    strict: bool = False,
) -> tuple[dict[str, Verdict], list[str]]:
    """The verdict on each image by digest, and which reports say nothing about one."""
    out: dict[str, Verdict] = {}
    gaps: list[str] = []
    images = {e.digest: e for e in exempt if e.digest}
    holes = {e.cve: e for e in exempt if e.cve}
    for i, r in enumerate(reports):
        mine = digests(r)
        if not mine:
            gaps.append(f"{r.image.label}: the report names no digest, so no pod can be told to run this image")
            continue
        bad: dict[str, str] = {}
        doubts = _doubts(r)
        for f in r.findings:
            if rule := _breaks(f, rules, exploited):
                bad[f.cve or f.vuln_id] = rule
        dull = [f.cve or f.vuln_id for f in r.findings if (f.cve or f.vuln_id) not in bad and _unrated(f, rules)]
        if dull:
            doubts.append(f"{len(dull)} holes have no severity, such as {dull[0]}")
        open_ = {c: rule for c, rule in bad.items() if c.upper() not in holes}
        until = None
        if max_age is not None and i < len(ages):
            made = ages[i]
            if made is None:
                gaps.append(f"{r.image.label}: the report does not say when it was made")
                until = datetime.fromtimestamp(0, UTC)
            else:
                until = (made + max_age).replace(microsecond=0)
        for d in mine:
            v = Verdict(d, r.image.label, "ok", until=until)
            if d in images:
                e = images[d]
                v = Verdict(d, r.image.label, "exempt", e.reason, e.until, e.owner, e.ticket)
            elif open_:
                some = sorted(open_)[:3]
                more = f" and {len(open_) - 3} more" if len(open_) > 3 else ""
                v = Verdict(d, r.image.label, "deny", f"{', '.join(some)}{more} ({open_[some[0]]})")
            elif bad:
                e = min((holes[c.upper()] for c in bad), key=lambda x: x.until)
                v = Verdict(d, r.image.label, "exempt", ", ".join(sorted(bad))[:200], e.until, e.owner, e.ticket)
            elif doubts:
                v = Verdict(d, r.image.label, "unknown", doubts[0][:200])
            if v.state == "unknown" and not strict:
                gaps.append(f"{r.image.label}: not decided, and let through: {v.why}")
            before = out.get(d)
            # Two reports about one image: what one of them found is there, whatever the other did not see.
            if before is None or _WORSE[v.state] > _WORSE[before.state]:
                out[d] = v
    for d, e in images.items():
        out.setdefault(d, Verdict(d, f"sha256:{d[:12]}", "exempt", e.reason, e.until, e.owner, e.ticket))
    return out, gaps


_WORSE = {"ok": 0, "unknown": 1, "exempt": 2, "deny": 3}


def _entry(v: Verdict) -> str:
    """What stands in the ConfigMap: a word, and what goes with it."""
    why, owner, ticket = (re.sub(r"[;\r\n]+", " ", s)[:160] for s in (v.why, v.owner, v.ticket))
    if v.state == "exempt" and v.until:
        return f"until {_z(v.until)};{owner} {ticket};{why}"
    if v.state == "ok":
        return f"until {_z(v.until)};scan" if v.until else "ok"
    return f"no;{why}"


# -- the policy --------------------------------------------------------------------------------------------------------

_KINDS = [
    {"apiGroups": [""], "apiVersions": ["v1"],
     "resources": ["pods", "pods/ephemeralcontainers", "replicationcontrollers"]},
    {"apiGroups": ["apps"], "apiVersions": ["v1"],
     "resources": ["deployments", "statefulsets", "daemonsets", "replicasets"]},
    {"apiGroups": ["batch"], "apiVersions": ["v1"], "resources": ["jobs", "cronjobs"]},
]  # fmt: skip


def _spec(o: str) -> str:
    return (
        f"{o}.kind == 'Pod' ? {o}.?spec : ({o}.kind == 'CronJob' ? {o}.?spec.jobTemplate.spec.template.spec : "
        f"{o}.?spec.template.spec)"
    )


def _images(spec: str) -> str:
    parts = (f"{spec}[?'{k}'].orValue([]).map(c, c.?image.orValue(''))" for k in _LISTS)
    # An image volume is pulled and mounted like one.
    volumes = f"{spec}[?'volumes'].orValue([]).filter(v, has(v.image)).map(v, v.image.?reference.orValue(''))"
    return " + ".join([*parts, volumes])


_LISTS = ("containers", "initContainers", "ephemeralContainers")
_CLOCK = (
    "request.operation == 'CREATE' ? [timestamp(string(object.metadata.creationTimestamp))] : "
    "object.metadata.?managedFields.orValue([]).filter(m, has(m.time)).map(m, timestamp(string(m.time)))"
)
_HELD = "params.?data[?('sha256-' + i.split('@sha256:')[1])].orValue('')"


def policy(
    only_scanned: bool, tags: bool, spare: Sequence[str], openshift: bool, deny: bool, name: str = NAME
) -> list[Obj]:
    """The policy and its binding. Each check names what it refuses."""
    ended = (
        "(!e.startsWith('until ') || (variables.clock.size() > 0 && "
        "variables.clock.max() < timestamp(e.split(';')[0].substring(6))))"
    )
    pinned = "variables.fresh.filter(i, i.contains('@sha256:'))"
    checks: list[Obj] = []
    if not tags:
        checks.append(
            {
                "expression": "variables.fresh.all(i, i.contains('@sha256:'))",
                "messageExpression": "'no digest, so nobody can say which image will be pulled: ' + "
                "variables.fresh.filter(i, !i.contains('@sha256:')).join(', ')",
                "reason": "Forbidden",
            }
        )
    checks.append(
        {
            "expression": f"{pinned}.all(i, [{_HELD}].all(e, !e.startsWith('no;') && {ended}))",
            "messageExpression": f"'refused by kube-noob: ' + {pinned}.filter(i, ![{_HELD}].all(e, "
            f"!e.startsWith('no;') "
            f"&& {ended})).map(i, i.split('@')[0] + ' (' + {_HELD} + ')').join(', ')",
            "reason": "Forbidden",
        }
    )
    if only_scanned:
        checks.append(
            {
                "expression": f"{pinned}.all(i, {_HELD} != '')",
                "messageExpression": f"'no scan is known of: ' + {pinned}.filter(i, {_HELD} == '').join(', ')",
                "reason": "Forbidden",
            }
        )
    spec: Obj = {
        "failurePolicy": "Fail",
        "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
        "matchConstraints": {"resourceRules": [{**k, "operations": ["CREATE", "UPDATE"]} for k in _KINDS]},
        "variables": [
            {"name": "clock", "expression": _CLOCK},
            {"name": "now", "expression": f"[{_spec('object')}].map(s, {_images('s')})[0]"},
            {
                "name": "before",
                "expression": f"oldObject == null ? [] : [{_spec('oldObject')}].map(s, {_images('s')})[0]",
            },
            {"name": "fresh", "expression": "variables.now.filter(i, !(i in variables.before))"},
        ],
        "validations": checks,
    }
    if openshift:
        spec["matchConditions"] = [
            {"name": "not-openshift", "expression": "!object.metadata.?namespace.orValue('').startsWith('openshift-')"}
        ]
    bound: Obj = {
        "policyName": name,
        "validationActions": ["Deny"] if deny else ["Warn", "Audit"],
        "paramRef": {"name": name, "namespace": NAMESPACE, "parameterNotFoundAction": "Deny"},
        "matchResources": {
            "namespaceSelector": {
                "matchExpressions": [
                    {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": sorted({*SPARED, *spare})}
                ]
            }
        },
    }
    api = "admissionregistration.k8s.io/v1"
    return [
        {"apiVersion": api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name}, "spec": spec},
        {"apiVersion": api, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": name}, "spec": bound},
    ]


def params(verdicts: Iterable[Verdict], name: str = NAME) -> Obj:
    data = {f"sha256-{v.digest}": _entry(v) for v in sorted(verdicts, key=lambda v: v.digest)}
    size = len(json.dumps(data))
    if size > MAX_BYTES:
        raise GateError(
            f"{len(data)} images take {size} bytes, more than a ConfigMap holds. Give the reports of what this "
            "cluster runs, or write a list of refused images alone (without --only-scanned)"
        )
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": NAMESPACE}, "data": data}


# -- the whole ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Asked:
    where: str
    asked: str
    pinned: str
    also: tuple[str, ...] = ()


def _templates(objects: Iterable[Obj], kept: bool = False) -> Iterable[_Asked]:
    """The images of what makes pods and may have none now. What another object made is that one's to answer for.
    ``kept``: the ReplicaSets instead that a Deployment keeps to go back to."""
    for o in objects:
        meta, spec = o.get("metadata"), o.get("spec")
        if o.get("kind") not in _MAKERS or not isinstance(meta, dict) or not isinstance(spec, dict):
            continue
        if bool(meta.get("ownerReferences")) is not kept or (kept and o["kind"] != "ReplicaSet"):
            continue
        for step in ("jobTemplate", "spec") if o["kind"] == "CronJob" else ():
            spec = spec.get(step) if isinstance(spec, dict) else None
        for step in ("template", "spec"):
            spec = spec.get(step) if isinstance(spec, dict) else None
        for key in ("containers", "initContainers"):
            held = spec.get(key) if isinstance(spec, dict) else None
            for c in held if isinstance(held, list) else []:
                if isinstance(c, dict) and isinstance(image := c.get("image"), str):
                    where = f"{o['kind']} {meta.get('namespace') or 'default'}/{meta.get('name')}[{c.get('name')}]"
                    yield _Asked(where, image, image.partition("@")[2])


_MAKERS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"}


@dataclass
class Plan:
    documents: list[Obj]
    verdicts: list[Verdict]
    stops: list[Obj]
    gaps: list[str]
    over: list[str]
    deny: bool
    back: list[Obj] = field(default_factory=list)


def plan(
    reports: Sequence[ScanReport],
    *,
    rules: Sequence[str],
    now: datetime,
    exempt: Sequence[Exemption] = (),
    over: Sequence[str] = (),
    exploited: frozenset[str] = frozenset(),
    ages: Sequence[datetime | None] = (),
    max_age: timedelta | None = None,
    only_scanned: bool = False,
    tags: bool = False,
    objects: Sequence[Obj] | None = None,
    grace: timedelta = timedelta(0),
    spare: Sequence[str] = (),
    openshift: bool = False,
    deny: bool = False,
) -> Plan:
    if deny and not any(o.get("kind") == "Pod" for o in objects or ()):
        raise GateError(
            "--deny needs --running with the pods of the cluster (kubectl get pods,deploy,sts,ds,cronjobs -A -o json): "
            "a pod that runs and whose image is refused cannot start again on another node"
        )
    verdicts, gaps = judge(reports, rules, exempt, exploited, ages, max_age, only_scanned)
    stops: list[Obj] = []
    if objects is not None:
        held = running._Report()
        found, _ = running.boxes(list(objects), held)
        gaps += [f"{what}: {who[0]}" for (what, _), who in held.unsettled.items()][:20]
        spared = {*SPARED, *spare}
        asked = [_Asked(b.where, b.asked, b.pinned, (b.ran, *b.given)) for b in found]
        for b in [*asked, *_templates(objects)]:
            space = b.where.split("/")[0].rpartition(" ")[2]
            if space in spared or (openshift and space.startswith("openshift-")):
                continue
            m = _DIGEST.search(b.pinned) or _DIGEST.search(f"sha256:{b.pinned}")
            digest = m[1] if m else ""
            v = verdicts.get(digest)
            if digest and v is None:  # the pod names the list for all platforms, and the scan the one of this node
                same = (x for d in b.also if (n := _DIGEST.search(d)) and (x := verdicts.get(n[1])))
                if (one := next(same, None)) is not None:
                    v = verdicts[digest] = replace(one, digest=digest, runs=[])
            if v is not None:
                v.runs.append(b.where)
            why = ""
            if not digest and not tags:
                why = "its image is given by a tag"
            elif not digest:
                continue  # a tag is let through, and told among the limits
            elif v is None and only_scanned:
                why = "no scan of its image is known"
            elif v is not None and (v.state == "deny" or (v.state == "unknown" and only_scanned)):
                why = v.why
            elif v is not None and v.until and v.until <= now:
                why = "the scan of its image is too old"
            if not why:
                continue
            spared_time = bool(grace and digest)
            stops.append({"container": b.where, "image": b.asked, "why": why, "grace": spared_time})
            if spared_time:
                until, label = now + grace, v.label if v else b.asked.partition("@")[0]
                runs = v.runs if v else [b.where]
                why = f"in use now; {why}"
                verdicts[digest] = Verdict(digest, label, "exempt", why, until, "kube-noob", "grace", runs)
    back: list[Obj] = []
    for b in _templates(objects or (), kept=True):
        m = _DIGEST.search(b.pinned)
        v = verdicts.get(m[1]) if m else None
        refused = v is not None and (v.state == "deny" or (v.state == "unknown" and only_scanned))
        if refused or (not m and not tags) or (m and v is None and only_scanned):
            why = v.why if v is not None else "no scan of it is known" if m else "its image is given by a tag"
            back.append({"container": b.where, "image": b.asked, "why": why})
    listed = [v for v in verdicts.values() if only_scanned or v.state in ("deny", "exempt") or v.until]
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NAMESPACE}}
    docs = [namespace, params(listed), *policy(only_scanned, tags, spare, openshift, deny)]
    order = sorted(verdicts.values(), key=lambda v: (-_WORSE[v.state], v.label, v.digest))
    return Plan(docs, order, stops, gaps, list(over), deny, back)


def report(p: Plan, rules: Sequence[str], only_scanned: bool, tags: bool, grace: timedelta) -> Obj:
    count = {s: sum(v.state == s for v in p.verdicts) for s in ("deny", "exempt", "unknown", "ok")}
    return {
        "command": "policy images",
        "action": "deny" if p.deny else "warn",
        "refuses": [RULES[r] for r in rules]
        + (["an image of which no scan is known"] if only_scanned else [])
        + ([] if tags else ["an image without a digest"]),
        "count": count,
        "images": [
            {
                "image": v.label,
                "digest": f"sha256:{v.digest}",
                "verdict": v.state,
                "why": v.why,
                "until": _z(v.until) if v.until else None,
                "owner": v.owner,
                "ticket": v.ticket,
                "runsIn": sorted(set(v.runs))[:50],
            }
            for v in p.verdicts
        ],
        "couldNotStartAgain": p.stops,
        "couldNotGoBackTo": p.back,
        "graceDays": grace.days,
        "ended": p.over,
        "notDetermined": p.gaps,
        "limits": LIMITS,
    }


def exit_code(r: Obj) -> int:
    held = any(not s["grace"] for s in r["couldNotStartAgain"])
    return 1 if r["ended"] or held else 5 if r["notDetermined"] else 0


def text(r: Obj, most: int = 15) -> str:
    c = r["count"]
    out = [
        f"The API server {'refuses' if r['action'] == 'deny' else 'warns about'}: {'; '.join(r['refuses'])}",
        f"{sanitize.many(c['deny'], 'image is', 'images are')} refused, "
        f"{sanitize.many(c['exempt'], 'is', 'are')} let through until a day, {c['ok']} have "
        "nothing against them" + (f", {c['unknown']} were not scanned whole" if c["unknown"] else ""),
    ]
    for v in [v for v in r["images"] if v["verdict"] != "ok"][:most]:
        until = f" until {v['until']} for {v['owner']} ({v['ticket']})" if v["verdict"] == "exempt" else ""
        runs = (
            f"; runs in {sanitize.many(len(v['runsIn']), 'container')}, such as {v['runsIn'][0]}" if v["runsIn"] else ""
        )
        out.append(f"  {v['verdict']}{until}: {v['image']}: {v['why']}{runs}")
    if stops := r["couldNotStartAgain"]:
        then = f"They get {r['graceDays']} days where they have a digest." if r["graceDays"] else "See --grace."
        out.append(f"{sanitize.many(len(stops), 'container')} could not start again on another node. {then}")
        out += [f"  {s['container']}: {s['why']}" for s in stops[:most]]
    if back := r["couldNotGoBackTo"]:
        out.append(f"{sanitize.many(len(back), 'older revision')} could not be rolled back to:")
        out += [f"  {s['container']}: {s['why']}" for s in back[:most]]
    out += [f"ended: {x}" for x in r["ended"]]
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("  " if x.startswith("  ") else "") + sanitize.one_line(x) for x in out)
