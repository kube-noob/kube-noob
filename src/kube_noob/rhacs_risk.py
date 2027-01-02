"""Which workload first: StackRox's risk, worked out from files (G730).

A port of ``central/risk``. A workload's risk is the product of up to eight factors, each from 1 to at most 4: the
policies it violates, programs it did not use to run, what its images hold, how it is set up and who can reach it. A
factor that nothing speaks for is left out. Central shows the product and the rank. This also says which factors could
not be worked out from what was given, because a workload without a report of its image looks safer than it is.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_image, rhacs_run, sanitize
from kube_noob import rhacs_objects as obj

Obj = dict[str, Any]

POLICIES = "Policy Violations"
PROCESSES = "Suspicious Process Executions"
HOLES = "Image Vulnerabilities"
SETUP = "Service Configuration"
REACH = "Service Reachability"
TOOLS = "Components Useful for Attackers"
PARTS = "Number of Components in Image"
AGE = "Image Freshness"

_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
#: What a vulnerability of each severity counts, by CVSS 3: StackRox goes by the severity and not by the score
_SCORE = {1: 2.0, 2: 5.5, 3: 8.0, 4: 9.5}
_TOOLS = frozenset({"apk", "apt", "bash", "curl", "dnf", "netcat", "nmap", "rpm", "sh", "tcsh", "telnet", "wget",
                    "yum"})  # fmt: skip
_CAPS = frozenset({"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_MODULE"})
_REACHED = {"EXTERNAL": 3, "ROUTE": 3, "NODE": 2, "HOST": 2, "INTERNAL": 1, "UNSET": 0}


def normal(score: float, full: float, most: float) -> float:
    return most if score > full else 1 + score / full * (most - 1)


@dataclass
class Factor:
    name: str
    score: float
    why: list[str]


@dataclass
class Risk:
    workload: str
    namespace: str
    score: float = 0.0
    rank: int = 0
    factors: list[Factor] = field(default_factory=list)
    #: The factors that could not be worked out, or not whole, and why: the score can only be higher
    missing: list[str] = field(default_factory=list)


def _policies(found: Mapping[str, str]) -> Factor | None:
    """``violations.go``: the square of each severity, summed."""
    total = sum(_WEIGHT.get(s, 0) ** 2 for s in found.values())
    if not total:
        return None
    worst = sorted(found.items(), key=lambda x: (-_WEIGHT.get(x[1], 0), x[0]))
    return Factor(POLICIES, normal(total, 50, 4), [f"{name} (severity: {s.capitalize()})" for name, s in worst])


def _processes(odd: Sequence[str]) -> Factor | None:
    """``process_baseline_violations.go``: each program that was not in the baseline counts a tenth less."""
    if not odd:
        return None
    return Factor(PROCESSES, normal(20 * (1 - 0.9 ** len(odd)), 10, 4), [f"not run before: {x}" for x in odd])


def _secrets(w: obj.Workload) -> list[str]:
    """The Secrets that the containers use: mounted, in the environment, or for pulling the image."""
    spec = w.source.get("spec") or {}
    for key in {"CronJob": ("jobTemplate", "spec", "template", "spec"), "Pod": ()}.get(w.kind, ("template", "spec")):
        spec = spec.get(key) or {}
    kept = {v.get("name"): (v.get("secret") or {}).get("secretName") for v in spec.get("volumes") or [] if v.get(
        "secret") is not None}  # fmt: skip
    out = [r.get("name") for r in spec.get("imagePullSecrets") or []]
    for c in [*(spec.get("initContainers") or []), *(spec.get("containers") or [])]:
        out += [kept[m["name"]] for m in c.get("volumeMounts") or [] if m.get("name") in kept]
        out += [(e.get("secretRef") or {}).get("name") for e in c.get("envFrom") or [] if e.get("secretRef")]
        refs = ((e.get("valueFrom") or {}).get("secretKeyRef") for e in c.get("env") or [])
        out += [r.get("name") for r in refs if r]
    return list(dict.fromkeys(x for x in out if isinstance(x, str) and x))


def _setup(w: obj.Workload) -> Factor | None:
    """``config.go``."""
    boxes = w.held["Containers"]
    why = []
    if writable := list(dict.fromkeys(v["Name"] for c in boxes for v in c["Volumes"] if not v["ReadOnly"])):
        why.append(f"volumes that can be written to: {', '.join(writable)}")
    if secrets := _secrets(w):
        why.append(f"Secrets that it uses: {', '.join(secrets)}")
    added = [x for c in boxes for x in c["SecurityContext"]["AddCapabilities"] if x.upper() in _CAPS]
    if added:
        why.append(f"capabilities added: {', '.join(dict.fromkeys(added))}")
    if not any(c["SecurityContext"]["DropCapabilities"] for c in boxes):
        why.append("no capability is dropped")
    points = len(why)
    if privileged := next((c["Name"] for c in boxes if c["SecurityContext"]["Privileged"]), None):
        points *= 2
        why.append(f"{privileged} is privileged")
    return Factor(SETUP, normal(points, 8, 2), why) if why else None


def _reach(w: obj.Workload) -> Factor | None:
    """``port_exposure.go``: each port by the widest way to it."""
    total, why = 0, []
    for p in w.held["Ports"]:
        ways = [eng.ENUMS["exposure"][i["Level"]] for i in p["ExposureInfos"]]
        if ways and (most := max(ways, key=lambda x: _REACHED[x])) and _REACHED[most]:
            total += _REACHED[most]
            why.append(f"port {p['ContainerPort']}: {most.lower()}")
    return Factor(REACH, normal(total, 10, 2), why) if total else None


def _image(name: str, image: Obj) -> tuple[list[Factor], list[str]]:
    """The four factors of one image, and what of them is not known."""
    scan, meta = image["Scan"], image["Metadata"]
    out: list[Factor] = []
    gaps: list[str] = []
    if isinstance(scan, eng.Unseen):
        return [], [f"{HOLES}, {TOOLS}, {PARTS}, {AGE}: {scan.why}"]
    parts = [p for p in scan["Components"] if not isinstance(p, eng.Unseen)]
    gaps += [f"{HOLES}: {p.why}" for p in scan["Components"] if isinstance(p, eng.Unseen)]
    total, holes, dull = 0.0, set(), set()
    listed = set()
    for p in parts:
        held = p["ComponentAndVersion"]["ComponentAndVersion"]
        if isinstance(held, eng.Unseen):
            gaps.append(f"{TOOLS}, {PARTS}: {held.why}")
        else:
            listed.add(held)
        if isinstance(p["Vulns"], eng.Unseen):
            gaps.append(f"{HOLES}: {p['Vulns'].why}")
            continue
        for v in p["Vulns"]:
            if isinstance(v["Severity"], eng.Unseen):
                dull.add(rhacs_image.cve(v))
            elif v["Severity"]:
                holes.add(rhacs_image.cve(v))
                total += _SCORE[v["Severity"]] ** 2 / 10
    if dull:
        gaps.append(f"{HOLES}: {len(dull)} without a severity, such as {min(dull)}")
    if holes:
        out.append(Factor(HOLES, normal(total, 100, 4), [f"{name}: {len(holes)} vulnerabilities"]))
    if tools := sorted({x.partition("\t")[0] for x in listed} & _TOOLS):
        out.append(Factor(TOOLS, min(1 + len(tools) / 20, 1.5), [f"{name}: {', '.join(tools)}"]))
    if len(listed) >= 10:
        out.append(Factor(PARTS, min(1 + (len(listed) - 10) / 20, 1.5), [f"{name}: {len(listed)} packages"]))
    made = meta if isinstance(meta, eng.Unseen) else meta["V1"]["Created"]
    if isinstance(made, eng.Unseen):
        gaps.append(f"{AGE}: {made.why}")
    elif made is not None and (days := int(made // 86400)) >= 90:
        out.append(Factor(AGE, min(1 + (days - 90) / 360, 1.5), [f"{name}: {days} days old"]))
    return out, gaps


def _images(w: obj.Workload) -> tuple[list[Factor], list[str]]:
    """The worst of its images, for each factor by itself (``image_helper.go``)."""
    by: dict[str, Factor] = {}
    gaps: list[str] = []
    for c in w.held["Containers"]:
        found, more = _image(rhacs_image._named(c["Image"]), c["Image"])
        gaps += more
        for f in found:
            old = by.get(f.name)
            by[f.name] = f if old is None else Factor(
                f.name, max(old.score, f.score), list(dict.fromkeys([*old.why, *f.why])))  # fmt: skip
    return list(by.values()), list(dict.fromkeys(gaps))


_ORDER = (POLICIES, PROCESSES, HOLES, SETUP, REACH, TOOLS, PARTS, AGE)


def product(factors: Iterable[Factor]) -> float:
    out = 1.0
    for f in factors:
        out *= f.score
    return out


def rank(rows: Iterable[Risk]) -> list[Risk]:
    """The highest first. Two of one score share a rank, and the next one is the next number."""
    held = sorted(rows, key=lambda r: (-r.score, r.namespace, r.workload))
    at, before = 0, None
    for r in held:
        if before is None or abs(r.score - before) > 1e-9:
            at, before = at + 1, r.score
        r.rank = at
    return held


def report(ps: rhacs_run.Policies, objects: Sequence[Any], facts: Sequence[rhacs_image.Facts] = (), *,
           events: Iterable[str] | None = None, learned: Iterable[str] | None = None, complete: bool = False,
           cluster: str = "", now: dt.datetime | None = None) -> Obj:  # fmt: skip
    now = now or dt.datetime.now(dt.UTC)
    checked = rhacs_run.check(ps, objects, complete=complete, cluster=cluster, facts=facts, now=now)
    results = list(checked["results"])
    odd: dict[str, list[str]] = {}
    shown: set[str] = set()
    used: set[str] = set()
    gaps_: list[str] = []
    if events is not None:
        seen = rhacs_run.read_processes(events)
        before = rhacs_run.read_processes(learned) if learned is not None else None
        ran = rhacs_run.on_events(ps, objects, seen, before, complete=complete, cluster=cluster, now=now)
        results += ran["results"]
        odd, shown, used, gaps_ = ran["odd"], ran["shown"], ran["learned"], ran["gaps"]
    others = [p.name for p in ps.held if "RUNTIME" in p.stages and rhacs_run._source(p) != eng.PROCESS]
    world = obj.world(objects)
    if facts:
        rhacs_image.attach(world, facts)
    broken: dict[str, dict[str, str]] = {}
    unsure: dict[str, set[str]] = {}
    for r in results:
        if r["result"] == "violated":
            broken.setdefault(r["about"], {})[r["policy"]] = r["severity"]
        else:
            unsure.setdefault(r["about"], set()).add(r["policy"])
    rows = []
    for w in world.workloads:
        about = f"{w.kind}/{w.name} in {w.namespace}"
        from_images, gaps = _images(w)
        known = [_policies(broken.get(about, {})), _processes(odd.get(about, [])), _setup(w), _reach(w), *from_images]
        factors = sorted((f for f in known if f is not None), key=lambda f: _ORDER.index(f.name))
        r = Risk(f"{w.kind}/{w.name}", w.namespace, product(factors) if factors else 0.0, 0, factors, gaps)
        if n := len(unsure.get(about, set()) - set(broken.get(about, {}))):
            r.missing.insert(0, f"{POLICIES}: {n} policies are not determined")
        if events is None or learned is None:
            r.missing.append(f"{PROCESSES}: what it runs and used to run (--events, --learned)")
        elif gone := [x for x, have in (("events", shown), ("earlier export", used)) if about not in have]:
            r.missing.append(f"{PROCESSES}: the {' and the '.join(gone)} hold no process of it")
        if others:
            r.missing.append(f"{POLICIES}: {len(others)} on requests, files and flows, which `rhacs runtime` answers "
                             "(--skip leaves them out)")  # fmt: skip
        if not complete:
            r.missing.append(f"{REACH}: another Service or Route of the cluster (--complete)")
        rows.append(r)
    spaces: dict[str, float] = {}
    for r in rows:
        spaces[r.namespace] = spaces.get(r.namespace, 0.0) + r.score
    return {
        "command": "rhacs risk",
        "summary": {"workloads": len(rows), "whole": sum(not r.missing for r in rows), "policies":
                    checked["summary"]["policies"]},
        "workloads": [{
            "rank": r.rank, "workload": r.workload, "namespace": r.namespace, "score": round(r.score, 4),
            "atLeast": bool(r.missing),
            "factors": [{"name": f.name, "score": round(f.score, 4), "why": f.why} for f in r.factors],
            "notDetermined": r.missing,
        } for r in rank(rows)],
        "namespaces": [{"namespace": n, "score": round(s, 4)} for n, s in sorted(
            spaces.items(), key=lambda x: (-x[1], x[0]))],
        "notRead": [*checked["notRead"], *({"object": "events", "why": x} for x in gaps_)],
        "limits": ["a risk of Central's own puts the alerts of its whole history in: here it is what the files show",
                   "a vulnerability counts as CVSS 3 does: Central counts an Important one that only CVSS 2 rates as "
                   "8.5 and not as 8.0"],
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    """A rank is no verdict. 5 where nothing could be ranked, or something was not read."""
    return 5 if r["notRead"] or not r["workloads"] else 0


def text(r: Obj, most: int = 20) -> str:
    out = []
    for w in r["workloads"][:most]:
        least = "at least " if w["atLeast"] else ""
        out.append(f"{w['rank']}. {w['workload']} in {w['namespace']}: {least}{w['score']:.2f}")
        for f in w["factors"]:
            more = f" and {len(f['why']) - 3} more" if len(f["why"]) > 3 else ""
            out.append(f"    {f['score']:.2f} {f['name']}: {'; '.join(f['why'][:3])}{more}")
        out += [f"    not in it: {x}" for x in w["notDetermined"][:4]]
    if len(r["workloads"]) > most:
        out.append(f"and {len(r['workloads']) - most} more: --format json has them all")
    out += [f"not read: {x['object']}: {x['why']}" for x in r["notRead"]]
    s = r["summary"]
    out.append(f"{s['workloads']} workloads ranked, {s['whole']} of them from all that StackRox goes by")
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)
