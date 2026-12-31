"""``kube-noob vuln act``: from the id of a hole to what is to be done, in one step (G701).

It answers in the order in which it is asked on the day a hole comes out: which of our images have it, where they run,
whose build step brought it, whether that program was ever run and by whom, and what keeps it out until the fix is
there. The answers come from the parts that exist (`early`, `layers`, `image_gate`), so they say the same as those do.

What it writes is for you to apply: a policy with which the API server refuses new pods from these images, and, where
you give the shape of the request that uses the hole, a rule for Istio and one for ModSecurity or Coraza that refuses
such a request. A rule for a request is a patch over a hole and no fix, and is said to be one.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from kube_noob import image_gate, rhacs_run, running, sanitize
from kube_noob.vuln import affected, early, layers, names
from kube_noob.vuln.reports import ScanReport

Obj = dict[str, Any]
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
#: Folders of programs. Elsewhere a name with an ending is a library, a list or a script that something else reads.
_PROGRAMS = re.compile(
    r"(?:\A|/)s?bin/[^/]+\Z|\A(?!.*(?:/METADATA|/RECORD|/PKG-INFO|/Gemfile|/Pipfile)\Z)(?:.*/)?[^/.]+\Z"
)
    r"(?:\A|/)s?bin/[^/]+\Z|\A(?!.*(?:/METADATA|/RECORD|/PKG-INFO|/Gemfile|/Pipfile)\Z)(?:.*/)?[^/.]+\Z"
)
LIMITS = [
    "A policy is asked when a pod is made. What runs already goes on until you restart it with the fix.",
    "A rule for a request stops the request that it describes. The same hole can often be used with another one, and "
    "Istio compares letter by letter: a value in capitals or written in another way gets past it.",
]


class ActError(ValueError):
    """What was given does not go together."""


# -- the shape of a request --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Shape:
    """One kind of request, by conditions that all have to hold. A ``*`` stands for anything."""

    path: str = ""
    method: str = ""
    query: str = ""
    body: str = ""
    headers: tuple[tuple[str, str], ...] = ()


def shape(text: str) -> Shape:
    """``path=/actuator/*;method=POST;header:X-Route=*exec*``"""
    said: dict[str, str] = {}
    headers = []
    for part in text.split(";"):
        key, eq, value = part.strip().partition("=")
        kind, colon, name = key.partition(":")
        if not eq or not value or sanitize.has_invisible(value) or len(value) > 500:
            raise ActError(f"--request {text[:80]!r}: each part is a name, = and a value")
        if kind == "header" and colon and re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}", name):
            headers.append((name.lower(), value))
        elif key in ("path", "method", "query", "body") and key not in said:
            said[key] = value
        else:
            raise ActError(
                f"--request {text[:80]!r}: {key[:40]!r} is none of path, method, query, body and header:NAME"
            )
    if "path" in said and not said["path"].startswith(("/", "*")):
        raise ActError(f"--request {text[:80]!r}: a path begins with / or *")
    if "method" in said and not re.fullmatch(r"[A-Z]{1,20}", said["method"]):
        raise ActError(f"--request {text[:80]!r}: a method is one word in capitals")
    if set(said) == {"method"} and not headers:
        raise ActError(f"--request {text[:80]!r}: that is every request with this method: say what else it has")
    if not re.search(r"[^*/ ]", "".join([*(v for k, v in said.items() if k != "method"), *(v for _, v in headers)])):
        raise ActError(f"--request {text[:80]!r}: that is every request: say what is in the one that uses the hole")
    return Shape(
        said.get("path", ""), said.get("method", ""), said.get("query", ""), said.get("body", ""), tuple(headers)
    )


def _in_istio(s: Shape) -> str:
    """Why Istio cannot carry a shape, or nothing."""
    if s.query or s.body:
        return "Istio's policy does not look at the query or the body"
    for value in (s.path, *(v for _, v in s.headers)):
        if value != "*" and ("*" in value[1:-1] or (value.startswith("*") and value.endswith("*"))):
            return f"Istio takes a * at the start or at the end of a value, and not {value}"
    return ""


def istio(cve: str, shapes: Sequence[Shape], workloads: Mapping[str, Mapping[str, str]]) -> list[Obj]:
    """One AuthorizationPolicy for each workload that refuses these requests."""
    rules = []
    for s in shapes:
        to: Obj = {}
        if s.path:
            to["paths"] = [s.path]
        if s.method:
            to["methods"] = [s.method]
        rule: Obj = {"to": [{"operation": to}]} if to else {}
        if s.headers:
            rule["when"] = [{"key": f"request.headers[{k}]", "values": [v]} for k, v in s.headers]
        rules.append(rule)
    out = []
    for who, labels in sorted(workloads.items()):
        space, _, name = who.partition("/")
        out.append(
            {
                "apiVersion": "security.istio.io/v1",
                "kind": "AuthorizationPolicy",
                "metadata": {"name": f"{cve.lower()}-{name}"[:253].rstrip("-."), "namespace": space},
                "spec": {"selector": {"matchLabels": dict(labels)}, "action": "DENY", "rules": rules},
            }
        )
    return out


def _rx(value: str, path: bool = False) -> str:
    """A value with * as a regular expression that ModSecurity and Coraza take between double quotes. Of a path, the
    server drops what is behind a ``;`` in each part (/actuator;x=1/env), so it is looked past."""

    def plain(text: str) -> str:
        out = re.sub(r"[^\w/ -]", lambda m: f"\\x{ord(m[0]):02x}" if ord(m[0]) < 256 else m[0], text)
        return out.replace("/", "(?:;[^/]*)?/+") if path else out

    end = "(?:;[^/]*)?$" if path else "$"
    return "^" + ".*".join(plain(p) for p in value.split("*")) + end


def modsecurity(cve: str, shapes: Sequence[Shape]) -> str:
    first = 9_000_000 + int(hashlib.sha256(f"{cve}{list(shapes)}".encode()).hexdigest(), 16) % 900_000
    out = [f"# {cve}: refuses the requests that use it, until the images have the fix. Take it away then."]
    if any(s.body for s in shapes):  # it keeps a JSON body to itself unless it is asked, before it reads one
        out += [
            "SecRequestBodyAccess On",
            f'SecAction "id:{first},phase:1,nolog,pass,ctl:forceRequestBodyVariable=On"',
        ]
    for n, s in enumerate(shapes, 1):
        tests: list[tuple[str, str, str]] = []
        if s.path:
            tests.append(("REQUEST_FILENAME", f"(?i){_rx(s.path, True)}", "t:none,t:urlDecodeUni,t:normalizePath"))
        if s.method:
            tests.append(("REQUEST_METHOD", _rx(s.method), "t:none"))
        tests += [(f"REQUEST_HEADERS:{k}", f"(?i){_rx(v)}", "t:none,t:urlDecodeUni") for k, v in s.headers]
        if s.query:
            tests.append(("QUERY_STRING", f"(?i){_rx(s.query)}", "t:none,t:urlDecodeUni"))
        if s.body:
            tests.append(
                (
                    "REQUEST_BODY|ARGS_POST|ARGS_POST_NAMES|FILES_NAMES",
                    f"(?si){_rx(s.body)}",
                    "t:none,t:urlDecodeUni,t:jsDecode",
                )
            )
        for i, (what, rx, change) in enumerate(tests):
            chain = "chain" if i + 1 < len(tests) else ""
            does = f"id:{first + n},phase:2,deny,status:403,log,msg:'{cve}'" if i == 0 else ""
            actions = ",".join(x for x in (does, change, chain) if x)
            out.append("    " * i + f'SecRule {what} "@rx {rx}" "{actions}"')
    return "\n".join(out) + "\n"


# -- whether it ever ran -----------------------------------------------------------------------------------------------


def ran(paths: Iterable[str], boxes: set[tuple[str, str]], seen: rhacs_run.Processes) -> Obj:
    """Whether a program at these paths was started in these containers (pod and name), going by what Tetragon wrote."""
    files = {f"/{p.partition('!')[0].lstrip('/')}" for p in paths}
    runs = {p for p in files if _PROGRAMS.search(p) or p.endswith((".jar", ".war", ".ear"))}
    if not runs:
        why = (
            "it is a library or a list, and a sensor only sees the program that loads it"
            if files
            else "its files are not known"
        )
        return {"answer": "not known", "why": why}
    times: list[tuple[str, str, str]] = []
    for p in seen.known.values():
        if (f"{p.namespace}/{p.pod}", p.container) not in boxes:
            continue
        given = rhacs_run.arguments(p.args) if any(r.endswith(".jar") for r in runs) else []
        if p.binary in runs or runs & set(given):
            above = seen.known.get(p.parent)
            times.append((p.at, f"{p.namespace}/{p.pod}", above.binary if above else ""))
    if times:
        first, last = min(times), max(times)
        return {
            "answer": "yes",
            "times": len(times),
            "first": first[0],
            "last": last[0],
            "in": sorted({t[1] for t in times})[:20],
            "startedBy": sorted({t[2] for t in times if t[2]})[:10],
        }
    told = any((f"{p.namespace}/{p.pod}", p.container) in boxes for p in seen.known.values())
    if not told:
        return {"answer": "not known", "why": "the export has no process of these containers"}
    if seen.lost or seen.unread or seen.more:
        return {"answer": "not known", "why": "it was not seen, and the export has gaps"}
    return {"answer": "not seen", "why": "none was started while this was recorded"}


# -- the whole ---------------------------------------------------------------------------------------------------------


@dataclass
class Asked:
    cve: str
    record: Obj | None = None
    reports: Sequence[tuple[str, ScanReport, layers.Image | None]] = ()
    base: layers.Image | None = None
    objects: Sequence[Obj] | None = None
    events: rhacs_run.Processes | None = None
    shapes: Sequence[Shape] = ()
    grace: Any = None
    deny: bool = False


@dataclass
class _Row:
    package: str
    installed: str
    fixed: str
    said_by: str
    paths: list[str] = field(default_factory=list)
    layer: Obj | None = None


def _listed(cve: str, r: ScanReport) -> list[_Row]:
    out = []
    for f in r.findings:
        if cve in {f.cve, f.vuln_id, *f.aliases}:
            fix = ", ".join(f.fix_versions)
            out.append(_Row(f.package.name, f.package.version, fix, "the scanner's report", list(f.paths)))
    return out


def _brought(image: layers.Image | None, row: _Row) -> Obj | None:
    if image is None:
        return None
    for x in image.layers:
        if (row.package, row.installed) in x.packages:
            return {"line": x.line, "instruction": x.instruction, "of": x.of, "known": image.how}
    return None


def _places(objects: Sequence[Obj]) -> tuple[list[running.Box], dict[str, str], dict[str, Obj], list[str]]:
    held = running._Report()
    boxes, _ = running.boxes(list(objects), held)
    labels = {}
    for o in objects:
        if o.get("kind") == "Pod":
            who = f"{running._sub(o, 'metadata', 'namespace') or 'default'}/{running._sub(o, 'metadata', 'name')}"
            labels[who] = running._sub(o, "metadata", "labels") or {}
    gaps = [f"{what}: {who[0]}" for (what, _), who in held.unsettled.items()][:20]
    return boxes, affected._workloads(objects), labels, gaps


#: Labels of one pod or one revision, by which the next one would not be found
_OWN = re.compile(
    r".*(?:pod-template-hash|revision-hash|pod-index|completion-index|job-name|controller-uid|template-generation).*"
    r"|(?:.*\.)?statefulset\.kubernetes\.io/.*"
)


def _common(pods: Iterable[Mapping[str, str]]) -> dict[str, str]:
    """The labels that all pods of a workload have, and that its next one will have too."""
    held = [dict(p) for p in pods]
    return {k: v for k, v in held[0].items() if all(p.get(k) == v for p in held) and not _OWN.fullmatch(k)}


def act(q: Asked, now: datetime) -> tuple[Obj, dict[str, Any]]:
    """What there is to say, and the files to write: a name and its documents or text."""
    if not _CVE.match(q.cve):
        raise ActError(f"{q.cve[:60]!r} is no CVE id, such as CVE-2026-1234")
    gaps: list[str] = []
    boxes, made, labels, more = _places(q.objects) if q.objects is not None else ([], {}, {}, [])
    gaps += more
    images, check = [], []
    verdicts: dict[str, image_gate.Verdict] = {}
    known = names.Names.of(names.shipped())
    looked: set[str] = set()
    for _, r, image in q.reports:
        looked |= {d.rpartition("@")[2] for d in r.image.digests}
        rows = _listed(q.cve, r)
        if q.record is not None:
            have = {(x.package, x.installed) for x in rows}
            for h in early.hits(early._Shelf.of(r, known=known), q.cve, q.record):
                if (h.package.name, h.package.version) in have:
                    continue
                row = _Row(h.package.name, h.package.version, h.fix, "the CVE's record")
                if h.answer == early._YES:
                    rows.append(row)
                else:
                    check.append(
                        {"image": r.image.label, "package": row.package, "installed": row.installed, "why": h.why}
                    )
        doubts = image_gate._doubts(r)
        if not rows:
            if q.record is None:
                gaps.append(f"{r.image.label}: its report does not list {q.cve}, which can mean that it is too old")
            gaps += [f"{r.image.label}: {doubts[0]}"] if doubts else []
            continue
        if image is not None:
            layers._mark(image, q.base)
        ids = image_gate.digests(r)
        here = [b for b in boxes if ids & {d.rpartition(":")[2] for d in (b.ran, b.pinned, *b.given) if d}]
        pods = {b.pod for b in here}
        entries = []
        for row in rows:
            if image is not None and not row.paths:
                row.paths = image.files.get((row.package, row.installed), [])
            entry: Obj = {
                "package": row.package,
                "installed": row.installed,
                "fixedIn": row.fixed or None,
                "saidBy": row.said_by,
                "paths": row.paths[:20],
                "layer": _brought(image, row),
            }
            if q.events is not None:
                entry["ran"] = ran(row.paths, {(b.pod, b.name) for b in here}, q.events)
            entries.append(entry)
        what = ", ".join(sorted({f"{x.package} {x.installed}" for x in rows}))[:120]
        for d in ids | {b.pinned.rpartition(":")[2] for b in here if b.pinned}:
            verdicts[d] = image_gate.Verdict(d, r.image.label, "deny", f"{q.cve} in {what}")
        if not ids:
            gaps.append(f"{r.image.label}: its report names no digest, so no policy can name it")
        images.append(
            {
                "image": r.image.label,
                "digests": sorted(f"sha256:{d}" for d in ids),
                "packages": entries,
                "containers": sorted(b.where for b in here),
                "workloads": sorted({made.get(p, p) for p in pods}),
            }
        )
    unscanned = sorted({b.asked for b in boxes if not {b.ran, b.pinned, *b.given} & looked})
    if unscanned:
        gaps.append(f"{len(unscanned)} images run and have no report here, such as {unscanned[0]}")
    files, wrote = _files(q, now, images, verdicts, boxes, made, labels, gaps)
    images.sort(key=lambda i: (-len(i["containers"]), i["image"]))
    about = early._about(q.cve, q.record) if q.record is not None else {"cve": q.cve}
    return {
        "command": "vuln act",
        "about": about,
        "affected": images,
        "toCheck": check,
        "files": wrote,
        "do": _steps(q, images, wrote),
        "notDetermined": list(dict.fromkeys(gaps)),
        "limits": LIMITS,
    }, files


def _files(
    q: Asked, now: datetime, images: list[Obj], verdicts: dict[str, image_gate.Verdict], boxes: list[running.Box],
    made: dict[str, str], labels: dict[str, Obj], gaps: list[str],
) -> tuple[dict[str, Any], list[Obj]]:  # fmt: skip
    files: dict[str, Any] = {}
    wrote: list[Obj] = []
    if verdicts:
        name = f"kube-noob-{q.cve.lower()}"
        if q.grace:
            running_now = {d.rpartition(":")[2] for b in boxes for d in (b.ran, b.pinned, *b.given)}
            for d, v in verdicts.items():
                if d in running_now:
                    verdicts[d] = replace(v, state="exempt", until=now + q.grace, owner="kube-noob", ticket="grace")
        space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": image_gate.NAMESPACE}}
        files["gate.yaml"] = [
            space,
            image_gate.params(verdicts.values(), name),
            *image_gate.policy(False, True, (), False, q.deny, name),
        ]
        does = "refuses" if q.deny else "warns about"
        wrote.append({"file": "gate.yaml", "does": f"the API server {does} new pods from these images, by digest"})
        stuck = sum(len(i["containers"]) for i in images)
        if q.deny and stuck and not q.grace:
            gaps.append(
                f"with --deny and no --grace the {stuck} containers that run cannot start again on another node"
            )
    if q.shapes:
        files["modsecurity.conf"] = modsecurity(q.cve, q.shapes)
        wrote.append({"file": "modsecurity.conf", "does": "ModSecurity or Coraza refuses the request"})
        fits = [s for s in q.shapes if not _in_istio(s)]
        gaps += [f"no rule for Istio: {why}" for s in q.shapes if (why := _in_istio(s))]
        pods = {b.partition("[")[0] for i in images for b in i["containers"]}
        of: dict[str, list[Obj]] = {}
        for p in pods:
            of.setdefault(made.get(p, p), []).append(labels.get(p, {}))
        by = {who: _common(them) for who, them in of.items()}
        for who in [w for w, kept in by.items() if not kept]:
            gaps.append(f"no rule for Istio: {who} has no label to find it by")
            del by[who]
        if fits and by:
            files["istio.yaml"] = istio(q.cve, fits, by)
            wrote.append({"file": "istio.yaml", "does": f"Istio refuses the request at {len(by)} workloads"})
    return files, wrote


def _steps(q: Asked, images: list[Obj], wrote: list[Obj]) -> list[Obj]:
    """What is to be done, in order, and by whom."""
    out: list[Obj] = []
    names_ = {w["file"] for w in wrote}
    if names_ & {"istio.yaml", "modsecurity.conf"}:
        out.append(
            {"who": "platform", "what": "Refuse the request now: apply the rule, and try it with a harmless request"}
        )
    base: dict[str, set[str]] = {}
    yours: dict[str, set[str]] = {}
    either: dict[str, set[str]] = {}
    for i in images:
        for p in i["packages"]:
            at = p["layer"]
            fix = f" to {p['fixedIn']}" if p["fixedIn"] else ", for which no fix is told"
            what = f"{p['package']} {p['installed']}{fix}"
            of = at["of"] if at else layers.UNKNOWN
            {layers.BASE: base, layers.YOURS: yours}.get(of, either).setdefault(what, set()).add(i["image"])
    for what, where in sorted(base.items()):
        out.append({"who": "base image", "what": f"Move {what}, then rebuild {', '.join(sorted(where)[:5])}"})
    for what, where in sorted(yours.items()):
        out.append({"who": "application", "what": f"Move {what} in {', '.join(sorted(where)[:5])}"})
    for what, where in sorted(either.items()):
        out.append({"who": "application or base image", "what": f"Move {what} in {', '.join(sorted(where)[:5])}"})
    if "gate.yaml" in names_:
        out.append({"who": "platform", "what": "Apply gate.yaml, so that these images do not come back"})
    return out


def exit_code(r: Obj) -> int:
    return 1 if r["affected"] else 5 if r["toCheck"] or r["notDetermined"] else 0


def text(r: Obj, most: int = 20) -> str:
    a = r["about"]
    head = a["cve"]
    if "severity" in a:
        head += f" {a['severity']}" + (", used in attacks" if a["exploited"] else "") + f": {a['title']}"
    many, runs = len(r["affected"]), sum(len(i["containers"]) for i in r["affected"])
    out = [
        head,
        f"{many} {'image has' if many == 1 else 'images have'} it, in {runs} running "
        f"{'container' if runs == 1 else 'containers'}; {len(r['toCheck'])} more to check",
    ]
    for i in r["affected"][:most]:
        where = (
            f"runs in {', '.join(i['workloads'][:5])}" if i["workloads"] else "does not run here, or it is not known"
        )
        out.append(f"  {i['image']}: {where}")
        for p in i["packages"][:5]:
            fix = f", fixed in {p['fixedIn']}" if p["fixedIn"] else ", no fix is told"
            at = p["layer"]
            whose = {"base": "the base image", "yours": "your build", "unknown": "your build or the base image"}
            step = f"; brought by {whose[at['of']]}, step {at['line']}: {at['instruction'][:100]}" if at else ""
            out.append(f"    {p['package']} {p['installed']}{fix}{step}")
            if ran_ := p.get("ran"):
                if ran_["answer"] == "yes":
                    by = f" by {', '.join(ran_['startedBy'][:3])}" if ran_["startedBy"] else ""
                    out.append(f"    was started {ran_['times']} times{by}, last {ran_['last'][:19]}")
                else:
                    out.append(f"    whether it ran: {ran_['answer']}, {ran_['why']}")
    out += [f"  to check: {c['image']}: {c['package']} {c['installed']}: {c['why']}" for c in r["toCheck"][:most]]
    if r["do"]:
        out.append("What to do, in this order:")
        out += [f"  {n}. {s['who']}: {s['what']}" for n, s in enumerate(r["do"], 1)]
    out += [f"written: {w['file']}: {w['does']}" for w in r["files"]]
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]] if r["files"] else []
    return "\n".join(" " * (len(x) - len(x.lstrip(" "))) + sanitize.one_line(x.lstrip(" ")) for x in out)
