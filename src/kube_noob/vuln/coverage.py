"""``kube-noob vuln coverage``: which running images nobody has scanned, or scanned too long ago to know (G651).

A scanner's dashboard shows what it scanned. What it did not scan is not on it, and an image it could read nothing in
is there without a finding. This holds the pods that run to the scan reports and says for each image:

- whether any report is of this very image, by digest: a tag names another image tomorrow;
- when it was scanned, and how old the data were that it was held to, where the report says so (Grype does, Trivy says
  only when it ran);
- whether the scanner could read anything in it. An image whose system it does not know has no findings either;
- whether the image's system still gets advisories. Without them a hole is in nobody's list.

It reads the reports `vuln report` reads (Trivy, Grype, an RHACS image) and the VulnerabilityReport objects that the
Trivy Operator keeps in the cluster. An SBOM lists packages and is no scan. Nothing is scanned here.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from kube_noob import running
from kube_noob.receipt import digest_of
from kube_noob.vuln.rank import parse_ref
from kube_noob.vuln.reports import ScanReport
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_ORDER = ("high", "medium")
_DAY = timedelta(days=1)

#: What an RHACS scan says of itself (storage.ImageScan.Note) when it could not look everything up
_ACS_BLIND = {
    "OS_UNAVAILABLE": "it does not know the image's operating system",
    "PARTIAL_SCAN_DATA": "it read a part of the image",
    "OS_CVES_UNAVAILABLE": "it has no list of holes for the image's operating system",
    "LANGUAGE_CVES_UNAVAILABLE": "it has no list of holes for the image's language packages",
}

_LIMITS = [
    "It says whether somebody looked, and not what they found: `vuln report` does that.",
    "The time of a scan and the image it is of are the report's word, and what runs is the node's.",
    "A Trivy report does not say how old its data were. A scan of today can be held to data of last year when the "
    "database could not be downloaded.",
    "A pod that is done is not looked at.",
]


@dataclass
class Scan:
    """One look at one image."""

    source: str  # the file, or the object in the cluster
    tool: str
    digests: frozenset[str]
    names: frozenset[str]  # registry/repository:tag
    made: datetime | None
    data: datetime | None = None
    blind: str = ""  # why the scanner could not have seen a hole
    ended: str = ""  # the system that gets no more advisories
    unsure: str = ""  # why the report does not say whether it read anything
    sbom: bool = False


@dataclass
class _Image:
    """One image that runs, and where."""

    ids: set[str]
    names: set[str]
    where: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return min(self.names)

    @property
    def digest(self) -> str:
        return min(self.ids)


def moment(text: object) -> datetime | None:
    """A time as Go writes it, with up to nine digits of a second. None for none, and for the year 1 that means none."""
    if not isinstance(text, str) or len(text) > 60:
        return None
    m = re.fullmatch(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?", text.strip())
    if not m:
        return None
    try:
        zone = "+00:00" if m[3] in (None, "Z") else m[3]
        found = datetime.fromisoformat(f"{m[1]}T{m[2]}{zone}").astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return found if found.year > 1970 else None


def _hashes(values: Iterable[object]) -> frozenset[str]:
    """Every sha256 in a list of digests, references with one and image ids."""
    out = set()
    for v in values:
        if isinstance(v, str) and (m := re.search(r"(?:\A|@)(?:sha256:)?([0-9a-f]{64})\Z", v.strip())):
            out.add(f"sha256:{m[1]}")
    return frozenset(out)


def _tag(text: str) -> str:
    """``registry/repository:tag`` of a name, "" for one without a repository or a tag of its own."""
    ref = parse_ref(text)
    if not ref.repository or (ref.digest and not ref.tag):
        return ""
    return f"{ref.registry}/{ref.repository}:{ref.tag or 'latest'}"


def of_report(source: str, r: ScanReport) -> Scan:
    says = r.says
    blind, unsure = "", ""
    if r.format == "trivy":
        if not says.get("looked"):
            blind = "it recognised no package in the image"
            if r.image.distro:
                blind = "the report has no list of packages: it was run without its vulnerability scanner"
    elif r.format == "grype":
        if says.get("valid") is False:
            blind = "its database was not valid"
        elif not r.findings and not r.suppressed and not r.image.distro:
            unsure = "it names no system and no finding, and Grype does not say which packages it read"
    elif r.format == "rhacs":
        notes = [str(n) for n in says.get("notes") or []]
        blind = next((_ACS_BLIND[n] for n in notes if n in _ACS_BLIND), "")
        if not blind and not r.packages:
            blind = "it lists no component of the image"
        if "OS_CVES_STALE" in notes:
            unsure = "it says that its list of holes for the image's system is stale"
    system = " ".join(x for x in r.image.distro or () if x)
    return Scan(
        source, r.format, _hashes([*r.image.digests, r.image.image_id, *r.image.names, says.get("manifest")]),
        frozenset(t for t in (_tag(n) for n in r.image.names) if t), moment(says.get("made")),
        moment(says.get("data")), blind, system if says.get("ended") is True else "", unsure, r.sbom,
    )  # fmt: skip


def of_object(o: Obj) -> Scan | None:
    """A VulnerabilityReport of the Trivy Operator (aquasecurity.github.io/v1alpha1), None for anything else."""
    if o.get("kind") not in ("VulnerabilityReport", "ClusterVulnerabilityReport"):
        return None
    if not str(o.get("apiVersion")).startswith("aquasecurity.github.io/"):
        return None
    report = running._sub(o, "report")
    held = report if isinstance(report, dict) else {}
    said = {k: running._sub(held, "artifact", k) for k in ("repository", "tag", "digest")}
    server = running._sub(held, "registry", "server")
    repository = said["repository"] if isinstance(said["repository"], str) else ""
    name = f"{server}/{repository}" if isinstance(server, str) and server else repository
    if name and isinstance(said["tag"], str) and said["tag"]:
        name += f":{said['tag']}"
    family, version = (str(running._sub(held, "os", k) or "") for k in ("family", "name"))
    found = held.get("vulnerabilities")
    blind = ""
    if not family and not (isinstance(found, list) and found):
        blind = "it names no system and no finding"
    who = f"{o['kind']} {running._sub(o, 'metadata', 'namespace') or '-'}/{running._sub(o, 'metadata', 'name')}"
    ended = f"{family} {version}".strip() if running._sub(held, "os", "eosl") is True else ""
    made = moment(held.get("updateTimestamp"))
    names = frozenset(t for t in [_tag(name)] if t and said["tag"])
    return Scan(who, "trivy-operator", _hashes([said["digest"]]), names, made, None, "", ended, blind)


def _images(boxes: Iterable[running.Box]) -> list[_Image]:
    """The images that run. Two digests that one node gives one image are one image."""
    out: list[_Image] = []
    for b in boxes:
        ids = set(_hashes([b.ran, b.pinned, *b.given]))
        mine = [i for i in out if i.ids & ids]
        merged = _Image(ids, {b.tag if not b.pinned else b.asked}, [b.where])
        for i in mine:
            merged = _Image(merged.ids | i.ids, merged.names | i.names, [*i.where, *merged.where])
        out = [i for i in out if not any(i is m for m in mine)]
        out.append(merged)
    return sorted(out, key=lambda i: (i.label, i.digest))


def _ago(then: datetime, now: datetime) -> str:
    days = (now - then) // _DAY
    return f"{then:%Y-%m-%d}, {days} day{'s' if days != 1 else ''} ago"


@dataclass
class _Verdict:
    kind: str  # covered | never | blind | old | old-data | ended | open
    severity: str = ""
    title: str = ""
    detail: str = ""
    fix: str = ""


def _judge(image: _Image, scans: Sequence[Scan], now: datetime, most: timedelta) -> tuple[_Verdict, list[str]]:
    """What the best of the scans of an image is worth, and what is worth knowing beside it."""
    mine = [s for s in scans if s.digests & image.ids]
    if not mine:
        tags = {_tag(n) for n in image.names} - {""}
        named = [s for s in scans if s.names & tags]
        if named:
            other = any(s.digests for s in named)
            why = (
                f"names another digest than the one that runs ({image.digest}). An index and the image in it have "
                "different ones, so it may be the same image, or an older one under the same tag"
                if other
                else "names the tag and no digest, and a tag can be moved"
            )
            return _Verdict("open", detail=f"{named[0].source} {why}. Scan it by its digest"), []
        return _Verdict(
            "never", "high", f"{image.label} runs, and no report is of it",
            "Nobody who reads these scans sees this image, so its holes are in no list.",
            f"Scan it by its digest: trivy image -f json --list-all-pkgs NAME@{image.digest}",
        ), []  # fmt: skip
    verdicts = [_one(image, s, now, most) for s in mine]
    rank = ("covered", "ended", "old-data", "old", "open", "blind")
    best = min(range(len(mine)), key=lambda i: (rank.index(verdicts[i].kind), -(mine[i].made or _LONG_AGO).timestamp()))
    notes = []
    if verdicts[best].kind == "covered" and mine[best].data is None and mine[best].tool != "rhacs":
        notes.append("the report does not say how old its data were")
    return verdicts[best], notes


_LONG_AGO = datetime(1971, 1, 1, tzinfo=UTC)


def _one(image: _Image, s: Scan, now: datetime, most: timedelta) -> _Verdict:
    label, days = image.label, most // _DAY
    if s.sbom:
        return _Verdict("open", detail=f"{s.source} lists packages and no hole: an SBOM, or a scan that found none")
    if s.blind:
        return _Verdict(
            "blind", "high", f"{label} was scanned, and the scanner could not have seen a hole",
            f"{s.source} says that {s.blind}. No finding there does not mean that there is none.",
            "Scan it with a scanner that knows its packages. `build contents` says whether the image has any.",
        )  # fmt: skip
    if s.made is None:
        return _Verdict("open", detail=f"{s.source} does not say when it was made")
    if s.made > now + _DAY:
        return _Verdict("open", detail=f"{s.source} was made in the future, so one of the two clocks is wrong")
    if now - s.made > most:
        return _Verdict(
            "old", "medium", f"{label} was last scanned on {_ago(s.made, now)}",
            f"Holes that were published since are not in {s.source}. The limit is {days} days (--max-age).",
            "Scan it again, and have it done on a schedule: an image that nobody rebuilds gets new holes all the same.",
        )  # fmt: skip
    if s.data is not None and now - s.data > most:
        return _Verdict(
            "old-data", "medium", f"{label} was scanned with data of {_ago(s.data, now)}",
            f"{s.source} was made on {s.made:%Y-%m-%d} with a database built long before. The limit is {days} days.",
            "Let the scanner download its database, or mirror it, and scan again.",
        )  # fmt: skip
    if s.unsure:
        return _Verdict("open", detail=f"{s.source}: {s.unsure}")
    if s.ended:
        return _Verdict(
            "ended", "medium", f"{label} is {s.ended}, which gets no more advisories",
            f"{s.source} says so. A hole that is found now is in no list for that system.",
            "Move the image to a release that is supported.",
        )  # fmt: skip
    return _Verdict("covered")


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    reports: Sequence[tuple[str, ScanReport | Exception]],
    accepted: Iterable[str] = (),
    max_age: int = 7,
    now: datetime | None = None,
) -> Obj:
    """``files`` are the exported pods, nodes and VulnerabilityReports. One of ``reports`` that could not be read is
    the reason."""
    from kube_noob.sanitize import visible

    at, most = now or datetime.now(UTC), max_age * _DAY
    left = running._Report()
    objects = list(running._objects(files, left))
    boxes, pods = running.boxes(objects, left)
    if not pods:
        left.open("no running pod could be read from the files: export them with `kubectl get pods -A -o yaml`", "-")
    scans = list(_scans(objects, reports, left))
    notes: list[str] = []
    if not scans:
        notes.append("no scan report was given")
    images = _images(boxes)
    found, counts = [], dict.fromkeys(("covered", "never", "blind", "old", "old-data", "ended", "open"), 0)
    aside: dict[str, list[str]] = {}
    for image in images:
        verdict, more = _judge(image, scans, at, most)
        counts[verdict.kind] += 1
        for m in more:
            aside.setdefault(m, []).append(image.label)
        key = f"{verdict.kind}={image.label}@{digest_of([sorted(image.ids), verdict.kind])[7:19]}"
        if verdict.kind == "open":
            for w in image.where:
                left.open(f"whether {image.label} was scanned: {verdict.detail}", w, key)
        elif verdict.kind != "covered":
            found.append(running._finding(
                verdict.kind, verdict.severity, verdict.title, verdict.detail, verdict.fix, [], key,
            ) | {"containers": sorted(image.where)})  # fmt: skip
    notes += [f"{m}: {len(who)} image(s), {running._some(sorted(set(who)))}" for m, who in sorted(aside.items())]
    unused = [s.source for s in scans if not any(s.digests & i.ids or s.names & i.names for i in images)]
    if unused:
        notes.append(f"{len(unused)} report(s) are of images that do not run here: {running._some(sorted(unused))}")
    known = {f["acceptAs"] for f in found} | {key for _, key in left.unsettled if key}
    asked = {str(a) for a in accepted}
    for a in sorted(asked - known):
        left.open(f"nothing here is accepted as {a}: give it exactly as the report prints it", "-")
    take = asked & known
    open_ = {k: who for k, who in left.unsettled.items() if k[1] not in take}
    counted = [f for f in found if f["acceptAs"] not in take]
    found.sort(key=lambda f: (f["acceptAs"] in take, _ORDER.index(f["severity"])))
    return {
        "verdict": "gaps" if counted else "not-determined" if open_ else "covered",
        "at": f"{at:%Y-%m-%dT%H:%M:%SZ}",
        "maxAgeDays": max_age,
        "pods": pods,
        "images": len(images),
        "counts": counts,
        "findings": [
            {k: [visible(x) for x in v] if isinstance(v, list) else visible(v) for k, v in f.items()}
            | {"accepted": f["acceptAs"] in take}
            for f in found
        ],
        "notDetermined": running._rows(open_, visible),
        "acceptedUndetermined": running._rows({k: w for k, w in left.unsettled.items() if k[1] in take}, visible),
        "notes": [visible(n) for n in notes],
        "limits": _LIMITS,
    }


def _scans(
    objects: Iterable[Obj], reports: Iterable[tuple[str, ScanReport | Exception]], left: running._Report
) -> Iterator[Scan]:
    for o in objects:
        if held := of_object(o):
            yield held
    for name, r in reports:
        if isinstance(r, Exception):
            left.open(f"a report that could not be read: {str(r)[:200]}", name)
        else:
            yield of_report(name, r)


def exit_code(r: Obj) -> int:
    return {"covered": 0, "gaps": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    c = r["counts"]
    lines = [
        f"kube-noob vuln coverage: {r['verdict']}",
        f"{r['images']} images in {r['pods']} pods on {r['at'][:10]}: {c['covered']} scanned in the last "
        f"{r['maxAgeDays']} days, {c['never']} never, {c['old'] + c['old-data']} too long ago, {c['blind']} without "
        f"the scanner seeing anything, {c['ended']} on a system without advisories, {c['open']} not determined",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  containers: {running._some(f['containers'])}")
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
            lines.append(f"  - {x['what']}" + (f" [{running._some(x['containers'])}]" if x["containers"] else ""))
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
