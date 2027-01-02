"""``kube-noob vuln coverage``: which running images nobody has scanned, or scanned too long ago to know (G651).

A scanner's dashboard shows what it scanned. What it did not scan is not on it, and an image it could read nothing in
is there without a finding. This holds the pods that run to the scan reports and says for each image:

- whether any report is of this very image, by digest: a tag names another image tomorrow, and one digest can stand for
  an image for each processor, of which a scanner reads one;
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

#: What an RHACS scan says of itself (storage.ImageScan.Note, by name and by number) when it could not look
#: everything up
_ACS_NOTES = {
    1: "OS_UNAVAILABLE", 2: "PARTIAL_SCAN_DATA", 3: "OS_CVES_UNAVAILABLE", 4: "OS_CVES_STALE",
    5: "LANGUAGE_CVES_UNAVAILABLE",
}  # fmt: skip
_ACS_BLIND = {
    "OS_UNAVAILABLE": "it does not know the image's operating system",
    "PARTIAL_SCAN_DATA": "it read a part of the image",
    "OS_CVES_UNAVAILABLE": "it has no list of holes for the image's operating system",
    "LANGUAGE_CVES_UNAVAILABLE": "it has no list of holes for the image's language packages",
}
#: The systems Trivy has advisories for (pkg/detector/ospkg/detect.go, v0.76.1), by its own names and the older ones
_TRIVY_SYSTEMS = {
    "alpine", "alma", "amazon", "azurelinux", "bottlerocket", "cbl-mariner", "debian", "ubuntu", "redhat", "centos",
    "rocky", "oracle", "opensuse", "opensuse-tumbleweed", "opensuse-leap", "sles", "slem", "photon", "wolfi",
    "chainguard", "echo", "minimos", "coreos", "opensuse.leap", "opensuse.tumbleweed", "suse linux enterprise micro",
    "suse linux enterprise server",
}  # fmt: skip
#: How the lack of a part for the system's packages is told, by which others know it
NO_SYSTEM_PART = "did not look at its packages"
#: One without packages of its own: everything in it is a language's (OSType.HasOSPackages)
_NO_PACKAGES = {"activestate"}

_LIMITS = [
    "It says whether somebody looked, and not what they found: `vuln report` does that.",
    "The time of a scan and the image it is of are the report's word, and what runs is the node's.",
    "Trivy and Grype say which platform their image was for. A report that does not, as one of the Trivy Operator or "
    "of RHACS, is taken to be for linux/amd64, which a scanner reads unless it is told. The variant of an Arm "
    "processor and the version of Windows are not compared.",
    "A Trivy report with a list of packages and no hole looks the same whether its vulnerability scanner ran or not "
    "(--scanners secret --list-all-pkgs).",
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
    platform: str = ""  # as in linux/arm64
    other: str = ""  # what it is a report of, when that is no image


@dataclass
class _Image:
    """One image that runs, and where."""

    ids: set[str]
    names: set[str]
    platform: str = ""
    where: list[str] = field(default_factory=list)
    asked: set[str] = field(default_factory=set)  # digests that were asked for and that the node does not give it
    bare: bool = False  # it is known by its own id only, which no registry serves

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


def _hashes(values: Iterable[object], names: Iterable[object] = ()) -> frozenset[str]:
    """Every sha256 in a list of digests, references with one and image ids, and in ``names`` only after an @."""
    out = set()
    for held, form in ((values, r"(?:\A|@)(?:sha256:)?([0-9a-f]{64})\Z"), (names, r"@sha256:([0-9a-f]{64})\Z")):
        for v in held:
            if isinstance(v, str) and (m := re.search(form, v.strip())):
                out.add(f"sha256:{m[1]}")
    return frozenset(out)


def _tag(text: str) -> str:
    """``registry/repository:tag`` of a name, "" for one without a repository or a tag of its own."""
    ref = parse_ref(text)
    if not ref.repository or (ref.digest and not ref.tag):
        return ""
    return f"{ref.registry}/{ref.repository}:{ref.tag or 'latest'}"


def _trivy_saw(system: object, classes: Iterable[str]) -> tuple[str, str]:
    """Why Trivy could not have seen a hole, and why that is not known. ``classes`` are the kinds of result it has."""
    name, held = system.lower() if isinstance(system, str) else "", set(classes)
    if name in ("none", "unknown"):
        return "", "it found packages and no system to look them up for"
    if not name or name in _NO_PACKAGES:
        return "" if "lang-pkgs" in held else "it recognised no package in the image", ""
    if name not in _TRIVY_SYSTEMS:
        return f"the image's system is {name}, for which Trivy has no list of holes", ""
    if "os-pkgs" not in held:
        return f"it knows the image's system, {name}, and {NO_SYSTEM_PART}", ""
    return "", ""


def of_report(source: str, r: ScanReport) -> Scan:
    says = r.says
    blind, unsure, other = "", "", ""
    # In CycloneDX an SBOM has a list of holes as well, and a scan does not say what it could not look at.
    sbom = r.sbom or r.format in ("cyclonedx", "spdx")
    kind = says.get("artifact")
    if r.format == "trivy":
        if kind not in (None, "", "container_image"):
            other = str(kind)
        blind, unsure = _trivy_saw(says.get("system"), says.get("classes") or [])
    elif r.format == "grype":
        if kind not in (None, "", "image"):
            other = str(kind)
        if says.get("valid") is False:
            blind = "its database was not valid"
        elif not r.findings and not r.suppressed and not r.image.distro:
            unsure = "it names no system and no finding, and Grype does not say which packages it read"
    elif r.format == "rhacs":
        notes = [_ACS_NOTES.get(n, "") if isinstance(n, int) else str(n) for n in says.get("notes") or []]
        blind = next((_ACS_BLIND[n] for n in notes if n in _ACS_BLIND), "")
        if not blind and not r.packages:
            blind = "it lists no component of the image"
        if "OS_CVES_STALE" in notes:
            unsure = "it says that its list of holes for the image's system is stale"
    ended = " ".join(x for x in r.image.distro or () if x)
    arch, on = says.get("arch"), says.get("os")
    platform = f"{on if isinstance(on, str) and on else 'linux'}/{arch}" if isinstance(arch, str) and arch else ""
    return Scan(
        source, r.format, _hashes([*r.image.digests, r.image.image_id, says.get("manifest")], r.image.names),
        frozenset(t for t in (_tag(n) for n in r.image.names) if t), moment(says.get("made")),
        moment(says.get("data")), blind, ended if says.get("ended") is True else "", unsure, sbom,
        platform, other,
    )  # fmt: skip


def of_object(o: Obj) -> Scan | None:
    """A VulnerabilityReport of the Trivy Operator (aquasecurity.github.io/v1alpha1), None for anything else."""
    if o.get("kind") not in ("VulnerabilityReport", "ClusterVulnerabilityReport"):
        return None
    if str(o.get("apiVersion")).partition("/")[0] != "aquasecurity.github.io":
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
    rows = [v for v in found if isinstance(v, dict)] if isinstance(found, list) else []
    blind, unsure = "", ""
    if family:
        blind, unsure = _trivy_saw(family, ["os-pkgs", "lang-pkgs"])
    elif not rows:
        unsure = "it names no system and no finding"
    who = f"{o['kind']} {running._sub(o, 'metadata', 'namespace') or '-'}/{running._sub(o, 'metadata', 'name')}"
    ended = f"{family} {version}".strip() if running._sub(held, "os", "eosl") is True else ""
    made = moment(held.get("updateTimestamp"))
    names = frozenset(t for t in [_tag(name)] if t and said["tag"])
    return Scan(who, "trivy-operator", _hashes([said["digest"]]), names, made, None, blind, ended, unsure)


def _images(boxes: Iterable[running.Box]) -> list[_Image]:
    """The images that run. Two digests that one node gives one image are one image, and so are the same digests on
    another node of the same platform: an index stands for an image for each."""
    parent: dict[tuple[str, str], tuple[str, str]] = {}

    def root(k: tuple[str, str]) -> tuple[str, str]:
        parent.setdefault(k, k)
        while parent[k] != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k

    held = []
    for b in boxes:
        own = _hashes([b.ran])
        # What a node lists beside the digest counts where its platform is known.
        ids = own | (_hashes(b.given) if b.platform or b.given <= own else frozenset())
        keys = [(b.platform, i) for i in sorted(ids)]
        for k in keys[1:]:
            parent[root(k)] = root(keys[0])
        held.append((b, ids, keys))
    out: dict[tuple[str, str], _Image] = {}
    for b, ids, keys in held:
        if not keys:
            continue
        image = out.setdefault(root(keys[0]), _Image(set(), set(), b.platform))
        image.ids |= ids
        image.names.add(b.asked if b.pinned else b.tag)
        image.where.append(b.where)
        image.bare |= b.bare
        image.asked |= _hashes([b.pinned]) if b.pinned else set()
    for image in out.values():
        image.asked -= image.ids
    return sorted(out.values(), key=lambda i: (i.label, i.digest, i.platform))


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
    of: tuple[str, ...] = ()  # what it rests on: another scan, or another reason, is another verdict


class _Scans:
    """The reports, by digest and by tag."""

    def __init__(self, scans: Iterable[Scan]) -> None:
        self.by_digest: dict[str, list[Scan]] = {}
        self.by_tag: dict[str, list[Scan]] = {}
        for s in scans:
            for d in s.digests:
                self.by_digest.setdefault(d, []).append(s)
            for t in s.names:
                self.by_tag.setdefault(t, []).append(s)

    def of(self, ids: Iterable[str]) -> list[Scan]:
        return list({id(s): s for i in sorted(ids) for s in self.by_digest.get(i, [])}.values())

    def named(self, names: Iterable[str]) -> list[Scan]:
        return list({id(s): s for n in sorted(names) for s in self.by_tag.get(_tag(n), [])}.values())


def _judge(image: _Image, scans: _Scans, now: datetime, most: timedelta) -> tuple[_Verdict, list[str]]:
    """What the best of the scans of an image is worth, and what is worth knowing beside it."""
    mine = scans.of(image.ids)
    if not mine:
        if held := scans.of(image.asked):
            why = (
                f"{held[0].source} is of the digest the pod asks for, and the node says that {image.digest} runs. One "
                "image can have several, so it may be the same one"
            )
            return _Verdict("open", detail=why, of=(why,)), []
        if named := scans.named(image.names):
            why = (
                f"names another digest than the one that runs ({image.digest}). An index and the image in it have "
                "different ones, so it may be the same image, or an older one under the same tag"
                if any(s.digests for s in named)
                else "names the tag and no digest, and a tag can be moved"
            )
            return _Verdict("open", detail=f"{named[0].source} {why}. Scan it by its digest", of=(why,)), []
        return _Verdict(
            "never", "high", f"{image.label} runs, and no report is of it",
            "Nobody who reads these scans sees this image, so its holes are in no list.",
            f"Scan it by its digest: trivy image -f json --list-all-pkgs NAME@{image.digest}"
            + (f" --platform {image.platform}" if image.platform else "") if not image.bare else
            "Scan it. The node knows it by its own id only, which no registry serves, so scan it there or push it.",
        ), []  # fmt: skip
    verdicts = [_one(image, s, now, most) for s in mine]
    rank = ("covered", "old-data", "old", "open", "blind")
    best = min(range(len(mine)), key=lambda i: (rank.index(verdicts[i].kind), -(mine[i].made or _LONG_AGO).timestamp()))
    if verdicts[best].kind != "covered":
        return verdicts[best], []
    # That a system has ended is a fact of the image, whichever scanner says so.
    if ended := next((s for s in mine if s.ended), None):
        return _Verdict(
            "ended", "medium", f"{image.label} is {ended.ended}, which gets no more advisories",
            f"{ended.source} says so. A hole that is found now is in no list for that system.",
            "Move the image to a release that is supported.", (ended.ended,),
        ), []  # fmt: skip
    notes = []
    if mine[best].data is None and mine[best].tool != "rhacs":
        notes.append("the report does not say how old its data were")
    return verdicts[best], notes


_LONG_AGO = datetime(1971, 1, 1, tzinfo=UTC)


def _one(image: _Image, s: Scan, now: datetime, most: timedelta) -> _Verdict:
    label, days = image.label, most // _DAY
    found = _worth(image, s, now, most, label, days)
    when = [f"{t:%Y-%m-%dT%H:%M:%SZ}" if t else "" for t in (s.made, s.data)]
    # What is old was accepted for a month: after that it is asked about again.
    oldest = min(t for t in (s.made, s.data, now) if t)
    months = str((now - oldest).days // 30) if found.kind in ("old", "old-data") else ""
    found.of = (s.source, *when, s.blind, s.unsure, months, found.detail if found.kind == "open" else "")
    return found


def of_another(image: _Image, s: Scan) -> str:
    """Why a report of the same digest may be of the image for another platform, "" when it is not."""
    if not image.platform:
        why = "the files do not say which platform it runs on, and one digest can stand for an image for each"
        return f"{s.source} may be of another one: {why}. Export the Node objects too"
    if (s.platform or "linux/amd64") == image.platform:
        return ""
    of = (
        f"is of the image for {s.platform}"
        if s.platform
        else "does not say for which platform, and a scanner reads the image for linux/amd64 unless it is told"
    )
    why = f"{of}. It runs on {image.platform}, and one digest can stand for both"
    return f"{s.source} {why}: scan it with --platform {image.platform}"


def _worth(image: _Image, s: Scan, now: datetime, most: timedelta, label: str, days: int) -> _Verdict:
    if s.sbom:
        return _Verdict(
            "open",
            detail=f"{s.source} is an SBOM, or a scan in the format of one, which does not say "
            "what the scanner could not look at: give the scanner's own JSON",
        )
    if other := of_another(image, s):
        return _Verdict("open", detail=other)
    if s.blind:
        return _Verdict(
            "blind", "high", f"{label} was scanned, and the scanner could not have seen a hole",
            f"{s.source} says that {s.blind}. No finding there does not mean that there is none.",
            "Scan it with a scanner that knows its packages. `build contents` says whether the image has any.",
        )  # fmt: skip
    if s.made is None:
        return _Verdict("open", detail=f"{s.source} does not say when it was made")
    if s.made > now + _DAY or (s.data is not None and s.data > now + _DAY):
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
    if not scans and not reports:
        notes.append("no scan report was given")
    others = [s for s in scans if s.other]
    notes += [f"{s.source} is a report of a {s.other}, and not of an image" for s in others]
    scans = [s for s in scans if not s.other]
    if pods and not boxes and not left.unsettled:
        left.open("the pods have no container", "-")
    images, index = _images(boxes), _Scans(scans)
    found, counts = [], dict.fromkeys(("covered", "never", "blind", "old", "old-data", "ended", "open"), 0)
    aside: dict[str, list[str]] = {}
    for image in images:
        verdict, more = _judge(image, index, at, most)
        counts[verdict.kind] += 1
        for m in more:
            aside.setdefault(m, []).append(image.label)
        rests_on = digest_of([sorted(image.ids), image.platform, verdict.kind, *verdict.of])[7:19]
        key = f"{verdict.kind}={image.label}@{rests_on}"
        if verdict.kind == "open":
            for w in image.where:
                left.open(f"whether {image.label} was scanned: {verdict.detail}", w, key)
        elif verdict.kind != "covered":
            found.append(running._finding(
                verdict.kind, verdict.severity, verdict.title, verdict.detail, verdict.fix, [], key,
            ) | {"containers": sorted(image.where)})  # fmt: skip
    notes += [f"{m}: {len(who)} image(s), {running._some(sorted(set(who)))}" for m, who in sorted(aside.items())]
    ids = {d for i in images for d in (*i.ids, *i.asked)}
    tags = {_tag(n) for i in images for n in i.names}
    unused = [s.source for s in scans if not s.digests & ids and not s.names & tags]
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
