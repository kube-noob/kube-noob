"""What StackRox holds of an image, made from a scanner's report, for its policies to be asked about (G726).

Central asks a registry for an image's configuration and its own scanner for what is in it. Here both come from a file:
the report of Trivy, Grype or ``kube-noob vuln scan``, an SBOM, or Central's own
answer (``GET /v1/images/{id}``). Only the last one holds all that a policy can ask. What another report does not say (a
score, who signed it, since when a fix is there) is :class:`kube_noob.rhacs_engine.Unseen`, and a report that cannot
show that it is whole leaves room for what it does not list.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
import math
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import image_gate, sanitize
from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_objects as obj
from kube_noob.vuln import reports
from kube_noob.vuln.kev import Kev

Obj = dict[str, Any]
Unseen = eng.Unseen

_SEVERITY = {"negligible": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}
_FIRST = Unseen("when Central first saw it")
_SINCE = Unseen("since when there is a fix")
_SIGNED = Unseen("who signed the image")
_BASE = Unseen("which layers are the base image's")
#: The words that StackRox reads at the start of a line of an image's history. Any other line is a RUN.
_WORDS = ("ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER",
          "ONBUILD", "RUN", "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR")  # fmt: skip


class ImageError(ValueError):
    """A report that nothing can be made of, and why."""


@dataclass
class Facts:
    """One image, as far as a report tells of it."""

    label: str
    where: str
    names: list[Obj]
    digests: frozenset[str]
    image: Obj
    made: dt.datetime | None = None
    #: The lines of the history as the older builder wrote them, where they are not that already
    older: list[Obj] = field(default_factory=list)
    #: (the verifier, the names it holds for) of each signature that Central has verified. None where nobody looked
    signed: list[tuple[str, list[str]]] | None = None
    notes: list[str] = field(default_factory=list)
    #: Which scanner wrote it
    format: str = ""


def _d(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _l(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def _ds(v: Any) -> list[Obj]:
    return [x for x in _l(v) if isinstance(x, dict)]


def _t(v: Any, most: int = 20_000) -> str:
    return v[:most] if isinstance(v, str) else ""


def _when(v: Any) -> dt.datetime | None:
    at = image_gate._when(v)
    return at if at is not None and at.year > 1 else None  # Go writes the year 1 for a time that is not there


def _age(v: Any, now: dt.datetime, why: str) -> float | Unseen:
    at = _when(v)
    return Unseen(why) if at is None else (now - at).total_seconds()


# -- the configuration ------------------------------------------------------------------------------------------------


def line(text: str) -> tuple[str, str]:
    """``lineToInstructionAndValue``: an instruction and what follows it, from a line of the image's history."""
    said = text.strip()
    for gone in ("/bin/sh -c #(nop)", "/bin/sh -c "):
        said = said.removeprefix(gone)
    said = said.strip()
    for word in _WORDS:
        if said.startswith(word):
            return word, said.removeprefix(word + " ")
    return "RUN", said


_ARGS = re.compile(r"\|\d+ .*?(?=/bin/sh -c )", re.DOTALL)
_PORTS = re.compile(r"map\[(.*)\]\Z", re.DOTALL)


def _older(word: str, value: str) -> list[tuple[str, str]]:
    """The line as Docker's older builder would have written it, which is what StackRox's default policies expect.

    BuildKit leaves ``RUN`` and the shell before a command, puts ``# buildkit`` after it, and writes ports as a map."""
    said = re.sub(r"\s*# buildkit\Z", "", value)
    if word == "RUN":
        return [(word, _ARGS.sub("", said).removeprefix("/bin/sh -c ").strip())]
    if word == "EXPOSE" and (m := _PORTS.match(said.strip())):
        return [(word, p.partition(":")[0]) for p in m.group(1).split()]
    return [(word, said)]


def _row(word: str, value: str) -> Obj:
    return {"DockerfileLine": {"Line": f"{word}\t{value}"}}


def _config(config: Obj, now: dt.datetime) -> tuple[Obj, list[Obj], list[str]]:
    """The metadata from an image's configuration, its lines as the older builder has them, and what to say of it."""
    held = _d(config.get("config"))
    rows, older = [], []
    for h in _ds(config.get("history")):
        word, value = line(_t(h.get("created_by")))
        rows.append(_row(word, value))
        older += [_row(*x) for x in _older(word, value)]
    labels = {k: v for k, v in _d(held.get("Labels")).items() if isinstance(k, str) and isinstance(v, str)}
    created = _age(config.get("created"), now, "when the image was made, which its configuration does not say")
    notes = []
    if (at := _when(config.get("created"))) is not None and at.year <= 1980:
        notes.append(f"made in {at.year}, as a reproducible build says of itself: its age is no age, here and in "
                     "Central")  # fmt: skip
    v1 = {"Created": created, "User": _t(held.get("User"), 300) or "root", "Labels": labels, "Layers": rows}
    return {"V1": v1}, older if older != rows else [], notes


# -- what is in it ----------------------------------------------------------------------------------------------------


def _graded(word: str, score: float | None, cve: str) -> int | Unseen:
    """StackRox takes the severity of the score where its scanner gives none (``VulnToSeverity``)."""
    if word in _SEVERITY:
        return _SEVERITY[word]
    if score is None:
        return Unseen(f"how severe {cve} is, which the report does not say")
    return 4 if score >= 9 else 3 if score >= 7 else 2 if score >= 4 else 1


def _vuln(cve: str, fixed: str, severity: str, score: float | None, *, nvd: float | None = None,
          epss: float | None = None, kev: bool | None = None, published: float | Unseen | None = None
          ) -> Obj:  # fmt: skip
    named: str | Unseen = cve
    if not cve.startswith("CVE-"):  # A policy names the CVE, and a report that has one gives it
        named = Unseen(f"which CVE {cve} is, which the report does not say", cve)
    return {
        "Cve": named,
        "FixedBy": fixed,
        "Severity": _graded(severity, score, cve),
        "Cvss": Unseen(f"the score of {cve}, which the report does not say") if score is None else eng.f32(score),
        "NvdCvss": Unseen(f"NVD's score of {cve}") if nvd is None else eng.f32(nvd),
        "Epss": {"EpssProbability": Unseen("EPSS, which the report does not hold") if epss is None else eng.f32(epss)},
        "CisaKev": Unseen("whether it is used in attacks (--kev)") if kev is None else kev,
        "PublishedOn": Unseen("when it was published") if published is None else published,
        "FixAvailableTimestamp": _SINCE,
        "FirstImageOccurrence": _FIRST,
        "FirstSystemOccurrence": _FIRST,
        "Suppressed": False,
        "State": 0,
    }


#: A package, and a vulnerability of it or None where the report only lists it
_Found = tuple[str, str, Obj | None]


def _in_attacks(kev: Kev | None, cve: str) -> bool | None:
    return None if kev is None else kev.get(cve) is not None


def _trivy(doc: Obj, now: dt.datetime, kev: Kev | None) -> Iterator[_Found]:
    for res in _ds(doc.get("Results")):
        for p in _ds(res.get("Packages")):
            yield _t(p.get("Name"), 300), reports._trivy_version(p), None
        put_aside = [_d(m.get("Finding")) for m in _ds(res.get("ExperimentalModifiedFindings"))]
        for v in [*_ds(res.get("Vulnerabilities")), *(x for x in put_aside if x.get("PkgName"))]:
            cve = _t(v.get("VulnerabilityID"), 80)
            if not cve:
                continue
            scores = _d(v.get("CVSS"))
            by = [_t(v.get("SeveritySource"), 40), "redhat", "ghsa", "nvd", *sorted(map(str, scores))]
            score = next((s for kind in ("V3Score", "V2Score") for k in by
                          if (s := reports._score(_d(scores.get(k)).get(kind))) is not None), None)  # fmt: skip
            yield _t(v.get("PkgName"), 300), _t(v.get("InstalledVersion"), 200), _vuln(
                cve, _t(v.get("FixedVersion"), 300), reports.severity(v.get("Severity")), score,
                nvd=reports._score(_d(scores.get("nvd")).get("V3Score")), kev=_in_attacks(kev, cve),
                published=_age(v.get("PublishedDate"), now, f"when {cve} was published"),
            )  # fmt: skip


def _grype(doc: Obj, kev: Kev | None) -> Iterator[_Found]:
    for m in [*_ds(doc.get("matches")), *_ds(doc.get("ignoredMatches"))]:
        v, a = _d(m.get("vulnerability")), _d(m.get("artifact"))
        others = _ds(m.get("relatedVulnerabilities"))
        own = _t(v.get("id"), 80)
        if not own:
            continue
        cve = reports._cve(own, [_t(r.get("id"), 80) for r in others])
        score = reports._grype_score(v.get("cvss"))
        nvd = next((s for r in others if _t(r.get("namespace"), 60).startswith("nvd")
                    and (s := reports._grype_score(r.get("cvss"))) is not None), None)  # fmt: skip
        if _t(v.get("namespace"), 60).startswith("nvd"):
            nvd = score
        epss = next((s for x in _ds(v.get("epss")) if isinstance(s := x.get("epss"), int | float)
                     and not isinstance(s, bool) and 0 <= s <= 1), None)  # fmt: skip
        fix = _d(v.get("fix"))
        fixes = ", ".join(x for x in _l(fix.get("versions")) if isinstance(x, str) and x)
        used = True if _l(v.get("knownExploited")) else _in_attacks(kev, cve)
        yield _t(a.get("name"), 300), _t(a.get("version"), 200), _vuln(
            cve, fixes, reports.severity(v.get("severity")), nvd if score is None else score, nvd=nvd, epss=epss,
            kev=used,
        )  # fmt: skip


def _plain(r: reports.ScanReport, kev: Kev | None) -> Iterator[_Found]:
    """An SBOM, with the vulnerabilities that it may hold."""
    for p in r.packages:
        yield p.name, p.version, None
    for f in r.findings:
        known = True if f.known_exploited else _in_attacks(kev, f.cve)
        yield f.package.name, f.package.version, _vuln(f.cve, f.fix_version, f.severity, f.cvss, kev=known)


def _components(found: Iterable[_Found]) -> list[Obj]:
    held: dict[tuple[str, str], Obj] = {}
    for name, version, vuln in found:
        made = held.setdefault((name, version), {
            "ComponentAndVersion": {"ComponentAndVersion": f"{name}\t{version}"}, "Vulns": [], "ids": {},
        })  # fmt: skip
        if vuln is not None and (vuln["Cve"], vuln["FixedBy"]) not in made["ids"]:
            made["ids"][vuln["Cve"], vuln["FixedBy"]] = True
            made["Vulns"].append(vuln)
    for made in held.values():
        del made["ids"]
    return list(held.values())


_MAJOR = frozenset({"debian", "rhel"})
_AS_IT_IS = frozenset({"ubuntu", "amzn", "amazon"})


def _system(r: reports.ScanReport) -> str | Unseen:
    """The system as StackRox's scanner names it: ``rhel:9``, ``debian:12``, ``alpine:3.19``, ``ubuntu:22.04``."""
    unknown = Unseen("how StackRox names the system of the image")
    if r.image.distro is None:
        return "unknown" if r.format == "trivy" else unknown
    name, version = r.image.distro
    parts = version.split(".")
    if not parts[0].isdigit():
        return unknown
    if name in _MAJOR:
        return f"{name}:{parts[0]}"
    if name == "alpine" and len(parts) > 1:
        return f"alpine:{parts[0]}.{parts[1]}"
    return f"{'amzn' if name == 'amazon' else name}:{version}" if name in _AS_IT_IS else unknown


def _whole_packages(r: reports.ScanReport, doc: Obj) -> str:
    """Why the packages of the report are not all there are, or nothing."""
    if r.format == "grype":
        return "Grype names the packages with a vulnerability alone"
    if r.format != "trivy":
        return "" if r.packages else "the report names no package"
    rows = _ds(doc.get("Results"))
    if not any(_ds(x.get("Packages")) for x in rows):
        return "the report names the packages with a vulnerability alone (--list-all-pkgs)"
    if r.image.distro is not None and not any(x.get("Class") == "os-pkgs" and _ds(x.get("Packages")) for x in rows):
        return "the report does not name the packages of the system"
    return ""


def _others(r: reports.ScanReport, doc: Obj, kev: Kev | None, now: dt.datetime) -> tuple[Obj, list[Obj], list[str]]:
    found = (_trivy(doc, now, kev) if r.format == "trivy" else _grype(doc, kev) if r.format == "grype"
             else _plain(r, kev))  # fmt: skip
    parts: list[Any] = list(_components(found))
    doubts = image_gate._doubts(r)
    if r.sbom and not r.findings:  # Packages and no word of a vulnerability: they can have any
        doubts = [*r.incomplete]
        for part in parts:
            part["Vulns"] = Unseen("the report is a list of packages and no scan")
    if why := _whole_packages(r, doc):
        parts.append({"ComponentAndVersion": {"ComponentAndVersion": Unseen(why)}, "Vulns": []})
    if r.says.get("lost"):
        doubts.append(f"{r.says['lost']} entries of the report have a form that is not read")
    parts += [Unseen(f"the report is not whole: {x}") for x in dict.fromkeys(doubts)]
    made = _age(r.says.get("made"), now, "when the image was scanned")
    scan = {"ScanTime": made, "OperatingSystem": _system(r), "Components": parts}
    config: Any = None
    if r.format == "trivy":
        config = _d(doc.get("Metadata")).get("ImageConfig")
    elif r.format == "grype":
        raw = _d(_d(doc.get("source")).get("target")).get("config")
        try:
            config = sanitize.loads_bounded(base64.b64decode(raw, validate=True)) if isinstance(raw, str) else None
        except (ValueError, binascii.Error, RecursionError):
            config = None
    older: list[Obj] = []
    notes: list[str] = []
    meta: Any = Unseen("the image's configuration, which the report does not hold")
    if isinstance(config, dict) and config:
        meta, older, notes = _config(config, now)
    image = {"Metadata": meta, "Scan": scan, "Scanned": True, "SignatureVerificationData": _SIGNED,
             "BaseImageInfo": _BASE}  # fmt: skip
    return image, older, notes


# -- Central's own answer ---------------------------------------------------------------------------------------------


def _enum(v: Any, kind: str, what: str) -> int | Unseen:
    """An enumeration as JSON has it: a word, or its number. What is not there is the zero."""
    names = eng.ENUMS[kind]
    if v is None:
        return 0
    if isinstance(v, str) and v in names:
        return names.index(v)
    at = _place(v)
    return at if at is not None and at < len(names) else Unseen(f"{what}: {str(v)[:40]!r} is no word of Central's")


def _place(v: Any) -> int | None:
    if isinstance(v, str) and re.fullmatch(r"[0-9]{1,9}", v, re.ASCII):
        return int(v)
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def _number(v: Any, what: str) -> float | Unseen:
    if v is None:
        return 0.0
    try:
        held = float(v) if isinstance(v, int | float | str) and not isinstance(v, bool) else math.nan
    except (ValueError, OverflowError):
        held = math.nan
    return eng.f32(held) if 0 <= held <= 100 else Unseen(f"{what}: {str(v)[:40]!r} is no number")


#: What Central says of a scan that looked at less than all of the image, as it numbers them.
_SHORT = ("UNSET", "OS_UNAVAILABLE", "PARTIAL_SCAN_DATA", "OS_CVES_UNAVAILABLE", "OS_CVES_STALE",
          "LANGUAGE_CVES_UNAVAILABLE", "CERTIFIED_RHEL_SCAN_UNAVAILABLE")  # fmt: skip
_NO_SCAN = Unseen("what is in the image, which Central has not scanned")


def _own(doc: Obj, now: dt.datetime) -> tuple[Obj, list[Obj], list[str]]:
    """Central's image. What it leaves out is what protobuf leaves out: the zero of its kind."""

    def since(v: Any) -> float | None:
        at = image_gate._when(v)
        return None if at is None else (now - at).total_seconds()

    scan, meta = _d(doc.get("scan")), _d(doc.get("metadata"))
    parts: list[Any] = []
    lost = Unseen("a part of Central's answer that has a form which is not read")
    listed = scan.get("components")
    if listed is not None and not (isinstance(listed, list) and all(isinstance(c, dict) for c in listed)):
        parts.append(lost)
    for c in _ds(listed):
        vulns: Any = []
        for v in _ds(c.get("vulns")):
            epss = v.get("epss")
            vulns.append({
                "Cve": _t(v.get("cve"), 80), "FixedBy": _t(v.get("fixedBy"), 300),
                "Severity": _enum(v.get("severity"), "severity", "how severe it is"),
                "Cvss": _number(v.get("cvss"), "its score"), "NvdCvss": _number(v.get("nvdCvss"), "NVD's score"),
                "Epss": {"EpssProbability": _number(epss.get("epssProbability"), "its EPSS")}
                if isinstance(epss, dict) else None,
                "CisaKev": v.get("cisaKev") is True, "PublishedOn": since(v.get("publishedOn")),
                "FixAvailableTimestamp": since(v.get("fixAvailableTimestamp")),
                "FirstImageOccurrence": since(v.get("firstImageOccurrence")),
                "FirstSystemOccurrence": since(v.get("firstSystemOccurrence")),
                "Suppressed": v.get("suppressed") is True,
                "State": _enum(v.get("state"), "state", "its state"),
            })  # fmt: skip
        raw = c.get("vulns")
        if (raw is not None and not (isinstance(raw, list) and all(isinstance(v, dict) for v in raw))) or (
            raw is None and c.get("vulnerabilities")
        ):
            parts.append({"ComponentAndVersion": {"ComponentAndVersion": lost}, "Vulns": lost, "LayerIndex": None})
        parts.append({
            "ComponentAndVersion": {"ComponentAndVersion": f"{_t(c.get('name'), 300)}\t{_t(c.get('version'), 200)}"},
            "Vulns": vulns, "LayerIndex": _place(c.get("layerIndex")),
        })  # fmt: skip
    short = [x if at is None else _SHORT[at] if at < len(_SHORT) else str(at)
             for x in _l(scan.get("notes"))[:20] for at in [_place(x)]]  # fmt: skip
    notes = []
    if short := [str(x)[:60] for x in short if x != "UNSET"]:
        notes = [f"Central says of its scan: {', '.join(short)}"]
        parts.append(Unseen(f"what Central's scan left out ({', '.join(short)})"))
    bases = _ds(doc.get("baseImageInfo"))
    ends = [(_place(x.get("maxLayerIndex") or 0), x.get("maxHistoryIndex")) for x in bases]
    layered: Any = [{"layer": at, "history": _place(last)} for at, last in ends]
    if any(at is None or (last is not None and _place(last) is None) for at, last in ends):
        layered = Unseen("which layers are the base image's: Central's answer has no number for it")
    v1 = _d(meta.get("v1"))
    rows, older = [], []
    for x in _ds(v1.get("layers")):
        word, value = _t(x.get("instruction"), 40), _t(x.get("value"))
        rows.append(_row(word, value))
        older += [_row(*y) for y in _older(word, value)]
    labels = {k: v for k, v in _d(v1.get("labels")).items() if isinstance(v, str)}
    made: Any = (
        {"V1": {"Created": since(v1.get("created")), "User": _t(v1.get("user"), 300), "Labels": labels, "Layers": rows}}
        if v1
        else Unseen("the configuration of the image, which Central does not hold")
    )
    image = {
        "Metadata": made, "Scanned": bool(scan), "SignatureVerificationData": _SIGNED,
        "Scan": {"ScanTime": since(scan.get("scanTime")), "OperatingSystem": _t(scan.get("operatingSystem"), 60),
                 "Components": parts} if scan else _NO_SCAN,
        "BaseImageInfo": layered,
    }  # fmt: skip
    return image, older if older != rows else [], notes


def _signatures(doc: Obj) -> list[tuple[str, list[str]]]:
    return [(_t(x.get("verifierId"), 200), [_t(n, 500) for n in _l(x.get("verifiedImageReferences"))])
            for x in _ds(_d(doc.get("signatureVerificationData")).get("results"))
            if x.get("status") in ("VERIFIED", 1)]  # fmt: skip


# -- from a report to the workloads -----------------------------------------------------------------------------------


_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def _centrals(doc: Obj) -> bool:
    return isinstance(doc.get("id"), str) and isinstance(_d(doc.get("name")).get("fullName"), str)


def _unscanned(doc: Any) -> bool:
    """Central's answer for an image that it has not scanned. Only here is that an answer: no other reader of reports
    takes one, for a gate would hold it to be clean."""
    return isinstance(doc, dict) and not doc.get("scan") and _centrals(doc)


def read(text: str | bytes, where: str, now: dt.datetime, kev: Kev | None = None) -> Facts:
    try:
        doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
        if _unscanned(doc):
            doc = {**doc, "scan": {"components": []}}
            r = reports.parse(json.dumps(doc), where, sanitize.MAX_JSON_DEPTH_FILE)
            doc["scan"] = None
        else:
            if isinstance(doc, dict) and _centrals(doc) and "components" not in _d(doc.get("scan")):
                text = json.dumps({**doc, "scan": {**_d(doc["scan"]), "components": []}})
            r = reports.parse(text, where, sanitize.MAX_JSON_DEPTH_FILE)
    except (reports.ReportError, ValueError, RecursionError) as exc:
        raise ImageError(str(exc) if str(exc).startswith(where) else f"{where}: {str(exc)[:200]}") from exc
    if r.says.get("artifact") not in (None, "", "container_image", "image"):
        raise ImageError(f"{where}: a report about {str(r.says['artifact'])[:60]}, and not about an image")
    image, older, notes = _own(doc, now) if r.format == "rhacs" else _others(r, doc, kev, now)
    names = [n for n in (obj.image(x)["Name"] for x in r.image.names) if n["Remote"]]
    digests = {m.group(0) for d in r.image.digests if (m := _DIGEST.search(d))}
    return Facts(r.image.label, where, names, frozenset(digests), image, _when(r.says.get("made")), older,
                 _signatures(doc) if r.format == "rhacs" else None, notes, r.format)  # fmt: skip


def _full(image: Mapping[str, Any]) -> tuple[str, str, str, str]:
    n = image["Name"]
    return n["Registry"], n["Remote"], n["Tag"], image["Id"]


def of(facts: Facts, named: Obj, *, any_name: bool = False) -> Obj:
    """The image of a container that is given by this name.

    A signature is for a name. ``any_name`` is for who knows the image by its digest alone: what is signed under one
    name is the same under another."""
    image = facts.image
    if facts.signed is not None:
        mine = [who for who, names in facts.signed if (any_name and names)
                or _full(named) in [_full(obj.image(n)) for n in names]]  # fmt: skip
        image = {**image, "SignatureVerificationData": {"ImageSignatureVerified": {"VerifierIDs": mine}}}
    return {**named, **image}


@dataclass
class Joined:
    """Which reports were used for what."""

    used: dict[str, str] = field(default_factory=dict)
    by_tag: list[str] = field(default_factory=list)
    idle: list[str] = field(default_factory=list)
    without: list[str] = field(default_factory=list)
    older: dict[str, list[Obj]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def _named(image: Obj) -> str:
    registry, remote, tag, digest = _full(image)
    return f"{registry}/{remote}" + (f":{tag}" if tag else "") + (f"@{digest}" if digest else "")


def cve(vuln: Obj) -> str:
    """The number a report gives a vulnerability, whether it is a CVE or an advisory's own."""
    held = vuln["Cve"]
    return held.said if isinstance(held, Unseen) else str(held)


_RATED = ("Cve", "FixedBy", "Severity", "Cvss")


def _together(reports_: Sequence[tuple[str, Sequence[Any]]]) -> list[Any]:
    """The packages of several reports of one image, the newest first, each once, with what any of them says of it.

    A scanner that rates a hole anew is believed. Two scanners that rate it differently are both right until somebody
    looks, so it is there as each has it."""
    out: list[Any] = []
    by: dict[Any, Obj] = {}
    told: dict[str, list[tuple[str, Obj]]] = {}
    for who, part in ((w, p) for w, parts in reports_ for p in parts):
        named = None if isinstance(part, Unseen) else part["ComponentAndVersion"]["ComponentAndVersion"]
        old = by.get(named) if isinstance(named, str) else None
        if old is None:
            out.append(part if named is None else dict(part))
            if isinstance(named, str):
                by[named] = out[-1]
                told[named] = [] if isinstance(part["Vulns"], Unseen) else [(who, v) for v in part["Vulns"]]
        elif isinstance(old["Vulns"], Unseen):
            old["Vulns"] = part["Vulns"]
            told[str(named)] = [] if isinstance(part["Vulns"], Unseen) else [(who, v) for v in part["Vulns"]]
        elif not isinstance(part["Vulns"], Unseen):
            held = told[str(named)]
            more = [(who, v) for v in part["Vulns"] if not any(
                cve(v) == cve(x) and (w == who or all(v[k] == x[k] for k in _RATED)) for w, x in held)]  # fmt: skip
            held += more
            old["Vulns"] = [*old["Vulns"], *(v for _, v in more)]
    return out


def _one(held: Sequence[Facts]) -> Facts:
    """What several reports say of one image: the newest, with the packages of them all.

    Reports that share only the tag are about images that differ. Which of them runs is not known, so what holds for
    the newest alone is not determined."""
    first, *rest = sorted(held, key=lambda f: f.made or dt.datetime.min.replace(tzinfo=dt.UTC), reverse=True)
    if not rest:
        return first
    image = dict(first.image)
    others = ", ".join(f.where for f in rest[:4])
    scan = image["Scan"]
    if all(f.digests & first.digests for f in rest):
        told = [(f.format, s) for f in (first, *rest) if isinstance(s := f.image["Scan"], dict)]
        if told:
            image["Scan"] = {**told[0][1], "Components": _together([(w, s["Components"]) for w, s in told])}
            image["Scanned"] = True
        image["Metadata"] = next((m for f in (first, *rest) if isinstance(m := f.image["Metadata"], dict)),
                                 image["Metadata"])  # fmt: skip
        note = f"what {others} says of it is taken with it, the older findings as well"
        return replace(first, image=image, older=next((f.older for f in (first, *rest) if f.older), []),
                       signed=next((f.signed for f in (first, *rest) if f.signed is not None), None),
                       notes=[*first.notes, note])  # fmt: skip
    why = Unseen(f"which image the tag names: {others} is about another one")
    if isinstance(scan, dict):
        image["Scan"] = {**scan, "ScanTime": why, "OperatingSystem": why, "Components": [*scan["Components"], why]}
    image["Metadata"] = why
    return replace(first, image=image, older=[], signed=None, notes=[*first.notes, why.why])


def named(facts: Sequence[Facts]) -> list[tuple[str, Obj | None]]:
    """What a workload can call the images of the reports: by each digest, and by each name."""
    out: list[tuple[str, Obj | None]] = [(d, None) for d in sorted({d for f in facts for d in f.digests})]
    names = {(n["Registry"], n["Remote"], n["Tag"]): n for f in facts for n in f.names}
    return [*out, *(("", n) for _, n in sorted(names.items()))]


def about(facts: Sequence[Facts], digest: str, name: Obj | None) -> Facts:
    return _one([f for f in facts if (digest in f.digests if digest else name in f.names)])


def attach(world: obj.World, all_: Sequence[Facts]) -> Joined:
    """Gives each container of the workloads what a report says of its image."""
    out = Joined()
    used: set[int] = set()
    for w in world.workloads:
        for c in w.held["Containers"]:
            bare = {"Id": c["Image"]["Id"], "Name": c["Image"]["Name"]}
            name = _named(bare)
            if bare["Id"]:
                fit = [f for f in all_ if bare["Id"] in f.digests]
            else:
                fit = [f for f in all_ if bare["Name"]["Remote"] and bare["Name"] in f.names]
            if not fit:
                out.without.append(name)
                c["Image"] = {**bare, **obj.unseen_image(Unseen(f"what is in {name}: no report here is about it"))}
                continue
            f = _one(fit)
            out.notes += [f"{f.label}: {n}" for n in f.notes]
            used |= {i for i, x in enumerate(all_) if any(x is y for y in fit)}
            c["Image"] = {**of(f, bare)}
            out.used[name] = f.where
            if f.older:
                out.older[name] = f.older
            if not bare["Id"]:
                out.by_tag.append(name)
    out.without = list(dict.fromkeys(out.without))
    out.by_tag = list(dict.fromkeys(out.by_tag))
    out.idle = [f.where for i, f in enumerate(all_) if i not in used]
    return out


def with_older(held: Obj, older: Mapping[str, list[Obj]]) -> Obj | None:
    """The workload with the histories of its images as the older builder writes them, or None where they are so."""
    changed = False
    containers = []
    for box in held["Containers"]:
        c = box
        lines = older.get(_named(c["Image"]))
        if lines is not None and isinstance(c["Image"]["Metadata"], dict) and c["Image"]["Metadata"]:
            v1 = {**c["Image"]["Metadata"]["V1"], "Layers": lines}
            c = {**c, "Image": {**c["Image"], "Metadata": {"V1": v1}}}
            changed = True
        containers.append(c)
    return {**held, "Containers": containers} if changed else None
