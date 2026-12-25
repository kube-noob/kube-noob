"""``kube-noob vuln sbom-diff``: what a new release brings, from the SBOMs of the old one and the new one (G667).

Many publish an SBOM with each release, and few have both images at hand. Two lists of packages say:

- what was added and removed, and what is newer;
- what went back to an older version, so that what was fixed in between is open again;
- which package has the same version and another content, where both SBOMs hold its digest;
- where the new list is no answer: it is declared incomplete, or a whole kind of package is gone from it.

`build diff` says more, and takes both images. A list is what its tool wrote down: two tools name one package
differently, so lists of different tools are not held to be alike.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cmp_to_key
from typing import Any

from kube_noob import sanitize
from kube_noob.build import inventory
from kube_noob.node_runtime import _Report, settled
from kube_noob.vuln import reports as rep

Obj = dict[str, Any]
#: (ecosystem, namespace, name)
Name = tuple[str, str, str]

_SHOWN = 15
_SYSTEMS = {"deb": "dpkg", "apk": "apk", "rpm": "rpm"}
#: Digests that are strong enough to say that two contents are one. CycloneDX writes SHA-256 and SPDX SHA256.
_HASHES = {"SHA256", "SHA384", "SHA512", "SHA3256", "SHA3384", "SHA3512", "BLAKE2B256", "BLAKE2B512", "BLAKE3"}

_LIMITS = [
    "It says what the two lists say. What the tool that wrote them did not see is in neither.",
    "It says what changed, and not whether a version has a hole: scan the new image for that.",
    "Another content under the same version is found only for packages whose digest is in both lists. Most tools write "
    "one for few kinds of packages.",
    "Which version is newer is known for deb, rpm, apk, npm, PyPI, Go and Cargo, and elsewhere for versions of numbers "
    "and dots.",
]


@dataclass
class Sbom:
    where: str
    report: rep.ScanReport
    tools: list[str] = field(default_factory=list)
    #: name -> its versions; "" for one without
    packages: dict[Name, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: (name, version, what else the package URL says, algorithm) -> digests
    digests: dict[tuple[Name, str, str, str], set[str]] = field(default_factory=lambda: defaultdict(set))


def _name(p: rep.Package) -> Name:
    # The names of PyPI do not tell - from _ or capitals apart (PEP 503).
    name = re.sub(r"[-_.]+", "-", p.name).lower() if p.ecosystem == "pypi" else p.name
    return p.ecosystem, p.namespace, name


def _tools(doc: Obj) -> list[str]:
    """The names of the tools that wrote it, without their versions."""
    meta = doc.get("metadata")
    held = meta.get("tools") if isinstance(meta, dict) else None
    rows = held.get("components") if isinstance(held, dict) else held  # 1.5 writes them as components
    names = (
        [str(t.get("name")) for t in rows if isinstance(t, dict) and t.get("name")] if isinstance(rows, list) else []
    )
    info = doc.get("creationInfo")
    said = info.get("creators") if isinstance(info, dict) else None
    for c in said if isinstance(said, list) else []:
        if isinstance(c, str) and c.startswith("Tool:"):
            names.append(re.sub(r"-v?\d[\w.+-]*\Z", "", c.removeprefix("Tool:").strip()))
    return sorted({n.strip().lower() for n in names if n.strip()})


def _digests(doc: Obj) -> Iterable[tuple[rep.Package, str, str]]:
    """(the package, the algorithm, the digest) of everything that is listed with one."""
    waiting: list[tuple[Any, int]] = [(doc.get("components"), 0)]
    while waiting:
        rows, depth = waiting.pop()
        for c in rows if isinstance(rows, list) else []:
            if not isinstance(c, dict):
                continue
            if depth < rep.MAX_DEPTH:
                waiting.append((c.get("components"), depth + 1))
            made = rep.make_package(c.get("name"), c.get("version"), "", c.get("purl", ""))
            for h in c["hashes"] if isinstance(c.get("hashes"), list) else []:
                if isinstance(h, dict):
                    yield made, str(h.get("alg")), str(h.get("content"))
    spdx = doc.get("packages")
    for p in spdx if isinstance(spdx, list) else []:
        if not isinstance(p, dict) or not isinstance(p.get("checksums"), list):
            continue
        refs = [r for r in p.get("externalRefs") or [] if isinstance(r, dict)] if isinstance(
            p.get("externalRefs"), list
        ) else []  # fmt: skip
        purl = next((r.get("referenceLocator") for r in refs if r.get("referenceType") == "purl"), "")
        made = rep.make_package(p.get("name"), p.get("versionInfo"), "", purl or "")
        for h in p["checksums"]:
            if isinstance(h, dict):
                yield made, str(h.get("algorithm")), str(h.get("checksumValue"))


def read(where: str, text: str) -> Sbom:
    report = rep.parse(text, where, sanitize.MAX_JSON_DEPTH_FILE)
    out = Sbom(where, report)
    for p in report.packages:
        out.packages[_name(p)].add(p.version)
    if report.format in ("cyclonedx", "spdx"):
        doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
        out.tools = _tools(doc)
        for p, algorithm, digest in _digests(doc):
            kind = re.sub(r"[^A-Z0-9]", "", algorithm.upper())
            if kind in _HASHES and re.fullmatch(r"[0-9a-fA-F]{32,128}", digest):
                url = rep.parse_purl(p.purl)
                # Another processor is another content.
                more = "&".join(f"{k}={v}" for k, v in sorted((url.qualifiers if url else {}).items())
                                if k in ("arch", "type", "classifier", "os", "platform"))  # fmt: skip
                out.digests[_name(p), p.version, more, kind].add(digest.lower())
    else:
        out.tools = [report.format]
    return out


# -- which version is newer --------------------------------------------------------------------------------------------

_SEMVER = re.compile(r"v?(\d{1,18})\.(\d{1,18})\.(\d{1,18})(?:-([0-9A-Za-z.-]{1,200}))?(?:\+[0-9A-Za-z.-]{1,200})?")
_PYPI = re.compile(
    r"v?(?:(\d{1,9})!)?(\d{1,18}(?:\.\d{1,18}){0,20})(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d{0,18}))?"
    r"(?:-(\d{1,18})|[-_.]?(post|rev|r)[-_.]?(\d{0,18}))?(?:[-_.]?(dev)[-_.]?(\d{0,18}))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.IGNORECASE,
)
_NUMBERS = re.compile(r"v?\d{1,18}(?:\.\d{1,18}){0,20}")


def _semver_key(v: str) -> Any:
    m = _SEMVER.fullmatch(v)
    if not m:
        return None
    # A pre-release comes before its version; in it numbers come before texts and are compared as numbers.
    before = [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in m[4].split(".")] if m[4] else []
    return (int(m[1]), int(m[2]), int(m[3])), not before, before


def _pypi_key(v: str) -> Any:
    """The order of PEP 440."""
    m = _PYPI.fullmatch(v.strip())
    if not m:
        return None
    release = [int(x) for x in m[2].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    word = (m[3] or "").lower()
    before = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(word, word)
    post = int(m[5]) if m[5] else int(m[7] or 0) if m[6] else -1
    dev = int(m[9] or 0) if m[8] else None
    # A bare .dev comes before every pre-release, and one of a pre- or post-release before that.
    first = (1, before, int(m[4] or 0)) if before else (0, "", 0) if post < 0 and dev is not None else (2, "", 0)
    local = [(1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.split(r"[-_.]", (m[10] or "").lower()) if x]
    return int(m[1] or 0), release, first, post, (dev is None, dev or 0), local


def _numbers_key(v: str) -> Any:
    if not _NUMBERS.fullmatch(v):
        return None
    held = [int(x) for x in v.removeprefix("v").split(".")]
    while len(held) > 1 and held[-1] == 0:
        held.pop()
    return held


def compare(ecosystem: str, a: str, b: str) -> int | None:
    """1 when ``a`` is newer, -1 when ``b`` is, 0 for the same; None when that is not known."""
    if a == b:
        return 0
    if system := _SYSTEMS.get(ecosystem):
        return inventory.compare(system, a, b) if a and b else None
    keys = {"npm": _semver_key, "golang": _semver_key, "cargo": _semver_key, "pypi": _pypi_key}
    x, y = (keys.get(ecosystem, _numbers_key)(v) for v in (a, b))
    return None if x is None or y is None else int(x > y) - int(x < y)


def _direction(ecosystem: str, gone: set[str], came: set[str]) -> int | None:
    """Several versions of one package can be there beside each other: what left is held to what came, the oldest to the
    oldest, and one that is older than what it stands for makes it older."""
    held = [*gone, *came]
    if any(compare(ecosystem, x, held[0]) is None for x in held):
        return None

    def by_age(x: str, y: str) -> int:
        return compare(ecosystem, x, y) or 0

    order = cmp_to_key(by_age)
    pairs = list(zip(sorted(gone, key=order), sorted(came, key=order), strict=False))
    if any((compare(ecosystem, new, old) or 0) < 0 for old, new in pairs):
        return -1
    return 1


# -- the comparison ----------------------------------------------------------------------------------------------------


def _shown(name: Name) -> str:
    ecosystem, namespace, own = name
    joined = (
        f"{namespace}{':' if ecosystem == 'maven' else '/'}{own}" if namespace and ecosystem not in _SYSTEMS else own
    )
    return f"{ecosystem} {joined}"


def _some(names: Iterable[str], most: int = _SHOWN) -> str:
    held = sorted(set(names))
    return ", ".join(held[:most]) + (f" and {len(held) - most} more" if len(held) > most else "")


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _repositories(image: rep.ImageInfo) -> set[str]:
    held = {re.sub(r"(:[^:/@]*)?(@.*)?\Z", "", n) for n in (*image.names, *image.digests)}
    return {h for h in held if h and not h.startswith("sha256")}


def _answers(st: _Report, old: Sbom, new: Sbom) -> bool:
    """Whether there are two lists to compare, and what keeps them from being an answer."""
    for side, one in (("old", old), ("new", new)):
        if not one.packages:
            st.open(f"empty:{side}", f"what changed: the {side} one lists no package. A scan report lists them only "
                    "when it is asked to (trivy --list-all-pkgs)")  # fmt: skip
        for why in one.report.incomplete:
            st.open(f"incomplete:{side}@{_digest(why)}", why)
        if nameless := sum(1 for v in one.packages.values() if "" in v):
            st.open(f"no-version:{side}@{_digest(sorted(n for n, v in one.packages.items() if '' in v))}",
                    f"which version {nameless} package(s) of the {side} one have: it names none")  # fmt: skip
    if not old.packages or not new.packages:
        return False
    if old.report.format != new.report.format or old.tools != new.tools:
        said = " and ".join(
            f"{o.report.format} by {', '.join(o.tools) or 'a tool it does not name'}" for o in (old, new)
        )
        st.open(f"tools@{_digest((old.report.format, old.tools, new.report.format, new.tools))}",
                f"which differences are the tools' own: the lists are {said}, and tools name packages differently. "
                "Make both with one tool")  # fmt: skip
    a, b = _repositories(old.report.image), _repositories(new.report.image)
    if a and b and not a & b:
        st.open(f"images@{_digest((sorted(a), sorted(b)))}", f"whether both are of one image: the old one is of "
                f"{_some(a, 3)}, and the new one of {_some(b, 3)}")  # fmt: skip
    if set(old.report.image.digests) & set(new.report.image.digests):
        st.notes.append("both lists are of the same image, by its digest")
    kinds: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for n, given in enumerate((old, new)):
        for ecosystem, _, _ in given.packages:
            kinds[ecosystem][n] += 1
    for ecosystem, (was, now) in sorted(kinds.items()):
        if was and not now:
            st.open(f"gone:{ecosystem}", f"whether the {was} {ecosystem} package(s) are gone or only not listed: the "
                    "new one names none of that kind")  # fmt: skip
        elif was >= 20 and now * 2 < was:
            st.open(f"fewer:{ecosystem}@{was}>{now}", f"whether most {ecosystem} packages are gone or only not listed: "
                    f"{was} in the old one and {now} in the new one")  # fmt: skip
    return True


def _packages(st: _Report, old: Sbom, new: Sbom) -> dict[str, list[Obj]]:
    rows: dict[str, list[Obj]] = {"added": [], "removed": [], "newer": [], "older": [], "changed": []}
    back: list[str] = []
    for name in sorted({*old.packages, *new.packages}):
        before, after = old.packages.get(name, set()), new.packages.get(name, set())
        gone, came = before - after, after - before
        if not gone and not came:
            continue
        row = {"name": _shown(name), "before": ", ".join(sorted(before)), "after": ", ".join(sorted(after))}
        if not gone or not came:
            rows["added" if came else "removed"].append(row)
            continue
        got = _direction(name[0], gone, came)
        rows["changed" if got is None else "newer" if got > 0 else "older"].append(row)
        said = f"{row['name']} {', '.join(sorted(gone))} -> {', '.join(sorted(came))}"
        if got is None:
            st.open(f"order@{_digest(said)}", f"whether this is newer or older than it was: {said}")
        elif got < 0:
            back.append(said)
    if back:
        st.find(
            f"older@{_digest(back)}", "medium",
            f"{len(back)} package{'s' * (len(back) > 1)} went back to an older version",
            f"{_some(back)}. What was fixed in between is open again.",
            "Build again with today's package lists, or pin the newer version.", "",
        )  # fmt: skip
    return rows


def _contents(st: _Report, old: Sbom, new: Sbom) -> int:
    """How many packages have a digest in both, after those whose content differs under one version were found."""
    both = old.digests.keys() & new.digests.keys()
    apart: dict[tuple[Name, str], list[str]] = {}
    for key in sorted(both):
        name, version, _, kind = key
        if version and not old.digests[key] & new.digests[key]:
            one = [f"{min(held)[:12]}..." for held in (old.digests[key], new.digests[key])]
            apart.setdefault((name, version), [kind, *one])
    if apart:
        rows = [f"{_shown(n)} {v} ({kind} {x} and now {y})" for (n, v), (kind, x, y) in apart.items()]
        st.find(
            f"content@{_digest(sorted(rows))}", "high",
            f"{len(rows)} package{'s' * (len(rows) > 1)} with the same version and another content",
            f"{_some(rows)}. A published version does not change: it was built again, or replaced.",
            "Compare both files with the one its registry holds for that version.", "",
        )  # fmt: skip
    return len({(n, v) for n, v, _, _ in both})


def report(old: Sbom, new: Sbom, accepted: Iterable[str] = ()) -> Obj:
    st = _Report()
    rows: dict[str, list[Obj]] = {}
    compared = 0
    if _answers(st, old, new):
        rows = _packages(st, old, new)
        compared = _contents(st, old, new)
    limits = [*_LIMITS, f"{compared} package version(s) have a digest in both lists."]
    r = settled(st, accepted, limits)
    shown = [{k: sanitize.visible(v) for k, v in row.items()} for held in rows.values() for row in held]
    for key, held in rows.items():
        rows[key], shown = shown[: len(held)], shown[len(held) :]
    return {
        "verdict": r["verdict"],
        "before": {"file": sanitize.visible(old.where), "image": old.report.image.label, "packages": len(old.packages)},
        "after": {"file": sanitize.visible(new.where), "image": new.report.image.label, "packages": len(new.packages)},
        "packages": rows,
        **{k: v for k, v in r.items() if k != "verdict"},
        "findings": [{k: v for k, v in f.items() if k != "source"} for f in r["findings"]],
    }


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    lines = [f"kube-noob vuln sbom-diff: {r['verdict']}"]
    before, after = r["before"], r["after"]
    lines.append(f"{before['image']} -> {after['image']}: {before['packages']} -> {after['packages']} packages")
    for k, sign in (("added", "+"), ("removed", "-"), ("older", "<"), ("changed", "?"), ("newer", ">")):
        held = r["packages"].get(k, [])
        for p in held[:_SHOWN]:
            lines.append(f"  {sign} {p['name']} {' -> '.join(x for x in (p['before'], p['after']) if x)}")
        if len(held) > _SHOWN:
            lines.append(f"  {sign} and {len(held) - _SHOWN} more {k}: see --format json")
    if r["packages"] and not any(r["packages"].values()):
        lines.append("  the same packages in the same versions")
    for f in r["findings"]:
        lines += [f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}", f"  {f['detail']}"]
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
    for u in r["notDetermined"]:
        lines.append(f"not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
        if not u["accepted"]:
            lines.append(f"  looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
