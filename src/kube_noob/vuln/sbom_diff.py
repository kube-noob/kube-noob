"""``kube-noob vuln sbom-diff``: what a new release brings, from the SBOMs of the old one and the new one (G667).

Many publish an SBOM with each release, and few have both images at hand. Two lists of packages say:

- what was added and removed, and what is newer;
- what went back to an older version, so that what was fixed in between is open again;
- which package has the same version and another content, where both SBOMs hold its digest;
- where the new list is no answer: it is declared incomplete, or a kind of package is gone from it or most of it.

`build diff` says more, and takes both images. A list is what its tool wrote down: two tools name one package
differently, so lists of different tools are not held to be alike.

It reads the lists itself and not with `vuln.reports`, which leaves out what no scanner has a finding for. Here
everything that is listed counts, or is told.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import cmp_to_key
from itertools import pairwise
from typing import Any

from kube_noob import sanitize
from kube_noob.build import inventory
from kube_noob.node_runtime import _Report, settled
from kube_noob.vuln import rpmver
from kube_noob.vuln.reports import ECOSYSTEM_BY_PURL, MAX_BYTES, MAX_PACKAGES, ReportError, detect, parse_purl

Obj = dict[str, Any]
#: (kind, namespace, name)
Name = tuple[str, str, str]

_SHOWN = 15
_SYSTEMS = {"deb": "dpkg", "apk": "apk", "rpm": "rpm"}
#: Digests that are strong enough to say that two contents are one. CycloneDX writes SHA-256 and SPDX SHA256.
_HASHES = {
    "SHA256", "SHA384", "SHA512", "SHA3256", "SHA3384", "SHA3512", "BLAKE2B256", "BLAKE2B384", "BLAKE2B512", "BLAKE3",
}  # fmt: skip
#: What tools write where they do not know a version
_NO_VERSION = {"", "noassertion", "none", "unknown", "(devel)", "devel", "n/a", "null"}
#: From this many packages of one kind on, a list with less than half of them may be cut short.
_MANY = 4
_MOST_VERSIONS = 1000

_LIMITS = [
    "It says what the two lists say. What the tool that wrote them did not see is in neither.",
    "It says what changed, and not whether a version has a hole: scan the new image for that.",
    "Another content under the same version is found only for packages whose digest is in both lists, and SHA-1 and "
    "MD5 do not count. Most tools write a digest for few kinds of packages.",
    "Which version is newer is known for deb, rpm, apk, npm, PyPI, Go, Cargo and NuGet, and elsewhere for versions of "
    "numbers and dots with the same ending.",
    "Single files in a list are counted and not compared: `build diff` does that with both images.",
]


@dataclass(frozen=True)
class Item:
    name: Name
    version: str
    arch: str
    #: What else sets apart two contents of one version, such as a classifier
    more: str
    digests: tuple[tuple[str, str], ...]


@dataclass
class Sbom:
    form: str
    tools: list[str] = field(default_factory=list)
    #: The names of what the list is of, and its version
    of: set[str] = field(default_factory=set)
    itself: tuple[str, str, str] = ("", "", "")
    items: list[Item] = field(default_factory=list)
    #: Why its author does not call it whole
    incomplete: list[str] = field(default_factory=list)
    files: int = 0
    #: Packages whose own version is not the one their package URL has
    torn: list[str] = field(default_factory=list)
    systems: set[str] = field(default_factory=set)


def _text(v: object, most: int = 1000) -> str:
    return v[:most].strip() if isinstance(v, str) else ""


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _rows(v: object) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


# -- reading -----------------------------------------------------------------------------------------------------------


def _item(
    out: Sbom, name: str, group: str, version: str, purl: str, kind: str, hashes: Iterable[tuple[str, str]]
) -> None:
    p = parse_purl(purl) if purl else None
    ecosystem = ECOSYSTEM_BY_PURL.get(p.type, p.type) if p else kind
    own = p.name if p else name
    space = p.namespace if p else group
    qualifiers = p.qualifiers if p else {}
    version = "" if version.lower() in _NO_VERSION else version
    if p and p.version:
        plain = [re.sub(r"\A(?:\d{1,9}:|v)", "", v) for v in (version, p.version)]
        if version and plain[0] != plain[1]:
            out.torn.append(f"{own} {version}, and {p.version} in its package URL")
        version = version or p.version
    epoch = qualifiers.get("epoch", "")
    if ecosystem in ("rpm", "deb"):
        if epoch.isdigit() and int(epoch) and ":" not in version and version:
            version = f"{int(epoch)}:{version}"
        version = rpmver.normalise(version)
    if ecosystem in _SYSTEMS:  # the namespace is the distribution, which is asked of the whole list
        out.systems.add(space.lower())
        space = ""
    if ecosystem == "pypi":  # PEP 503: capitals and - _ . are one
        own = re.sub(r"[-_.]+", "-", own).lower()
    more = "&".join(f"{k}={v}" for k, v in sorted(qualifiers.items()) if k in ("classifier", "type", "os", "platform"))
    if len(out.items) >= MAX_PACKAGES:
        raise ReportError(f"more than {MAX_PACKAGES} packages in one list")
    strong = tuple(sorted(set(_strong(hashes))))
    out.items.append(Item((ecosystem, space, own), version, qualifiers.get("arch", ""), more, strong))


def _strong(hashes: Iterable[tuple[str, str]]) -> Iterator[tuple[str, str]]:
    for algorithm, digest in hashes:
        kind = re.sub(r"[^A-Z0-9]", "", algorithm.upper())
        plain = digest.rpartition(":")[2].lower()
        if kind in _HASHES and re.fullmatch(r"[0-9a-f]{32,128}", plain):
            yield kind, plain


def _tool(name: str) -> str:
    """A tool's name without its version: `syft-1.9.0` is syft."""
    name = name[:200].strip().lower()
    head, _, tail = name.rpartition("-")
    return head if head and tail.removeprefix("v")[:1].isdigit() else name


def _of(name: str) -> str:
    """What a list is of, without tag, digest and version: registry/shop:1.2, shop-1.2 and @acme/shop@1.2."""
    scope, name = ("@", name[1:]) if name.startswith("@") else ("", name)
    name = name.partition("@")[0]
    head, slash, last = name.rpartition("/")
    last = last.partition(":")[0]
    stem, _, tail = last.rpartition("-")
    if stem and re.fullmatch(r"v?\d+(\.\d+)+\w{0,20}", tail):
        last = stem
    return f"{scope}{head}{slash}{last}"


def _cdx(doc: Obj, out: Sbom) -> None:
    meta = _dict(doc.get("metadata"))
    tools = meta.get("tools")
    rows = [*_rows(_dict(tools).get("components")), *_rows(_dict(tools).get("services")), *_rows(tools)]
    out.tools = sorted({t for r in rows if (t := _tool(_text(r.get("name"))))})
    itself = _dict(meta.get("component"))
    own = parse_purl(_text(itself.get("purl")))
    out.itself = (own.type if own else "", _text(itself.get("name")), _text(itself.get("version")))
    if own and own.type != "oci":
        out.of = {f"{own.namespace}/{own.name}" if own.namespace else own.name}
    elif name := _of(_text(itself.get("name"))):
        out.of = {name}
    waiting = [*_rows(doc.get("components")), *_rows(itself.get("components"))]
    while waiting:
        c = waiting.pop()
        waiting += _rows(c.get("components"))
        kind, purl = _text(c.get("type")).lower(), _text(c.get("purl"), 2000)
        name, version = _text(c.get("name")), _text(c.get("version"), 300)
        if not name and not purl:
            continue
        if kind == "file" and not purl:
            out.files += 1
            continue
        if kind == "application" and not purl and not version:
            continue  # what other packages were found in, such as a lock file
        hashes = [(h, r) for r in (c, *_rows(c.get("externalReferences"))) for h in _rows(r.get("hashes"))]
        held = [(_text(h.get("alg")), _text(h.get("content"))) for h, _ in hashes]
        _item(out, name, _text(c.get("group")), version, purl, _kind(kind), held)
    if "compositions" in doc:
        told = [_text(x.get("aggregate")) or "nothing" for x in _rows(doc["compositions"])]
        if not isinstance(doc["compositions"], list):
            told = ["something that is no list"]
        out.incomplete = sorted({t for t in told if t != "complete"})


def _kind(kind: str) -> str:
    return "package" if kind in ("library", "application", "framework", "") else kind[:40]


def _spdx(doc: Obj, out: Sbom) -> None:
    creators = _dict(doc.get("creationInfo")).get("creators")
    said = [c for c in creators if isinstance(c, str)] if isinstance(creators, list) else []
    out.tools = sorted({t for c in said if c.startswith("Tool:") and (t := _tool(c.removeprefix("Tool:")))})
    relations = _rows(doc.get("relationships"))
    top = doc.get("documentDescribes")
    ids = {x for x in top if isinstance(x, str)} if isinstance(top, list) else set()
    for r in relations:
        kind, target = _text(r.get("relationshipType")).upper(), _text(r.get("relatedSpdxElement"))
        if kind == "DESCRIBES":
            ids.add(target)
        elif target == "NOASSERTION" and kind in ("CONTAINS", "DEPENDS_ON"):
            out.incomplete = [f"{kind} NOASSERTION"]
    for p in _rows(doc.get("packages")):
        refs = [r for r in _rows(p.get("externalRefs")) if r.get("referenceType") == "purl"]
        purl = _text(refs[0].get("referenceLocator"), 2000) if refs else ""
        name, version = _text(p.get("name")), _text(p.get("versionInfo"), 300)
        purpose = _text(p.get("primaryPackagePurpose")).upper()
        if purpose == "CONTAINER" or (p.get("SPDXID") in ids and len(ids) == 1):
            made = parse_purl(purl)
            out.itself = (made.type if made else "", name, version)
            continue
        if not name and not purl:
            continue
        kind = {"OPERATING-SYSTEM": "operating-system", "FILE": "file"}.get(purpose, "package")
        if purpose == "APPLICATION" and not purl and version.lower() in _NO_VERSION:
            continue
        if kind == "file" and not purl:
            out.files += 1
            continue
        held = [(_text(h.get("algorithm")), _text(h.get("checksumValue"))) for h in _rows(p.get("checksums"))]
        _item(out, name, "", version, purl, kind, held)
    out.files += len(_rows(doc.get("files")))
    if name := _of(_text(doc.get("name")) or out.itself[1]):
        out.of = {name}


def read(where: str, text: str) -> Sbom:
    if len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise ReportError(f"{where}: larger than {MAX_BYTES} bytes")
    try:
        doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError) as exc:
        raise ReportError(f"{where}: no JSON that can be read") from exc
    if not isinstance(doc, dict):
        raise ReportError(f"{where}: not a JSON object")
    form = detect(doc)
    if form not in ("cyclonedx", "spdx"):
        raise ReportError(f"{where}: this is a scan report ({form}). Give an SBOM in CycloneDX or SPDX 2 JSON, which "
                          "the same scanner can write")  # fmt: skip
    out = Sbom(form)
    try:
        (_cdx if form == "cyclonedx" else _spdx)(doc, out)
    except ReportError as exc:
        raise ReportError(f"{where}: {exc}") from None
    return out


# -- which version is newer --------------------------------------------------------------------------------------------

_SEMVER = re.compile(
    r"v?(\d{1,18})\.(\d{1,18})\.(\d{1,18})(?:\.(\d{1,18}))?(?:-([0-9A-Za-z.-]{1,200}))?(?:\+([0-9A-Za-z.-]{1,200}))?"
)
_GO = re.compile(r"(?:go|v)?(\d{1,9})\.(\d{1,9})(?:\.(\d{1,9}))?(?:(beta|rc)(\d{1,9}))?")
_PYPI = re.compile(
    r"v?(?:(\d{1,9})!)?(\d{1,18}(?:\.\d{1,18}){0,20})(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d{0,18}))?"
    r"(?:-(\d{1,18})|[-_.]?(post|rev|r)[-_.]?(\d{0,18}))?(?:[-_.]?(dev)[-_.]?(\d{0,18}))?"
    r"(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
    re.IGNORECASE,
)
_NUMBERS = re.compile(r"v?(\d{1,18}(?:\.\d{1,18}){0,20})([-.+]?[A-Za-z][\w.+-]{0,100})?")


def _semver_key(v: str) -> Any:
    m = _SEMVER.fullmatch(v)
    if not m:
        return None
    # A pre-release comes before its version; in it numbers come before texts and are compared as numbers.
    before = [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in m[5].split(".")] if m[5] else []
    return (int(m[1]), int(m[2]), int(m[3]), int(m[4] or 0)), not before, before


def _go_key(v: str) -> Any:
    """A module's version, or the toolchain's own: go1.22rc1, go1.22, go1.22.1."""
    if (key := _semver_key(v)) is not None:
        return key
    m = _GO.fullmatch(v)
    if not m:
        return None
    return (int(m[1]), int(m[2]), int(m[3] or 0), 0), not m[4], [(1, 0, m[4]), (0, int(m[5]), "")] if m[4] else []


def _pypi_key(v: str) -> Any:
    """The order of PEP 440."""
    m = _PYPI.fullmatch(v.strip())
    if not m:
        return None
    word = (m[3] or "").lower()
    before = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(word, word)
    post = int(m[5]) if m[5] else int(m[7] or 0) if m[6] else -1
    dev = int(m[9] or 0) if m[8] else None
    # A bare .dev comes before every pre-release, and one of a pre- or post-release before that.
    first = (1, before, int(m[4] or 0)) if before else (0, "", 0) if post < 0 and dev is not None else (2, "", 0)
    local = [(1, int(x), "") if x.isdigit() else (0, 0, x) for x in re.split(r"[-_.]", (m[10] or "").lower()) if x]
    return int(m[1] or 0), _release(m[2]), first, post, (dev is None, dev or 0), local


def _release(numbers: str) -> list[int]:
    held = [int(x) for x in numbers.split(".")]
    while len(held) > 1 and held[-1] == 0:
        held.pop()
    return held


_KEYS = {
    "npm": _semver_key, "cargo": _semver_key, "nuget": _semver_key, "golang": _go_key, "pypi": _pypi_key,
}  # fmt: skip


def compare(ecosystem: str, a: str, b: str) -> int | None:
    """1 when ``a`` is newer, -1 when ``b`` is, 0 for the same in another spelling; None when that is not known."""
    if a == b:
        return 0
    if not a or not b:
        return None
    if system := _SYSTEMS.get(ecosystem):
        return inventory.compare(system, a, b)
    if key := _KEYS.get(ecosystem):
        x, y = key(a), key(b)
        if x is None or y is None:
            return None
        if x == y:  # SemVer gives what follows a + no order
            return 0 if ecosystem == "pypi" or a.partition("+")[2] == b.partition("+")[2] else None
        return int(x > y) - int(x < y)
    m, n = _NUMBERS.fullmatch(a), _NUMBERS.fullmatch(b)
    if not m or not n or (m[2] or "").casefold() != (n[2] or "").casefold():
        return None
    x, y = _release(m[1]), _release(n[1])
    return int(x > y) - int(x < y)


def _direction(ecosystem: str, before: set[str], after: set[str]) -> str:
    """What became of a package that can be there in several versions beside each other: newer, older, same (another
    spelling), or unknown."""
    held = sorted(before | after)
    if len(held) > _MOST_VERSIONS or any(compare(ecosystem, x, held[0]) is None for x in held):
        return "unknown"

    def by_age(x: str, y: str) -> int:
        return compare(ecosystem, x, y) or 0

    if any(compare(ecosystem, x, y) is None for x, y in pairwise(held)):
        return "unknown"
    order = cmp_to_key(by_age)
    gone, came = (sorted(x, key=order, reverse=True) for x in (before - after, after - before))
    ways = [by_age(new, old) for old, new in zip(gone, came, strict=False)]
    if any(w < 0 for w in ways):
        # With as many gone as came each stands for another. Otherwise one may have been dropped and another added.
        return "older" if len(gone) == len(came) else "unknown"
    if by_age(max(after, key=order), max(before, key=order)) < 0:
        return "unknown"  # the newest copy is gone: dropped, or taken back to one that was there
    return "same" if ways and not any(ways) else "newer"


# -- the comparison ----------------------------------------------------------------------------------------------------


def _shown(name: Name, arch: str = "") -> str:
    ecosystem, namespace, own = name
    joined = f"{namespace}{':' if ecosystem == 'maven' else '/'}{own}" if namespace else own
    return f"{ecosystem} {joined}{f':{arch}' if arch else ''}"


def _some(names: Iterable[str], most: int = _SHOWN) -> str:
    held = sorted(set(names))
    return ", ".join(held[:most]) + (f" and {len(held) - most} more" if len(held) > most else "")


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:16]


Versions = dict[Name, dict[str, set[str]]]


def _versions(one: Sbom) -> Versions:
    """name -> processor -> versions"""
    out: Versions = defaultdict(lambda: defaultdict(set))
    for i in one.items:
        out[i.name][i.arch].add(i.version)
    return out


def _answers(st: _Report, old: Sbom, new: Sbom) -> None:
    """What keeps the two lists from being an answer."""
    for side, one in (("old", old), ("new", new)):
        if one.incomplete:
            st.open(f"incomplete:{side}@{_digest(one.incomplete)}", f"what else the {side} one holds: its author does "
                    f"not call the list whole ({_some(one.incomplete, 5)})")  # fmt: skip
        if bare := sorted({_shown(i.name) for i in one.items if not i.version}):
            st.open(f"no-version:{side}@{_digest(bare)}",
                    f"which version {len(bare)} package(s) of the {side} one have: {_some(bare, 5)}")  # fmt: skip
        if one.torn:
            st.open(f"two-versions:{side}@{_digest(sorted(one.torn))}", f"which version counts in the {side} one: "
                    f"{_some(one.torn, 5)}")  # fmt: skip
    if old.form != new.form or old.tools != new.tools or not old.tools:
        said = " and ".join(f"{o.form} by {', '.join(o.tools) or 'a tool it does not name'}" for o in (old, new))
        st.open(f"tools@{_digest((old.form, old.tools, new.form, new.tools))}", "which differences are the tools' own: "
                f"the lists are {said}, and tools name packages differently. Make both with one tool")  # fmt: skip
    if old.of and new.of and not old.of & new.of:
        st.open(f"images@{_digest((sorted(old.of), sorted(new.of)))}", "whether both are of one thing: the old one is "
                f"of {_some(old.of, 3)}, and the new one of {_some(new.of, 3)}")  # fmt: skip
    if old.systems and new.systems and old.systems != new.systems:
        names = [_some(x or "none named" for x in s) for s in (old.systems, new.systems)]
        st.open(f"system@{_digest(names)}", "whether versions can be held to each other: the old one has packages of "
                f"{names[0]}, and the new one of {names[1]}")  # fmt: skip
    kind, name, was = old.itself
    now = new.itself[2]
    ecosystem = ECOSYSTEM_BY_PURL.get(kind, "")
    if was and now and new.itself[1] == name and compare(ecosystem, now, was) == -1:
        st.open(f"itself@{_digest((name, was, now))}", f"whether the two are given in the right order, the old one "
                f"first: {name} is {was} in the first and {now} in the second")  # fmt: skip


def _missing(st: _Report, old: Versions, new: Versions) -> None:
    was: dict[str, set[Name]] = defaultdict(set)
    for name in old:
        was[name[0]].add(name)
    now = Counter(name[0] for name in new)
    for kind, names in sorted(was.items()):
        lost = sorted(names - new.keys())
        if not now[kind]:
            st.open(f"gone:{kind}@{_digest(lost)}", f"whether the {len(names)} {kind} package(s) are gone or only not "
                    "listed: the new one names none of that kind")  # fmt: skip
        elif len(names) >= _MANY and now[kind] * 2 < len(names):
            st.open(f"fewer:{kind}@{_digest(lost)}", f"whether most {kind} packages are gone or only not listed: "
                    f"{len(names)} in the old one and {now[kind]} in the new one")  # fmt: skip


def _pairs(a: dict[str, set[str]], b: dict[str, set[str]]) -> Iterator[tuple[str, set[str], set[str]]]:
    """(processor, versions before, versions after). A package that was for one processor and is now for another, or for
    all, is one package."""
    left, right = sorted(a.keys() - b.keys()), sorted(b.keys() - a.keys())
    if len(left) == len(right) == 1:
        yield right[0], a[left[0]], b[right[0]]
        left = right = []
    for arch in sorted((a.keys() & b.keys()) | set(left) | set(right)):
        yield arch, a.get(arch, set()), b.get(arch, set())


def _packages(st: _Report, old: Versions, new: Versions) -> dict[str, list[Obj]]:
    rows: dict[str, list[Obj]] = {"added": [], "removed": [], "newer": [], "older": [], "changed": []}
    back: list[str] = []
    loose: dict[str, tuple[list[Name], list[Name]]] = defaultdict(lambda: ([], []))
    for name in sorted({*old, *new}):
        a, b = old.get(name, {}), new.get(name, {})
        if not a or not b:
            loose[name[2].casefold()][bool(b)].append(name)
        several = len({*a, *b}) > 1
        for arch, before, after in _pairs(a, b):
            if before == after:
                continue
            shown = _shown(name, arch if several else "")
            row = {"name": shown, "before": ", ".join(sorted(before)), "after": ", ".join(sorted(after))}
            said = f"{shown} {row['before'] or 'without a version'} -> {row['after'] or 'without a version'}"
            if not before or not after:
                rows["added" if after else "removed"].append(row)
                continue
            got = _direction(name[0], before, after)
            if got == "same":
                rows["changed"].append(row)
            elif got == "unknown":
                rows["changed"].append(row)
                st.open(f"order@{_digest(said)}", f"whether this went back to an older version: {said}")
            else:
                rows["added" if after > before else "removed" if after < before else got].append(row)
                if got == "older":
                    back.append(said)
    for left, came in loose.values():
        for x, y in ((x, y) for x in left[:5] for y in came[:5]):
            before, after = (set().union(*held[n].values()) for held, n in ((old, x), (new, y)))
            if any(compare(y[0] if x[0] == "package" else x[0], v, w) != 1 for v in after for w in before):
                said = f"{_shown(x)} {', '.join(sorted(before))} -> {_shown(y)} {', '.join(sorted(after))}"
                st.open(f"moved@{_digest(said)}", f"whether this is one package under another name, and older: {said}")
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

    def by_key(one: Sbom) -> dict[tuple[Name, str, str, str, str], set[str]]:
        out: dict[tuple[Name, str, str, str, str], set[str]] = defaultdict(set)
        for i in one.items:
            for kind, digest in i.digests:
                if i.version:
                    out[i.name, i.version, i.arch, i.more, kind].add(digest)
        return out

    a, b = by_key(old), by_key(new)
    apart: list[str] = []
    beside: list[str] = []
    moving: list[str] = []
    full: list[tuple[Any, list[str], list[str]]] = []
    for key in sorted(a.keys() & b.keys()):
        name, version, arch, _, kind = key
        if b[key] <= a[key]:
            continue
        said = f"{_shown(name, arch)} {version} ({kind} {min(a[key])[:12]}... and now {min(b[key] - a[key])[:12]}...)"
        if re.search(r"(?i)snapshot|\blatest\b|\bnightly\b", version):
            moving.append(said)
            continue
        full.append((key, sorted(a[key]), sorted(b[key])))
        (beside if a[key] & b[key] else apart).append(said)
    if apart:
        st.find(
            f"content@{_digest([f for f in full if not set(f[1]) & set(f[2])])}", "high",
            f"{len(apart)} package{'s' * (len(apart) > 1)} with the same version and another content",
            f"{_some(apart)}. A published version does not change: it was built again, or replaced.",
            "Compare both files with the one its registry holds for that version.", "",
        )  # fmt: skip
    if beside:
        st.open(f"content-more@{_digest([f for f in full if set(f[1]) & set(f[2])])}", "where another content under "
                f"same version comes from, beside the one that was there: {_some(beside, 5)}")  # fmt: skip
    if moving:
        st.notes.append(f"another content under a version that is meant to move: {_some(moving, 5)}")
    return len({key[:3] for key in a.keys() & b.keys()})


def report(old: Sbom, new: Sbom, accepted: Iterable[str] = (), files: tuple[str, str] = ("old", "new")) -> Obj:
    st = _Report()
    rows: dict[str, list[Obj]] = {}
    compared = 0
    empty = [side for side, one in (("old", old), ("new", new)) if not one.items]
    if empty:
        st.notes.append(f"nothing was compared: the {' and the '.join(empty)} one lists no package")
    else:
        _answers(st, old, new)
        a, b = _versions(old), _versions(new)
        _missing(st, a, b)
        rows = _packages(st, a, b)
        compared = _contents(st, old, new)
    if old.files or new.files:
        st.notes.append(f"single files are listed too, {old.files} and {new.files}: they were not compared")
    r = settled(st, accepted, [*_LIMITS, f"{compared} package version(s) have a strong digest in both lists."])

    def side(name: str, one: Sbom) -> Obj:
        shown = _some(one.of, 3) or one.itself[1] or name
        told = {"file": name, "of": shown, "version": one.itself[2]}
        return {**{k: sanitize.visible(v) for k, v in told.items()}, "packages": len({i.name for i in one.items})}

    return {
        # Without two lists there is nothing that could be accepted.
        "verdict": "not-determined" if empty else r["verdict"],
        "before": side(files[0], old),
        "after": side(files[1], new),
        "packages": {k: [{x: sanitize.visible(y) for x, y in row.items()} for row in held] for k, held in rows.items()},
        **{k: v for k, v in r.items() if k != "verdict"},
        "findings": [{k: v for k, v in f.items() if k != "source"} for f in r["findings"]],
    }


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    lines = [f"kube-noob vuln sbom-diff: {r['verdict']}"]
    before, after = r["before"], r["after"]
    named = [f"{x['of']} {x['version']}".strip()[:200] for x in (before, after)]
    lines.append(f"{named[0]} -> {named[1]}: {before['packages']} -> {after['packages']} packages")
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
