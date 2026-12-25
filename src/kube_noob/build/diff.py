"""``kube-noob build diff``: what a new version of an image brings that the old one did not have (G657).

A rebuild changes more than the line somebody edited: the base image has moved, a package manager took other versions, a
script downloaded something else. This reads both images from their layouts and says:

- which packages were added, removed, made newer or taken back to an older version;
- which files differ although their package has the same version in both: somebody changed them after it was installed;
- which programs on PATH, or links to programs, are new and belong to no package;
- what `build contents` finds in the new one and did not in the old one;
- whether it now runs as root, or names a new port;
- with ``--base``, whether each of these came with the base image or was added above it.

A newer package is what a rebuild is for, so it is listed and no finding.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from functools import cmp_to_key
from pathlib import Path
from typing import Any

from kube_noob.build import baked, contents, inventory, oci

Obj = dict[str, Any]

_ORDER = ("critical", "high", "medium", "low")
_SHOWN = 15

_LIMITS = [
    "It says what differs, and not whether a version has a hole: scan the new image for that.",
    "A platform that is in neither layout is named and does not count: docker save leaves out those it did not pull.",
    "Python, Node, Java and other packages that no system package manager installed are files here, and no packages.",
    "A file of a package counts as changed where it is a program or a library, and not a setting under /etc.",
    "Whether the new one is what its source says is not known from the image: a signature or a rebuild shows that.",
]


@dataclass
class _Side:
    fs: oci.ImageFiles
    packages: inventory.Inventory | None
    report: contents._Report
    facts: Obj


@dataclass
class _Out:
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    packages: Obj = field(default_factory=dict)
    facts: Obj = field(default_factory=dict)

    def find(self, key: str, severity: str, title: str, detail: str, fix: str, origin: str = "") -> None:
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix, "from": origin}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": key, "what": what})


def _some(names: Iterable[str], most: int = _SHOWN) -> str:
    held = sorted(set(names))
    return ", ".join(held[:most]) + (f" and {len(held) - most} more" if len(held) > most else "")


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _read(layout: Path, platform: str | None, out: list[str]) -> list[oci.ImageFiles]:
    return list(oci.each(layout, contents._wanted, platform, out, out, baked.VARIABLES, baked.followed, hashed=True))


def _side(fs: oci.ImageFiles, today: date) -> _Side:
    report = contents._Report()
    facts = contents._examine(fs, report, today)
    return _Side(fs, inventory.read(fs) if not fs.not_read else None, report, facts)


# -- where a change came from ------------------------------------------------------------------------------------------


class _Origin:
    """Which part of the new image a path or a package is from, when its base is given."""

    def __init__(self, new: _Side, base: _Side | None) -> None:
        self.new, self.base = new, base
        have = base.fs.diff_ids if base and not base.fs.not_read else ()
        self.layers = len(have) if have and new.fs.diff_ids[: len(have)] == have else 0

    def path(self, p: str) -> str:
        if not self.layers:
            return ""
        return "base" if self.new.fs.layer_of.get(p, self.layers + 1) <= self.layers else "app"

    def paths(self, held: Iterable[str]) -> str:
        found = {self.path(p) for p in held}
        return found.pop() if len(found) == 1 else "both" if found - {""} else ""

    def package(self, held: Iterable[inventory.Package]) -> str:
        if not self.layers or self.base is None or self.base.packages is None:
            return ""
        theirs = set(self.base.packages.packages)
        found = {"base" if p in theirs else "app" for p in held}
        return found.pop() if len(found) == 1 else "both"


# -- packages ----------------------------------------------------------------------------------------------------------


def _packages(out: _Out, old: _Side, new: _Side, origin: _Origin) -> None:
    was, now = old.packages, new.packages
    if was is None or now is None or was.kind != now.kind:
        kinds = [x.kind if x else "none" for x in (was, now)]
        said = " and ".join(f"the {k} image has {v if v == 'none' else f'those of {v}'}"
                            for k, v in zip(("old", "new"), kinds, strict=True))  # fmt: skip
        out.open(
            f"packages@{'-to-'.join(kinds)}", f"which packages changed: of the package records this can read {said}"
        )
        return
    a, b = was.named(), now.named()
    arches = Counter(name for name, _ in {*a, *b})
    rows: dict[str, list[Obj]] = {"added": [], "removed": [], "newer": [], "older": [], "changed": []}
    back: list[tuple[str, str, str]] = []
    into: list[inventory.Package] = []
    lost: dict[str, tuple[str, list[inventory.Package]]] = {}
    gained: dict[str, tuple[str, list[inventory.Package]]] = {}

    def row(name: str, before: list[inventory.Package], after: list[inventory.Package]) -> None:
        versions = [", ".join(p.version for p in x) for x in (before, after)]
        held: Obj = {"name": name, "before": versions[0], "after": versions[1]}
        if after and (at := origin.package(after)):
            held["from"] = at
        gone, came = Counter(p.version for p in before), Counter(p.version for p in after)
        if not gone - came or not came - gone:  # beside others of the same package, or alone
            rows["added" if came - gone else "removed"].append(held)
            return
        got = _direction(now.kind, [*(gone - came).elements()], [*(came - gone).elements()])
        rows["changed" if got is None else "newer" if got > 0 else "older"].append(held)
        if got is None:
            out.open(f"order@{name}:{versions[0]}>{versions[1]}", f"whether {name} is newer or older than it was: "
                     f"{versions[0]} and now {versions[1]}")  # fmt: skip
        elif got < 0:
            back.append((name, *versions))  # type: ignore[arg-type]
            into.extend(after)

    for key in sorted({*a, *b}):
        before, after = a.get(key, []), b.get(key, [])
        name = f"{key[0]}:{key[1]}" if arches[key[0]] > 1 else key[0]
        if not before or not after:  # the same package for another processor, or for all, may be the other half
            (gained if after else lost)[key[0]] = (name, after or before)
            if arches[key[0]] != 2:
                row(name, before, after)
        elif sorted(p.version for p in before) != sorted(p.version for p in after):
            row(name, before, after)
    for name in sorted({*lost, *gained}):
        if arches[name] == 2:
            both = name in lost and name in gained
            if both:
                before, after = lost[name][1], gained[name][1]
                if {p.version for p in before} != {p.version for p in after}:
                    row(name, before, after)
                continue
            shown, held = (lost if name in lost else gained)[name]
            row(shown, held if name in lost else [], held if name in gained else [])
    for held_ in rows.values():
        held_.sort(key=lambda r: str(r["name"]))
    out.packages = {"kind": now.kind, "count": {"before": len(was.packages), "after": len(now.packages)}, **rows}
    if back:
        shown = _some(f"{n} {x} -> {y}" for n, x, y in back)
        out.find(
            f"older@{_digest(sorted(back))}", "medium",
            f"{len(back)} package{'s' * (len(back) > 1)} went back to an older version", f"{shown}. What was fixed in "
            "between is open again.", "Build again with the package lists of today, or on a newer base image.",
            origin.package(into),
        )  # fmt: skip


def _direction(kind: str, gone: list[str], came: list[str]) -> int | None:
    """Several versions of one package can be installed beside each other. What left is held to what came, the oldest to
    the oldest, and one that is older than what it stands for makes it older."""
    if any(inventory.compare(kind, x, y) is None for x in (*gone, *came) for y in (gone[0], came[0])):
        return None

    def by_age(x: str, y: str) -> int:
        return inventory.compare(kind, x, y) or 0

    order = cmp_to_key(by_age)
    pairs = zip(sorted(gone, key=order), sorted(came, key=order), strict=False)
    return -1 if any((inventory.compare(kind, y, x) or 0) < 0 for x, y in pairs) else 1


def _library(path: str) -> bool:
    name = path.rpartition("/")[2]
    return name.endswith(".so") or ".so." in name


def _held(fs: oci.ImageFiles, path: str) -> str | None:
    """What is at a path: the hash of a file, or where a link points. None when nothing is there."""
    if path in fs.links:
        return f"-> {fs.links[path]}"
    if path not in fs.files:
        return None
    return fs.hashes[path].hex() if path in fs.hashes else "?"


def _runs(fs: oci.ImageFiles, path: str) -> bool:
    """Whether a path is a program, or a link to one."""
    if path in fs.files:
        return fs.files[path]
    at = fs.resolve(path) if path in fs.links else None
    return at is not None and fs.files.get(at, False)


class _Places:
    """Where a file is that the records name: its folder may be a link."""

    def __init__(self, fs: oci.ImageFiles) -> None:
        self.fs, self.folders = fs, dict[str, str | None]()

    def of(self, path: str) -> str:
        folder, _, name = path.rpartition("/")
        if folder not in self.folders:
            self.folders[folder] = self.fs.resolve(folder)
        at = self.folders[folder]
        return path if at is None else f"{at}/{name}".lstrip("/")


def _changed_files(out: _Out, old: _Side, new: _Side, origin: _Origin) -> None:
    """Files that their package did not change. The version is the same, so the content has to be."""
    was, now = old.packages, new.packages
    if was is None or now is None or was.kind != now.kind:
        return
    for side, held_ in (("old", was), ("new", now)):
        if held_.packages and (held_.owner is None or held_.silent):
            names = _some(held_.silent, 5) if held_.owner is not None else "any package"
            out.open(f"files:{side}@{'all' if held_.owner is None else contents._named(held_.silent)}",
                     f"which files belong to {names}: the records of the {side} image do not list them, so a program "
                     "of it that was written over is not seen")  # fmt: skip
    if was.owner is None or now.owner is None:
        return
    held, gone, unread = [], 0, []
    a_place, b_place = _Places(old.fs), _Places(new.fs)
    for named, owners in now.recorded.items():
        if was.recorded.get(named) != owners or named.startswith("etc/"):
            continue
        before, path = a_place.of(named), b_place.of(named)
        x, y = _held(old.fs, before), _held(new.fs, path)
        if x == y and x != "?":
            continue
        if not (_library(named) or _runs(old.fs, before) or _runs(new.fs, path)):
            continue
        if x is None:
            continue
        if y is None:
            gone += 1
        elif "?" in (x, y):
            unread.append(path)
        else:
            held.append((path, min(owners, key=lambda p: (p.name, p.arch)), y))
    if gone:
        out.notes.append(f"{gone} programs or libraries of packages are no longer there, and the packages still are")
    if unread:
        out.open(f"content@{_digest(sorted(unread))}", f"whether these are the same: {_some(f'/{p}' for p in unread)}")
    if held:
        out.find(
            f"changed@{_digest(sorted((p, y) for p, _, y in held))}", "high",
            f"{len(held)} file{'s' * (len(held) > 1)} of a package differ, and the package is the same version",
            f"{_some(f'/{p} ({k.name} {k.version})' for p, k, _ in held)}. The package manager did not do that: "
            "something in the build wrote over it, or the package was built again under its old version.",
            "Find the step that writes it. If nothing should, do not run this image.",
            origin.paths(p for p, _, _ in held),
        )  # fmt: skip


# -- programs and settings ---------------------------------------------------------------------------------------------


def _on_path(fs: oci.ImageFiles) -> dict[str, tuple[str, str]]:
    """Each program on PATH, or link to one, with where it ends and what is there."""
    folders = set(contents._folders(fs))
    out = {}
    for path in (*fs.files, *fs.links):
        if path.rpartition("/")[0] in folders and _runs(fs, path):
            at = fs.resolve(path) or path
            out[path] = (at, _held(fs, at) or "?")
    return out


def _programs(out: _Out, old: _Side, new: _Side, origin: _Origin) -> None:
    owned = new.packages.owner if new.packages else None
    was, now = _on_path(old.fs), _on_path(new.fs)
    mine = {p: held for p, held in now.items() if owned is None or (p not in owned and held[0] not in owned)}
    fresh = sorted(p for p in mine if p not in was)
    moved = sorted(p for p in mine if p in was and was[p][1] != mine[p][1])
    shown = _some(f"/{p}" + (f" (a link to /{mine[p][0]})" if mine[p][0] != p else "") for p in fresh)
    if fresh and owned is None:
        out.open(f"program@{_digest([(p, mine[p]) for p in fresh])}",
                 f"whether a package owns these new programs on PATH: {shown}. The records do not say")  # fmt: skip
    elif fresh:
        out.find(
            f"program@{_digest([(p, mine[p]) for p in fresh])}", "medium",
            f"{len(fresh)} new program{'s' * (len(fresh) > 1)} on PATH that no package owns",
            f"{shown}. No scanner looks them up by a package, and nobody updates them.",
            "Say in the Containerfile where each is from and check its digest, or install it as a package.",
            origin.paths(fresh),
        )  # fmt: skip
    if moved:
        whose = "that no package owns" if owned is not None else "whose package is not known,"
        out.notes.append(f"programs on PATH {whose} and that changed: {_some(f'/{p}' for p in moved)}")
    folders = set(contents._folders(new.fs))
    other = sum(
        1 for p, runs in new.fs.files.items()
        if runs and p not in old.fs.files and p.rpartition("/")[0] not in folders and (owned is None or p not in owned)
    )  # fmt: skip
    if other:
        out.notes.append(f"{other} new files with the right to run lie outside PATH, and no package is known for them")
    before, after = contents._tools(old.fs), contents._tools(new.fs)
    kinds = [t for t in after if t.partition(" (")[0] not in {x.partition(" (")[0] for x in before}]
    if kinds:
        out.find(
            f"tools@{_digest(kinds)}", "low", f"it now has {'; '.join(kinds)}",
            "The old one had none, and whoever gets in can use it.", "Leave it in an earlier stage of the build.",
        )  # fmt: skip


def _root(fs: oci.ImageFiles) -> bool:
    user = fs.user.partition(":")[0]
    if re.fullmatch(r"[+-]?\d{1,18}", user, re.ASCII):  # a runtime reads 00 and +0 as numbers
        return int(user) == 0
    return not user or (contents._uid(fs) or "0" * (user == "root")) == "0"


def _settings(out: _Out, old: _Side, new: _Side) -> None:
    a, b = old.fs, new.fs
    if _root(b) and not _root(a):
        out.find(
            "user:root", "medium", "it now runs as root",
            f"The old one ran as {a.user}. A pod that sets no user, and one with runAsNonRoot, change: the first "
            "runs as root, and the second does not start.",
            "Set USER again at the end of the Containerfile.",
        )  # fmt: skip
    elif a.user != b.user:
        out.notes.append(f"its user is {b.user or 'root'} and was {a.user or 'root'}: whose are the files there?")
    if ports := sorted(set(b.ports) - set(a.ports)):
        out.find(
            f"port@{'+'.join(ports)}", "low", f"it names new ports: {_some(ports)}",
            "Something in it may listen there now, and a policy for the old one does not know it.",
            "Look at what listens there, and at the NetworkPolicy of its pods.",
        )  # fmt: skip
    if (a.entrypoint, a.cmd) != (b.entrypoint, b.cmd):
        was, now = ((*x.entrypoint, *x.cmd, "")[0][:200] or "nothing" for x in (a, b))
        more = "" if was != now else ", with other arguments"  # which may hold a password
        out.notes.append(f"its start command is another one: it starts {now}{more}, and the old one {was}")
    if names := sorted(b.env - a.env):
        out.notes.append(f"new variables: {_some(names)}")
    if new.facts.get("system") != old.facts.get("system"):
        out.notes.append(f"its system is {new.facts.get('system') or 'not named'}, and was "
                         f"{old.facts.get('system') or 'not named'}")  # fmt: skip


def _contents(out: _Out, old: _Side, new: _Side, origin: _Origin) -> None:
    """What `build contents` says of the new one and did not of the old one."""

    def same(key: str) -> str:
        """The version of the system is a part of some keys, and is told on its own."""
        head, colon, rest = key.partition(":")
        return (
            head
            if colon and head in ("no-records", "records", "support", "support-end", "support-ended")
            else f"{head}{colon}{rest}"
        )

    was = {same(f["key"]) for f in old.report.findings}
    for f in new.report.findings:
        if same(f["key"]) in was:
            continue
        path = str(f["key"]).partition(":/")[2]
        out.find(f["key"], f["severity"], f["title"], f["detail"], f["fix"], origin.paths([path]) if path else "")
    gone = len(was - {same(f["key"]) for f in new.report.findings})
    if gone:
        out.notes.append(f"{gone} finding{'s' * (gone > 1)} of `build contents` in the old one are no longer there")
    held = {same(u["key"]) for u in old.report.unsettled}
    for u in new.report.unsettled:
        if same(u["key"]) not in held and not u["key"].startswith("not-read"):  # which is told of both
            out.open(u["key"], u["what"])


# -- the report --------------------------------------------------------------------------------------------------------


_Images = list[oci.ImageFiles]


def _pair(old: _Images, new: _Images, out: list[str]) -> list[tuple[oci.ImageFiles, oci.ImageFiles]]:
    if len(old) == len(new) == 1:
        a, b = old[0].platform, new[0].platform
        if a and b and a != b:
            out.append(f"the old image is for {a} and the new one for {b}")
            return []
        return [(old[0], new[0])]
    by = {x.platform: x for x in old}
    if len(by) != len(old) or len({x.platform for x in new}) != len(new):
        out.append("a layout holds several images for one platform: name one with --image-platform, or give one image")
        return []
    there = {x.platform for x in new}
    out += [f"there is no old image for {x.platform or 'no platform'}" for x in new if x.platform not in by]
    out += [f"there is no new image for {p or 'no platform'}" for p in by if p not in there]
    return [(by[x.platform], x) for x in new if x.platform in by]


def report(before: Path, after: Path, base: Path | None = None, platform: str | None = None,
           accepted: Iterable[str] = (), today: date | None = None) -> Obj:  # fmt: skip
    from kube_noob.sanitize import visible

    today = today or datetime.now(UTC).date()
    absent: dict[str, list[str]] = {"old": [], "new": [], "base": []}
    olds, news = _read(before, platform, absent["old"]), _read(after, platform, absent["new"])
    bases = _read(base, platform, absent["base"]) if base else []
    apart: list[str] = []
    rows = []
    for a, b in _pair(olds, news, apart):
        out = _Out()
        old, new = _side(a, today), _side(b, today)
        under = next((x for x in bases if x.platform == b.platform or (len(bases) == 1 and not x.platform)), None)
        if base and not under:
            out.open("base", f"what is from the base image: the one given with --base is not for {b.platform}")
        origin = _Origin(new, _side(under, today) if under else None)
        if a.manifest == b.manifest:
            out.notes.append("both are the same image")
        for one, side in ((a, "old"), (b, "new")):
            for why in one.not_read:
                out.open(f"not-read:{side}:{why.partition(':')[0]}", f"part of the {side} image was not read: {why}")
        same = next((n for n, (x, y) in enumerate(zip(a.diff_ids, b.diff_ids, strict=False)) if x != y),
                    min(len(a.diff_ids), len(b.diff_ids)))  # fmt: skip
        out.facts = {"before": a.manifest, "after": b.manifest, "platform": b.platform,
                     "layers": {"before": a.layers, "after": b.layers, "inCommon": same}}  # fmt: skip
        if under:
            out.facts["builtOnBase"] = bool(origin.layers)
            on_it = a.diff_ids[: len(under.diff_ids)] == under.diff_ids and bool(under.diff_ids)
            if not origin.layers:
                out.open("base", "what is from the base image: the new one is not built on the one given with --base, "
                         "as its first layers are others")  # fmt: skip
            elif not on_it:
                out.notes.append("the base image is another one than the old one was built on")
        _packages(out, old, new, origin)
        _changed_files(out, old, new, origin)
        _programs(out, old, new, origin)
        _settings(out, old, new)
        _contents(out, old, new, origin)
        rows.append(out)
    several = len(rows) > 1
    for out in rows:
        for x in (*out.findings, *out.unsettled):
            key = (f"{out.facts['platform']}:" if several else "") + x["key"]
            # What is printed is what can be given back, and two names that print alike are not one.
            x["key"] = key if visible(key) == key else f"{visible(key)}#{_digest(key)}"
    take = {str(a) for a in accepted}
    keys = {x["key"] for out in rows for x in (*out.findings, *out.unsettled)}

    def taken(x: Obj) -> bool:
        return x["key"] in take

    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(take - keys)]
    counted = [f for out in rows for f in out.findings if not taken(f)]
    left = [u for out in rows for u in out.unsettled if not taken(u)]
    answered = {
        "verdict": "at-risk" if counted else "not-determined" if left or strays or apart or not rows else "ok",
        "images": [
            {
                **out.facts,
                "packages": out.packages,
                "findings": [
                    {**{("acceptAs" if k == "key" else k): v for k, v in f.items() if k != "from" or v},
                     "accepted": taken(f)}
                    for f in sorted(out.findings, key=lambda f: (taken(f), _ORDER.index(f["severity"]), f["key"]))
                ],
                "notDetermined": [
                    {"what": u["what"], "acceptAs": u["key"], "accepted": taken(u)} for u in out.unsettled
                ],
                "notes": out.notes,
            }
            for out in rows
        ],
        "notCompared": [*apart, *(f"{x} of the {side} image, which is not in its layout or not for Linux"
                                  for side, held in absent.items() for x in dict.fromkeys(held))],
        "notAccepted": strays,
        "limits": _LIMITS,
    }  # fmt: skip

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean(answered)
    return answer


exit_code = contents.exit_code


def text(r: Obj) -> str:
    lines = [f"kube-noob build diff: {r['verdict']}"]
    origin = {"base": " (from the base image)", "app": " (added above the base image)", "both": " (from both parts)"}
    for i in r["images"]:
        where = f" ({i['platform']})" if i["platform"] else ""
        layers = i["layers"]
        lines.append(f"{i['before'][:19]} -> {i['after'][:19]}{where}: {layers['inCommon']} of {layers['after']} "
                     "layers are the old one's")  # fmt: skip
        held = i["packages"]
        if held:
            told = ", ".join(
                f"{len(held[k])} {k}" for k in ("added", "removed", "newer", "older", "changed") if held[k]
            )
            lines.append(f"  {held['kind']} packages: {held['count']['before']} -> {held['count']['after']}"
                         f"{f' ({told})' if told else ', all the same'}")  # fmt: skip
            for k, sign in (("added", "+"), ("removed", "-"), ("older", "<"), ("changed", "?"), ("newer", ">")):
                for p in held[k][:_SHOWN]:
                    versions = " -> ".join(x for x in (p["before"], p["after"]) if x)
                    lines.append(f"    {sign} {p['name']} {versions}{origin.get(p.get('from', ''), '')}")
                if len(held[k]) > _SHOWN:
                    lines.append(f"    {sign} and {len(held[k]) - _SHOWN} more {k}: see --format json")
        for f in i["findings"]:
            title = f"{f['title']}{origin.get(f.get('from', ''), '')}"
            lines += [f"  {'kept' if f['accepted'] else f['severity'].upper()} {title}", f"    {f['detail']}"]
            if f["accepted"]:
                lines.append("    accepted with --accept: not counted")
            else:
                lines += [f"    fix: {f['fix']}", f"    looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
        for u in i["notDetermined"]:
            lines.append(f"  not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
            if not u["accepted"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
        lines += [f"  worth knowing: {n}" for n in i["notes"]]
    lines += [f"not compared: {x}" for x in r["notCompared"]]
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
