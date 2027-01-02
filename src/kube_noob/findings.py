"""``kube-noob findings``: one memory for what every scanner finds (G733).

A scanner's report is one day. It does not say what is new, what was fixed and when, what came back, or what somebody
decided to live with, and two scanners do not know of each other. This keeps one file between runs and says so. The
file is plain text in a fixed order, so it can be kept in Git, and no server is needed.

Its first rule is that **silence is not a fix**. A finding is fixed when the tool that told of it looked at the same
thing again, could have listed it, and did not. In every other case it stays open and the answer says what is missing:

- another scanner that does not list it says nothing about the one that did;
- a report that is cut, empty without a word, or of a run that failed closes nothing;
- a policy that skipped an object did not pass it, and a PolicyReport that is not there is no report that passes;
- a tool that no longer asks a rule has not seen it obeyed;
- a report that is older than the last one is not read at all.

What is accepted is decided in a file of its own, one finding in one place at a time, with an owner and an end.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kube_noob import sanitize, yamlio
from kube_noob.audit.exceptions import MAX_DAYS, ExceptionsError, _readable
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.findings_read import ERROR, HIDDEN, OPEN, PASSED, SEVERITIES, SKIPPED, Key, Look, Told, class_of

Obj = dict[str, Any]
_HEAD = "kube-noob findings"
FORMAT = 1
MAX_KEPT = 500_000
MAX_ACCEPTED = 2_000
FIXED, GONE = "fixed", "gone"

_LIMITS = [
    "It knows what the reports say. A filter that a scanner was run with (--ignore-unfixed, --severity) is not in its "
    "report, and what it hides looks fixed.",
    "Where one tag of a repository was known, a report of another tag takes its place, as a new build does. It is not "
    "known whether the old one still runs: `vuln coverage` says that.",
    "A vulnerability is the same one in every version of a package and in every place of an image.",
    "A SARIF result is known by its rule and its object, or its file, and not by its line. Two of one rule in one file "
    "are one finding.",
    "A rule that a tool dropped looks fixed when the tool lists only the rules that found something.",
    "SARIF and PolicyReports often have no time. They are taken to be of now, so give them in their order.",
    "Two clusters, or two runs of one tool on different folders, are told apart by the name you give (-r NAME=FILE) or "
    "else by the name of the file.",
]


def _z(at: dt.datetime) -> str:
    return at.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(text: Any) -> dt.datetime:
    at = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    if at.tzinfo is None or not 2000 <= at.year < 3000:
        raise ValueError("a time without a zone, or one that cannot be")
    return at


@dataclass
class Kept:
    """One finding, over all the looks."""

    key: Key
    first: str
    last: str
    severity: str = "unknown"
    title: str = ""
    version: str = ""
    fix: str = ""
    fix_since: str = ""
    state: str = OPEN
    closed: str = ""
    closed_by: str = ""
    back: int = 0
    aliases: set[str] = field(default_factory=set)
    #: tool -> what it last said: in which images (or alerts, or ""), how grave, and why it is not sure any more
    by: dict[str, Obj] = field(default_factory=dict)

    def row(self) -> Obj:
        out: Obj = {"key": self.key.row(), "state": self.state, "first": self.first, "last": self.last}
        for name in ("severity", "title", "version", "fix", "fix_since", "closed", "closed_by", "back"):
            if value := getattr(self, name):
                out[name] = value
        if self.aliases:
            out["aliases"] = sorted(self.aliases)
        if self.by:
            out["by"] = {k: self.by[k] for k in sorted(self.by)}
        return out


@dataclass
class Store:
    kept: dict[Key, Kept] = field(default_factory=dict)
    #: (tool, scope) -> each image of that repository it speaks of ("" for anything else), and when it last looked
    looks: dict[tuple[str, str], dict[str, str]] = field(default_factory=dict)
    last: str = ""
    #: The text it was read from: somebody else may have written it since
    read: str | None = None

    @classmethod
    def load(cls, path: Path) -> Store:
        if path.is_symlink():
            raise ConfigError(f"{path} is a symbolic link: give the file that it stands for")
        if not path.exists():
            if not path.parent.is_dir():
                raise ConfigError(f"there is no directory {path.parent}")
            return cls()
        try:
            text = path.read_text(encoding="utf-8")
            doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
            if not isinstance(doc, dict) or doc.get(_HEAD) != FORMAT:
                raise ValueError("it is not a file that this wrote")
            out = cls(last=str(doc["last"]))
            out.read = text
            for tool, scope, refs in doc["looks"]:
                out.looks[str(tool), str(scope)] = {str(r): _z(_time(at)) for r, at in refs.items()}
            for row in doc["findings"]:
                one = _kept(row)
                out.kept[one.key] = one
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
            why = sanitize.one_line(str(exc))[:160]
            raise ConfigError(
                f"{path}: the memory of earlier runs cannot be read ({why}), and it is not replaced"
            ) from exc
        return out

    def dump(self) -> str:
        rows = sorted((k.row() for k in self.kept.values()), key=lambda r: [str(x) for x in r["key"]])
        looks = [[t, s, self.looks[t, s]] for t, s in sorted(self.looks)]
        # A line for each finding, so that a difference in Git is the difference in findings
        body = ",\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in rows)
        seen = ",\n".join(json.dumps(x, ensure_ascii=False, sort_keys=True) for x in looks)
        return (
            f'{{"{_HEAD}": {FORMAT}, "last": {json.dumps(self.last)},\n"looks": [\n{seen}\n],\n'
            f'"findings": [\n{body}\n]}}\n'
        )

    def save(self, path: Path) -> None:
        from kube_noob import receipt

        there = path.read_text(encoding="utf-8") if path.exists() else None
        if there != self.read:
            raise ConfigError(f"{path} was written by somebody else while this ran: run it again, nothing was saved")
        mode = path.stat().st_mode & 0o777 if there is not None else 0o644
        receipt.write_text(path, self.dump())
        path.chmod(mode)


def _kept(row: Obj) -> Kept:
    kind, ident, on, package, tool, scope = (str(x) for x in row["key"])
    if row["state"] not in (OPEN, FIXED, GONE) or row.get("severity", "unknown") not in SEVERITIES:
        raise ValueError("a finding with a state or a severity that is not known")
    by = {str(t): dict(v) for t, v in row.get("by", {}).items()}
    for v in by.values():
        if not isinstance(v.get("refs"), list) or not all(isinstance(r, str) for r in v["refs"]):
            raise ValueError("a finding whose images are no list of names")
        if v.get("severity") not in SEVERITIES:
            raise ValueError("a finding without what a tool said of it")
        v["at"] = _z(_time(v["at"]))
    if row["state"] == OPEN and not any(v["refs"] for v in by.values()):
        raise ValueError("an open finding that no tool tells of")
    back = row.get("back", 0)
    if type(back) is not int or not 0 <= back < 1_000_000:
        raise ValueError("a finding that came back a number of times that is none")
    times = {k: _z(_time(row[k])) if row.get(k) else "" for k in ("first", "last", "fix_since", "closed")}
    if not times["first"] or not times["last"] or (row["state"] != OPEN and not times["closed"]):
        raise ValueError("a finding without its days")
    return Kept(
        Key(kind, ident, on, package, tool, scope), times["first"], times["last"], row.get("severity", "unknown"),
        str(row.get("title", "")), str(row.get("version", "")), str(row.get("fix", "")), times["fix_since"],
        row["state"], times["closed"], str(row.get("closed_by", "")), back,
        {str(x) for x in row.get("aliases", [])}, by,
    )  # fmt: skip


# -- a run -------------------------------------------------------------------------------------------------------------


@dataclass
class Run:
    """What one run changed."""

    at: str
    new: set[Key] = field(default_factory=set)
    back: set[Key] = field(default_factory=set)
    closed: set[Key] = field(default_factory=set)
    #: tool, scope and image of every look that was read
    looked: set[tuple[str, str, str]] = field(default_factory=set)
    #: tools of which a report was not read
    lost: set[str] = field(default_factory=set)
    #: (report, why it closes nothing or was not read)
    partly: list[tuple[str, str]] = field(default_factory=list)
    unread: list[tuple[str, str]] = field(default_factory=list)
    unsure: list[tuple[Key, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def update(
    store: Store, looks: Sequence[Look], now: dt.datetime, complete: bool = False, unfiltered: bool = False
) -> Run:
    """Put the looks of one run into the store. ``unfiltered``: the scanners were asked for everything, so a report
    without a part for a class of packages found none of it."""
    run = Run(_z(now))
    groups: dict[tuple[str, str], list[Look]] = {}
    for look in looks:
        before = store.looks.get((look.tool, look.scope), {})
        at = look.at or now
        if at > now + dt.timedelta(days=1):
            why = f"it says it was made at {_z(at)}, which has not been yet"
        elif _z(at) < before.get(look.ref, ""):
            why = f"it was made at {_z(at)}, before the last one of {look.tool} that was read ({before[look.ref]})"
        else:
            if look.at is None and look.ref and before:
                look.partly = look.partly or "it does not say when it was made, and may be older than what is known"
            look.at = at
            if unfiltered:
                look.classes = None
            groups.setdefault((look.tool, look.scope), []).append(look)
            run.looked.add((look.tool, look.scope, look.ref))
            run.notes += look.notes
            continue
        run.unread.append((look.file, why))
        run.lost.add(look.tool)
    for (tool, scope), group in groups.items():
        if group[0].ref:
            _images(store, run, tool, scope, group)
        else:
            _take(store, run, _together(group), [""])
    if complete:
        _complete(store, run, groups)
    for kept in store.kept.values():
        _settle(kept, run)
    store.last = max(store.last, run.at)
    if len(store.kept) > MAX_KEPT:
        raise ConfigError(f"more than {MAX_KEPT:,} findings in one file: keep one file for each cluster or team")
    return run


def _images(store: Store, run: Run, tool: str, scope: str, group: list[Look]) -> None:
    """The images of one repository, the oldest look first. Of the images that were known for a platform, one that is
    not looked at now while another comes new is the former build, and the new one takes its place. Where several are
    not looked at, nobody can say which it was: each stays, and `--complete` says that they are gone."""
    known = store.looks.setdefault((tool, scope), {})
    first = dict(known)
    looks: dict[tuple[str, str], list[Look]] = {}
    for x in sorted(group, key=lambda x: _z(x.at) if x.at else ""):
        looks.setdefault((_z(x.at) if x.at else run.at, x.ref), []).append(x)
    refs = {x.ref for x in group}
    for (at, ref), same in looks.items():
        look = _together(same)
        left = [r for r in first if _platform(r) == look.platform and r not in refs]
        # What a look that was not whole told of an image is on that image, which nothing was said of since.
        loose = {
            r
            for key, kept in store.kept.items()
            if key.on == scope and key.kind == "vulnerability" and tool in kept.by
            for r in kept.by[tool]["refs"]
            if r not in first and r not in refs and _platform(r) == look.platform
        }
        newer = ref not in first and not look.partly and len(left) <= 1 and all(at >= first[r] for r in left)
        former = [*left, *sorted(loose)] if newer else []
        _take(store, run, look, [ref, *former])
        for r in former:
            known.pop(r, None)
        if not look.partly or ref in known or not first:
            known[ref] = at


def _platform(ref: str) -> str:
    return ref.partition(" (")[2].removesuffix(")")


def _together(group: list[Look]) -> Look:
    """The runs of one tool under one name in one go: what one of them does not list, another may."""
    out = group[0]
    for x in group[1:]:
        for (key, ref), told in x.told.items():
            out.tell(key, told, ref)
        out.partly = out.partly or x.partly
        out.classes = out.classes | x.classes if out.classes is not None and x.classes is not None else None
        out.unknown |= x.unknown
        out.asked = out.asked | x.asked if out.asked is not None and x.asked is not None else None
        out.at = max(out.at, x.at) if out.at and x.at else out.at or x.at
    return out


def _take(store: Store, run: Run, look: Look, places: list[str]) -> None:
    """One look. ``places`` are the images it speaks for: its own, and the one that it takes the place of."""
    at = _z(look.at) if look.at else run.at
    told: dict[Key, dict[str, Told]] = {}
    index = _names(store, look)
    for (key, ref), one in look.told.items():
        told.setdefault(_known_as(store, index, key, one), {})[ref] = one
    for key, by_ref in told.items():
        _tell(store, run, look.tool, key, by_ref, at)
    doubt = False
    for key, kept in store.kept.items():
        said = kept.by.get(look.tool)
        if said is None or not said["refs"] or not _is_of(key, look.tool, look.scope):
            continue
        here = [r for r in said["refs"] if r in places and not (key in told and r in told[key])]
        if look.only_told or not here:
            continue  # what it says passed was taken off in _tell
        why = ""
        if look.partly:
            why, doubt = "the last report was not whole", True
        elif key.kind == "check" and key not in told and look.asked is not None and key.id not in look.asked:
            why = f"{look.tool} no longer asks this rule"
        elif look.classes is not None and key.kind == "vulnerability" and class_of(key) not in look.classes:
            what = "the system's packages" if class_of(key) == "os" else "packages of a language"
            why = f"the last report has no part for {what}: there are none, or they were not looked for (--unfiltered)"
            doubt = True
        elif key.kind == "vulnerability" and class_of(key) in look.unknown:
            why = "the image has files that do not say what they are made of, and it may be in one of them"
            doubt = True
        if why:
            said["unsure"] = why
            # It may well be in the build that took the place of the other one.
            said["refs"] = sorted({look.ref if r in places else r for r in said["refs"]})
            continue
        said["refs"] = [r for r in said["refs"] if r not in here]
        if not said["refs"]:
            said["gone"], said["at"] = look.ref or "looked at again", at
    # A report that cannot close anything is told where that makes a difference, or where it is all there is to tell.
    if look.partly and (doubt or not look.told):
        run.partly.append((look.file, look.partly))
    elif doubt:
        what = (
            "it has files that do not say what they are made of"
            if look.unknown
            else "it has no part for a class of packages"
        )
        run.partly.append((look.file, f"{what}, and findings of that kind are gone from it"))
    if not look.ref:
        store.looks[look.tool, look.scope] = {"": at}


def _names(store: Store, look: Look) -> dict[tuple[str, str], Key]:
    """Each other id of the vulnerabilities this look could be about, with the package."""
    return {
        (key.package, name): key
        for key, kept in store.kept.items()
        if key.kind == "vulnerability" and key.on == look.scope
        for name in kept.aliases
    }


def _known_as(store: Store, index: dict[tuple[str, str], Key], key: Key, told: Told) -> Key:
    """One vulnerability has several ids, and a scanner can come to know the CVE later. It is the same finding, and it
    is kept under the CVE."""
    if key.kind != "vulnerability":
        return key
    old = next((k for n in told.aliases if (k := _renamed(key, n)) in store.kept), None) or index.get(
        (key.package, key.id)
    )
    if old is None or old == key:
        return key
    if key in store.kept:  # both are there, from two scanners: one of them is enough
        if old in store.kept and key.id.startswith("CVE-"):
            _merge(store.kept[key], store.kept.pop(old))
        return key if key.id.startswith("CVE-") else old
    if old.id.startswith("CVE-"):
        return old
    kept = store.kept.pop(old)
    kept.key = key
    kept.aliases.add(old.id)
    store.kept[key] = kept
    return key


def _renamed(key: Key, ident: str) -> Key:
    return Key(key.kind, ident, key.on, key.package)


def _merge(into: Kept, other: Kept) -> None:
    into.first, into.last = min(into.first, other.first), max(into.last, other.last)
    into.aliases |= other.aliases | {other.key.id}
    for tool, said in other.by.items():
        mine = into.by.setdefault(tool, said)
        mine["refs"] = sorted({*mine["refs"], *said["refs"]})


def _is_of(key: Key, tool: str, scope: str) -> bool:
    return key.on == scope if key.kind == "vulnerability" else (key.tool, key.scope) == (tool, scope)


def _tell(store: Store, run: Run, tool: str, key: Key, by_ref: Mapping[str, Told], at: str) -> None:
    kept = store.kept.get(key)
    states = {t.state for t in by_ref.values()}
    if kept is None:
        if ERROR in states:
            run.unsure.append((key, f"{tool} could not say"))
        if OPEN not in states:
            return
        kept = store.kept[key] = Kept(key, at, at)
        run.new.add(key)
    said = kept.by.setdefault(tool, {"refs": [], "severity": "unknown", "at": at})
    here = set(said["refs"])
    if key.kind == "check" and OPEN in states:
        here &= set(by_ref)  # an alert that is open has taken the place of the one before
    for ref, told in by_ref.items():
        kept.aliases |= told.aliases - {key.id}
        if told.state == OPEN:
            here.add(ref)
            said["severity"] = told.severity
            said.pop("unsure", None)
            said.pop("gone", None)
            kept.first, kept.last = min(kept.first, at), max(kept.last, at)
            said["at"] = at
            kept.title = told.title or kept.title
            kept.version = told.version or kept.version
            if told.fix and not kept.fix_since:
                kept.fix_since = at
            kept.fix = told.fix or kept.fix
        elif told.state == PASSED:
            if ref in here:
                here.discard(ref)
                said["gone"], said["at"] = "it passes now", at
        elif here:
            # Of a finding that is open, so of a new build of the image as well: it is there, and was not judged.
            here.add(ref)
            said["unsure"] = {
                HIDDEN: f"{tool} sees it and leaves it out by a rule of its own",
                SKIPPED: f"{tool} skipped it: a policy that does not judge an object did not pass it",
                ERROR: f"{tool} could not say this time",
            }[told.state]
            run.unsure.append((key, said["unsure"]))
    said["refs"] = sorted(here)


def _complete(store: Store, run: Run, groups: Mapping[tuple[str, str], list[Look]]) -> None:
    """The reports of each tool are all there is of it: what none of them is about is no longer there."""
    tools = {t for t, _ in groups}
    cut = {x.tool for g in groups.values() for x in g if x.partly} | run.lost
    for tool in sorted(tools & cut):
        run.notes.append(f"{tool}: not every report was whole and read, so nothing is taken for gone")
    for tool in tools - cut:
        told = {k for (t, _), g in groups.items() if t == tool for x in g for k, _ in x.told}
        refs = {(s, x.ref) for (t, s), g in groups.items() if t == tool for x in g}
        for key, kept in store.kept.items():
            said = kept.by.get(tool)
            if said is None or not said["refs"]:
                continue
            if key.kind == "vulnerability":
                left = [r for r in said["refs"] if (key.on, r) in refs]
            elif key in told or any(not x.only_told for x in groups.get((key.tool, key.scope), ())):
                left = said["refs"]
            else:
                left = []
            if left != said["refs"]:
                said["refs"], said["at"] = left, run.at
                if not left:
                    said["gone"] = GONE
        for t, s in [k for k in store.looks if k[0] == tool]:
            if (t, s) in groups:
                store.looks[t, s] = {r: at for r, at in store.looks[t, s].items() if (s, r) in refs}
            else:
                del store.looks[t, s]


def _settle(kept: Kept, run: Run) -> None:
    """Open while any tool has it. Closed on the day the last of them no longer did."""
    on = {t: v for t, v in kept.by.items() if v["refs"]}
    if on:
        kept.severity = min((v["severity"] for v in on.values()), key=SEVERITIES.index)
        if kept.state != OPEN:
            kept.state, kept.closed, kept.closed_by = OPEN, "", ""
            kept.back += 1
            run.back.add(kept.key)
        return
    if kept.state == OPEN:
        ends = [v for v in kept.by.values() if v.get("gone")]
        kept.state = GONE if ends and all(v["gone"] == GONE for v in ends) else FIXED
        kept.closed = max((str(v.get("at", "")) for v in ends), default="") or run.at
        kept.closed_by = ", ".join(sorted(t for t, v in kept.by.items() if v.get("gone")))
        for v in kept.by.values():
            v.pop("unsure", None)
        run.closed.add(kept.key)


# -- what somebody decided to live with -------------------------------------------------------------------------------


class _Entry(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, populate_by_name=True)
    id: str = Field(..., max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._#-]{0,63}$")
    finding: str = Field(..., min_length=2, max_length=300)
    on: str = Field(..., min_length=1, max_length=600)
    package: str | None = Field(None, max_length=300)
    tool: str | None = Field(None, max_length=80)
    scope: str | None = Field(None, max_length=200)
    how: Literal["false-positive", "deferred", "risk-accepted"] = Field(..., alias="as")
    untilFix: bool = False
    owner: str = Field(..., min_length=1, max_length=200)
    reason: str = Field(..., min_length=10, max_length=2000)
    ticket: str | None = Field(None, max_length=100)
    expires: dt.date


@dataclass(frozen=True)
class Accepted:
    id: str
    status: str  # active | expired | refused
    why: str
    entry: _Entry | None = None

    def covers(self, kept: Kept) -> bool:
        e, key = self.entry, kept.key
        return (
            e is not None
            and (e.finding == key.id or e.finding in kept.aliases)
            and fnmatch.fnmatchcase(key.on, e.on)
            and (not e.package or e.package in (key.package, key.package.partition("/")[2]))
            and (not e.tool or e.tool.lower() in {t for t, v in kept.by.items() if v["refs"]})
            and (not e.scope or e.scope == key.scope)
        )


def _wide(e: _Entry) -> str:
    if set("*?[") & set(e.finding):
        return "`finding` is one vulnerability or one rule, without a wildcard"
    if "?" in e.on or "[" in e.on:
        return "`on` knows * and no other wildcard"
    if e.on == "*":
        if e.how == "false-positive" and e.package:
            return ""
        return "`on: *` is for a false positive in one package: name an image, a namespace or an object"
    if "*" in e.on and not e.on.partition("*")[0].partition("/")[2]:
        return f"`on: {e.on}` is too wide: name the registry and the folder, or the kind and the namespace, before a *"
    return ""


def accepted(text: str, today: dt.date) -> list[Accepted]:
    """Every entry on its own: one that is wrong covers nothing and is told, and a word that is not known is wrong."""
    try:
        docs = yamlio.load_documents(text)
    except KubeNoobError as exc:
        raise ExceptionsError(str(exc)) from None
    if len(docs) != 1:
        raise ExceptionsError("expected one document")
    if docs[0].duplicate_keys:
        path, line = docs[0].duplicate_keys[0]
        raise ExceptionsError(f"line {line}: {path[-1]!r} is given twice, and only one of them can be meant")
    doc = docs[0].data
    if not isinstance(doc, dict) or doc.get("apiVersion") != "kube-noob.io/v1" or doc.get("kind") != "AcceptedFindings":
        raise ExceptionsError("expected apiVersion: kube-noob.io/v1 and kind: AcceptedFindings")
    if odd := sorted(str(k) for k in set(doc) - {"apiVersion", "kind", "metadata", "accepted"}):
        raise ExceptionsError(f"unknown field {odd[0]!r}: the entries are under `accepted`")
    rows = doc.get("accepted")
    if not isinstance(rows, list):
        raise ExceptionsError("`accepted` must be a list")
    if len(rows) > MAX_ACCEPTED:
        raise ExceptionsError(f"more than {MAX_ACCEPTED} entries")
    out: list[Accepted] = []
    ids: set[str] = set()
    for n, row in enumerate(rows, 1):
        name = sanitize.one_line(str(row.get("id") or f"entry {n}"))[:64] if isinstance(row, dict) else f"entry {n}"
        bare = isinstance(row, dict) and True in row and "on" not in row  # YAML reads a bare `on` as yes
        try:
            e = _Entry.model_validate({("on" if k is True else k): v for k, v in row.items()} if bare else row)
        except ValidationError as exc:
            out.append(Accepted(name, "refused", _readable(exc)))
            continue
        why = _wide(e)
        if e.id in ids:
            why = "another entry has this id"
        elif (e.expires - today).days > MAX_DAYS:
            why = f"expires {e.expires}, more than {MAX_DAYS} days ahead: look at it again at least once a year"
        ids.add(e.id)
        if why:
            out.append(Accepted(name, "refused", why))
        elif e.expires < today:
            out.append(Accepted(name, "expired", f"ended on {e.expires}", e))
        else:
            out.append(Accepted(name, "active", f"until {e.expires}", e))
    return out


# -- the answer --------------------------------------------------------------------------------------------------------


def _row(
    kept: Kept, run: Run | None, store: Store, entries: Sequence[Accepted], within: Mapping[str, int], now: dt.datetime
) -> Obj:
    key = kept.key
    end = _time(kept.closed) if kept.closed else now
    out: Obj = {
        "state": kept.state,
        "change": "",
        "severity": kept.severity,
        "kind": key.kind,
        "id": key.id,
        "title": kept.title,
        "on": key.on,
        "package": key.package,
        "version": kept.version,
        "aliases": sorted(kept.aliases),
        "in": sorted({r for v in kept.by.values() for r in v["refs"] if r}) if key.kind == "vulnerability" else [],
        "tools": sorted(t for t, v in kept.by.items() if v["refs"]) or sorted(kept.by),
        "scope": key.scope,
        "fix": kept.fix,
        "fixSince": kept.fix_since,
        "firstSeen": kept.first,
        "lastSeen": kept.last,
        "closed": kept.closed,
        "closedBy": kept.closed_by,
        "days": max(0, (end - _time(kept.first)).days),
        "timesBack": kept.back,
    }
    if run:
        out["change"] = (
            "new" if key in run.new else "back" if key in run.back else "closed" if key in run.closed else ""
        )
    if kept.state != OPEN:
        return out
    if why := sorted({str(v["unsure"]) for v in kept.by.values() if v["refs"] and v.get("unsure")}):
        out["unsure"] = why
    where = key.on if key.kind == "vulnerability" else key.scope
    seen = ((t, where, r if out["in"] else "") for t, v in kept.by.items() for r in v["refs"])
    if run and not any(x in run.looked for x in seen):
        out["notLookedAt"] = True
    hit = [e for e in entries if e.covers(kept)]
    if live := next((e for e in hit if e.status == "active"), None):
        e = live.entry
        if e is not None and e.untilFix and kept.fix:
            out["acceptanceEnded"] = f"{live.id}: it was accepted until there is a fix, and there is one: {kept.fix}"
        elif e is not None:
            out["accepted"] = {
                "id": live.id, "as": e.how, "owner": e.owner, "reason": e.reason, "ticket": e.ticket or "",
                "expires": e.expires.isoformat(),
            }  # fmt: skip
    elif old := next((e for e in hit if e.status == "expired"), None):
        out["acceptanceEnded"] = f"{old.id}: it {old.why}"
    if "accepted" not in out and kept.severity in within:
        due = _time(kept.first) + dt.timedelta(days=within[kept.severity])
        out["due"] = _z(due)
        out["late"] = now > due
    return out


def report(
    store: Store,
    run: Run | None,
    now: dt.datetime,
    *,
    entries: Sequence[Accepted] = (),
    within: Mapping[str, int] | None = None,
    fail_on: str = "high",
    only_new: bool = False,
) -> Obj:
    rows = [_row(k, run, store, entries, within or {}, now) for k in store.kept.values()]
    order = {OPEN: 0, FIXED: 1, GONE: 2}

    def rank(r: Obj) -> tuple[Any, ...]:
        grave = SEVERITIES.index(r["severity"])
        return order[r["state"]], "accepted" in r, grave, r["firstSeen"], r["on"], r["id"], r["package"]

    rows.sort(key=rank)
    still = [r for r in rows if r["state"] == OPEN]
    standing = [r for r in still if "accepted" not in r]
    used = {r["accepted"]["id"] for r in still if "accepted" in r}
    bar = SEVERITIES.index(fail_on) if fail_on in SEVERITIES else -1
    # A severity that nobody gave is no low one: it is at the bar, and told apart.
    failing = [
        r
        for r in standing
        if bar >= 0
        and (SEVERITIES.index(r["severity"]) <= bar or r["severity"] == "unknown")
        and (not only_new or r["change"] in ("new", "back"))
    ]
    wrong = [{"id": e.id, "status": e.status, "why": e.why} for e in entries if e.status != "active"]
    return {
        "tool": "findings",
        "at": _z(now),
        "counts": {
            "open": len(standing),
            "accepted": len(still) - len(standing),
            "fixed": sum(1 for r in rows if r["state"] == FIXED),
            "gone": sum(1 for r in rows if r["state"] == GONE),
            "new": sum(1 for r in rows if r["change"] == "new"),
            "back": sum(1 for r in rows if r["change"] == "back"),
            "closedNow": sum(1 for r in rows if r["change"] == "closed"),
            "late": sum(1 for r in standing if r.get("late")),
            "notLookedAt": sum(1 for r in still if r.get("notLookedAt")),
            "bySeverity": {s: n for s in SEVERITIES if (n := sum(1 for r in standing if r["severity"] == s))},
        },
        "failOn": fail_on,
        "onlyNew": only_new,
        "failing": len(failing),
        "findings": rows,
        "acceptance": {"wrong": wrong, "unused": [e.id for e in entries if e.status == "active" and e.id not in used]},
        "notRead": [{"report": f, "why": w} for f, w in (run.unread if run else [])],
        "closedNothing": [{"report": f, "why": w} for f, w in dict.fromkeys(run.partly if run else [])],
        "undetermined": [{"id": k.id, "on": k.on, "why": w} for k, w in (run.unsure if run else [])],
        "notes": list(dict.fromkeys(run.notes)) if run else [],
        "limits": _LIMITS,
    }


def exit_code(r: Obj) -> int:
    if r["failing"] or r["counts"]["late"] or r["acceptance"]["wrong"]:
        return 1
    return 5 if r["notRead"] or r["closedNothing"] or r["undetermined"] else 0


def text(r: Obj, most: int = 25) -> str:
    c = r["counts"]
    parts = ", ".join(f"{n} {s}" for s, n in c["bySeverity"].items())
    out = [
        f"{sanitize.many(c['open'], 'open finding')}{f' ({parts})' if parts else ''}, {c['accepted']} accepted",
        f"this time: {c['new']} new, {c['back']} back after a fix, {c['closedNow']} closed",
    ]
    if c["late"]:
        out.append(f"{c['late']} past the day they were to be fixed")
    if c["notLookedAt"]:
        out.append(f"{c['notLookedAt']} open ones were in none of these reports' reach: they stay as they were")

    def line(x: Obj) -> str:
        of = f" in {x['package']} {x['version']}".rstrip() if x["package"] else ""
        which = f" ({', '.join(x['in'][:3])}{' …' if len(x['in']) > 3 else ''})" if x["in"] else ""
        fix = f"; fixed in {x['fix']}" if x["fix"] and x["state"] == OPEN else ""
        extra = "; ".join([*x.get("unsure", []), *([x["acceptanceEnded"]] if "acceptanceEnded" in x else [])])
        return (
            f"  {x['severity']:<8} {x['id']}{of} on {x['on']}{which}, {sanitize.many(x['days'], 'day')}{fix}"
            f"{f' [{extra}]' if extra else ''}"
        )

    for title, rows in (
        ("new", [x for x in r["findings"] if x["change"] == "new" and "accepted" not in x]),
        ("back", [x for x in r["findings"] if x["change"] == "back" and "accepted" not in x]),
        ("closed", [x for x in r["findings"] if x["change"] == "closed"]),
        ("late", [x for x in r["findings"] if x.get("late") and not x["change"]]),
        ("open", [x for x in r["findings"] if x["state"] == OPEN and not x["change"] and "accepted" not in x
                  and not x.get("late")]),
    ):  # fmt: skip
        if rows:
            out += ["", f"{title}:", *(line(x) for x in rows[:most])]
            if len(rows) > most:
                out.append(f"  and {len(rows) - most} more (--csv, --html or --format json has all)")
    for head, rows in (
        ("not read", [f"{x['report']}: {x['why']}" for x in r["notRead"]]),
        ("closes nothing", [f"{x['report']}: {x['why']}" for x in r["closedNothing"]]),
        ("not determined", [f"{x['id']} on {x['on']}: {x['why']}" for x in r["undetermined"]]),
        ("acceptance that does not count", [f"{x['id']}: {x['why']}" for x in r["acceptance"]["wrong"]]),
        ("acceptance that nothing needs", r["acceptance"]["unused"]),
        ("note", r["notes"]),
    ):
        if rows:
            out += ["", f"{head}:", *(f"  {x}" for x in rows[:most])]
            if len(rows) > most:
                out.append(f"  and {len(rows) - most} more")
    return "\n".join(sanitize.one_line(x) for x in out)


def days(given: Iterable[str]) -> dict[str, int]:
    """``critical=7`` and the like."""
    out: dict[str, int] = {}
    for item in given:
        name, _, n = item.partition("=")
        if name not in SEVERITIES or not re.fullmatch(r"\d{1,4}", n, re.ASCII):
            raise ConfigError(f"--within is a severity and a number of days, as in critical=7, and not {item!r}")
        out[name] = int(n)
    return out
