"""``kube-noob posture detections``: do your rules for the audit log fire on a real attack (G679).

A rule that never fires looks the same as a quiet cluster. This runs Sigma rules for the Kubernetes audit log over
recordings of attacks (``scripts/record_attacks.py``: a few commands with a stolen account on a throwaway cluster, as a
real API server wrote them down) and says for each attack which rule sees it, for each rule whether it ever fires, and
how often it fires on ordinary work.

- Only requests that the attacker made count. What fires on a line beside them sees something else.
- A rule that asks for a field no audit event has, or for a value that field cannot hold, never fires on any cluster. It
  is said without a recording: the published fields of ``audit.k8s.io/v1`` are enough. Some products rename the fields
  first, so ``--map`` gives a name of their own its place in the event.
- A rule that uses something not read here is not run, and said to be so.

With ``--log`` the rules run over a log of yours instead. The rules are read as the Sigma specification has it, and held
to its reference implementation in the tests.
"""

from __future__ import annotations

import datetime
import gzip
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Any

from kube_noob import re2, sanitize
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Test = Callable[["_Line"], bool]
#: The fields of an audit event, as the reference of audit.k8s.io/v1 lists them. None: what is below is free.
_USER = {"username": None, "uid": None, "groups": None, "extra": None}
FIELDS: dict[str, Mapping[str, None] | None] = {
    "apiVersion": {}, "kind": {}, "level": {}, "auditID": {}, "stage": {}, "requestURI": {}, "verb": {}, "user": _USER,
    "impersonatedUser": _USER, "authenticationMetadata": {"impersonationConstraint": None}, "sourceIPs": {},
    "userAgent": {},
    "objectRef": dict.fromkeys(("resource", "namespace", "name", "uid", "apiGroup", "apiVersion", "resourceVersion",
                                "subresource")),
    "responseStatus": dict.fromkeys(("kind", "apiVersion", "metadata", "status", "message", "reason", "details",
                                     "code")),
    "requestObject": None, "responseObject": None, "requestReceivedTimestamp": {}, "stageTimestamp": {},
    "annotations": None,
}  # fmt: skip
_NUMBERS = {"responseStatus.code"}
_KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "ignorecase", "m", "multiline", "s", "dotall", "cidr",
          "exists", "cased", "lt", "lte", "gt", "gte", "neq", "fieldref"}  # fmt: skip
MAX_RECORDING = 32 * 1024 * 1024
MAX_CONDITION = 200
_WORD = re.compile(r"\s*(\(|\)|[^\s()]+)")
_SHOWN = 5


class Unread(Exception):
    """Something in a rule that is not read here, so the rule is not run."""


# ------------------------------------------------------------------------------------------------- one line


class _Line:
    """An audit event, and what a rule asks it."""

    def __init__(self, event: Obj) -> None:
        self.event = event

    @cached_property
    def raw(self) -> str:
        return json.dumps(self.event, ensure_ascii=False, separators=(",", ":"))

    @cached_property
    def low(self) -> str:
        return self.raw.lower()

    def values(self, path: str) -> list[Any]:
        """What stands at a dotted path: every value of it, where a list is on the way or at its end."""
        return list(_values(self.event, path.split("."), True))

    def has(self, path: str) -> bool:
        return any(True for _ in _values(self.event, path.split("."), False))


def _values(at: Any, parts: Sequence[str], flat: bool) -> Iterator[Any]:
    if not parts:
        if flat and isinstance(at, list):
            yield from at
        else:
            yield at
    elif isinstance(at, list):
        for x in at:
            yield from _values(x, parts, flat)
    elif isinstance(at, dict):
        for i in range(1, len(parts) + 1):  # a key may hold dots itself, as an annotation does
            key = ".".join(parts[:i])
            if key in at:
                yield from _values(at[key], parts[i:], flat)


# ------------------------------------------------------------------------------------------------- the rules


@dataclass
class _Part:
    """A test, and what is known of it without a line: True or False where it is the same for every audit event."""

    test: Test
    always: bool | None = None
    why: tuple[str, ...] = ()
    needs: frozenset[str] = frozenset()


def _joined(parts: Sequence[_Part], every: bool) -> _Part:
    """All of the parts, or any of them. One that is known decides the whole, or all of them do."""
    known = [p.always for p in parts]
    always = (not every) if (not every) in known else every if None not in known else None
    why = tuple(dict.fromkeys(w for p in parts if p.always is always for w in p.why)) if always is not None else ()
    tests, join = [p.test for p in parts], all if every else any
    return _Part(lambda x: join(t(x) for t in tests), always, why, frozenset().union(*(p.needs for p in parts)))


def _all(parts: Sequence[_Part]) -> _Part:
    return _joined(parts, True)


def _any(parts: Sequence[_Part]) -> _Part:
    return _joined(parts, False)


def _not(p: _Part) -> _Part:
    return _Part(lambda x: not p.test(x), None if p.always is None else not p.always, p.why, p.needs)


def _pieces(text: str) -> list[int]:
    """A value of Sigma as a pattern of `re2.glob`: -2 for any text, -1 for any character. A backslash takes the meaning
    of a wildcard or of another backslash away, and is itself elsewhere."""
    out = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(ord(text[i + 1]))
            i += 1
        elif c in "*?":
            out.append(-2 if c == "*" else -1)
        else:
            out.append(ord(c))
        i += 1
    return out


def _like(pattern: list[int], text: str) -> bool:
    return re2.glob(pattern, text, re2.Meter())


def _text(value: str, how: set[str]) -> Callable[[Any], bool]:
    cased = "cased" in how
    pattern = _pieces(value if cased else value.lower())
    if "contains" in how or "endswith" in how:
        pattern = [-2, *pattern]
    if "contains" in how or "startswith" in how:
        pattern = [*pattern, -2]
    return lambda v: _like(pattern, str(v) if cased else str(v).lower())


def _regex(value: Any, how: set[str]) -> Callable[[Any], bool]:
    flags = "".join(f for f, names in (("i", {"i", "ignorecase"}), ("m", {"m", "multiline"}), ("s", {"s", "dotall"}))
                    if how & names)  # fmt: skip
    pattern = f"(?{flags}){value}" if flags else str(value)
    try:
        re2.compiled(pattern)
    except (re2.Re2Error, re2.Re2Unsupported) as exc:
        raise Unread(f"the regular expression {str(value)[:80]!r}: {exc}") from exc
    return lambda v: re2.matches(pattern, str(v))


def _net(value: Any) -> Callable[[Any], bool]:
    try:
        net = ipaddress.ip_network(str(value), strict=False)
    except ValueError as exc:
        raise Unread(f"{str(value)[:60]!r} is no network") from exc

    def inside(v: Any) -> bool:
        try:
            return ipaddress.ip_address(str(v)) in net
        except ValueError:
            return False

    return inside


def _number(value: Any, how: str) -> Callable[[Any], bool]:
    try:
        n = float(value)
    except (TypeError, ValueError) as exc:
        raise Unread(f"{how} takes a number, and not {str(value)[:60]!r}") from exc
    tests: dict[str, Callable[[float], bool]] = {
        "lt": lambda x: x < n, "lte": lambda x: x <= n, "gt": lambda x: x > n, "gte": lambda x: x >= n}  # fmt: skip
    test = tests[how]
    return lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and test(float(v))


def _one(value: Any, how: set[str]) -> Callable[[Any], bool]:
    """The test for one value of a rule. It is given values that are there."""
    if compare := how & {"lt", "lte", "gt", "gte"}:
        return _number(value, compare.pop())
    if "re" in how:
        return _regex(value, how)
    if "cidr" in how:
        return _net(value)
    if isinstance(value, bool):
        return lambda v: v is value
    if isinstance(value, (int, float)) and not how & {"contains", "startswith", "endswith"}:
        return lambda v: not isinstance(v, bool) and v == value
    if isinstance(value, (str, int, float)):
        return _text(str(value), how)
    if isinstance(value, (datetime.date, datetime.datetime)):
        return _text(value.isoformat(), how)
    raise Unread(f"a value of the kind {type(value).__name__}")


def _place(name: str) -> str:
    """Why no audit event has a field, or "" where one may."""
    first, _, rest = name.partition(".")
    if first not in FIELDS:
        near = next((k for k in FIELDS if k.lower() == first.lower()), "")
        return f"no audit event has a field {name}" + (f": it is called {near}" if near else "")
    below = FIELDS[first]
    if below is None or not rest or rest.partition(".")[0] in below:
        return ""
    return f"no audit event has a field {name}"


def _field(key: str, values: Any, names: Mapping[str, str]) -> _Part:
    name, *mods = str(key).split("|")
    how = {str(m).lower() for m in mods}
    if strange := sorted(how - _KNOWN):
        raise Unread(f"the modifier {strange[0]}")
    name = names.get(name, name)
    need = frozenset({name.partition(".")[0]})
    gone = _place(name)
    if "exists" in how:
        if not isinstance(values, bool):
            raise Unread(f"{key} takes true or false")
        return _Part(lambda x: x.has(name) is values, (not values) if gone else None, (gone,) if gone else (), need)
    held = values if isinstance(values, list) else [values]
    parts = []
    for v in held:
        if v is None:
            parts.append(_Part(lambda x: not [y for y in x.values(name) if y is not None], True if gone else None,
                               needs=need))  # fmt: skip
        elif "fieldref" in how:
            other = names.get(str(v), str(v))
            parts.append(_reference(name, other, how, gone or _place(other), need))
        else:
            test = _one(v, how)
            why = gone
            if not why and name in _NUMBERS and isinstance(v, str) and not how and not re.fullmatch(r"[\d*?]+", v):
                why = f"{name} is a number, and never {v[:40]!r}"
            parts.append(_Part(lambda x, t=test: any(t(y) for y in x.values(name) if y is not None),  # type: ignore[misc]
                               False if why else None, (why,) if why else (), need))  # fmt: skip
    if not parts:
        raise Unread(f"{key} has no value")
    whole = _all(parts) if "all" in how else _any(parts)
    return _not(whole) if "neq" in how else whole


def _reference(name: str, other: str, how: set[str], gone: str, need: frozenset[str]) -> _Part:
    def test(x: _Line) -> bool:
        mine = [str(v) if "cased" in how else str(v).lower() for v in x.values(name) if v is not None]
        theirs = [str(v) if "cased" in how else str(v).lower() for v in x.values(other) if v is not None]
        if "contains" in how:
            return any(b in a for a in mine for b in theirs)
        if "startswith" in how:
            return any(a.startswith(b) for a in mine for b in theirs)
        if "endswith" in how:
            return any(a.endswith(b) for a in mine for b in theirs)
        return any(a == b for a in mine for b in theirs)

    return _Part(test, False if gone else None, (gone,) if gone else (), need)


def _keyword(value: Any) -> _Part:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise Unread("a search word that is no text")
    test = _text(str(value), {"contains"})
    return _Part(lambda x: test(x.low))


def _search(held: Any, names: Mapping[str, str]) -> _Part:
    """One named search: a map is all of it, a list is any of it."""
    if isinstance(held, dict):
        if not held:
            raise Unread("a search with nothing in it")
        words = [(k, v) for k, v in held.items() if str(k).partition("|")[0] == ""]
        if words:
            raise Unread("search words with a modifier")
        return _all([_field(k, v, names) for k, v in held.items()])
    if isinstance(held, list):
        if not held:
            raise Unread("a search with nothing in it")
        return _any([_search(x, names) if isinstance(x, dict) else _keyword(x) for x in held])
    return _keyword(held)


class _Condition:
    """The condition of a rule: `not` before `and` before `or`, with brackets, and `1 of` and `all of` a pattern."""

    def __init__(self, text: str, searches: Mapping[str, _Part]) -> None:
        if "|" in text:
            raise Unread("a condition that counts")
        self.words = _WORD.findall(text)
        if len(self.words) > MAX_CONDITION:
            raise Unread("a condition as long as this")
        self.searches = searches
        self.at = 0
        self.part = self.any()
        if self.at != len(self.words):
            raise Unread(f"the condition {text[:80]!r}")

    def peek(self) -> str:
        return self.words[self.at] if self.at < len(self.words) else ""

    def take(self) -> str:
        self.at += 1
        return self.words[self.at - 1] if self.at <= len(self.words) else ""

    def any(self) -> _Part:
        parts = [self.all()]
        while self.peek() == "or":
            self.take()
            parts.append(self.all())
        return _any(parts) if len(parts) > 1 else parts[0]

    def all(self) -> _Part:
        parts = [self.single()]
        while self.peek() == "and":
            self.take()
            parts.append(self.single())
        return _all(parts) if len(parts) > 1 else parts[0]

    def single(self) -> _Part:
        word = self.take()
        if word == "not":
            return _not(self.single())
        if word == "(":
            inner = self.any()
            if self.take() != ")":
                raise Unread("a condition with a bracket that is not closed")
            return inner
        if word in ("1", "any", "all") and self.peek() == "of":
            self.take()
            pattern = self.take()
            names = [n for n in self.searches if not n.startswith("_")] if pattern == "them" else [
                n for n in self.searches if _like([-2 if c == "*" else ord(c) for c in pattern], n)
                and (pattern.startswith("_") or not n.startswith("_"))]  # fmt: skip
            if not names:
                raise Unread(f"`{word} of {pattern}`, which names no search")
            return (_all if word == "all" else _any)([self.searches[n] for n in names])
        if word in self.searches:
            return self.searches[word]
        raise Unread(f"a condition that names {word or 'nothing'!r}, which is no search of the rule")


@dataclass
class Rule:
    """One Sigma rule."""

    name: str
    title: str
    level: str
    #: What tells whether a line is one that it is for, or None where it is not run
    part: _Part | None = None
    unread: str = ""

    @property
    def dead(self) -> tuple[str, ...]:
        """Why it can never fire, or nothing."""
        return (self.part.why or ("its condition is never true",)) if self.part and self.part.always is False else ()

    def hits(self, line: _Line) -> bool:
        """Whether it fires on a line. A pattern that takes too long there ends the rule: it was not run."""
        if self.part is None or self.part.always is False:
            return False
        try:
            return self.part.test(line)
        except re2.Re2Unsupported as exc:
            self.part, self.unread = None, f"one of its patterns takes too long: {exc}"
            return False


def _is_ours(source: Any) -> bool:
    if not isinstance(source, dict) or str(source.get("product", "")).lower() != "kubernetes":
        return False
    return str(source.get("service") or "audit").lower() == "audit"


def rules(files: Sequence[tuple[str, Sequence[Document]]], names: Mapping[str, str]) -> tuple[list[Rule], int]:
    """The rules in the files that are for the audit log, and how many are for something else."""
    out: list[Rule] = []
    others = 0
    for path, docs in files:
        for d in docs:
            o = d.data
            if not isinstance(o, dict) or not ({"detection", "correlation"} & set(o)):
                others += 1
                continue
            title = str(o.get("title") or path)
            r = Rule(str(o.get("id") or o.get("name") or title), title, str(o.get("level") or ""))
            if "correlation" in o:
                r.unread = "it joins several events, and that is not run here"
                out.append(r)
                continue
            if not _is_ours(o.get("logsource")):
                others += 1
                continue
            try:
                r.part = _read(o["detection"], names)
            except Unread as exc:
                r.unread = f"it uses something that is not run here: {exc}"
            out.append(r)
    return out, others


def _read(detection: Any, names: Mapping[str, str]) -> _Part:
    if not isinstance(detection, dict):
        raise Unread("a detection that is no map")
    if "timeframe" in detection:
        raise Unread("a time frame")
    condition = detection.get("condition")
    held = {str(k): _search(v, names) for k, v in detection.items() if k != "condition"}
    lines = [str(c) for c in (condition if isinstance(condition, list) else [condition]) if isinstance(c, str)]
    if not lines:
        raise Unread("a rule without a condition")
    return _any([_Condition(c, held).part for c in lines]) if len(lines) > 1 else _Condition(lines[0], held).part


# ------------------------------------------------------------------------------------------------- the recordings


@dataclass
class Recording:
    id: str
    title: str
    techniques: list[str]
    commands: list[str]
    lines: list[Obj] = field(default_factory=list)
    attack: frozenset[str] = frozenset()


def _data() -> Path:
    return Path(__file__).parent / "data" / "recordings"


def recordings(at: Path | None = None) -> tuple[Obj, list[Recording]]:
    """The recordings that come with kube-noob, or those in a directory, each held to its digest."""
    at = at or _data()
    index = sanitize.loads_bounded((at / "index.json").read_text(encoding="utf-8"))
    out = []
    for r in index["recordings"]:
        out.append(Recording(r["id"], r["title"], r["techniques"], r["commands"],
                             [sanitize.loads_bounded(x) for x in raw(r, at).decode().split("\n") if x],
                             frozenset(r["attack"])))  # fmt: skip
    return index, out


def raw(r: Obj, at: Path) -> bytes:
    with gzip.open(at / r["file"]) as f:
        text = f.read(MAX_RECORDING + 1)
    if len(text) > MAX_RECORDING or hashlib.sha256(text).hexdigest() != r["sha256"]:
        raise ValueError(f"the recording {r['id']} is not the one that kube-noob came with: install it again")
    return text


def export(to: Path) -> list[str]:
    """The recordings as plain files, for any tool."""
    index = sanitize.loads_bounded((_data() / "index.json").read_text(encoding="utf-8"))
    files = {f"{r['id']}.jsonl": raw(r, _data()) for r in index["recordings"]}
    files["index.json"] = (_data() / "index.json").read_bytes()
    for name in ("audit-policy.yaml", "rules.yml", "README.md"):
        files[name] = (_data() / name).read_bytes()
    to.mkdir(parents=True, exist_ok=True)
    if there := [n for n in files if (to / n).exists()]:
        raise FileExistsError(f"{to / there[0]} is there already: give a directory without recordings")
    for name, text in files.items():
        with (to / name).open("xb") as f:
            f.write(text)
    return sorted(files)


# ------------------------------------------------------------------------------------------------- the answer

_LIMITS = [
    "It holds the rules to these recordings and no others: one small cluster, one audit policy, commands of kubectl "
    "and curl. An attack done another way can look different.",
    "A rule is run as it is written. A product that renames fields before it asks needs --map to be judged fairly.",
    "It does not know whether your cluster writes what a rule needs: the audit policy decides that, and many keep no "
    "objects of requests.",
]


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, default=str).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def report(files: Sequence[tuple[str, Sequence[Document]]], names: Mapping[str, str],
           accepted: Iterable[str] = (), at: Path | None = None) -> Obj:  # fmt: skip
    """What the rules see of the recordings."""
    held, others = rules(files, names)
    index, tapes = recordings(at)
    findings: list[Obj] = []
    opened: list[Obj] = []
    attacks: list[Obj] = []
    fired: dict[int, int] = dict.fromkeys(range(len(held)), 0)
    noise: dict[int, int] = dict.fromkeys(range(len(held)), 0)
    ordinary = 0
    for tape in tapes:
        lines = [_Line(x) for x in tape.lines]
        if not tape.attack:
            ordinary += len({x.event.get("auditID") for x in lines})
            for i, r in enumerate(held):
                noise[i] += len({x.event.get("auditID") for x in lines if r.hits(x)})
            continue
        his = [x for x in lines if x.event.get("auditID") in tape.attack]
        seen = [i for i, r in enumerate(held) if any(r.hits(x) for x in his)]
        for i in seen:
            fired[i] += 1
        attacks.append({"id": tape.id, "title": tape.title, "techniques": tape.techniques, "commands": tape.commands,
                        "requests": len(tape.attack), "seenBy": [held[i].title for i in seen]})  # fmt: skip
        if not seen:
            findings.append({"id": "not-seen", "severity": "medium", "objects": [tape.id],
                             "title": f"no rule sees {tape.id}: {tape.title.lower()}"
                             + (f" ({', '.join(tape.techniques)})" if tape.techniques else ""),
                             "how": tape.commands, "acceptAs": f"not-seen={tape.id}"})  # fmt: skip
    for r in held:
        if r.unread:
            opened.append({"what": f"{r.title}: {r.unread}", "acceptAs": f"not-run={_digest(r.name, r.unread)}"})
        elif r.dead:
            findings.append({"id": "never-fires", "severity": "high", "objects": [r.name], "title":
                             f"{r.title} can never fire: {'; '.join(r.dead[:3])}",
                             "acceptAs": f"never-fires={_digest(r.name, r.dead)}"})  # fmt: skip
    if not held:
        opened.append({"what": "no rule in the files is for the Kubernetes audit log (logsource: product kubernetes, "
                       "service audit)"})  # fmt: skip
    told = [{"name": r.name, "title": r.title, "level": r.level, "attacksSeen": fired[i], "ordinaryRequests": noise[i],
             "state": "not-run" if r.unread else "never-fires" if r.dead else "seen" if fired[i] else "silent"}
            for i, r in enumerate(held)]  # fmt: skip
    return _answer(findings, opened, accepted, {
        "recordedOn": {"kubernetes": index["kubernetes"], "date": index["recorded"], "ordinaryRequests": ordinary},
        "rules": told, "rulesForOtherLogs": others, "attacks": attacks, "limits": _LIMITS})  # fmt: skip


def on_a_log(files: Sequence[tuple[str, Sequence[Document]]], names: Mapping[str, str], log: Iterable[str],
             accepted: Iterable[str] = ()) -> Obj:  # fmt: skip
    """What the rules see of a log."""
    from kube_noob import accounts

    held, others = rules(files, names)
    #: What fired it, once for each account that did a thing: the first line of it
    hits: dict[int, dict[tuple[str, str, str], Obj]] = {i: {} for i in range(len(held))}
    count: dict[int, int] = dict.fromkeys(hits, 0)
    there: set[str] = set()

    def each(_: Any, item: Obj) -> None:
        line = _Line(item)
        there.update(item)
        for i, r in enumerate(held):
            if r.hits(line):
                count[i] += 1
                one = _shown(item)
                hits[i].setdefault((one["user"], one["verb"], one["what"]), one)

    read = accounts.read_log(log, each)
    findings: list[Obj] = []
    opened: list[Obj] = []
    for i, r in enumerate(held):
        if r.unread:
            opened.append({"what": f"{r.title}: {r.unread}", "acceptAs": f"not-run={_digest(r.name, r.unread)}"})
        elif r.dead:
            opened.append({"what": f"{r.title} can never fire: {'; '.join(r.dead[:3])}",
                           "acceptAs": f"never-fires={_digest(r.name, r.dead)}"})  # fmt: skip
        elif count[i]:
            level = r.level.lower()
            findings.append({
                "id": "rule-fired", "objects": [r.name], "lines": list(hits[i].values()), "count": count[i],
                "severity": "high" if level in ("high", "critical") else "medium" if level == "medium" else "low",
                "title": f"{r.title}: {count[i]} {'line' if count[i] == 1 else 'lines'}",
                "acceptAs": f"fired={_digest(r.name, sorted(hits[i]))}"})  # fmt: skip
        elif r.part is not None and read.events and (gone := sorted(r.part.needs & _OBJECTS - there)):
            opened.append({"what": f"{r.title} goes by {', '.join(gone)}, and no line of the log has that: the audit "
                           "policy does not keep it", "acceptAs": f"no-objects={_digest(r.name)}"})  # fmt: skip
    if not read.events:
        opened.append({"what": "the log holds no audit event"})
    if read.unread:
        opened.append({"what": f"{read.unread} lines of the log cannot be read", "acceptAs": f"lines={read.unread}"})
    if not held:
        opened.append({"what": "no rule in the files is for the Kubernetes audit log (logsource: product kubernetes, "
                       "service audit)"})  # fmt: skip
    return _answer(findings, opened, accepted, {"events": read.events, "rulesRun": sum(not r.unread for r in held),
                                                "rulesForOtherLogs": others, "limits": _LIMITS[1:]})  # fmt: skip


_OBJECTS = frozenset({"requestObject", "responseObject"})


def _shown(item: Obj) -> Obj:
    def at(*path: str) -> str:
        here: Any = item
        for k in path:
            here = here.get(k) if isinstance(here, dict) else None
        return "" if here is None else str(here)

    what = "/".join(x for x in (at("objectRef", "resource"), at("objectRef", "subresource")) if x) or at("requestURI")
    name = "/".join(x for x in (at("objectRef", "namespace"), at("objectRef", "name")) if x)
    return {"time": at("requestReceivedTimestamp"), "user": at("user", "username"), "verb": at("verb"),
            "what": f"{what} {name}".strip()[:200], "auditID": at("auditID")}  # fmt: skip


_ORDER = ("high", "medium", "low")


def _answer(findings: list[Obj], opened: list[Obj], accepted: Iterable[str], more: Obj) -> Obj:
    from kube_noob.sanitize import visible

    keys = {visible(x["acceptAs"]): x["acceptAs"] for x in (*findings, *opened) if "acceptAs" in x}
    asked = {str(a) for a in accepted}
    take = {keys[a] for a in asked & set(keys)}
    opened += [{"what": f"nothing here is accepted as {a}: give it exactly as the report prints it"}
               for a in sorted(asked - set(keys))]  # fmt: skip
    for f in findings:
        f["accepted"] = f["acceptAs"] in take
    findings.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"]), f["title"]))
    left = [x for x in opened if x.get("acceptAs") not in take]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    out: Obj = clean({
        "verdict": "at-risk" if any(not f["accepted"] for f in findings) else "not-determined" if left else "ok",
        "findings": findings, "notDetermined": left,
        "acceptedUndetermined": [x for x in opened if x.get("acceptAs") in take], **more})  # fmt: skip
    return out


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def listing() -> str:
    """The recordings, for somebody who has no rules yet."""
    index, tapes = recordings()
    lines = [f"{len([t for t in tapes if t.attack])} attacks, recorded on Kubernetes {index['kubernetes']} on "
             f"{index['recorded']}, and one stretch of ordinary work:"]  # fmt: skip
    for t in tapes:
        lines.append(f"  {t.id}: {t.title}" + (f" ({', '.join(t.techniques)})" if t.techniques else ""))
    return "\n".join([*lines, "Run your Sigma rules over them: kube-noob posture detections -r rules/",
                      "Take them for another tool, with a rule for each to start from: "
                      "kube-noob posture detections --export recordings/"])  # fmt: skip


def text(r: Obj) -> str:
    import shlex

    lines = [f"kube-noob posture detections: {r['verdict']}"]
    if "attacks" in r:
        seen = sum(bool(a["seenBy"]) for a in r["attacks"])
        on = r["recordedOn"]
        lines.append(f"  {len(r['rules'])} rules see {seen} of {len(r['attacks'])} attacks, recorded on Kubernetes "
                     f"{on['kubernetes']}")  # fmt: skip
    else:
        lines.append(f"  {r['rulesRun']} rules over {r['events']} audit events")
    if r["rulesForOtherLogs"]:
        lines.append(
            f"  {r['rulesForOtherLogs']} documents are no rules for the Kubernetes audit log and were left out"
        )
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines += [f"    {c}" for c in f.get("how", [])[:_SHOWN]]
        fired = f.get("lines", [])
        lines += [f"    {x['time']} {x['user']} {x['verb']} {x['what']}" for x in fired[:_SHOWN]]
        lines += [f"    and {len(fired) - _SHOWN} more, in --format json"] if len(fired) > _SHOWN else []
        if not f["accepted"]:
            lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    if "attacks" in r:
        lines.append("what the rules see:")
        for a in r["attacks"]:
            if a["seenBy"]:
                more = f" and {len(a['seenBy']) - 3} more" if len(a["seenBy"]) > 3 else ""
                lines.append(f"  {a['id']}: {', '.join(a['seenBy'][:3])}{more}")
        loud = sorted(
            (x for x in r["rules"] if x["ordinaryRequests"]), key=lambda x: (-x["ordinaryRequests"], x["title"])
        )
        if loud:
            lines.append(f"how often they fire on {r['recordedOn']['ordinaryRequests']} requests of ordinary work:")
            lines += [f"  {x['ordinaryRequests']} times: {x['title']}" for x in loud[:10]]
        silent = [x["title"] for x in r["rules"] if x["state"] == "silent"]
        if silent:
            lines.append("rules that no recorded attack is for: " + ", ".join(silent[:10])
                         + (f" and {len(silent) - 10} more" if len(silent) > 10 else ""))  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
