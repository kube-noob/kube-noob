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
#: True, False, or None where the line does not hold what the test asks for
Test = Callable[["_Line"], bool | None]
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
MAX_PARTS = 1000
_WORD = re.compile(r"\s*(\(|\)|[^\s()]+)")
_SHOWN = 5


NO_OBJECT = "the audit policy does not keep the object of that request"
OBJECT_GONE = "the object of that request is not in the event: it was too large, or it cannot be read"


class Unread(Exception):
    """Something in a rule that is not read here, so the rule is not run."""


# ------------------------------------------------------------------------------------------------- one line


class _Line:
    """An audit event, and what a rule asks it. An audit policy keeps the objects of some requests and not of others, so
    where an object may have been there and was not kept, what a rule asks of it is not known. The API server also takes
    the objects out of an event that is too large, and says so, and a client can send one that nobody can read.
    ``whole`` takes the event for all there is."""

    def __init__(self, event: Obj, whole: bool = False) -> None:
        self.event = event
        level, notes = event.get("level"), event.get("annotations")
        self.cut = isinstance(notes, dict) and (
            str(notes.get("audit.k8s.io/truncated")).lower() == "true" or sanitize.UNREADABLE in notes)  # fmt: skip
        asked = level in ("Request", "RequestResponse") and not self.cut
        self.lost = set() if whole else {
            k for k, kept in (("requestObject", asked or str(event.get("verb")) in _READS),
                              ("responseObject", level == "RequestResponse" and not self.cut))
            if not kept and event.get(k) is None}  # fmt: skip

    @cached_property
    def low(self) -> str:
        return _json(self.event).lower()

    def unknown(self, path: str) -> bool:
        return path.partition(".")[0] in self.lost

    def values(self, path: str) -> list[Any]:
        """What stands at a dotted path and is not null: every value, where a list is on the way or at its end."""
        return [v for v in _values(self.event, path.split("."), True) if v is not None]

    def has(self, path: str) -> bool:
        return any(True for _ in _values(self.event, path.split("."), False))


class _Verb(_Line):
    """A request of which the verb is known and nothing else."""

    def __init__(self, verb: str) -> None:
        super().__init__({"verb": verb})
        self.lost = {"requestObject"}  # and so no search word is said not to be there

    def unknown(self, path: str) -> bool:
        return path != "verb"


_READS = frozenset({"get", "list", "watch"})


def _json(v: Any) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def _plain(v: Any) -> str:
    """A value as the log has it: `true`, and not as Python writes it."""
    return v if isinstance(v, str) else _json(v) if isinstance(v, (bool, dict, list)) else str(v)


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
    #: The fields that it goes by
    fields: frozenset[str] = frozenset()
    #: The same as a tree, for whoever writes it down in another language (`kube_noob.queries`)
    tree: tuple[Any, ...] = ()


def _joined(parts: Sequence[_Part], every: bool) -> _Part:
    """All of the parts, or any of them. One that is known decides the whole, or all of them do."""

    def whole(known: Iterable[bool | None]) -> bool | None:
        open_ = False
        for k in known:
            if k is not None and k is not every:
                return k
            open_ = open_ or k is None
        return None if open_ else every

    always = whole(p.always for p in parts)
    why = tuple(dict.fromkeys(w for p in parts if p.always is always for w in p.why)) if always is not None else ()
    return _Part(lambda x: whole(p.test(x) for p in parts), always, why,
                 frozenset().union(*(p.fields for p in parts)),
                 ("all" if every else "any", *(p.tree for p in parts)))  # fmt: skip


def _all(parts: Sequence[_Part]) -> _Part:
    return _joined(parts, True)


def _any(parts: Sequence[_Part]) -> _Part:
    return _joined(parts, False)


def _turned(v: bool | None) -> bool | None:
    return None if v is None else not v


def _not(p: _Part) -> _Part:
    return _Part(lambda x: _turned(p.test(x)), _turned(p.always), p.why, p.fields, ("not", p.tree))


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
    return lambda v: _like(pattern, _plain(v) if cased else _plain(v).lower())


def _regex(value: Any, how: set[str]) -> Callable[[Any], bool]:
    flags = "".join(f for f, names in (("i", {"i", "ignorecase"}), ("m", {"m", "multiline"}), ("s", {"s", "dotall"}))
                    if how & names)  # fmt: skip
    pattern = f"(?{flags}){value}" if flags else str(value)
    try:
        re2.compiled(pattern)
    except (re2.Re2Error, re2.Re2Unsupported) as exc:
        raise Unread(f"the regular expression {str(value)[:80]!r}: {exc}") from exc
    return lambda v: re2.matches(pattern, _plain(v))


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
    n: int | float
    try:
        n = value if isinstance(value, int) and not isinstance(value, bool) else float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise Unread(f"{how} takes a number, and not {str(value)[:60]!r}") from exc
    tests: dict[str, Callable[[Any], bool]] = {
        "lt": lambda x: x < n, "lte": lambda x: x <= n, "gt": lambda x: x > n, "gte": lambda x: x >= n}  # fmt: skip
    test = tests[how]
    return lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and test(v)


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


def _place(name: str, added: Iterable[str] = ()) -> str:
    """Why no audit event has a field, or "" where one may. ``added`` is what the log at hand has besides."""
    first, _, rest = name.partition(".")
    if any(name == a or name.startswith(f"{a}.") for a in added):
        return ""
    if first not in FIELDS:
        near = next((k for k in FIELDS if k.lower() == first.lower()), "")
        return f"no audit event has a field {name}" + (f": it is called {near}" if near else "")
    below = FIELDS[first]
    if below is None or not rest or rest.partition(".")[0] in below:
        return ""
    return f"no audit event has a field {name}"


_STEP = re.compile(r"[\[{][^\]}]*[\]}]")


class _Names:
    """What a product calls the fields, and where they are in the event. ``skip`` is a field that is not asked about,
    and ``added`` are fields that whoever ships the log put beside those of the event."""

    def __init__(self, given: Mapping[str, str], skip: str = "", added: Iterable[str] = ()) -> None:
        self.given, self.skip, self.added = given, skip, frozenset(added)
        self.used: set[str] = set()

    def of(self, name: str) -> str:
        out = name
        if name in self.given:
            self.used.add(name)
            out = self.given[name]
        else:
            for old in sorted((k for k in self.given if k.endswith(".") and name.startswith(k)), key=len, reverse=True)[
                :1
            ]:
                self.used.add(old)
                out = self.given[old] + name.removeprefix(old)
        if set("[]{}") & set(out):
            short = _STEP.sub("", out)
            raise Unread(
                f"the field {out[:80]}, which steps into a list with brackets: leave them out, as {short[:80]}"
            )
        return out


def _asks(name: str, gone: str, test: Callable[[_Line], bool], *what: Any) -> _Part:
    """A test of one field. No event has one that is ``gone``."""

    def of(x: _Line) -> bool | None:
        return None if x.unknown(name) else test(x)

    return _Part(of, False if gone else None, (gone,) if gone else (), frozenset({name}), (what[0], name, *what[1:]))


def _some(name: str, test: Callable[[Any], bool]) -> Callable[[_Line], bool]:
    return lambda x: any(test(v) for v in x.values(name))


def _field(key: str, values: Any, names: _Names) -> _Part:
    name, *mods = str(key).split("|")
    how = {str(m).lower() for m in mods}
    if strange := sorted(how - _KNOWN):
        raise Unread(f"the modifier {strange[0]}")
    name = names.of(name)
    if name == names.skip:
        return _Part(lambda x: True, tree=("all",))
    gone = _place(name, names.added)
    if "exists" in how:
        if not isinstance(values, bool):
            raise Unread(f"{key} takes true or false")
        there = _asks(name, gone, lambda x: x.has(name), "there")
        return there if values else _not(there)
    held = values if isinstance(values, list) else [values]
    parts = []
    for v in held:
        if v is None:
            parts.append(_not(_asks(name, gone, lambda x: bool(x.values(name)), "there")))
        elif "fieldref" in how:
            other = names.of(str(v))
            parts.append(_reference(name, other, how, gone or _place(other, names.added)))
        else:
            why = gone
            if not why and name in _NUMBERS and isinstance(v, str) and not how and not re.fullmatch(r"[\d*?]+", v):
                why = f"{name} is a number, and never {v[:40]!r}"
            parts.append(_asks(name, why, _some(name, _one(v, how)), "is", v, frozenset(how - {"all", "neq"})))
    if not parts:
        raise Unread(f"{key} has no value")
    whole = _all(parts) if "all" in how else _any(parts)
    return _not(whole) if "neq" in how else whole


def _reference(name: str, other: str, how: set[str], gone: str) -> _Part:
    def said(x: _Line, path: str) -> list[str]:
        return [_plain(v) if "cased" in how else _plain(v).lower() for v in x.values(path)]

    def test(x: _Line) -> bool | None:
        if x.unknown(name) or x.unknown(other):
            return None
        pairs = [(a, b) for a in said(x, name) for b in said(x, other)]
        if "contains" in how:
            return any(b in a for a, b in pairs)
        if "startswith" in how:
            return any(a.startswith(b) for a, b in pairs)
        if "endswith" in how:
            return any(a.endswith(b) for a, b in pairs)
        return any(a == b for a, b in pairs)

    return _Part(test, False if gone else None, (gone,) if gone else (), frozenset({name, other}),
                 ("cannot", "a field that is held to another field"))  # fmt: skip


def _keyword(value: Any) -> _Part:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise Unread("a search word that is no text")
    word = _text(str(value), {"contains"})
    return _Part(lambda x: word(x.low) or (None if "requestObject" in x.lost else False),
                 tree=("cannot", "a search word without a field"))  # fmt: skip


def _search(held: Any, names: _Names) -> _Part:
    """One named search: a map is all of it, a list is any of it."""
    if isinstance(held, dict):
        if not held:
            raise Unread("a search with nothing in it")
        parts = []
        for k, v in held.items():
            if str(k) == "|all" and isinstance(v, list) and v:
                parts.append(_all([_keyword(x) for x in v]))
            elif str(k).startswith("|"):
                raise Unread("search words with a modifier")
            else:
                parts.append(_field(k, v, names))
        return _all(parts)
    if isinstance(held, list):
        if not held:
            raise Unread("a search with nothing in it")
        if len(held) > MAX_PARTS:
            raise Unread(f"a search of more than {MAX_PARTS} parts")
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
    detection: Any = None
    #: What tells whether a line is one that it is for, or None where it is not run
    part: _Part | None = None
    unread: str = ""
    #: What another rule may call it by: its id, and its name
    handles: frozenset[str] = frozenset()

    @property
    def dead(self) -> tuple[str, ...]:
        """Why it can never fire, or nothing."""
        return (self.part.why or ("its condition is never true",)) if self.part and self.part.always is False else ()

    def on(self, line: _Line) -> bool | None:
        """Whether it fires on a line, or None where the line does not hold what it asks for. A pattern that takes too
        long there ends the rule: it was not run."""
        if self.part is None:
            return False
        try:
            return self.part.test(line)
        except re2.Re2Unsupported as exc:
            self.part, self.unread = None, f"one of its patterns takes too long: {exc}"
            return False


def _is_ours(source: Any) -> bool | None:
    """Whether a rule is for the audit log, or None where that is not clear."""
    if not isinstance(source, dict):
        return None
    product, service, kind = (str(source.get(k) or "").lower() for k in ("product", "service", "category"))
    if "kubernetes" not in (product, kind):
        near = {product, kind} & {"k8s", "kube", "openshift", "eks", "aks", "gke"} or re.search("k8s|kube", service)
        return None if near and "audit" in service else False
    return True if "audit" in service or not service else None


def _merged(under: Any, over: Any) -> Any:
    if isinstance(under, dict) and isinstance(over, dict):
        return {**under, **{k: _merged(under[k], v) if k in under else v for k, v in over.items()}}
    return over


def _handle(name: Any) -> str:
    """An id or a name as rules refer to it: an id is the same however it is written."""
    bare = str(name).lower().strip("{}").replace("-", "")
    return bare if re.fullmatch("[0-9a-f]{32}", bare) else str(name)


def _whole(docs: Sequence[Document]) -> Iterator[tuple[Any, str]]:
    """The rules of one file, and what is wrong with each. `action: global` is laid over the rules that follow, up to
    the next one or a `reset`, and `repeat` is the document before with something else in it. A filter or a correlation
    is given nothing."""
    everywhere: Obj = {}
    last: Obj = {}
    ill = wrong = ""  # with the one, and with the other
    first = False  # whether the document before was the global one, which a `repeat` then changes
    for d in docs:
        o = d.data
        if not isinstance(o, dict):
            yield o, ""
            continue
        twice = [".".join(map(str, path)) for path, _ in d.duplicate_keys]
        said = f"it gives {twice[0]} twice, and only one of them can count" if twice else ""
        action, rest = o.get("action"), {k: v for k, v in o.items() if k != "action"}
        if action == "global":
            everywhere, ill = last, wrong = rest, said
            first = True
        elif action == "reset":
            everywhere, ill, first = {}, "", False
        elif action == "repeat":
            last, wrong = _merged(last, rest), wrong or said
            if first:
                everywhere, ill = last, wrong
            yield last, wrong
        elif (
            action is not None
            and str(action).lower() not in ("global", "reset", "repeat")
            and not ({"detection", "logsource", "correlation", "filter"} & set(o))
        ):
            yield rest, ""  # some other file with a key of that name
        elif action is not None:
            yield {"detection": None, **rest}, f"it has the action {str(action)[:40]!r}, which Sigma does not know"
        elif "correlation" in o or "filter" in o:
            yield o, said
        else:
            last, wrong, first = _merged(o, everywhere), said or ill, False
            yield last, wrong


def rules(files: Sequence[tuple[str, Sequence[Document]]], names: _Names) -> tuple[list[Rule], int]:
    """The rules in the files that are for the audit log, and how many documents are something else."""
    out: list[Rule] = []
    others = 0
    feeds: dict[str, str] = {}
    foreign: set[str] = set()
    joins: list[tuple[Rule, set[str]]] = []
    for path, docs in files:
        for o, wrong in _whole(docs):
            if not isinstance(o, dict) or not {"detection", "correlation", "filter"} & set(o):
                others += 1
                continue
            title = str(o.get("title") or path)
            r = Rule(str(o.get("id") or o.get("name") or title), title, str(o.get("level") or ""), o.get("detection"),
                     handles=frozenset(_handle(o[k]) for k in ("id", "name") if o.get(k)))  # fmt: skip
            if "correlation" in o or "filter" in o:
                kind = "correlation" if "correlation" in o else "filter"
                held = o[kind] if isinstance(o[kind], dict) else {}
                named = held.get("rules")
                about = {_handle(x) for x in (named if isinstance(named, list) else [named]) if x}
                r.unread = "it joins several events, and that is not run here"
                if kind == "filter":
                    r.unread = "it is a filter that takes something out of other rules, and that is not done here"
                joins.append((r, about))
                if kind == "correlation" and not held.get("generate", o.get("generate")):
                    feeds.update(dict.fromkeys(about, title))
                continue
            ours = _is_ours(o.get("logsource"))
            if ours is False:
                others += 1
                foreign |= r.handles
                continue
            if wrong:
                r.unread = wrong
            elif ours is None:
                r.unread = f"its logsource does not say that it is for the audit log: {_json(o.get('logsource'))[:120]}"
            else:
                try:
                    r.part = _read(o["detection"], names)
                except Unread as exc:
                    r.unread = f"it uses something that is not run here: {exc}"
            out.append(r)
    for r in out:  # a correlation may stand after the rules that it joins
        if (by := sorted(r.handles & set(feeds))) and not r.unread:
            r.part, r.unread = None, _FEEDS.format(feeds[by[0]])
    while gone := [j for j in joins if j[1] and j[1] <= foreign]:  # one may join others that join rules
        others += len(gone)
        foreign |= {h for r, _ in gone for h in r.handles}
        joins = [j for j in joins if j not in gone]
    return out + [r for r, _ in joins], others


_FEEDS = "it only feeds {}, which joins several events and is not run here"


def _read(detection: Any, names: _Names) -> _Part:
    if not isinstance(detection, dict):
        raise Unread("a detection that is no map")
    if "timeframe" in detection:
        raise Unread("a time frame")
    if len(detection) > MAX_PARTS:
        raise Unread(f"a detection of more than {MAX_PARTS} searches")
    condition = detection.get("condition")
    held = {str(k): _search(v, names) for k, v in detection.items() if k != "condition"}
    given = condition if isinstance(condition, list) else [condition]
    lines = [c for c in given if isinstance(c, str)]
    if not lines or len(lines) != len(given) or len(lines) > MAX_CONDITION:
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


def own_rules() -> str:
    """The rules that come with the recordings."""
    return (_data() / "rules.yml").read_text(encoding="utf-8")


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
_LOG_LIMITS = [
    "It sees only what the audit policy wrote: a request that the policy does not log at all is not in the log, and "
    "nothing in the log says so.",
    "A search word is looked for in what the log holds: it is not said when the answer of the API server, which most "
    "policies leave out, could have held it.",
    _LIMITS[1],
]


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, default=str).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _not_run(held: Sequence[Rule]) -> list[Obj]:
    out = [{"what": f"{r.title}: {r.unread}", "acceptAs": f"not-run={_digest(r.name, r.unread)}"}
           for r in held if r.unread]  # fmt: skip
    if not held:
        out.append({"what": "no rule in the files is for the Kubernetes audit log (logsource: product kubernetes, "
                    "service audit)"})  # fmt: skip
    return out


def _almost(r: Rule, given: Mapping[str, str], tapes: Sequence[tuple[Recording, list[_Line]]]) -> dict[str, str]:
    """The attacks that a rule would see but for one field, each with what it asks for and what was there."""
    out: dict[str, str] = {}
    # Without what it is about it is another rule.
    for name in sorted((r.part.fields if r.part else frozenset()) - {"objectRef.resource", "objectRef.subresource"}):
        try:
            loose = Rule(r.name, r.title, r.level, part=_read(r.detection, _Names(given, skip=name)))
        except Unread:
            continue
        seen = [(t.id, hit) for t, his in tapes if (hit := [x for x in his if loose.on(x)])]
        if 0 < len(seen) <= _FEW and not loose.unread:
            for tape, hit in seen:
                was = sorted({_plain(v)[:60] for x in hit for v in x.values(name)})
                out.setdefault(
                    tape, f"{r.title} would see it but for {name}, which is {' or '.join(was[:3]) or 'not there'}"
                )
    return out


_FEW = 2


def report(files: Sequence[tuple[str, Sequence[Document]]], given: Mapping[str, str],
           accepted: Iterable[str] = (), at: Path | None = None) -> Obj:  # fmt: skip
    """What the rules see of the recordings."""
    from kube_noob import limits

    names = _Names(given)
    held, others = rules(files, names)
    index, tapes = recordings(at)
    findings: list[Obj] = []
    attacks: list[Obj] = []
    fired: dict[int, int] = dict.fromkeys(range(len(held)), 0)
    noise: dict[int, int] = dict.fromkeys(range(len(held)), 0)
    ordinary: list[_Line] = [_Line(x) for t in tapes if not t.attack for x in t.lines]
    his = [(t, [_Line(x) for x in t.lines if x.get("auditID") in t.attack]) for t in tapes if t.attack]
    seen: dict[str, list[int]] = {t.id: [] for t, _ in his}
    maybe: dict[str, list[int]] = {t.id: [] for t, _ in his}
    for i, r in enumerate(held):
        for t, lines in his:
            limits.check_time("running the rules over the recordings")
            said = {r.on(x) for x in lines}
            fired[i] += True in said
            seen[t.id] += [i] if True in said else []
            maybe[t.id] += [i] if None in said and True not in said else []
        noise[i] = len({x.event.get("auditID") for x in ordinary if r.on(x)})
        if r.unread:  # one of its patterns took too long somewhere: what it saw until then is no answer
            fired[i] = noise[i] = 0
            for hits in (*seen.values(), *maybe.values()):
                hits[:] = [x for x in hits if x != i]
    close: dict[str, list[str]] = {}
    for i, r in enumerate(held):
        if not fired[i] and not r.dead:
            for tape, what in _almost(r, given, his).items():
                close.setdefault(tape, []).append(what)
    unrun = any(r.unread for r in held)
    for t, _ in his:
        attacks.append({"id": t.id, "title": t.title, "techniques": t.techniques, "commands": t.commands,
                        "requests": len(t.attack), "seenBy": [held[i].title for i in seen[t.id]]})  # fmt: skip
        if not seen[t.id]:
            hints = [f"{held[i].title} asks for what this recording does not keep: the object of the request"
                     for i in maybe[t.id]] + close.get(t.id, [])  # fmt: skip
            findings.append({"id": "not-seen", "severity": "medium", "objects": [t.id],
                             "title": f"no rule {'that was run ' if unrun else ''}sees {t.id}: {t.title}"
                             + (f" ({', '.join(t.techniques)})" if t.techniques else ""),
                             "how": t.commands, "almost": hints, "acceptAs": f"not-seen={t.id}"})  # fmt: skip
    for r in held:
        if r.dead:
            findings.append({"id": "never-fires", "severity": "high", "objects": [r.name], "title":
                             f"{r.title} can never fire: {'; '.join(r.dead[:3])}",
                             "acceptAs": f"never-fires={_digest(r.name, r.dead)}"})  # fmt: skip
    told = [{"name": r.name, "title": r.title, "level": r.level, "attacksSeen": fired[i], "ordinaryRequests": noise[i],
             "state": "not-run" if r.unread else "never-fires" if r.dead else "seen" if fired[i] else "silent"}
            for i, r in enumerate(held)]  # fmt: skip
    return _answer(findings, _not_run(held), accepted, {
        "recordedOn": {"kubernetes": index["kubernetes"], "date": index["recorded"],
                       "ordinaryRequests": len({x.event.get("auditID") for x in ordinary})},
        "rules": told, "otherDocuments": others, "attacks": attacks, "mapsNotUsed": sorted(set(given) - names.used),
        "limits": _LIMITS})  # fmt: skip


def on_a_log(files: Sequence[tuple[str, Sequence[Document]]], given: Mapping[str, str], log: Iterable[str],
             accepted: Iterable[str] = ()) -> Obj:  # fmt: skip
    """What the rules see of a log."""
    from kube_noob import accounts, limits
    from kube_noob.containment import runtime

    names = _Names(given)
    held, others = rules(files, names)
    #: What fired it, once for each account that did a thing: the first line of it
    hits: dict[int, dict[str, Obj]] = {i: {} for i in range(len(held))}
    #: What is not known, apart for a policy that keeps no object and for an event that was cut for its size
    dark: dict[tuple[int, bool], dict[str, Obj]] = {(i, cut): {} for i in range(len(held)) for cut in (False, True)}
    count: dict[int, int] = dict.fromkeys(hits, 0)
    blind: dict[tuple[int, bool], int] = dict.fromkeys(dark, 0)
    there: set[str] = set()

    def each(_: Any, item: Obj) -> None:
        line = _Line(item)
        there.update(item)
        for i, r in enumerate(held):
            said = r.on(line)
            if said is not False:
                one = _shown(item)
                who = _digest(one["user"], one["actingAs"], one["verb"], one["what"])
                if said:
                    count[i] += 1
                    hits[i].setdefault(who, one)
                else:
                    blind[i, line.cut] += 1
                    ref = item.get("objectRef")  # the API server gives some a name only after it wrote this
                    single = "" if isinstance(ref, dict) and ref.get("name") else one["auditID"]
                    about = (who, single) if line.cut else (one["verb"], one["of"])
                    dark[i, line.cut].setdefault(_digest(*about), one)

    read = accounts.read_log(limits.timed_lines(log, "running the rules over the log"), each)
    findings: list[Obj] = []
    opened = _not_run(held)
    for i, r in enumerate(held):
        if count[i]:
            level = r.level.lower()
            findings.append({
                "id": "rule-fired", "objects": [r.name], "lines": list(hits[i].values()), "count": count[i],
                "severity": "high" if level in ("high", "critical") else "medium" if level == "medium" else "low",
                "title": f"{r.title}: {_count(count[i], 'line')}",
                "acceptAs": f"fired={_digest(r.name, sorted(hits[i]))}"})  # fmt: skip
        elif dead := _dead(r, given, there):
            opened.append({"what": f"{r.title} can never fire: {'; '.join(dead[:3])}",
                           "acceptAs": f"never-fires={_digest(r.name, dead)}"})  # fmt: skip
        for cut, key, why in (
            (False, "no-object", NO_OBJECT),
            (True, "cut", OBJECT_GONE)):  # fmt: skip
            if blind[i, cut]:
                some = next(iter(dark[i, cut].values()))
                opened.append({"what": f"{r.title}: not known for {_count(blind[i, cut], 'line')}, such as "
                               f"{some['verb']} {some['what']} by {some['user']}, because {why}",
                               "acceptAs": f"{key}={_digest(r.name, sorted(dark[i, cut]))}"})  # fmt: skip
    if runtime._ADMIN_ONLY in read.notes:
        reads = [r for r in held if any(r.on(_Verb(v)) is not False for v in ("get", "list"))]
        if reads:
            opened.append({
                "what": "the log is AKS's kube-audit-admin, which leaves out every get and list (export kube-audit), "
                f"and {_count(len(reads), 'rule')} can be about one: {'; '.join(sorted(r.title for r in reads))}",
                "acceptAs": f"no-reads={_digest(sorted(r.name for r in reads))}"})  # fmt: skip
    if "page" in read.notes:
        opened.append({"what": "the log is one page of a longer answer (it carries a next token): the rest is not in "
                       "it", "acceptAs": "one-page"})  # fmt: skip
    if not read.events:
        opened.append({"what": "the log holds no audit event"})
    if read.unread:
        opened.append({"what": f"{_count(read.unread, 'line')} of the log cannot be read",
                       "acceptAs": f"lines={read.unread}"})  # fmt: skip
    return _answer(findings, opened, accepted, {
        "events": read.events, "rulesRun": sum(not r.unread for r in held), "otherDocuments": others,
        "mapsNotUsed": sorted(set(given) - names.used), "limits": _LOG_LIMITS})  # fmt: skip


def _dead(r: Rule, given: Mapping[str, str], there: set[str]) -> tuple[str, ...]:
    """Why a rule can never fire on this log, or nothing. Whoever ships a log can add fields to it."""
    if not r.dead or not there - set(FIELDS):
        return r.dead
    return Rule(r.name, r.title, r.level, part=_read(r.detection, _Names(given, added=there - set(FIELDS)))).dead


def _count(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


def _shown(item: Obj) -> Obj:
    def at(*path: str) -> str:
        here: Any = item
        for k in path:
            here = here.get(k) if isinstance(here, dict) else None
        return "" if here is None else _plain(here)

    of = "/".join(x for x in (at("objectRef", "resource"), at("objectRef", "subresource")) if x) or at("requestURI")
    name = "/".join(x for x in (at("objectRef", "namespace"), at("objectRef", "name")) if x)
    acts = " in ".join(x for x in (at("impersonatedUser", "username"), at("impersonatedUser", "groups")) if x)
    return {"user": at("user", "username"), "actingAs": acts, "verb": at("verb"), "of": of,
            "what": f"{of} {name}".strip(), "time": at("requestReceivedTimestamp"),
            "auditID": at("auditID")}  # fmt: skip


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
        lines.append(f"  {_count(len(r['rules']), 'rule')}, and {seen} of {len(r['attacks'])} attacks are seen, "
                     f"recorded on Kubernetes {on['kubernetes']}")  # fmt: skip
    else:
        lines.append(f"  {_count(r['rulesRun'], 'rule')} over {_count(r['events'], 'audit event')}")
    if n := r["otherDocuments"]:
        lines.append(f"  left out: {_count(n, 'document')} that {'is' if n == 1 else 'are'} no rule for the Kubernetes "
                     "audit log")  # fmt: skip
    if r["mapsNotUsed"]:
        lines.append(f"  no rule has the field that --map names: {', '.join(r['mapsNotUsed'])}")
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines += [f"    {c}" for c in f.get("how", [])[:_SHOWN]]
        lines += [f"  almost: {x}" for x in f.get("almost", [])[:_SHOWN]]
        fired = f.get("lines", [])
        lines += [f"    {x['time']} {x['user']}{' acting as ' + x['actingAs'] if x['actingAs'] else ''} {x['verb']} "
                  f"{x['what'][:200]}" for x in fired[:_SHOWN]]  # fmt: skip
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
            lines += [f"  {_count(x['ordinaryRequests'], 'time')}: {x['title']}" for x in loud[:10]]
        silent = [x["title"] for x in r["rules"] if x["state"] == "silent"]
        if silent:
            lines.append("rules that fire on none of the recorded attacks: " + ", ".join(silent[:10])
                         + (f" and {len(silent) - 10} more" if len(silent) > 10 else ""))  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
