"""``kube-noob posture queries``: rules for the audit log as queries for where the log is kept (G684).

A rule that sees an attack in a file does nothing for a cluster whose log is in Loki or in Elasticsearch. This writes
rules, those that come with kube-noob or your own, as LogQL alerts and as Elasticsearch and OpenSearch queries. CI puts
the recorded attacks into a real Loki, Elasticsearch and OpenSearch and holds each query to finding the same requests as
the rule itself. What cannot be said in the other language is not written, and named.

A query is only as good as the index it runs on. Elasticsearch leaves a value that is longer than ``ignore_above`` out
of the index and says nothing, and cuts a ``text`` field into words, so a right query finds nothing there. With
``--mapping`` the index is read as well, and which rule cannot fire on it is said before an attacker finds out.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

import yaml

from kube_noob import detections as sigma
from kube_noob import re2
from kube_noob.errors import ConfigError
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Tree = tuple[Any, ...]
KINDS = ("loki", "elastic")
SELECTOR = '{log_type="audit"}'
#: The lists among the fields of an audit event itself. What stands in the objects is not known by its name.
_LISTS = {"sourceIPs", "user.groups", "impersonatedUser.groups"}
#: Fields of the event that hold others, and no text of their own
_HOLDERS = {"user", "user.extra", "impersonatedUser", "impersonatedUser.extra", "objectRef", "responseStatus",
            "responseStatus.metadata", "responseStatus.details", "annotations", "requestObject", "responseObject",
            "authenticationMetadata"}  # fmt: skip
#: Holders in which a key may have dots in it, so that what follows is one key
_FREE = ("user.extra", "impersonatedUser.extra", "annotations")
_KEYED = {"annotations", "labels", "data", "stringData", "nodeSelector", "matchLabels", "extra"}
#: Fields as long as whoever asks wants them to be
_LONG = ("requestURI", "userAgent")
#: What the mapping that is offered keeps as a time, for the store's own views
_TIMES = {"requestReceivedTimestamp": "date"}
_WORD = re.compile(r"[A-Za-z0-9_.:-]{4,}")
_PLAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: What stands around each value of a list in a label, and any text within one value
_FROM, _TO, _IN = "\\x02", "\\x03", "[^\\x02\\x03]"


class Cannot(Exception):
    """Something in a rule that the other language does not have, or that would mean something else there."""


def _steps(path: str) -> list[str]:
    """A path as the keys that it goes through."""
    for free in _FREE:
        if path.startswith(f"{free}."):
            return [*free.split("."), path[len(free) + 1 :]]
    parts = path.split(".")
    for i, part in enumerate(parts[:-1]):
        if i and part in _KEYED:
            return [*parts[: i + 1], ".".join(parts[i + 1 :])]
    return parts


def _is_list(path: str) -> bool:
    return path in _LISTS or path.startswith(("user.extra.", "impersonatedUser.extra."))


def _in_an_object(path: str) -> bool:
    return path.startswith(("requestObject.", "responseObject.", "responseStatus.details."))


def _checked(path: str, value: Any, how: frozenset[str]) -> None:
    """A test that would mean something else in a store that knows a value only as text."""
    if path in _HOLDERS:
        raise Cannot(f"{path} holds other fields, and a store has no text of it: ask for one of them")
    if "cidr" in how:
        raise Cannot("a network that an address is held to")
    if _in_an_object(path) or path in sigma._NUMBERS:
        return
    if isinstance(value, (bool, int, float)) and not how:
        raise Cannot(f"{path} is a text, and is asked for {value!r}")
    if how & {"lt", "lte", "gt", "gte"}:
        raise Cannot(f"{path} is a text, and is asked whether it is more or less than something")


def _said(value: Any) -> str:
    return "true" if value is True else "false" if value is False else str(
        value.isoformat() if hasattr(value, "isoformat") else value)  # fmt: skip


def _pattern(value: Any, how: frozenset[str]) -> list[int]:
    """What a value asks for, as `detections._pieces` has it: -2 for any text and -1 for any character."""
    if isinstance(value, (bool, int, float)) and not how & {"contains", "startswith", "endswith"}:
        return [ord(c) for c in _said(value)]
    out = sigma._pieces(_said(value))
    if how & {"contains", "endswith"}:
        out = [-2, *out]
    if how & {"contains", "startswith"}:
        out = [*out, -2]
    return [c for i, c in enumerate(out) if c != -2 or i == 0 or out[i - 1] != -2]


def _simple(tree: Tree) -> Tree:
    """The same without a list of one, and without a list in a list of its kind."""
    if tree[0] == "not":
        inner = _simple(tree[1])
        return inner[1] if inner[0] == "not" else ("not", inner)
    if tree[0] not in ("all", "any"):
        return tree
    parts: list[Tree] = []
    for x in map(_simple, tree[1:]):
        parts += x[1:] if x[0] == tree[0] else [x]
    return parts[0] if len(parts) == 1 else (tree[0], *dict.fromkeys(parts))


def _leaves(tree: Tree) -> Iterator[Tree]:
    if tree[0] in ("all", "any", "not"):
        for x in tree[1:]:
            yield from _leaves(x)
    else:
        yield tree


# ------------------------------------------------------------------------------------------------- Loki


def _go(c: int, some: str = ".") -> str:
    """One character in a regular expression of Go, in a text between backticks."""
    if c < 0:
        return f"{some}*" if c == -2 else some
    ch = chr(c)
    return ch if ch.isalnum() and c < 128 else f"\\x{{{c:x}}}" if c < 32 or c > 126 or ch == "`" else (
        ch if ch in " _-/:,=%&@~#<>;!\"'" else f"\\{ch}")  # fmt: skip


def _way(steps: Sequence[str], name: str) -> str:
    """The templates that go down one path, and write each value that is there between two marks, which are taken out
    of the values: whoever sends the request would hide in one that has them. A whole number is written as one: Go has
    1000650000, a user of OpenShift, as 1.00065e+09."""
    listed, mapped = ('eq (printf "%.1s" (printf "%T" .)) "["', 'eq (printf "%.1s" (printf "%T" .)) "m"')
    out = ""
    for i, step in enumerate(steps):
        if '"' in step or "\\" in step or "`" in step or not step.isprintable():
            raise Cannot(f"a field by the name {step[:60]!r}")
        out += (f'{{{{define "{name}{i}"}}}}{{{{if {listed}}}}}{{{{range .}}}}{{{{template "{name}{i}" .}}}}{{{{end}}}}'
                f'{{{{else if {mapped}}}}}{{{{template "{name}{i + 1}" (index . "{step}")}}}}{{{{end}}}}{{{{end}}}}'
                )  # fmt: skip
    last = f"{name}{len(steps)}"
    return (f'{out}{{{{define "{last}"}}}}{{{{if {listed}}}}}{{{{range .}}}}{{{{template "{last}" .}}}}{{{{end}}}}'
            f'{{{{else if ne (printf "%T" .) "<nil>"}}}}{{{{"{_FROM}"}}}}{{{{if eq (printf "%T" .) "string"}}}}'
            f'{{{{regexReplaceAll "[{_FROM}{_TO}]" . "\\x01"}}}}{{{{else if ne (printf "%T" .) "float64"}}}}{{{{.}}}}'
            '{{else if eq (printf "%f" .) (printf "%.0f.000000" .)}}{{printf "%.0f" .}}{{else}}{{.}}{{end}}'
            f'{{{{"{_TO}"}}}}{{{{end}}}}{{{{end}}}}')  # fmt: skip


_SIGNS = {"lt": ("<", ">="), "lte": ("<=", ">"), "gt": (">", "<="), "gte": (">=", "<")}
_TEST = re.compile(r"(\w+[=!]~`\(\?i?s\)\^\(\?:)([^`]*)\)\$`")


def _one_pattern(parts: Sequence[str]) -> list[str]:
    """Several patterns for one label as one: any of them, or, where they are turned round, none of them."""
    out: dict[str, list[str]] = {}
    for x in parts:
        found = _TEST.fullmatch(x)
        out.setdefault(found[1] if found else x, []).append(found[2] if found else "")
    return [f"{k}{'|'.join(v)})$`" if _TEST.fullmatch(f"{k})$`") else k for k, v in out.items()]


def _has_case(pieces: Iterable[int]) -> bool:
    text = "".join(chr(c) for c in pieces if c > 0)
    return text.lower() != text.upper()


@dataclass
class _Loki:
    """Writes one rule as the stages of a LogQL query."""

    selector: str
    under: list[str]
    early: dict[str, str] = field(default_factory=dict)
    whole: dict[str, str] = field(default_factory=dict)
    made: dict[str, str] = field(default_factory=dict)

    def at(self, steps: Sequence[str]) -> str:
        """An expression of the json stage."""
        out = ""
        for x in [*self.under, *steps]:
            if _PLAIN.fullmatch(x):
                out += f".{x}" if out else x
            elif '"' in x or "\\" in x or "`" in x or not x.isprintable():
                raise Cannot(f"a field by the name {x[:60]!r}")
            else:
                out += f'["{x}"]'
        return out

    def label(self, path: str) -> tuple[str, bool]:
        """The label that holds a field, and whether it holds a list of values, each between two separators."""
        name = "kn_user" if path == "user.username" else "kn_" + re.sub(r"\W+", "_", path, flags=re.ASCII)
        while (path not in (self.early.get(name), self.made.get(name))
               and (name in self.early or name in self.made)):  # fmt: skip
            name += "_"
        steps = _steps(path)
        inside = _in_an_object(path)
        if not inside and not _is_list(path):
            self.early[name] = path
            return name, False
        self.made[name] = path
        root = steps[:1] if inside else steps
        if path.startswith("responseStatus."):
            root = steps[:2]
        self.whole.setdefault(".".join(root), f"kn_o{len(self.whole)}")
        return name, True

    def template(self, path: str) -> str:
        """Go's template for every value at a path. Whether a step is a list is asked of the value itself, since a
        store does not say it, and a rule that takes a list for a map finds nothing and says nothing."""
        steps = _steps(path)
        root = steps[:2] if path.startswith("responseStatus.") else steps[:1] if _in_an_object(path) else steps
        ways = [steps[len(root) :]]
        if _in_an_object(path) and (split := path.split(".")) != steps:  # `data` is a map of texts, or a whole object
            ways.append(split[len(root) :])
        held = self.whole[".".join(root)]
        ask = "".join(f'{{{{template "{"ab"[n]}0" (fromJson .{held})}}}}' for n in range(len(ways)))
        return "".join(_way(x, "ab"[n]) for n, x in enumerate(ways)) + f"{{{{if .{held}}}}}{ask}{{{{end}}}}"

    def leaf(self, tree: Tree, no: bool) -> str:
        """A test of one field, or that it is not so."""
        path = tree[1]
        if tree[0] == "cannot":
            raise Cannot(path)
        if tree[0] == "is":
            _checked(path, *tree[2:])
        label, many = self.label(path)
        if tree[0] == "there":
            return f'{label}{"=" if no else "!="}""'
        return self.value(path, tree[2], tree[3], label, many, no)

    def value(self, path: str, value: Any, how: frozenset[str], label: str, many: bool, no: bool) -> str:
        there, gone = f'{label}!=""', f'{label}=""'
        if sign := how & set(_SIGNS):
            if many:
                raise Cannot(f"whether {path} is more or less than something: Loki compares one number, and this may "
                             "be a list")  # fmt: skip
            op, turned = _SIGNS[next(iter(sign))]
            said = f"{float(value):.6f}".rstrip("0").rstrip(".")
            return f"({gone} or {label} {turned} {said})" if no else f"({there} and {label} {op} {said})"
        if "re" in how:
            if many:
                raise Cannot(f"a regular expression on {path}, which may be a list")
            if "`" in str(value):
                raise Cannot("a regular expression with a backtick")
            flags = "".join(f for f, names in (("i", {"i", "ignorecase"}), ("m", {"m", "multiline"}),
                                               ("s", {"s", "dotall"})) if how & names)  # fmt: skip
            text = f"^(?s:.*)(?{flags}:{value})(?s:.*)$"
            empty = re2.matches(f"(?{flags}){value}" if flags else str(value), "")
        else:
            pieces = _pattern(value, how)
            if pieces == [-2]:  # any value at all
                return gone if no else there
            empty = not pieces
            fold = "i" if "cased" not in how and _has_case(pieces) else ""
            text = "".join(_go(c, _IN if many else ".") for c in pieces)
            # Loki takes `a|b` and `a.*` on a label for any text with an `a` in it, unless both ends are written.
            text = f"(?{fold}s)^(?:.*{_FROM}(?:{text}){_TO}.*)$" if many else f"(?{fold}s)^(?:{text})$"
        test = f"{label}{'!~' if no else '=~'}`{text}`"
        if empty and not many:  # a field that is not there is an empty label
            return f"({gone} or {test})" if no else f"({there} and {test})"
        return test

    def write(self, tree: Tree, no: bool = False) -> str:
        """A tree as filters of labels, which have no `not`: it is taken down to each test."""
        if tree[0] == "not":
            return self.write(tree[1], not no)
        if tree[0] in ("all", "any"):
            parts = [self.write(x, no) for x in tree[1:]]
            if not parts:
                raise Cannot("a rule that is true for every line")
            if tree[0] == "any":
                parts = _one_pattern(parts)
            word = " and " if (tree[0] == "all") is not no else " or "
            return parts[0] if len(parts) == 1 else f"({word.join(parts)})"
        return self.leaf(tree, no)

    def query(self, tree: Tree) -> str:
        """The stages. What is cheap comes first: a word that has to be in the line, then the fields of the event, and
        the objects of the request only for the lines that are left."""
        tops = list(tree[1:]) if tree[0] == "all" else [tree]
        first = [x for x in tops if all(y[0] != "cannot" and not _in_an_object(y[1]) and not _is_list(y[1])
                                        for y in _leaves(x))]  # fmt: skip
        then = [x for x in tops if x not in first]
        word = max((w for x in tops if (w := _needed(x))), key=len, default="")
        early = [self.write(x) for x in first]
        self.label("user.username")
        late = [self.write(x) for x in then]
        out = [self.selector]
        if word:
            out.append("|~ `(?i)" + "".join(_go(ord(c)) for c in word) + "`")
        out.append("| json " + ", ".join(f"{n}=`{self.at(_steps(p))}`" for n, p in self.early.items()))
        out += [f"| {x}" for x in early]
        if late:
            if self.whole:
                roots = {n: _steps(p) if _is_list(p) else p.split(".") for p, n in self.whole.items()}
                out.append("| json " + ", ".join(f"{n}=`{self.at(p)}`" for n, p in roots.items()))
                out.append("| label_format " + ", ".join(f"{n}=`{self.template(p)}`" for n, p in self.made.items()))
            out += [f"| {x}" for x in late]
        out.append('| __error__=""')
        if gone := [*self.whole.values(), *self.made]:
            out.append("| drop " + ", ".join(gone))
        return " ".join(out)


def _needed(tree: Tree) -> str:
    """A word that is in every line for which a tree is so. The API server writes `<`, `>` and `&` in another way, so
    only plain words are taken."""
    if tree[0] == "all":
        return max((w for x in tree[1:] if (w := _needed(x))), key=len, default="")
    if tree[0] != "is" or tree[3] & {"re", "lt", "lte", "gt", "gte", "cidr"}:
        return ""
    text = "".join(chr(c) if c > 0 else "\n" for c in _pattern(tree[2], tree[3]))
    return max(_WORD.findall(text), key=len, default="")


def loki(rules: Sequence[tuple[sigma.Rule, str]], window: str) -> Obj:
    """The rules as a file for the ruler of Loki."""
    out = []
    for r, query in rules:
        out.append({"alert": re.sub(r"\W+", "_", r.title, flags=re.ASCII).strip("_") or "rule",
                    "expr": f"sum by (kn_user) (count_over_time({query} [{window}])) > 0",
                    "labels": {"severity": r.level or "medium"},
                    "annotations": {"summary": r.title, "description": "{{ $labels.kn_user }}: {{ $value }} requests",
                                    "rule": r.name}})  # fmt: skip
    return {"groups": [{"name": "kubernetes-audit", "rules": out}]}


# ------------------------------------------------------------------------------------------------- Elasticsearch


#: What an index has of a field: its name in a query, its type, and the length up to which values are kept (0: any)
@dataclass(frozen=True)
class _Kept:
    name: str
    type: str = "keyword"
    upto: int = 0
    #: Why nothing can be found in it
    why: str = ""


Lookup = Callable[[str], Sequence[_Kept]]


def _lucene(pieces: Iterable[int]) -> str:
    return "".join(
        "*" if c == -2 else "?" if c == -1 else f"\\{chr(c)}" if chr(c) in "*?\\" else chr(c) for c in pieces
    )


_NUMBERS = {"long", "integer", "short", "byte", "unsigned_long", "double", "float", "half_float", "scaled_float"}


def _ask(kept: _Kept, path: str, value: Any, how: frozenset[str]) -> Obj:
    """The query for one value of one field of an index."""
    if "re" in how:
        raise Cannot("a regular expression, which Lucene reads in another way")
    if sign := how & {"lt", "lte", "gt", "gte"}:
        return {"range": {kept.name: {next(iter(sign)): value}}}
    pieces = _pattern(value, how)
    if pieces == [-2]:
        return {"exists": {"field": kept.name}}
    wild = any(c < 0 for c in pieces)
    text = "".join(chr(c) for c in pieces if c > 0)
    if kept.type in {"date", "date_nanos"} or (kept.type == "ip" and (wild or _has_case(pieces))):
        raise Cannot(
            f"{path} is {'an address' if kept.type == 'ip' else 'a time'} to the index, and is asked for as a text"
        )
    if kept.type == "boolean" and not isinstance(value, bool):
        if text.lower() not in ("true", "false") or wild:
            raise Cannot(f"{path} is true or false to the index, and is asked for {_said(value)[:40]!r}")
        value = text.lower() == "true"
    if path in sigma._NUMBERS or kept.type in _NUMBERS:
        if wild or not re.fullmatch(r"-?\d+(\.\d+)?", text):
            raise Cannot(f"{path} is a number to the index, and is asked for {_said(value)[:40]!r}")
        return {"term": {kept.name: {"value": value if isinstance(value, (int, float)) else int(float(text))}}}
    if isinstance(value, bool):
        return {"term": {kept.name: {"value": value}}}
    fold: Obj = {}
    if "cased" not in how and _has_case(pieces):
        if not text.isascii():
            raise Cannot("letters outside ASCII in either case: `|cased` asks for them as they are")
        fold = {"case_insensitive": True}
    if not wild:
        return {"term": {kept.name: {"value": text, **fold}}}
    if pieces[-1] == -2 and all(c > 0 for c in pieces[:-1]):
        return {"prefix": {kept.name: {"value": text, **fold}}}
    return {"wildcard": {kept.name: {"value": _lucene(pieces), **fold}}}


def elastic(tree: Tree, at: Lookup) -> Obj:
    """A tree as a query of Elasticsearch and OpenSearch. A field that is a list is any of its values there too."""
    kind = tree[0]
    if kind == "not":
        return {"bool": {"must_not": [elastic(tree[1], at)]}}
    if kind in ("all", "any"):
        parts = [elastic(x, at) for x in tree[1:]]
        if not parts:
            raise Cannot("a rule that is true for every line")
        return {"bool": {"filter": parts} if kind == "all" else {"should": parts, "minimum_should_match": 1}}
    if kind == "cannot":
        raise Cannot(str(tree[1]))
    path, *what = tree[1:]
    if kind == "is":
        _checked(path, *what)
    asked = [{"exists": {"field": k.name}} if kind == "there" else _ask(k, path, *what) for k in at(path)]
    asked = [x for i, x in enumerate(asked) if x not in asked[:i]]
    return asked[0] if len(asked) == 1 else {"bool": {"should": asked, "minimum_should_match": 1}}


def mapping(trees: Iterable[Tree], under: Sequence[str]) -> Obj:
    """The smallest mapping on which the queries work: the fields that they ask for, each as the type it has to be. The
    rest of an event stays in its source and is not indexed, since the objects of all kinds together have more fields
    than an index takes."""
    asked: dict[str, set[str]] = {"user.username": {"keyword"}, **{k: {v} for k, v in _TIMES.items()}}
    for tree in trees:
        for x in _leaves(tree):
            if x[0] in ("there", "is") and x[1] not in _HOLDERS and not sigma._place(x[1]):
                value = x[2] if x[0] == "is" else ""
                number = isinstance(value, (int, float)) or x[1] in sigma._NUMBERS
                asked.setdefault(x[1], set()).add("boolean" if isinstance(value, bool) else "long" if number else
                                                  "wildcard" if x[1] in _LONG else "keyword")  # fmt: skip
    out: Obj = {"dynamic": False, "properties": {}}
    for path in sorted(asked):
        types = asked[path]
        node = out
        steps = [*under, *path.split(".")]
        for step in steps[:-1]:
            node = node.setdefault("properties", {}).setdefault(step, {})
            node.pop("type", None)
        here = node.setdefault("properties", {})
        if "properties" not in here.get(steps[-1], {}):
            here[steps[-1]] = {
                "type": next(iter(types)) if len(types) == 1 else "date" if "date" in types else "keyword"
            }
    return out


class Index:
    """What `GET INDEX/_mapping` says, for one index or several."""

    def __init__(self, held: Any, under: Sequence[str]) -> None:
        self.under = list(under)
        self.of: dict[str, Obj] = {}
        if isinstance(held, dict):
            inner = {"index": held} if isinstance(held.get("mappings"), dict) else held
            self.of = {str(k): v["mappings"] for k, v in inner.items()
                       if isinstance(v, dict) and isinstance(v.get("mappings"), dict)}  # fmt: skip
        if not self.of:
            raise ConfigError("no mapping in it: save what GET INDEX/_mapping answers")

    def __call__(self, path: str) -> list[_Kept]:
        return [self.look(m, ".".join([*self.under, *path.split(".")]), 0) for m in self.of.values()]

    def look(self, top: Obj, name: str, depth: int) -> _Kept:
        """A field of one index. A name with dots in it is a way through objects to Elasticsearch."""
        node, dynamic = top, top.get("dynamic", True)
        steps = name.split(".")
        for i, step in enumerate(steps):
            below = node.get("properties")
            nxt = below.get(step) if isinstance(below, dict) else None
            if not isinstance(nxt, dict):
                if str(dynamic).lower() in ("true", "runtime"):
                    return _Kept(name, "new")
                return _Kept(
                    name, "", why=f"is not in the index, which takes no new fields (dynamic: {_said(dynamic)})"
                )
            node, dynamic = nxt, nxt.get("dynamic", dynamic)
            kind = str(node.get("type") or ("object" if "properties" in node or i + 1 < len(steps) else ""))
            if node.get("enabled") is False:
                return _Kept(name, kind, why="is kept and not indexed (enabled: false)")
            if kind == "nested":
                return _Kept(name, kind, why="is nested, and an ordinary query does not look into that")
            if kind in ("flattened", "flat_object"):
                return _Kept(name, "flattened", int(node.get("ignore_above") or 0))
        return self.leaf(top, node, name, depth)

    def leaf(self, top: Obj, node: Obj, name: str, depth: int) -> _Kept:
        kind = str(node.get("type") or "object")
        if kind == "alias" and depth < 5:
            return self.look(top, str(node.get("path")), depth + 1)
        if kind in ("text", "match_only_text", "annotated_text"):
            subs = node.get("fields")
            for sub, held in sorted(subs.items()) if isinstance(subs, dict) else ():
                if isinstance(held, dict) and held.get("type") in ("keyword", "wildcard"):
                    return self.leaf(top, held, f"{name}.{sub}", depth)
            return _Kept(name, kind, why=f"is of the type {kind}, which is cut into words, so no value is found whole")
        if kind == "object":
            return _Kept(name, kind, why="is an object in the index, and no value")
        if node.get("index") is False and node.get("doc_values") is False:
            return _Kept(name, kind, why="is kept and not indexed (index: false)")
        if kind not in _TYPES:
            return _Kept(name, kind, why=f"is of the type {kind}, and how that is searched is not known here")
        return _Kept(name, kind, int(node.get("ignore_above") or 0))


_TYPES = {"keyword", "constant_keyword", "wildcard", "ip", "date", "date_nanos", "boolean", *_NUMBERS}


def _on_the_index(r: sigma.Rule, tree: Tree, at: Index) -> Iterator[Obj]:
    """Where the index does not let a rule see what it asks for."""
    broken: dict[Tree, str] = {}
    for x in _leaves(tree):
        if x[0] == "cannot":
            continue
        kept = at(x[1])
        for k in kept:
            why = k.why
            if not why and x[0] == "is":
                pieces = _pattern(x[2], x[3])
                wild = pieces != [-2] and any(c < 0 for c in pieces)
                if k.type == "flattened" and wild and any(c < 0 for c in pieces[:-1]):
                    why = "is flattened, and only a whole value or the start of one is found there"
            if why:
                broken[x] = why
    blind = _never(tree, set(broken))
    for path, why in sorted({x[1]: why for x, why in broken.items()}.items()):
        yield {"id": "index-is-blind", "severity": "high" if blind else "medium", "objects": [r.name], "title":
               f"{r.title} {'can never fire on this index' if blind else 'does not see all that it asks for'}: {path} "
               f"{why}", "acceptAs": f"index-is-blind={sigma._digest(r.name, path, why)}"}  # fmt: skip


def _never(tree: Tree, gone: set[Tree]) -> bool:
    """Whether a tree is false whatever the line, when some of its tests are."""

    def so(t: Tree) -> bool | None:
        if t[0] == "not":
            return sigma._turned(so(t[1]))
        if t[0] in ("all", "any"):
            said = [so(x) for x in t[1:]]
            top: bool = t[0] == "any"
            return top if top in said else None if None in said or not said else not top
        return False if t in gone else None

    return so(tree) is False


# ------------------------------------------------------------------------------------------------- the answer

_LIMITS = [
    "It writes what a rule asks for and not what it is for: whether a rule sees an attack is what `kube-noob posture "
    "detections` tells.",
    "A field that is null, or an empty list, is one that is not there, and so is an empty text of the event itself to "
    'Loki. The number 80 and the text "80" are the same.',
    "A whole object below requestObject has no text in a store: ask for the values in it.",
    "A query sees what the audit policy keeps and what the shipper sends on. Loki refuses a line above max_line_size "
    "(256 KiB unless set), and a large object makes one.",
]


def report(files: Sequence[tuple[str, Sequence[Document]]], kind: str,
           under: str = "", selector: str = SELECTOR, window: str = "5m", held: Any = None,
           accepted: Iterable[str] = ()) -> tuple[Obj, dict[str, Any]]:  # fmt: skip
    """The report, and the files that it is about."""
    found, others = sigma.rules(files, sigma._Names({}))
    way = [x for x in under.split(".") if x]
    index = Index(held, way) if held is not None else None
    findings: list[Obj] = []
    open_ = sigma._not_run(found)
    done: list[tuple[sigma.Rule, Any]] = []
    trees: list[Tree] = []
    told: list[Obj] = []
    long: dict[str, int] = {}
    new: set[str] = set()
    for r in found:
        if r.part is None:
            continue
        if r.dead:
            findings.append({"id": "never-fires", "severity": "high", "objects": [r.name], "title":
                             f"{r.title} can never fire: {'; '.join(r.dead[:3])}",
                             "acceptAs": f"never-fires={sigma._digest(r.name, r.dead)}"})  # fmt: skip
            continue
        tree = _simple(r.part.tree)
        try:
            if kind == "loki":
                query: Any = _Loki(selector, way).query(tree)
            elif index is None:
                query = elastic(tree, lambda path: [_Kept(".".join([*way, path]), _TIMES.get(path, "keyword"))])
            else:
                findings += _on_the_index(r, tree, index)
                for path in {x[1] for x in _leaves(tree) if x[0] != "cannot"}:
                    kept = index(path)
                    new |= {path} if any(k.type == "new" for k in kept) else set()
                    limits_ = [k.upto for k in kept if k.upto]
                    if limits_ and (path in _LONG or _in_an_object(path)):
                        long[path] = min(limits_)
                query = elastic(tree, index)
        except Cannot as exc:
            open_.append({"what": f"{r.title}: it is not written, because it asks for {exc}" if " " in str(exc)
                          else f"{r.title}: {exc}",
                          "acceptAs": f"not-written={sigma._digest(r.name, kind, str(exc))}"})  # fmt: skip
            continue
        done.append((r, query))
        trees.append(tree)
        told.append({"rule": r.name, "title": r.title, "level": r.level, "query": query})
    for path, most in sorted(long.items()):
        findings.append({"id": "long-values", "severity": "medium", "objects": [path], "title":
                         f"a {path} longer than {most} characters is not in the index (ignore_above), and whoever "
                         "sends the request chooses how long it is", "acceptAs": f"long-values={path}"})  # fmt: skip
    if new:
        open_.append({"what": "the index has not seen " + ", ".join(sorted(new)) + " yet, so how it will keep "
                      f"{'them' if len(new) > 1 else 'it'} is not known: give it a mapping first",
                      "acceptAs": f"not-seen-yet={sigma._digest(sorted(new))}"})  # fmt: skip
    out: dict[str, Any] = {}
    if done and kind == "loki":
        out["kube-noob-audit-rules.yaml"] = loki(done, window)
    elif done:
        out["kube-noob-audit-queries.json"] = [
            {"id": r.name, "title": r.title, "level": r.level, "query": q} for r, q in done]  # fmt: skip
        if index is None:
            out["kube-noob-audit-mapping.json"] = {"mappings": mapping(trees, way)}
    return sigma._answer(findings, open_, accepted, {
        "for": kind, "queries": told, "otherDocuments": others, "limits": _LIMITS}), out  # fmt: skip


def text(r: Obj) -> str:
    import shlex

    lines = [f"kube-noob posture queries: {r['verdict']}",
             f"  {sigma._count(len(r['queries']), 'rule')} written for {_NAMES[r['for']]}"]  # fmt: skip
    if n := r["otherDocuments"]:
        lines.append(f"  left out: {sigma._count(n, 'document')} that {'is' if n == 1 else 'are'} no rule for the "
                     "Kubernetes audit log")  # fmt: skip
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        if not f["accepted"]:
            lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    for x in r["notDetermined"]:
        lines.append(f"not determined: {x['what']}")
        if "acceptAs" in x:
            lines.append(f"  meant to be so? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    if not r.get("written"):
        for q in r["queries"]:
            said = q["query"] if isinstance(q["query"], str) else json.dumps(q["query"], ensure_ascii=False)
            lines += [f"{q['title']} ({q['level'] or 'no level'}):", f"  {said}"]
    lines += ["what this does not say:", *(f"  {x}" for x in r["limits"])]
    return "\n".join(lines)


_NAMES = {"loki": "Loki", "elastic": "Elasticsearch and OpenSearch"}


def body(name: str, held: Any) -> str:
    """A file as it is written."""
    if name.endswith(".json"):
        return json.dumps(held, indent=2, ensure_ascii=False) + "\n"
    out: str = yaml.safe_dump(held, sort_keys=False, allow_unicode=True, width=10**9)
    return out


def exit_code(r: Obj) -> int:
    return sigma.exit_code(r)
