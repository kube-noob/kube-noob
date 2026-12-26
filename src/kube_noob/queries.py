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

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import yaml

from kube_noob import detections as sigma
from kube_noob import re2
from kube_noob.errors import ConfigError
from kube_noob.sanitize import has_invisible
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Tree = tuple[Any, ...]
STORES = {"loki": "Loki", "elasticsearch": "Elasticsearch", "opensearch": "OpenSearch"}
SELECTOR = '{log_type="audit"}'
#: The lists among the fields of an audit event itself. What stands in the objects is not known by its name.
_LISTS = {"sourceIPs", "user.groups", "impersonatedUser.groups"}
#: Fields of the event that hold others, and no text of their own
_HOLDERS = {"user", "user.extra", "impersonatedUser", "impersonatedUser.extra", "objectRef", "responseStatus",
            "responseStatus.metadata", "responseStatus.details", "annotations", "requestObject", "responseObject",
            "authenticationMetadata"}  # fmt: skip
#: A field that every one of them has, for an index, which knows of an object only by what is in it
_IN_EACH = {"user": "user.username", "impersonatedUser": "impersonatedUser.username", "objectRef": "objectRef.resource",
            "responseStatus": "responseStatus.code"}  # fmt: skip
_OBJECTS = ("requestObject", "responseObject", "responseStatus.details")
#: Holders in which a key may have dots in it, so that what follows is one key
_FREE = ("user.extra", "impersonatedUser.extra", "annotations")
#: What holds the fields that Kubernetes names, and so none with a dot in it
_STRUCTS = {*_OBJECTS, "spec", "template", "jobTemplate", "containers", "initContainers", "ephemeralContainers",
            "securityContext", "volumes", "hostPath", "roleRef", "webhooks", "rules", "metadata",
            "subjects"}  # fmt: skip
#: What holds keys that people name
_KEYED = {"labels", "annotations", "data", "stringData", "matchLabels", "nodeSelector", "selector", "limits",
          "requests", "hard", "parameters"}  # fmt: skip
#: Fields as long as whoever sends the request wants them to be, beside all of its objects
_CHOSEN = ("requestURI", "userAgent", "objectRef.name", "objectRef.namespace")
#: What the mapping that is offered keeps as a time, for the store's own views
_TIMES = ("requestReceivedTimestamp",)
_MOST, _DEEP = 8191, 1000
#: The longest value that Lucene takes, in bytes: a document with a longer one is refused
_IMMENSE = 32766
_ORDER = ("lt", "lte", "gt", "gte")
_WORD = re.compile(r"[A-Za-z0-9_.:-]{4,}")
_PLAIN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: What stands around each value of a list in a label, and any text within one value
_FROM, _TO = "\\x02", "\\x03"
_IN = f"[^{_FROM}{_TO}]"


class Cannot(Exception):
    """Something in a rule that the other language does not have, or that would mean something else there."""


def _is_list(path: str) -> bool:
    return path in _LISTS or path.startswith(("user.extra.", "impersonatedUser.extra."))


def _in_an_object(path: str) -> bool:
    return path.startswith(tuple(f"{x}." for x in _OBJECTS))


def _chosen(path: str) -> bool:
    return path in _CHOSEN or path.startswith("impersonatedUser.")


def _checked(path: str, value: Any, how: frozenset[str]) -> None:
    """A test that would mean something else in a store that knows a value only as text."""
    if path in _HOLDERS:
        raise Cannot(f"{path} holds other fields, and a store has no text of it: ask for one of them")
    if "cidr" in how:
        raise Cannot("a network that an address is held to")
    if has_invisible(_said(value)):
        raise Cannot(f"{path} with a character that is not seen, or a new line")
    if (isinstance(value, int) and abs(value) >= 10**15) or (how & set(_ORDER) and not abs(float(value)) < 10**15):
        raise Cannot(f"{path} is held to a number of more than 15 digits, which a store does not keep as it is")
    if _in_an_object(path) and '"' in _said(value):
        raise Cannot(f"a piece of JSON in {path}: a store has the values in an object, and no text of it")
    if _in_an_object(path) or path in sigma._NUMBERS:
        return
    if how & set(_ORDER):
        raise Cannot(f"{path} is a text, and is asked whether it is more or less than something")
    if isinstance(value, bool) or (
        isinstance(value, (int, float)) and not how & {"contains", "startswith", "endswith"}
    ):
        raise Cannot(f"{path} is a text, and is asked for {value!r}")


def _said(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value.isoformat() if hasattr(value, "isoformat") else value)


def _pattern(value: Any, how: frozenset[str]) -> list[int]:
    """What a value asks for, as `detections._pieces` has it: -2 for any text and -1 for any character."""
    if isinstance(value, float) and value.is_integer() and not how & {"contains", "startswith", "endswith"}:
        value = int(value)
    if isinstance(value, bool) or (
        isinstance(value, (int, float)) and not how & {"contains", "startswith", "endswith"}
    ):
        return [ord(c) for c in _said(value)]
    out = sigma._pieces(_said(value))
    if how & {"contains", "endswith"}:
        out = [-2, *out]
    if how & {"contains", "startswith"}:
        out = [*out, -2]
    return [c for i, c in enumerate(out) if c != -2 or i == 0 or out[i - 1] != -2]


def _key(tree: Tree) -> str:
    """What makes two trees the same. Python takes 1 for True, and a rule does not."""
    if tree[0] in ("all", "any", "not"):
        return f"{tree[0]}({','.join(map(_key, tree[1:]))})"
    if tree[0] != "is":
        return repr(tree)
    return repr((*tree[:2], type(tree[2]).__name__, tree[2], sorted(tree[3])))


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
    return parts[0] if len(parts) == 1 else (tree[0], *{_key(x): x for x in parts}.values())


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
    if ch.isalnum() and c < 128:
        return ch
    return f"\\x{{{c:x}}}" if c < 32 or c > 126 or ch == "`" else ch if ch in " _-/:,=%&@~#<>;!\"'" else f"\\{ch}"


def _named(key: str) -> str:
    if '"' in key or "\\" in key or "`" in key or has_invisible(key):
        raise Cannot(f"a field by the name {key[:60]!r}")
    return key


_SIGNS = {"lt": ("<", ">="), "lte": ("<=", ">"), "gt": (">", "<="), "gte": (">=", "<")}
_TEST = re.compile(r"(\w+[=!]~`\(\?i?s\)\^\(\?:)([^`]*)\)\$`")


def _one_pattern(parts: Sequence[str], op: str) -> list[str]:
    """Several patterns for one label as one. Any of them is so where they are joined by `or`, and none of them where
    they are turned round and joined by `and`: the other two would say something else."""
    out: dict[str, list[str]] = {}
    for x in parts:
        found = _TEST.fullmatch(x) if op in x else None
        out.setdefault(found[1] if found else x, []).append(found[2] if found else "")
    return [f"{k}{'|'.join(dict.fromkeys(v))})$`" if k.endswith("^(?:") else k for k, v in out.items()]


def _has_case(pieces: Iterable[int]) -> bool:
    text = "".join(chr(c) for c in pieces if c > 0)
    return text.lower() != text.upper()


#: Writes a value. A whole number is written as one: Go has 1000650000, a user of OpenShift, as 1.00065e+09. The marks
#: are taken out: whoever sends the request would hide in a value that has them.
_VALUE = (
    '{{define "v"}}{{if and (eq (printf "%.1T" .) "f") (eq (printf "%f" .) (printf "%.0f.000000" .))}}'
    '{{printf "%.0f" .}}{{else}}'
    f'{{{{regexReplaceAll "[{_FROM}{_TO}]" (printf "%v" .) "\\x01"}}}}{{{{end}}}}{{{{end}}}}'
)


def _keys(parts: Sequence[str]) -> Iterator[tuple[int, int]]:
    """Which steps a path takes, each from one part to another. A key may have dots in it, and then it is several parts:
    `nvidia.com/gpu` below `limits`. Where Kubernetes names the fields there is none."""
    n = len(parts)
    free = next((len(x.split(".")) for x in _FREE if ".".join(parts).startswith(f"{x}.")), 0)
    for i in range(n):
        if free and i >= free:
            if i == free:
                yield i, n
            continue
        yield i, i + 1
        for j in range(i + 2, n + 1):
            known = i == 0 or ".".join(parts[:i]) in _STRUCTS or parts[i - 1] in _STRUCTS
            if not free and (not known or re.search(r"[^A-Za-z0-9.]", ".".join(parts[i:j]))):
                yield i, j


def _template(numbers: Mapping[str, int], under: Sequence[str] = ()) -> str:
    """Go's template that writes every value at each of the paths, behind the number of the path. Whether a step is a
    list is asked of the value itself, since a store does not say it, and a rule that takes a list for a map finds
    nothing and says nothing. The whole line is read, because Loki takes the escapes out of a list that it is asked for
    by name, and what is left of it can no longer be read."""
    ways: dict[str, dict[str, str]] = {"": {}}
    for path in numbers:
        parts = path.split(".")
        for i, j in _keys(parts):
            here, there = ".".join(parts[:i]), ".".join(parts[:j])
            ways.setdefault(here, {})[_named(".".join(parts[i:j]))] = there
            ways.setdefault(there, {})
    names: dict[str, int] = {}
    made: dict[tuple[Any, ...], int] = {}
    # Every way leads to a longer path, so what is below one is there before it, and two of the same are written once.
    for x in sorted(ways, key=len, reverse=True):
        steps = tuple((key, names[to]) for key, to in ways[x].items())
        names[x] = made.setdefault((steps, numbers.get(x)), len(made))
    top = names[""]
    for key in reversed(under):  # a name before the paths of the event
        top = made.setdefault((((_named(key), top),), None), len(made))
    out = _VALUE
    for (below, asked), n in made.items():
        steps_ = "".join(f'{{{{template "{to}" (index . "{key}")}}}}' for key, to in below)
        listed = f'{{{{if eq $t "["}}}}{{{{range .}}}}{{{{template "{n}" .}}}}{{{{end}}}}'
        if asked is not None:
            into = f'{{{{if eq $t "m"}}}}{steps_}{{{{end}}}}' if steps_ else ""
            value = f'{_FROM_}{asked}:{{{{template "v" .}}}}{_TO_}'
            into = f'{{{{else}}}}{into}{{{{if ne $t "<nil>"}}}}{value}{{{{end}}}}'
        else:
            into = f'{{{{else if eq $t "m"}}}}{steps_}'
        out += f'{{{{define "{n}"}}}}{{{{$t:=printf "%.1T" .}}}}{listed}{into}{{{{end}}}}{{{{end}}}}'
    return f'{out}{{{{template "{top}" (fromJson __line__)}}}}'


def _together(tree: Tree) -> dict[str, str]:
    """Paths of which a rule asks only whether one of them holds something: each with the first of them. They need no
    number of their own, and the same objects below them are written once."""
    times = Counter(x[1] for x in _leaves(tree) if x[0] != "cannot")
    out: dict[str, str] = {}

    def walk(t: Tree) -> None:
        first: dict[str, str] = {}
        for x in t[1:] if t[0] in ("all", "any", "not") else ():
            if t[0] == "any" and x[0] == "is" and times[x[1]] == 1 and _in_an_object(x[1]):
                out[x[1]] = first.setdefault(_key(("is", "", *x[2:])), x[1])
            else:
                walk(x)

    walk(tree)
    return out


_FROM_, _TO_ = f'{{{{"{_FROM}"}}}}', f'{{{{"{_TO}"}}}}'


@dataclass
class _Loki:
    """Writes one rule as the stages of a LogQL query."""

    selector: str
    under: list[str]
    #: The labels for fields of the event, and the fields that may be lists, which are written into one label
    early: dict[str, str] = field(default_factory=dict)
    deep: dict[str, int] = field(default_factory=dict)
    same: dict[str, str] = field(default_factory=dict)

    def at(self, path: str) -> str:
        """An expression of the json stage."""
        free = next((x for x in _FREE if path.startswith(f"{x}.")), "")
        steps = [*free.split("."), path[len(free) + 1 :]] if free else path.split(".")
        out = ""
        for x in [*self.under, *steps]:
            out += f'["{_named(x)}"]' if not _PLAIN.fullmatch(x) else f".{x}" if out else x
        return out

    def label(self, path: str) -> str:
        name = "kn_user" if path == "user.username" else "kn_" + re.sub(r"\W+", "_", path, flags=re.ASCII)
        while self.early.get(name, path) != path:
            name += "_"
        self.early[name] = path
        return name

    def leaf(self, tree: Tree, no: bool) -> str:
        """A test of one field, or that it is not so."""
        path = tree[1]
        if tree[0] == "cannot":
            raise Cannot(path)
        if tree[0] == "is":
            _checked(path, *tree[2:])
        if not (_in_an_object(path) or _is_list(path)):
            label = self.label(path)
            if tree[0] == "there":
                return f'{label}{"=" if no else "!="}""'
            return self.value(path, tree[2], tree[3], label, no)
        first: str = self.same.get(path) or path
        n = self.deep.setdefault(first, len(set(self.deep.values())))
        self.deep[path] = n
        op = "!~" if no else "=~"
        if tree[0] == "there" or (pieces := _pattern(tree[2], tree[3])) == [-2]:
            return f"kn_all{op}`(?s)^(?:.*{_FROM}{n}:.*)$`"
        if tree[3] & set(_ORDER):
            raise Cannot(f"whether {path} is more or less than something: Loki compares one number, and this may be a "
                         "list")  # fmt: skip
        if "re" in tree[3]:
            raise Cannot(f"a regular expression on {path}, which may be a list")
        if isinstance(tree[2], float) and not tree[2].is_integer():
            raise Cannot(f"{path} is held to a part of a number, which Loki may write in another way")
        fold = "i" if "cased" not in tree[3] and _has_case(pieces) else ""
        text = "".join(_go(c, _IN) for c in pieces)
        return f"kn_all{op}`(?{fold}s)^(?:.*{_FROM}{n}:(?:{text}){_TO}.*)$`"

    def value(self, path: str, value: Any, how: frozenset[str], label: str, no: bool) -> str:
        there, gone = f'{label}!=""', f'{label}=""'
        if sign := how & set(_SIGNS):
            op, turned = _SIGNS[next(iter(sign))]
            said = f"{float(value):.6f}".rstrip("0").rstrip(".")
            return f"({gone} or {label} {turned} {said})" if no else f"({there} and {label} {op} {said})"
        if "re" in how:
            if "`" in str(value) or "\\Q" in str(value):
                raise Cannot("a regular expression with a backtick or with \\Q")
            on = "".join(f for f, names in (("i", {"i", "ignorecase"}), ("m", {"m", "multiline"}),
                                            ("s", {"s", "dotall"})) if how & names)  # fmt: skip
            text = f"^(?s:.*)(?{on}{'' if 's' in on else '-s'}:{value})(?s:.*)$"
            empty = re2.matches(f"(?{on}){value}" if on else str(value), "")
        else:
            pieces = _pattern(value, how)
            if pieces == [-2]:  # any value at all
                return gone if no else there
            empty = not pieces
            fold = "i" if "cased" not in how and _has_case(pieces) else ""
            # Loki takes `a|b` and `a.*` on a label for any text with an `a` in it, unless both ends are written.
            text = f"(?{fold}s)^(?:{''.join(map(_go, pieces))})$"
        test = f"{label}{'!~' if no else '=~'}`{text}`"
        if empty:  # a field that is not there is an empty label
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
            both = (tree[0] == "all") is not no
            parts = _one_pattern(parts, "!~" if both else "=~")
            word = " and " if both else " or "
            return parts[0] if len(parts) == 1 else f"({word.join(parts)})"
        return self.leaf(tree, no)

    def query(self, tree: Tree) -> str:
        """The stages. What is cheap comes first: a word that has to be in the line, then the fields of the event, and
        the objects of the request only for the lines that are left."""
        self.same = _together(tree)
        tops = list(tree[1:]) if tree[0] == "all" else [tree]
        first: list[Tree] = []
        then: list[Tree] = []
        for x in tops:
            deep = any(y[0] == "cannot" or _in_an_object(y[1]) or _is_list(y[1]) for y in _leaves(x))
            (then if deep else first).append(x)
        word = max((w for x in tops if (w := _needed(x))), key=len, default="")
        early = [self.write(x) for x in first]
        self.label("user.username")
        late = [self.write(x) for x in then]
        out = [self.selector]
        if word:
            out.append("|~ `(?i)" + "".join(_go(ord(c)) for c in word) + "`")
        out.append("| json " + ", ".join(f"{n}=`{self.at(p)}`" for n, p in self.early.items()))
        out += [f"| {x}" for x in early]
        if self.deep:
            out.append(f"| label_format kn_all=`{_template(self.deep, self.under)}`")
        out += [f"| {x}" for x in late]
        out.append('| __error__=""')
        out += ["| drop kn_all"] if self.deep else []
        return " ".join(out)


def _needed(tree: Tree) -> str:
    """A word that is in every line for which a tree is so. The object of a patch is in the log as it was sent, where
    any letter may be written as a number, so no word is taken from there. The API server writes `<`, `>` and `&` in the
    rest in another way, so only plain words are taken."""
    if tree[0] == "all":
        return max((w for x in tree[1:] if (w := _needed(x))), key=len, default="")
    if tree[0] != "is" or _in_an_object(tree[1]) or tree[3] & {"re", "cidr", *_ORDER}:
        return ""
    text = "".join(chr(c) if c > 0 else "\n" for c in _pattern(tree[2], tree[3]))
    return max(_WORD.findall(text), key=len, default="")


def _length(query: str) -> int:
    """How long a query is to Loki, which writes it again with its quotes escaped before it reads it."""
    return len(query) + sum(query.count(c) for c in '"\\')


def loki(rules: Sequence[tuple[sigma.Rule, str]], window: str) -> Obj:
    """The rules as a file for the ruler of Loki. It reads labels and notes as templates."""

    def still(text: str) -> str:
        return text.replace("{{", '{{"{{"}}')

    out = []
    for r, query in rules:
        out.append({"alert": re.sub(r"\W+", "_", r.title, flags=re.ASCII).strip("_") or "rule",
                    "expr": f"sum by (kn_user) (count_over_time({query} [{window}])) > 0",
                    "labels": {"severity": still(r.level or "medium"), "rule": still(r.name)},
                    "annotations": {"summary": still(r.title),
                                    "description": "{{ $labels.kn_user }}: {{ $value }} requests"}})  # fmt: skip
    return {"groups": [{"name": "kubernetes-audit", "interval": "1m", "rules": out}]}


# ------------------------------------------------------------------------------------------------- Elasticsearch


#: What an index has of a field: its name in a query, its type, and the length up to which values are kept (0: any)
@dataclass(frozen=True)
class _Kept:
    name: str
    type: str = "keyword"
    upto: int = 0
    #: Why nothing can be found in it
    why: str = ""
    #: Whether upper and lower case are one to it
    folded: bool = False


Lookup = Callable[[str], Sequence[_Kept]]
_NUMBERS = {"long", "integer", "short", "byte", "unsigned_long", "double", "float", "half_float", "scaled_float"}
_TYPES = {"keyword", "constant_keyword", "wildcard", "ip", "date", "date_nanos", "boolean", *_NUMBERS}


def _offered(path: str, under: Sequence[str], store: str) -> _Kept:
    """How the mapping that is offered keeps a field. An object of the request is one field there, whatever is in it: a
    patch may hold anything at any place, and an index refuses the whole event for one value of another type. OpenSearch
    refuses it for a long value in such a field, and every larger ConfigMap has one, so there each value that is asked
    for has a field, and is asked for in the same ways."""
    name = ".".join([*under, path])
    if path in _OBJECTS and store == "opensearch":
        return _Kept(name, "object")
    if _in_an_object(path) or path in _OBJECTS:
        return _Kept(name, "flattened", _MOST)
    if path in _TIMES:
        return _Kept(name, "date")
    return _Kept(name, "long" if path in sigma._NUMBERS else "wildcard" if _chosen(path) else "keyword")


def _lucene(pieces: Iterable[int]) -> str:
    return "".join(
        "*" if c == -2 else "?" if c == -1 else f"\\{chr(c)}" if chr(c) in "*?\\" else chr(c) for c in pieces
    )


def _exists(kept: _Kept, path: str) -> Obj:
    if (_in_an_object(path) and kept.type not in _TYPES) or (path in _OBJECTS and kept.type != "flattened"):
        raise Cannot(f"whether {path} is there: an index does not tell a field that is not there from one that holds "
                     "others. Ask for its value")  # fmt: skip
    return {"exists": {"field": kept.name}}


def _ask(kept: _Kept, path: str, value: Any, how: frozenset[str]) -> Obj:
    """The query for one value of one field of an index."""
    _checked(path, value, how)
    if "re" in how:
        raise Cannot("a regular expression, which Lucene reads in another way")
    if sign := how & set(_ORDER):
        if kept.type not in _NUMBERS:
            raise Cannot(f"whether {path} is more or less than something, where the index does not have it as a number")
        n = float(value)
        return {"range": {kept.name: {next(iter(sign)): int(n) if n.is_integer() else n}}}
    pieces = _pattern(value, how)
    if pieces == [-2]:
        return _exists(kept, path)
    wild = any(c < 0 for c in pieces)
    start = wild and pieces[-1] == -2 and all(c > 0 for c in pieces[:-1])
    text = "".join(chr(c) for c in pieces if c > 0)
    if kept.type in {"date", "date_nanos"} or (kept.type == "ip" and (wild or not _address(text))):
        raise Cannot(f"{path} is {'an address' if kept.type == 'ip' else 'a time'} to the index, and is asked for as a "
                     "text")  # fmt: skip
    if kept.type == "boolean":
        if wild or text.lower() not in ("true", "false"):
            raise Cannot(f"{path} is true or false to the index, and is asked for {_said(value)[:40]!r}")
        return {"term": {kept.name: {"value": text.lower() == "true"}}}
    if kept.type in _NUMBERS:
        if wild or not re.fullmatch(r"0|-?[1-9]\d{0,14}", text):
            raise Cannot(f"{path} is a number to the index, and is asked for {_said(value)[:40]!r}")
        return {"term": {kept.name: {"value": int(text)}}}
    if kept.type == "flattened" and wild and not start:
        raise Cannot(f"a part of {path}: the index has the whole object as one field, and finds only a whole value or "
                     "the start of one")  # fmt: skip
    fold: Obj = {}
    if "cased" not in how and _has_case(pieces):
        if not text.isascii():
            raise Cannot("letters outside ASCII in either case: `|cased` asks for them as they are")
        fold = {"case_insensitive": True}
    if not wild:
        return {"term": {kept.name: {"value": text, **fold}}}
    if start:
        return {"prefix": {kept.name: {"value": text, **fold}}}
    return {"wildcard": {kept.name: {"value": _lucene(pieces), **fold}}}


def _address(text: str) -> bool:
    try:
        return str(ipaddress.ip_address(text)) == text
    except ValueError:
        return False


def _as_fields(tree: Tree) -> Tree:
    """The same tree, with an object of the event asked for by a field that each one has."""
    if tree[0] in ("all", "any", "not"):
        return (tree[0], *map(_as_fields, tree[1:]))
    if tree[0] == "there" and tree[1] in _HOLDERS and tree[1] not in _OBJECTS:
        if tree[1] not in _IN_EACH:
            return ("cannot", f"whether {tree[1]} is there")
        return ("there", _IN_EACH[tree[1]])
    return tree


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
    path, kept = tree[1], at(tree[1])
    if len({(k.name, k.type) for k in kept}) > 1:
        raise Cannot(f"{path}, which the indexes do not keep in one way: give the mapping of one of them")
    return _exists(kept[0], path) if kind == "there" else _ask(kept[0], path, tree[2], tree[3])


def _whole(path: str) -> str:
    """The object that a field is in, where it is in one."""
    return next((o for o in _OBJECTS if path == o or path.startswith(f"{o}.")), path)


def _by_people(tree: Tree) -> None:
    """People name the keys below `labels` and the like. An object that has `app` and `app.kubernetes.io/name` has a
    value and an object in one place to an index, which refuses the event if it has a field for one of them."""
    for x in _leaves(tree):
        steps = x[1].split(".") if x[0] != "cannot" and _in_an_object(x[1]) else []
        if named := _KEYED & set(steps[1:-1]):
            raise Cannot(f"{x[1]}: people name the keys below {min(named)}, and with a field for one of them "
                         "OpenSearch refuses events that have another one with the same beginning")  # fmt: skip


def _apart(tree: Tree, asked: set[str], store: str) -> None:
    """Adds what a rule asks for to what the others do. An index cannot have a value and an object in one place."""
    mine = {x[1] if store == "opensearch" else _whole(x[1]) for x in _leaves(tree)}
    for a in sorted(mine):
        for b in sorted(mine | asked):
            if a.startswith(f"{b}.") or b.startswith(f"{a}."):
                raise Cannot(f"{min(a, b)} as a value, and {max(a, b)} is asked for as well")
    asked |= mine


def mapping(trees: Iterable[Tree], under: Sequence[str], store: str) -> Obj:
    """The smallest mapping on which the queries work: the fields that they ask for, each as the type it has to be. The
    rest of an event stays in its source and is not indexed, since the objects of all kinds together have more fields
    than an index takes."""
    asked = {"user.username", *_TIMES}
    for x in (x for tree in trees for x in _leaves(tree)):
        if x[0] in ("there", "is") and not sigma._place(x[1]):
            asked.add(x[1] if store == "opensearch" else _whole(x[1]))
    out: Obj = {"dynamic": False, "properties": {}}
    for path in sorted(asked):
        node = out
        steps = [*under, *path.split(".")]
        for step in steps[:-1]:
            node = node.setdefault("properties", {}).setdefault(step, {})
        kind: Obj = {"type": _offered(path, under, store).type}
        if kind["type"] == "flattened" and store == "opensearch":
            kind = {"type": "keyword", "ignore_above": _MOST}
        elif kind["type"] == "flattened":
            kind |= {"ignore_above": _MOST, "depth_limit": _DEEP}
        node.setdefault("properties", {})[steps[-1]] = kind
    return out


class Index:
    """What `GET INDEX/_mapping` says, for one index or several."""

    def __init__(self, held: Any, under: Sequence[str]) -> None:
        self.under = list(under)
        self.of: dict[str, Obj] = {}
        if isinstance(held, dict):
            inner = {"the index": held} if isinstance(held.get("mappings"), dict) else held
            self.of = {str(k): v["mappings"] for k, v in inner.items()
                       if isinstance(v, dict) and isinstance(v.get("mappings"), dict)}  # fmt: skip
        if not self.of:
            raise ConfigError("no mapping in it: save what GET INDEX/_mapping answers")

    def __call__(self, path: str) -> list[_Kept]:
        return [self.look(m, ".".join([*self.under, path]), 0) for m in self.of.values()]

    def fields(self) -> Iterator[tuple[str, str, Obj, bool]]:
        """Every field of every index: the index, its path in the event, what is said of it, and whether what comes new
        below it is taken in."""

        def down(which: str, path: str, node: Obj, new: bool, depth: int) -> Iterator[tuple[str, str, Obj, bool]]:
            new = str(node.get("dynamic", new)).lower() == "true"
            yield which, path, node, new
            below = node.get("properties")
            for k, x in below.items() if isinstance(below, dict) and depth < 40 else ():
                if isinstance(x, dict):
                    yield from down(which, f"{path}.{k}" if path else str(k), x, new, depth + 1)

        way = ".".join(self.under)
        for which, m in self.of.items():
            for name, path, node, new in down(which, "", m, True, 0):
                if way == path or f"{way}.".startswith(f"{path}.") or not path:  # what is around the event holds for it
                    yield name, "", node, new
                elif not way or path.startswith(f"{way}."):
                    yield name, path.removeprefix(f"{way}." if way else ""), node, new

    def refused(self) -> Iterator[Obj]:
        """What makes an index refuse a whole event, and is for whoever sends the request to choose. No rule sees such
        an event, whatever it asks for."""
        out: dict[tuple[str, str], Obj] = {}

        def said(which: str, name: str, why: str) -> None:
            key = f"refused-events={sigma._digest(name, why)}"
            title = f"{name} {why}, and no rule sees it"
            new: Obj = {"id": "refused-events", "severity": "medium", "objects": [], "title": title, "acceptAs": key}
            f = out.setdefault((name, why), new)
            f["objects"] += [which] if which not in f["objects"] else []

        held: set[tuple[str, str]] = set()
        loose: dict[str, bool] = {}
        shut: set[str] = set()  # nothing below the event has a field of its own
        for which, path, node, new in self.fields():
            kind, most, off = str(node.get("type") or ""), node.get("ignore_above"), node.get("enabled") is False
            if str(node.get("dynamic")).lower() == "strict":
                said(which, which, "refuses an event with a field that is not in its mapping (dynamic: strict)")
            top = _whole(path)
            held.add((which, top))
            if not path:  # the last of them is the event itself
                loose[which] = new
                shut |= {which} if off or kind not in ("", "object") else set()
            subs = node.get("fields")
            kinds = [node, *(x for x in (subs.values() if isinstance(subs, dict) else ()) if isinstance(x, dict))]
            if _chosen(path) and any(x.get("type") == "keyword" and not _short(x.get("ignore_above")) for x in kinds):
                said(which, path, f"makes the index refuse an event with more than {_IMMENSE} bytes in it: give it "
                                  f"ignore_above {_MOST}, or the type wildcard")  # fmt: skip
            if off or (path and top not in _OBJECTS):
                continue
            if kind == "flattened" and not (_short(most) and node.get("depth_limit", 20) >= 100):
                said(which, top or which, "is flattened, which refuses an event with a long value or a deep object in "
                                          f"it: give it ignore_above {_MOST} and a high depth_limit")  # fmt: skip
            elif kind == "flat_object":
                said(which, top or which, "is a flat_object, which refuses an event with a value of more than "
                                          f"{_IMMENSE} bytes in it, as a larger ConfigMap has")  # fmt: skip
            elif path and kind != "flattened" and (kind not in ("", "object") or new):
                said(which, top, _TYPED)
        for which, new in loose.items():
            for top in ("requestObject", "responseObject"):
                if new and which not in shut and (which, top) not in held:
                    said(which, top, _TYPED)
        yield from out.values()

    def look(self, top: Obj, name: str, depth: int) -> _Kept:
        """A field of one index. A name with dots in it is a way through objects to Elasticsearch, or one name."""
        if top.get("enabled") is False:
            return _Kept(name, "", why="is kept and not indexed (enabled: false)")
        made = top.get("runtime")
        if isinstance(made, dict) and any(name == x or name.startswith(f"{x}.") for x in made):
            return _Kept(name, "runtime", why="is a runtime field, which a script makes when it is asked for")
        node, dynamic = top, top.get("dynamic", True)
        steps = name.split(".")
        i = 0
        while i < len(steps):
            below = node.get("properties")
            held = below if isinstance(below, dict) else {}
            j = next((j for j in range(len(steps), i, -1) if isinstance(held.get(".".join(steps[i:j])), dict)), 0)
            if not j:
                if str(dynamic).lower() == "true":
                    return _Kept(name, "new")
                return _Kept(
                    name, "", why=f"is not in the index, which takes no new fields (dynamic: {_said(dynamic)})"
                )
            node = held[".".join(steps[i:j])]
            i, dynamic = j, node.get("dynamic", dynamic)
            kind = str(node.get("type") or "")
            if node.get("enabled") is False:
                return _Kept(name, kind, why="is kept and not indexed (enabled: false)")
            if kind == "nested":
                return _Kept(name, kind, why="is nested, and an ordinary query does not look into that")
            if kind in ("flattened", "flat_object"):
                return self.leaf(top, {**node, "type": "flattened"}, name, depth)
        return self.leaf(top, node, name, depth)

    def leaf(self, top: Obj, node: Obj, name: str, depth: int) -> _Kept:
        kind = str(node.get("type") or "object")
        if kind == "alias" and depth < 5:
            return self.look(top, str(node.get("path")), depth + 1)
        if kind in ("text", "match_only_text", "annotated_text"):
            subs = node.get("fields")
            found = [self.leaf(top, held, f"{name}.{sub}", depth) for sub, held in sorted(subs.items())
                     if isinstance(held, dict) and held.get("type") in ("keyword", "wildcard")
                     ] if isinstance(subs, dict) else []  # fmt: skip
            if found:
                return min(found, key=lambda k: (bool(k.why), k.folded, k.type == "keyword", k.upto and -k.upto))
            return _Kept(name, kind, why=f"is of the type {kind}, which is cut into words, so no value is found whole")
        if kind == "object":
            return _Kept(name, kind, why="is an object in the index, and no value")
        if node.get("index") is False and (kind == "flattened" or node.get("doc_values") is False):
            return _Kept(name, kind, why="is kept and not indexed (index: false)")
        if kind not in _TYPES | {"flattened"}:
            return _Kept(name, kind, why=f"is of the type {kind}, and how that is searched is not known here")
        most = node.get("ignore_above")
        return _Kept(name, kind, most if isinstance(most, int) else 0, folded=bool(node.get("normalizer")))


_TYPED = (
    "has a type for single values, or gets one with the first event, and a patch with something else in the place of "
    "one of them makes the index refuse the event"
)


def _short(most: Any) -> bool:
    """Whether a value of that many characters fits, whatever the letters: the limit is one of bytes."""
    return isinstance(most, int) and 0 < most <= _MOST


def _hidden(x: Tree, k: _Kept) -> str:
    """Why a field of an index does not show what a test asks for, or nothing."""
    if k.why or x[0] == "there":
        return k.why
    if k.folded and "cased" in x[3]:
        return "has a normalizer, and may not tell upper from lower case"
    pieces = _pattern(x[2], x[3])
    if k.upto and len([c for c in pieces if c != -2]) > k.upto:
        return f"has no value longer than {k.upto} characters (ignore_above), and is asked for one"
    return ""


def _on_the_index(r: sigma.Rule, tree: Tree, at: Index) -> Iterator[Obj]:
    """Where the index does not let a rule see what it asks for."""
    broken = {_key(x): (x[1], why) for x in _leaves(tree) if x[0] != "cannot"
              for k in at(x[1]) if (why := _hidden(x, k))}  # fmt: skip
    blind = _never(tree, set(broken))
    for path, why in sorted(set(broken.values())):
        yield {"id": "index-is-blind", "severity": "high" if blind else "medium", "objects": [r.name], "title":
               f"{r.title} {'can never fire on this index' if blind else 'does not see all that it asks for'}: {path} "
               f"{why}", "acceptAs": f"index-is-blind={sigma._digest(r.name, path, why)}"}  # fmt: skip


def _never(tree: Tree, gone: set[str]) -> bool:
    """Whether a tree is false whatever the line, when some of its tests are."""

    def so(t: Tree) -> bool | None:
        if t[0] == "not":
            return sigma._turned(so(t[1]))
        if t[0] in ("all", "any"):
            said = [so(x) for x in t[1:]]
            top: bool = t[0] == "any"
            return top if top in said else None if None in said or not said else not top
        return False if _key(t) in gone else None

    return so(tree) is False


def _long(trees: Iterable[Tree], at: Index) -> Iterator[Obj]:
    """Values that the index leaves out for their length, where whoever sends the request chooses it."""
    left: dict[str, int] = {}
    for x in (x for tree in trees for x in _leaves(tree)):
        if x[0] == "cannot" or not (_chosen(x[1]) or _in_an_object(x[1])):
            continue
        if x[0] == "there" or any(c < 0 for c in _pattern(x[2], x[3])):  # else a longer value is another one
            for k in at(x[1]):
                # In an object that many are the most that an index takes, and the limits say so.
                if k.upto and (k.upto < _MOST or not _in_an_object(x[1])):
                    left[x[1]] = min(k.upto, left.get(x[1], k.upto))
    for path, most in sorted(left.items()):
        yield {"id": "long-values", "severity": "medium", "objects": [path], "title":
               f"a {path} longer than {most} characters is not in the index (ignore_above), and whoever sends the "
               "request chooses how long it is", "acceptAs": f"long-values={path}"}  # fmt: skip


# ------------------------------------------------------------------------------------------------- the answer

_LIMITS = [
    "It writes what a rule asks for and not what it is for: whether a rule sees an attack is what `kube-noob posture "
    "detections` tells.",
    "A field that is null, an empty list or an empty object is one that is not there. The number 80 and the "
    'text "80" are the same, and so are true and "true".',
    "A whole object below requestObject has no text in a store: ask for the values in it.",
    "A query sees what the audit policy keeps and what the shipper sends on.",
]
_OF_LOKI = [
    "An empty text of the event itself is a field that is not there to Loki.",
    "Loki refuses a line above max_line_size (256 KiB unless set), and a large object makes one.",
    "A key with a dot in it is looked for wherever people name the keys, and not directly below spec, metadata and the "
    "like, unless it has another sign in it as well.",
]
_OF_ELASTIC = [
    "An index refuses some events whatever its mapping, for example one with a key twice in a patch, and then no rule "
    "sees it: let your shipper tell you what was refused.",
    f"A value above {_MOST} characters in an object of the request is not found: with a higher ignore_above an index "
    "may refuse the event.",
    "What an index does with a copy of a field (copy_to) and with new fields by a template (dynamic_templates) is not "
    "looked at.",
    "A number in an object is found as it was written: 1.0 is not 1.",
]
_OF_OPENSEARCH = [
    "The mapping that is offered has a field for each value that is asked for in an object of the request, and "
    "OpenSearch refuses an event with an object in such a place. It has no type that takes everything, so --mapping "
    "says this of the offered one as well: accept it.",
    "OpenSearch 2.17 does not find every value in either case in a field of the type wildcard; 2.19 and 3.0 do.",
]


def report(files: Sequence[tuple[str, Sequence[Document]]], store: str, under: str = "", selector: str = SELECTOR,
           window: str = "5m", held: Any = None, accepted: Iterable[str] = (),
           ) -> tuple[Obj, dict[str, Any]]:  # fmt: skip
    """The report, and the files that it is about."""
    found, others = sigma.rules(files, sigma._Names({}))
    way = [x for x in under.split(".") if x]
    index = Index(held, way) if held is not None else None
    findings: list[Obj] = []
    open_ = sigma._not_run(found)
    done: list[tuple[sigma.Rule, Any]] = []
    trees: list[Tree] = []
    asked: set[str] = set()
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
            if odd := [x[1] for x in _leaves(tree) if x[0] != "cannot" and has_invisible(x[1])]:
                raise Cannot(f"a field with a character in its name that is not seen: {odd[0]!r}")
            if store == "loki":
                query: Any = _Loki(selector, way).query(tree)
                if _length(query) > 131000:
                    raise Cannot("a query of more than 131000 characters, which is more than Loki takes")
            else:
                tree = _as_fields(tree)
                if index is not None:
                    findings += _on_the_index(r, tree, index)
                query = elastic(tree, index or (lambda path: [_offered(path, way, store)]))
                if index is None:
                    if store == "opensearch":
                        _by_people(tree)
                    _apart(tree, asked, store)
        except Cannot as exc:
            open_.append({"what": f"{r.title}: it is not written, because it asks for this: {exc}",
                          "acceptAs": f"not-written={sigma._digest(r.name, store, str(exc))}"})  # fmt: skip
            continue
        done.append((r, query))
        trees.append(tree)
    if index is not None:
        findings += _long(trees, index)
        findings += index.refused()
        new = sorted({x[1] for t in trees for x in _leaves(t) if any(k.type == "new" for k in index(x[1]))})
        if new:
            open_.append({"what": "the index has not seen " + ", ".join(new) + " yet, so how it will keep "
                          f"{'them' if len(new) > 1 else 'it'} is not known: give it a mapping first",
                          "acceptAs": f"not-seen-yet={sigma._digest(new)}"})  # fmt: skip
    out: dict[str, Any] = {}
    limits = [*_LIMITS, *(_OF_LOKI if store == "loki" else _OF_ELASTIC)]
    if done and store == "loki":
        held_ = out["kube-noob-audit-rules.yaml"] = loki(done, window)
        long = [
            r.title for (r, _), x in zip(done, held_["groups"][0]["rules"], strict=True) if _length(x["expr"]) > 5120
        ]
        if long:
            limits.append("Loki before 3.0 takes no query above 5120 characters, and then none of the file. These are "
                          f"longer: {', '.join(long)}")  # fmt: skip
    elif done:
        out["kube-noob-audit-queries.json"] = [
            {"id": r.name, "title": r.title, "level": r.level, "query": q} for r, q in done]  # fmt: skip
        if index is None:
            out["kube-noob-audit-mapping.json"] = {"mappings": mapping(trees, way, store)}
    return sigma._answer(
        findings,
        open_,
        accepted,
        {
            "for": store,
            "queries": [{"rule": r.name, "title": r.title, "level": r.level, "query": q} for r, q in done],
            "otherDocuments": others,
            "limits": limits + (_OF_OPENSEARCH if store == "opensearch" else []),
        },
    ), out


def text(r: Obj) -> str:
    import shlex

    lines = [f"kube-noob posture queries: {r['verdict']}",
             f"  {sigma._count(len(r['queries']), 'rule')} written for {STORES[r['for']]}"]  # fmt: skip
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


def body(name: str, held: Any) -> str:
    """A file as it is written."""
    if name.endswith(".json"):
        return json.dumps(held, indent=2, ensure_ascii=False) + "\n"
    out: str = yaml.safe_dump(held, sort_keys=False, allow_unicode=True, width=10**9)
    return out


def exit_code(r: Obj) -> int:
    return sigma.exit_code(r)
