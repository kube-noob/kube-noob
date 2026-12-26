"""Kyverno's JMESPath, read as Kyverno 1.19 reads it and written as CEL (G655).

Kyverno's preconditions and ``deny`` conditions hold their values in ``{{ }}``, in the JMESPath of
``github.com/kyverno/go-jmespath`` at 95e59c16. This is that library's lexer and parser, kept to its order of
binding and to its oddities, and a writer that turns the tree into CEL for an admission policy.

The library has one thing its specification does not: a field that is not in a map is a ``NotFoundError``, not null.
Most of the tree takes that for null and goes on; a path of fields hands it up, and at the top Kyverno makes an error
of the rule out of it. The CEL written here keeps the two apart: a value that may be missing is a list of one, or the
empty list.

What is written is exact or it is refused (`Unwritten`). Nothing here guesses.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import sanitize

__all__ = ["JmesSyntaxError", "Node", "Unwritten", "parse"]


class JmesSyntaxError(ValueError):
    """An expression Kyverno's JMESPath does not take."""


class Unwritten(Exception):
    """An expression that is JMESPath and that is not written as CEL here, and why."""


@dataclass(frozen=True)
class Node:
    kind: str
    value: Any = None
    children: tuple[Node, ...] = ()


# -- the lexer (lexer.go) ----------------------------------------------------------------------------------------------

_BASIC = {".": "dot", "*": "star", ",": "comma", ":": "colon", "{": "lbrace", "}": "rbrace", "]": "rbracket",
          "(": "lparen", ")": "rparen", "@": "current"}  # fmt: skip
_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_TRAIL = _START | frozenset("0123456789")
_SPACE = frozenset(" \t\n\r")
#: How strongly each token binds to what is left of it (parser.go).
_POWER = {"eof": 0, "unquoted": 0, "quoted": 0, "rbracket": 0, "rparen": 0, "comma": 0, "rbrace": 0, "number": 0,
          "current": 0, "expref": 0, "colon": 0, "pipe": 1, "or": 2, "and": 3, "eq": 5, "lt": 5, "lte": 5, "gt": 5,
          "gte": 5, "ne": 5, "flatten": 9, "star": 20, "filter": 21, "dot": 40, "not": 45, "lbrace": 50,
          "lbracket": 55, "lparen": 60}  # fmt: skip


def _tokens(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    i, n = 0, len(text)

    def until(end: str, start: int) -> tuple[str, int]:
        """The text up to the closing mark, a backslash taking the character after it along."""
        j = start
        while j < n and text[j] != end:
            j += 2 if text[j] == "\\" and j + 1 < n else 1
        if j >= n:
            raise JmesSyntaxError(f"unclosed {end} in {text[:60]!r}")
        return text[start:j], j + 1

    while i < n:
        c = text[i]
        if not c.isascii():
            raise JmesSyntaxError(f"the character {c!r} outside a text in {text[:60]!r}")
        if c in _START:
            j = i + 1
            while j < n and text[j] in _TRAIL:
                j += 1
            out.append(("unquoted", text[i:j]))
            i = j
        elif c in _BASIC:
            out.append((_BASIC[c], c))
            i += 1
        elif c == "-" or c.isdigit():
            j = i + 1
            while j < n and text[j] in "0123456789":
                j += 1
            out.append(("number", text[i:j]))
            i = j
        elif c == "[":
            if text[i + 1 : i + 2] == "?":
                out.append(("filter", "[?"))
                i += 2
            elif text[i + 1 : i + 2] == "]":
                out.append(("flatten", "[]"))
                i += 2
            else:
                out.append(("lbracket", "["))
                i += 1
        elif c == '"':
            body, i = until('"', i + 1)
            try:
                decoded = sanitize.loads_bounded('"' + body + '"')
            except ValueError as exc:
                raise JmesSyntaxError(f"a quoted name that is no JSON text: {body[:40]!r}") from exc
            out.append(("quoted", decoded))
        elif c == "'":
            # Only \' is an escape in a raw text; every other backslash stays.
            j, parts = i + 1, []
            while j < n and text[j] != "'":
                if text[j] == "\\" and text[j + 1 : j + 2] == "'":
                    parts.append("'")
                    j += 2
                else:
                    parts.append(text[j])
                    j += 1
            if j >= n:
                raise JmesSyntaxError(f"unclosed ' in {text[:60]!r}")
            out.append(("string", "".join(parts)))
            i = j + 1
        elif c == "`":
            body, i = until("`", i + 1)
            out.append(("literal", body.replace("\\`", "`")))
        elif c in "|<>!=&":
            second = {"|": "|", "<": "=", ">": "=", "!": "=", "=": "=", "&": "&"}[c]
            two = {"|": "or", "<": "lte", ">": "gte", "!": "ne", "=": "eq", "&": "and"}[c]
            one = {"|": "pipe", "<": "lt", ">": "gt", "!": "not", "=": "unknown", "&": "expref"}[c]
            if text[i + 1 : i + 2] == second:
                out.append((two, c + second))
                i += 2
            else:
                out.append((one, c))
                i += 1
        elif c in _SPACE:
            i += 1
        else:
            raise JmesSyntaxError(f"the character {c!r} in {text[:60]!r}")
    out.append(("eof", ""))
    return out


# -- the parser (parser.go) --------------------------------------------------------------------------------------------

_IDENTITY = Node("identity")


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens = _tokens(text)
        self.at = 0

    def wrong(self, what: str) -> JmesSyntaxError:
        return JmesSyntaxError(f"{what} in {self.text[:80]!r}")

    def current(self, ahead: int = 0) -> str:
        return self.tokens[min(self.at + ahead, len(self.tokens) - 1)][0]

    def advance(self) -> tuple[str, str]:
        token = self.tokens[min(self.at, len(self.tokens) - 1)]
        self.at += 1
        return token

    def match(self, kind: str) -> None:
        if self.current() != kind:
            raise self.wrong(f"expected {kind}, found {self.current()}")
        self.at += 1

    def expression(self, power: int) -> Node:
        left = self.nud(self.advance())
        while power < _POWER.get(self.current(), 0):
            left = self.led(self.advance()[0], left)
        return left

    def number(self) -> int:
        kind, text = self.advance()
        if kind != "number" or text in {"", "-"}:
            raise self.wrong("expected a number")
        if len(text) > 20 or not -(2**63) <= int(text) < 2**63:
            raise self.wrong("a number that is past what an integer holds")
        return int(text)

    def index(self) -> Node:
        if self.current() == "colon" or self.current(1) == "colon":
            parts: list[int | None] = [None, None, None]
            i = 0
            while self.current() != "rbracket" and i < 3:
                if self.current() == "colon":
                    i += 1
                    self.at += 1
                elif self.current() == "number":
                    if i >= 3:
                        raise self.wrong("a slice of more than three parts")
                    parts[i] = self.number()
                else:
                    raise self.wrong("expected a colon or a number in a slice")
            self.match("rbracket")
            return Node("slice", tuple(parts))
        node = Node("index", self.number())
        self.match("rbracket")
        return node

    def project_if_slice(self, left: Node, right: Node) -> Node:
        made = Node("indexexpr", None, (left, right))
        if right.kind == "slice":
            return Node("projection", None, (made, self.projection_rhs(_POWER["star"])))
        return made

    def led(self, kind: str, node: Node) -> Node:
        if kind == "dot":
            if self.current() != "star":
                return Node("sub", None, (node, self.dot_rhs(_POWER["dot"])))
            self.at += 1
            return Node("valueprojection", None, (node, self.projection_rhs(_POWER["dot"])))
        if kind == "pipe":
            return Node("pipe", None, (node, self.expression(_POWER["pipe"])))
        if kind == "or":
            return Node("or", None, (node, self.expression(_POWER["or"])))
        if kind == "and":
            return Node("and", None, (node, self.expression(_POWER["and"])))
        if kind == "lparen":
            if node.kind != "field" or not isinstance(node.value, tuple) or node.value[1]:
                raise self.wrong("a call of what is no plain name")
            args = []
            while self.current() != "rparen":
                if self.current() == "eof":
                    raise self.wrong("an unclosed call")
                args.append(self.expression(0))
                if self.current() == "comma":
                    self.at += 1
            self.match("rparen")
            return Node("function", node.value[0], tuple(args))
        if kind == "filter":
            return self.filter(node)
        if kind == "flatten":
            return Node("projection", None, (Node("flatten", None, (node,)), self.projection_rhs(_POWER["flatten"])))
        if kind in {"eq", "ne", "gt", "gte", "lt", "lte"}:
            return Node("compare", kind, (node, self.expression(_POWER[kind])))
        if kind == "lbracket":
            if self.current() in {"number", "colon"}:
                return self.project_if_slice(node, self.index())
            self.match("star")
            self.match("rbracket")
            return Node("projection", None, (node, self.projection_rhs(_POWER["star"])))
        raise self.wrong(f"unexpected {kind}")

    def nud(self, token: tuple[str, str]) -> Node:
        kind, text = token
        if kind == "literal":
            try:
                return Node("literal", sanitize.loads_bounded(text, parse_constant=_no_constant))
            except ValueError as exc:
                raise self.wrong(f"a literal that is no JSON: {text[:40]!r}") from exc
        if kind == "string":
            return Node("literal", text)
        if kind == "unquoted":
            return Node("field", (text, False))
        if kind == "quoted":
            if self.current() == "lparen":
                raise self.wrong("a quoted name as the name of a function")
            return Node("field", (text, True))
        if kind == "star":
            right = _IDENTITY if self.current() == "rbracket" else self.projection_rhs(_POWER["star"])
            return Node("valueprojection", None, (_IDENTITY, right))
        if kind == "filter":
            return self.filter(_IDENTITY)
        if kind == "lbrace":
            return self.multi_hash()
        if kind == "flatten":
            return Node("projection", None, (Node("flatten", None, (_IDENTITY,)),
                                               self.projection_rhs(_POWER["flatten"])))  # fmt: skip
        if kind == "lbracket":
            if self.current() in {"number", "colon"}:
                return self.project_if_slice(_IDENTITY, self.index())
            if self.current() == "star" and self.current(1) == "rbracket":
                self.at += 2
                return Node("projection", None, (_IDENTITY, self.projection_rhs(_POWER["star"])))
            return self.multi_list()
        if kind == "current":
            return Node("current")
        if kind == "expref":
            return Node("expref", None, (self.expression(_POWER["expref"]),))
        if kind == "not":
            return Node("not", None, (self.expression(_POWER["not"]),))
        if kind == "lparen":
            inner = self.expression(0)
            self.match("rparen")
            return inner
        raise self.wrong("an expression that ends too soon" if kind == "eof" else f"unexpected {kind}")

    def multi_list(self) -> Node:
        items = []
        while True:
            items.append(self.expression(0))
            if self.current() == "rbracket":
                break
            self.match("comma")
        self.match("rbracket")
        return Node("multilist", None, tuple(items))

    def multi_hash(self) -> Node:
        pairs = []
        while True:
            kind, name = self.advance()
            if kind not in {"unquoted", "quoted"}:
                raise self.wrong("expected a name in a hash")
            self.match("colon")
            pairs.append(Node("pair", name, (self.expression(0),)))
            if self.current() == "comma":
                self.at += 1
            elif self.current() == "rbrace":
                self.at += 1
                break
            else:
                raise self.wrong("expected a comma or a closing brace in a hash")
        return Node("multihash", None, tuple(pairs))

    def filter(self, node: Node) -> Node:
        condition = self.expression(0)
        self.match("rbracket")
        right = _IDENTITY if self.current() == "flatten" else self.projection_rhs(_POWER["filter"])
        return Node("filter", None, (node, right, condition))

    def dot_rhs(self, power: int) -> Node:
        if self.current() in {"quoted", "unquoted", "star"}:
            return self.expression(power)
        if self.current() == "lbracket":
            self.at += 1
            return self.multi_list()
        if self.current() == "lbrace":
            self.at += 1
            return self.multi_hash()
        raise self.wrong("expected a name, a list or a hash after a dot")

    def projection_rhs(self, power: int) -> Node:
        if _POWER.get(self.current(), 0) < 10:
            return _IDENTITY
        if self.current() in {"lbracket", "filter"}:
            return self.expression(power)
        if self.current() == "dot":
            self.at += 1
            return self.dot_rhs(power)
        raise self.wrong("unexpected text after a projection")


def _no_constant(text: str) -> Any:
    raise ValueError(f"{text} is no JSON")


def parse(text: str) -> Node:
    """The tree of one expression, as Kyverno's JMESPath builds it."""
    p = _Parser(text)
    node = p.expression(0)
    if p.current() != "eof":
        raise p.wrong(f"unexpected {p.current()}")
    return node


# -- written as CEL (interpreter.go) -----------------------------------------------------------------------------------

#: The expression that fails on purpose where Kyverno's answer cannot be followed; a failing policy refuses.
UNDECIDED = '{}["kube-noob cannot tell how Kyverno 1.19 reads this value, so it is refused"]'
#: The expression that fails where Kyverno's JMESPath has an error of its own, which ends the rule in an error.
FAILS = '{}["Kyverno 1.19 has an error here, and so the rule ends in one"]'
#: Such an error held as a value: see `Val.errs`.
ERRS = "[dyn(null), dyn(1)]"
_OPERATIONS = ("CREATE", "UPDATE", "DELETE", "CONNECT")


class NotTaken(Unwritten):
    """What Kyverno's own check of a policy refuses, whether or not anything ever reads it."""


@dataclass(frozen=True)
class World:
    """What ``request`` holds where an expression is read.

    Kyverno reads a rule a second time for an update, with the old object as the object and the operation as CREATE,
    to see whether the object failed before. And how a whole number of the object is held is not the same in both:
    a float in what the webhook was sent (``float``), an integer after Kyverno has put the object back in (``int``),
    and after the first rule of a policy has run it is the one or the other (``either``).
    """

    #: CEL for ``request.object`` and ``request.oldObject``. None for the old object where Kyverno reads a rule again
    #: for the object as it was: there is then a map with nothing in it, which is no null and no ``{}`` either, so it
    #: is followed only where a field of it is asked for.
    obj: str = "object"
    old: str | None = "oldObject"
    #: Whether each is surely a map, or may be null.
    obj_null: bool = False
    old_null: bool = True
    operation: str = "dyn(request.operation)"
    ints: str = "float"
    #: Kyverno's command line has no old object for a CREATE, and a path into it is a field that is not there. For an
    #: UPDATE it holds the object as the old one too.
    old_missing: bool = False
    #: What `kyverno apply` and `kyverno test` see, and not the webhook.
    cli: bool = False
    #: What a values file of theirs says ``request.namespace`` is.
    namespace: str | None = None
    #: What else has a name beside ``request``: the element of a foreach, the entries of a context.
    bound: Mapping[str, Val] = field(default_factory=dict)
    #: Which of them are entries of a context: see `Writer.query`.
    entries: tuple[str, ...] = ()
    #: For who works the entries out in front of each expression that reads them, and not once for the policy: the
    #: names they have in CEL, and CEL for each (`kyverno_mutate`).
    around: tuple[tuple[str, str], ...] = ()
    #: Entries of a foreach inside another, which Kyverno's check of a policy does not count as names it knows.
    unknown: tuple[str, ...] = ()

    def fragile(self) -> list[str]:
        """The entries that can be without a value, or that cannot be had here at all."""
        return [n for n in self.entries if self.bound[n].errs or self.bound[n].where.startswith("!")]


@dataclass(frozen=True)
class Val:
    """A value written as CEL: plain, or where ``miss`` a list of one that is empty for a field that is not there."""

    cel: str
    miss: bool = False
    #: It may hold a number that comes from the object, so that how numbers are held can matter.
    objnum: bool = False
    #: Every text it can be, where that is known.
    texts: tuple[str, ...] | None = None
    #: "root", "request", its parts and "nothing" (see `World.old`) are not values: only a name can follow them.
    where: str = ""
    #: "map" where it is surely a map, "map?" where it is that or null.
    shape: str = ""
    #: A list in an order Kyverno leaves to chance: the keys or the values of a map.
    unordered: bool = False
    #: Some part of it fails outright where Kyverno has an error of its own, and nothing around it can take that back.
    fails: bool = False
    #: What it surely is, where that is known: "string" or "list".
    kind: str = ""
    #: The value itself, as the one item of a tuple, where it is known when the policy is compiled.
    lit: tuple[Any] | None = None
    #: With ``miss``: the list can also be of two, which is such an error held as a value. A path hands it up as it
    #: does a field that is not there, and a filter or a flatten takes it for null.
    errs: bool = False


def _q(text: str) -> str:
    from kube_noob import kyverno_compile

    return kyverno_compile.q(text)


def literal(value: Any, whole: bool = False) -> str:
    """A JSON value as CEL. Kyverno's JMESPath holds every number as a float; with ``whole`` the integers stay."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if whole and isinstance(value, int) and -(2**63) < value < 2**63:
        return str(value)
    if isinstance(value, int | float):
        try:
            number = float(value)
        except OverflowError:
            number = math.inf
        if not math.isfinite(number):
            raise Unwritten("a number that is past what a float holds")
        text = repr(number)
        return text if "e" in text or "." in text else text + ".0"
    if isinstance(value, str):
        return _q(value)
    if isinstance(value, list):
        return "[" + ", ".join(f"dyn({literal(v, whole)})" for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{_q(str(k))}: dyn({literal(v, whole)})" for k, v in value.items()) + "}"
    raise Unwritten(f"a literal of type {type(value).__name__}")


def falsey(v: str) -> str:
    """JMESPath's ``isFalse``: null, false, and a text, a list or a map that is empty."""
    return (
        f'({v} == null || {v} == false || {v} == "" || (type({v}) == list && size({v}) == 0) || '
        f"(type({v}) == map && size({v}) == 0))"
    )


def is_number(v: str) -> str:
    return f"(type({v}) == int || type({v}) == double)"


#: How many lists in a list are followed one by one, and what stands between the texts of more of them.
MAX_LISTS = 32
_CUT = "\ue002"
#: The functions written here, by how many arguments they take.
_ON_TEXTS = {"to_upper": 1, "to_lower": 1, "equal_fold": 2, "starts_with": 2, "ends_with": 2, "split": 2,
             "replace_all": 3, "trim_prefix": 2}  # fmt: skip
_ARITY = {"length": 1, "keys": 1, "values": 1, "contains": 2, "regex_match": 2, "to_string": 1, "to_array": 1,
          "not_null": 0, "to_number": 1, "type": 1, "join": 2, "sort": 1, "label_match": 2,
          "regex_replace_all": 3, **_ON_TEXTS}  # fmt: skip
#: A text that Go's ParseFloat takes and CEL's double() reads the same, and one that is surely no number to Go.
_FLOAT = "^[+-]?([0-9]+[.]?[0-9]*|[.][0-9]+)([eE][+-]?0*[0-9]{1,2})?$"
_NO_FLOAT = "^$|^[^0-9.+iInN-]|^[0-9.]+[^0-9.eExX_pP+-]"
_TOKEN = re.compile(r"(^|[^\\])(\{\{(?:\{[^{}]*\}|[^{}])*\}\})")
_MARK, _END = "\ue000", "\ue001"
#: What a name in quotes cannot hold as it is.
_NO_NAME = '["\\x00-\\x1f]'
_MARKED = re.compile(f"{_MARK}([0-9]+){_END}")


def template(text: str) -> tuple[str, list[str]]:
    """A text with each ``{{ }}`` in it, the innermost first as Kyverno takes them, replaced by a mark, and what was
    in each. A mark can stand inside another's text."""
    if _MARK in text or _END in text:
        raise Unwritten("a text with characters of private use in it")
    held: list[str] = []

    def put(m: re.Match[str]) -> str:
        held.append(m.group(2)[2:-2])
        return f"{m.group(1)}{_MARK}{len(held) - 1}{_END}"

    while True:
        made = _TOKEN.sub(put, text)
        if made == text:
            return text, held
        text = made


def _front(regex: str) -> tuple[str, bool]:
    """An expression of the shape ``^(front)?(.*)$``: its front, and whether that may be missing."""
    from kube_noob import cel as reader

    wrong = Unwritten("regex_replace_all with an expression that is not ^( )?(.*)$, all that CEL can follow")
    if not regex.startswith("^(") or regex[2:3] == "?" or len(regex) > 1024:
        raise wrong
    depth, at, inside = 0, 1, False
    while at < len(regex):
        c = regex[at]
        if c == "\\":
            if regex[at + 1 : at + 2] in {"Q", "E", ""}:
                raise wrong
            at += 1
        elif inside:
            inside = c != "]"
        elif c == "[":
            inside = True
            # A bracket that comes first in a set is one of its characters.
            at += 1 if regex[at + 1 : at + 2] == "^" else 0
            at += 1 if regex[at + 1 : at + 2] == "]" else 0
        elif c == "(":
            if depth and regex[at + 1 : at + 3] != "?:":
                raise wrong  # another group to count
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                break
        at += 1
    front, rest = regex[2:at], regex[at + 1 :]
    if rest not in {"?(.*)$", "(.*)$"} or "[[" in front:
        raise wrong
    try:
        reader.evaluate(f"'a'.matches({_q(f'^(?:{front})')})", {})
    except (reader.CelError, reader.Unsupported) as exc:
        raise wrong from exc
    return front, rest.startswith("?")


def _expanded(new: str) -> list[str | int]:
    """The text put in place of a match as Go reads it (``Regexp.Expand``): what is written, and which group."""
    out: list[str | int] = []
    at = 0
    for m in re.finditer(r"\$(\$|[0-9A-Za-z_]+|\{[0-9A-Za-z_]+\})", new):
        if m.start() < at:
            continue
        out.append(new[at : m.start()])
        name = m.group(1).strip("{}")
        if name == "$":
            out.append("$")
        elif re.fullmatch(r"[0-9]+", name) and int(name) <= 2:
            out.append(int(name))
        elif not name.isascii():
            raise Unwritten("regex_replace_all with a group whose name is not ASCII")
        at = m.end()
    out.append(new[at:])
    if any(isinstance(p, str) and not p.isascii() and "$" in new for p in out):
        raise Unwritten("regex_replace_all with a replacement that has a $ beside other letters than ASCII")
    return [p for p in out if p != ""]


class Writer:
    """Writes the tree of one expression as CEL, in one world."""

    def __init__(self, world: World, names: Any, held: list[str] | None = None) -> None:
        self.world = world
        self.names = names
        #: What the marks in a text stand for: see `template`.
        self.held = held or []
        #: The entries of a context that the expression at hand has read.
        self.read: set[str] = set()
        #: What the marks of the expression at hand hold, once each has been worked out.
        self.marked: dict[int, Val] = {}

    def query(self, text: str, cur: Val | None = None) -> Val:
        """One expression as Kyverno looks it up: the entries of the context whose names are anywhere in its text are
        loaded first, a text in quotes or a key included, and one that has no value is an error of the whole."""
        tree = parse(text)
        # A variable inside this one is worked out before it, and its error is one even where it is not read here.
        bound: list[tuple[str, Val]] = []
        for i in marks(text):
            val = self.inner(i)
            known = val.lit[0] if val.lit is not None else None
            if isinstance(known, str) and not re.search(r"[{}`'\\]", known):
                self.marked[i] = val
                continue
            n = self.names.new("t")
            # What is put there is read as part of the expression, quotes and braces included: not followed.
            text_of = self._as_text(val, lambda v: f"{v}.matches({_q('[{}`' + chr(39) + chr(92) * 2 + ']')})")
            bound.append((n, Val(text_of, True, errs=True, fails=val.fails)))
            self.marked[i] = Val(f"{n}[0]", kind="string")
        before, self.read = self.read, set()
        made = self.write(tree, cur or Val("", where="root"))
        read, self.read = self.read, before
        if cur is None:
            made = self._loaded(text, made, read)
        for n, val in reversed(bound):
            cel = f"[{self._listed(val)}].map({n}, size({n}) != 1 ? {ERRS} : {self._listed(made)})[0]"
            made = replace(made, cel=cel, miss=True, errs=True, fails=made.fails or val.fails)
        return made

    def _loaded(self, text: str, made: Val, read: set[str]) -> Val:
        if _MARKED.search(text) and self.world.fragile():
            raise Unwritten("a variable inside another, beside a context entry that may have no value")
        if mentions(text, "images") and "images" not in read and not self.world.obj_null:
            raise Unwritten("an expression that has the word images in it by chance, which has Kyverno load them")
        guards = []
        for name in self.world.entries:
            val, said = self.world.bound[name], mentions(text, name)
            if (name in read) != said and (name in read or val.errs or val.where.startswith("!")):
                raise Unwritten(f"an expression that has the name of the context entry {name} in it by chance")
            if said and val.errs and not re.fullmatch(rf"\s*{name}(\.[A-Za-z_][A-Za-z0-9_]*)*\s*", text):
                guards.append(f"size({val.cel}) == 2")
        if not guards:
            return made
        return replace(made, cel=f"({' || '.join(guards)} ? {ERRS} : {self._listed(made)})", miss=True, errs=True)

    def let(self, value: str, body: Any, hint: str = "j") -> str:
        """``body(name)`` with the name standing for the value, worked out once."""
        if value.isidentifier() or value in {"null", "true", "false"}:
            return str(body(value))
        name = self.names.new(hint)
        return f"[{value}].map({name}, {body(name)})[0]"

    def plain(self, val: Val) -> str:
        """The value, a field that is not there read as null: what most of the tree does with it."""
        if val.where:
            raise Unwritten("request as a value, with all that Kyverno puts in it")
        if not val.miss:
            return val.cel
        if val.errs:
            return self.let(
                val.cel, lambda o: f"(size({o}) == 0 ? dyn(null) : (size({o}) == 2 ? {FAILS} : {o}[0]))", "o"
            )
        return self.let(val.cel, lambda o: f"(size({o}) == 0 ? dyn(null) : {o}[0])", "o")

    def swallowed(self, val: Val) -> str:
        """The value where a filter or a flatten reads it: any error at all is null to them."""
        if val.where:
            raise Unwritten("request as a value, with all that Kyverno puts in it")
        if val.fails:
            raise Unwritten("a function inside the left of a flatten or a filter, whose error Kyverno takes for null")
        if not val.miss:
            return val.cel
        return self.let(val.cel, lambda o: f"(size({o}) == 1 ? {o}[0] : dyn(null))", "o")

    def unsure(self, vals: tuple[Val, ...], names: tuple[str, ...], then: str) -> str:
        """``then``, unless a number of the object is in it where Kyverno holds such numbers in more ways than one."""
        if self.world.ints == "float":
            return then
        held = [n for val, n in zip(vals, names, strict=True) if val.objnum]
        if not held:
            return then
        odd = " || ".join(f"{is_number(n)} || type({n}) == list || type({n}) == map" for n in held)
        return f"({odd} ? {UNDECIDED} : {then})"

    def _carried(self, vals: list[Val], make: Callable[[list[Val]], Val]) -> Val:
        """A value made of others, where an error in one of them, held as a value, is the error of the whole."""
        if not any(v.errs for v in vals):
            return make(vals)
        given, bound = [], []
        for v in vals:
            if v.errs:
                n = self.names.new("o")
                bound.append((n, v.cel))
                v = replace(v, cel=n, errs=False)  # noqa: PLW2901 -- the same value, by its name
            given.append(v)
        made = make(given)
        cel = made.cel if made.miss else f"[dyn({made.cel})]"
        for n, held in reversed(bound):
            cel = f"[{held}].map({n}, size({n}) == 2 ? {n} : {cel})[0]"
        return replace(made, cel=cel, miss=True, shape="", errs=True)

    def _settled(self, val: Val) -> str:
        """A list of the value, null for a field that is not there, or of two for an error."""
        if not val.errs:
            return f"[dyn({self.plain(val)})]"
        o = self.names.new("o")
        return f"[{val.cel}].map({o}, size({o}) == 0 ? [dyn(null)] : {o})[0]"

    @staticmethod
    def _thrown(*parts: Val) -> bool:
        """Whether a value made of these, each read by `plain`, can fail outright."""
        return any(p.fails or p.errs for p in parts)

    def write(self, node: Node, cur: Val) -> Val:
        made = getattr(self, "_" + node.kind, None)
        if made is None:
            words = {"slice": "a slice", "expref": "an expression handed to a function"}  # fmt: skip
            raise Unwritten(words.get(node.kind, node.kind))
        return made(node, cur)  # type: ignore[no-any-return]

    def _field(self, node: Node, cur: Val) -> Val:
        from kube_noob import kyverno_compile as kc

        name = str(node.value[0])
        if _MARK in name:
            return self._found_under(name, cur)
        if cur.where == "root":
            if name in self.world.bound:
                self.read.add(name)
                val = self.world.bound[name]
                if val.where.startswith("!"):  # an entry of the context that cannot be had, asked for only now
                    raise Unwritten(val.where[1:])
                return val
            if (
                name == "images"
            ):  # see `kyverno_image_parts`: made of the object that is sent, and none is for a deletion
                self.read.add(name)
                return Val("dyn([])" if self.world.obj_null else "variables.images", miss=True)
            if name in {"serviceAccountName", "serviceAccountNamespace"} and not self.world.cli:
                # Kyverno cuts off as many characters as the prefix has, whatever they are.
                u, g = self.names.new("u"), self.names.new("g")
                part = 1 if name == "serviceAccountName" else 0
                return Val(
                    f'[has(request.userInfo.username) ? request.userInfo.username : ""].map({u}, [{u}.size() <= 22 ? '
                    f'[""] : {u}.substring(22).split(":")].map({g}, size({g}) >= 2 ? {g}[{part}] : "")[0])[0]',
                    kind="string",
                )
            if not name:  # `""` is a field of no name, where whoever wrote it meant a text with nothing in it
                return Val("dyn([])", miss=True)
            if name != "request":
                raise Unwritten(f"{name}, which is not part of the request")
            return Val("", where="request")
        if cur.where == "request":
            w = self.world
            if name == "operation":
                return Val(w.operation, texts=_OPERATIONS)
            if name not in {"object", "oldObject"}:
                return self._of_request(name)
            if name == "oldObject" and w.old is None:
                return Val("", where="nothing")
            if name == "oldObject" and w.old_missing:
                return Val(f"({w.old} == null ? [] : [{w.old}])", miss=True, objnum=True)
            cel, null = (w.obj, w.obj_null) if name == "object" else (w.old, w.old_null)
            return Val(str(cel), objnum=True, shape="map?" if null else "map")
        if cur.where == "nothing":
            return Val("dyn([])", miss=True)
        if cur.where == "configMap":
            if name == "data":
                # One without data is null to Kyverno, to which a condition then often does not hold and lets every
                # request through. Here it is a map with nothing in it, and what is asked of it an error.
                return Val("(has(params.data) ? dyn(params.data) : dyn({}))", shape="map")
            if name == "metadata":
                return Val("params.metadata", where="metadata")
            return Val("dyn([])", miss=True)
        if cur.where == "namespace":
            if name != "metadata":
                raise Unwritten(f"{name} of a namespace")
            return Val("namespaceObject.metadata", where="metadata")
        if cur.where == "metadata":
            if name == "name":
                return Val(f"dyn({cur.cel}.name)", kind="string")
            if name not in {"labels", "annotations"}:
                raise Unwritten(f"the {name} of an object of the cluster")
            return Val(f"(has({cur.cel}.{name}) ? [dyn({cur.cel}.{name})] : [])", miss=True)
        if cur.where in _REQUEST_PARTS:
            if name not in _REQUEST_PARTS[cur.where]:
                raise Unwritten(f"request.{cur.where}.{name}")
            always = _REQUEST_PARTS[cur.where][name]
            path = f"request.{cur.where}.{name}"
            if always:
                return Val(f"dyn({path})", kind="string")
            empty = "[]" if name == "groups" else '""'
            kind = "list" if name == "groups" else "string"
            return Val(f"(has({path}) && {path} != {empty} ? [dyn({path})] : [])", miss=True, kind=kind)
        c = cur.cel
        there = f"({kc.has(c, name)} ? [{kc.at(c, name)}] : [])"
        if cur.shape == "map":
            return Val(there, miss=True, objnum=cur.objnum)
        if cur.shape == "map?":
            return Val(f"({c} == null ? [dyn(null)] : {there})", miss=True, objnum=cur.objnum)
        return Val(f"(type({c}) == map ? {there} : [dyn(null)])", miss=True, objnum=cur.objnum)

    def _found_under(self, name: str, cur: Val) -> Val:
        """A field whose name another variable gives: ``config.data."{{request.namespace}}"``."""
        if cur.where == "configMap" or (cur.where and cur.where not in {"nothing"}):
            raise Unwritten("a variable inside the name of a field of the request itself")
        if cur.where == "nothing":
            return Val("dyn([])", miss=True)
        key, k, c = self.spliced(name, quoted=True), self.names.new("k"), cur.cel
        text = f"string({key.cel}[0])" if key.miss else f"string({key.cel})"
        there = f"({k} in {c} ? [{c}[{k}]] : [])"
        held = f"(type({c}) == map ? {there} : [dyn(null)])"
        # A quote in it would end the name early, and the name is read as JSON, where a line break or another control
        # character as it is makes an error of the whole: neither is followed.
        cel = f"[{text}].map({k}, {k}.matches({_q(_NO_NAME)}) ? {UNDECIDED} : {held})[0]"
        return Val(cel, miss=True, objnum=cur.objnum)

    def _of_request(self, name: str) -> Val:
        """What else the webhook puts in ``request``: the AdmissionRequest, in which an empty text is left out."""
        if self.world.cli:
            # The command line has an object, its namespace and the operation, and nobody who asks.
            w_namespace = self.world.namespace
            if name == "namespace" and w_namespace is not None:
                return Val(f"dyn({_q(w_namespace)})", texts=(w_namespace,), kind="string", lit=(w_namespace,))
            if name == "namespace":
                about = "(object != null ? object : oldObject).metadata"
                return Val(f'dyn(has({about}.namespace) ? {about}.namespace : "")', kind="string")
            if name in {"name", "userInfo", "subResource", "roles", "clusterRoles", "uid"}:
                return Val("dyn([])", miss=True)
            raise Unwritten(f"request.{name}")
        if name in {"namespace", "name", "subResource"}:
            path = f"request.{name}"
            return Val(f'(has({path}) && {path} != "" ? [dyn({path})] : [])', miss=True, kind="string")
        if name in _REQUEST_PARTS:
            return Val("", where=name)
        raise Unwritten(f"request.{name}")

    def _chain(self, left: Val, right: Node) -> Val:
        """The right of a path, read on what its left gave. A field that was not there on the left stays so."""
        if left.lit is not None and right.kind == "field" and _MARK not in str(right.value[0]):
            held = left.lit[0]  # a value the policy itself has, and so is what the path finds in it
            if isinstance(held, dict) and str(right.value[0]) not in held:
                return Val("dyn([])", miss=True)
            found = held[str(right.value[0])] if isinstance(held, dict) else None
            texts = (found,) if isinstance(found, str) else None
            return Val(f"dyn({literal(found)})", texts=texts, lit=(found,))
        if left.where:
            return self.write(right, left)
        if not left.miss:
            if left.cel.isidentifier():
                return self.write(right, left)
            name = self.names.new("j")
            made = self.write(right, Val(name, objnum=left.objnum, shape=left.shape, unordered=left.unordered))
            return Val(
                f"[{left.cel}].map({name}, {made.cel})[0]",
                made.miss,
                made.objnum,
                made.texts,
                unordered=made.unordered,
                fails=left.fails or made.fails,
                errs=made.errs,
            )
        o, name = self.names.new("o"), self.names.new("j")
        made = self.write(right, Val(name, objnum=left.objnum, unordered=left.unordered))
        inner = made.cel if made.miss else f"[{made.cel}]"
        cel = f"[{left.cel}].map({o}, size({o}) != 1 ? {o} : [{o}[0]].map({name}, {inner})[0])[0]"
        errs = left.errs or made.errs
        return Val(cel, True, made.objnum, unordered=made.unordered, fails=left.fails or made.fails, errs=errs)

    def _sub(self, node: Node, cur: Val) -> Val:
        return self._chain(self.write(node.children[0], cur), node.children[1])

    _indexexpr = _sub

    def _value(self, cur: Val) -> Val:
        if cur.where:
            raise Unwritten("request as a value, with all that Kyverno puts in it")
        return cur

    def _identity(self, node: Node, cur: Val) -> Val:
        return self._value(cur)

    _current = _identity

    def _index(self, node: Node, cur: Val) -> Val:
        if cur.unordered:
            # By its place among the keys or values of a map, whose order Kyverno leaves to chance: followed where all
            # of them are the same.
            i = self.names.new("i")
            sure = Val(cur.cel, objnum=cur.objnum, kind=cur.kind)

            def one(v: str) -> str:
                found = self._index(node, replace(sure, cel=v)).cel
                return f"(type({v}) == list && !{v}.all({i}, {i} == {v}[0]) ? dyn({UNDECIDED}) : {found})"

            return Val(self.let(self._value(cur).cel, one), objnum=cur.objnum)
        c, n = self._value(cur).cel, int(node.value)
        found = (
            f"(size({c}) > {n} ? {c}[{n}] : dyn(null))"
            if n >= 0
            else f"(size({c}) >= {-n} ? {c}[size({c}) - {-n}] : dyn(null))"
        )
        return Val(f"(type({c}) == list ? {found} : dyn(null))", objnum=cur.objnum)

    def _literal(self, node: Node, cur: Val) -> Val:
        if isinstance(node.value, str) and _MARKED.search(node.value):
            return self.spliced(node.value, quoted=True)
        if _MARK in json.dumps(node.value, ensure_ascii=False):
            raise Unwritten("a variable inside a JSON literal of another")
        texts = (node.value,) if isinstance(node.value, str) else None
        return Val(f"dyn({literal(node.value)})", texts=texts)

    def inner(self, index: int) -> Val:
        """What the variable behind a mark finds."""
        made = self.query(variable(self.held[index]))
        if made.where:
            raise Unwritten("request as a value, with all that Kyverno puts in it")
        return made

    def written_out(self, v: str, guard: str = "") -> str:
        """A value as the text it is put into another text as: itself, or the JSON of what is no text."""
        whole = f"double({v}) > -1.0e15 && double({v}) < 1.0e15 && double({v}) == double(int({v}))"
        short = f"(double({v}) < 1.0e6 && double({v}) >= 1.0e-4) || (double({v}) > -1.0e6 && double({v}) <= -1.0e-4)"
        number = f"({whole} ? string(int({v})) : ({short} ? string(double({v})) : {UNDECIDED}))"
        text = f"({guard} ? {UNDECIDED} : {v})" if guard else v
        return (
            f"(type({v}) == string ? {text} : (type({v}) == bool ? string({v}) : "
            f'({v} == null ? "null" : ({is_number(v)} ? {number} : {UNDECIDED}))))'
        )

    def _as_text(self, val: Val, odd: Callable[[str], str]) -> str:
        """A list of the text a value is put into another text as, or an error of Kyverno's. ``odd``: a text that is
        not followed there."""
        o, v = self.names.new("o"), self.names.new("j")
        out = f"[{o}[0]].map({v}, dyn({self.written_out(v, odd(v))}))"
        return f"[{self._listed(val)}].map({o}, size({o}) != 1 ? {ERRS} : {out})[0]"

    def spliced(self, text: str, quoted: bool = False) -> Val:
        """A text with variables inside it. ``quoted``: it is itself in the quotes of another variable, and what is put
        there is read as part of that."""
        parts, said = _MARKED.split(text), []
        bound: list[tuple[str, str, bool]] = []
        known: list[str] = []
        sure = True
        for i, part in enumerate(parts):
            if i % 2 == 0:
                if part:
                    said.append(_q(part.replace("\\{{", "{{")))
                    known.append(part.replace("\\{{", "{{"))
                continue
            val = self.marked[int(part)] if quoted else self.inner(int(part))
            if val.lit is not None and isinstance(val.lit[0], str):
                known.append(val.lit[0])
                said.append(_q(val.lit[0]))
                continue
            sure = False
            if quoted:
                said.append(f"string({val.cel})")
                continue
            n = self.names.new("t")
            bound.append((n, self._as_text(val, lambda v: f"{v}.matches({_q('[{][{]|^[{]|[{]$')})"), val.fails))
            said.append(f"string({n}[0])")
        if sure:
            whole = "".join(known)
            return Val(f"dyn({_q(whole)})", texts=(whole,), kind="string", lit=(whole,))
        cel = f"[dyn({' + '.join(said)})]"
        for n, made, _ in reversed(bound):
            cel = f"[{made}].map({n}, size({n}) == 2 ? {n} : {cel})[0]"
        return Val(cel, True, kind="string", errs=True, fails=any(f for *_, f in bound))

    def _or(self, node: Node, cur: Val) -> Val:
        first, right = self.write(node.children[0], cur), self.write(node.children[1], cur)
        if first.where == "nothing":  # a map with nothing in it is no value to `||`
            return right
        texts = None
        if first.texts is not None and right.texts is not None:
            texts = tuple(dict.fromkeys([*(t for t in first.texts if t), *right.texts]))

        def made(vals: list[Val]) -> Val:
            left = vals[0]
            if right.errs:
                rest = self._settled(right)
                cel = self.let(self.plain(left), lambda v: f"({falsey(v)} ? {rest} : [dyn({v})])")
            else:
                rest = self.plain(right)
                cel = self.let(self.plain(left), lambda v: f"({falsey(v)} ? {rest} : {v})")
            return Val(
                cel,
                right.errs,
                left.objnum or right.objnum,
                texts,
                unordered=left.unordered or right.unordered,
                fails=left.fails or right.fails,
                errs=right.errs,
            )

        return self._carried([first], made)

    def _and(self, node: Node, cur: Val) -> Val:
        first, right = self.write(node.children[0], cur), self.write(node.children[1], cur)
        if right.where:
            raise Unwritten("request as a value, with all that Kyverno puts in it")

        def made(vals: list[Val]) -> Val:
            left = vals[0]
            if right.miss:
                cel = self.let(self.plain(left), lambda v: f"({falsey(v)} ? [{v}] : {right.cel})")
            else:
                cel = self.let(self.plain(left), lambda v: f"({falsey(v)} ? {v} : {right.cel})")
            return Val(
                cel,
                right.miss,
                left.objnum or right.objnum,
                unordered=left.unordered or right.unordered,
                fails=left.fails or right.fails,
                errs=right.errs,
            )

        return self._carried([first], made)

    def _not(self, node: Node, cur: Val) -> Val:
        def made(vals: list[Val]) -> Val:
            return Val(self.let(self.plain(vals[0]), lambda v: f"dyn({falsey(v)})"), fails=vals[0].fails)

        return self._carried([self.write(node.children[0], cur)], made)

    def _compare(self, node: Node, cur: Val) -> Val:
        parts = [self.write(child, cur) for child in node.children]
        op = {"eq": "==", "ne": "!=", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}[str(node.value)]

        if op in {"==", "!="} and any(p.unordered for p in parts):
            raise Unwritten("a comparison of the keys or values of a map, whose order Kyverno leaves to chance")

        def made(vals: list[Val]) -> Val:
            left, right = vals

            def both(a: str, b: str) -> str:
                if op in {"==", "!="}:
                    said = f"dyn({a} {op} {b})"
                else:
                    said = f"({is_number(a)} && {is_number(b)} ? dyn({a} {op} {b}) : dyn(null))"
                return self.unsure((left, right), (a, b), said)

            cel = self.let(self.plain(left), lambda a: self.let(self.plain(right), lambda b: both(a, b)))
            return Val(cel, fails=left.fails or right.fails)

        return self._carried(parts, made)

    def _pipe(self, node: Node, cur: Val) -> Val:
        first = self.write(node.children[0], cur)
        name = self.names.new("j")
        last = self.write(node.children[1], Val(name, objnum=first.objnum, unordered=first.unordered))
        ends = self._settled(last) if last.errs else self.plain(last)

        def made(vals: list[Val]) -> Val:
            return Val(
                f"[{self.plain(vals[0])}].map({name}, {ends})[0]",
                last.errs,
                last.objnum,
                unordered=last.unordered,
                fails=vals[0].fails or last.fails,
                errs=last.errs,
            )

        return self._carried([first], made)

    def _flatten(self, node: Node, cur: Val) -> Val:
        inner = self.write(node.children[0], cur)
        told = len(node.children[0].children) if node.children[0].kind == "multilist" else None
        cel = self.let(self.swallowed(inner), lambda v: f"(type({v}) == list ? {self._flat(v, told)} : dyn(null))")
        return Val(cel, objnum=inner.objnum, unordered=inner.unordered, fails=inner.fails)

    def _flat(self, v: str, told: int | None) -> str:
        """The elements of a list, those of a list in it one by one. ``flatten()`` does that, and an API server takes
        it in a new policy from Kubernetes 1.35 on only, so the lists are added up one after another: as many as there
        are where that is ``told``, else up to ``MAX_LISTS``. More are followed where they hold nothing but texts."""
        if told is not None:
            return " + ".join(f"(type({v}[{i}]) == list ? dyn({v}[{i}]) : dyn([{v}[{i}]]))" for i in range(told))
        e, x, s, cut = self.names.new("e"), self.names.new("e"), self.names.new("s"), _q(_CUT)
        added = " + ".join(f"(size({s}) > {i} ? dyn({s}[{i}]) : dyn([]))" for i in range(MAX_LISTS))
        texts = f"{s}.all({e}, {e}.all({x}, type({x}) == string && !{x}.contains({cut})))"
        full = f"{s}.filter({e}, size({e}) > 0)"
        joined = f"({full}.size() > 0 ? dyn({full}.map({e}, {e}.join({cut})).join({cut}).split({cut})) : dyn([]))"
        many = f"(size({s}) <= {MAX_LISTS} ? {added} : ({texts} ? {joined} : dyn({UNDECIDED})))"
        made = f"[{v}.map({e}, type({e}) == list ? {e} : [{e}])].map({s}, {many})[0]"
        return f"({v}.exists({e}, type({e}) == list) ? {made} : dyn({v}))"

    def _each(self, source: str, e: str, made: Val, keep: str = "") -> str:
        """Every element's value, those that are null or not there left out, as a projection gathers them."""
        value = self.plain(made)
        picked = f"{source}.filter({e}, {keep})" if keep else source
        if value == e:
            return f"{picked}.filter({e}, {e} != null)"
        r = self.names.new("r")
        return f"{picked}.map({e}, [{value}]).filter({r}, {r}[0] != null).map({r}, {r}[0])"

    def _gathered(self, source: Val, taken: bool, e: str, one: str) -> str:
        """`_each` where an element can end in an error: ``one`` is a list of the element's value, of nothing, or of
        two for an error, and one error is the error of the whole. ``taken`` says that an error of the source is null
        (a filter takes it so) and no error."""
        v, all_, r = self.names.new("j"), self.names.new("j"), self.names.new("r")
        gathered = (
            f"[{v}.map({e}, {one})].map({all_}, {all_}.exists({r}, size({r}) == 2) ? {ERRS} : "
            f"[dyn({all_}.filter({r}, size({r}) == 1 && {r}[0] != null).map({r}, {r}[0]))])[0]"
        )
        if source.errs and not taken:
            o = self.names.new("o")
            inner = f"(type({v}) == list ? {gathered} : [dyn(null)])"
            read = f"[size({o}) == 0 ? dyn(null) : {o}[0]].map({v}, {inner})[0]"
            return f"[{source.cel}].map({o}, size({o}) == 2 ? {o} : {read})[0]"
        left = self.swallowed(source) if taken else self.plain(source)
        return f"[{left}].map({v}, type({v}) == list ? {gathered} : [dyn(null)])[0]"

    @staticmethod
    def _listed(val: Val) -> str:
        """The value as a list of it, whichever way it is written."""
        return val.cel if val.miss else f"[{val.cel}]"

    def _projection(self, node: Node, cur: Val) -> Val:
        return self._projected(self.write(node.children[0], cur), node.children[1])

    def _valueprojection(self, node: Node, cur: Val) -> Val:
        """``a.*``: over the values of a map. An error on the left is null here, and Kyverno goes through as many nulls
        before the values as there are (``make([]interface{}, n)`` and then ``append``)."""
        left, right = self.write(node.children[0], cur), node.children[1]
        k = self.names.new("k")
        plain = right
        while plain.kind == "sub":
            plain = plain.children[0]
        nulls = "" if plain.kind in {"identity", "field"} else "{v}.map({k}, dyn(null)) + "

        def listed(v: str) -> str:
            before = nulls.replace("{v}", v).replace("{k}", k)
            return f"(type({v}) == map ? dyn({before}{v}.map({k}, dyn({v}[{k}]))) : dyn(null))"

        values = Val(self.let(self.swallowed(left), listed), objnum=left.objnum, unordered=True)
        return self._projected(values, right)

    def _projected(self, left: Val, right: Node) -> Val:
        e = self.names.new("e")
        made = self.write(right, Val(e, objnum=left.objnum))
        objnum = left.objnum or made.objnum
        if (left.errs or made.errs) and not left.where and not made.where:
            cel = self._gathered(left, False, e, self._listed(made))
            fails = left.fails or made.fails
            return Val(cel, True, objnum, unordered=left.unordered, fails=fails, errs=True)
        cel = self.let(self.plain(left), lambda v: f"(type({v}) == list ? dyn({self._each(v, e, made)}) : dyn(null))")
        return Val(cel, objnum=objnum, unordered=left.unordered, fails=self._thrown(left, made))

    def _filter(self, node: Node, cur: Val) -> Val:
        left = self.write(node.children[0], cur)
        e = self.names.new("e")
        element = Val(e, objnum=left.objnum)
        made, test = self.write(node.children[1], element), self.write(node.children[2], element)
        objnum = left.objnum or made.objnum
        fails = left.fails or made.fails or test.fails
        if (made.errs or test.errs) and not made.where and not test.where:
            t = self.names.new("t")
            kept = f"(size({t}) == 0 || {falsey(f'{t}[0]')} ? [] : {self._listed(made)})"
            one = f"[{self._listed(test)}].map({t}, size({t}) == 2 ? {ERRS} : {kept})[0]"
            cel = self._gathered(left, True, e, one)
            return Val(cel, True, objnum, unordered=left.unordered, fails=fails, errs=True)
        keep = self.let(self.plain(test), lambda t: f"!{falsey(t)}")
        cel = self.let(
            self.swallowed(left), lambda v: f"(type({v}) == list ? dyn({self._each(v, e, made, keep)}) : dyn(null))"
        )
        return Val(cel, objnum=objnum, unordered=left.unordered, fails=fails)

    def _function(self, node: Node, cur: Val) -> Val:
        """The few functions written here. An argument of the wrong type is an error in Kyverno, and fails here."""
        return self._carried([self.write(c, cur) for c in node.children], lambda args: self._call(node, args))

    def _call(self, node: Node, args: list[Val]) -> Val:
        name = str(node.value)
        if name not in _ARITY:
            raise Unwritten(f"the function {name}")
        if len(args) != _ARITY[name] and not (name == "not_null" and args):
            raise Unwritten(f"{name} with {len(args)} arguments, which Kyverno does not take")
        if name in _ON_TEXTS:
            return self._on_texts(name, args)
        if name == "regex_replace_all":
            return self._replaced(args)
        if name in {"to_string", "to_array", "not_null", "to_number", "type", "join", "sort", "label_match"}:
            return self._other(name, args)
        thrown = self._thrown(*args)
        wrong = ERRS  # an argument of a type the function does not take: an error, held as a value
        if name == "length":

            def sized(v: str) -> str:
                fits = f"type({v}) == string || type({v}) == list || type({v}) == map"
                return f"({fits} ? [dyn(double(size({v})))] : {wrong})"

            return Val(self.let(self.plain(args[0]), sized), miss=True, fails=thrown, errs=True)
        if name in {"keys", "values"}:
            k = self.names.new("k")

            def listed(v: str) -> str:
                each = k if name == "keys" else f"{v}[{k}]"
                return f"(type({v}) == map ? [dyn({v}.map({k}, {each}))] : {wrong})"

            objnum = name == "values" and args[0].objnum
            cel = self.let(self.plain(args[0]), listed)
            return Val(cel, miss=True, objnum=objnum, unordered=True, fails=thrown, errs=True)
        if name == "contains":
            i = self.names.new("i")

            def found(subject: str, wanted: str) -> str:
                # Go compares two values of an interface: the same type and the same value. A map or a list there
                # cannot be compared at all.
                among = self.unsure((args[0], args[1]), (subject, wanted), f"{subject}.exists({i}, {i} == {wanted})")
                held = f"(type({wanted}) == map || type({wanted}) == list ? {UNDECIDED} : {among})"
                text = f"(type({wanted}) == string ? {subject}.contains({wanted}) : false)"
                return (
                    f"(type({subject}) == string ? [dyn({text})] : (type({subject}) == list ? [dyn({held})] : {wrong}))"
                )

            cel = self.let(self.plain(args[0]), lambda s: self.let(self.plain(args[1]), lambda w: found(s, w)))
            return Val(cel, miss=True, fails=thrown, errs=True)
        pattern = node.children[0]
        if pattern.kind != "literal" or not isinstance(pattern.value, str):
            raise Unwritten("regex_match with a pattern that is not written out")
        if len(pattern.value) > 1024:
            raise Unwritten("regex_match with a pattern of more than 1024 characters, which Kyverno does not take")
        from kube_noob import cel as reader

        try:
            reader.evaluate(f'"".matches({_q(pattern.value)})', {})
        except reader.CelError as exc:
            raise Unwritten(f"regex_match with a pattern Go does not take: {exc}") from exc
        except reader.Unsupported:
            pass  # the API server reads it; from files it is then not told
        regex = _q(pattern.value)

        def matched(v: str) -> str:
            # A number is written out by Kyverno as a 32-bit float before it is matched: not followed.
            number = f"(type({v}) == int || type({v}) == double ? {UNDECIDED} : {wrong})"
            return f"(type({v}) == string ? [dyn({v}.matches({regex}))] : {number})"

        return Val(self.let(self.plain(args[1]), matched), miss=True, fails=thrown, errs=True)

    def _replaced(self, args: list[Val]) -> Val:
        """``regex_replace_all``. CEL replaces no expression by another, but it finds one. So it is followed for the
        shape most rules for images have: something at the front, in brackets, and then all the rest, ``(.*)$``."""
        regex, new = (a.texts[0] if a.texts is not None and len(a.texts) == 1 else None for a in (args[0], args[2]))
        if not isinstance(regex, str) or not isinstance(new, str):
            raise Unwritten("regex_replace_all with an expression or a replacement that is not written out")
        front, optional = _front(regex)
        parts = _expanded(new)
        s, f = self.names.new("s"), self.names.new("f")
        put = {0: s, 1: f, 2: f"{s}.substring(size({f}))"}
        made = " + ".join(put[p] if isinstance(p, int) else _q(p) for p in parts) or '""'
        found = _q(f"^(?:{front})")
        text = f"[{s}.find({_q(f'^(?:{front})?')})].map({f}, {made})[0]"
        if not optional:
            text = f"({s}.matches({found}) ? [{s}.find({found})].map({f}, {made})[0] : {s})"

        def body(v: str) -> str:
            # `.` does not take the end of a line, and a number is written out as a 32-bit float: neither is followed.
            whole = f'[string({v})].map({s}, {s}.contains("\\n") ? dyn({UNDECIDED}) : dyn({text}))[0]'
            number = f"type({v}) == int || type({v}) == double || type({v}) == bool ? {UNDECIDED} : {ERRS}"
            return f"(type({v}) == string ? [dyn({whole})] : ({number}))"

        return Val(self.let(self.plain(args[1]), body), miss=True, fails=args[1].fails, errs=True, kind="string")

    def _bound(self, args: list[Val], body: Callable[..., str]) -> str:
        """``body`` of the arguments, each worked out once."""

        def step(rest: list[Val], done: list[str]) -> str:
            if not rest:
                return body(*done)
            return self.let(self.plain(rest[0]), lambda v: step(rest[1:], [*done, v]))

        return step(args, [])

    def _on_texts(self, name: str, args: list[Val]) -> Val:
        """The functions whose arguments are texts, and an error where one is not."""

        def ascii_(v: str) -> str:
            # CEL changes the case of ASCII letters alone, and Go of all.
            return f'{v}.matches("^[[:ascii:]]*$")'

        def body(*v: str) -> str:
            made = {
                "to_upper": lambda: f"{ascii_(v[0])} ? dyn({v[0]}.upperAscii()) : {UNDECIDED}",
                "to_lower": lambda: f"{ascii_(v[0])} ? dyn({v[0]}.lowerAscii()) : {UNDECIDED}",
                "equal_fold": lambda: (
                    f"{ascii_(v[0])} && {ascii_(v[1])} ? dyn({v[0]}.lowerAscii() == {v[1]}.lowerAscii()) : {UNDECIDED}"
                ),
                "starts_with": lambda: f"{v[0]}.startsWith({v[1]})",
                "ends_with": lambda: f"{v[0]}.endsWith({v[1]})",
                "split": lambda: f"{v[0]}.split({v[1]})",
                "replace_all": lambda: f"{v[0]}.replace({v[1]}, {v[2]})",
                "trim_prefix": lambda: f"{v[0]}.startsWith({v[1]}) ? {v[0]}.substring({v[1]}.size()) : {v[0]}",
            }[name]()
            texts = " && ".join(f"type({x}) == string" for x in v)
            return f"({texts} ? [dyn({made})] : {ERRS})"

        kind = "list" if name == "split" else "" if name in {"equal_fold", "starts_with", "ends_with"} else "string"
        return Val(self._bound(args, body), miss=True, fails=any(a.fails for a in args), errs=True, kind=kind)

    def _other(self, name: str, args: list[Val]) -> Val:
        first, objnum = args[0], any(a.objnum for a in args)
        fails, unordered = any(a.fails for a in args), any(a.unordered for a in args)
        if name == "to_string":
            if unordered:
                raise Unwritten("the keys or values of a map as a text, whose order Kyverno leaves to chance")
            return Val(self._bound(args, lambda v: f"dyn({self.written_out(v)})"), kind="string", fails=fails)
        if name == "to_array":
            made = self._bound(args, lambda v: f"dyn(type({v}) == list ? dyn({v}) : dyn([{v}]))")
            return Val(made, objnum=objnum, kind="list", unordered=unordered, fails=fails)
        if name == "not_null":

            def chosen(*v: str) -> str:
                out = "dyn(null)"
                for x in reversed(v):
                    out = f"({x} != null ? {x} : {out})"
                return out

            return Val(self._bound(args, chosen), objnum=objnum, unordered=unordered, fails=fails)
        if name == "to_number":

            def number(v: str) -> str:
                none = f"({v}.matches({_q(_NO_FLOAT)}) ? dyn(null) : {UNDECIDED})"
                read = f"({v}.matches({_q(_FLOAT)}) ? dyn(double({v})) : {none})"
                held = self.unsure((first,), (v,), f"dyn(double({v}))")
                return f"(type({v}) == string ? {read} : ({is_number(v)} ? {held} : dyn(null)))"

            return Val(self._bound(args, number), fails=fails)
        if name == "type":

            def named(v: str) -> str:
                number = self.unsure((first,), (v,), 'dyn("number")')
                out = number
                for kind, word in (("map", "object"), ("list", "array"), ("bool", "boolean"), ("string", "string")):
                    out = f'(type({v}) == {kind} ? dyn("{word}") : {out})'
                return f'({v} == null ? dyn("null") : {out})'

            return Val(
                self._bound(args, named), texts=("string", "boolean", "null", "array", "object", "number"), fails=fails
            )
        x = self.names.new("x")
        if name == "join":
            if unordered:
                raise Unwritten("the keys or values of a map as a text, whose order Kyverno leaves to chance")

            def joined(sep: str, items: str) -> str:
                texts = f"type({sep}) == string && type({items}) == list && {items}.all({x}, type({x}) == string)"
                return f"({texts} ? [dyn({items}.map({x}, string({x})).join(string({sep})))] : {ERRS})"

            return Val(self._bound(args, joined), miss=True, kind="string", errs=True, fails=fails)
        if name == "sort":
            # The API server has no sort, so the list is left as it is and taken only where its order is no matter.
            def ordered(items: str) -> str:
                texts = f"{items}.all({x}, type({x}) == string)"
                numbers = self.unsure((first,), (items,), f"{items}.all({x}, {is_number(x)})")
                return f"(type({items}) == list && ({texts} || {numbers}) ? [dyn({items})] : {ERRS})"

            made = self._bound(args, ordered)
            return Val(made, miss=True, objnum=objnum, unordered=True, kind="list", errs=True, fails=fails)

        def labels(a: str, b: str) -> str:
            same = self.unsure((args[0], args[1]), (f"{a}[{x}]", f"{b}[{x}]"), f"{a}[{x}] == {b}[{x}]")
            return f"(type({a}) == map && type({b}) == map ? [dyn({a}.all({x}, {x} in {b} && {same}))] : {ERRS})"

        return Val(self._bound(args, labels), miss=True, errs=True, fails=fails)

    def _multilist(self, node: Node, cur: Val) -> Val:
        # What Kyverno reads an expression on is always there, and only what is read further down can be null.
        c = cur if cur.where == "root" else self._value(cur)
        sure = c.shape == "map" or c.where == "root"

        def made(items: list[Val]) -> Val:
            body = "[" + ", ".join(f"dyn({self.plain(i)})" for i in items) + "]"
            return Val(
                f"dyn({body})" if sure else f"({c.cel} == null ? dyn(null) : dyn({body}))",
                objnum=any(i.objnum for i in items),
                fails=any(i.fails for i in items),
                unordered=any(i.unordered for i in items),
            )

        items = [self.write(child, c) for child in node.children]
        return self._unless_null(c, sure, items, made)

    def _unless_null(self, c: Val, sure: bool, items: list[Val], made: Callable[[list[Val]], Val]) -> Val:
        """A list or a map made of what is read on ``c``. On null none is made and nothing is read, so an error in it
        is none."""
        whole = self._carried(items, made)
        if whole.errs and not sure:
            return replace(whole, cel=f"({c.cel} == null ? [dyn(null)] : {whole.cel})")
        return whole

    def _multihash(self, node: Node, cur: Val) -> Val:
        c = cur if cur.where == "root" else self._value(cur)
        sure = c.shape == "map" or c.where == "root"
        names = [str(pair.value) for pair in node.children]
        if len(set(names)) != len(names):
            raise Unwritten("a hash with a name twice")

        def made(items: list[Val]) -> Val:
            pairs = zip(names, items, strict=True)
            body = "{" + ", ".join(f"{_q(k)}: dyn({self.plain(i)})" for k, i in pairs) + "}"
            return Val(
                f"dyn({body})" if sure else f"({c.cel} == null ? dyn(null) : dyn({body}))",
                objnum=any(i.objnum for i in items),
                fails=any(i.fails for i in items),
                unordered=any(i.unordered for i in items),
            )

        return self._unless_null(c, sure, [self.write(pair.children[0], c) for pair in node.children], made)


#: What is under ``request`` and has names of its own, and whether each is always there.
_REQUEST_PARTS: dict[str, dict[str, bool]] = {
    "userInfo": {"username": False, "uid": False, "groups": False},
    "kind": {"group": True, "version": True, "kind": True},
    "resource": {"group": True, "version": True, "resource": True},
}
#: What Go's strings.TrimSpace takes off.
_GO_SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B)))
#: What Kyverno's check of a policy wants somewhere in every variable (pkg/engine/context, ReservedKeys).
_ALLOWED = re.compile(
    r"request|serviceAccountName|serviceAccountNamespace|element|elementIndex|@|images|image|([a-z_0-9]+\()[^{}]"
)


def variable(text: str) -> str:
    """What stands between ``{{`` and ``}}``, as Kyverno looks it up."""
    out = text.strip(_GO_SPACE)
    if out.startswith("-") or out == "@" or not out:
        raise Unwritten(f"the variable {_MARKED.sub('...', text)[:60]!r}")
    return out


def write(text: str, world: World, names: Any, held: list[str] | None = None) -> Val:
    """One expression of a ``{{ }}``, as CEL: plain, or a list that is empty where Kyverno finds a field missing.
    ``held`` is what the marks in it stand for (`template`)."""
    return write_on(text, world, names, held)


def write_on(text: str, world: World, names: Any, held: list[str] | None = None, on: Val | None = None) -> Val:
    """`write`, or with ``on`` one expression read on a value of its own."""
    try:
        made = Writer(world, names, held).query(text, on)
    except RecursionError as exc:
        raise Unwritten("an expression that is nested too deeply") from exc
    if made.where:
        raise Unwritten("request as a value, with all that Kyverno puts in it")
    return made


def marks(text: str) -> list[int]:
    """Which of the variables inside it an expression reads, by the numbers `template` gave them."""
    return list(dict.fromkeys(map(int, _MARKED.findall(text))))


def mentions(text: str, name: str) -> bool:
    """Whether Kyverno finds the name of a context entry in an expression (``NewDeferredLoader``)."""
    return re.search(rf"(?:\A|[^.0-9A-Za-z]){name}(?![0-9A-Za-z_])", text) is not None


def write_text(text: str, world: World, names: Any, held: list[str]) -> Val:
    """A text with variables inside it (`template`): a text, or an error where a variable has no value."""
    try:
        return Writer(world, names, held).spliced(text)
    except RecursionError as exc:
        raise Unwritten("an expression that is nested too deeply") from exc
