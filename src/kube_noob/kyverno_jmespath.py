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
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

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
                decoded = json.loads('"' + body + '"')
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
                return Node("literal", json.loads(text, parse_constant=_no_constant))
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
    #: What else has a name beside ``request``: the element of a foreach.
    bound: Mapping[str, Val] = field(default_factory=dict)


@dataclass(frozen=True)
class Val:
    """A value written as CEL: plain, or where ``miss`` a list of one that is empty for a field that is not there."""

    cel: str
    miss: bool = False
    #: It may hold a number that comes from the object, so that how numbers are held can matter.
    objnum: bool = False
    #: Every text it can be, where that is known.
    texts: tuple[str, ...] | None = None
    #: "root", "request" and "nothing" (see `World.old`) are not values: only a name can follow them.
    where: str = ""
    #: "map" where it is surely a map, "map?" where it is that or null.
    shape: str = ""
    #: A list in an order Kyverno leaves to chance: the keys or the values of a map.
    unordered: bool = False
    #: Some part of it fails outright where Kyverno has an error of its own, and nothing around it can take that back.
    fails: bool = False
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


class Writer:
    """Writes the tree of one expression as CEL, in one world."""

    def __init__(self, world: World, names: Any) -> None:
        self.world = world
        self.names = names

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
            words = {"valueprojection": "a projection over the values of a map, whose order Kyverno leaves to chance",
                     "slice": "a slice", "expref": "an expression handed to a function",
                     "multihash": "a hash", "pair": "a hash"}  # fmt: skip
            raise Unwritten(words.get(node.kind, node.kind))
        return made(node, cur)  # type: ignore[no-any-return]

    def _field(self, node: Node, cur: Val) -> Val:
        from kube_noob import kyverno_compile as kc

        name = str(node.value[0])
        if cur.where == "root":
            if name in self.world.bound:
                return self.world.bound[name]
            if name != "request":
                raise Unwritten(f"{name}, which is not part of the request")
            return Val("", where="request")
        if cur.where == "request":
            w = self.world
            if name == "operation":
                return Val(w.operation, texts=_OPERATIONS)
            if name not in {"object", "oldObject"}:
                raise Unwritten(f"request.{name}")
            if name == "oldObject" and w.old is None:
                return Val("", where="nothing")
            if name == "oldObject" and w.old_missing:
                return Val(f"({w.old} == null ? [] : [{w.old}])", miss=True, objnum=True)
            cel, null = (w.obj, w.obj_null) if name == "object" else (w.old, w.old_null)
            return Val(str(cel), objnum=True, shape="map?" if null else "map")
        if cur.where == "nothing":
            return Val("[]", miss=True)
        c = cur.cel
        there = f"({kc.has(c, name)} ? [{kc.at(c, name)}] : [])"
        if cur.shape == "map":
            return Val(there, miss=True, objnum=cur.objnum)
        if cur.shape == "map?":
            return Val(f"({c} == null ? [dyn(null)] : {there})", miss=True, objnum=cur.objnum)
        return Val(f"(type({c}) == map ? {there} : [dyn(null)])", miss=True, objnum=cur.objnum)

    def _chain(self, left: Val, right: Node) -> Val:
        """The right of a path, read on what its left gave. A field that was not there on the left stays so."""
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
            raise Unwritten("an element by its place among the keys or values of a map, whose order is left to chance")
        c, n = self._value(cur).cel, int(node.value)
        found = (
            f"(size({c}) > {n} ? {c}[{n}] : dyn(null))"
            if n >= 0
            else f"(size({c}) >= {-n} ? {c}[size({c}) - {-n}] : dyn(null))"
        )
        return Val(f"(type({c}) == list ? {found} : dyn(null))", objnum=cur.objnum)

    def _literal(self, node: Node, cur: Val) -> Val:
        texts = (node.value,) if isinstance(node.value, str) else None
        return Val(f"dyn({literal(node.value)})", texts=texts)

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
        e = self.names.new("e")
        cel = self.let(
            self.swallowed(inner),
            lambda v: f"(type({v}) == list ? dyn({v}.map({e}, type({e}) == list ? {e} : [{e}]).flatten()) : dyn(null))",
        )
        return Val(cel, objnum=inner.objnum, unordered=inner.unordered, fails=inner.fails)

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
        left = self.write(node.children[0], cur)
        e = self.names.new("e")
        made = self.write(node.children[1], Val(e, objnum=left.objnum))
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
        arity = {"length": 1, "keys": 1, "values": 1, "contains": 2, "regex_match": 2}
        if name not in arity:
            raise Unwritten(f"the function {name}")
        if len(args) != arity[name]:
            raise Unwritten(f"{name} with {len(args)} arguments, which Kyverno does not take")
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
        if any(i.errs for i in items) and not sure:
            # On null there is no list to make and nothing in it is read, so an error in it is none.
            whole = self._carried(items, made)
            return replace(whole, cel=f"({c.cel} == null ? [dyn(null)] : {whole.cel})")
        return self._carried(items, made)


def write(text: str, world: World, names: Any) -> Val:
    """One expression of a ``{{ }}``, as CEL: plain, or a list that is empty where Kyverno finds a field missing."""
    try:
        made = Writer(world, names).write(parse(text), Val("", where="root"))
    except RecursionError as exc:
        raise Unwritten("an expression that is nested too deeply") from exc
    if made.where:
        raise Unwritten("request as a value, with all that Kyverno puts in it")
    return made
