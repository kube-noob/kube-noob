"""Kyverno's preconditions and ``deny`` conditions, written as CEL (G655).

A condition is a key, an operator and a value. Key and value are JSON in which a text that is one ``{{ }}`` stands
for what its JMESPath finds (`kyverno_jmespath`), and Kyverno's operators then compare what they are given by its
type: a text as a duration if both are durations, else as a quantity if the key is one, else by wildcard; a number
with a text by reading the text as a number; a list against a list as sets.

Three answers come out of a block of conditions, and all three are kept: it holds, it does not, or Kyverno could not
resolve a variable, which is an error of the rule and refuses the request where the policy fails closed. They are
found in Kyverno's order, because an ``any`` that has held stops before a later condition can fail.

Where an operand has a value Kyverno reads in a way CEL cannot follow, the expression fails on purpose and so
refuses: a text that Kyverno would use as a pattern, a number where Kyverno holds numbers in two ways. What cannot be
written at all is refused when the policy is compiled (`Unwritten`).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

from kube_noob import cel
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_jmespath as kj
from kube_noob.kyverno_jmespath import UNDECIDED, Unwritten, Val, World

__all__ = ["ERROR", "FALSE", "TRUE", "conditions", "has_variables", "reads_object", "written"]

FALSE, TRUE, ERROR = 0, 1, 2

_VARIABLE = re.compile(r"(^|[^\\])(\{\{(?:\{[^{}]*\}|[^{}])*\}\})")
_WHOLE = re.compile(r"\{\{(?:\{[^{}]*\}|[^{}])*\}\}\Z")
_INT_15 = "^[+-]?[0-9]{1,15}$"
#: What Kyverno's check of a policy wants somewhere in every variable (pkg/engine/context, ReservedKeys).
_ALLOWED = re.compile(
    r"request|serviceAccountName|serviceAccountNamespace|element|elementIndex|@|images|image|([a-z_0-9]+\()[^{}]"
)
_NO = object()
_KINDS = ("string", "number", "bool", "null", "map", "list")
#: A text that could be JSON, which Kyverno then reads as a list of texts.
_MAYBE_JSON = '^[ \\t\\r\\n]*([\\[{"0-9-]|true|false|null)'
_BIG = "9007199254740992.0"


def has_variables(value: Any) -> bool:
    """Whether Kyverno would substitute anything in this JSON: a ``{{ }}``, a ``$( )``, or an escaped one."""
    if isinstance(value, str):
        return "{{" in value or "$(" in value
    if isinstance(value, list):
        return any(has_variables(v) for v in value)
    if isinstance(value, dict):
        return any(has_variables(k) or has_variables(v) for k, v in value.items())
    return False


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "string"
    return "map" if isinstance(value, dict) else "list"


def _go_text(value: Any) -> str | None:
    """Go's ``fmt.Sprint`` of a text, a number held as a float, or a bool; None for what Kyverno cannot compare."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return cel._shortest(float(value))
    return None


def _wild(text: str) -> bool:
    return "*" in text or "?" in text


def _is_duration(text: str) -> bool:
    return text != "0" and kc._go_duration(text) is not None


def _is_quantity(text: str) -> bool:
    return kc._go_quantity(text) is not None


@dataclass(frozen=True)
class Operand:
    """One side of a condition: a value known when the policy is compiled, or one CEL works out."""

    cel: str
    lit: Any = _NO
    objnum: bool = False
    #: Every text it can be, where it is surely a text.
    texts: tuple[str, ...] | None = None

    @property
    def known(self) -> bool:
        return self.lit is not _NO

    def kinds(self) -> tuple[str, ...]:
        if self.known:
            return (_kind(self.lit),)
        return ("string",) if self.texts is not None else _KINDS

    def may(self, test: Any) -> bool:
        return self.texts is None or any(test(t) for t in self.texts)

    def surely(self, test: Any) -> bool:
        return self.texts is not None and all(test(t) for t in self.texts)


def _is(kind: str, v: str) -> str:
    if kind == "number":
        return kj.is_number(v)
    return f"{v} == null" if kind == "null" else f"type({v}) == {kind}"


def _dispatch(op: Operand, cell: Any) -> str:
    """One answer for each kind of value the operand can be, asked of it in turn."""
    made = [(kind, str(cell(kind))) for kind in op.kinds()]
    if len(made) == 1 or len({then for _, then in made}) == 1:
        return made[0][1]
    # The answer most kinds share is the one given without asking.
    answers = [then for _, then in made]
    rest = max(dict.fromkeys(answers), key=answers.count)
    asked = [(kind, then) for kind, then in made if then != rest]
    return "(" + "".join(f"{_is(kind, op.cel)} ? {then} : " for kind, then in asked) + rest + ")"


def _not(expr: str) -> str:
    return {"true": "false", "false": "true"}.get(expr, f"!({expr})")


def _or(parts: list[str]) -> str:
    parts = [p for p in parts if p != "false"]
    if "true" in parts:
        return "true"
    return "(" + " || ".join(parts) + ")" if len(parts) > 1 else (parts[0] if parts else "false")


class _Operators:
    def __init__(self, world: World, names: Any) -> None:
        self.world = world
        self.names = names

    # -- Equals and NotEquals (equal.go, notequal.go) ------------------------------------------------------------------

    def equals(self, key: Operand, value: Operand) -> str:
        return _dispatch(key, lambda kk: _dispatch(value, lambda vk: self._equal(kk, vk, key, value)))

    def not_equals(self, key: Operand, value: Operand) -> str:
        # A key that is null is of no type Kyverno compares, and then NotEquals is false as Equals is.
        return _dispatch(
            key,
            lambda kk: "false" if kk == "null" else _not(_dispatch(value, lambda vk: self._equal(kk, vk, key, value))),
        )

    def _equal(self, kk: str, vk: str, key: Operand, value: Operand) -> str:
        k, v = key.cel, value.cel
        if kk == "string":
            if vk == "string":
                return self._texts(key, value)
            if vk == "number" and key.may(_is_duration):
                # Kyverno takes the number for seconds, cut to a whole number: not followed here.
                if key.surely(_is_duration):
                    return UNDECIDED
                return f'({k}.matches({kc.q(kc._DURATION_TEXT)}) && {k} != "0" ? {UNDECIDED} : false)'
            return "false"
        if kk == "number":
            if vk == "number":
                return self._unsure_big((key, value), f"double({k}) == double({v})")
            return self._number_text(key, value) if vk == "string" else "false"
        if kk == "bool":
            return f"{k} == {v}" if vk == "bool" else "false"
        if kk in {"map", "list"} and vk == kk:
            return self._deep(key, value)
        return "false"

    def _unsure_big(self, sides: tuple[Operand, ...], then: str) -> str:
        """A whole number of the object past what a float holds exactly is not the same number in both readings."""
        if self.world.ints == "float":
            return then
        held = [s.cel for s in sides if s.objnum]
        if not held:
            return then
        big = " || ".join(f"double({n}) >= {_BIG} || double({n}) <= -{_BIG}" for n in held)
        return f"({big} ? {UNDECIDED} : {then})"

    def _number_text(self, key: Operand, value: Operand) -> str:
        """A number against a text: Kyverno reads the text as a number, as a float where the key is one."""
        k, v = key.cel, value.cel
        sure = self.world.ints == "float" or not key.objnum
        whole = f"(double({k}) == double(int({k})))" if not sure else ""
        if value.known:
            text = str(value.lit)
            try:
                number = cel._go_float(text)
            except cel.CelError:
                number = None
            both_ways = re.fullmatch(r"[+-]?[0-9]{1,15}", text) is not None
            if number is None or not math.isfinite(number):
                made = "false"
            else:
                made = f"double({k}) == {kj.literal(number)}"
            if sure or both_ways or number is None:
                return made
            return f"({kj.is_number(k)} && {whole} ? {UNDECIDED} : {made})"
        made = (
            f"({v}.matches({kc.q(kc._FLOAT_TEXT)}) ? double({v}) == double({k}) : "
            f"({v}.matches({kc.q(kc._ODD_FLOAT)}) ? {UNDECIDED} : false))"
        )
        if sure:
            return made
        plain = f"{v}.matches({kc.q(_INT_15)})"
        odd = f"({v}.matches({kc.q(kc._FLOAT_TEXT)}) || {v}.matches({kc.q(kc._ODD_FLOAT)}))"
        return f"({whole} && !{plain} ? ({odd} ? {UNDECIDED} : false) : {made})"

    def _durations(self, a: str, b: str) -> str:
        """Two durations, equal as Kyverno finds them: by their seconds as floats."""

        def small(d: str) -> str:
            return f'duration({d}) < duration("240h") && duration({d}) > duration("-240h")'

        apart = f'(duration({a}) - duration({b}) >= duration("1s") || duration({b}) - duration({a}) >= duration("1s"))'
        near = f"({small(a)} && {small(b)})"
        return f"(duration({a}) == duration({b}) ? true : ({near} || {apart} ? false : {UNDECIDED}))"

    def _texts(self, key: Operand, value: Operand) -> str:
        k, v = key.cel, value.cel
        duration_text = kc.q(kc._DURATION_TEXT)
        # 3. the value is a wildcard pattern for the key
        if value.known:
            out = kc.wildcard(str(value.lit), k)
        elif value.surely(lambda t: not _wild(t)):
            out = f"{k} == {v}"
        else:
            out = f'({v}.contains("*") || {v}.contains("?") ? {UNDECIDED} : {k} == {v})'
        # 2. a key that is a quantity is compared as one, and equals nothing that is none
        if key.may(_is_quantity):
            if value.known:
                same = f"quantity({k}).compareTo(quantity({v})) == 0" if _is_quantity(str(value.lit)) else "false"
            elif not value.may(_is_quantity):
                same = "false"
            else:
                same = f"(isQuantity({v}) ? quantity({k}).compareTo(quantity({v})) == 0 : false)"
            out = same if key.surely(_is_quantity) else f"(isQuantity({k}) ? {same} : {out})"
        # 1. two durations are compared as durations; "0" is none to Kyverno
        value_may = _is_duration(str(value.lit)) if value.known else value.may(_is_duration)
        if key.may(_is_duration) and value_may:
            tests = []
            if not key.surely(_is_duration):
                tests.append(f'{k}.matches({duration_text}) && {k} != "0"')
            if not (value.known or value.surely(_is_duration)):
                tests.append(f'{v}.matches({duration_text}) && {v} != "0"')
            same = self._durations(k, v)
            out = f"({' && '.join(tests)} ? {same} : {out})" if tests else same
        return out

    def _no_numbers(self, op: Operand, depth: int = 3) -> str:
        """Whether a map or a list holds no number down to a depth; past it, it is not known and so is no."""
        if op.known:
            return "true" if '"n"' not in json.dumps(_shape(op.lit, depth)) else "false"
        return self._numberless(op.cel, depth)

    def _numberless(self, v: str, depth: int) -> str:
        scalar = f"(type({v}) == string || type({v}) == bool || {v} == null)"
        if depth == 0:
            return scalar
        e = self.names.new("e")
        inner = self._numberless(e, depth - 1)
        return (
            f"({scalar} || (type({v}) == list && {v}.all({e}, {inner})) || "
            f"(type({v}) == map && {v}.all({e}, {self._numberless(f'{v}[{e}]', depth - 1)})))"
        )

    def _deep(self, key: Operand, value: Operand) -> str:
        """Two maps or two lists. Kyverno compares them as Go does, where 1 as an integer is not 1 as a float, and
        where two whole numbers past what a float holds are the same number. Without a number in them it is plain."""
        k, v = key.cel, value.cel
        plain = f"{self._no_numbers(key)} && {self._no_numbers(value)}"
        if self.world.ints != "float" and (key.objnum or value.objnum):
            return f"({plain} ? {k} == {v} : {UNDECIDED})"
        return f"({k} == {v} ? true : (size({k}) != size({v}) || ({plain}) ? false : {UNDECIDED}))"

    # -- AnyIn and AnyNotIn (anyin.go, anynotin.go) --------------------------------------------------------------------

    def _text_of(self, e: str, objnum: bool) -> str:
        """``fmt.Sprint`` of an element that is a text, a number or a bool."""
        number = f"string(double({e}))"
        if objnum and self.world.ints != "float":
            # An integer is written in digits and a float with an exponent from a million on.
            number = f"(double({e}) >= 1000000.0 || double({e}) <= -1000000.0 ? {UNDECIDED} : {number})"
        return f"(type({e}) == string ? {e} : (type({e}) == bool ? string({e}) : {number}))"

    def _comparable(self, e: str) -> str:
        return f"(type({e}) == string || type({e}) == bool || {kj.is_number(e)})"

    def _as_patterns(self, value: Any) -> tuple[list[str], bool] | None:
        """The texts a literal value stands for as a set, and whether one of them matches anything at all.
        None where Kyverno finds the value to be of a type it cannot use."""
        if isinstance(value, list):
            texts = [t for t in (_go_text(v) for v in value) if t is not None]
        elif isinstance(value, str):
            try:
                parsed = json.loads(value, parse_constant=_no_constant)
            except ValueError:
                texts = [value]
            else:
                if parsed is None:
                    texts = []
                elif isinstance(parsed, list) and all(p is None or isinstance(p, str) for p in parsed):
                    texts = [p or "" for p in parsed]
                else:
                    return None
        elif isinstance(value, bool | int | float):
            texts = [str(_go_text(value))]
        else:
            return None
        return texts, any(t != "" and t.strip("*") == "" for t in texts)

    def _one_in(self, text: str, value: Operand, sure_plain: bool) -> str:
        """``anyKeyExistsInArray`` for a key that is one text: 0 where the value is of a type Kyverno cannot use,
        2 where the key is in it and 1 where it is not. ``text`` is CEL for the key as a text."""
        v = value.cel

        def guard(then: str) -> str:
            """A key with a wildcard in it is itself a pattern to Kyverno, which CEL cannot run."""
            if sure_plain:
                return then
            return f'({text}.contains("*") || {text}.contains("?") ? {UNDECIDED} : {then})'

        def found(hit: str) -> str:
            return {"true": "2", "false": "1"}.get(hit, f"({hit} ? 2 : 1)")

        def cell(vk: str) -> str:
            if vk in {"map", "null"}:
                return "0"
            if vk in {"number", "bool"}:
                other = kc.q(str(_go_text(value.lit))) if value.known else self._text_of(v, value.objnum)
                return found(f"{text} == {other}")
            if vk == "list":
                if value.known:
                    texts = [t for t in (_go_text(x) for x in value.lit) if t is not None]
                    # An element that is a map, a list or null is matched only by a key that is all stars: guarded.
                    return found(guard(_or([kc.wildcard(t, text) for t in dict.fromkeys(texts)])))
                e = self.names.new("e")
                wild = f'{v}.exists({e}, type({e}) == string && ({e}.contains("*") || {e}.contains("?")))'
                there = f"{v}.exists({e}, {self._comparable(e)} && {self._text_of(e, value.objnum)} == {text})"
                return found(guard(f"({wild} ? {UNDECIDED} : {there})"))
            if not value.known:
                # A text of the object as the value: a pattern, a range or JSON to Kyverno, none of which CEL can run.
                in_range = kc.q(kc._IN_RANGE.pattern.replace(chr(92) + "Z", "$"))
                unsure = (
                    f'{v}.contains("*") || {v}.contains("?") || {v}.matches({kc.q(_MAYBE_JSON)}) || '
                    f"{v}.matches({in_range})"
                )
                return found(f"({text} == {v} ? true : ({unsure} ? {UNDECIDED} : false))")
            raw = str(value.lit)
            first = kc.wildcard(raw, text)
            if kc._operator(raw) == "-":
                return found(_or([first, kc.leaf(raw, text)]))
            usable = self._as_patterns(raw)
            if usable is None:
                return f"({first} ? 2 : 0)"
            return found(_or([first, *(f"{text} == {kc.q(t)}" for t in dict.fromkeys(usable[0]))]))

        return _dispatch(value, cell)

    def _set_in(self, key: Operand, value: Operand, negated: bool) -> str:
        """``anySetExistsInArray``: a key that is a list, against the value as a set."""
        k, v = key.cel, value.cel
        e = self.names.new("e")
        text = self._text_of(e, key.objnum)
        wild_key = f'{k}.exists({e}, type({e}) == string && ({e}.contains("*") || {e}.contains("?")))'

        def over(match: str) -> str:
            """Some element in the set (AnyIn), or some element not in it (AnyNotIn)."""
            hit = f"!({match})" if negated else match
            return f"({wild_key} ? {UNDECIDED} : {k}.exists({e}, {hit}))"

        def cell(vk: str) -> str:
            if vk in {"map", "null"}:
                return "false"
            if not value.known:
                if vk == "string":
                    return UNDECIDED
                if vk == "list":
                    f = self.names.new("e")
                    wild = f'{v}.exists({f}, type({f}) == string && ({f}.contains("*") || {f}.contains("?")))'
                    other = self._text_of(f, value.objnum)
                    found = f"{self._comparable(e)} && {v}.exists({f}, {self._comparable(f)} && {other} == {text})"
                    return f"({wild} ? {UNDECIDED} : {over(found)})"
                return over(f"{self._comparable(e)} && {text} == {self._text_of(v, value.objnum)}")
            raw = value.lit
            if isinstance(raw, str) and kc._operator(raw) == "-":
                ranged = raw.replace("-", "!-", 1) if negated else raw
                one = f"size({k}) == 1 && {self._comparable(f'{k}[0]')} && {self._text_of(f'{k}[0]', key.objnum)} == {kc.q(raw)}"  # noqa: E501
                shown = f'({self._comparable(e)} ? {text} : "")'
                inside = f"{k}.exists({e}, {self._let(shown, lambda t: kc.leaf(ranged, t))})"
                return f"({one} ? {'false' if negated else 'true'} : {inside})"
            usable = self._as_patterns(raw)
            if usable is None:
                # A text that is JSON and no list of texts is of no use to Kyverno, unless the key is that one text.
                if not isinstance(raw, str):
                    return "false"
                made = "false"
            else:
                texts, universal = usable
                match = _or([kc.wildcard(t, text) for t in dict.fromkeys(texts)])
                match = f"({self._comparable(e)} ? {match} : {'true' if universal else 'false'})"
                made = over(match)
            if isinstance(raw, str):
                one = f"size({k}) == 1 && {self._comparable(f'{k}[0]')} && {self._text_of(f'{k}[0]', key.objnum)} == {kc.q(raw)}"  # noqa: E501
                made = f"({one} ? {'false' if negated else 'true'} : {made})"
            return made

        return _dispatch(value, cell)

    def _let(self, value: str, body: Any) -> str:
        name = self.names.new("t")
        return f"[{value}].map({name}, {body(name)})[0]"

    def any_in(self, key: Operand, value: Operand, negated: bool = False) -> str:
        k = key.cel

        def cell(kk: str) -> str:
            if kk in {"map", "null"}:
                return "false"
            if kk == "list":
                return self._set_in(key, value, negated)
            if key.known:
                text, plain = kc.q(str(_go_text(key.lit))), not _wild(str(_go_text(key.lit)))
            elif kk == "string":
                text, plain = k, key.surely(lambda t: not _wild(t))
            else:
                text, plain = self._text_of(k, key.objnum), True
            status = self._one_in(text, value, plain)
            if status in {"0", "1", "2"}:
                return "true" if status == ("1" if negated else "2") else "false"
            return f"{status} == {1 if negated else 2}"

        return _dispatch(key, cell)


def _no_constant(text: str) -> Any:
    raise ValueError(text)


def _shape(value: Any, depth: int) -> Any:
    """A literal with its numbers marked, and whatever lies past the depth marked as one too."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return ""
    if isinstance(value, int | float) or depth == 0:
        return "n"
    if isinstance(value, list):
        return [_shape(v, depth - 1) for v in value]
    return [_shape(v, depth - 1) for v in value.values()]


_OPERATORS = {
    "equals": "equals", "equal": "equals", "notequals": "not_equals", "notequal": "not_equals",
    "anyin": "any_in", "anynotin": "any_not_in",
}  # fmt: skip


class _Conditions:
    def __init__(self, world: World, names: Any, delete: bool) -> None:
        self.world = world
        self.names = names
        self.delete = delete
        self.ops = _Operators(world, names)
        #: Whether some variable can be a field that is not there, which is an error of the rule.
        self.can_error = False

    def operand(self, raw: Any) -> Operand | Val:
        """A side of a condition: a literal, or the value of the one ``{{ }}`` it is."""
        if not has_variables(raw):
            return Operand(f"dyn({kj.literal(raw)})", lit=raw, texts=(raw,) if isinstance(raw, str) else None)
        if not isinstance(raw, str) or not _WHOLE.match(raw) or "$(" in raw:
            raise Unwritten("a value with a variable inside a longer text, or inside a list or a map")
        text = raw.replace("{{", "").replace("}}", "").strip(kc._GO_SPACE)
        if text.startswith("-") or text == "@" or not text:
            raise Unwritten(f"the variable {raw[:60]!r}")
        if not _ALLOWED.search(text):
            raise Unwritten(f"the variable {raw[:60]!r}, which Kyverno does not take")
        if self.delete:
            text = text.replace("request.object", "request.oldObject")
        try:
            return kj.write(text, self.world, self.names)
        except kj.JmesSyntaxError as exc:
            raise Unwritten(f"a variable that is no JMESPath Kyverno takes: {exc}") from exc

    def one(self, condition: Any) -> str:
        if not isinstance(condition, dict) or set(condition) - {"key", "operator", "value", "message"}:
            raise Unwritten("a condition that is no key, operator and value")
        word = str(condition.get("operator") or "")
        if condition.get("key") is None or condition.get("value") is None or not word:
            raise Unwritten("a condition without a key, an operator or a value, which Kyverno does not take")
        method = _OPERATORS.get(word.lower())
        if method is None:
            raise Unwritten(f"the operator {word or 'that is missing'}")
        # Each side is worked out once and in Kyverno's order: the key, and only then the value.
        sides: list[Operand] = []
        held: list[tuple[str, Val]] = []
        for raw in (condition.get("key"), condition.get("value")):
            made = self.operand(raw)
            if isinstance(made, Val):
                n = self.names.new("c")
                held.append((n, made))
                self.can_error = self.can_error or made.miss
                made = Operand(f"{n}[0]" if made.miss else n, objnum=made.objnum, texts=made.texts)
            sides.append(made)
        key, value = sides
        if method == "any_not_in":
            body = self.ops.any_in(key, value, negated=True)
        else:
            body = getattr(self.ops, method)(key, value)
        out = f"({body} ? {TRUE} : {FALSE})"
        for n, val in reversed(held):
            inner = f"(size({n}) != 1 ? {ERROR} : {out})" if val.miss else out
            out = f"[{val.cel}].map({n}, {inner})[0]"
        return out

    def block(self, conditions: Any) -> str:
        """A block's answer: 1 where it holds, 0 where it does not, 2 where Kyverno has an error."""
        if conditions is None:
            return str(TRUE)
        if isinstance(conditions, list):
            return self.every([self.one(c) for c in conditions])
        if not isinstance(conditions, dict) or set(conditions) - {"any", "all"}:
            raise Unwritten("conditions that are neither a list nor any and all")
        some, every = conditions.get("any"), conditions.get("all")
        if not (some is None or isinstance(some, list)) or not (every is None or isinstance(every, list)):
            raise Unwritten("conditions whose any or all is no list")
        first = str(TRUE) if some is None else self.some([self.one(c) for c in some])
        second = self.every([self.one(c) for c in every or []])
        if first == str(TRUE):
            return second
        # `all` is asked even after `any` has not held, so an error in it is still an error.
        a, b = self.names.new("a"), self.names.new("b")
        return (
            f"[{first}].map({a}, {a} == {ERROR} ? {ERROR} : "
            f"[{second}].map({b}, {b} == {ERROR} ? {ERROR} : "
            f"({a} == {TRUE} && {b} == {TRUE} ? {TRUE} : {FALSE}))[0])[0]"
        )

    def every(self, parts: list[str]) -> str:
        """Each in turn until one does not hold: that one's answer, or 1."""
        out = str(TRUE)
        for part in reversed(parts):
            s = self.names.new("s")
            out = f"[{part}].map({s}, {s} == {TRUE} ? {out} : {s})[0]"
        return out

    def some(self, parts: list[str]) -> str:
        """Each in turn until one holds or fails: that one's answer, or 0."""
        out = str(FALSE)
        for part in reversed(parts):
            s = self.names.new("s")
            out = f"[{part}].map({s}, {s} == {FALSE} ? {out} : {s})[0]"
        return out


def conditions(raw: Any, world: World, names: Any, delete: bool = False) -> str:
    """CEL for a block of preconditions or deny conditions: 1 holds, 0 does not, 2 is an error of the rule.

    ``delete`` is for a request that deletes, where Kyverno reads ``request.object`` as ``request.oldObject``.
    """
    return _Conditions(world, names, delete).block(raw)


def written(raw: Any, world: World, names: Any, delete: bool = False) -> tuple[str, bool]:
    """`conditions`, and whether the block can end in an error at all."""
    made = _Conditions(world, names, delete)
    return made.block(raw), made.can_error


def reads_object(raw: Any) -> bool:
    """Whether a variable names ``request.object``, which Kyverno reads as the old object when one is deleted."""
    if isinstance(raw, str):
        return "request.object" in raw
    if isinstance(raw, dict):
        return any(reads_object(v) for v in raw.values())
    return isinstance(raw, list) and any(reads_object(v) for v in raw)
