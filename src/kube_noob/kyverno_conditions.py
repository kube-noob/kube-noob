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
from dataclasses import dataclass, replace
from typing import Any

from kube_noob import cel, sanitize
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_jmespath as kj
from kube_noob.kyverno_jmespath import UNDECIDED, Unwritten, Val, World

__all__ = ["ERROR", "FALSE", "TRUE", "conditions", "has_variables", "reads_object", "written"]

FALSE, TRUE, ERROR = 0, 1, 2

_VARIABLE = re.compile(r"(^|[^\\])(\{\{(?:\{[^{}]*\}|[^{}])*\}\})")
_INT_15 = "^[+-]?[0-9]{1,15}$"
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


def _is_int64(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and -(2**63) <= value < 2**63


def _held(value: Any) -> Any:
    """What Kyverno makes of a list or a map written in a policy: its whole numbers are integers.

    A single number goes through JSON once more on the way and is a float. A list or a map does not
    (``DocumentToUntyped``), and keeps the integers Kubernetes' reader of JSON made of it."""
    if isinstance(value, list):
        return [_held(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _held(v) for k, v in value.items()}
    if isinstance(value, float) and value.is_integer() and abs(value) < 2**63 and str(value) != "-0.0":
        return int(value)
    return value


def _whole_number_in(value: Any) -> bool:
    if isinstance(value, list | dict):
        return any(_whole_number_in(v) for v in (value.values() if isinstance(value, dict) else value))
    return _is_int64(value)


def _same(a: Any, b: Any) -> bool:
    """Go's ``reflect.DeepEqual`` of two literals, to which 1 as an integer is not 1 as a float."""
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(v, b[k]) for k, v in a.items())
    return bool(a == b)


def _go_text(value: Any, inside: bool = False) -> str | None:
    """Go's ``fmt.Sprint`` of a text, a number or a bool; None for what Kyverno cannot compare. A number is held as a
    float, and one ``inside`` a list as `_held` has it."""
    if inside and _is_int64(value):
        return str(value)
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
    #: What it surely is, where that is known and its value is not.
    kind: str = ""

    @property
    def known(self) -> bool:
        return self.lit is not _NO

    def kinds(self) -> tuple[str, ...]:
        if self.known:
            return (_kind(self.lit),)
        return ("string",) if self.texts is not None else (self.kind,) if self.kind else _KINDS

    def may(self, test: Any) -> bool:
        return self.texts is None or any(test(t) for t in self.texts)

    def surely(self, test: Any) -> bool:
        return self.texts is not None and all(test(t) for t in self.texts)


def _allowed(content: str, world: World) -> bool:
    """Whether Kyverno's check of a policy takes a variable: it names something Kyverno knows, or an entry of the
    rule's context."""
    said = content.strip().replace('"', "")
    if kj._ALLOWED.search(said) is not None or ("target" in world.bound and "target." in said):
        return True
    for name in world.entries:
        if name in world.unknown:
            continue
        ways = (f"{name}.data", f"{name}.metadata") if world.bound[name].where == "configMap" else (name,)
        if said in ways or any(said.startswith(w + "." if len(ways) > 1 else w) for w in ways):
            return True
    return False


def _as_json(text: str) -> Any:
    """A text of the policy read as JSON, or ValueError where it is none."""
    try:
        return sanitize.loads_bounded(text, parse_constant=_no_constant)
    except sanitize.JsonTooDeep as exc:
        raise Unwritten("a text that is JSON nested past any use") from exc


def _is_json(text: str) -> bool:
    try:
        _as_json(text)
    except ValueError:
        return False
    return True


def _no_list(side: Operand) -> bool:
    """Whether it is surely no list of two or more, so that the order of what it is held to is no matter."""
    return side.known and (side.lit is None or isinstance(side.lit, bool | int | float) or side.lit in ([], ""))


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
        # As an integer it is whole; as a float it is where it fits one, and past that Kyverno holds the float.
        fits = f"double({k}) >= -9223372036854775808.0 && double({k}) < 9223372036854775808.0"
        whole = f"({fits} && double({k}) == double(int({k})))" if not sure else ""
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
            out = self._glob(v, k)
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
        if key.known and value.known:
            return "true" if _same(key.lit, value.lit) else "false"
        if key.known or value.known:
            other = value if key.known else key
            if not _whole_number_in(key.lit if key.known else value.lit):
                return f"{k} == {v}"
            # The whole number of the policy is an integer. What it is held to is a float, but for one of the object
            # after the first rule has run.
            return "false" if self.world.ints == "float" or not other.objnum else f"({k} == {v} ? {UNDECIDED} : false)"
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
            texts = [t for t in (_go_text(v, inside=True) for v in value) if t is not None]
        elif isinstance(value, str):
            try:
                parsed = _as_json(value)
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

    def _one_in(self, text: str, value: Operand, sure_plain: bool, old: bool = False) -> str:
        """``anyKeyExistsInArray`` for a key that is one text: 0 where the value is of a type Kyverno cannot use,
        2 where the key is in it and 1 where it is not. ``text`` is CEL for the key as a text. ``old`` is for ``In``
        and ``NotIn``, to which a text is a pattern or a list written as JSON, and else of no use."""
        v = value.cel

        def guard(then: str) -> str:
            """A key with a wildcard in it is itself a pattern to Kyverno."""
            if sure_plain:
                return then
            return f'({text}.contains("*") || {text}.contains("?") ? {UNDECIDED} : {then})'

        if value.known and isinstance(value.lit, list) and not sure_plain:
            texts = list(dict.fromkeys(t for t in (_go_text(x, inside=True) for x in value.lit) if t is not None))
            opaque = len(texts) < len({json.dumps(x) for x in value.lit})
            if not opaque and len(texts) <= 40:
                back = _or([self._glob(text, kc.q(t)) for t in texts])
                hit = _or([kc.wildcard(t, text) for t in texts])
                wild = f'{text}.contains("*") || {text}.contains("?")'
                return f"(({wild} ? ({hit} || {back}) : {hit}) ? 2 : 1)"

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
                    texts = [t for t in (_go_text(x, inside=True) for x in value.lit) if t is not None]
                    # An element that is a map, a list or null is matched only by a key that is all stars: guarded.
                    return found(guard(_or([kc.wildcard(t, text) for t in dict.fromkeys(texts)])))
                e = self.names.new("e")
                wild = f'{v}.exists({e}, type({e}) == string && ({e}.contains("*") || {e}.contains("?")))'
                there = f"{v}.exists({e}, {self._comparable(e)} && {self._text_of(e, value.objnum)} == {text})"
                return found(guard(f"({wild} ? {UNDECIDED} : {there})"))
            if not value.known:
                # A text of the object as the value: a pattern, a range or JSON to Kyverno, none of which CEL can run.
                # But a list of texts written as JSON, which is what a ConfigMap holds, is taken apart.
                unsure = self._unsure_text(v)
                listed = f'({_wild_text(v)} && {text}.startsWith("[") ? {UNDECIDED} : {text} in {_items(v)})'
                if old:
                    in_it = f"({v}.matches({kc.q(_TEXTS)}) ? ({listed} ? 2 : 1) : ({unsure} ? {UNDECIDED} : 0))"
                    return f"({text} == {v} ? 2 : {in_it})"
                rest = f"({v}.matches({kc.q(_TEXTS)}) ? {listed} : ({unsure} ? {UNDECIDED} : false))"
                return found(f"({text} == {v} ? true : {rest})")
            raw = str(value.lit)
            first = kc.wildcard(raw, text)
            if kc._operator(raw) == "-" and not old:
                return found(_or([first, kc.leaf(raw, f"dyn({text})")]))
            usable = self._as_patterns(raw)
            if usable is None or (old and not _is_json(raw)):
                return f"({first} ? 2 : 0)"
            return found(_or([first, *(f"{text} == {kc.q(t)}" for t in dict.fromkeys(usable[0]))]))

        return _dispatch(value, cell)

    def _set_in(self, key: Operand, value: Operand, how: str) -> str:
        """A key that is a list, against the value as a set (``anySetExistsInArray`` and its like). ``how`` is what is
        asked of the elements: that any is in it, any is not, all are, or none is."""
        k, v = key.cel, value.cel
        if key.known:  # only the texts of its elements are looked at
            k = "dyn([" + ", ".join(f"dyn({kj.literal(_go_text(x, inside=True))})" for x in key.lit) + "])"
        old = how in {"in", "not_in"}  # these two compare the texts, and know no wildcard
        e = self.names.new("e")
        text = self._text_of(e, key.objnum)
        wild_key = f'{k}.exists({e}, type({e}) == string && ({e}.contains("*") || {e}.contains("?")))'
        alone_in = "true" if how in {"any", "all", "in"} else "false"

        def ask(match: str) -> str:
            inside = {"any": f"{k}.exists({e}, {match})", "any_not": f"{k}.exists({e}, !({match}))",
                      "all": f"{k}.all({e}, {match})", "none": f"!{k}.exists({e}, {match})",
                      "in": f"{k}.all({e}, {match})", "not_in": f"{k}.exists({e}, !({match}))"}[how]  # fmt: skip
            return inside if old else f"({wild_key} ? {UNDECIDED} : {inside})"

        def cell(vk: str) -> str:
            if vk in {"map", "null"}:
                return "false"
            if not value.known:
                if vk == "string":
                    first = f"{k}[0]"
                    one = f"size({k}) == 1 && {self._comparable(first)} && {self._text_of(first, key.objnum)} == {v}"
                    items = self.names.new("i")
                    inside = f"[{_items(v)}].map({items}, {ask(f'{self._comparable(e)} && {text} in {items}')})[0]"
                    listed = f"({_wild_text(v)} ? {UNDECIDED} : {inside})"
                    plain = f"({self._unsure_text(v)} ? {UNDECIDED} : {ask(f'{self._comparable(e)} && {text} == {v}')})"
                    return f"({one} ? {alone_in} : ({v}.matches({kc.q(_TEXTS)}) ? {listed} : {plain}))"
                if vk == "list":
                    f = self.names.new("e")
                    wild = f'{v}.exists({f}, type({f}) == string && ({f}.contains("*") || {f}.contains("?")))'
                    other = self._text_of(f, value.objnum)
                    found = f"{self._comparable(e)} && {v}.exists({f}, {self._comparable(f)} && {other} == {text})"
                    return ask(found) if old else f"({wild} ? {UNDECIDED} : {ask(found)})"
                return ask(f"{self._comparable(e)} && {text} == {self._text_of(v, value.objnum)}")
            raw = value.lit
            first = f"{k}[0]"
            one = (
                f"size({k}) == 1 && {self._comparable(first)} && {self._text_of(first, key.objnum)} == {kc.q(str(raw))}"
            )
            if isinstance(raw, str) and kc._operator(raw) == "-" and not old:
                # That any is outside a range is asked with the range turned round, and the rest with the range.
                ranged = "!-".join(raw.split("-", 1)) if how == "any_not" else raw
                shown = f'({self._comparable(e)} ? {text} : "")'
                hit = self._let(shown, lambda t: kc.leaf(ranged, t))
                over = {"any": f"{k}.exists({e}, {hit})", "any_not": f"{k}.exists({e}, {hit})",
                        "all": f"{k}.all({e}, {hit})", "none": f"!{k}.exists({e}, {hit})"}[how]  # fmt: skip
                return f"({one} ? {alone_in} : {over})"
            usable = self._as_patterns(raw)
            if usable is None:
                # A text that is JSON and no list of texts is of no use to Kyverno, unless the key is that one text.
                if not isinstance(raw, str):
                    return "false"
                made = "false"
            else:
                texts, universal = usable
                each = [f"{text} == {kc.q(t)}" if old else kc.wildcard(t, text) for t in dict.fromkeys(texts)]
                other_kind = "true" if universal and not old else "false"
                made = ask(f"({self._comparable(e)} ? {_or(each)} : {other_kind})")
            if isinstance(raw, str):
                made = f"({one} ? {alone_in} : {made})"
            return made

        return _dispatch(value, cell)

    @staticmethod
    def _unsure_text(v: str) -> str:
        """Whether a text is a pattern, a range or JSON to Kyverno, and not just itself."""
        in_range = kc.q(kc._IN_RANGE.pattern.replace(chr(92) + "Z", "$"))
        return f"({_wild_text(v)} || {v}.matches({kc.q(_MAYBE_JSON)}) || {v}.matches({in_range}))"

    def _glob(self, pattern: str, text: str) -> str:
        """Kyverno's wildcard match for a pattern known only when the rule runs: CEL has none, but a pattern with one
        star is a beginning and an end."""
        g, v = self.names.new("g"), self.names.new("v")
        ends = f"{v}.size() >= {g}[0].size() + {g}[1].size() && {v}.startsWith({g}[0]) && {v}.endsWith({g}[1])"
        one = f"size({g}) == 1 ? {v} == {g}[0] : (size({g}) == 2 ? {ends} : {UNDECIDED})"
        return (
            f'({pattern}.contains("?") ? {UNDECIDED} : [{text}].map({v}, [{pattern}.split("*")].map({g}, {one})[0])[0])'
        )

    def _let(self, value: str, body: Any) -> str:
        name = self.names.new("t")
        return f"[{value}].map({name}, {body(name)})[0]"

    def member(self, key: Operand, value: Operand, how: str) -> str:
        """The operators that ask whether a key is in a set. For a key that is no list ``AnyIn`` and ``AllIn`` are the
        same, and so are ``AnyNotIn`` and ``AllNotIn``."""
        k = key.cel
        negated = how in {"any_not", "none", "not_in"}

        def cell(kk: str) -> str:
            if kk in {"map", "null"}:
                return "false"
            if kk == "list":
                return self._set_in(key, value, how)
            if key.known:
                text, plain = kc.q(str(_go_text(key.lit))), not _wild(str(_go_text(key.lit)))
            elif kk == "string":
                text, plain = k, key.surely(lambda t: not _wild(t))
            else:
                text, plain = self._text_of(k, key.objnum), True
            status = self._one_in(text, value, plain, old=how in {"in", "not_in"})
            if status in {"0", "1", "2"}:
                return "true" if status == ("1" if negated else "2") else "false"
            return f"{status} == {1 if negated else 2}"

        return _dispatch(key, cell)

    # -- GreaterThan and its like (numeric.go, duration.go) ------------------------------------------------------------

    @staticmethod
    def _seconds(x: Operand) -> str:
        """A number as a duration: whole seconds, the fraction cut off."""
        v = x.cel
        if x.known:
            # Worked out here: an API server works out what is constant when it stores a policy, in a branch that is
            # never taken too, and int() of a number past 64 bits is an error there.
            return f'duration("{int(x.lit)}s")' if -9.0e9 < float(x.lit) < 9.0e9 else UNDECIDED
        return f'(double({v}) > -9.0e9 && double({v}) < 9.0e9 ? duration(string(int({v})) + "s") : {UNDECIDED})'

    def _apart(self, a: str, op: str, b: str) -> str:
        """Two durations compared as Kyverno does it: by their seconds as floats, to which two durations that are long
        and nearly the same are the same."""

        def small(d: str) -> str:
            return f'{d} < duration("240h") && {d} > duration("-240h")'

        x, y = self.names.new("d"), self.names.new("d")
        clear = (
            f'({small(x)} && {small(y)}) || {x} == {y} || {x} - {y} >= duration("1s") || {y} - {x} >= duration("1s")'
        )
        return f"[{a}].map({x}, [{b}].map({y}, {clear} ? {x} {op} {y} : {UNDECIDED})[0])[0]"

    def _number_and_text(self, key: Operand, op: str, value: Operand) -> str:
        """A number, or a text that is one, against a text: a duration, or a number written as a text."""
        k, v = f"double({key.cel})", value.cel
        lit = key.lit
        if isinstance(lit, str):
            try:
                lit = cel._go_float(lit)
            except cel.CelError:  # past what a float holds
                lit = math.inf
        number = Operand(k, lit)
        as_number = _if(
            _text_is(value, "float"), f"{k} {op} double({v})", _if(_text_is(value, "odd"), UNDECIDED, "false")
        )
        lasting = self._apart(self._seconds(number), op, f"duration({v})")
        return _if(_text_is(value, "duration"), lasting, as_number)

    def ordered(self, key: Operand, value: Operand, op: str) -> str:
        k, v = key.cel, value.cel

        def cell(kk: str, vk: str) -> str:
            if vk not in {"number", "string"} or kk not in {"number", "string"}:
                return "false"
            if kk == "number":
                if vk == "number":
                    return f"double({k}) {op} double({v})"
                return self._number_and_text(key, op, value)
            odd = _text_is(key, "odd")
            if vk == "number":
                number = _if(_text_is(key, "float"), f"double({k}) {op} double({v})", _if(odd, UNDECIDED, "false"))
                return _if(_text_is(key, "duration"), self._apart(f"duration({k})", op, self._seconds(value)), number)
            versions = _both(_text_is(key, "version"), _text_is(value, "version"))
            as_text = _text_is(key, "float")
            number = _if(
                as_text,
                self._number_and_text(key, op, value) if as_text != "false" else "false",
                _if(odd, UNDECIDED, _if(versions, UNDECIDED, "false")),
            )
            size = f"quantity({k}).compareTo(quantity({v})) {op} 0"
            sized = _if(_both(_text_is(key, "quantity"), _text_is(value, "quantity")), size, number)
            lasting = self._apart(f"duration({k})", op, f"duration({v})")
            return _if(_both(_text_is(key, "duration"), _text_is(value, "duration")), lasting, sized)

        return _dispatch(key, lambda kk: _dispatch(value, lambda vk: cell(kk, vk)))

    def lasting(self, key: Operand, value: Operand, op: str) -> str:
        """``DurationGreaterThan`` and its like: a number is whole seconds, and a text a duration or of no use."""

        def side(kind: str, x: Operand) -> tuple[str, str]:
            return (
                ("true", self._seconds(x))
                if kind == "number"
                else (_text_is(x, "any duration"), f"duration({x.cel})")
            )

        def cell(kk: str, vk: str) -> str:
            if kk not in {"number", "string"} or vk not in {"number", "string"}:
                return "false"
            (a_is, a), (b_is, b) = side(kk, key), side(vk, value)
            return _if(_both(a_is, b_is), f"{a} {op} {b}", "false")

        return _dispatch(key, lambda kk: _dispatch(value, lambda vk: cell(kk, vk)))


def _if(test: str, then: str, rest: str) -> str:
    return then if test == "true" or then == rest else rest if test == "false" else f"({test} ? {then} : {rest})"


def _both(a: str, b: str) -> str:
    if "false" in (a, b):
        return "false"
    return b if a == "true" else a if b == "true" else f"{a} && {b}"


#: What Go's ParseFloat takes and CEL's double() does not follow, asked of a text that is no plain number.
_ODD_NUMBER = kc._ODD_FLOAT.replace("(0[xX]", "([iI][nN][fF]([iI][nN][iI][tT][yY])?$|[nN][aA][nN]$|0[xX]")
_VERSION = "^[0-9]+[.][0-9]+[.][0-9]+([-+].*)?$"


def _text_is(side: Operand, what: str) -> str:
    """Whether a side that is a text is one of a kind, as CEL. What is known of a literal is settled here: the API
    server works out constants when it stores a policy, and would refuse one for the ``double("a")`` nobody reaches."""
    tests: dict[str, tuple[str, Any]] = {
        "duration": (f'{{v}}.matches({kc.q(kc._DURATION_TEXT)}) && {{v}} != "0"', _is_duration),
        "any duration": (f"{{v}}.matches({kc.q(kc._DURATION_TEXT)})", lambda t: kc._go_duration(t) is not None),
        "quantity": ("isQuantity({v})", _is_quantity),
        "float": (f"{{v}}.matches({kc.q(kc._FLOAT_TEXT)})", lambda t: _matches(kc._FLOAT_TEXT, t)),
        "odd": (f"{{v}}.matches({kc.q(_ODD_NUMBER)})", lambda t: _matches(_ODD_NUMBER, t)),
        "version": (f"{{v}}.matches({kc.q(_VERSION)})", lambda t: _matches(_VERSION, t)),
    }
    asked, known = tests[what]
    if side.texts is not None:
        said = {bool(known(t)) for t in side.texts}
        if len(said) == 1:
            return "true" if said.pop() else "false"
    return asked.replace("{v}", side.cel)


def _matches(pattern: str, text: str) -> bool:
    return re.search(pattern.replace("$", "\\Z"), text) is not None


#: A list of texts written as JSON, none with an escape in it.
_BLANK, _ONE_TEXT = "[ \\t\\r\\n]*", '"[^"\\\\[:cntrl:]]*"'
_TEXTS = rf"^{_BLANK}\[{_BLANK}({_ONE_TEXT}{_BLANK}(,{_BLANK}{_ONE_TEXT}{_BLANK})*)?\]{_BLANK}$"


def _wild_text(v: str) -> str:
    return f'({v}.contains("*") || {v}.contains("?"))'


def _items(v: str) -> str:
    """The texts in a text that is such a list."""
    return f"{v}.findAll({kc.q(chr(34) + '[^' + chr(34) + ']*' + chr(34))}).map(s, s.substring(1, s.size() - 1))"


def _no_constant(text: str) -> Any:
    raise ValueError(text)


#: By the names Kyverno's own check of a policy takes: it looks at the case, as the operators themselves do not.
_OPERATORS = {
    "Equals": ("equals", ""), "Equal": ("equals", ""), "NotEquals": ("not_equals", ""), "NotEqual": ("not_equals", ""),
    "AnyIn": ("member", "any"), "AnyNotIn": ("member", "any_not"), "AllIn": ("member", "all"),
    "AllNotIn": ("member", "none"), "In": ("member", "in"), "NotIn": ("member", "not_in"),
    "GreaterThan": ("ordered", ">"), "GreaterThanOrEquals": ("ordered", ">="),
    "LessThan": ("ordered", "<"), "LessThanOrEquals": ("ordered", "<="),
    "DurationGreaterThan": ("lasting", ">"), "DurationGreaterThanOrEquals": ("lasting", ">="),
    "DurationLessThan": ("lasting", "<"), "DurationLessThanOrEquals": ("lasting", "<="),
}  # fmt: skip
_REQUEST_OPERATIONS = ("CREATE", "UPDATE", "DELETE", "CONNECT")


class _Conditions:
    def __init__(
        self,
        world: World,
        names: Any,
        delete: bool,
        asked: list[tuple[str, str]] | None = None,
        quirks: list[str] | None = None,
    ) -> None:
        self.world = world
        self.names = names
        self.delete = delete
        #: Where each condition is kept as a variable of the policy, by name; None to write them in place.
        self.asked = asked
        self.quirks = quirks
        self.ops = _Operators(world, names)
        #: Whether some variable can be a field that is not there, which is an error of the rule.
        self.can_error = False

    def operand(self, raw: Any) -> Operand | Val:
        """A side of a condition: a literal, or the value of the one ``{{ }}`` it is."""
        if not has_variables(raw):
            raw = _held(raw) if isinstance(raw, list | dict) else raw
            return Operand(
                f"dyn({kj.literal(raw, whole=isinstance(raw, list | dict))})",
                lit=raw,
                texts=(raw,) if isinstance(raw, str) else None,
            )
        if isinstance(raw, list):
            return self._list(raw)
        if isinstance(raw, dict):
            return self._map(raw)
        if re.search(r"(^|[^\\])\$\(", raw):
            raise Unwritten("a reference $( )")
        text, held = kj.template(raw)
        for content in held:
            if not _allowed(content, self.world):
                raise kj.NotTaken(f"the variable {content.strip()[:60]!r}, which Kyverno does not take")
        if self.delete:
            held = [h.replace("request.object", "request.oldObject") for h in held]
        try:
            if kj._MARKED.fullmatch(text):
                made = kj.write(kj.variable(held[-1]), self.world, self.names, held)
            else:
                made = kj.write_text(text, self.world, self.names, held)
            return self._unbraced(made) if made.lit is None else Operand(made.cel, lit=made.lit[0], texts=made.texts)
        except kj.JmesSyntaxError as exc:
            raise Unwritten(f"a variable that is no JMESPath Kyverno takes: {exc}") from exc

    def _unbraced(self, made: Val) -> Val:
        """Kyverno looks for variables in what it has just put in place of one, where that is a list or a map: an
        object can hold ``{{ }}`` of its own, whose sender then has Kyverno look it up. That is not followed."""
        if made.kind in {"string", "number", "bool"} or made.texts is not None:
            return made
        w = kj.Writer(self.world, self.names)

        def checked(v: str) -> str:
            held = f"(type({v}) == list || type({v}) == map)"
            return f"({held} && !{self._no_braces(v, 4)} ? dyn({UNDECIDED}) : dyn({v}))"

        if not made.miss:
            return replace(made, cel=w.let(made.cel, checked, "u"))
        o = self.names.new("o")
        return replace(made, cel=f"[{made.cel}].map({o}, size({o}) != 1 ? {o} : [{checked(f'{o}[0]')}])[0]")

    def _no_braces(self, v: str, depth: int) -> str:
        plain = f'!(type({v}) == string && {v}.contains("{{{{"))'
        if depth == 0:
            return f"({plain} && type({v}) != list && type({v}) != map)"
        e, k = self.names.new("e"), self.names.new("k")
        inside = self._no_braces(e, depth - 1)
        under = self._no_braces(f"{v}[{k}]", depth - 1)
        return (
            f"({plain} && (type({v}) != list || {v}.all({e}, {inside})) && "
            f'(type({v}) != map || {v}.all({k}, !{k}.contains("{{{{") && {under})))'
        )

    def _map(self, raw: dict[Any, Any]) -> Val:
        """A map of a policy with a variable among its values."""
        if any(has_variables(k) for k in raw):
            raise Unwritten("a map with a variable in a key")
        values = self._list(list(raw.values()))
        n = self.names.new("m")
        body = ", ".join(f"{kc.q(str(k))}: dyn({n}[0][{i}])" for i, k in enumerate(raw))
        cel = f"[{values.cel}].map({n}, size({n}) == 2 ? {n} : [dyn({{{body}}})])[0]"
        return replace(values, cel=cel, kind="map")

    def _list(self, raw: list[Any]) -> Val:
        """A list of a policy with a variable among its elements."""
        parts: list[tuple[str, str]] = []
        cells: list[str] = []
        objnum = fails = False
        for item in raw:
            made = self.operand(item)
            if isinstance(made, Operand):
                if _whole_number_in(_held(made.lit)):
                    raise Unwritten("a list with a variable and a whole number in it, which Kyverno holds in two ways")
                cells.append(made.cel)
                continue
            n = self.names.new("c")
            objnum, fails = objnum or made.objnum, fails or made.fails
            listed = made.cel if made.miss else f"[dyn({made.cel})]"
            parts.append((n, f"[{listed}].map({n}, size({n}) == 1 ? {n} : {kj.ERRS})[0]"))
            cells.append(f"dyn({n}[0])")
        cel = f"[dyn([{', '.join(cells)}])]"
        for n, listed in reversed(parts):
            cel = f"[{listed}].map({n}, size({n}) == 2 ? {n} : {cel})[0]"
        return Val(cel, True, objnum, kind="list", errs=True, fails=fails)

    def _quirk(self, key: Operand, value: Operand, method: str) -> None:
        """Say so where a literal can never be found equal to what the object holds, for how Kyverno holds the two."""
        lit = key.lit if key.known else value.lit
        if not isinstance(lit, list | dict) or self.world.ints == "int" or self.quirks is None:
            return
        if method in {"equals", "not_equals"}:
            hit = _whole_number_in(lit)
        elif method != "member":
            return
        else:
            hit = isinstance(lit, list) and any(_is_int64(v) and abs(v) >= 1_000_000 for v in lit)
        if hit:
            shown = json.dumps(lit)
            self.quirks.append(
                f"in the first rule it runs, Kyverno 1.19 finds no number of an object equal to one of "
                f"{shown if len(shown) < 60 else shown[:57] + '...'}, which it holds as integers and not as floats; "
                "so does this"
            )

    def _operations(self, key: Any, value: Any) -> None:
        """Kyverno's check of a policy: the operation of a request is held to operations and to nothing else."""
        if not isinstance(key, str) or key.replace(" ", "") != "{{request.operation}}":
            return
        if isinstance(value, str) and len(value) >= 4 and value.startswith("{{") and value.endswith("}}"):
            return
        given = value if isinstance(value, list) else [value]
        if any(v not in _REQUEST_OPERATIONS for v in given if isinstance(v, str)) or any(
            not isinstance(v, str) for v in given
        ):
            raise Unwritten("request.operation held to what is no operation, which Kyverno does not take")

    def one(self, condition: Any) -> str:
        if not isinstance(condition, dict) or set(condition) - {"key", "operator", "value", "message"}:
            raise Unwritten("a condition that is no key, operator and value")
        word = str(condition.get("operator") or "")
        if condition.get("key") is None or condition.get("value") is None or not word:
            raise Unwritten("a condition without a key, an operator or a value, which Kyverno does not take")
        if word not in _OPERATORS:
            raise Unwritten(f"the operator {word}, which Kyverno does not take")
        method, how = _OPERATORS[word]
        self._operations(condition.get("key"), condition.get("value"))
        # Each side is worked out once and in Kyverno's order: the key, and only then the value.
        sides: list[Operand] = []
        held: list[tuple[str, Val]] = []
        unordered = False
        for raw in (condition.get("key"), condition.get("value")):
            made = self.operand(raw)
            if isinstance(made, Val):
                n = self.names.new("c")
                held.append((n, made))
                self.can_error = self.can_error or made.miss or made.fails
                unordered = unordered or made.unordered
                made = Operand(f"{n}[0]" if made.miss else n, objnum=made.objnum, texts=made.texts, kind=made.kind)
            sides.append(made)
        key, value = sides
        if unordered and method in {"equals", "not_equals"} and not any(_no_list(s) for s in sides):
            raise Unwritten("the keys or values of a map held to a list, whose order Kyverno leaves to chance")
        body = getattr(self.ops, method)(key, value, *([how] if how else []))
        if key.known and value.known:
            # Two literals have one answer, and the API server works out what is constant when it stores a policy: an
            # expression that would never be reached, such as duration("a"), is then an error all the same.
            try:
                return str(TRUE if cel.evaluate(body, {}) else FALSE)
            except cel.CelError as exc:
                raise Unwritten(f"two literals whose answer cannot be told: {exc}") from exc
        self._quirk(key, value, method)
        out = f"({body} ? {TRUE} : {FALSE})"
        for n, val in reversed(held):
            inner = f"(size({n}) != 1 ? {ERROR} : {out})" if val.miss else out
            out = f"[{val.cel}].map({n}, {inner})[0]"
        if self.asked is None or not held:
            return out
        for name, same in self.asked:
            if same == out:
                return f"variables.{name}"
        name = f"cond{len(self.asked) + 1}"
        self.asked.append((name, out))
        return f"variables.{name}"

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


def operand(raw: Any, world: World, names: Any, delete: bool = False) -> Val:
    """A value of a policy with whatever variables are in it, as `kyverno_jmespath` has values."""
    made = _Conditions(world, names, delete).operand(raw)
    return Val(made.cel, kind=_kind(made.lit), lit=(made.lit,), texts=made.texts) if isinstance(made, Operand) else made


def written(
    raw: Any,
    world: World,
    names: Any,
    delete: bool = False,
    asked: list[tuple[str, str]] | None = None,
    quirks: list[str] | None = None,
) -> tuple[str, bool]:
    """`conditions`, and whether the block can end in an error at all. With ``asked`` each condition that reads the
    request is put there under a name of its own, and the block refers to it as ``variables.<name>``. ``quirks`` is
    given what a reader of the policy would not expect."""
    made = _Conditions(world, names, delete, asked, quirks)
    return made.block(raw), made.can_error


def reads_object(raw: Any) -> bool:
    """Whether a variable names ``request.object``, which Kyverno reads as the old object when one is deleted."""
    if isinstance(raw, str):
        return "request.object" in raw
    if isinstance(raw, dict):
        return any(reads_object(v) for v in raw.values())
    return isinstance(raw, list) and any(reads_object(v) for v in raw)
