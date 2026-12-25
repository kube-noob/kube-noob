"""Kyverno's ``validate.foreach``, written as CEL (G659).

A ``foreach`` names a list by its JMESPath and holds each element that is not null to conditions, a pattern or a
``foreach`` of its own, with ``element`` standing for it. Kyverno goes through them in order and ends the rule at the
first that fails or ends in an error. CEL has no such stop, so every element gets its answer and the first that ends
the rule is picked out of them.

What its documentation does not say, and its source does (``validateForEach``, ``validateElements``):

- A list that is not there is passed over, and one that ends in an error counts only where no element of any list
  has been held to anything.
- Where an element's own preconditions end in an error, the element is passed over. In a rule's preconditions the
  same error ends the rule.
- A pattern is held to the element where that is a map, and to the whole object where it is not.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_conditions as kcond
from kube_noob import kyverno_jmespath as kj
from kube_noob.kyverno_jmespath import Unwritten, Val, World

_LIST_ERROR = 7
_KEYS = {"list", "context", "preconditions", "elementScope", "pattern", "anyPattern", "deny", "foreach"}


def _over(listed: Val, names: Any, one: Callable[[str], str]) -> str:
    """The answers of a list's elements. A value that is no list is a list of itself, and null has no element."""
    o, e = names.new("o"), names.new("e")

    def each(v: str) -> str:
        return f"dyn(type({v}) == list ? dyn({v}) : dyn([{v}])).filter({e}, {e} != null).map({e}, {one(e)})"

    if not listed.miss:
        return f"[{listed.cel}].map({o}, {each(o)})[0]"
    found = f"{each(f'{o}[0]')}"
    if listed.errs:
        found = f"(size({o}) == 2 ? [{_LIST_ERROR}] : {found})"
    return f"[{listed.cel}].map({o}, size({o}) == 0 ? [] : {found})[0]"


def patterns(loops: Any) -> list[Any]:
    """The patterns within that a failure of can be an error, for which a list is walked with its index."""
    out: list[Any] = []
    for loop in loops if isinstance(loops, list) else []:
        if isinstance(loop, dict):
            if kc.uses(loop.get("pattern"), "()", "^"):
                out.append(loop["pattern"])
            out += patterns(loop.get("foreach"))
    return out


def status(
    loops: Any, world: World, names: Any, delete: bool, cli: bool, quirks: list[str] | None = None, nesting: int = 0
) -> tuple[str, bool]:
    """How a rule of these ``foreach`` ends, by the numbers of `kyverno_compile`, and whether in an error at all."""
    if not isinstance(loops, list) or not loops or not all(isinstance(f, dict) for f in loops):
        raise Unwritten("a foreach that is no list of maps")
    parts: list[str] = []
    can_error = False
    for loop in loops:
        if set(loop) - _KEYS:
            raise Unwritten(f"a foreach with {sorted(set(loop) - _KEYS)[0]}, which Kyverno does not take")
        text = loop.get("list")
        if not isinstance(text, str) or not text.strip():
            raise Unwritten("a foreach without a list")
        if loop.get("context"):
            raise Unwritten("a context of its own")
        try:
            listed = kj.write(text.strip(), world, names)
        except kj.JmesSyntaxError as exc:
            raise Unwritten(f"a list that is no JMESPath Kyverno takes: {exc}") from exc
        ended = _Element(loop, world, names, delete, cli, quirks, nesting)
        parts.append(_over(listed, names, ended.status))
        if listed.unordered and ended.can_error:
            raise Unwritten("the keys or values of a map, whose order Kyverno leaves to chance: which comes first")
        can_error = can_error or ended.can_error or listed.errs or listed.fails
    a, b, x = names.new("a"), names.new("b"), names.new("x")
    errs = f"({a}.exists({x}, {x} == {_LIST_ERROR}) ? {kc.ERROR} : {kc.NOTHING})"
    first = f"(size({b}) > 0 ? {b}[0] : ({a}.exists({x}, {x} == {kc.PASS}) ? {kc.PASS} : {errs}))"
    ends = f"{a}.filter({x}, {x} == {kc.FAIL} || {x} == {kc.ERROR})"
    return f"[{' + '.join(parts)}].map({a}, [{ends}].map({b}, {first})[0])[0]", can_error


class _Element:
    """What one element is held to."""

    def __init__(
        self, loop: Any, world: World, names: Any, delete: bool, cli: bool, quirks: list[str] | None, nesting: int
    ) -> None:
        self.loop = loop
        self.world = world
        self.names = names
        self.delete = delete
        self.cli = cli
        self.quirks = quirks
        self.nesting = nesting
        self.can_error = False

    def status(self, e: str) -> str:
        element = Val(e, objnum=True)
        bound = {**self.world.bound, "element": element, f"element{self.nesting}": element}
        world = replace(self.world, bound=bound)
        held = self._held(e, world)
        pre = self.loop.get("preconditions")
        if pre is not None:
            if not isinstance(pre, dict):
                raise Unwritten("preconditions of a foreach that are no any and all")
            met, _ = kcond.written(pre, world, self.names, self.delete, None, self.quirks)
            held = f"({met} == {kcond.TRUE} ? {held} : {kc.SKIPPED})"
        scope = self.loop.get("elementScope")
        if scope is not None and not isinstance(scope, bool):
            raise Unwritten("an elementScope that is neither true nor false")
        if scope:
            self.can_error = True
            held = f"(type({e}) == map ? {held} : {kc.ERROR})"
        return held

    def _held(self, e: str, world: World) -> str:
        # In Kyverno's order: a deny before a pattern before a foreach within.
        if self.loop.get("deny") is not None:
            deny = self.loop["deny"]
            if not isinstance(deny, dict) or set(deny) - {"conditions"}:
                raise Unwritten("a deny that is no map of conditions")
            held, error = kcond.written(deny.get("conditions"), world, self.names, self.delete, None, self.quirks)
            self.can_error = self.can_error or error
            d = self.names.new("d")
            return f"[{held}].map({d}, {d} == {kcond.ERROR} ? {kc.ERROR} : {d})[0]"
        which = next((k for k in ("pattern", "anyPattern") if self.loop.get(k) is not None), None)
        if which is not None:
            return self._pattern(which, e, world)
        if self.loop.get("foreach") is not None:
            within, error = status(
                self.loop["foreach"], world, self.names, self.delete, self.cli, self.quirks, self.nesting + 1
            )
            self.can_error = self.can_error or error
            return within
        raise Unwritten("a foreach that holds its elements to nothing")

    def _pattern(self, which: str, e: str, world: World) -> str:
        body = self.loop[which]
        if kcond.has_variables(body):
            raise Unwritten("a pattern with a variable in it")
        self.can_error = self.can_error or (which == "pattern" and kc.uses(body, "()", "^"))

        def walked(root: str, floats: bool) -> str:
            if which == "pattern":
                return kc.pattern_status(body, root, self.names, kc.Reading(floats))
            return kc.any_pattern_status(body, root, self.names, floats)

        # An element is read out of what the variables see, where a whole number is held as the rule's place in its
        # policy has it; the object itself is always as Kubernetes reads it.
        inside = walked(e, world.ints == "float")
        if world.ints == "either":
            a, b = self.names.new("p"), self.names.new("p")
            same = f"{a} == {b} ? {a} : {kj.UNDECIDED}"
            inside = f"[{inside}].map({a}, [{walked(e, True)}].map({b}, {same})[0])[0]"
        if self.loop.get("elementScope") is True:
            return inside
        whole = str(kc.NOTHING) if self.delete else walked(world.obj, self.cli)
        if self.loop.get("elementScope") is False:
            return whole
        return f"(type({e}) == map ? {inside} : {whole})"
