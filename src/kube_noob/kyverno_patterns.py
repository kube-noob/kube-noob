"""What stands between a ``pattern`` as a policy has it and the pattern Kyverno walks (G649, G659).

Before it walks, Kyverno puts the values of variables into the pattern, and it replaces a label or annotation key with
a wildcard in it by a key the object has. And a key whose value is null may or may not have reached the cluster at all.
Each is written here around the walk itself, which is `kyverno_compile`'s.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_conditions as kcond
from kube_noob.kyverno_jmespath import UNDECIDED, Unwritten, Val, World

Obj = dict[str, Any]
#: A text that is only itself to Kyverno's patterns: no operator, no wildcard, no range and no word it reads errors by.
_ONLY_ITSELF = r"^[^|&*?!<>\s]*$"
_MAYBE_RANGE = "^[-+]?[0-9].*-"


class Held:
    """A value of a pattern that a variable gives, by the name it is bound to."""

    def __init__(self, cel: str, text: bool = False) -> None:
        self.cel, self.text = cel, text

    def as_text(self) -> Held:
        """The same value where Kyverno leaves out one that is no text: in the labels and annotations of a pattern."""
        return Held(self.cel, True)

    def leaf(self, v: str) -> str:
        """``pattern.Validate`` for a text that is known only when the rule runs, followed where it is a plain one."""
        p, duration = self.cel, kc.q(kc._DURATION_TEXT)
        lasting = f"{p}.matches({duration})"
        plain = (
            f"{p}.matches({kc.q(_ONLY_ITSELF)}) && !{p}.matches({kc.q(_MAYBE_RANGE)}) && "
            f'!{p}.lowerAscii().contains("anchor")'
        )
        texts = (
            f"({v} == {p} ? true : ({lasting} && {v}.matches({duration}) ? duration({v}) == duration({p}) : "
            f"(isQuantity({p}) && isQuantity({v}) ? quantity({v}).compareTo(quantity({p})) == 0 : false)))"
        )
        # A number, and null, are read as amounts beside one, and are no word.
        amount = f'({lasting} || isQuantity({p}) || {p}.matches("^[-+.0-9]") ? {UNDECIDED} : false)'
        whole = f"(type({v}) == int && {v} != 0 && isQuantity({p}) && !{lasting})"
        number = f"({whole} ? quantity(string({v})).compareTo(quantity({p})) == 0 : {amount})"
        flag = f'({p} == "true" ? {v} == true : ({p} == "false" ? {v} == false : false))'
        said = (
            f"(type({v}) == string ? {texts} : (type({v}) == bool ? {flag} : "
            f"({v} == null ? {amount} : (type({v}) == int || type({v}) == double ? {number} : false))))"
        )
        other = UNDECIDED if self.text else f"{v} == {p}"
        return f"(type({p}) == string ? ({plain} ? {said} : {UNDECIDED}) : {other})"


def has_variables(body: Any) -> bool:
    return kcond.has_variables(body)


def reads_nothing(body: Any) -> bool:
    """Whether the pattern is the same whatever the request: no variable in it."""
    return not has_variables(body)


def null_keys(body: Any) -> bool:
    if isinstance(body, dict):
        return any(v is None or null_keys(v) for v in body.values())
    return isinstance(body, list) and any(null_keys(v) for v in body)


def without_nulls(body: Any) -> Any:
    if isinstance(body, dict):
        return {k: without_nulls(v) for k, v in body.items() if v is not None}
    return [without_nulls(v) for v in body] if isinstance(body, list) else body


def _wild_keys(body: Any, at: tuple[Any, ...] = (), listed: bool = False) -> Iterator[tuple[tuple[Any, ...], bool]]:
    """Where a pattern has a label or an annotation with a wildcard in its key, and whether that is inside a list."""
    if isinstance(body, list):
        for i, v in enumerate(body):
            yield from _wild_keys(v, (*at, i), listed or bool(at))
        return
    if not isinstance(body, dict):
        return
    for key, value in body.items():
        if kc._anchor(str(key))[1] == "metadata" and isinstance(value, dict):
            for tag, entries in value.items():
                if kc._anchor(str(tag))[1] in {"labels", "annotations"} and isinstance(entries, dict):
                    for k in entries:
                        if "*" in str(k) or "?" in str(k):
                            yield (*at, key, tag, k), listed
        yield from _wild_keys(value, (*at, key), listed)


def _put(body: Any, at: tuple[Any, ...], cel: str) -> Any:
    """The pattern with the key at that place read from what CEL gives."""
    if len(at) == 1:
        return {(kc.KeyOf(k, cel) if k == at[0] else k): v for k, v in body.items()}
    if isinstance(body, list):
        return [_put(v, at[1:], cel) if i == at[0] else v for i, v in enumerate(body)]
    return {k: (_put(v, at[1:], cel) if k == at[0] else v) for k, v in body.items()}


def _variables(
    body: Any, world: World, names: Any, delete: bool, held: list[tuple[str, Val]], quirks: list[str] | None
) -> Any:
    if isinstance(body, dict):
        if any(has_variables(k) for k in body):
            raise Unwritten("a variable in a key of a pattern")
        return {k: _variables(v, world, names, delete, held, quirks) for k, v in body.items()}
    if isinstance(body, list):
        return [_variables(v, world, names, delete, held, quirks) for v in body]
    if not has_variables(body):
        return body
    made = kcond.operand(body, world, names, delete)
    if made.lit is not None:
        if isinstance(made.lit[0], str | bool):
            return made.lit[0]
        raise Unwritten("a pattern whose variable is a number, a list or a map")
    n = names.new("h")
    held.append((n, made))
    return Held(f"{n}[0]")


def status(
    which: str, body: Any, root: str, names: Any, floats: bool, world: World | None = None, delete: bool = False,
    quirks: list[str] | None = None, unheld: int | None = None,
) -> tuple[str, bool]:  # fmt: skip
    """How the walk of a ``pattern`` or an ``anyPattern`` ends, by the numbers of `kyverno_compile`, and whether it can
    end in an error. ``floats``: how the whole numbers of the object are held (`kyverno_compile.Reading`). With
    ``unheld`` no object is held to it, for one that is deleted, and that is the answer where its variables have a
    value at all."""
    said = quirks if quirks is not None else []
    held: list[tuple[str, Val]] = []
    if world is not None and has_variables(body):
        body = _variables(body, world, names, delete, held, quirks)

    def walked(one: Any) -> str:
        if which == "pattern":
            return kc.pattern_status(one, root, names, kc.Reading(floats))
        return kc.any_pattern_status(one, root, names, floats)

    def expanded(one: Any) -> str:
        wild = list(_wild_keys(one, ()))
        return _wildcard(one, wild, root, names, walked, said) if wild else walked(one)

    if unheld is not None:
        made = str(unheld)
    elif null_keys(body) and not (world.cli if world is not None else floats):
        said.append(
            "the pattern has a key whose value is null: `kubectl create` sends it to Kyverno and `kubectl apply` "
            "leaves it out, so an object has to meet the pattern read both ways"
        )
        a, b = names.new("a"), names.new("b")
        if not delete and "oldObject" in {root, world.obj if world is not None else ""}:
            # The object as it was: that it failed already lets an update through, so it has to have failed both ways.
            worse = f"({a} == {kc.FAIL} ? {b} : {a})"
        else:
            # A failure and an error are not the same to an update or to failurePolicy, and neither is the worse one.
            apart = f"({a} == {kc.FAIL} && {b} == {kc.ERROR}) || ({a} == {kc.ERROR} && {b} == {kc.FAIL})"
            bad = f"({b} == {kc.FAIL} || {b} == {kc.ERROR})"
            worse = f"({apart} ? {UNDECIDED} : ({bad} ? {b} : {a}))"
        made = f"[{expanded(body)}].map({a}, [{expanded(without_nulls(body))}].map({b}, {worse})[0])[0]"
    else:
        made = expanded(body)
    can_error = unheld is None and which == "pattern" and kc.uses(body, "()", "^")
    for n, val in reversed(held):
        listed = val.cel if val.miss else f"[dyn({val.cel})]"
        # Asked here and not at the leaf, which an empty list of the object never comes to.
        followed = f"(type({n}[0]) == string || type({n}[0]) == bool ? {made} : {UNDECIDED})"
        made = f"[{listed}].map({n}, size({n}) != 1 ? {kc.ERROR} : {followed})[0]"
        can_error = True
    return made, can_error


def _wildcard(
    body: Any, wild: list[tuple[tuple[Any, ...], bool]], root: str, names: Any, walked: Callable[[Any], str],
    said: list[str],
) -> str:  # fmt: skip
    """Kyverno's ``ExpandInMetadata`` puts a key of the object in place of the one with a wildcard: the first it comes
    upon, in an order Go leaves to chance. Here every key it could be is held to the pattern."""
    if len(wild) > 1 or wild[0][1]:
        raise kc.Refused("wildcards in more than one key of the labels and annotations of a pattern, or inside a list")
    at = wild[0][0]
    beside: Any = body
    for step in at[:-1]:
        beside = beside[step]
    kind, name = kc._anchor(str(at[-1]))
    if len(beside) > 1 and (kind or any(kc._anchor(str(k))[0] for k in beside)):
        raise kc.Refused("a wildcard in a key of the labels or annotations of a pattern, beside others with anchors")
    ks, k, s, ss = names.new("ks"), names.new("k"), names.new("s"), names.new("ss")
    m, found = names.new("m"), root
    for step in at[:-1]:
        if isinstance(step, int):
            continue
        key = kc._anchor(str(step))[1]
        n = names.new("m")
        found = f"[{found}].map({n}, type({n}) == map && {kc.has(n, key)} ? dyn({kc.at(n, key)}) : dyn(null))[0]"
    keys = (
        f"[{found}].map({m}, type({m}) == map ? {m}.filter({k}, type({m}[{k}]) == string && {kc.wildcard(name, k)}) "
        ": [])[0]"
    )
    said.append(
        f"where several labels or annotations of an object match {name}, Kyverno holds one of them to the pattern, "
        "picked by chance: this refuses an object unless all of them meet it"
    )
    as_is = walked(_put(body, at, kc.q(name)))
    each = f"{ks}.map({k}, {walked(_put(body, at, k))})"
    same = f"[{each}].map({ss}, {ss}.all({s}, {s} == {ss}[0]) ? {ss}[0] : {UNDECIDED})[0]"
    return f"[{keys}].map({ks}, size({ks}) == 0 ? {as_is} : {same})[0]"
