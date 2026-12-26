"""Kyverno's legacy validate rules, compiled to ValidatingAdmissionPolicies that decide the same (G649).

Kyverno 1.20 no longer runs ``ClusterPolicy`` and ``Policy``. Their validate rules are compiled here into the admission
policies of Kubernetes itself: one ``ValidatingAdmissionPolicy`` and its binding for each rule, with nothing to install
and nothing to keep running. The compiled policy is CEL, so the API server decides it, and ``kube_noob.vap`` decides the
same policy from files.

**A rule is compiled exactly or not at all.** What follows is Kyverno 1.19.2's engine, read from its source and held to
its command line by ``scripts/kyverno_parity.py``: how a rule matches (``pkg/engine/utils/match.go``), how a pattern
walks an object with its anchors (``pkg/engine/validate``), how one value is held to one pattern
(``pkg/engine/pattern``), which rules are written again for the controllers of pods (``pkg/autogen``), and what a
request for an update of an object that was already wrong gets (``validate_resource.go``). A rule that uses what is not
compiled is returned with the reason, and the other rules of its policy are still compiled.

Where the value in the object is one Kyverno reads in a way CEL cannot be made to follow (a number written in
hexadecimal against a numeric pattern, a text with the words Kyverno reads its own errors by), the compiled expression
fails on purpose, and a policy that fails refuses. So the compiled policy may refuse what Kyverno let through. Letting
through what Kyverno refused is the defect this is built against and measured for; an independent review found four
ways it happened, and each is a test in ``tests/test_kyverno_compile.py`` now.
"""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import math
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import cel, re2, vap

Obj = dict[str, Any]

PASS, FAIL, SKIP_HERE, SKIP_BELOW = 0, 1, 2, 3
#: Failed at a negation anchor, which Kyverno never turns into an error; and the failure it does call an error.
NEGATED, ERROR = 4, 5
#: A foreach that found no element to hold to anything.
NOTHING = 6
#: A value Kyverno reads in a way that cannot be followed: the expression fails, and a failing policy refuses.
UNDECIDED = '{}["kube-noob cannot tell how Kyverno 1.19 reads this value, so it is refused"]'
MATCH = "kube-noob.kyverno.io/match"
PRECONDITION = "kube-noob.kyverno.io/precondition"
ADMISSION = "admissionregistration.k8s.io/v1"
AUTOGEN = "pod-policies.kyverno.io/autogen-controllers"
CONTROLLERS = ("DaemonSet", "Deployment", "Job", "StatefulSet", "ReplicaSet", "ReplicationController", "CronJob")
_POD_GVK = {
    "DaemonSet": "apps/v1/DaemonSet", "Deployment": "apps/v1/Deployment", "Job": "batch/v1/Job", "Pod": "v1/Pod",
    "StatefulSet": "apps/v1/StatefulSet", "ReplicaSet": "apps/v1/ReplicaSet", "CronJob": "batch/v1/CronJob",
    "ReplicationController": "v1/ReplicationController",
}  # fmt: skip
_ANCHOR = re.compile(r"^([+<=X^])?\((.+)\)\Z")
_VERSION = re.compile(r"^(v[0-9]((alpha|beta)[0-9])?|\*)\Z")
_IN_RANGE = re.compile(r"^([-|\+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)-([-|\+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)\Z")
_NOT_IN_RANGE = re.compile(r"^([-|\+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)!-([-|\+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)\Z")
#: What Go's strings.TrimSpace takes off. Python's ``strip()`` also takes off U+001C to U+001F, which Go leaves.
_GO_SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B)))
#: Texts Go's ParseInt and ParseFloat take, as RE2 patterns. Anything else that still looks like a number is undecided.
#: Longer than eighteen digits after its leading zeros, a text is past any number a pattern may hold.
_INT_TEXT = "^[+-]?0*[0-9]{1,18}$"
_DIGITS = "[0-9]+(_[0-9]+)*"
_FLOAT_TEXT = f"^[+-]?({_DIGITS}[.]?({_DIGITS})?|[.]{_DIGITS})([eE][+-]?0*[0-9]{{1,2}})?$"
#: Asked of a text that is none of the above: what Go may read as a float and is not followed. It is hexadecimal, or
#: its exponent has three digits, and there CEL's own conversion fails where the number does not fit.
_ODD_FLOAT = "^[+-]?(0[xX]|[0-9_.]+[eE][+-]?[0-9_]+$)"
_DURATION_TEXT = "^[+-]?(0|(([0-9]+([.][0-9]*)?|[.][0-9]+)(ns|us|µs|μs|ms|s|m|h))+)$"
#: A float as CEL writes it, where it has no more than six places after its point: Kyverno writes it with six.
_SIX_PLACES = (
    "^-?([0-9]+([.][0-9]{1,6})?|[0-9]([.][0-9]{1,12})?e[+]06|[0-9]([.][0-9]{1,13})?e[+]07|"
    "[0-9]([.][0-9]{1,14})?e[+]08|[0-9]([.][0-9]{1,15})?e[+]09|[0-9]([.][0-9])?e-05|[0-9]e-06)$"
)
#: What a pattern must not contain for the reading of Kyverno's skips to hold (it tells a skip by these words).
_SKIP_WORDS = ("conditional anchor mismatch", "global anchor mismatch", "negation anchor matched in resource")


class Refused(Exception):
    """A rule that is not compiled, and why."""


class NotTaken(Refused):
    """A rule Kyverno does not take, or does not ask as it stands. No other way of working it out has an answer then."""


@dataclass
class Compiled:
    """One rule of one policy: the objects to apply, or why there are none."""

    policy: str
    rule: str
    #: The rule this one was written from, when Kyverno writes it again for the controllers of pods.
    source: str
    how: str
    action: str = "Audit"
    objects: list[Obj] = field(default_factory=list)
    refused: str = ""
    notes: list[str] = field(default_factory=list)
    #: The rule reads the request through Kyverno's variables: preconditions, or deny conditions.
    conditional: bool = False
    #: The kinds the rule names, without their groups and versions.
    kinds: list[str] = field(default_factory=list)
    #: It was refused for what Kyverno does with the policy (`NotTaken`), and not for what CEL can say.
    not_taken: bool = False

    @property
    def name(self) -> str:
        return str(self.objects[0]["metadata"]["name"]) if self.objects else ""


# -- CEL, written ------------------------------------------------------------------------------------------------------


def q(text: str) -> str:
    """A CEL string literal."""
    out = []
    for ch in text:
        if ch in '\\"':
            out.append("\\" + ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


class _Names:
    """Names for the values a compiled expression holds on to, none used twice."""

    def __init__(self) -> None:
        self.n = 0

    def new(self, hint: str = "v") -> str:
        self.n += 1
        return f"{hint}{self.n}"


def let(name: str, value: str, body: str) -> str:
    """``body`` with ``name`` standing for ``value``, worked out once."""
    return f"[{value}].map({name}, {body})[0]"


_PLAIN_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_WORDS = frozenset({"as", "break", "const", "continue", "else", "for", "function", "if", "import", "in", "let", "loop",
                    "package", "namespace", "return", "var", "void", "while", "true", "false", "null"})  # fmt: skip


class KeyOf(str):
    """A key of a pattern that is known only when the rule runs: the text the policy has, and CEL for the key."""

    __slots__ = ("cel",)
    cel: str

    def __new__(cls, text: str, cel: str) -> KeyOf:
        made = super().__new__(cls, text)
        made.cel = cel
        return made

    def __str__(self) -> str:
        return self


def _plain(key: str) -> bool:
    return bool(_PLAIN_KEY.match(key)) and key not in _WORDS


def has(m: str, key: str) -> str:
    """Whether a map has the key, whatever is under it."""
    if isinstance(key, KeyOf):
        return f"{key.cel} in {m}"
    return f"has({m}.{key})" if _plain(key) else f"{q(key)} in {m}"


def at(m: str, key: str) -> str:
    """The value under a key that is there."""
    if isinstance(key, KeyOf):
        return f"{m}[{key.cel}]"
    return f"{m}.{key}" if _plain(key) else f"{m}[{q(key)}]"


def get(m: str, key: str) -> str:
    """The value under a key, or null where the key is not there (Kyverno's ``resourceMap[key]``)."""
    # Not `.orValue(null)`: the API server's type checker then takes the value for null and nothing else.
    return f"({has(m, key)} ? {at(m, key)} : null)"


def wildcard(pattern: str, text: str) -> str:
    """Kyverno's ``wildcard.Match``: ``*`` is any run of characters, ``?`` is one."""
    if pattern == "":
        return f'{text} == ""'
    if pattern == "*":
        return "true"
    if "*" not in pattern and "?" not in pattern:
        return f"{text} == {q(pattern)}"
    body = pattern.strip("*")
    plain = "*" not in body and "?" not in body and body
    if plain and pattern == body + "*":
        matched = f"{text}.startsWith({q(body)})"
    elif plain and pattern == "*" + body:
        matched = f"{text}.endsWith({q(body)})"
    elif plain and pattern == "*" + body + "*":
        matched = f"{text}.contains({q(body)})"
    else:
        regex = "".join(
            ".*" if c == "*" else "." if c == "?" else re.escape(c) if not c.isalnum() else c for c in pattern
        )
        matched = f"{text}.matches({q('(?s)^' + regex + '$')})"
    # Kyverno's matcher gives up after 2^27 steps and then says no. A long pattern on a very long text gets there.
    most = (1 << 26) // (len(pattern) + 1)
    return matched if most >= 3_000_000 else f"(size({text}) > {most} ? {UNDECIDED} : {matched})"


def _wildcard_matches(pattern: str, text: str) -> bool:
    """Kyverno's ``wildcard.Match`` on two texts that are both written in the policy."""
    if pattern == "":
        return text == ""
    if (len(pattern) + 1) * (len(text) + 1) > 4_000_000:
        raise Refused("a wildcard and a text too long to follow")
    try:
        return re2.glob([-2 if c == "*" else -1 if c == "?" else ord(c) for c in pattern], text, re2.Meter())
    except re2.Re2Unsupported as exc:
        raise Refused("a wildcard and a text too long to follow") from exc


# -- one value against one pattern (pkg/engine/pattern) ----------------------------------------------------------------


def _operator(pattern: str) -> str:
    if len(pattern) < 2:
        return ""
    for op in (">=", "<=", ">", "<", "!"):
        if pattern.startswith(op):
            return op
    if _NOT_IN_RANGE.match(pattern):
        return "!-"
    if _IN_RANGE.match(pattern):
        return "-"
    return ""


def _go_duration(text: str) -> int | None:
    try:
        return cel.duration(text).ns
    except cel.CelError:
        return None


def _go_quantity(text: str) -> cel.Quantity | None:
    try:
        return cel.Quantity(text)
    except cel.CelError:
        return None
    except cel.Unsupported as exc:
        # It is a quantity to Kyverno, and one this reader does not hold: compared as a text it would be let through.
        raise Refused(f"the quantity {text[:40]!r} in a pattern, whose exponent is past what is followed") from exc


def _holds(op: str, order: int) -> bool:
    return {"": order == 0, "!": order != 0, ">": order > 0, "<": order < 0, ">=": order >= 0, "<=": order <= 0}[op]


def _order(op: str, compared: str) -> str:
    return f"{compared} {({'': '==', '!': '!='}).get(op, op)} 0"


def _either(first: str, second: str) -> str:
    """first or second, in that order, where neither side's failure is taken in by the other."""
    if first == "false":
        return second
    if first == "true" or second == "false":
        return first
    return f"({first} ? true : {second})"


def _both(first: str, second: str) -> str:
    if first == "true":
        return second
    if first == "false" or second == "true":
        return first
    return f"({first} ? {second} : false)"


@dataclass(frozen=True)
class Reading:
    """How numbers are held when Kyverno compares, which is not the same everywhere.

    The admission webhook decodes an object so that a whole number is an integer. ``kyverno apply`` and ``kyverno test``
    hold every number of an object as a float (``cli``). And the numbers of a ``pattern`` are integers where they are
    whole, while those of an ``anyPattern`` have been through JSON once more and are all floats (``float_patterns``).
    """

    cli: bool = False
    float_patterns: bool = False


#: A whole number as Go writes a float with ``strconv.FormatFloat(v, 'E', -1, 64)``: 8080 is 8.08E+03.
def _as_float_text(n: str) -> str:
    digits = f"string({n} < 0 ? -{n} : {n})"
    return (
        f'({n} == 0 ? "0E+00" : [{digits}].map(s, [s.find("^[0-9]*[1-9]")].map(m, ({n} < 0 ? "-" : "") + '
        f'm.substring(0, 1) + (m.size() > 1 ? "." + m.substring(1) : "") + "E+" + (s.size() < 11 ? "0" : "") + '
        f"string(s.size() - 1))[0])[0])"
    )


def _compare(op: str, operand: str, v: str, how: Reading) -> str:
    """``validateString``: as durations if both are, else as quantities if both are, else as texts."""
    span, amount = _go_duration(operand), _go_quantity(operand)
    zero = _go_quantity("0")
    as_text = op in {"", "!"}

    def negate(hit: str) -> str:
        return hit if op == "" else {"true": "false", "false": "true"}.get(hit, f"!({hit})")

    def text_of(expr: str) -> str:
        return negate(wildcard(operand, expr)) if as_text else "false"

    # null is read as the text "0" for durations and quantities, and is no text at all
    if span is not None:
        null = "true" if _holds(op, (span < 0) - (span > 0)) else "false"
    elif amount is not None and zero is not None:
        null = "true" if _holds(op, (zero.amount > amount.amount) - (zero.amount < amount.amount)) else "false"
    else:
        null = "false"

    string = text_of(v)
    if amount is not None:
        string = f"(isQuantity({v}) ? {_order(op, f'quantity({v}).compareTo(quantity({q(operand)}))')} : {string})"
    if span is not None:
        sign = {"": "==", "!": "!="}.get(op, op)
        string = f"({v}.matches({q(_DURATION_TEXT)}) ? duration({v}) {sign} duration({q(operand)}) : {string})"

    def as_integer(n: str) -> str:
        """A whole number the webhook holds as an integer: written in digits, and 0 is also a duration."""
        if amount is not None:
            out = _order(op, f"quantity(string({n})).compareTo(quantity({q(operand)}))")
        elif as_text and any(c not in "-0123456789*?" for c in operand):
            out = negate("false")  # digits cannot be this text
        else:
            out = text_of(f"string({n})")
        return f"({n} == 0 ? {null} : {out})" if span is not None else out

    def as_float(n: str | None) -> str:
        """A number Kyverno holds as a float: written with six places for a quantity, and like 1.5E+00 as a text.
        ``n`` is the number as an integer where it is whole, and None where it is not."""
        if amount is not None:
            if n is not None:
                return _order(op, f"quantity(string({n})).compareTo(quantity({q(operand)}))")
            six = _order(op, f"quantity(string({v})).compareTo(quantity({q(operand)}))")
            return f"({v} > -4.0e9 && {v} < 4.0e9 && string({v}).matches({q(_SIX_PLACES)}) ? {six} : {UNDECIDED})"
        if not as_text:
            return "false"
        letters = [c for c in operand if c not in "*?"]
        if "*" in operand and not letters and operand.count("?") <= 5:
            return negate("true")
        if any(c not in "0123456789.E+-" for c in letters):
            return negate("false")
        return negate(wildcard(operand, _as_float_text(n))) if n is not None else UNDECIDED

    whole_float = f"({v} >= -9223372036854775808.0 && {v} < 9223372036854775808.0 && double(int({v})) == {v})"
    # The webhook is sent 5.0 as 5, so a float that is whole is an integer to Kyverno; its command line holds an
    # integer as a float.
    whole = as_float(v) if how.cli else as_integer(v)
    if_whole, if_not = _bound_int(v, as_float if how.cli else as_integer), as_float(None)
    fraction = (
        if_whole if if_whole == if_not and if_whole in {"true", "false"} else f"({whole_float} ? {if_whole} : {if_not})"
    )

    if as_text:
        yes, no = _wildcard_matches(operand, "true"), _wildcard_matches(operand, "false")
        if op == "!":
            yes, no = not yes, not no
        flag = "true" if yes and no else "false" if not yes and not no else v if yes else f"!{v}"
    else:
        flag = "false"

    cases = [(f"type({v}) == string", string), (f"type({v}) == int", whole), (f"type({v}) == double", fraction),
             (f"type({v}) == bool", flag), (f"{v} == null", null)]  # fmt: skip
    cases = [(when, then) for when, then in cases if then != "false"]
    if not cases:
        return "false"
    if all(then == "true" for _, then in cases):
        return "(" + " || ".join(when for when, _ in cases) + ")"
    return "(" + "".join(f"{when} ? {then} : " for when, then in cases) + "false)"


def _bound_int(v: str, body: Any) -> str:
    made = body("n")
    return made if "n" not in re.findall(r"\bn\b", made) else f"[int({v})].map(n, {made})[0]"


def _condition(text: str, v: str, how: Reading) -> str:
    op = _operator(text)
    if op == "-":
        m = _IN_RANGE.match(text)
        if not m:
            return "false"
        return _both(_condition(f">= {m.group(1)}", v, how), _condition(f"<= {m.group(2)}", v, how))
    if op == "!-":
        m = _NOT_IN_RANGE.match(text)
        if not m:
            return "false"
        return _either(_condition(f"< {m.group(1)}", v, how), _condition(f"> {m.group(2)}", v, how))
    return _compare(op, text[len(op) :].strip(_GO_SPACE), v, how)


def leaf(pattern: Any, v: str, how: Reading | None = None) -> str:
    """``pattern.Validate``: a CEL expression that is true where the value ``v`` meets the pattern."""
    how = how or Reading()
    if hasattr(pattern, "leaf"):  # what a variable gives: see `kyverno_patterns.Held`
        return str(pattern.leaf(v))
    if isinstance(pattern, bool):
        return f"{v} == {'true' if pattern else 'false'}"
    if isinstance(pattern, int | float):
        if isinstance(pattern, float) and not math.isfinite(pattern):
            raise Refused("a number in a pattern that is no number")
        whole = pattern == int(pattern)
        if whole and abs(pattern) >= 2**53:
            raise Refused(f"the number {pattern} in a pattern, which is past what a float holds exactly")
        number, as_float = (str(int(pattern)), f"{int(pattern)}.0") if whole else (repr(pattern), repr(pattern))
        if whole and not how.float_patterns:
            # A whole number of a pattern is an integer, and a text is read as one: "1" and "+1", not "1.0".
            text = f"({v}.matches({q(_INT_TEXT)}) ? int({v}) == {number} : false)"
        else:
            # A number of an anyPattern, and one with a fraction, is a float, and a text is read as one: "1.0", "1e0".
            text = (
                f"({v}.matches({q(_FLOAT_TEXT)}) ? double({v}) == {as_float} : "
                f"({v}.matches({q(_ODD_FLOAT)}) ? {UNDECIDED} : false))"
            )
        return f"(type({v}) == int || type({v}) == double ? {v} == {number} : type({v}) == string ? {text} : false)"
    if pattern is None:
        return f'({v} == null || {v} == 0 || {v} == "" || {v} == false)'
    if isinstance(pattern, str):
        if any(word in pattern for word in _SKIP_WORDS):
            raise Refused("a pattern with the words Kyverno tells a skip by")
        found = "false"
        for alternative in reversed(pattern.split("|")):
            every = "true"
            for part in reversed(alternative.strip(" ").split("&")):
                every = _both(_condition(part.strip(" "), v, how), every)
            found = _either(every, found)
        # Kyverno first asks whether the value is the pattern, letter for letter. Where the pattern is one plain word
        # that is what the comparison of texts asks anyway.
        one_word = pattern == pattern.strip() and not any(c in pattern for c in "|&*?") and _operator(pattern) == ""
        if one_word and _go_duration(pattern) is None and _go_quantity(pattern) is None:
            return found
        return _either(f"{v} == {q(pattern)}", found)
    raise Refused(f"a {type(pattern).__name__} where a pattern for one value is expected")


# -- a pattern against an object (pkg/engine/validate) -----------------------------------------------------------------


def _anchor(key: str) -> tuple[str, str]:
    m = _ANCHOR.match(key.strip(_GO_SPACE))
    if m and isinstance(key, KeyOf):
        return m.group(1) or "()", KeyOf(m.group(2), key.cel)
    return (m.group(1) or "()", m.group(2)) if m else ("", key)


def _has_anchors(pattern: Any) -> bool:
    if isinstance(pattern, dict):
        return any(_anchor(str(k))[0] not in {"", "+"} for k in pattern) or any(
            _has_anchors(v) for v in pattern.values()
        )
    return isinstance(pattern, list) and any(_has_anchors(v) for v in pattern)


def uses(pattern: Any, *kinds: str) -> bool:
    """Whether a pattern has one of these anchors anywhere."""
    if isinstance(pattern, dict):
        return any(_anchor(str(k))[0] in kinds for k in pattern) or any(uses(v, *kinds) for v in pattern.values())
    return isinstance(pattern, list) and any(uses(v, *kinds) for v in pattern)


def _ends(pattern: Any) -> set[int]:
    """What the walk of a pattern can end as, whatever the object: read off the pattern."""
    if isinstance(pattern, dict):
        out = {FAIL}
        for key, value in pattern.items():
            kind = _anchor(str(key))[0]
            ends = _ends_handler(kind, value)
            if kind in {"()", "^", "=", "X"}:
                out |= ends & {FAIL, NEGATED}
                out |= {SKIP_BELOW} if ends & {SKIP_HERE, SKIP_BELOW} else set()
            else:
                out |= ends
        return out | {PASS}
    if isinstance(pattern, list):
        if not pattern or not isinstance(pattern[0], dict):
            return {PASS, FAIL}
        inner = _ends(pattern[0])
        return {PASS, FAIL} | (inner & {NEGATED}) | ({SKIP_BELOW} if inner & {SKIP_HERE, SKIP_BELOW} else set())
    return {PASS, FAIL}


def _ends_handler(kind: str, pattern: Any) -> set[int]:
    if kind == "X":
        return {PASS, NEGATED}
    if kind == "^" or (kind == "" and pattern == "*"):
        return {PASS, FAIL}
    if kind in {"()", "<"}:
        return {PASS, SKIP_HERE}
    return _ends(pattern) | ({PASS} if kind == "=" else set())


def _failed(x: str) -> str:
    return f"({x} == {FAIL} || {x} == {NEGATED})"


def _tracked(pattern: Any, out: set[str] | None = None) -> list[str]:
    """The conditional and existence anchors of a pattern, as written. Kyverno records for each whether an object it
    walked had the key, and a failure where one never did is reported as an error instead."""
    found = set() if out is None else out
    if isinstance(pattern, dict):
        for k, v in pattern.items():
            if _anchor(str(k))[0] in {"()", "^"}:
                found.add(str(k))
            _tracked(v, found)
    elif isinstance(pattern, list):
        for v in pattern:
            _tracked(v, found)
    return sorted(found)


class _Pattern:
    """Writes the walk of one pattern over one object as a CEL expression whose value is how the walk ended.

    Two forms are written. Where no recorded anchor is inside, the value is one number: PASS, FAIL, NEGATED, or a skip.
    Where one is, the value is a list: that number, then for each recorded anchor 0 (not met), 1 (met, and the object
    had no such key) or 2 (met, and an object had it), from the parts of the object Kyverno walked before it stopped.
    """

    def __init__(self, names: _Names, how: Reading, tracked: list[str] | None = None) -> None:
        self.names, self.how, self.tracked = names, how, tracked or []
        #: How many anchors that give an error its kind the walk is beneath.
        self.typed = 0

    def _tracks(self, pattern: Any) -> bool:
        if isinstance(pattern, dict):
            return any(str(k) in self.tracked or self._tracks(v) for k, v in pattern.items())
        return isinstance(pattern, list) and any(self._tracks(v) for v in pattern)

    # -- one number ----------------------------------------------------------------------------------------------

    def element(self, pattern: Any, v: str, in_list: bool = False) -> str:
        """``validateResourceElement``, where nothing is recorded below."""
        if isinstance(pattern, dict):
            return f"(type({v}) == map ? {self.map(pattern, v, in_list)} : {FAIL})"
        if isinstance(pattern, list):
            return f"(type({v}) == list ? {self.array(pattern, v)} : {FAIL})"
        # A list in the object is held to the pattern value by value. `all` stops being sure only where Kyverno would
        # be: a value that cannot be decided is taken in when another one fails, and fails the expression otherwise.
        e = self.names.new("e")
        failed = str(FAIL)
        if not self.typed:
            # Kyverno's error for this failure quotes the value, and Kyverno then reads its own error to tell a
            # skip, a failure and an error apart. A value with those words in it ends in a way that is not followed.
            failed = f"({_quoted(v, self.names)} ? {UNDECIDED} : {FAIL})"
        return f"((type({v}) == list ? {v} : [{v}]).all({e}, {leaf(pattern, e, self.how)}) ? {PASS} : {failed})"

    def array(self, pattern: list[Any], v: str) -> str:
        # The walk of a list reads the text of each item's error to tell a skip, whatever anchor the list is beneath.
        saved, self.typed = self.typed, 0
        try:
            return self._array(pattern, v)
        finally:
            self.typed = saved

    def _array(self, pattern: list[Any], v: str) -> str:
        if not pattern:
            return str(FAIL)
        first = pattern[0]
        if isinstance(first, dict):
            e, rs, bad = self.names.new("e"), self.names.new("rs"), self.names.new("bad")
            each = self.element(first, e, in_list=True)
            none_applied = f"{rs}.size() > 0 && !({PASS} in {rs})"
            ended = f"({bad}.size() > 0 ? {bad}[0] : ({none_applied} ? {SKIP_BELOW} : {PASS}))"
            return let(rs, f"{v}.map({e}, {each})", let(bad, f"{rs}.filter(x, {_failed('x')})", ended))
        if isinstance(first, list):
            raise Refused("a pattern with a list inside a list, which Kyverno reads by position")
        return self.element(first, v)

    def _sorted(self, pattern: Obj, in_list: bool) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
        """The anchors Kyverno handles first, in order of their keys, and then the rest in the order it takes them."""
        self._metadata(pattern, in_list)
        anchors: list[tuple[str, str, str]] = []
        plain: list[tuple[str, str, str]] = []
        for key in sorted(pattern):
            kind, name = _anchor(str(key))
            if kind == "+":
                raise Refused("an add anchor +() in a validate pattern")
            if any(word in str(key) for word in _SKIP_WORDS):
                raise Refused("a pattern with the words Kyverno tells a skip by")
            if kind == "^" and (not isinstance(pattern[key], list) or len(pattern[key]) == 0):
                raise Refused("an existence anchor ^() without a list of patterns, which Kyverno does not take")
            if kind == "^" and [p for p in pattern[key] if not isinstance(p, dict)]:
                # Kyverno walks the maps before it, and what they record decides between a failure and an error.
                raise Refused("an existence anchor ^() with an item that is no map, which fails whatever the object")
            (anchors if kind in {"()", "^", "=", "X"} else plain).append((str(key), kind, name))
        # What has anchors inside goes first, last key first; the rest follows in order of its keys.
        front = [p for p in plain if p[1] == "<" or _has_anchors(pattern[p[0]])]
        return anchors, front[::-1] + [p for p in plain if p not in front]

    @staticmethod
    def _after(held: list[str]) -> str:
        """Whether the anchors of a map, each ended as held, skip the map: one was skipped, and either none applied
        or one was skipped where it stands."""
        skipped = " || ".join(f"{a} >= {SKIP_HERE} && {a} <= {SKIP_BELOW}" for a in held)
        skipped_here = " || ".join(f"{a} == {SKIP_HERE}" for a in held)
        none_applied = " && ".join(f"{a} != {PASS}" for a in held)
        return f"(({skipped}) && (({none_applied}) || ({skipped_here})))"

    def map(self, pattern: Obj, m: str, in_list: bool) -> str:
        anchors, ordered = self._sorted(pattern, in_list)
        rest = str(PASS)
        for key, kind, name in reversed(ordered):
            made = self.handler(kind, name, pattern[key], m, in_list)
            if rest == str(PASS):
                rest = made  # the last one: how it ends is how the map ends
            else:
                r = self.names.new("r")
                rest = let(r, made, f"({r} != {PASS} ? {r} : {rest})")
        if not anchors:
            return rest
        # What each anchor can end as is known from the pattern, and what cannot happen is not asked about.
        can = [_ends_handler(kind, pattern[key]) for key, kind, _ in anchors]
        held = [self.names.new("a") for _ in anchors]
        skipping = [a for a, c in zip(held, can, strict=True) if c & {SKIP_HERE, SKIP_BELOW}]
        body = rest
        if skipping:
            skipped = " || ".join(f"{a} >= {SKIP_HERE}" for a in skipping)
            here = [a for a, c in zip(held, can, strict=True) if SKIP_HERE in c]
            skipped_here = " || ".join(f"{a} == {SKIP_HERE}" for a in here) or "false"
            none_applied = " && ".join(f"{a} != {PASS}" for a in held)
            body = f"(({skipped}) && (({none_applied}) || ({skipped_here})) ? {SKIP_BELOW} : {rest})"
        # An anchor that fails ends the walk, unless one before it was skipped where it stands.
        for i in range(len(anchors) - 1, -1, -1):
            key, kind, name = anchors[i]
            made = self.handler(kind, name, pattern[key], m, in_list)
            fails = [f"{held[i]} == {code}" for code in (FAIL, NEGATED) if code in can[i]]
            if not fails:
                if held[i] not in body:
                    continue
                body = let(held[i], made, body)
                continue
            before = "".join(
                f" && {a} != {SKIP_HERE}" for a, c in zip(held[:i], can[:i], strict=True) if SKIP_HERE in c
            )
            stop = (fails[0] if len(fails) == 1 else f"({' || '.join(fails)})") + before
            if body == str(PASS) and not before and can[i] <= {PASS, FAIL, NEGATED}:
                body = made  # nothing follows: how it ends is how the map ends
            else:
                body = let(held[i], made, f"({stop} ? {held[i]} : {body})")
        return body

    def _beneath(self, kind: str) -> int:
        """How the text of an error is read beneath a key of this kind: by nobody (more than 0) or by Kyverno (0).

        A conditional or a global anchor gives the error its kind, and an existence anchor throws it away for one of
        its own. An equality anchor hands the error up as it is, to a walk that looks into its text first."""
        return self.typed + 1 if kind in {"()", "<", "^"} else 0 if kind == "=" else self.typed

    def handler(self, kind: str, name: str, pattern: Any, m: str, in_list: bool) -> str:
        saved, self.typed = self.typed, self._beneath(kind)
        try:
            return self._handler(kind, name, pattern, m, in_list)
        finally:
            self.typed = saved

    def _handler(self, kind: str, name: str, pattern: Any, m: str, in_list: bool) -> str:
        here, v = has(m, name), self.names.new("v")
        if kind == "X":
            return f"({here} ? {NEGATED} : {PASS})"
        if kind == "^":
            found = str(PASS)
            for one in reversed(pattern):
                e = self.names.new("e")
                # `exists` takes in an element that cannot be decided when another one matches, as Kyverno would.
                found = f"({v}.exists({e}, {self.element(one, e, True)} == {PASS}) ? {found} : {FAIL})"
            return f"({here} ? {let(v, at(m, name), f'(type({v}) == list ? {found} : {FAIL})')} : {PASS})"
        if kind == "" and pattern == "*":
            return f"({get(m, name)} != null ? {PASS} : {FAIL})"
        if kind == "":
            return let(v, get(m, name), self.element(pattern, v, in_list))
        inner = let(v, at(m, name), self.element(pattern, v, in_list))
        if kind == "=":
            return f"({here} ? {inner} : {PASS})"
        absent = SKIP_HERE if kind == "()" else PASS
        return f"({here} ? ({inner} == {PASS} ? {PASS} : {SKIP_HERE}) : {absent})"

    # -- a number and what was recorded -----------------------------------------------------------------------------

    def plain(self, ended: Any) -> str:
        return f"[{ended}{', 0' * len(self.tracked)}]"

    def _with(self, ended: str, record: str) -> str:
        return "[" + ", ".join([ended, *(f"{record}[{j + 1}]" for j in range(len(self.tracked)))]) + "]"

    def _merged(self, a: str, b: str) -> str:
        return "[" + ", ".join(["0", *(f"[{a}[{j + 1}], {b}[{j + 1}]].max()" for j in range(len(self.tracked)))]) + "]"

    def _upto(self, rs: str, upto: str) -> list[str]:
        """What was recorded in the elements Kyverno walked: those up to and with the one it stopped at."""
        i, r = self.names.new("i"), self.names.new("r")
        out = []
        for j in range(1, len(self.tracked) + 1):
            had = f"{rs}.exists({i}, {r}, {i} <= {upto} && {r}[{j}] == 2)"
            met = f"{rs}.exists({i}, {r}, {i} <= {upto} && {r}[{j}] == 1)"
            out.append(f"({had} ? 2 : ({met} ? 1 : 0))")
        return out

    def traced(self, pattern: Any, v: str, in_list: bool = False) -> str:
        if not self._tracks(pattern):
            return self.plain(self.element(pattern, v, in_list))
        if isinstance(pattern, dict):
            return f"(type({v}) == map ? {self.traced_map(pattern, v, in_list)} : {self.plain(FAIL)})"
        return f"(type({v}) == list ? {self.traced_array(pattern, v)} : {self.plain(FAIL)})"

    def traced_array(self, pattern: list[Any], v: str) -> str:
        saved, self.typed = self.typed, 0
        try:
            return self._traced_array(pattern, v)
        finally:
            self.typed = saved

    def _traced_array(self, pattern: list[Any], v: str) -> str:
        first = pattern[0]
        if not isinstance(first, dict):
            raise Refused("a pattern with a list inside a list, which Kyverno reads by position")
        e, rs, bad, upto = (self.names.new(n) for n in ("e", "rs", "bad", "upto"))
        i, r = self.names.new("i"), self.names.new("r")
        none_applied = f"{rs}.size() > 0 && !{rs}.exists({r}, {r}[0] == {PASS})"
        ended = f"({bad}.size() > 0 ? {rs}[{bad}[0]][0] : ({none_applied} ? {SKIP_BELOW} : {PASS}))"
        made = "[" + ", ".join([ended, *self._upto(rs, upto)]) + "]"
        made = let(upto, f"({bad}.size() > 0 ? {bad}[0] : {rs}.size())", made)
        made = let(bad, f"{rs}.transformList({i}, {r}, {_failed(f'{r}[0]')}, {i})", made)
        return let(rs, f"{v}.map({e}, {self.traced(first, e, True)})", made)

    def traced_map(self, pattern: Obj, m: str, in_list: bool) -> str:
        anchors, ordered = self._sorted(pattern, in_list)
        # Before anything else Kyverno records, for each anchor of this map, whether the object has its key.
        own = [f"({has(m, _anchor(k)[1])} ? 2 : 1)" if k in pattern else "0" for k in self.tracked]
        start = self.names.new("rec")

        def rest(at: int, record: str) -> str:
            if at == len(ordered):
                return self._with(str(PASS), record)
            key, kind, name = ordered[at]
            r, merged = self.names.new("r"), self.names.new("rec")
            body = f"({r}[0] != {PASS} ? {self._with(f'{r}[0]', merged)} : {rest(at + 1, merged)})"
            made = self.traced_handler(kind, name, pattern[key], m, in_list)
            return let(r, made, let(merged, self._merged(record, r), body))

        def first(at: int, record: str, held: list[str]) -> str:
            if at == len(anchors):
                if not held:
                    return rest(0, record)
                return f"({self._after(held)} ? {self._with(str(SKIP_BELOW), record)} : {rest(0, record)})"
            key, kind, name = anchors[at]
            r, merged, a = self.names.new("r"), self.names.new("rec"), self.names.new("a")
            before = "".join(f" && {h} != {SKIP_HERE}" for h in held)
            body = f"({_failed(a)}{before} ? {self._with(a, merged)} : {first(at + 1, merged, [*held, a])})"
            made = self.traced_handler(kind, name, pattern[key], m, in_list)
            return let(r, made, let(merged, self._merged(record, r), let(a, f"{r}[0]", body)))

        return let(start, "[" + ", ".join(["0", *own]) + "]", first(0, start, []))

    def traced_handler(self, kind: str, name: str, pattern: Any, m: str, in_list: bool) -> str:
        saved, self.typed = self.typed, self._beneath(kind)
        try:
            return self._traced_handler(kind, name, pattern, m, in_list)
        finally:
            self.typed = saved

    def _traced_handler(self, kind: str, name: str, pattern: Any, m: str, in_list: bool) -> str:
        here, v, r = has(m, name), self.names.new("v"), self.names.new("r")
        if kind == "X" or (kind == "" and pattern == "*"):
            return self.plain(self.handler(kind, name, pattern, m, in_list))
        if kind == "^":

            def each(at: int, record: str) -> str:
                """One pattern after the other, each needing one element that meets it; the first without ends it."""
                if at == len(pattern):
                    return self._with(str(PASS), record)
                e, rs, hit, upto, seen, merged = (self.names.new(n) for n in ("e", "rs", "hit", "upto", "r", "rec"))
                i, x = self.names.new("i"), self.names.new("r")
                body = f"({hit}.size() > 0 ? {each(at + 1, merged)} : {self._with(str(FAIL), merged)})"
                body = let(merged, self._merged(record, seen), body)
                body = let(seen, "[" + ", ".join(["0", *self._upto(rs, upto)]) + "]", body)
                body = let(upto, f"({hit}.size() > 0 ? {hit}[0] : {rs}.size())", body)
                body = let(hit, f"{rs}.transformList({i}, {x}, {x}[0] == {PASS}, {i})", body)
                return let(rs, f"{v}.map({e}, {self.traced(pattern[at], e, True)})", body)

            walked = f"(type({v}) == list ? {each(0, self.plain(0))} : {self.plain(FAIL)})"
            return f"({here} ? {let(v, at(m, name), walked)} : {self.plain(PASS)})"
        if kind == "":
            return let(v, get(m, name), self.traced(pattern, v, in_list))
        inner = let(v, at(m, name), self.traced(pattern, v, in_list))
        if kind == "=":
            return f"({here} ? {inner} : {self.plain(PASS)})"
        absent = SKIP_HERE if kind == "()" else PASS
        held = self._with(f"({r}[0] == {PASS} ? {PASS} : {SKIP_HERE})", r)
        return f"({here} ? {let(r, inner, held)} : {self.plain(absent)})"

    @staticmethod
    def _metadata(pattern: Obj, in_list: bool) -> None:
        """``wildcards.ExpandInMetadata`` rewrites the labels and annotations of a pattern from the object. Only a
        pattern it leaves as it is, is compiled: it drops a value that is no text, so the value of a variable has to
        be one when the rule runs."""
        for key, value in pattern.items():
            if _anchor(str(key))[1] != "metadata" or not isinstance(value, dict):
                continue
            for tag, entries in value.items():
                if _anchor(str(tag))[1] not in {"labels", "annotations"} or not isinstance(entries, dict):
                    continue
                for k, v in entries.items():
                    if hasattr(v, "as_text"):  # what a variable gives: see `kyverno_patterns.Held`
                        entries[k] = v.as_text()
                    elif v is not None and not isinstance(v, str):
                        raise Refused(f"a {_anchor(str(tag))[1]} pattern whose value is no text, which Kyverno drops")
                    if ("*" in str(k) or "?" in str(k)) and not isinstance(k, KeyOf):
                        raise Refused(f"a wildcard in a key of a {_anchor(str(tag))[1]} pattern")
        del in_list


def _printed(v: str, names: _Names, depth: int) -> str:
    """Whether a value, printed inside a list or a map, may put the word "anchor" into the text."""
    plain = f'(type({v}) == string && {v}.contains("anchor"))'
    if depth == 0:
        return f"({plain} || type({v}) == list || type({v}) == map)"
    e, k = names.new("w"), names.new("w")
    inside = _printed(f"{v}[{k}]", names, depth - 1)
    return (
        f"({plain} || (type({v}) == list && {v}.exists({e}, {_printed(e, names, depth - 1)})) || "
        f'(type({v}) == map && {v}.exists({k}, {k}.contains("anchor") || {inside})))'
    )


def _quoted(v: str, names: _Names) -> str:
    """Whether Kyverno's error for this value, should it fail a pattern's leaf, may hold the words it tells a skip by.

    The error quotes the value as Go prints it. A text is itself. A list or a map is its keys and values with spaces
    and colons between, so the words may come together out of several; each of the three has "anchor" in it, and
    that word must then stand in one of them. Three levels down it is not looked into, and may."""
    said = " || ".join(f"{v}.contains({q(w)})" for w in _SKIP_WORDS)
    e, k = names.new("w"), names.new("w")
    return (
        f"(type({v}) == string ? ({said}) : (type({v}) == list && {v}.exists({e}, {_printed(e, names, 2)})) || "
        f'(type({v}) == map && {v}.exists({k}, {k}.contains("anchor") || {_printed(f"{v}[{k}]", names, 2)})))'
    )


def skip_words(pattern: Any, v: str, names: _Names, unread: bool = False) -> str:
    """Whether the object holds, at a leaf of the pattern, a value whose text has the words Kyverno tells a skip by.

    Kyverno puts the value that failed a leaf into its error (``resource value '%v' does not match``) and then reads
    the error's text to tell a skip, a failure and an error apart. So such an object "skips" a rule it fails. Where
    the object has another shape than the pattern, the error names the types and quotes nothing. A conditional or a
    global anchor gives the error its kind and an existence anchor throws it away, so beneath one the text is read by
    nobody (``unread``), until the walk comes to a list or to an equality anchor, which read it first."""
    if isinstance(pattern, dict):
        parts = []
        for key, sub in pattern.items():
            tag, name = _anchor(str(key))
            if tag == "X":
                continue  # a negation anchor never looks at the value
            beneath = True if tag in {"()", "<", "^"} else False if tag == "=" else unread
            if tag == "^" and isinstance(sub, list) and sub:
                e = names.new("w")
                items = " || ".join(skip_words(p, e, names, True) for p in sub)
                inside = f"(type({at(v, name)}) == list && {at(v, name)}.exists({e}, {items}))"
            else:
                inside = skip_words(sub, at(v, name), names, beneath)
            if inside != "false":
                parts.append(f"({has(v, name)} && {inside})")
        return f"(type({v}) == map && ({' || '.join(parts)}))" if parts else "false"
    if isinstance(pattern, list):
        if not pattern:
            return "false"
        e = names.new("w")
        inside = " || ".join(skip_words(p, e, names, False) for p in pattern)
        return f"(type({v}) == list && {v}.exists({e}, {inside}))"
    return "false" if unread else _quoted(v, names)


def pattern_status(pattern: Any, root: str, names: _Names | None = None, how: Reading | None = None) -> str:
    """How Kyverno's walk of ``pattern`` over the object ``root`` ends: 0 passed, 1 failed, 2 or 3 skipped, and 5 for
    the failure Kyverno calls an error: one where an anchor's key was in no object it had walked."""
    if not isinstance(pattern, dict):
        raise Refused("a pattern that is no map at its top")
    names, tracked = names or _Names(), _tracked(pattern)
    walk = _Pattern(names, how or Reading(), tracked)
    if not tracked:  # the object of a request is a map, so the walk starts inside it
        made = walk.map(pattern, root, False)
        if not uses(pattern, "X"):
            return made
        s = names.new("s")
        return let(s, made, f"({s} == {NEGATED} ? {FAIL} : {s})")
    r = names.new("r")
    missing = " || ".join(f"{r}[{j + 1}] == 1" for j in range(len(tracked)))
    ended = f"({r}[0] == {NEGATED} ? {FAIL} : ({r}[0] == {FAIL} && ({missing}) ? {ERROR} : {r}[0]))"
    return let(r, walk.traced_map(pattern, root, False), ended)


def any_pattern_status(patterns: Any, root: str, names: _Names | None = None, cli: bool = False) -> str:
    """``anyPattern``: passed if one passes; else skipped if none failed and one was skipped; else failed."""
    if not isinstance(patterns, list) or not patterns:
        raise Refused("an anyPattern that is no list of patterns")
    names = names or _Names()
    held = [names.new("p") for _ in patterns]
    failed = " || ".join(_failed(p) for p in held)
    body = f"({failed} ? {FAIL} : {SKIP_BELOW})"
    for i in range(len(patterns) - 1, -1, -1):
        if not isinstance(patterns[i], dict):
            raise Refused("a pattern that is no map at its top")
        # Each pattern is walked on its own, and an error of one is a failure of it, so nothing is recorded.
        one = _Pattern(names, Reading(cli, float_patterns=True)).map(patterns[i], root, False)
        body = let(held[i], one, f"({held[i]} == {PASS} ? {PASS} : {body})")
    return body


# -- which requests a rule looks at (pkg/engine/utils/match.go) --------------------------------------------------------


def parse_kind(text: str) -> tuple[str, str, str, str]:
    """``ParseKindSelector``: (group, version, kind, subresource), each possibly a wildcard."""
    parts = text.split("/")
    parts = parts[:-1] + parts[-1].split(".")
    if len(parts) == 1:
        return "*", "*", parts[0], ""
    if len(parts) == 2:
        if parts == ["*", "*"]:
            return "*", "*", "*", "*"
        if parts[0] == "*" and parts[1].lower() == parts[1]:
            return "*", "*", parts[0], parts[1]
        if _VERSION.match(parts[0]):
            return "*", parts[0], parts[1], ""
        return "*", "*", parts[0], parts[1]
    if len(parts) == 3:
        if _VERSION.match(parts[0]):
            return "*", parts[0], parts[1], parts[2]
        return parts[0], parts[1], parts[2], ""
    if len(parts) == 4:
        return parts[0], parts[1], parts[2], parts[3]
    return "", "", "", ""


@dataclass
class _Where:
    """The object a rule is held to, and the request it comes with."""

    root: str = "object"
    #: None: the operation of the request. A word: that operation, as when Kyverno holds the old object to the rule.
    operation: str | None = None
    #: Kyverno holds the old object to the rule as a user nobody is.
    nobody: bool = False
    #: Whether the rule names a subresource, and what the API server calls the resources of kinds it is told about.
    parts: bool = False
    plurals: Mapping[str, str] = field(default_factory=dict)
    #: The match block is that of an exception: Kyverno reads two of its words in another way (`exceptions.go`).
    excepting: bool = False


def _labels(root: str, tag: str = "labels") -> str:
    return f"({root}.?metadata.?{tag}.orValue({{}}))"


def _selector(selector: Any, labels: str) -> str:
    """``CheckSelector``: a label selector, where a wildcard in a matchLabels entry is met by any label it fits."""
    if not isinstance(selector, dict):
        raise Refused("a selector that is no map")
    terms = []
    given = {str(k): str(v) for k, v in (selector.get("matchLabels") or {}).items()}
    for key, value in given.items():
        # Kyverno checks the selector with each wildcard read as a 0, and takes no policy whose selector fails that.
        plain_key, plain_value = (t.replace("*", "0").replace("?", "0") for t in (key, value))
        if not _label_key(plain_key) or not _LABEL_VALUE.match(plain_value) or len(plain_value) > 63:
            raise Refused(f"a selector with the label {key[:40]!r}: {value[:40]!r}, which Kubernetes does not take")
        if any(c in key for c in "*?") and [k for k in given if k != key and _wildcard_matches(key, k)]:
            raise Refused("a selector whose wildcard fits another of its labels: Kyverno then reads one of the two")
    for e in selector.get("matchExpressions") or []:
        key, values = str(e.get("key")), [str(v) for v in e.get("values") or []]
        if not _label_key(key) or [v for v in values if not _LABEL_VALUE.match(v) or len(v) > 63]:
            raise Refused(f"a selector with the expression on {key[:40]!r}, which Kubernetes does not take")
    for label, wanted in (selector.get("matchLabels") or {}).items():
        key, value = str(label), str(wanted)
        if any(c in key + value for c in "*?"):
            k = "k"
            terms.append(f"{labels}.exists({k}, {wildcard(key, k)} && {wildcard(value, f'string({labels}[{k}])')})")
        else:
            terms.append(f"({q(key)} in {labels} && {labels}[{q(key)}] == {q(value)})")
    for e in selector.get("matchExpressions") or []:
        key, op, values = str(e.get("key")), e.get("operator"), [str(v) for v in e.get("values") or []]
        listed = "[" + ", ".join(q(v) for v in values) + "]"
        if op == "In" and values:
            terms.append(f"({q(key)} in {labels} && {labels}[{q(key)}] in {listed})")
        elif op == "NotIn" and values:
            terms.append(f"(!({q(key)} in {labels}) || !({labels}[{q(key)}] in {listed}))")
        elif op == "Exists" and not values:
            terms.append(f"{q(key)} in {labels}")
        elif op == "DoesNotExist" and not values:
            terms.append(f"!({q(key)} in {labels})")
        else:
            raise Refused(f"a selector Kubernetes does not take ({op} with {len(values)} values)")
    extra = set(selector) - {"matchLabels", "matchExpressions"}
    if extra:
        raise Refused(f"a selector with {sorted(extra)[0]}")
    return " && ".join(terms) or "true"


def _plural(kind: str, group: str, plurals: Mapping[str, str]) -> list[str]:
    """What the API server calls the resources of a kind, where that is known."""
    if kind in plurals:
        return [plurals[kind]]
    return sorted({r for (g, k), (r, _, _) in vap.BUILT_IN.items() if k == kind and group in {"*", g}})


def _part_term(text: str, plurals: Mapping[str, str]) -> str:
    """A kind with a subresource (``Pod/exec``, ``Deployment/scale``). What is sent there is of a kind of its own, and
    Kyverno goes by the kind of the resource it is a part of."""
    group, version, kind, wanted = parse_kind(text)
    asked = 'request.?subResource.orValue("")'
    terms = [] if wanted == "*" else [wildcard(wanted, asked)]
    if kind != "*":
        found = _plural(kind, group, plurals)
        if found and "*" not in kind and "?" not in kind:
            terms.insert(0, " || ".join(f"request.resource.resource == {q(r)}" for r in found))
            terms[0] = f"({terms[0]})" if len(found) > 1 else terms[0]
        elif wanted == "status":  # the one part of a resource that is sent as the whole of it
            terms.insert(0, wildcard(kind, "request.kind.kind"))
        else:
            raise Refused(f"the kind {text!r}: it is not known what the API server calls a {kind}; name its plural")
    if group != "*":
        terms.append(wildcard(group, "request.resource.group"))
    if version != "*":
        terms.append(wildcard(version, "request.resource.version"))
    return " && ".join(t for t in terms if t != "true") or "true"


def _kind_term(text: str, parts: bool = False, plurals: Mapping[str, str] | None = None) -> str:
    """Whether a request is about a kind. ``parts``: the rule also names a subresource, so that the policy is shown
    requests for one that this kind is not meant by."""
    group, version, kind, wanted = parse_kind(text)
    if not kind:
        raise Refused(f"the kind {text!r}, which Kyverno cannot read")
    if wanted:
        return _part_term(text, plurals or {})
    terms = [wildcard(kind, "request.kind.kind")]
    if group != "*":
        terms.append(wildcard(group, "request.kind.group"))
    if version != "*":
        terms.append(wildcard(version, "request.kind.version"))
    if kind in {"Pod", "*"} and group in {"*", ""} and version in {"*", "v1"}:
        # A rule for pods is also held to a pod whose ephemeral containers are being set, and to no other part of it.
        # Nothing else of any kind reaches the policy: its match constraints name no other subresource.
        pod = 'request.kind.group == "" && request.kind.version == "v1" && request.kind.kind == "Pod"'
        pod += ' && request.subResource == "ephemeralcontainers"' if parts else ""
        terms.append(f"(!has(request.subResource) || ({pod}))")
    elif parts:
        terms.append("!has(request.subResource)")
    return " && ".join(t for t in terms if t != "true") or "true"


def _block(block: Any, w: _Where, is_exclude: bool) -> str:
    """``doesResourceMatchConditionBlock``: true where every criterion the block gives holds."""
    if not isinstance(block, dict):
        raise Refused("a match block that is no map")
    resources = block.get("resources") or {}
    who = {k: block[k] for k in ("subjects", "roles", "clusterRoles") if block.get(k)}
    extra = set(block) - {"resources", "subjects", "roles", "clusterRoles"}
    if extra or not isinstance(resources, dict):
        raise Refused(f"a match block with {sorted(extra)[0] if extra else 'resources that are no map'}")
    if not resources and not who:
        return "false"  # "match cannot be empty", and an empty exclude excludes nothing
    root, terms = w.root, []
    known = {"kinds", "name", "names", "namespaces", "annotations", "selector", "namespaceSelector", "operations"}
    if set(resources) - known:
        raise Refused(f"a match on {sorted(set(resources) - known)[0]}")
    operations = resources.get("operations") or []
    if operations and not w.excepting:  # an exception's are not looked at: it holds for every operation
        if w.operation is not None:
            if w.operation not in operations:
                return "false"
        else:
            terms.append("request.operation in [" + ", ".join(q(str(o)) for o in operations) + "]")
    kinds = resources.get("kinds") or []
    if kinds:
        each = [_kind_term(str(k), w.parts, w.plurals) for k in kinds]
        if "true" not in each:
            terms.append(
                each[0] if len(each) == 1 else "(" + " || ".join(f"({t})" if " && " in t else t for t in each) + ")"
            )
    named = f'{root}.?metadata.?name.orValue("")'
    name = f'({named} != "" ? {named} : {root}.?metadata.?generateName.orValue(""))'
    if resources.get("name"):
        terms.append(_bound("n", name, wildcard(str(resources["name"]), "n")))
    if resources.get("names"):
        any_name = " || ".join(f"({wildcard(str(n), 'n')})" for n in resources["names"])
        terms.append(_bound("n", name, any_name))
    if resources.get("namespaces"):
        space = (
            f'(request.kind.kind == "Namespace" ? {root}.?metadata.?name.orValue("") : '
            f'{root}.?metadata.?namespace.orValue(request.?namespace.orValue("")))'
        )
        any_space = " || ".join(f"({wildcard(str(n), 'n')})" for n in resources["namespaces"])
        terms.append(_bound("n", space, any_space))
    for key, value in (resources.get("annotations") or {}).items():
        notes = _labels(root, "annotations")
        terms.append(f"{notes}.exists(k, {wildcard(str(key), 'k')} && {wildcard(str(value), f'string({notes}[k])')})")
    if "selector" in resources and resources["selector"] is not None:
        terms.append(_bound("ls", _labels(root), _selector(resources["selector"], "ls")))
    if "namespaceSelector" in resources and resources["namespaceSelector"] is not None:
        of_space = "(namespaceObject != null ? namespaceObject.?metadata.?labels.orValue({}) : {})"
        chosen = _bound("ls", of_space, _selector(resources["namespaceSelector"], "ls"))
        # A rule with such a selector is for no Namespace, and an exception with one is for every Namespace.
        terms.append(
            f'(request.kind.kind == "Namespace" || {chosen})' if w.excepting
            else f'(request.kind.kind != "Namespace" && {chosen})'
        )  # fmt: skip
    if who.get("roles") or who.get("clusterRoles"):
        raise Refused("a match on roles or clusterRoles, which Kyverno works out from the cluster's bindings")
    if who.get("subjects"):
        if w.nobody:
            # Kyverno holds the old object to the rule as this user of this group, and a wildcard can fit them.
            fits = [
                s for s in who["subjects"]
                if (s.get("kind") == "User" and _wildcard_matches(str(s.get("name") or ""), _NOBODY[0]))
                or (s.get("kind") == "Group" and _wildcard_matches(str(s.get("name") or ""), _NOBODY[1]))
                or (s.get("kind") == "ServiceAccount" and _wildcard_matches(
                    f"system:serviceaccount:{s.get('namespace') or ''}:{s.get('name') or ''}", _NOBODY[0]))
            ]  # fmt: skip
            if not fits:
                return "false"
        else:
            terms.append(_subjects(who["subjects"]))
    del is_exclude
    terms = [t for t in terms if t != "true"]
    return " && ".join(terms) or "true"


#: Who Kyverno says asked, when it holds the old object of an update to a rule (handlers/validation/utils.go).
_NOBODY = ("kyverno:kyverno-invalid-controller", "kyverno:invalidgroup")
_LABEL_VALUE = re.compile(r"(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?\Z")
_LABEL_NAME = re.compile(r"([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]\Z")


def _label_key(key: str) -> bool:
    prefix, slash, name = key.rpartition("/")
    if slash and not (_DNS_NAME.match(prefix) and len(prefix) <= 253):
        return False
    return bool(_LABEL_NAME.match(name)) and len(name) <= 63


def _bound(name: str, value: str, body: str) -> str:
    if body in {"true", "false"}:
        return body
    return f"[{value}].exists({name}, {body})"


def _subjects(subjects: Any) -> str:
    terms = []
    for s in subjects:
        kind, name = s.get("kind"), str(s.get("name") or "")
        if kind == "ServiceAccount":
            user = f"system:serviceaccount:{s.get('namespace') or ''}:{name}"
            terms.append(wildcard(user, "request.userInfo.username"))
        elif kind == "Group":
            terms.append(f"request.userInfo.?groups.orValue([]).exists(g, {wildcard(name, 'g')})")
        elif kind == "User":
            terms.append(wildcard(name, "request.userInfo.username"))
    return "(" + " || ".join(f"({t})" for t in terms) + ")" if terms else "false"


def _filters(part: Any, w: _Where, is_exclude: bool) -> str:
    """A match or an exclude: its ``any`` blocks, else its ``all`` blocks, else the block written at its top."""
    part = part or {}
    if not isinstance(part, dict):
        raise Refused("a match that is no map")
    if part.get("any"):
        each = [_block(b, w, is_exclude) for b in part["any"]]
        if "true" in each:
            return "true"
        each = [t for t in each if t != "false"]
        return each[0] if len(each) == 1 else " || ".join(f"({t})" for t in each) or "false"
    if part.get("all"):
        each = [_block(b, w, is_exclude) for b in part["all"]]
        if "false" in each:
            return "false"
        each = [t for t in each if t != "true"]
        return each[0] if len(each) == 1 else " && ".join(f"({t})" for t in each) or "true"
    top = {k: part[k] for k in ("resources", "subjects", "roles", "clusterRoles") if part.get(k)}
    return _block(top, w, is_exclude)


def match_expression(rule: Obj, w: _Where, policy_namespace: str = "") -> str:
    """``MatchesResourceDescription``: matched, and not excluded."""
    matched = _filters(rule.get("match"), w, False)
    exclude = rule.get("exclude")
    terms = [matched]
    if exclude:
        excluded = _filters(exclude, w, True)
        if excluded == "true":
            return "false"
        if excluded != "false":
            terms.append(f"!({excluded})")
    if policy_namespace:
        terms.append(f'{w.root}.?metadata.?namespace.orValue(request.?namespace.orValue("")) == {q(policy_namespace)}')
    if "false" in terms:
        return "false"
    terms = [t for t in terms if t != "true"]
    return " && ".join(f"({t})" if " || " in t else t for t in terms) or "true"


def _asked_of(rule: Obj, plurals: Mapping[str, str]) -> _Where:
    """The request itself, for the kinds a rule names."""
    return _Where(parts=any(parse_kind(k)[3] for k in _kinds(rule)), plurals=plurals)


def _kinds(rule: Obj) -> list[str]:
    out: list[str] = []
    for part in (rule.get("match") or {},):
        for b in [part, *(part.get("any") or []), *(part.get("all") or [])]:
            out += [str(k) for k in ((b.get("resources") or {}).get("kinds") or [])]
    return out


def resource_rules(rule: Obj, operations: list[str], plurals: Mapping[str, str]) -> tuple[list[Obj], list[str]]:
    """The requests the API server shows the policy at all. The match condition then decides among them."""
    rules: list[Obj] = []
    notes: list[str] = []
    for text in dict.fromkeys(_kinds(rule)):
        group, version, kind, part = parse_kind(text)
        groups = ["*"] if "*" in group or "?" in group else [group]
        versions = ["*"] if "*" in version or "?" in version else [version]
        found = _plural(kind, group, plurals)
        doing = operations
        if part:
            wild = "*" in part or "?" in part
            of = found if found and "*" not in kind and "?" not in kind else ["*"]
            resources = [f"{r}/{'*' if wild else part}" for r in of] + (of if part == "*" else [])
            doing = [*operations, *(o for o in ["CONNECT"] if o not in operations)]
        elif "*" in kind or "?" in kind or not found:
            resources = ["*"]
            if not ("*" in kind or "?" in kind):
                notes.append(
                    f"{kind} is not a kind of Kubernetes itself, so the policy is shown every resource"
                    f"{'' if groups == ['*'] else ' of ' + groups[0]} and picks by kind; name its plural to narrow that"
                )
        else:
            resources = found
        if not part and kind in {"Pod", "*"} and group in {"*", ""} and version in {"*", "v1"}:
            resources = [*resources, "pods/ephemeralcontainers"]
        one = {"apiGroups": groups, "apiVersions": versions, "operations": doing, "resources": resources}
        if one not in rules:
            rules.append(one)
    if not rules:
        raise Refused("a match that names no kind")
    return rules, notes


# -- the controllers of pods (pkg/autogen) -----------------------------------------------------------------------------


def _replace(value: Any, pairs: list[tuple[str, str]]) -> Any:
    if isinstance(value, str):
        for old, new in pairs:
            value = value.replace(old, new)
        return value
    if isinstance(value, dict):
        return {_replace(k, pairs): _replace(v, pairs) for k, v in value.items()}
    return [_replace(v, pairs) for v in value] if isinstance(value, list) else value


def _descriptions(part: Any) -> Iterable[Obj]:
    part = part or {}
    yield part.get("resources") or {}
    for b in [*(part.get("any") or []), *(part.get("all") or [])]:
        yield b.get("resources") or {}


def _kind_only(text: str) -> str:
    """``ContainsKind`` compares the kind without its group, version and subresource."""
    parts = text.split("/")
    if len(parts) == 2 and not _VERSION.match(parts[0]) and parts != ["*", "*"]:
        return parts[0]
    if len(parts) == 3 and _VERSION.match(parts[0]):
        return parts[1]
    if len(parts) == 4:
        return parts[2]
    return parts[-1].split(".")[0]


def autogen_controllers(policy: Obj, validate: bool = False, cli: bool = False) -> list[str]:
    """``CanAutoGen`` and the annotation: the controllers the rules for pods are written again for. ``validate``: the
    rules are validate rules, which Kyverno's engine writes otherwise; ``cli``: as its command line has them."""
    spec = policy.get("spec") or {}
    needed = False
    for rule in spec.get("rules") or []:
        if rule.get("generate"):
            return []
        mutate = rule.get("mutate") or {}
        if mutate.get("patchesJson6902") or any(f.get("patchesJson6902") for f in mutate.get("foreach") or []):
            return []
        for d in [*_descriptions(rule.get("match")), *_descriptions(rule.get("exclude"))]:
            kinds = [str(k) for k in d.get("kinds") or []]
            several = len(kinds) > 1 and "Pod" in [_kind_only(k) for k in kinds]
            if d.get("name") or d.get("names") or d.get("selector") is not None or d.get("annotations") or several:
                return []
            needed = needed or any(k in {"Pod", *CONTROLLERS} for k in kinds)
    if not needed:
        return []
    said = ((policy.get("metadata") or {}).get("annotations") or {}).get(AUTOGEN)
    if said is None:
        return list(CONTROLLERS)
    # It is cut at the commas and nothing is trimmed. Where none of the names is of a controller Kubernetes has, they
    # are taken as they are: `Rollout`. Where one is, Kyverno's webhook is not set up for the others, and only its
    # command line reads them. A validate rule is written for the kind of the object at hand, which has to be one of
    # the names. Any other rule for CronJobs is written where the text has the word in it anywhere, or `all`.
    text = str(said)
    parts = dict.fromkeys(text.split(","))
    if set(parts) <= {"none"} or not text:
        return []
    known = [c for c in parts if c in CONTROLLERS and c != "CronJob"]
    others = [c for c in parts if c not in CONTROLLERS and re.fullmatch(r"[A-Za-z0-9]+", c)]
    named = known + others if cli and validate else known or others
    cron = "CronJob" in parts if validate else "CronJob" in text or "all" in text
    return named + (["CronJob"] if cron else [])


def _for_kinds(rule: Obj, kinds: list[str], every_block: bool) -> None:
    gvks = [_POD_GVK.get(k, k) for k in kinds]
    for part_name in ("match", "exclude"):
        part = rule.get(part_name)
        if not part:
            continue
        blocks = part.get("any") or part.get("all")
        if blocks:
            for b in blocks:
                r = b.get("resources") or {}
                if every_block or "Pod" in [_kind_only(str(k)) for k in r.get("kinds") or []]:
                    b.setdefault("resources", {})["kinds"] = list(gvks)
        elif part_name == "match" or (part.get("resources") or {}).get("kinds"):
            part.setdefault("resources", {})["kinds"] = list(gvks)


def _wrap(rule: Obj, key: str) -> bool:
    validate = rule.get("validate") or {}
    if "pattern" in validate and validate["pattern"] is not None:
        validate["pattern"] = {"spec": {key: validate["pattern"]}}
        validate.pop("anyPattern", None)
    elif validate.get("deny") is not None or validate.get("podSecurity") is not None:
        pass
    elif validate.get("anyPattern") is not None:
        validate["anyPattern"] = [{"spec": {key: p}} for p in validate["anyPattern"]]
    elif validate.get("foreach") or validate.get("cel") is not None:
        pass
    else:
        return False
    return True


def _once_json(rule: Obj) -> Obj:
    """The rule as it comes back from the JSON Kyverno writes it to for the controllers: an ``any`` without a
    condition is left out there. In the rule for pods an empty ``any`` never holds; in the rules for controllers it
    is not there, and holds."""
    validate = rule.get("validate")
    held = [rule] + (
        [validate["deny"]] if isinstance(validate, dict) and isinstance(validate.get("deny"), dict) else []
    )
    for each in (validate or {}).get("foreach") or [] if isinstance(validate, dict) else []:
        if isinstance(each, dict):
            held += [each, each["deny"]] if isinstance(each.get("deny"), dict) else [each]
    for part in held:
        for word in ("preconditions", "conditions"):
            block = part.get(word)
            if isinstance(block, dict) and "any" in block and not block["any"]:
                del block["any"]
    return rule


def autogen_rules(policy: Obj, cli: bool = False) -> list[tuple[Obj, str]]:
    """``computeRules``: the rules as written, then those Kyverno writes for the controllers, each with its source."""
    spec = policy.get("spec") or {}
    rules = [r for r in spec.get("rules") or [] if isinstance(r, dict)]
    out = [(r, str(r.get("name"))) for r in rules]
    controllers = autogen_controllers(policy, validate=True, cli=cli)
    if not controllers:
        return out
    made: list[tuple[Obj, str]] = []
    for rule in rules:
        name = str(rule.get("name"))
        if name.startswith("autogen-") or not rule.get("validate"):
            continue
        kinds = [_kind_only(k) for d in _descriptions(rule.get("match")) for k in map(str, d.get("kinds") or [])]
        excluded = [_kind_only(k) for d in _descriptions(rule.get("exclude")) for k in map(str, d.get("kinds") or [])]
        if "Pod" not in kinds or (excluded and "Pod" not in excluded):
            continue
        is_cel = (rule.get("validate") or {}).get("cel") is not None
        prefix = "" if is_cel else "request."
        others = sorted(c for c in controllers if c != "CronJob")
        # The rule for the controllers is written even where CronJob is the only one named: Kyverno makes the rule
        # for CronJobs out of it (generateCronJobRule), and so a CronJob alone still gets its rule.
        written: Obj = _once_json(copy.deepcopy(rule))
        written["name"] = f"autogen-{name}"[:63]
        _for_kinds(written, others or ["CronJob"], every_block=False)
        for_controllers: Obj | None = written if _wrap(written, "template") else None
        if for_controllers is not None and others:
            # Kyverno replaces object.spec, oldObject.spec, object.metadata and oldObject.metadata, in that order.
            pairs = [(f"{prefix}{o}.{part}", f"{prefix}{o}.spec.template.{part}")
                     for part in ("spec", "metadata") for o in ("object", "oldObject")]  # fmt: skip
            made.append((_replace(for_controllers, pairs), name))
        if "CronJob" in controllers and for_controllers is not None:
            for_cron = copy.deepcopy(for_controllers)
            for_cron["name"] = f"autogen-cronjob-{name}"[:63]
            _for_kinds(for_cron, ["CronJob"], every_block=True)
            if _wrap(for_cron, "jobTemplate"):
                pairs = [(f"{prefix}{o}.{part}", f"{prefix}{o}.spec.jobTemplate.spec.template.{part}")
                         for part in ("spec", "metadata") for o in ("object", "oldObject")]  # fmt: skip
                made.append((_replace(for_cron, pairs), name))
    return out + made


# -- a rule, compiled --------------------------------------------------------------------------------------------------


_DNS_NAME = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*\Z")


def _name(*parts: str) -> str:
    """A name the API server takes, for a policy and a rule whose names it may not: each part on its own, so that no
    label starts or ends with a hyphen. Where a part had to be changed, or holds a dot of its own, a digest of the
    parts as written keeps two names apart that would otherwise be one (``a.b`` / ``c`` and ``a`` / ``b.c``)."""
    given = [p for p in parts if p]
    labels = [re.sub(r"[^a-z0-9]+", "-", p.lower()).strip("-") for p in given]
    clean = ".".join(label for label in labels if label)
    if labels != given or len(clean) > 200 or not clean:
        digest = hashlib.sha256("\x00".join(parts).encode()).hexdigest()[:8]
        clean = (clean[:190].rstrip("-.") or "rule") + "-" + digest
    if not _DNS_NAME.match(clean) or len(clean) > 253:
        raise Refused(f"a name that cannot be made into one Kubernetes takes: {clean[:60]!r}")
    return clean


def _action(policy: Obj, rule: Obj) -> str:
    said = (rule.get("validate") or {}).get("failureAction") or (policy.get("spec") or {}).get(
        "validationFailureAction"
    )
    return "Enforce" if str(said or "Audit").lower() == "enforce" else "Audit"


def _unsupported(policy: Obj, rule: Obj) -> None:
    rules = [
        ("a rule of the policy", r.get("name"))
        for r in (policy.get("spec") or {}).get("rules") or []
        if isinstance(r, dict)
    ]
    for whose, name in [("the policy", (policy.get("metadata") or {}).get("name")), *rules]:
        if not isinstance(name, str) or not name:
            # Kyverno's reader takes `n` and `1` for a truth value and a number, and then none of the policy.
            said = "no name" if name is None or name == "" else f"the name {name!r}, which is no text without quotes"
            raise NotTaken(f"{whose} has {said}, and Kyverno does not take it")
    spec, validate = policy.get("spec") or {}, rule.get("validate") or {}
    if spec.get("validationFailureActionOverrides") or validate.get("failureActionOverrides"):
        raise Refused("an action that changes by namespace (validationFailureActionOverrides)")
    if spec.get("applyRules") == "One" and len(spec.get("rules") or []) > 1:
        raise NotTaken("applyRules: One, where a rule depends on the rules before it")
    if (spec.get("webhookConfiguration") or {}).get("matchConditions"):
        raise NotTaken("match conditions on Kyverno's webhook")
    forms = ("pattern", "anyPattern", "deny", "foreach", "podSecurity", "cel")
    given = [k for k in forms if validate.get(k) is not None]
    if len(given) > 1:
        raise NotTaken(f"{given[0]} and {given[1]} in one rule, which Kyverno does not take")
    if validate.get("assert") is not None:
        raise Refused("an assert, which is not compiled")
    for word in ("verifyImages", "mutate", "generate"):
        if rule.get(word):
            raise NotTaken(f"a {word} rule")
    if rule.get("skipBackgroundRequests") is False:
        raise Refused("skipBackgroundRequests: false")
    _kyverno_takes(policy, rule)


def _own_name(policy: Obj, rule: Obj) -> None:
    """Refuse a rule that somebody named as Kyverno names those it writes for the controllers of pods. Beside such
    rules Kyverno leaves it out, or asks it of some kinds and not of others (``ComputeRules``)."""
    from kube_noob import kyverno_mutate as km

    written = [r for r in (policy.get("spec") or {}).get("rules") or [] if isinstance(r, dict)]
    if str(rule.get("name")).startswith("autogen-") and rule in written and len(km.computed(policy)) > len(written):
        raise NotTaken("a rule whose own name begins with autogen-: beside the rules that Kyverno writes under such "
                      "names it asks this one of some objects and not of others")  # fmt: skip


#: The names Kyverno's own check lets a variable have (``ReservedKeys``, and those of a policy that also runs in the
#: background), and those of who asks (``ForbiddenUserVariables``), which the background has nobody for.
_VARIABLE = re.compile(r"(?<!\\)\{\{([^{}]*)\}\}")
_ANY_NAME = re.compile(r"request|serviceAccountName|serviceAccountNamespace|element|@|image|[a-z_0-9]+\([^{}]")
_BACKGROUND_NAME = re.compile(r"request\.|element|@|images|image\.|[a-z_0-9]+\([^{}]")
_WHO_ASKS = re.compile(r"(?<!\.)(?:serviceAccountName|serviceAccountNamespace|request.userInfo|request.roles|"
                       r"request.clusterRoles)\b")  # fmt: skip


def _known_variables(spec: Obj, rule: Obj) -> None:
    """``ValidateVariables``: what a variable may name, and that a policy which also runs in the background asks for
    nobody."""
    background = spec.get("background", True) is not False
    out = "(it is taken with background: false)"
    for block in _blocks_of(rule) if background else []:
        for word in ("subjects", "roles", "clusterRoles"):
            if block.get(word):
                raise NotTaken(f"a match on {word} in a policy that also runs in the background, which Kyverno does "
                               f"not take {out}")  # fmt: skip
    targets = any((r.get("mutate") or {}).get("targets") for r in spec.get("rules") or []
                  if isinstance(r, dict) and r.get("name") == rule.get("name"))  # fmt: skip
    mine: list[str] = []
    texts: list[str] = []

    def walk(part: Any) -> None:
        if isinstance(part, str):
            texts.append(part)
        elif isinstance(part, dict):
            for key, value in part.items():
                texts.append(str(key))
                walk(value)
                for e in value if key == "context" and isinstance(value, list) else []:
                    if isinstance(e, dict):
                        name = str(e.get("name"))
                        ends = (".data", ".metadata", ".data.*", ".metadata.*") if e.get("configMap") else ("*",)
                        mine.extend(name + end for end in ends)
        elif isinstance(part, list):
            for value in part:
                walk(value)

    walk({k: v for k, v in rule.items() if k != "verifyImages"})
    for text in texts:
        for found in _VARIABLE.findall(text):
            said = found.strip().replace('"', "")
            if background and _WHO_ASKS.search(said):
                raise NotTaken(f"the variable {said[:60]} in a policy that also runs in the background, which Kyverno "
                               f"does not take {out}")  # fmt: skip
            names = _BACKGROUND_NAME if background else _ANY_NAME
            if not said or names.search(said) or (targets and "target." in said):
                continue
            if not any(_wildcard_matches(m, said) for m in mine):
                raise NotTaken(f"the variable {said[:60]}, which is no name Kyverno has: it does not take the policy")


def _blocks_of(rule: Obj) -> list[Obj]:
    """Each match and exclude block of a rule, the older way of writing one among them."""
    out = []
    for part in (rule.get("match"), rule.get("exclude")):
        if isinstance(part, dict):
            out += [b for b in [part, *(part.get("any") or []), *(part.get("all") or [])] if isinstance(b, dict)]
    return out


def _kyverno_takes(policy: Obj, rule: Obj) -> None:
    """What Kyverno's own check of a policy refuses, so that no cluster ever ran it (pkg/validation/policy,
    api/kyverno/v1). Not all of that check is here; what is here was met by asking Kyverno."""
    spec, validate = policy.get("spec") or {}, rule.get("validate") or {}
    _own_name(policy, rule)
    if ((policy.get("metadata") or {}).get("annotations") or {}).get(AUTOGEN) == "all":
        raise NotTaken(f"the annotation {AUTOGEN}: all, which Kyverno does not take any more")
    _known_variables(spec, rule)
    names = [r.get("name") for r in spec.get("rules") or [] if isinstance(r, dict)]
    if len(set(map(str, names))) < len(names):
        raise NotTaken("a policy with two rules of one name, which Kyverno does not take")
    if spec.get("admission") is False and spec.get("background") is False:
        raise NotTaken("neither admission nor background, which Kyverno does not take")
    if rule.get("celPreconditions") and validate.get("cel") is None:
        raise NotTaken("celPreconditions on a rule without cel, which Kyverno does not take")
    for part in ("match", "exclude"):
        for d in _descriptions(rule.get(part)):
            if not isinstance(d, dict):
                continue
            kinds = [str(k) for k in d.get("kinds") or []]
            if "*" in kinds:
                if len(kinds) > 1:
                    raise NotTaken("the kind * beside another kind, which Kyverno does not take")
                if spec.get("background", True) is not False:
                    raise NotTaken(
                        "the kind * in a policy that also runs in the background, which Kyverno does not take"
                    )
                bodies = [validate.get("pattern"), *(validate.get("anyPattern") or [])]
                if [k for b in bodies if isinstance(b, dict) for k in b if k != "metadata"]:
                    raise NotTaken("the kind * with a pattern that looks past metadata, which Kyverno does not take")
            if policy.get("kind") == "Policy" and d.get("namespaces"):
                raise NotTaken("namespaces in a policy of one namespace, which Kyverno does not take")
    found = rule.get("match")
    match: Obj = found if isinstance(found, dict) else {}
    blocks = match.get("any") or match.get("all")
    if blocks and match.get("resources"):
        raise NotTaken("any or all beside resources in one match, which Kyverno does not take")
    for block in blocks or [match]:
        resources = block.get("resources") if isinstance(block, dict) else None
        if not (isinstance(resources, dict) and resources.get("kinds")):
            raise NotTaken("a match block that names no kind, which Kyverno does not take")
    if _matches_nothing(rule):
        raise NotTaken("an exclude that takes away all the rule matches, which Kyverno does not take")


def _matches_nothing(rule: Obj) -> bool:
    """``ValidateMatchExcludeConflict``: Kyverno's own test for a rule that "is matching an empty set"."""
    match, exclude = rule.get("match") or {}, rule.get("exclude")
    if not isinstance(exclude, dict) or not isinstance(match, dict) or exclude.get("all") or match.get("all"):
        return False
    if match.get("any") and exclude.get("any"):
        return any(a == b for a in match["any"] for b in exclude["any"])
    if not any(exclude.get(k) for k in ("any", "resources", "subjects", "roles", "clusterRoles")):
        return False  # an exclude with nothing in it
    wanted, taken = match.get("resources") or {}, exclude.get("resources") or {}
    if not isinstance(wanted, dict) or not isinstance(taken, dict):
        return False

    def covers(key: str, of_match: Obj, of_exclude: Obj) -> bool:
        """An exclude that names some is no conflict unless the match names only those."""
        mine, theirs = of_exclude.get(key) or [], of_match.get(key) or []
        return not mine or (bool(theirs) and all(t in mine for t in theirs))

    if not covers("roles", match, exclude) or not covers("clusterRoles", match, exclude):
        return False
    if exclude.get("subjects") and (not match.get("subjects") or not covers("subjects", match, exclude)):
        return False
    if taken.get("name") and not _wildcard_matches(str(taken["name"]), str(wanted.get("name") or "")):
        return False
    if taken.get("names"):
        return any(_wildcard_matches(str(e), str(m)) for m in wanted.get("names") or [] for e in taken["names"])
    if not covers("namespaces", wanted, taken) or not covers("kinds", wanted, taken):
        return False
    for which in ("selector", "namespaceSelector"):
        ours, theirs = wanted.get(which), taken.get(which)
        if (ours is None) != (theirs is None):
            return False
        if isinstance(ours, dict) and isinstance(theirs, dict):
            if theirs.get("matchExpressions") and (
                not ours.get("matchExpressions")
                or [e for e in ours["matchExpressions"] if e not in theirs["matchExpressions"]]
            ):
                return False
            if theirs.get("matchLabels") and (
                not ours.get("matchLabels")
                or [k for k, v in ours["matchLabels"].items() if theirs["matchLabels"].get(k) != v]
            ):
                return False
    ours, theirs = wanted.get("annotations"), taken.get("annotations")
    return (ours is None) == (theirs is None) and (ours is None or ours == theirs)


def _has_variables(value: Any) -> bool:
    if isinstance(value, str):
        return re.search(r"(^|[^\\])\{\{", value) is not None or re.search(r"(^|[^\\])\$\(", value) is not None
    if isinstance(value, dict):
        return any(_has_variables(k) or _has_variables(v) for k, v in value.items())
    return isinstance(value, list) and any(_has_variables(v) for v in value)


def _message(validate: Obj, rule_name: str) -> str:
    said = validate.get("message")
    text = str(said).strip() if isinstance(said, str) and said.strip() else f"validation error: rule {rule_name} failed"
    return " ".join(text.split())[:4000]


def _objects(
    c: Compiled, policy: Obj, rule: Obj, spec: Obj, actions: list[str], param_ref: Obj | None = None, suffix: str = ""
) -> list[Obj]:
    meta = policy.get("metadata") or {}
    kind = str(policy.get("kind") or "ClusterPolicy")
    more = [suffix] if suffix else []  # two objects of one rule
    name = _name(str(meta.get("namespace") or "") if kind == "Policy" else "", c.policy, c.rule, *more)
    where = f"{meta.get('namespace')}/{c.policy}" if kind == "Policy" else c.policy
    labels = {"app.kubernetes.io/managed-by": "kube-noob"}
    notes = {"kube-noob.com/compiled-from": f"{kind} {where}, rule {c.source}", "kube-noob.com/kyverno-rule": c.rule}
    made_meta = {"name": name, "labels": labels, "annotations": notes}
    binding: Obj = {"policyName": name, "validationActions": actions}
    if param_ref:
        binding["paramRef"] = param_ref
    if kind == "Policy" and meta.get("namespace"):
        binding["matchResources"] = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": str(meta["namespace"])}}
        }
    return [
        {"apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicy", "metadata": made_meta, "spec": spec},
        {"apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": copy.deepcopy(made_meta),
         "spec": binding},
    ]  # fmt: skip


def _compile_pattern(
    c: Compiled, policy: Obj, rule: Obj, plurals: Mapping[str, str], cli: bool, excepted: str = ""
) -> None:
    from kube_noob import kyverno_context as kctx
    from kube_noob import kyverno_jmespath as kjmes
    from kube_noob import kyverno_patterns as kpat

    validate = rule["validate"]
    which = "pattern" if validate.get("pattern") is not None else "anyPattern"
    body = validate[which]
    try:
        kctx.check(rule.get("context"))
    except kjmes.NotTaken as exc:
        raise Refused(f"a context with {exc}") from exc
    quirks: list[str] = []
    # A failure is an error to Kyverno where an anchor's key was in no object it walked. Of a rule that is enforced an
    # error refuses the request, unless the policy says failurePolicy: Ignore. The webhook asks the enforced rules of a
    # policy alone before it answers (`policycache.filterPolicies`), so an error of an audited rule refuses nothing.
    can_error = which == "pattern" and uses(body, "()", "^")
    errors_refuse = can_error and _failure_policy(policy.get("spec") or {}) != "Ignore"
    if can_error and any(isinstance(v, list) for v in _values(body)):
        c.notes.append("needs a Kubernetes whose CEL has comprehensions with an index (transformList): 1.33 or newer")

    def status(root: str) -> str:
        return kpat.status(which, body, root, _Names(), cli, quirks=quirks)[0]

    namespace = str((policy.get("metadata") or {}).get("namespace") or "") if policy.get("kind") == "Policy" else ""
    asked_of = _asked_of(rule, plurals)
    matched = match_expression(rule, replace(asked_of, root="object"), namespace)
    # Kyverno does not hold a pattern to an object that is being deleted.
    rules, notes = resource_rules(rule, ["CREATE", "UPDATE"], plurals)
    c.notes += notes
    ends = status("object")
    variables = [{"name": "status", "expression": f"(variables.excepted ? {SKIPPED} : {ends})" if excepted else ends}]
    if excepted:
        variables.insert(0, {"name": "excepted", "expression": excepted})
    c.notes += dict.fromkeys(quirks)
    passed = f"variables.status != {FAIL}"
    no_error = f"variables.status != {ERROR}"
    allow_existing = validate.get("allowExistingViolations", True) is not False
    if c.action == "Enforce" and allow_existing:
        # An update of an object that already failed the rule is let through, if the old object fails it as a new one.
        before = match_expression(rule, replace(asked_of, root="oldObject", operation="CREATE", nobody=True), namespace)
        if before != "false":
            variables.append({"name": "before", "expression": status("oldObject")})
            # ...unless the old object holds the words Kyverno tells a skip by, where the pattern looks: to Kyverno
            # such an object did not fail, and the update is refused.
            taint = " || ".join(
                skip_words(p, "oldObject", _Names()) for p in (body if which == "anyPattern" else [body])
            )
            variables.append({"name": "skipwords", "expression": taint})
            was_wrong = (
                f'request.operation == "UPDATE" && oldObject != null && variables.before == {FAIL} && '
                "!variables.skipwords"
            )
            # Where the rule matches by kind alone, the old object is matched whenever the new one is.
            was_wrong += "" if before in {"true", matched} else f" && ({before})"
            passed = f"{passed} || ({was_wrong})"
    if errors_refuse and c.action == "Enforce":
        passed = f"({passed}) && {no_error}"
    elif can_error and c.action == "Audit":
        passed = f"{passed} && {no_error}"  # an error is reported like a failure
    made: Obj = {
        "failurePolicy": "Fail",
        "matchConstraints": {"resourceRules": rules},
        "matchConditions": [{"name": MATCH, "expression": matched}],
        "variables": variables,
        "validations": [{"expression": passed, "message": _message(validate, c.rule)}],
    }
    if matched == "true":
        del made["matchConditions"]
    if matched == "false":
        raise Refused("a match that no request can meet")
    c.objects = _objects(c, policy, rule, made, ["Deny"] if c.action == "Enforce" else ["Audit"])


SKIPPED = 2  #: a rule whose preconditions are not met, among the ways a pattern does not apply


@dataclass
class _Excepting:
    """CEL for whether a PolicyException applies, and for the object as it was before an update. A ``podSecurity`` rule
    may have one that leaves some controls out (``some``) and not the whole rule."""

    whole: str = ""
    before: str = ""
    some: str = ""
    some_before: str = ""
    of: Obj = field(default_factory=dict)
    #: Why the object as it was is not asked about.
    untold: str = ""


def _compile_conditional(
    c: Compiled,
    policy: Obj,
    rule: Obj,
    plurals: Mapping[str, str],
    cli: bool,
    first: bool,
    said: str | None = None,
    values: Obj | None = None,
    config_maps: Mapping[tuple[str, str], Obj] | None = None,
    excepting: _Excepting | None = None,
) -> None:
    """A rule with preconditions, ``deny`` conditions or a ``foreach``: Kyverno's JMESPath and its operators, as CEL
    (G655, G659). And a ``podSecurity`` rule (G661), whose requests, preconditions and updates are read the same."""
    from kube_noob import kyverno_conditions as kcond
    from kube_noob import kyverno_context as kctx
    from kube_noob import kyverno_foreach as kfor
    from kube_noob import kyverno_image_parts as kimg
    from kube_noob import kyverno_jmespath as kjmes
    from kube_noob import kyverno_patterns as kpat
    from kube_noob import kyverno_podsecurity as kpss

    validate = rule["validate"]
    deny = validate.get("deny")
    excepting = excepting or _Excepting()
    c.conditional = True
    which = next(k for k in ("deny", "pattern", "anyPattern", "foreach", "podSecurity") if validate.get(k) is not None)
    if which == "deny" and not (isinstance(deny, dict) and not set(deny) - {"conditions"}):
        raise Refused("a deny that is no map of conditions")
    pre, body = rule.get("preconditions"), (deny or {}).get("conditions") if which == "deny" else validate[which]
    pattern_errors = which == "pattern" and uses(body, "()", "^")
    walked = kfor.patterns(body) if which == "foreach" else [body] if pattern_errors else []
    if any(isinstance(v, list) for p in walked for v in _values(p)):
        c.notes.append("needs a Kubernetes whose CEL has comprehensions with an index (transformList): 1.33 or newer")
    # How a whole number of the object is held: a float in the first rule of a policy that Kyverno runs, and after
    # that rule an integer or a float, by whether a rule before this one looked at the request.
    ints = "float" if cli or first else "either"
    may_error = [pattern_errors]
    operation = f"dyn({q(said)})" if said is not None else "dyn(request.operation)"
    space = (values or {}).get("request", {}).get("namespace")
    # Each condition is a variable of the policy: the API server limits the length of one expression, not their number.
    asked: list[tuple[str, str]] = []
    quirks: list[str] = []
    param: list[tuple[str, str]] = []
    kept: list[kjmes.World] = []
    # The first reading of the rule, and what must have been looked up in it where the rule failed: every condition of
    # `all` and the first of `any`, or all of a pattern.
    readings: list[Any] = []
    surely: list[Any] = [body] if which not in {"foreach", "podSecurity"} else []
    if which == "deny" and isinstance(body, dict):
        some = body.get("any")
        surely = [body.get("all"), some[:1] if isinstance(some, list) else None]
    namespace = str((policy.get("metadata") or {}).get("namespace") or "") if policy.get("kind") == "Policy" else ""

    def status(world: kjmes.World, delete: bool) -> str:
        names = _Names()
        ends, held, e2 = "", "", False
        doing = "a context"
        try:
            if which == "foreach" and rule.get("context") is not None and kctx.reads_element(rule["context"]):
                raise kjmes.Unwritten("an entry that reads the element of a foreach: put it in the foreach")
            before_it = readings if world.obj == "oldObject" else []
            loaded = kctx.load(
                rule.get("context"), world, names, delete, namespace, asked, values, config_maps, *before_it
            )
            if not readings:
                readings[:] = [loaded, kctx.loaded_by(surely, rule.get("context"))]
            world = loaded.world
            quirks.extend(loaded.notes)
            if loaded.param is not None:
                param[:] = [loaded.param]
            doing = "preconditions"
            met, e1 = kcond.written(pre, world, names, delete, asked, quirks)
            doing = "a foreach" if which == "foreach" else "deny conditions"
            if which == "deny":
                held, e2 = kcond.written(body, world, names, delete, asked, quirks)
            elif which == "foreach":
                ends, e2 = kfor.status(body, world, names, delete, cli, quirks, asked=asked)
            elif which == "podSecurity":
                # Kyverno holds no pod that is being deleted to the standards. An object it cannot read is an error.
                ends = str(PASS) if delete else kpss.status(body, rule, world.obj, asked, quirks)
                some = excepting.some_before if world.obj == "oldObject" else excepting.some
                if some and not delete:
                    less = kpss.status(kpss.eased(body, excepting.of), rule, world.obj, asked, quirks, "eased_")
                    p = names.new("p")
                    ends = f"[{ends}].map({p}, {p} == {FAIL} && ({some}) && {less} == {PASS} ? {SKIPPED} : {p})[0]"
        except kjmes.Unwritten as exc:
            raise Refused(f"{doing} with {exc}") from exc
        may_error[0] = may_error[0] or e1 or e2
        if which == "deny":
            d = names.new("d")
            ends = f"[{held}].map({d}, {d} == {kcond.ERROR} ? {ERROR} : {d})[0]"
        elif which in {"foreach", "podSecurity"}:
            pass
        else:
            # Kyverno does not hold a pattern to an object that is being deleted, but looks its variables up. And it
            # keeps what it found: the old object of an update is held to a pattern with the values of the new one.
            kept.append(world)
            try:
                ends, e2 = kpat.status(
                    which, body, world.obj, names, cli, world if delete else kept[0], delete, quirks,
                    PASS if delete else None,
                )  # fmt: skip
            except kjmes.Unwritten as exc:
                raise Refused(f"a pattern with {exc}") from exc
            may_error[0] = may_error[0] or e2
        if excepting.whole and world.obj != "oldObject":
            ends = f"(variables.excepted ? {SKIPPED} : {ends})"
        elif excepting.before and world.obj == "oldObject":
            ends = f"(({excepting.before}) ? {SKIPPED} : {ends})"
        if met == str(kcond.TRUE):
            return ends
        p = names.new("p")
        return f"[{met}].map({p}, {p} == {kcond.ERROR} ? {ERROR} : ({p} == {kcond.FALSE} ? {SKIPPED} : {ends}))[0]"

    now = status(kjmes.World(ints=ints, old_missing=cli, cli=cli, operation=operation, namespace=space), False)
    if (
        rule.get("context")
        or kcond.reads_object(pre)
        or (which == "deny" and kcond.reads_object(body))
        or which != "deny"
    ):
        gone = status(
            kjmes.World(
                obj_null=True, old_null=False, ints=ints, old_missing=cli, cli=cli, operation=operation, namespace=space
            ),
            True,
        )
    else:
        gone = now
    c.notes += dict.fromkeys(quirks)
    reads_error = may_error[0]
    can_error = reads_error or which == "podSecurity"
    errors_refuse = can_error and _failure_policy(policy.get("spec") or {}) != "Ignore"
    if reads_error and _failure_policy(policy.get("spec") or {}) == "Ignore":
        c.notes.append(
            "where a rule ends in an error, failurePolicy: Ignore lets the request through: so does this, but for the "
            "error of a JMESPath function given what it does not take, which refuses"
        )

    root = "(object != null ? object : oldObject)"
    asked_of = _asked_of(rule, plurals)
    matched = match_expression(rule, replace(asked_of, root=root), namespace)
    if matched == "false":
        raise Refused("a match that no request can meet")
    # A pattern is not held to an object that is deleted, but its preconditions are read, and can fail to be, or read a
    # value that cannot be told. Where neither can be, only Kyverno's command line has a word for it (skip), and no
    # request turns on it.
    deletes = which in {"deny", "foreach"} or reads_error or UNDECIDED in _read_by(gone, dict(asked)) or cli
    operations = ["CREATE", "UPDATE", "DELETE", "CONNECT"] if deletes else ["CREATE", "UPDATE"]
    rules, notes = resource_rules(rule, operations, plurals)
    c.notes += notes
    if not deletes:
        matched = match_expression(rule, replace(asked_of, root="object"), namespace)
    whole = now if gone == now or not deletes else f'(request.operation == "DELETE" ? {gone} : {now})'
    variables = [*({"name": n, "expression": e} for n, e in asked), {"name": "status", "expression": whole}]
    if excepting.whole:
        variables.insert(0, {"name": "excepted", "expression": excepting.whole})
    if any("variables.images" in v["expression"] for v in variables):
        if rule.get("imageExtractors"):
            raise Refused("images taken by imageExtractors of its own")
        variables.insert(0, {"name": kimg.NAME, "expression": kimg.table()})
        c.notes.append(f"an image without a registry is taken to be of {kimg.REGISTRY}, Kyverno's own default")
        c.notes.append("needs a Kubernetes whose CEL can make a map (transformMapEntry): 1.33 or newer")
    so_far = len(asked)
    passed = f"variables.status != {FAIL}"
    no_error = f"variables.status != {ERROR}"
    allow_existing = validate.get("allowExistingViolations", True) is not False
    if c.action == "Enforce" and allow_existing and pre is not None:
        # Before that second reading Kyverno 1.19 asks whether the rule matches the object as it was, and hands its
        # preconditions over in a form its own reader does not take (`matchResource`, `TransformConditions`). So the
        # answer is no whatever they say, and such an update is refused.
        c.notes.append(
            "an update of an object that already broke this rule is refused, as Kyverno 1.19 refuses it for any rule "
            "with preconditions"
        )
    elif c.action == "Enforce" and allow_existing:
        # Kyverno reads the rule again for the object as it was, as if it were made now and by nobody. If that fails
        # too, the update is let through.
        before = match_expression(rule, replace(asked_of, root="oldObject", operation="CREATE", nobody=True), namespace)
        try:
            then = operation if said is not None else 'dyn("CREATE")'
            world = kjmes.World(
                obj="oldObject", old=None, operation=then, ints="float" if cli else "int", cli=cli, namespace=space
            )
            if excepting.untold:
                raise Refused(excepting.untold)
            earlier = status(world, False)
        except Refused as exc:
            earlier = ""
            c.notes.append(
                "an update of an object that already broke this rule is refused, where Kyverno may let it through: "
                f"for the object as it was, the rule has {exc}"
            )
        c.notes += [n for n in dict.fromkeys(quirks) if n not in c.notes]
        if before != "false" and earlier:
            variables += [{"name": n, "expression": e} for n, e in asked[so_far:]]
            variables.append({"name": "before", "expression": earlier})
            was_wrong = f'request.operation == "UPDATE" && oldObject != null && variables.before == {FAIL}'
            was_wrong += "" if before == "true" else f" && ({before})"
            # Asked only of a rule that is known to fail now. Beside `||` the old failure would also carry a request
            # on which the rule ends in an error, since `error || true` is true.
            passed = f"(variables.status == {FAIL} ? ({was_wrong}) : true)"
    if errors_refuse and c.action == "Enforce":
        passed = f"({passed}) && {no_error}"
    elif can_error and c.action == "Audit":
        passed = f"{passed} && {no_error}"  # an error is reported like a failure
    says: Obj = {"message": _message(validate, c.rule)}
    if which == "podSecurity" and not validate.get("message"):
        says = {"message": kpss.message(body, c.rule)}
        says["messageExpression"] = kpss.message_expression(says["message"], [n for n, _ in asked[:so_far]])
    made: Obj = {
        "failurePolicy": "Fail",
        "matchConstraints": {"resourceRules": rules},
        "matchConditions": [{"name": MATCH, "expression": matched}],
        "variables": variables,
        "validations": [{"expression": passed, **says}],
    }
    if matched == "true":
        del made["matchConditions"]
    ref: Obj | None = None
    if param:
        made["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
        name, of = param[0]
        ref = {"name": name, **({"namespace": of} if of else {}), "parameterNotFoundAction": "Deny"}
        c.notes.append(
            f"reads the ConfigMap {of or '(the namespace of the request)'}/{name} as its parameter: while the API "
            "server finds none, it refuses every request for the kinds of this rule, before it asks what else the "
            "rule matches; give the ConfigMap's file with --config-map to have it written into the policy instead"
        )
    c.objects = _objects(c, policy, rule, made, ["Deny"] if c.action == "Enforce" else ["Audit"], ref)


def _read_by(text: str, variables: Mapping[str, str]) -> str:
    """The expression with every one it reads through a variable of the policy, and those they read."""
    seen: set[str] = set()
    left = [text]
    out = []
    while left:
        out.append(left.pop())
        for name in set(re.findall(r"\bvariables\.(\w+)", out[-1])) - seen:
            seen.add(name)
            left.append(variables.get(name, ""))
    return " ".join(out)


def _failure_policy(spec: Obj) -> str:
    """``GetFailurePolicy``: what the policy says of its webhook comes before what it says of itself."""
    webhook = spec.get("webhookConfiguration")
    said = (webhook.get("failurePolicy") if isinstance(webhook, dict) else None) or spec.get("failurePolicy")
    return "Ignore" if str(said or "Fail") == "Ignore" else "Fail"


def _values(pattern: Any) -> Iterable[Any]:
    yield pattern
    for v in pattern.values() if isinstance(pattern, dict) else pattern if isinstance(pattern, list) else []:
        yield from _values(v)


def _compile_cel(c: Compiled, policy: Obj, rule: Obj, plurals: Mapping[str, str], excepted: str = "") -> None:
    validate = rule["validate"]
    said = validate["cel"]
    if not isinstance(said, dict) or not said.get("expressions"):
        raise Refused("a validate.cel without expressions")
    namespace = str((policy.get("metadata") or {}).get("namespace") or "") if policy.get("kind") == "Policy" else ""
    # On a delete there is no object, and Kyverno holds the rule to the object that goes.
    root = "(object != null ? object : oldObject)"
    asked_of = _asked_of(rule, plurals)
    matched = match_expression(rule, replace(asked_of, root=root), namespace)
    if matched == "false":
        raise Refused("a match that no request can meet")
    rules, notes = resource_rules(rule, ["CREATE", "UPDATE", "DELETE", "CONNECT"], plurals)
    c.notes += notes
    conditions = [] if matched == "true" else [{"name": MATCH, "expression": matched}]
    for p in rule.get("celPreconditions") or []:
        conditions.append({"name": str(p.get("name")), "expression": str(p.get("expression"))})
    validations = []
    for e in said["expressions"]:
        one = {k: e[k] for k in ("expression", "message", "messageExpression", "reason") if e.get(k)}
        if not one.get("message") and validate.get("message"):
            one["message"] = str(validate["message"])
        if one.get("message"):  # Kubernetes takes no line break in a message
            one["message"] = " ".join(str(one["message"]).split())
        validations.append(one)
    for text in [v["expression"] for v in validations] + [
        str(v.get("expression")) for v in said.get("variables") or []
    ]:
        try:
            cel.parse(str(text))
        except cel.CelSyntaxError as exc:
            raise Refused(f"an expression that is not CEL: {exc}") from exc
        except cel.Unsupported:
            pass
    made: Obj = {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": rules}, "validations": validations}
    if conditions:
        made["matchConditions"] = conditions
    if said.get("variables"):
        made["variables"] = [{"name": str(v.get("name")), "expression": str(v.get("expression"))}
                             for v in said["variables"]]  # fmt: skip
    if excepted:
        if any(str(v.get("name")) == "excepted" for v in said.get("variables") or []):
            raise Refused("a variable of the name excepted, beside an exception")
        made["variables"] = [{"name": "excepted", "expression": excepted}, *made.get("variables", [])]
        for v in validations:
            v["expression"] = f"variables.excepted || ({v['expression']})"
    if said.get("auditAnnotations"):
        made["auditAnnotations"] = copy.deepcopy(said["auditAnnotations"])
    if said.get("paramKind"):
        made["paramKind"] = copy.deepcopy(said["paramKind"])
    actions = ["Deny"] if c.action == "Enforce" else ["Audit"]
    c.objects = _objects(c, policy, rule, made, actions, copy.deepcopy(said.get("paramRef")) or None)


def placed(policy: Obj, cli: bool = False) -> Obj:
    """The policy with the namespace it is of. A Policy whose file names none is of the one it is applied to, which
    the file does not say; Kyverno's command line takes ``default``."""
    meta = policy.get("metadata") or {}
    if policy.get("kind") != "Policy" or meta.get("namespace"):
        return policy
    if not cli:
        raise Refused(
            "a Policy without a namespace: it holds in the one namespace it is applied to, and the file does not say "
            "which. Give it metadata.namespace"
        )
    return {**policy, "metadata": {**meta, "namespace": "default"}}


def _with_images(c: Compiled) -> None:
    """Define the table of the images where an exception's condition reads it and the rule itself does not."""
    from kube_noob import kyverno_image_parts as kimg

    for o in c.objects:
        spec = o.get("spec") or {}
        defined = spec.get("variables") or []
        if o.get("kind") != "ValidatingAdmissionPolicy" or any(v["name"] == kimg.NAME for v in defined):
            continue
        said = [*defined, *spec.get("validations", []), *spec.get("auditAnnotations", [])]
        if any("variables.images" in str(text) for one in said for text in one.values()):
            spec["variables"] = [{"name": kimg.NAME, "expression": kimg.table()}, *defined]
            c.notes.append(f"an image without a registry is taken to be of {kimg.REGISTRY}, Kyverno's own default")


def compile_policy(
    policy: Obj,
    plurals: Mapping[str, str] | None = None,
    cli: bool = False,
    operation: str | None = None,
    values: Mapping[str, Obj] | None = None,
    config_maps: Mapping[tuple[str, str], Obj] | None = None,
    exceptions: Iterable[Obj] = (),
) -> list[Compiled]:
    """Each validate rule of a Kyverno ClusterPolicy or Policy, compiled or refused with the reason.

    ``cli`` compiles for what ``kyverno apply`` and ``kyverno test`` say, which hold the numbers of an object as floats;
    without it the policy is compiled for admission, where a whole number is an integer. ``operation`` is what a values
    file of ``kyverno test`` has ``{{ request.operation }}`` say, where that is not what the request is, and ``values``
    what it says of the context entries of each rule that ask a cluster or a registry. ``config_maps``, by namespace
    and name, are written into the policy where a rule reads one, which else is the policy's parameter. ``exceptions``
    are the PolicyExceptions that hold in the cluster."""
    from kube_noob import kyverno_exceptions as kexc

    exceptions = list(exceptions)
    name = str((policy.get("metadata") or {}).get("name") or "")
    out: list[Compiled] = []
    nowhere = ""
    try:
        policy = placed(policy, cli)
    except Refused as exc:
        nowhere = str(exc)
    written_rules = [r for r in (policy.get("spec") or {}).get("rules") or [] if isinstance(r, dict)]
    # The webhook asks the validate rules that are enforced apart from those that only audit.
    beside = {
        action: [r for r in written_rules if isinstance(r.get("validate"), dict) and _action(policy, r) == action]
        for action in ("Enforce", "Audit")
    }
    for rule, source in autogen_rules(policy, cli):
        validate = rule.get("validate")
        if not isinstance(validate, dict):
            continue
        how = next((k for k in ("cel", "pattern", "anyPattern", "deny", "foreach", "podSecurity", "manifests",
                                "assert") if validate.get(k) is not None), "nothing")  # fmt: skip
        c = Compiled(name, str(rule.get("name")), source, how, _action(policy, rule))
        c.kinds = [_kind_only(k) for k in _kinds(rule)]
        try:
            if nowhere:
                raise Refused(nowhere)
            _unsupported(policy, rule)
            if how == "cel" and rule.get("preconditions") is not None:
                # Without them the CEL alone would decide, where Kyverno skips the rule or ends it in an error.
                raise Refused("preconditions on a validate.cel rule, which are not compiled")
            if how == "cel" and rule.get("context"):
                raise NotTaken("a context on a validate.cel rule, which Kyverno does not take")
            # A rule Kyverno writes for a controller comes after the rules as written. It is the first to look at the
            # controller only where each of those looks at pods and nothing else.
            asked = beside[c.action]
            only_pods = all(_kind_only(str(k)) == "Pod" for r in asked for d in _descriptions(r.get("match"))
                            for k in d.get("kinds") or [])  # fmt: skip
            leads = source == str(asked[0].get("name")) and (only_pods or c.rule == source)
            mine = kexc.for_rule(exceptions, policy, c.rule)
            deletes = how in {"cel", "deny", "foreach"} or rule.get("preconditions") is not None or cli
            asks = bool(rule.get("context")) and any((e.get("spec") or {}).get("conditions") for e in mine)

            def applies(some: list[Obj], before: bool = False, rule: Obj = rule, deletes: bool = deletes,
                        leads: bool = leads) -> str:  # fmt: skip
                root = "oldObject" if before else "(object != null ? object : oldObject)" if deletes else "object"
                got = kexc.written(
                    some, rule, plurals or {}, rule.get("context"), cli=cli, deletes=deletes, config_maps=config_maps,
                    root=root, namespace=str((policy.get("metadata") or {}).get("namespace") or ""),
                    ints="float" if leads else "either", before=before,
                ) if some else "false"  # fmt: skip
                return "" if got == "false" else got

            whole, some = kexc.controls(mine) if how == "podSecurity" else (mine, [])
            excepting = _Excepting(applies(whole), some=applies(some), of=some[0] if some else {})
            excepted = excepting.whole
            if how == "podSecurity" and mine:
                # Such a rule asks after the exceptions again for the object as it was. Others do not.
                if asks:
                    excepting.untold = "an exception whose conditions read a context that was loaded for the new one"
                else:
                    excepting.before, excepting.some_before = applies(whole, True), applies(some, True)
            if how == "cel":
                _compile_cel(c, policy, rule, plurals or {}, excepted)
            elif (
                how in {"pattern", "anyPattern"}
                and rule.get("preconditions") is None
                and not _has_variables(validate[how])
                and not asks
            ):
                _compile_pattern(c, policy, rule, plurals or {}, cli, excepted)
            elif how in {"pattern", "anyPattern", "deny", "foreach", "podSecurity"}:
                _compile_conditional(
                    c, policy, rule, plurals or {}, cli, leads, operation, (values or {}).get(c.rule), config_maps,
                    excepting,
                )  # fmt: skip
            else:
                reasons = {"manifests": "a check of signed manifests, which needs a verifier"}
                if how == "nothing":
                    raise NotTaken("a validate rule with nothing Kyverno 1.19 checks")
                raise Refused(reasons[how])
            if mine and c.objects:
                names = ", ".join(kexc.called(e) for e in mine)
                c.notes.append(f"is not asked where a PolicyException applies: {names}")
                for o in c.objects:
                    o["metadata"]["annotations"]["kube-noob.com/exceptions"] = names
            _with_images(c)
            _readable(c)
        except Refused as exc:
            c.refused, c.objects, c.not_taken = str(exc), [], isinstance(exc, NotTaken)
        out.append(c)
    return out


#: The API server's limit on one expression, in characters (`ExpressionTooLong` in its CEL compiler).
MAX_EXPRESSION = 100_000


def storable(text: str) -> None:
    """Refuse an expression an API server would not take, for its length or for a constant it cannot work out, or
    that kube-noob's own reader could not decide."""
    if len(text) > MAX_EXPRESSION:
        raise Refused(f"an expression of {len(text)} characters, where an API server takes {MAX_EXPRESSION}")
    try:
        fault = cel.constant_fault(text)
    except cel.CelSyntaxError as exc:
        raise Refused(f"an expression kube-noob's own reader does not take: {exc}") from exc
    if fault:
        raise Refused(f"a constant that an API server works out when it stores the policy, and cannot: {fault}")


def _readable(c: Compiled) -> None:
    """Refuse what the API server would not store for its size, or what kube-noob's own reader could not decide."""
    total = 0
    for o in c.objects:
        spec = o["spec"]
        parts = [*(spec.get("matchConditions") or []), *(spec.get("variables") or []), *(spec.get("validations") or [])]
        for text in [str(p["expression"]) for p in parts]:
            total += len(text)
            # Of a rule already written in CEL the words are the policy's own: `policy admit` says what is wrong there.
            if c.how != "cel" or len(text) > MAX_EXPRESSION:
                storable(text)
    if total > 150_000:
        # Kubernetes 1.35 gave up on four made-up rules of 210,000 to 309,000 characters on a machine of two cores.
        c.notes.append(
            f"{total} characters of CEL: an API server may not have checked them in the 34 seconds it gives a request "
            "that writes, and then stores nothing; try it with `kubectl create --dry-run=server`, or split the rule"
        )
    elif total > 60_000:
        c.notes.append(f"{total} characters of CEL: an API server needs some seconds to check them when it is stored")


#: The rules whose policy has a variable for how Kyverno ends them.
_WITH_A_STATUS = {"pattern", "anyPattern", "deny", "foreach", "podSecurity"}


def status(c: Compiled, req: vap.Request, params: Iterable[Obj] | None = None) -> tuple[str, str]:
    """Kyverno's word for what the compiled rule makes of a request, and why: ``pass``, ``fail``, ``skip``,
    ``not matched``, or ``undetermined`` where the files do not say."""
    if not c.objects:
        return "undetermined", f"not compiled: {c.refused}"
    policy, bindings = c.objects[0], c.objects[1:2]
    params = list(params or [])
    ref = (bindings[0].get("spec") or {}).get("paramRef") or {}
    space = ref.get("namespace") or vap.meta(req.about).get("namespace") or "default"
    param = next(
        (o for o in params if o.get("kind") == "ConfigMap" and vap.meta(o).get("name") == ref.get("name")
         and (vap.meta(o).get("namespace") or "default") == space), None,
    )  # fmt: skip
    d = vap.decide(policy, bindings, req, params)
    if d.outcome == "undetermined":
        return "undetermined", "; ".join(d.unknown)
    if d.outcome == "not-matched":
        skipped = [n for n in d.unmet if n != MATCH]
        return ("skip", f"{skipped[0]} is not met") if skipped else ("not matched", "")
    if d.outcome != "allowed":
        if c.how in _WITH_A_STATUS:
            try:
                if vap.variables(policy, req, param).get("status") == ERROR:
                    return "error", "Kyverno has an error here: a variable or an anchor's key that is not in the object"
            except cel.CelError as exc:
                if "has an error here" in str(exc):
                    return "error", "Kyverno's JMESPath has an error here: a function given what it does not take"
            except cel.Unsupported:
                pass
        return "fail", "; ".join(v.message for v in d.violations)
    excepting = any(v.get("name") == "excepted" for v in policy["spec"].get("variables") or [])
    if c.how == "cel" and excepting and vap.variables(policy, req, param).get("excepted") is True:
        return "skip", "a PolicyException applies"
    if c.how in _WITH_A_STATUS:
        try:
            ended = vap.variables(policy, req, param).get("status")
        except (cel.CelError, cel.Unsupported) as exc:
            return "undetermined", str(exc)
        if ended == ERROR:
            return "error", "Kyverno has an error here: a variable or an anchor's key that is not in the object"
        if ended == FAIL:
            return "skip", "the object failed the rule before this update, and such an update is let through"
        unheld = c.how.endswith("attern") or c.how == "podSecurity"
        if ended == NOTHING or (ended == PASS and unheld and req.operation == "DELETE"):
            # Kyverno does not hold a pattern or the standards to an object that is being deleted, nor a foreach to no
            # element.
            return "not matched", ""
        if ended != PASS:
            return "skip", "the preconditions, or an anchor of the pattern, do not apply to this object"
    return "pass", ""


LEGACY = ("ClusterPolicy", "Policy")


def is_legacy(o: Any) -> bool:
    if not isinstance(o, dict) or o.get("kind") not in LEGACY:
        return False
    return str(o.get("apiVersion", "")).partition("/")[0] == "kyverno.io"


def other_rules(documents: Iterable[Any]) -> list[dict[str, Any]]:
    """The rules of the legacy policies that are neither validate nor mutate rules, each with why it is not compiled:
    a reader who takes the output for all of the policy has to be told."""
    out = []
    for d in documents:
        if not is_legacy(d):
            continue
        for rule in (d.get("spec") or {}).get("rules") or []:
            if not isinstance(rule, dict) or isinstance(rule.get("validate"), dict) or rule.get("mutate"):
                continue
            word = next((w for w in ("generate", "verifyImages") if rule.get(w)), "nothing")
            why = {
                "generate": "a generate rule makes other objects, which no admission policy does: "
                "`kube-noob policy materialize` writes what it makes",
                "verifyImages": "a verifyImages rule checks signatures at a registry, which no admission policy does: "
                "`kube-noob policy verify-images` checks them, and writes a policy that admits what was verified",
            }.get(word, "a rule with nothing Kyverno 1.19 does")
            out.append({"policy": str((d.get("metadata") or {}).get("name") or ""), "rule": str(rule.get("name")),
                        "written": word, "action": word, "notCompiled": why})  # fmt: skip
    return out


def with_action(policy: Obj, action: str | None) -> Obj:
    """The policy with every validate rule set to enforce or to audit, or as it is written."""
    if action not in {"enforce", "audit"}:
        return policy
    made = copy.deepcopy(policy)
    spec = made.setdefault("spec", {})
    spec["validationFailureAction"] = "Enforce" if action == "enforce" else "Audit"
    for rule in spec.get("rules") or []:
        if isinstance(rule, dict) and isinstance(rule.get("validate"), dict):
            rule["validate"].pop("failureAction", None)
    return made


#: What Kyverno's own installation leaves out by default (its ``resourceFilters``), which a policy does not say.
KYVERNO_SKIPS = ("kyverno", "kube-system", "kube-public", "kube-node-lease")


def skip_namespaces(objects: Iterable[Obj], names: Iterable[str]) -> None:
    """Bind each policy so that it is not asked about what is in these namespaces."""
    listed = sorted(set(names))
    for o in objects:
        if listed and o.get("kind") == "ValidatingAdmissionPolicyBinding":
            selector = o["spec"].setdefault("matchResources", {}).setdefault("namespaceSelector", {})
            selector.setdefault("matchExpressions", []).append(
                {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": listed}
            )


#: The kinds Kyverno's default installation is never asked about, in every namespace (its ``resourceFilters``), as
#: the resources an API server knows them by. Kyverno goes by the kind's name alone; these are Kubernetes' own.
KYVERNO_SKIPPED_KINDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("", ("events", "nodes", "nodes/*", "bindings", "pods/binding")),
    ("events.k8s.io", ("events",)),
    ("apiregistration.k8s.io", ("apiservices", "apiservices/*")),
    ("authentication.k8s.io", ("tokenreviews",)),
    ("authorization.k8s.io", ("subjectaccessreviews", "selfsubjectaccessreviews")),
    ("apps", ("replicasets", "replicasets/*")),
    ("reports.kyverno.io", ("ephemeralreports", "clusterephemeralreports")),
)


def skip_kinds(objects: Iterable[Obj], kinds: Iterable[tuple[str, tuple[str, ...]]] = KYVERNO_SKIPPED_KINDS) -> None:
    """Have each policy leave these resources out, whatever else it matches."""
    for o in objects:
        if o.get("kind") == "ValidatingAdmissionPolicy":
            left_out = o["spec"].setdefault("matchConstraints", {}).setdefault("excludeResourceRules", [])
            for group, resources in kinds:
                left_out.append(
                    {"apiGroups": [group], "apiVersions": ["*"], "operations": ["*"], "resources": list(resources)}
                )


def keepers(objects: Iterable[Obj]) -> list[Obj]:
    """A policy that refuses nothing, for each kind of Kubernetes' own that another policy has its parameter of.

    The API server watches the parameters of a kind for as long as some binding reads one. For a kind of its own, such
    as ConfigMap, it cannot begin to watch again once it has stopped (kubernetes/kubernetes#130887): make the last such
    policy again, and it is held for good to what the parameter was, or to there being none, until the API server
    starts anew. This one is never made again, so that the watch goes on whatever becomes of the others."""
    out: list[Obj] = []
    kinds = {
        (str(k.get("apiVersion")), str(k.get("kind"))) for o in objects
        if isinstance(k := (o.get("spec") or {}).get("paramKind"), dict)
    }  # fmt: skip
    for version, kind in sorted(kinds):
        if (version.rpartition("/")[0], kind) not in vap.BUILT_IN:
            continue  # one of a CustomResourceDefinition is watched in another way, and that can begin again
        name = f"kube-noob-keeps-{kind.lower()}-parameters"
        about = {
            "name": name, "labels": {"app.kubernetes.io/managed-by": "kube-noob"},
            "annotations": {"kube-noob.com/why": "keeps the API server watching parameters of this kind; do not delete "
                            "it while a policy has one (kubernetes/kubernetes#130887)"},
        }  # fmt: skip
        nothing = [{"apiGroups": ["kube-noob.com"], "apiVersions": ["v1"], "operations": ["CREATE"],
                    "resources": ["nothing"]}]  # fmt: skip
        ref = {"name": name, "namespace": "default", "parameterNotFoundAction": "Allow"}
        out += [
            {"apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicy", "metadata": about,
             "spec": {"failurePolicy": "Ignore", "paramKind": {"apiVersion": version, "kind": kind},
                      "matchConstraints": {"resourceRules": nothing}, "validations": [{"expression": "true"}]}},
            {"apiVersion": ADMISSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": copy.deepcopy(about),
             "spec": {"policyName": name, "validationActions": ["Audit"], "paramRef": ref}},
        ]  # fmt: skip
    return out


def report(
    documents: Iterable[Any], plurals: Mapping[str, str] | None = None, action: str | None = None, cli: bool = False,
    exclude_namespaces: Iterable[str] = (), kyverno_kinds: bool = False,
    config_maps: Mapping[tuple[str, str], Obj] | None = None, exceptions: Iterable[Obj] = (),
) -> dict[str, Any]:  # fmt: skip
    """Every legacy policy among the documents, compiled: the rules with what became of each, and the objects."""
    exceptions = list(exceptions)
    rules: list[dict[str, Any]] = []
    objects: list[Obj] = []
    names: set[tuple[str, str]] = set()
    other = 0
    for d in documents:
        if not is_legacy(d):
            other += 1
            continue
        for c in compile_policy(with_action(d, action), plurals, cli, config_maps=config_maps, exceptions=exceptions):
            row: dict[str, Any] = {"policy": c.policy, "rule": c.rule, "written": c.how, "action": c.action}
            if c.source != c.rule:
                row["for"] = c.source
            if c.objects:
                row["compiled"] = c.name
                row["objects"] = len(c.objects)
            else:
                row["notCompiled"] = c.refused
            if c.notes:
                row["notes"] = list(c.notes)
            rules.append(row)
            for o in c.objects:
                key = (str(o["kind"]), str(o["metadata"]["name"]))
                if key in names:
                    raise Refused(
                        f"two rules compile to {key[0]} {key[1]}: two policies of one name, or one given twice"
                    )
                names.add(key)
                objects.append(o)
    skip_namespaces(objects, exclude_namespaces)
    if kyverno_kinds:
        skip_kinds(objects)
    objects += keepers(objects)
    done = sum(1 for r in rules if "compiled" in r)
    why: dict[str, int] = {}
    for r in rules:
        if "notCompiled" in r:
            why[r["notCompiled"]] = why.get(r["notCompiled"], 0) + 1
    return {
        "summary": {
            "rules": len(rules), "compiled": done, "notCompiled": len(rules) - done, "objects": len(objects),
            "otherDocuments": other, "reasons": dict(sorted(why.items(), key=lambda kv: -kv[1])),
        },
        "rules": rules,
        "objects": objects,
    }  # fmt: skip


_OF_THE_REQUEST = {"request", "serviceAccountName", "serviceAccountNamespace", "images", "element"}


def test_operation(
    values: Obj | None, policy: str, rule: str, resource: str, entry: str = ""
) -> tuple[str, str | None, dict[str, Any], list[str]]:
    """What a Kyverno values file, or the entry of a test, makes of the request for one rule and one object: its
    operation, what ``{{ request.operation }}`` says where that is something else, the entries of a context it gives a
    value to, and what else of the request it sets.

    ``globalValues``, those of a resource and an entry's ``operation`` make the request. A rule's own values are
    variables alone: the request stays what it was."""
    whole: Obj = {}
    own: Obj = {}
    if isinstance(values, dict):
        whole.update(values.get("globalValues") or {})
        for p in values.get("policies") or []:
            if not isinstance(p, dict) or str(p.get("name")) != policy:
                continue
            for part, name, into in (("resources", resource, whole), ("rules", rule, own)):
                for one in p.get(part) or []:
                    if isinstance(one, dict) and str(one.get("name")) == name:
                        into.update(one.get("values") or {})
    if entry:
        whole["request.operation"] = entry
    asked = whole.get("request.operation", "CREATE")
    operation = str(asked) if asked in ("UPDATE", "DELETE") else "CREATE"
    says = str(own.get("request.operation", asked))
    others: list[str] = []
    given: Obj = {}
    for key, value in [*whole.items(), *own.items()]:
        if key == "request.operation":
            continue
        try:
            names = next(csv.reader([str(key)], delimiter="."))
        except (csv.Error, StopIteration):
            names = []
        known = names == ["request", "namespace"] and isinstance(value, str)
        if not names or (names[0] in _OF_THE_REQUEST and not known):
            others.append(str(key))
            continue
        at_ = given
        for name in names[:-1]:
            if not isinstance(at_.get(name), dict):
                at_[name] = {}
            at_ = at_[name]
        at_[names[-1]] = copy.deepcopy(value)
    return operation, None if says == operation else says, given, sorted(set(others))


def test_request(o: Obj, operation: str, namespace: Obj | None) -> vap.Request:
    """The request ``kyverno test`` makes of an object: deleted, it is the old one; updated, it is both."""
    if operation == "DELETE":
        return vap.Request(None, old=o, operation=operation, namespace=namespace)
    return vap.Request(o, old=o if operation == "UPDATE" else None, operation=operation, namespace=namespace)


def test_names(result: Obj) -> list[str]:
    """The objects a result of a test names."""
    return [str(n) for n in result.get("resources") or ([result["resource"]] if result.get("resource") else [])]


def test_objects(result: Obj, objects: list[Obj]) -> list[tuple[str, list[Obj]]]:
    """Each object a result of a test is about, by its name, and those of the files that fit it. A result that names
    none is about every object, whatever kind it says."""
    out = []
    for name in test_names(result):
        space, _, short = name.rpartition("/")
        out.append((name, [
            o for o in objects
            if str(o["metadata"].get("name")) == short
            and (not result.get("kind") or o.get("kind") == result.get("kind"))
            and (not space or str(o["metadata"].get("namespace") or "") == space)
            and (not result.get("namespace")
                 or str(o["metadata"].get("namespace") or "default") == result["namespace"])
        ]))  # fmt: skip
    return out if test_names(result) else [(str(o["metadata"].get("name")), [o]) for o in objects]


def run_test(
    spec: Obj, policies: Iterable[Any], resources: Iterable[Any], values: Obj | None = None,
    exceptions: Iterable[Obj] = (), first: Callable[[Obj, str], tuple[Obj | None, str]] | None = None,
) -> list[dict[str, Any]]:  # fmt: skip
    """One ``kyverno-test.yaml``: each result it expects, against what the compiled rules say.

    The rules are compiled for what ``kyverno test`` says, which is not in every case what the webhook says (it holds
    the numbers of an object as floats). A row is ``ok``, ``differs``, or ``not determined`` with the reason: a rule
    that is not compiled, an object the file does not have, or something only a cluster knows. ``first`` says what the
    mutate rules of the test, which Kyverno asks before, make of an object under the operation a result names."""
    exceptions = list(exceptions)
    written: dict[str, Obj] = {}
    for p in policies:
        if is_legacy(p):
            meta = p.get("metadata") or {}
            written[str(meta.get("name"))] = p
            if meta.get("namespace"):
                written[f"{meta['namespace']}/{meta.get('name')}"] = p
    held: dict[tuple[str, str | None, str], list[Compiled]] = {}

    def compiled(policy: str, says: str | None = None, rule: str = "", given: Obj | None = None) -> list[Compiled]:
        key = (policy, says, json.dumps([rule, given], default=str) if given else "")
        if key not in held:
            told = {rule: given} if given else None
            held[key] = (
                compile_policy(written[policy], cli=True, operation=says, values=told, exceptions=exceptions)
                if policy in written else []
            )  # fmt: skip
        return held[key]

    objects = [o for o in resources if isinstance(o, dict) and o.get("kind") and isinstance(o.get("metadata"), dict)]
    labels = {str(n.get("name")): dict(n.get("labels") or {}) for n in (values or {}).get("namespaceSelector") or []}
    rows: list[dict[str, Any]] = []
    for r in spec.get("results") or []:
        if not isinstance(r, dict):
            continue
        wanted = str(r.get("result"))
        for name, found in test_objects(r, objects):
            row: dict[str, Any] = {"policy": str(r.get("policy")), "rule": str(r.get("rule")), "kind": r.get("kind"),
                                   "resource": name, "expected": wanted}  # fmt: skip
            rows.append(row)
            rules = [c for c in compiled(row["policy"]) if row["rule"] in {c.source, c.rule}]
            if not rules:
                row.update(outcome="not determined", why="no such legacy policy or validate rule among the files")
                continue
            short = name.rpartition("/")[2]
            if len(found) != 1:
                row.update(outcome="not determined", why=f"{len(found)} objects of that kind and name among the files")
                continue
            o = found[0]
            ns = str(o["metadata"].get("namespace") or ("default" if vap.resource_of(o)[3] else ""))
            if ns and not o["metadata"].get("namespace"):
                o = {**o, "metadata": {**o["metadata"], "namespace": ns}}
            about = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels.get(ns, {})}}
            row["kind"] = o.get("kind")
            if first is not None:
                left, why = first(o, str(r.get("operation") or ""))
                if left is None:
                    row.update(outcome="not determined", why=why)
                    continue
                o = left
            said = []
            for c in rules:
                about_rule = (row["policy"].rpartition("/")[2], c.rule, short, str(r.get("operation") or ""))
                operation, says, given, others = test_operation(values, *about_rule)
                asked = c
                if (says is not None and c.conditional) or (given and c.how != "cel"):
                    asked = next(x for x in compiled(row["policy"], says, c.rule, given) if x.rule == c.rule)
                if others and asked.conditional and asked.objects:
                    said.append(("undetermined", f"the values file sets {others[0]}, which is not followed"))
                    continue
                said.append(status(asked, test_request(o, operation, about if ns else None), objects))
            looked = [(word, why) for word, why in said if word != "not matched"]
            if not looked and not test_names(r):
                rows.pop()  # nothing was said about an object the rule is not for
                continue
            told = [w for w, _ in looked if w in {"pass", "fail", "skip", "error"}]
            if len(told) == 0 and [c for c in rules if not c.objects]:
                row.update(outcome="not determined", why=next(c.refused for c in rules if not c.objects))
                row["got"] = "not compiled"
                continue
            decided = [(w, why) for w, why in looked if w != "undetermined" or len(looked) == 1]
            got, why = decided[0] if decided else (
                "skip", "no rule looks at this object, which kyverno test passes whatever is expected"
            )  # fmt: skip
            notes = (written[row["policy"]].get("metadata") or {}).get("annotations") or {}
            if got == "fail" and notes.get("policies.kyverno.io/scored") == "false":
                got = "warn"  # what a policy that is not scored finds is reported as a warning
            row["got"] = got
            if got == "undetermined":
                row.update(outcome="not determined", why=why)
            elif got == wanted or (wanted == "skip" and not looked):
                row["outcome"] = "ok"
            else:
                row.update(outcome="differs", why=why)
    return rows


def dumps(objects: Iterable[Obj]) -> str:
    return json.dumps(list(objects), indent=2, ensure_ascii=False)


__all__ = ["Compiled", "Refused", "any_pattern_status", "autogen_rules", "compile_policy", "is_legacy", "leaf",
           "match_expression", "pattern_status", "report", "run_test", "status", "with_action"]  # fmt: skip
