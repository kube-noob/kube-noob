"""Kyverno's variables, worked out here as Kyverno 1.19 works them out (G658).

A Kyverno rule holds ``{{ }}`` in its texts: JMESPath over what the rule is shown (``request.object``, ``element``,
a context entry). An admission policy has to carry such an expression to the API server, so `kyverno_jmespath`
writes it as CEL. Where the values are known already -- a manifest in a file, an object read from a cluster -- the
expression can simply be worked out, and this module does that: it walks the tree `kyverno_jmespath.parse` builds,
with the semantics of ``github.com/kyverno/go-jmespath`` at 95e59c16 (``interpreter.go``, ``functions.go``) and of
Kyverno's own functions (``pkg/engine/jmespath``), and it puts the results into a document the way
``pkg/engine/variables/vars.go`` does.

Two things are not the JMESPath of the specification, and both are kept. A field that is not in a map is an error
(``NotFoundError``), which most of the tree takes for null and a path of fields hands up; at the top it is an error
of the rule. And Go's types show through: ``compare`` answers a Go ``int`` that equals no number, ``items`` a list
that is no ``[]interface{}``, a map is walked in an order that changes from run to run.

The interface is two functions and two errors::

    evaluate(tree, context, now=None)   one parsed expression over one context
    substitute(value, context, operation="", now=None)   every {{ }} in a JSON document
    holds(conditions, context, operation="", now=None)   a block of preconditions, with Kyverno's operators
    KyvernoError   Kyverno 1.19 has an error here, and the rule ends in one
    NotFollowed    Kyverno has an answer and this module does not follow it there

`read` gives a value the numbers Kyverno holds (every number a float64), `plain` gives whole numbers back.
What is answered is what Kyverno answers; what cannot be answered exactly is `NotFollowed`, never a guess.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import operator
import re
import struct
from collections.abc import Callable, Mapping
from decimal import Decimal
from typing import Any, TypeVar

from kube_noob import cel, re2, sanitize
from kube_noob.kyverno_jmespath import JmesSyntaxError, Node, parse

__all__ = [
    "Int64",
    "KyvernoError",
    "Moment",
    "NotFollowed",
    "Partial",
    "PartialList",
    "at_both_ends",
    "elements",
    "evaluate",
    "holds",
    "plain",
    "read",
    "search",
    "substitute",
    "with_element",
]

#: ``maxTotalSubstitutions`` and ``maxSubstitutedOutputBytes`` of vars.go: over one document, not one text.
MAX_SUBSTITUTIONS = 5_000
MAX_OUTPUT_BYTES = 10 << 20
#: Elements one expression may make before it is not followed: a projection of projections grows fast.
MAX_WORK = 2_000_000

_INT_MIN, _INT_MAX = -(1 << 63), (1 << 63) - 1
RFC3339 = "2006-01-02T15:04:05Z07:00"


class KyvernoError(Exception):
    """Kyverno 1.19 has an error here: the variable is not resolved, and the rule ends in an error."""


class NotFollowed(Exception):
    """Kyverno has an answer here (or panics, or answers differently from run to run) and it is not followed."""


class _NotFound(KyvernoError):
    """go-jmespath's ``NotFoundError``: a field that is not in the map it is asked of."""


class _GoInt(int):
    """A Go ``int``, which ``compare`` answers: no ``float64``, so it equals no number and is no number."""


class Int64(int):
    """A whole number as Kubernetes decodes an object (``int64``): to Kyverno's JMESPath it is no number at all.

    The object of a request that Kyverno holds for a background rule was decoded by Kubernetes, so ``replicas: 3``
    is an ``int64`` there: it is written as ``3``, and it is neither greater than ``2`` nor equal to ``3``."""


class Partial(dict):  # type: ignore[type-arg]
    """A map of which Kyverno holds more than is known here: ``request`` without who asked, an object from a file
    without what the API server adds. A field it has is read; a field named in ``hidden`` is `NotFollowed` with the
    reason given there, any other is simply not there; and the map as a whole is no value that can be used."""

    def __init__(self, known: Mapping[str, Any], hidden: Mapping[str, str], what: str = "a map") -> None:
        super().__init__(known)
        self.hidden = dict(hidden)
        self.what = what


class PartialList(list):  # type: ignore[type-arg]
    """A list with a `Partial` somewhere inside it. An element of it is read, a projection goes through it; the
    list as a whole is no value that can be used, since Kyverno holds more of it than is known here."""


def _partial(value: Any) -> bool:
    return type(value) is Partial or type(value) is PartialList


def _whole_use(value: Any) -> NotFollowed:
    what = value.what if type(value) is Partial else "a list"
    return NotFollowed(f"{what} used as a whole, of which Kyverno holds more than is known here")


class _Maps(list):  # type: ignore[type-arg]
    """A ``[]map[string]interface{}``, which ``items`` answers: a list to the walk, and no array to most functions."""


class _Unordered(list):  # type: ignore[type-arg]
    """More than one value read out of a Go map: Kyverno's order changes from run to run."""


class _ExpRef:
    __slots__ = ("node",)

    def __init__(self, node: Node) -> None:
        self.node = node


def read(value: Any, whole: bool = False) -> Any:
    """The value as Kyverno holds it after reading JSON: every number a float64, a map's keys texts.

    With ``whole``, as Kubernetes decodes an object: a number written without a point or an exponent that fits 64
    bits is an `Int64`, and only the rest are floats."""
    if isinstance(value, bool) or value is None or type(value) is Int64:
        return value
    if isinstance(value, str):
        if not value.isascii():
            try:
                value.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise NotFollowed("a text with half of a surrogate pair, which Go reads as another character") from exc
        return value
    if isinstance(value, int):
        if whole and _INT_MIN <= value <= _INT_MAX:
            return Int64(value)
        try:
            return float(value)
        except OverflowError as exc:
            raise NotFollowed("a whole number too large for a float64") from exc
    if isinstance(value, float):
        return value
    if isinstance(value, Partial):
        return Partial({_key(k): read(v, whole) for k, v in value.items()}, value.hidden, value.what)
    if isinstance(value, Mapping):
        return {_key(k): read(v, whole) for k, v in value.items()}
    if type(value) is PartialList:
        return PartialList(read(v, whole) for v in value)
    if isinstance(value, list | tuple):
        return [read(v, whole) for v in value]
    raise NotFollowed(f"a {type(value).__name__}, which JSON does not hold")


def _key(key: Any) -> str:
    if not isinstance(key, str):
        raise NotFollowed("a map whose key is no text")
    return str(read(key))


def plain(value: Any) -> Any:
    """The value as it is written out again: a float that is a whole number is written as one, as Go's JSON does."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise KyvernoError("a number that JSON cannot hold (NaN or infinity)")
        return int(value) if value == math.floor(value) and abs(value) < 1e21 else value
    if _partial(value):
        raise _whole_use(value)
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, _Unordered) and len(value) > 1:
        raise NotFollowed("values read out of a map, whose order in Kyverno changes from run to run")
    if isinstance(value, list):
        return [plain(v) for v in value]
    raise NotFollowed("an expression reference (&) used as a value")


# -- Go's values -------------------------------------------------------------------------------------------------------


def _is_number(v: Any) -> bool:
    return type(v) is float or type(v) is int


def _is_list(v: Any) -> bool:
    """A ``[]interface{}``."""
    return type(v) is list or type(v) is _Unordered


def _is_false(v: Any) -> bool:
    return v is None or v is False or (isinstance(v, str | list | dict) and len(v) == 0)


def _no_order(*values: Any) -> None:
    for v in values:
        if type(v) is _Unordered and len(v) > 1:
            raise NotFollowed("values read out of a map, whose order in Kyverno changes from run to run")


def _deep_equal(a: Any, b: Any) -> bool:
    """``reflect.DeepEqual`` of two values of the kinds held here."""
    if isinstance(a, _ExpRef) or isinstance(b, _ExpRef):
        raise NotFollowed("an expression reference (&) compared")
    if _is_number(a):
        return _is_number(b) and float(a) == float(b)
    if a is None or isinstance(a, bool | str):
        return type(a) is type(b) and bool(a == b)
    if type(a) is _GoInt or type(a) is Int64:
        return type(b) is type(a) and int(a) == int(b)
    if isinstance(a, dict):
        return isinstance(b, dict) and a.keys() == b.keys() and all(_deep_equal(v, b[k]) for k, v in a.items())
    if isinstance(a, list):
        if not isinstance(b, list) or (type(a) is _Maps) != (type(b) is _Maps):
            return False
        _no_order(a, b)
        return len(a) == len(b) and all(_deep_equal(x, y) for x, y in zip(a, b, strict=True))
    return False


def _same(item: Any, wanted: Any) -> bool:
    """Go's ``==`` of two interface values, which panics on two lists or two maps."""
    if isinstance(item, list | dict) and isinstance(wanted, list | dict):
        if isinstance(item, dict) == isinstance(wanted, dict) and (type(item) is _Maps) == (type(wanted) is _Maps):
            raise NotFollowed("contains() asked for a list or a map in a list that holds one: Kyverno panics")
        return False
    if isinstance(item, list | dict) or isinstance(wanted, list | dict):
        return False
    return _deep_equal(item, wanted)


def _float_text(v: float, json_exponent: bool) -> str:
    """A float64 as Go's JSON writes it: ``encoding/json`` (which cuts ``e-07`` to ``e-7``) or jsoniter (not)."""
    if math.isnan(v) or math.isinf(v):
        raise KyvernoError("a number that JSON cannot hold (NaN or infinity)")
    if v == 0:
        return "-0" if math.copysign(1.0, v) < 0 else "0"
    _, digits, exponent = Decimal(repr(abs(v))).as_tuple()  # repr: the fewest digits that read back the same
    figures = "".join(str(d) for d in digits).rstrip("0") or "0"
    point = len(digits) + int(exponent)
    sign = "-" if v < 0 else ""
    if 1e-6 <= abs(v) < 1e21:
        if point <= 0:
            return f"{sign}0.{'0' * -point}{figures}"
        if point >= len(figures):
            return f"{sign}{figures}{'0' * (point - len(figures))}"
        return f"{sign}{figures[:point]}.{figures[point:]}"
    mantissa = figures[0] + ("." + figures[1:] if len(figures) > 1 else "")
    power = point - 1
    if json_exponent and -10 < power < 0:
        return f"{sign}{mantissa}e-{-power}"
    return f"{sign}{mantissa}e{'-' if power < 0 else '+'}{abs(power):02d}"


_STD_ESCAPES = {'"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f",
                "<": "\\u003c", ">": "\\u003e", "&": "\\u0026", "\u2028": "\\u2028", "\u2029": "\\u2029"}  # fmt: skip
_ITER_ESCAPES = {**_STD_ESCAPES, "\b": "\\b", "\f": "\\f"}


def _text_json(text: str, escapes: Mapping[str, str]) -> str:
    out = ['"']
    for c in text:
        if c in escapes:
            out.append(escapes[c])
        elif c < " ":
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def _go_json(v: Any, std: bool) -> str:
    """``json.Marshal`` of the value: keys in order, ``<``, ``>`` and ``&`` escaped, nothing between the parts."""
    if v is None:
        return "null"
    if v is True or v is False:
        return "true" if v else "false"
    if isinstance(v, str):
        return _text_json(v, _STD_ESCAPES if std else _ITER_ESCAPES)
    if type(v) is _GoInt or type(v) is Int64:
        return str(int(v))
    if _is_number(v):
        return _float_text(float(v), std)
    if isinstance(v, dict):
        escapes = _STD_ESCAPES if std else _ITER_ESCAPES
        return "{" + ",".join(f"{_text_json(k, escapes)}:{_go_json(v[k], std)}" for k in _byte_order(v)) + "}"
    if isinstance(v, list):
        _no_order(v)
        return "[" + ",".join(_go_json(x, std) for x in v) + "]"
    if isinstance(v, _ExpRef):
        return "{}"
    raise NotFollowed(f"a {type(v).__name__} written as JSON")


def _byte_order(keys: Any) -> list[str]:
    """Go sorts texts by their bytes; for UTF-8 that is the order of the code points, which is Python's too."""
    return sorted(keys)


def _float32_text(v: float) -> str:
    """``strconv.FormatFloat(v, 'f', -1, 32)``: the number as a float32, with the fewest digits that say it."""
    if math.isnan(v):
        return "NaN"
    try:
        narrow = struct.unpack("f", struct.pack("f", v))[0]
    except OverflowError:
        narrow = math.copysign(math.inf, v)
    if math.isinf(narrow):
        return "+Inf" if narrow > 0 else "-Inf"
    if narrow == 0:
        return "-0" if math.copysign(1.0, narrow) < 0 else "0"
    for digits in range(1, 10):
        candidate = f"{narrow:.{digits - 1}e}"
        try:
            if struct.unpack("f", struct.pack("f", float(candidate)))[0] == narrow:
                break
        except OverflowError:
            continue
    mantissa, _, exponent = candidate.partition("e")
    sign = "-" if mantissa.startswith("-") else ""
    whole, _, part = mantissa.lstrip("-").partition(".")
    figures, shift = whole + part, int(exponent)
    if shift < 0:
        return sign + "0." + "0" * (-shift - 1) + figures.rstrip("0")
    head = figures[: 1 + shift].ljust(1 + shift, "0")
    tail = figures[1 + shift :].rstrip("0")
    return sign + head + ("." + tail if tail else "")


def _iface_text(v: Any) -> str | None:
    """``ifaceToString``: a text, a number (as a float32), a bool or a Go int as a text; None for the rest."""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if type(v) is _GoInt:
        return str(int(v))
    if _is_number(v):
        return _float32_text(float(v))
    return None


def _go_int(v: float, what: str) -> int:
    """``int(v)`` for a float64 Go can convert; past that Go's answer depends on the machine."""
    if math.isnan(v) or math.isinf(v) or not -9.2e18 < v < 9.2e18:
        raise NotFollowed(f"{what} given a number no 64-bit integer holds")
    return int(v)


def _int_number(v: float) -> int | None:
    """``intNumber``: the whole number, or None where Kyverno says it is none."""
    if math.isnan(v) or math.isinf(v) or math.trunc(v) != v or not -9.2e18 < v < 9.2e18:
        return None
    return int(v)


# -- durations and times, as Go's time package -------------------------------------------------------------------------


def _duration(text: str) -> int | None:
    try:
        return cel._duration(text).ns
    except cel.CelError:
        return None


def _wrap(ns: int) -> int:
    """Go's int64 arithmetic wraps without a word."""
    return (ns - _INT_MIN) % (1 << 64) + _INT_MIN


def _fraction(value: int, width: int) -> str:
    text = str(value).rjust(width, "0").rstrip("0")
    return "." + text if text else ""


def _duration_text(ns: int) -> str:
    """``time.Duration.String``."""
    if ns == 0:
        return "0s"
    sign, u = ("-" if ns < 0 else ""), abs(ns)
    if u < 1_000_000_000:
        if u < 1_000:
            return f"{sign}{u}ns"
        if u < 1_000_000:
            return f"{sign}{u // 1_000}{_fraction(u % 1_000, 3)}µs"
        return f"{sign}{u // 1_000_000}{_fraction(u % 1_000_000, 6)}ms"
    seconds, part = divmod(u, 1_000_000_000)
    minutes, seconds = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    tail = f"{seconds}{_fraction(part, 9)}s"
    if hours:
        return f"{sign}{hours}h{minutes}m{tail}"
    return f"{sign}{minutes}m{tail}" if minutes else f"{sign}{tail}"


def _seconds(ns: int) -> float:
    """``Duration.Seconds``."""
    whole = abs(ns) // 1_000_000_000
    part = abs(ns) % 1_000_000_000
    value = float(whole) + float(part) / 1e9
    return -value if ns < 0 else value


def _from_seconds(seconds: float) -> int:
    return _go_int(seconds * 1e9, "a duration multiplied or divided")


def _days_from_civil(y: int, m: int, d: int) -> int:
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _civil_from_days(z: int) -> tuple[int, int, int]:
    z += 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + (3 if mp < 10 else -9)
    return y + (m <= 2), m, d


_TIME = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?(?:(Z)|([+-])(\d{2}):(\d{2}))\Z", re.ASCII
)
_TIME_LIKE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", re.ASCII)
_MONTH_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)

#: A moment: seconds since 1970 in UTC, nanoseconds, and the offset of its zone in seconds.
_Time = tuple[int, int, int]
_T = TypeVar("_T")


def _time(text: str) -> _Time:
    """``time.Parse(time.RFC3339, text)``."""
    m = _TIME.match(text)
    if m is None:
        if _TIME_LIKE.match(text):
            raise NotFollowed("a time that is nearly RFC 3339, which Go may still read")
        raise KyvernoError(f"a time that is no RFC 3339: {text[:40]!r}")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    if not 1 <= month <= 12 or not 1 <= day <= _MONTH_DAYS[month - 1] + (month == 2 and leap):
        raise KyvernoError("a time whose month or day is out of range")
    if hour > 23 or minute > 59 or second > 59:
        raise KyvernoError("a time whose hour, minute or second is out of range")
    nanos = int((m.group(7) or "0")[:9].ljust(9, "0"))
    offset = 0
    if m.group(8) is None:
        hours, minutes = int(m.group(10)), int(m.group(11))
        if hours > 24 or minutes > 60:
            raise KyvernoError("a time whose zone offset is out of range")
        if hours == 24 or minutes == 60:
            raise NotFollowed("a time whose zone offset is at the edge of what Go takes")
        offset = (hours * 3600 + minutes * 60) * (-1 if m.group(9) == "-" else 1)
    seconds = _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second - offset
    return seconds, nanos, offset


class Moment(str):
    """A time of the run that ``time_since()`` may measure up to: one end of the second that was named. Kyverno's own
    clock runs to the nanosecond, so an answer holds when it is the same at both ends (`at_both_ends`)."""

    asked = False

    @classmethod
    def of(cls, now: str, last: bool = False) -> Moment:
        seconds = _time_text((_time(now)[0], 0, 0), utc=True)
        return cls(f"{seconds[:-1]}.999999999Z" if last else seconds)


def at_both_ends(now: str | None, answer: Callable[[str | None], _T], same: Callable[[_T], Any] = lambda a: a) -> _T:
    """``answer(now)``, asked at the beginning and at the end of the second where it hangs on ``time_since()`` up to
    now. `NotFollowed` where the two differ in what ``same`` takes of them."""
    if now is None:
        return answer(None)
    first = Moment.of(now)
    got = answer(first)
    if first.asked and same(answer(Moment.of(now, True))) != same(got):
        raise NotFollowed("a time since a moment that is another before the second of the run is over")
    return got


def _time_text(t: _Time, utc: bool = False) -> str:
    """``Format(time.RFC3339)``: no fraction of a second, ``Z`` for no offset."""
    seconds, _, offset = t
    offset = 0 if utc else offset
    days, rest = divmod(seconds + offset, 86400)
    year, month, day = _civil_from_days(days)
    if not 0 <= year <= 9999:
        raise NotFollowed("a time outside the years 0 to 9999")
    zone = "Z"
    if offset:
        zone = f"{'-' if offset < 0 else '+'}{abs(offset) // 3600:02d}:{abs(offset) % 3600 // 60:02d}"
        if abs(offset) % 60:
            raise NotFollowed("a time whose zone offset has seconds")
    return f"{year:04d}-{month:02d}-{day:02d}T{rest // 3600:02d}:{rest % 3600 // 60:02d}:{rest % 60:02d}{zone}"


def _instant(t: _Time) -> int:
    return t[0] * 1_000_000_000 + t[1]


def _sub(later: _Time, earlier: _Time) -> int:
    """``Time.Sub``, which stops at the longest duration there is."""
    return max(_INT_MIN, min(_INT_MAX, _instant(later) - _instant(earlier)))


def _shifted(t: _Time, ns: int) -> _Time:
    seconds, nanos = divmod(_instant(t) + ns, 1_000_000_000)
    return seconds, nanos, t[2]


# -- the functions -----------------------------------------------------------------------------------------------------

_NUM, _STR, _ARR, _OBJ, _ANUM, _ASTR, _REF, _ANY = "number", "string", "array", "object", "numbers", "texts", "&", "*"


def _fits(arg: Any, kinds: tuple[str, ...]) -> bool:
    for kind in kinds:
        if kind == _ANY:
            return True
        if kind == _NUM and _is_number(arg):
            return True
        if kind == _STR and isinstance(arg, str):
            return True
        if kind == _ARR and isinstance(arg, list):
            return True
        if kind == _OBJ and isinstance(arg, dict):
            return True
        if kind == _ANUM and _is_list(arg) and all(_is_number(x) for x in arg):
            return True
        if kind == _ASTR and _is_list(arg) and all(isinstance(x, str) for x in arg):
            return True
        if kind == _REF and isinstance(arg, _ExpRef):
            return True
    return False


def _text(args: list[Any], i: int) -> str:
    """``validateArg(..., reflect.String)``."""
    if i >= len(args) or not isinstance(args[i], str):
        raise KyvernoError(f"argument {i + 1} of a function is no text")
    return str(args[i])


def _pure(text: str, what: str) -> str:
    if not text.isascii():
        raise NotFollowed(f"{what} of a text past ASCII, where Go's tables of letters are its own")
    return text


def _path_clean(path: str) -> str:
    """``filepath.Join`` of one element: empty stays empty, the rest is ``path.Clean``."""
    if path == "":
        return ""
    rooted = path.startswith("/")
    out: list[str] = []
    for part in path.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if out and out[-1] != "..":
                out.pop()
            elif not rooted:
                out.append("..")
        else:
            out.append(part)
    joined = "/".join(out)
    return "/" + joined if rooted else joined or "."


def _round(v: float) -> float:
    """``math.Round``: halves away from zero."""
    if math.isnan(v) or math.isinf(v) or abs(v) >= 4503599627370496.0:
        return v
    whole = float(math.trunc(v))
    if abs(v - whole) >= 0.5:
        whole += math.copysign(1.0, v)
    return math.copysign(whole, v)


def _spans(pattern: str, text: str) -> list[tuple[int, int]]:
    """Where Go's ``ReplaceAll`` finds the pattern: each match after the one before, no empty one right behind."""
    prog = re2._ready(pattern, text)
    meter = re2.Meter()
    out: list[tuple[int, int]] = []
    pos, last_end = 0, -1
    while pos <= len(text):
        span = re2._first(prog, text, pos, False, meter)
        if span is None:
            break
        if span[1] > span[0] or span[0] != last_end:
            out.append(span)
        last_end = span[1]
        pos = span[1] + 1 if span[1] == span[0] else span[1]
    return out


class _Arithmetic:
    """``parseArithemticOperands``: a number, a quantity or a duration on each side."""

    def __init__(self, args: list[Any]) -> None:
        self.sides = [self.operand(args, 0), self.operand(args, 1)]

    @staticmethod
    def operand(args: list[Any], i: int) -> tuple[str, Any]:
        arg = args[i]
        if _is_number(arg):
            return "scalar", float(arg)
        if isinstance(arg, str):
            try:
                cel.Quantity(arg)
            except cel.CelError:
                ns = _duration(arg)
                if ns is not None:
                    return "duration", ns
            except cel.Unsupported:
                return "quantity", None
            else:
                return "quantity", None
        raise KyvernoError("an operand of arithmetic that is no number, quantity or duration")

    @staticmethod
    def quantities() -> NotFollowed:
        return NotFollowed("arithmetic on a quantity (a text Kubernetes reads as one, such as 1m or 5)")


def _add(args: list[Any], sign: int) -> Any:
    a = _Arithmetic(args)
    (ka, va), (kb, vb) = a.sides
    if ka != kb:
        raise KyvernoError("arithmetic on two kinds of value")
    if ka == "scalar":
        return va + sign * vb
    if ka == "quantity":
        raise a.quantities()
    return _duration_text(_wrap(va + sign * vb))


def _multiply(args: list[Any]) -> Any:
    (ka, va), (kb, vb) = _Arithmetic(args).sides
    if ka == "scalar" and kb == "scalar":
        return va * vb
    if {ka, kb} == {"scalar", "duration"}:
        ns, factor = (va, vb) if ka == "duration" else (vb, va)
        return _duration_text(_from_seconds(_seconds(ns) * factor))
    if {ka, kb} == {"scalar", "quantity"}:
        raise _Arithmetic.quantities()
    raise KyvernoError("multiplication of two durations, two quantities, or one of each")


def _divide(args: list[Any]) -> Any:
    (ka, va), (kb, vb) = _Arithmetic(args).sides
    if ka == "quantity":
        if kb == "duration":
            raise KyvernoError("a quantity divided by a duration")
        raise _Arithmetic.quantities()
    if kb == "quantity":
        raise KyvernoError("a number or a duration divided by a quantity")
    if ka == "scalar":
        if kb != "scalar":
            raise KyvernoError("a number divided by a duration")
        if vb == 0:
            raise KyvernoError("division by zero")
        return va / vb
    if kb == "duration":
        if _seconds(vb) == 0:
            raise KyvernoError("division by zero")
        return _seconds(va) / _seconds(vb)
    if vb == 0:
        raise KyvernoError("division by zero")
    return _duration_text(_from_seconds(_seconds(va) / vb))


def _modulo(args: list[Any]) -> Any:
    (ka, va), (kb, vb) = _Arithmetic(args).sides
    if ka != kb:
        raise KyvernoError("modulo of two kinds of value")
    if ka == "quantity":
        raise _Arithmetic.quantities()
    if ka == "scalar":
        a, b = _go_int(va, "modulo"), _go_int(vb, "modulo")
        if float(a) != va or float(b) != vb:
            raise KyvernoError("modulo of a number that is not whole")
    else:
        a, b = va, vb
    if b == 0:
        raise KyvernoError("modulo by zero")
    rest = abs(a) % abs(b)
    rest = -rest if a < 0 else rest
    return float(rest) if ka == "scalar" else _duration_text(rest)


# What may be done with a value of which Kyverno holds more than is known here: a field of a map read, a list gone
# through. Anything else would use it whole.
_MAY_ENTER: dict[type, frozenset[str]] = {
    Partial: frozenset({"field"}),
    PartialList: frozenset({"index", "slice", "through"}),
}


def _enters(node: Node) -> str:
    """The first thing an expression does with the value it is given."""
    through = False
    while node.kind in {"sub", "indexexpr", "projection", "flatten", "filter"}:
        through = through or node.kind in {"projection", "flatten", "filter"}
        node = node.children[0]
    return "through" if through and node.kind in {"identity", "current"} else node.kind


class _Run:
    """One expression over one context."""

    def __init__(self, now: str | None) -> None:
        self.now = now
        self.work = 0
        #: Something was made that is no JSON (a map's order, an expression reference): look before answering.
        self.odd = False

    # -- the walk (interpreter.go) -------------------------------------------------------------------------------------

    def quiet(self, node: Node, value: Any) -> Any:
        """The node's value, a field that is not there being null."""
        try:
            return self.walk(node, value)
        except _NotFound:
            return None

    def part(self, node: Node, value: Any) -> Any:
        """As `quiet`, for a value that is only looked into or counted next: it may be one that is partly known."""
        try:
            return self.step(node, value)
        except _NotFound:
            return None

    def spend(self, n: int) -> None:
        self.work += n
        if self.work > MAX_WORK:
            raise NotFollowed("an expression that makes more values than are followed here")

    def walk(self, node: Node, value: Any) -> Any:
        found = self.step(node, value)
        if _partial(found):
            raise _whole_use(found)
        return found

    def inside(self, node: Node, value: Any, swallow: bool) -> Any:
        """The left side of a projection, a filter or a flatten: a list that is only partly known may be gone
        through, element by element. ``swallow`` is which errors the node takes for null: all, or a missing field."""
        try:
            found = self.step(node, value)
        except _NotFound:
            return None
        except KyvernoError:
            if swallow:
                return None
            raise
        if type(found) is Partial:
            raise _whole_use(found)
        return found

    def step(self, node: Node, value: Any) -> Any:
        kind = node.kind
        if kind == "field":
            name = node.value[0]
            if isinstance(value, dict):
                if name in value:
                    return value[name]
                if type(value) is Partial and name in value.hidden:
                    raise NotFollowed(value.hidden[name])
                raise _NotFound(f'Unknown key "{name}" in path')
            return None
        if kind in {"sub", "indexexpr"}:
            left = self.step(node.children[0], value)
            if _partial(left) and _enters(node.children[1]) not in _MAY_ENTER[type(left)]:
                raise _whole_use(left)
            return self.step(node.children[1], left)
        if kind in {"identity", "current"}:
            return value
        if kind == "literal":
            return read(node.value)
        if kind == "compare":
            left, right = self.quiet(node.children[0], value), self.quiet(node.children[1], value)
            if node.value == "eq":
                return _deep_equal(left, right)
            if node.value == "ne":
                return not _deep_equal(left, right)
            if not _is_number(left) or not _is_number(right):
                return None
            a, b = float(left), float(right)
            return {"gt": a > b, "gte": a >= b, "lt": a < b, "lte": a <= b}[node.value]
        if kind == "function" and node.value in {"length", "type"} and len(node.children) == 1:
            counted = self.part(node.children[0], value)
            if type(counted) is Partial and node.value == "length":
                raise _whole_use(counted)
            if _partial(counted):
                listed = type(counted) is PartialList
                return float(len(counted)) if node.value == "length" else "array" if listed else "object"
            return self.call(str(node.value), [counted])
        if kind == "function":
            return self.call(str(node.value), [self.quiet(arg, value) for arg in node.children])
        if kind == "expref":
            self.odd = True
            return _ExpRef(node.children[0])
        if kind == "or":
            matched = self.part(node.children[0], value)
            if type(matched) is Partial and not matched:
                raise _whole_use(matched)  # nothing of it is known, not even whether there is anything
            return self.part(node.children[1], value) if _is_false(matched) else matched
        if kind == "and":
            matched = self.quiet(node.children[0], value)
            return matched if _is_false(matched) else self.walk(node.children[1], value)
        if kind == "not":
            return _is_false(self.quiet(node.children[0], value))
        if kind == "pipe":
            for child in node.children:
                value = self.part(child, value)
            return value
        if kind == "multilist":
            if value is None:
                return None
            return [self.quiet(child, value) for child in node.children]
        if kind == "multihash":
            if value is None:
                return None
            return {str(child.value): self.quiet(child.children[0], value) for child in node.children}
        if kind == "index":
            if isinstance(value, list):
                _no_order(value)
                at = int(node.value)
                at += len(value) if at < 0 else 0
                return value[at] if 0 <= at < len(value) else None
            return None
        if kind == "slice":
            if not isinstance(value, list):
                return None
            _no_order(value)
            cut = self.slice(value, node.value)
            return PartialList(cut) if type(value) is PartialList else cut
        if kind == "projection":
            left = self.inside(node.children[0], value, False)
            if not isinstance(left, list):
                return None
            return self.each(left, node.children[1])
        if kind == "flatten":
            left = self.inside(node.children[0], value, True)
            if not isinstance(left, list):
                return None
            _no_order(left)
            out: list[Any] = []
            marked = type(left) is PartialList
            for element in left:
                if isinstance(element, list):
                    _no_order(element)
                    marked = marked or type(element) is PartialList
                    out.extend(element)
                else:
                    out.append(element)
            self.spend(len(out))
            return PartialList(out) if marked else out
        if kind == "filter":
            left = self.inside(node.children[0], value, True)
            if not isinstance(left, list):
                return None
            kept = [e for e in left if not _is_false(self.quiet(node.children[2], e))]
            self.spend(len(left))
            return self.each(kept if type(left) is not _Unordered else _Unordered(kept), node.children[1])
        if kind == "valueprojection":
            try:
                left = self.walk(node.children[0], value)
            except KyvernoError:
                return None
            if not isinstance(left, dict):
                return None
            # Go makes the list with one null for every value and then appends the values: the nulls come first.
            nulls = [self.quiet(node.children[1], None) for _ in left]
            values = [self.quiet(node.children[1], left[k]) for k in _byte_order(left)]
            made = [v for v in nulls if v is not None] + [v for v in values if v is not None]
            self.spend(len(left))
            if len(left) > 1 and len(made) > 1:
                self.odd = True
                return _Unordered(made)
            return made
        if kind == "pair":
            return self.walk(node.children[0], value)
        raise NotFollowed(f"the JMESPath node {kind}")

    def each(self, items: list[Any], right: Node) -> list[Any]:
        made = [v for v in (self.part(right, e) for e in items) if v is not None]
        self.spend(len(items))
        known = next((v for v in made if _partial(v)), None)
        if type(items) is _Unordered and len(made) > 1:
            if known is not None:
                raise _whole_use(known)
            return _Unordered(made)
        return made if known is None else PartialList(made)

    @staticmethod
    def slice(items: list[Any], parts: tuple[int | None, int | None, int | None]) -> list[Any]:
        length = len(items)
        step = 1 if parts[2] is None else parts[2]
        if step == 0:
            raise KyvernoError("Invalid slice, step cannot be 0")

        def cap(actual: int) -> int:
            if actual < 0:
                actual += length
                if actual < 0:
                    actual = -1 if step < 0 else 0
            elif actual >= length:
                actual = length - 1 if step < 0 else length
            return actual

        start = (length - 1 if step < 0 else 0) if parts[0] is None else cap(parts[0])
        stop = (-1 if step < 0 else length) if parts[1] is None else cap(parts[1])
        return [items[i] for i in range(start, stop, step)]

    # -- calls (functions.go of both) ----------------------------------------------------------------------------------

    def call(self, name: str, args: list[Any]) -> Any:
        entry = _FUNCTIONS.get(name)
        if entry is None:
            if name in _NOT_FOLLOWED:
                raise NotFollowed(f"the function {name}(), {_NOT_FOLLOWED[name]}")
            raise KyvernoError(f"unknown function: {name}")
        spec, variadic, handler = entry
        if spec is not None:
            if variadic:
                if len(args) < len(spec):
                    raise KyvernoError(f"{name}(): Invalid arity.")
            else:
                if len(args) != len(spec):
                    raise KyvernoError(f"{name}(): incorrect number of args")
                for arg, kinds in zip(args, spec, strict=True):
                    if not _fits(arg, kinds):
                        raise KyvernoError(f"{name}(): Invalid type for an argument")
        for arg in args:
            if type(arg) is _Maps and name not in _TAKES_MAPS:
                raise NotFollowed(f"{name}() given what items() answers, which is no plain list to Go")
            if type(arg) is _Unordered and len(arg) > 1 and name not in _TAKES_UNORDERED:
                raise NotFollowed(f"{name}() given values read out of a map, whose order changes from run to run")
            if isinstance(arg, _ExpRef) and (spec is None or variadic or _REF not in spec[args.index(arg)]):
                raise NotFollowed(f"{name}() given an expression reference (&) as a value")
        made = handler(self, args)
        if isinstance(made, str):
            self.spend(len(made))  # a text that doubles forty times is as much work as a list that does
        return made

    def by(self, ref: _ExpRef, item: Any) -> Any:
        return self.quiet(ref.node, item)

    def best_by(self, args: list[Any], sign: int) -> Any:
        items, ref = args
        if len(items) < 2:
            return items[0] if items else None
        start = self.by(ref, items[0])
        if not _is_number(start) and not isinstance(start, str):
            raise KyvernoError("invalid type, must be number of string")
        wanted = _is_number if _is_number(start) else (lambda v: isinstance(v, str))
        best_value, best_item = start, items[0]
        for item in items[1:]:
            current = self.by(ref, item)
            if not wanted(current):
                raise KyvernoError("invalid type in a comparison by expression")
            if (current > best_value) if sign > 0 else (current < best_value):
                best_value, best_item = current, item
        return best_item

    def sort_by(self, args: list[Any]) -> Any:
        items, ref = args
        if len(items) < 2:
            return items
        start = self.by(ref, items[0])
        if not _is_number(start) and not isinstance(start, str):
            raise KyvernoError("invalid type, must be number of string")
        keys = []
        for item in items:
            try:
                key = self.walk(ref.node, item)
            except KyvernoError as exc:
                raise KyvernoError("error in sort_by comparison") from exc
            if _is_number(start) != _is_number(key) or isinstance(start, str) != isinstance(key, str):
                raise KyvernoError("error in sort_by comparison")
            if _is_number(key) and math.isnan(key):
                raise NotFollowed("sort_by() over a NaN, which has no place in an order")
            keys.append(key)
        order = sorted(range(len(items)), key=lambda i: keys[i])
        # Kyverno sorts the list it was given, where it lies: what reads that list afterwards reads it sorted.
        items[:] = [items[i] for i in order]
        self.spend(len(items))
        return items

    def clock(self) -> _Time:
        if self.now is None:
            raise NotFollowed("the time of the run, which no file says (time_now_utc)")
        return _time(self.now)


def _extreme(args: list[Any], sign: int) -> Any:
    items = args[0]
    if not items:
        return None
    best = items[0]
    for item in items[1:]:
        if (item > best) if sign > 0 else (item < best):
            best = item
    return best


def _sort(run: _Run, args: list[Any]) -> Any:
    items = list(args[0])
    if any(_is_number(x) and math.isnan(x) for x in items):
        raise NotFollowed("sort() over a NaN")
    run.spend(len(items))
    return sorted(float(x) if _is_number(x) else x for x in items)


def _contains(args: list[Any]) -> Any:
    search, wanted = args
    if isinstance(search, str):
        return isinstance(wanted, str) and wanted in search
    return any(_same(item, wanted) for item in search)


def _merge(args: list[Any]) -> Any:
    final: dict[str, Any] = {}
    for arg in args:
        if not isinstance(arg, dict):
            raise NotFollowed("merge() given what is no map: Kyverno panics")
        final.update(arg)
    return final


def _keys(run: _Run, args: list[Any]) -> Any:
    keys = _byte_order(args[0])
    if len(keys) > 1:
        run.odd = True
        return _Unordered(keys)
    return keys


def _values(run: _Run, args: list[Any]) -> Any:
    values = [args[0][k] for k in _byte_order(args[0])]
    if len(values) > 1:
        run.odd = True
        return _Unordered(values)
    return values


def _to_string(args: list[Any]) -> Any:
    return args[0] if isinstance(args[0], str) else _go_json(args[0], True)


def _to_number(args: list[Any]) -> Any:
    arg = args[0]
    if _is_number(arg):
        return float(arg)
    if isinstance(arg, str):
        try:
            return cel._go_float(arg)
        except cel.CelError:
            return None
    if arg is None or isinstance(arg, bool | dict) or _is_list(arg):
        return None
    raise KyvernoError("to_number(): unknown type")


def _type(args: list[Any]) -> Any:
    arg = args[0]
    if arg is None:
        return "null"
    if isinstance(arg, bool):
        return "boolean"
    if _is_number(arg):
        return "number"
    if isinstance(arg, str):
        return "string"
    if isinstance(arg, dict):
        return "object"
    if _is_list(arg):
        return "array"
    raise KyvernoError("type(): unknown type")


def _length(args: list[Any]) -> Any:
    return float(len(args[0]))


def _replace(args: list[Any]) -> Any:
    text, old, new = _text(args, 0), _text(args, 1), _text(args, 2)
    count = _go_int(float(args[3]), "replace()")
    return text.replace(old, new) if count < 0 else text.replace(old, new, count)


def _regex(pattern: str, name: str) -> str:
    if len(pattern) > 1024:
        raise KyvernoError(f"{name}(): the pattern is longer than 1024 characters")
    return pattern


def _regex_match(args: list[Any]) -> Any:
    pattern = _regex(_text(args, 0), "regex_match")
    text = _iface_text(args[1])
    if text is None:
        raise KyvernoError("regex_match(): the text is no text and no number")
    try:
        return re2.matches(pattern, text)
    except re2.Re2Error as exc:
        raise KyvernoError(f"regex_match(): {exc}") from exc
    except re2.Re2Unsupported as exc:
        raise NotFollowed(f"regex_match(): {exc}") from exc


def _regex_replace(args: list[Any], literal: bool) -> Any:
    name = "regex_replace_all_literal" if literal else "regex_replace_all"
    pattern = _regex(_text(args, 0), name)
    text, new = _iface_text(args[1]), _iface_text(args[2])
    if text is None or new is None:
        raise KyvernoError(f"{name}(): the text or the replacement is no text and no number")
    try:
        spans = _spans(pattern, text)
    except re2.Re2Error as exc:
        raise KyvernoError(f"{name}(): {exc}") from exc
    except re2.Re2Unsupported as exc:
        raise NotFollowed(f"{name}(): {exc}") from exc
    if not literal and "$" in new and spans:
        raise NotFollowed("regex_replace_all() with a $ in the replacement, which stands for a group")
    out, at = [], 0
    for start, end in spans:
        out.append(text[at:start])
        out.append(new)
        at = end
    out.append(text[at:])
    return "".join(out)


def _pattern_match(args: list[Any]) -> Any:
    pattern = _regex(_text(args, 0), "pattern_match")
    text = _iface_text(args[1])
    if text is None:
        raise KyvernoError("pattern_match(): the text is no text and no number")
    if pattern == "":
        return text == ""
    try:
        return re2.glob([-2 if c == "*" else -1 if c == "?" else ord(c) for c in pattern], text, re2.Meter())
    except re2.Re2Unsupported as exc:
        raise NotFollowed("pattern_match() on a wildcard and a text too long to follow") from exc


def _label_match(args: list[Any]) -> Any:
    labels, have = args
    return all(k in have and _deep_equal(have[k], v) for k, v in labels.items())


def _to_boolean(args: list[Any]) -> Any:
    word = _text(args, 0).lower()
    if word in {"true", "false"}:
        return word == "true"
    raise KyvernoError("to_boolean(): the text is neither true nor false")


def _sum(args: list[Any]) -> Any:
    items = args[0]
    if not items:
        raise KyvernoError("sum(): at least one element in the array is required")
    total = items[0]
    for item in items[1:]:
        total = _add([total, item], 1)
    return total


def _pow10(power: int) -> float:
    """Go's ``math.Pow(10, n)`` for a whole n of zero or more: by squaring, so not always the nearest float."""
    mantissa, exponent = 1.0, 0
    x1, xe = math.frexp(10.0)
    i = power
    while i:
        if xe < -(1 << 12) or xe > 1 << 12:
            exponent += xe
            break
        if i & 1:
            mantissa *= x1
            exponent += xe
        x1 *= x1
        xe <<= 1
        if x1 < 0.5:
            x1 += x1
            xe -= 1
        i >>= 1
    try:
        return math.ldexp(mantissa, exponent)
    except OverflowError:
        return math.inf


def _round_to(args: list[Any]) -> Any:
    places = _int_number(float(args[1]))
    if places is None:
        raise KyvernoError("round(): the number of places is no whole number")
    if places < 0:
        raise KyvernoError("round(): the number of places is below zero")
    shift = _pow10(places)
    scaled = float(args[0]) * shift
    return _round(scaled) / shift


def _base64_decode(args: list[Any]) -> Any:
    text = _text(args, 0)
    if "\n" in text or "\r" in text:
        raise NotFollowed("base64_decode() of a text with line ends, which Go skips in some places only")
    try:
        raw = base64.b64decode(text.encode("utf-8"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KyvernoError("base64_decode(): illegal base64 data") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotFollowed("base64_decode() of bytes that are no UTF-8 text") from exc


def _truncate(args: list[Any]) -> Any:
    text, length = _text(args, 0), float(args[1])
    count = 0 if length < 0 else _go_int(length, "truncate()")
    return text if len(text) <= count else text[:count]


def _texts_in(text: str) -> list[str] | None:
    """A text read into a list of texts (``json.Valid`` and ``json.Unmarshal`` into ``[]string``): None where it is JSON
    and no such list. `ValueError` where it is no JSON."""

    def constant(word: str) -> Any:
        raise ValueError(word)

    try:
        # A number is no text, however large: Go looks at the grammar first and never at what the number is.
        made = sanitize.loads_bounded(text, parse_constant=constant, parse_number=lambda _: 0.0)
    except sanitize.JsonTooDeep as exc:
        raise NotFollowed("a set given as a text nested very deeply") from exc
    if made is None:
        return []  # Go reads null into no texts
    if type(made) is list and all(v is None or isinstance(v, str) for v in made):
        return [v or "" for v in made]
    return None


def _parse_json(args: list[Any]) -> Any:
    text = _text(args, 0)

    def constant(word: str) -> Any:
        raise ValueError(word)

    def number(word: str) -> float:
        value = float(word)
        if math.isinf(value):
            raise ValueError(word)
        return value

    def pairs(found: list[tuple[str, Any]]) -> dict[str, Any]:
        return dict(found)

    try:
        made = sanitize.loads_bounded(text, parse_constant=constant, parse_number=number, object_pairs_hook=pairs)
    except sanitize.JsonTooDeep as exc:
        raise NotFollowed("parse_json() of a text nested very deeply") from exc
    except ValueError as exc:
        raise KyvernoError("parse_json(): the text is no JSON") from exc
    return read(made)


def _lookup(args: list[Any]) -> Any:
    held, key = args
    if isinstance(held, dict):
        if not isinstance(key, str):
            raise KyvernoError("lookup(): the key of a map is no text")
        return held.get(key)
    if _is_list(held):
        if not _is_number(key):
            raise KyvernoError("lookup(): the index of a list is no number")
        at = _int_number(float(key))
        if at is None:
            raise KyvernoError("lookup(): the index is no whole number")
        return held[at] if 0 <= at < len(held) else None
    raise KyvernoError("lookup(): neither a map nor a list")


def _items(args: list[Any]) -> Any:
    held, key_name, value_name = args
    if isinstance(held, dict):
        return _Maps({key_name: k, value_name: held[k]} for k in _byte_order(held))
    if _is_list(held):
        return _Maps({key_name: float(i), value_name: v} for i, v in enumerate(held))
    raise KyvernoError("items(): neither a map nor a list")


def _object_from_lists(args: list[Any]) -> Any:
    keys, values = args
    if not _is_list(keys) or not _is_list(values):
        raise KyvernoError("object_from_lists(): an argument is no list")
    made: dict[str, Any] = {}
    for i, key in enumerate(keys):
        text = _iface_text(key)
        if text is None:
            raise KyvernoError("object_from_lists(): a key that is no text, number or bool")
        made[text] = values[i] if i < len(values) else None
    return made


def _hash(args: list[Any], how: Callable[[bytes], Any]) -> Any:
    return str(how(_text(args, 0).encode("utf-8")).hexdigest())


def _time_arg(args: list[Any], i: int) -> _Time:
    return _time(_text(args, i))


def _duration_arg(args: list[Any], i: int) -> int:
    ns = _duration(_text(args, i))
    if ns is None:
        raise KyvernoError("a text that is no duration")
    return ns


def _time_since(run: _Run, args: list[Any]) -> Any:
    layout, first, second = _text(args, 0), _text(args, 1), _text(args, 2)
    if layout not in {"", RFC3339}:
        raise NotFollowed("time_since() with a layout of its own")
    start = _time(first)
    if second == "":
        if not isinstance(run.now, Moment):
            raise NotFollowed("time_since() up to now, which Kyverno measures to the nanosecond")
        run.now.asked = True
        return _duration_text(_sub(_time(run.now), start))
    return _duration_text(_sub(_time(second), start))


def _time_parse(args: list[Any]) -> Any:
    layout, text = _text(args, 0), _text(args, 1)
    whole = re.compile(r"[+-]?[0-9]+\Z", re.ASCII)
    if whole.match(layout) and _INT_MIN <= int(layout) <= _INT_MAX:
        if not whole.match(text) or not _INT_MIN <= int(text) <= _INT_MAX:
            raise KyvernoError("time_parse(): the time is no whole number of seconds")
        if not -62167219200 <= int(text) <= 253402300799:
            raise NotFollowed("a time outside the years 0 to 9999")
        return _time_text((int(text), 0, 0))
    if layout != RFC3339:
        raise NotFollowed("time_parse() with a layout of its own")
    return _time_text(_time(text))


def _time_to_cron(args: list[Any]) -> Any:
    seconds, _, offset = _time_arg(args, 0)
    days, rest = divmod(seconds + offset, 86400)
    _, month, day = _civil_from_days(days)
    return f"{rest % 3600 // 60} {rest // 3600} {day} {month} {(days + 4) % 7}"


def _time_truncate(args: list[Any]) -> Any:
    t, d = _time_arg(args, 0), _duration_arg(args, 1)
    if d <= 0:
        return _time_text(t)
    since_year_one = _instant(t) + 62135596800 * 1_000_000_000
    if since_year_one < 0:
        raise NotFollowed("time_truncate() of a time before the year 1")
    return _time_text(_shifted(t, -(since_year_one % d)))


def _time_between(args: list[Any]) -> Any:
    t, start, end = (_instant(_time_arg(args, i)) for i in range(3))
    return start < t < end


Handler = Callable[[_Run, list[Any]], Any]
Spec = tuple[tuple[str, ...], ...]

_S, _N, _A, _O = (_STR,), (_NUM,), (_ARR,), (_OBJ,)
_SN = (_STR, _NUM)

#: name -> (what each argument may be, or None where nothing is checked; whether the last repeats; the function).
_FUNCTIONS: dict[str, tuple[Spec | None, bool, Handler]] = {
    # go-jmespath's own
    "length": (((_STR, _ARR, _OBJ),), False, lambda r, a: _length(a)),
    "starts_with": ((_S, _S), False, lambda r, a: a[0].startswith(a[1])),
    "ends_with": ((_S, _S), False, lambda r, a: a[0].endswith(a[1])),
    "abs": ((_N,), False, lambda r, a: abs(float(a[0]))),
    "avg": (((_ANUM,),), False, lambda r, a: _avg(a)),
    "ceil": ((_N,), False, lambda r, a: _ceil_floor(a, math.ceil)),
    "floor": ((_N,), False, lambda r, a: _ceil_floor(a, math.floor)),
    "contains": (((_ARR, _STR), (_ANY,)), False, lambda r, a: _contains(a)),
    "map": (((_REF,), _A), False, lambda r, a: [r.by(a[0], item) for item in a[1]]),
    "max": (((_ANUM, _ASTR),), False, lambda r, a: _extreme(a, 1)),
    "min": (((_ANUM, _ASTR),), False, lambda r, a: _extreme(a, -1)),
    "max_by": ((_A, (_REF,)), False, lambda r, a: r.best_by(a, 1)),
    "min_by": ((_A, (_REF,)), False, lambda r, a: r.best_by(a, -1)),
    "merge": ((_O,), True, lambda r, a: _merge(a)),
    "type": (((_ANY,),), False, lambda r, a: _type(a)),
    "keys": ((_O,), False, _keys),
    "values": ((_O,), False, _values),
    "sort": (((_ASTR, _ANUM),), False, _sort),
    "sort_by": ((_A, (_REF,)), False, lambda r, a: r.sort_by(a)),
    "join": ((_S, (_ASTR,)), False, lambda r, a: a[0].join(a[1])),
    "reverse": (((_ARR, _STR),), False, lambda r, a: a[0][::-1]),
    "to_array": (((_ANY,),), False, lambda r, a: a[0] if _is_list(a[0]) else [a[0]]),
    "to_string": (((_ANY,),), False, lambda r, a: _to_string(a)),
    "to_number": (((_ANY,),), False, lambda r, a: _to_number(a)),
    "not_null": (((_ANY,),), True, lambda r, a: next((x for x in a if x is not None), None)),
    # Kyverno's
    "compare": ((_S, _S), False, lambda r, a: _GoInt((a[0] > a[1]) - (a[0] < a[1]))),
    "equal_fold": ((_S, _S), False, lambda r, a: a[0] == a[1] or _pure(a[0], "equal_fold()").lower()
                   == _pure(a[1], "equal_fold()").lower()),
    "replace": ((_S, _S, _S, _N), False, lambda r, a: _replace(a)),
    "replace_all": ((_S, _S, _S), False, lambda r, a: a[0].replace(a[1], a[2])),
    "to_upper": ((_S,), False, lambda r, a: _pure(a[0], "to_upper()").upper()),
    "to_lower": ((_S,), False, lambda r, a: _pure(a[0], "to_lower()").lower()),
    "trim": ((_S, _S), False, lambda r, a: a[0].strip(a[1]) if a[1] else a[0]),
    "trim_prefix": ((_S, _S), False, lambda r, a: a[0].removeprefix(a[1])),
    "split": ((_S, _S), False, lambda r, a: a[0].split(a[1]) if a[1] else list(a[0])),
    "regex_replace_all": ((_S, _SN, _SN), False, lambda r, a: _regex_replace(a, False)),
    "regex_replace_all_literal": ((_S, _SN, _SN), False, lambda r, a: _regex_replace(a, True)),
    "regex_match": ((_S, _SN), False, lambda r, a: _regex_match(a)),
    "pattern_match": ((_S, _SN), False, lambda r, a: _pattern_match(a)),
    "label_match": ((_O, _O), False, lambda r, a: _label_match(a)),
    "to_boolean": ((_S,), False, lambda r, a: _to_boolean(a)),
    "add": (((_ANY,), (_ANY,)), False, lambda r, a: _add(a, 1)),
    "subtract": (((_ANY,), (_ANY,)), False, lambda r, a: _add(a, -1)),
    "multiply": (((_ANY,), (_ANY,)), False, lambda r, a: _multiply(a)),
    "divide": (((_ANY,), (_ANY,)), False, lambda r, a: _divide(a)),
    "modulo": (((_ANY,), (_ANY,)), False, lambda r, a: _modulo(a)),
    "sum": ((_A,), False, lambda r, a: _sum(a)),
    "round": ((_N, _N), False, lambda r, a: _round_to(a)),
    "base64_decode": ((_S,), False, lambda r, a: _base64_decode(a)),
    "base64_encode": ((_S,), False, lambda r, a: base64.b64encode(a[0].encode("utf-8")).decode("ascii")),
    "path_canonicalize": ((_S,), False, lambda r, a: _path_clean(a[0])),
    "truncate": ((_S, _N), False, lambda r, a: _truncate(a)),
    "parse_json": ((_S,), False, lambda r, a: _parse_json(a)),
    "lookup": (((_OBJ, _ARR), _SN), False, lambda r, a: _lookup(a)),
    "items": (((_OBJ, _ARR), _S, _S), False, lambda r, a: _items(a)),
    "object_from_lists": ((_A, _A), False, lambda r, a: _object_from_lists(a)),
    "sha256": ((_S,), False, lambda r, a: _hash(a, hashlib.sha256)),
    "time_since": ((_S, _S, _S), False, _time_since),
    "time_now_utc": (None, False, lambda r, a: _time_text(r.clock(), utc=True)),
    "time_add": ((_S, _S), False, lambda r, a: _time_text(_shifted(_time_arg(a, 0), _duration_arg(a, 1)))),
    "time_parse": ((_S, _S), False, lambda r, a: _time_parse(a)),
    "time_to_cron": ((_S,), False, lambda r, a: _time_to_cron(a)),
    "time_utc": ((_S,), False, lambda r, a: _time_text(_time_arg(a, 0), utc=True)),
    "time_diff": ((_S, _S), False, lambda r, a: _duration_text(_sub(_time_arg(a, 1), _time_arg(a, 0)))),
    "time_before": ((_S, _S), False, lambda r, a: _instant(_time_arg(a, 0)) < _instant(_time_arg(a, 1))),
    "time_after": ((_S, _S), False, lambda r, a: _instant(_time_arg(a, 0)) > _instant(_time_arg(a, 1))),
    "time_between": ((_S, _S, _S), False, lambda r, a: _time_between(a)),
    "time_truncate": ((_S, _S), False, lambda r, a: _time_truncate(a)),
}  # fmt: skip

_NOT_FOLLOWED = {
    "semver_compare": "whose ranges are a library's of Go",
    "parse_yaml": "whose reading of YAML is Go's",
    "random": "which Kyverno answers differently every time",
    "sha1": "a hash that no system in FIPS mode works out, and that kube-noob has nowhere (docs/compliance.md)",
    "md5": "a hash that no system in FIPS mode works out, and that kube-noob has nowhere (docs/compliance.md)",
    "x509_decode": "which reads a certificate",
    "image_normalize": "which reads Kyverno's configuration",
    "is_external_url": "which asks the network",
    "time_now": "which answers in the time zone of Kyverno's own process",
}
_TAKES_MAPS = frozenset({"length", "to_string", "to_array", "not_null", "type", "to_number", "lookup", "items",
                         "object_from_lists", "sum"})  # fmt: skip
_TAKES_UNORDERED = frozenset({"length", "sort", "max", "min", "type", "not_null", "to_array", "contains"})


def _avg(args: list[Any]) -> float:
    items = args[0]
    total = 0.0
    for item in items:
        total += float(item)
    return total / len(items) if items else math.nan


def _ceil_floor(args: list[Any], how: Callable[[float], int]) -> float:
    v = float(args[0])
    if math.isnan(v) or math.isinf(v):
        return v
    return math.copysign(float(how(v)), v)  # Go keeps the sign of a zero


# -- the two functions -------------------------------------------------------------------------------------------------


def evaluate(tree: Node, context: Any, now: str | None = None, partly: bool = False) -> Any:
    """What Kyverno's ``Search`` answers for the parsed expression over the context.

    The context is JSON as `read` gives it. ``now`` is the time of the run for ``time_now_utc()``, as RFC 3339;
    without it that function is `NotFollowed`. A field missing at the top of the expression is `KyvernoError`.
    ``sort_by`` sorts the list it is given inside the context, as Kyverno does. ``partly``: the answer may be one of
    which Kyverno holds more than is known here, a `Partial` or a `PartialList`, for a caller that keeps it as such."""
    run = _Run(now)
    try:
        value = run.step(tree, context) if partly else run.walk(tree, context)
    except RecursionError as exc:
        raise NotFollowed("an expression or a value nested too deeply to follow") from exc
    if run.odd:
        _presentable(value)
    return value


class Deferred:
    """A context of which a part is worked out when an expression first names it (``deferredLoaders``)."""

    def ready(self, text: str) -> Any:
        """The context as it is once everything the text names is there; an error of a name is one of the query."""
        raise NotImplementedError

    def element(self, element: Any, index: int, nesting: int, context: Any) -> Any:
        """The context inside a foreach: with the element, its index, and the entries of the foreach itself."""
        raise NotImplementedError


def elements(text: str, context: Any, now: str | None = None) -> list[Any]:
    """Kyverno's ``EvaluateList`` for a foreach: what the expression finds, as a list (one value is a list of one).
    A list of which Kyverno holds more than is known here is gone through all the same, element by element."""
    if isinstance(context, Deferred):
        context = context.ready(text)
    text = text.strip(_GO_SPACE)
    if text == "":
        raise KyvernoError("invalid query (nil)")
    try:
        tree = parse(text)
    except JmesSyntaxError as exc:
        raise KyvernoError(f"incorrect query {text[:80]}: {exc}") from exc
    run = _Run(now)
    try:
        found = run.step(tree, context)
    except RecursionError as exc:
        raise NotFollowed("an expression or a value nested too deeply to follow") from exc
    if type(found) is Partial:
        raise _whole_use(found)
    if isinstance(found, list):
        _no_order(found)
        return list(found)
    if run.odd:
        _presentable(found)
    return [found]


def _presentable(value: Any) -> None:
    if isinstance(value, _ExpRef):
        raise NotFollowed("an expression reference (&) used as a value")
    if isinstance(value, dict):
        for v in value.values():
            _presentable(v)
    elif isinstance(value, list):
        _no_order(value)
        for v in value:
            _presentable(v)


def with_element(context: Any, element: Any, index: int) -> Any:
    """The context with one element of a foreach in it, as Kyverno's controller puts it there
    (``AddElementToContext`` of pkg/engine/utils/foreach.go, ``DocumentToUntyped`` of pkg/utils/json/convert.go):
    a map or a list goes in as it is, with the whole numbers the trigger holds as integers; anything else is read
    again as JSON, so that a number alone is a float. The index is an integer of Go, which JMESPath takes for no
    number."""
    held_as: Any
    if isinstance(element, dict | list):
        held_as = element
    elif isinstance(element, int | float) and not isinstance(element, bool):
        held_as = float(element)  # through JSON and back: -0 stays -0, and an integer is one no more
    else:
        held_as = read(plain(element))
    entry = {"element": held_as, "element0": held_as, "elementIndex": Int64(index), "elementIndex0": Int64(index)}
    hidden = context.hidden if isinstance(context, Partial) else {}
    return Partial({**context, **entry}, hidden, "the context")


def search(text: str, context: Any, now: str | None = None, partly: bool = False) -> Any:
    """`evaluate` of a text: Kyverno's ``context.Query``. A text that is no JMESPath is an error of Kyverno's."""
    if isinstance(context, Deferred):
        context = context.ready(text)
    text = text.strip(_GO_SPACE)
    if text == "":
        raise KyvernoError("invalid query (nil)")
    try:
        tree = parse(text)
    except JmesSyntaxError as exc:
        raise KyvernoError(f"incorrect query {text[:80]}: {exc}") from exc
    except RecursionError as exc:
        raise NotFollowed("an expression nested too deeply to follow") from exc
    return evaluate(tree, context, now, partly)


#: What Go's ``strings.TrimSpace`` takes off (``unicode.IsSpace``), which is not what Python's ``strip`` takes off.
_GO_SPACE = (
    "\t\n\v\f\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
_VARIABLES = re.compile(r"(^|[^\\])(\{\{(?:\{[^{}]*\}|[^{}])*\}\})")
_VARIABLE_INIT = re.compile(r"\{\{(\{[^{}]*\}|[^{}])*\}\}")
_REFERENCES = re.compile(r"^\$\(.[^\ ]*\)|[^\\]\$\(.[^\ ]*\)")
_ESCAPED_REFERENCES = re.compile(r"\\\$\(.[^\ \)]*\)")


class _Substitution:
    """One ``SubstituteAll``: the counts are kept over the whole document."""

    def __init__(self, context: Any, operation: str, now: str | None) -> None:
        self.context = context
        self.delete = operation == "DELETE"
        self.now = now
        self.total = 0
        self.bytes = 0

    def spent(self, size: int) -> None:
        self.total += 1
        if self.total > MAX_SUBSTITUTIONS:
            raise KyvernoError("exceeded the hard limit on total variable substitutions")
        self.bytes += size
        if self.bytes > MAX_OUTPUT_BYTES:
            raise KyvernoError(f"exceeded the maximum substituted output size of {MAX_OUTPUT_BYTES} bytes")

    def document(self, value: Any) -> Any:
        if isinstance(value, str):
            found = self.text(value)
            # What a variable brings is walked in its turn: a {{ }} in the data is worked out too, as Kyverno does.
            return self.document(found) if isinstance(found, dict | list) else found
        if isinstance(value, dict):
            made: dict[str, Any] = {}
            failed: KyvernoError | None = None
            for key, element in value.items():
                # Go walks a map in an order of its own, so an error counts only if nothing else in the map is
                # something not followed here (a panic, say), which Kyverno might have met first.
                try:
                    self.entry(value, made, key, element)
                except KyvernoError as exc:
                    failed = failed or exc
            if failed is not None:
                raise failed
            return made
        if isinstance(value, list):
            return [self.document(v) for v in value]
        return value

    def entry(self, value: dict[str, Any], made: dict[str, Any], key: str, element: Any) -> None:
        new_key = self.text(key)
        if new_key is None:
            new_key = key
        if not isinstance(new_key, str):
            raise KyvernoError(f'expected string after substituting variables in key "{key[:60]}"')
        new_value = self.document(element)
        # Kyverno renames while it walks the map, and Go may or may not walk the new key again.
        if new_key != key and (
            new_key in value or new_key in made or "{{" in new_key or "{{" in _go_json(new_value, True)
        ):
            raise NotFollowed("a key that a variable renames to one Kyverno may read twice")
        made[new_key] = new_value

    def text(self, value: str) -> Any:
        if "$(" in value:
            if _REFERENCES.search(value):
                raise NotFollowed("a $( ) reference to another field of the pattern")
            for found in _ESCAPED_REFERENCES.findall(value):
                value = value.replace(found, found[1:])
        if "{{" not in value:
            return value
        spans: list[list[Any]] = []  # start, end, alias, visited
        budget = value.count("{{")
        while True:
            batch: list[tuple[int, int, str, bool, frozenset[str]]] = []
            for m in _VARIABLES.finditer(value):
                start, end = m.span(2)
                visited: frozenset[str] = frozenset()
                span = next((s for s in spans if s[0] <= start < s[1]), None)
                if span is not None:
                    if not (span[2] and span[0] == start):
                        continue
                    visited = span[3]
                inner = value[start:end].replace("{{", "").replace("}}", "").strip(_GO_SPACE)
                shallow = inner.startswith("-")
                if shallow:
                    inner = inner[1:].strip(_GO_SPACE)
                if inner == "@":
                    raise NotFollowed("the variable {{ @ }}, which stands for the path it is written at")
                if self.delete:
                    inner = inner.replace("request.object", "request.oldObject")
                if inner in visited:
                    raise KyvernoError(f"cyclic variable reference: {inner[:80]}")
                found = search(inner, self.context, self.now)
                if start == 0 and end == len(value):
                    self.spent(len(found.encode("utf-8")) if isinstance(found, str) else
                               0 if found is None else len(_go_json(found, False).encode("utf-8")))  # fmt: skip
                    return found
                was_text = isinstance(found, str)
                if shallow and found is not None:
                    found = (found if was_text else _go_json(found, False)).replace("{{", "\\{{")
                repl = found if isinstance(found, str) else _go_json(found, False)
                if budget == 0:
                    raise KyvernoError("exceeded the maximum number of variable substitutions")
                budget -= 1
                self.spent(len(repl.encode("utf-8")))
                alias = was_text and not shallow and repl != "" and _VARIABLE_INIT.match(repl) is not None
                alias = alias and _VARIABLE_INIT.match(repl).group(0) == repl  # type: ignore[union-attr]
                if alias:
                    budget += 1
                batch.append((start, end, repl, alias, visited | {inner} if alias else frozenset()))
            if not batch:
                break
            for start, end, repl, alias, visited in reversed(batch):
                delta = len(repl) - (end - start)
                adjusted: list[list[Any]] = []
                for s in spans:
                    if s[1] <= start:
                        adjusted.append(s)
                    elif s[0] >= end:
                        adjusted.append([s[0] + delta, s[1] + delta, s[2], s[3]])
                    elif s[1] > end:
                        adjusted.append([end + delta, s[1] + delta, s[2], s[3]])
                spans = adjusted
                spans.append([start, start + len(repl), alias, visited])
                value = value[:start] + repl + value[end:]
        return value.replace("\\{{", "{{")


def substitute(value: Any, context: Any, operation: str = "", now: str | None = None) -> Any:
    """Kyverno's ``variables.SubstituteAll``: the JSON document with every ``{{ }}`` worked out over the context.

    A text that is one variable and nothing else becomes the value itself, of whatever type; inside a longer text
    a value is written as a text or as JSON. In a DELETE request ``request.object`` reads ``request.oldObject``.
    Neither the document nor the context is changed, except that ``sort_by`` sorts the list it is given."""
    try:
        return _Substitution(context, operation, now).document(value)
    except RecursionError as exc:
        raise NotFollowed("a document nested too deeply to follow") from exc


# -- conditions (pkg/engine/variables/evaluate.go and operator/) ------------------------------------------------------

_WHOLE_NUMBER = re.compile(r"[+-]?[0-9]+\Z", re.ASCII)
_SEMVER_LIKE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+", re.ASCII)
_ORDER: dict[str, Callable[[float, float], bool]] = {
    "greaterthan": operator.gt,
    "greaterthanorequals": operator.ge,
    "lessthan": operator.lt,
    "lessthanorequals": operator.le,
}
_SETS = ("in", "anyin", "allin", "notin", "anynotin", "allnotin")
_OLD_DURATIONS: dict[str, Callable[[float, float], bool]] = {
    "DurationGreaterThan": operator.gt,
    "DurationGreaterThanOrEquals": operator.ge,
    "DurationLessThan": operator.lt,
    "DurationLessThanOrEquals": operator.le,
}
#: ``InRangeRegex``: a text such as ``1-10``, which the set operators take for a range.
_RANGE = re.compile(r"([-|+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)-([-|+]?[0-9]+(?:\.[0-9]+)?[A-Za-z]*)", re.ASCII)


def _is_whole(v: Any) -> bool:
    return type(v) is Int64 or type(v) is _GoInt


def _quantity(text: str) -> cel.Quantity | None:
    try:
        return cel.Quantity(text)
    except cel.CelError:
        return None
    except cel.Unsupported as exc:
        raise NotFollowed("a quantity whose exponent is past what is followed here") from exc


def _durations(key: Any, value: Any) -> tuple[float, float] | None:
    """``parseDuration``: both sides in seconds where at least one is a duration and the other one or a number."""

    def text(v: Any) -> int | None:
        return _duration(v) if isinstance(v, str) and v != "0" else None

    def number(v: Any) -> int | None:
        if _is_whole(v):
            return _wrap(int(v) * 1_000_000_000)
        if type(v) is float:
            return _wrap(_go_int(v, "a number compared with a duration") * 1_000_000_000)
        return None

    left, right = text(key), text(value)
    if left is None and right is None:
        return None
    left = number(key) if left is None else left
    right = number(value) if right is None else right
    if left is None or right is None:
        return None
    return _seconds(left), _seconds(right)


def _wildcard(pattern: str, text: str) -> bool:
    if pattern == "":
        return text == ""
    try:
        return re2.glob([-2 if c == "*" else -1 if c == "?" else ord(c) for c in pattern], text, re2.Meter())
    except re2.Re2Unsupported as exc:
        raise NotFollowed("a wildcard and a text too long to follow") from exc


def _parsed_float(text: str) -> float | None:
    try:
        return cel._go_float(text)
    except cel.CelError:
        return None


def _parsed_int(text: str) -> int | None:
    if _WHOLE_NUMBER.match(text) and _INT_MIN <= int(text) <= _INT_MAX:
        return int(text)
    return None


def _equal(key: Any, value: Any) -> tuple[bool, bool]:
    """(Equals, NotEquals): the two are written apart in Kyverno, and are not each other's opposite everywhere."""
    if isinstance(key, bool):
        return (key == value, key != value) if isinstance(value, bool) else (False, True)
    if _is_whole(key):
        if _is_whole(value):
            same = int(key) == int(value)
        elif type(value) is float:
            if value != math.trunc(value):
                return False, True
            same = _go_int(value, "a number compared with a whole number") == int(key)
        elif isinstance(value, str):
            parsed = _parsed_int(value)
            if parsed is None:
                return False, True
            same = parsed == int(key)
        else:
            return False, True
        return same, not same
    if type(key) is float:
        if _is_whole(value):
            if key != math.trunc(key):
                return False, True
            same = _go_int(key, "a number compared with a whole number") == int(value)
        elif type(value) is float:
            return key == value, key != value
        elif isinstance(value, str):
            found = _parsed_float(value)
            if found is None:
                return False, True
            return found == key, found != key
        else:
            return False, True
        return same, not same
    if isinstance(key, str):
        both = _durations(key, value)
        if both is not None:
            return both[0] == both[1], both[0] != both[1]
        amount = _quantity(key)
        if amount is not None and isinstance(value, str):
            other = _quantity(value)
            if value == "":
                # NotEquals asks the wildcard for an empty value; Equals says no, since nothing is no quantity.
                return False, not _wildcard(value, key)
            if other is None:
                return False, True
            return amount == other, amount != other
        if isinstance(value, str):
            same = _wildcard(value, key)
            return same, not same
        return False, True
    if isinstance(key, dict):
        if not isinstance(value, dict):
            return False, True
        same = _deep_equal(key, value)
        return same, not same
    if type(key) is list:
        if type(value) is not list:
            return False, True
        same = _deep_equal(key, value)
        return same, not same
    return False, False  # null, and what is no JSON: neither operator says yes


def _ordered(word: str, key: Any, value: Any) -> bool:
    """``NumericOperatorHandler``: numbers, durations, quantities."""
    compare = _ORDER[word]
    if isinstance(key, bool):
        return False
    if isinstance(key, str):
        both = _durations(key, value)
        if both is not None:
            return bool(compare(both[0], both[1]))
        if isinstance(value, str):
            mine, theirs = _quantity(key), None
            if mine is not None:
                theirs = _quantity(value)
            if mine is not None and theirs is not None:
                order = (mine.amount > theirs.amount) - (mine.amount < theirs.amount)
                return bool(compare(float(order), 0.0))
        as_float = _parsed_float(key)
        if as_float is None:
            if _SEMVER_LIKE.match(key):
                raise NotFollowed("an order of two versions (semver)")
            return False
        key = as_float
    if not _is_whole(key) and type(key) is not float:
        return False
    if _is_whole(value) or type(value) is float:
        return bool(compare(float(key), float(value)))
    if isinstance(value, str):
        both = _durations(key, value)
        if both is not None:
            return bool(compare(both[0], both[1]))
        found = _parsed_float(value)
        if found is None:
            whole = _parsed_int(value)
            if whole is None:
                return False
            found = float(whole)
        return bool(compare(float(key), found))
    return False


def _old_duration(said: str, key: Any, value: Any) -> bool:
    """``DurationOperatorHandler``: both sides as durations, a number as so many whole seconds."""

    def length(side: Any) -> int | None:
        if isinstance(side, str):
            return _duration(side)
        if _is_whole(side):
            return _wrap(int(side) * 1_000_000_000)
        return (
            _wrap(_go_int(side, "a number compared with a duration") * 1_000_000_000) if type(side) is float else None
        )

    mine = length(key)
    theirs = length(value) if mine is not None else None
    return mine is not None and theirs is not None and bool(_OLD_DURATIONS[said](mine, theirs))


def _sprint(value: Any) -> str | None:
    """``toElement``: a text, a number or a truth value as Go prints it (``%v``); None for what no text stands for."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if _is_whole(value):
        return str(int(value))
    if type(value) is float:
        if value == 0:
            return "-0" if math.copysign(1.0, value) < 0 else "0"
        if math.isnan(value) or math.isinf(value):
            return "NaN" if math.isnan(value) else "+Inf" if value > 0 else "-Inf"
        # ``%v`` is ``%g`` with the fewest digits that say the number, and turns to an exponent at 1e6 and below 1e-4.
        sign, figures, last = Decimal(repr(value)).as_tuple()
        digits = "".join(map(str, figures)).rstrip("0")
        power = len(figures) + int(last) - 1
        if -5 < power < 6:
            return format(Decimal(repr(value)).normalize(), "f")
        more = f".{digits[1:]}" if len(digits) > 1 else ""
        return f"{'-' if sign else ''}{digits[0]}{more}e{'-' if power < 0 else '+'}{abs(power):02d}"
    return None


def _either_way(a: str | None, b: str | None) -> bool:
    """``wildcardElements``: each may be the pattern of the other, and what no text stands for meets ``*`` alone."""
    if a is None or b is None:
        known = b if a is None else a
        return known is not None and known != "" and not known.strip("*")
    return _wildcard(a, b) or _wildcard(b, a)


def _within(text: str, span: re.Match[str]) -> bool:
    """A text held to a range such as ``1-10``. Followed where all three are plain quantities."""
    if text == span.group(0):
        return True  # ``pattern.Validate`` takes two equal texts for a match before it reads a range
    sides = [text, span.group(1), span.group(2)]
    if any(s != "0" and _duration(s) is not None for s in sides):
        raise NotFollowed("a range of durations in a set")
    amount, low, high = (_quantity(s) for s in sides)
    if low is None or high is None:
        raise NotFollowed("a range in a set whose ends are no quantities")
    if amount is None:
        return False
    return bool(low.amount <= amount.amount <= high.amount)


def _in_set(word: str, key: Any, value: Any) -> bool:
    """The operators In, AnyIn, AllIn and their negations (``pkg/engine/variables/operator``). They agree on a key
    that is one value. On a list they ask after each element or after any, and In and NotIn know no wildcard there."""
    negated = "not" in word
    exact = word in {"in", "notin"}
    _no_order(key, value)
    single = _sprint(key)
    if single is None and not _is_list(key):
        return False
    keys = [single] if single is not None else [_sprint(k) for k in key]
    choices: list[str | None] | None = None  # None: what is no set, where each operator and its negation say no
    if _is_list(value):
        choices = [_sprint(v) for v in value]
        if single is not None:
            return any(_either_way(v, single) for v in choices) != negated
    elif not isinstance(value, str):
        one = _sprint(value)
        if one is None:
            return False
        if single is not None:
            return _wildcard(one, single) != negated
        choices = [one]
    else:
        if single is not None and _wildcard(value, single):
            return not negated
        if single is None and len(keys) == 1 and keys[0] == value:
            return not negated
        span = None if exact else _RANGE.fullmatch(value)
        if span is not None:
            if single is not None:
                return _within(single, span) != negated
            if negated and word == "anynotin":
                raise NotFollowed("a list held to a range with AnyNotIn")
            hits = [_within(str(k) if k is not None else "", span) for k in keys]
            return any(hits) if word == "anyin" else all(hits) if word == "allin" else not any(hits)
        try:
            given = _texts_in(value)
        except ValueError:
            if exact and single is not None:
                return False  # a text that is no JSON is no set to In and NotIn
            choices = [value]
        else:
            if given is None:
                return False
            choices = list(given)
        if single is not None:
            return (single in choices) != negated
    alike = (lambda a, b: a is not None and a == b) if exact else _either_way
    found = [any(alike(k, v) for v in choices) for k in keys]
    if word in {"in", "allin"}:
        return all(found)
    if word == "anyin":
        return any(found)
    return not any(found) if word == "allnotin" else not all(found)


def _one_condition(condition: Any, sub: Callable[[Any], Any]) -> bool:
    if not isinstance(condition, dict):
        raise NotFollowed("a condition that is no map of key, operator and value")
    key, value = sub(read(condition.get("key"))), sub(read(condition.get("value")))
    word = str(condition.get("operator") or "").lower()
    for side in (key, value):
        _presentable(side)
    if word in {"equal", "equals"}:
        return _equal(key, value)[0]
    if word in {"notequal", "notequals"}:
        return _equal(key, value)[1]
    if word in _ORDER:
        return _ordered(word, key, value)
    if word in _SETS:
        return _in_set(word, key, value)
    if condition.get("operator") in _OLD_DURATIONS:
        return _old_duration(str(condition["operator"]), key, value)
    raise KyvernoError(f"failed to create handler for condition operator {str(condition.get('operator'))[:40]!r}")


def holds(conditions: Any, context: Any, operation: str = "", now: str | None = None, all_first: bool = False) -> bool:
    """Whether a block of Kyverno's conditions holds over the context: preconditions, or a cleanup's conditions.

    The block is a list of conditions, or a map of ``any`` and ``all``; none at all holds. Key and value are
    substituted as `substitute` does, and compared by Kyverno's operator in Kyverno's order, so an ``any`` that has
    held does not ask the condition after it. An error in a variable is `KyvernoError`: the rule ends in one.
    ``all_first`` is the order of a cleanup policy, which asks ``all`` before ``any`` and takes an empty ``any``
    for none."""

    def sub(value: Any) -> Any:
        return substitute(value, context, operation, now)

    if conditions is None:
        return True
    if isinstance(conditions, list):
        return all(_one_condition(c, sub) for c in conditions)
    if not isinstance(conditions, dict) or set(conditions) - {"any", "all"}:
        raise NotFollowed("conditions that are neither a list nor a map of any and all")
    some, every = conditions.get("any"), conditions.get("all")
    if not isinstance(some, list | None) or not isinstance(every, list | None):
        raise NotFollowed("conditions whose any or all is no list")
    if all_first:
        if not all(_one_condition(c, sub) for c in every or []):
            return False
        return not some or any(_one_condition(c, sub) for c in some)
    if some is not None and not some:
        raise NotFollowed("an empty any, which Kyverno reads as never or as always by how the policy reached it")
    met = True if some is None else any(_one_condition(c, sub) for c in some)
    return all(_one_condition(c, sub) for c in every or []) and met
