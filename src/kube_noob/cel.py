"""The Common Expression Language as the Kubernetes API server evaluates it for admission policies (G648).

A ValidatingAdmissionPolicy is decided inside the API server, so until now the only way to know what one does was to
apply it to a cluster and try. This evaluates the same expressions with nothing running: the parser and the evaluator
are here, with no dependency, and every function is the one the API server documents for admission.

Three things hold it up:

- **An error is an answer, and it is not "true".** A field that is not there, a key that is missing and a type that
  does not fit are errors, as they are on the server, where an error fails the validation under ``failurePolicy:
  Fail``. ``&&`` and ``||`` take an error on one side when the other side decides, as CEL defines.
- **What is not implemented is said.** A function this does not have, a text or a list longer than is followed, a
  failure of Python's own, and a value that is only known in a cluster (who is asking, what they are allowed to do)
  raise :class:`Unsupported`. The caller turns that into "not determined", never into a pass.
- **A regular expression is Go's.** ``matches``, ``find`` and ``findAll`` go to ``kube_noob.re2``, which reads Go's
  syntax and matches in time that grows with the text. Python's ``re`` reads another syntax and can run for ever.
- **It is held to the API server.** ``scripts/cel_kind_test.py`` gives the same expressions and objects to a real API
  server as a ValidatingAdmissionPolicy and compares the answers, and ``scripts/regexp_parity.py`` holds the regular
  expressions to Go itself.

Values are Python's own: ``None``, ``bool``, ``int``, ``float``, ``str``, ``list``, ``dict``, and a few small classes
for what Python has no word for (:class:`Uint`, :class:`Opt`, :class:`Quantity`, :class:`Url`, :class:`TypeOf`).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import itertools
import math
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from decimal import ROUND_HALF_EVEN, Decimal
from fractions import Fraction
from typing import Any

from kube_noob import re2
from kube_noob.errors import KubeNoobError

MAX_DEPTH = 200
MAX_SOURCE = 100_000
#: Steps one evaluation may take. The API server has a cost budget of its own; this only keeps a hostile expression
#: from running for ever.
MAX_STEPS = 2_000_000
#: The largest power of ten a quantity may be written with and still be followed. Kubernetes holds any; a number of
#: a hundred thousand digits is held here, and one of two thousand million is not.
MAX_EXPONENT = 100_000
#: Steps of matching and searching inside one expression: past them it is not said.
MAX_WORK = 12_000_000
_INT_MIN, _INT_MAX, _UINT_MAX = -(2**63), 2**63 - 1, 2**64 - 1
#: What Go's ``strings.TrimSpace`` takes away. Python's own list is longer by four control characters.
GO_SPACE = "\t\n\v\f\r \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000" + "".join(map(chr, range(0x2000, 0x200B)))


class CelSyntaxError(KubeNoobError):
    """The expression is not CEL. The API server refuses a policy that holds one."""


class CelError(Exception):
    """The evaluation failed as it does on the server: no such key, no such overload, division by zero."""


class Unsupported(Exception):
    """This evaluator cannot say what the server would. Never a pass."""


# -- values --------------------------------------------------------------------------------------------------------


class TooLarge(CelSyntaxError, Unsupported):
    """An expression longer or deeper than this reads. It may be CEL all the same: what it says is not known here."""


class Uint(int):
    """An unsigned integer (``1u``)."""


class Opt:
    """``optional.of(x)`` or ``optional.none()``."""

    __slots__ = ("has", "value")

    def __init__(self, has: bool, value: Any = None) -> None:
        self.has, self.value = has, value

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Opt) and self.has == other.has and (not self.has or _equal(self.value, other.value))

    def __hash__(self) -> int:
        return hash(self.has)


_NONE = Opt(False)


class TypeOf:
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name

    def __eq__(self, other: object) -> bool:
        return isinstance(other, TypeOf) and self.name == other.name

    def __hash__(self) -> int:
        return hash(self.name)


#: A suffix of a quantity -> (base, exponent), as ``k8s.io/apimachinery/pkg/api/resource`` reads them.
_SUFFIXES = {"": (10, 0), "n": (10, -9), "u": (10, -6), "m": (10, -3), "k": (10, 3), "M": (10, 6), "G": (10, 9),
             "T": (10, 12), "P": (10, 15), "E": (10, 18), "Ki": (2, 10), "Mi": (2, 20), "Gi": (2, 30), "Ti": (2, 40),
             "Pi": (2, 50), "Ei": (2, 60)}  # fmt: skip
_NANO = Fraction(1, 10**9)


class Quantity:
    """A resource quantity, read as ``resource.ParseQuantity`` reads it.

    The number alone does not say everything the API server's functions answer: a quantity it holds as a scaled 64-bit
    number (``scaled`` is the number and the power of ten) can be an integer, one it holds as a decimal never is, even
    ``7Ei``. A decimal is rounded away from zero to a billionth, and a binary one is capped at 2^63-1.
    """

    __slots__ = ("amount", "scaled")

    def __init__(self, text: Any) -> None:
        if not isinstance(text, str):
            raise CelError(f"no such overload: quantity({type_name(text)})")
        self.amount: Fraction
        self.scaled: tuple[int, int] | None
        self.amount, self.scaled = _quantity(text)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Quantity) and self.amount == other.amount

    def __hash__(self) -> int:
        return hash(self.amount)

    def whole(self) -> int | None:
        """The 64-bit integer the API server makes of it (``AsInt64``), or None where it makes none."""
        if self.scaled is None or self.scaled[1] < 0:
            return None
        value = self.scaled[0] * 10 ** self.scaled[1]
        return value if _INT_MIN <= value <= _INT_MAX else None


def _quantity(text: str) -> tuple[Fraction, tuple[int, int] | None]:
    wrong = CelError("quantities must match the regular expression '^([+-]?[0-9.]+)([eEinumkKMGTP]*[-+]?[0-9]*)$'")
    if not text:
        raise wrong
    m = re.fullmatch(r"([+-]?)([0-9]*)(?:(\.)([0-9]*))?([eEinumkKMGTP]*[-+]?[0-9]*)", text, re.ASCII)
    if m is None:
        raise wrong
    sign, num, dot, denom, suffix = m.group(1), m.group(2).lstrip("0"), m.group(3), m.group(4) or "", m.group(5)
    del dot
    num = num or "0"
    if suffix in _SUFFIXES:
        base, exponent = _SUFFIXES[suffix]
    elif len(suffix) > 1 and suffix[0] in "eE" and re.fullmatch(r"[+-]?[0-9]+", suffix[1:], re.ASCII):
        base, exponent = 10, int(suffix[1:])
        if not _INT_MIN <= exponent <= _INT_MAX:
            raise CelError("unable to parse quantity's suffix")
        if abs(exponent) > MAX_EXPONENT:
            raise Unsupported(f"a quantity with the exponent {exponent}")
    else:
        raise CelError("unable to parse quantity's suffix")
    negative = sign == "-"
    digits = len(num) + len(denom)
    if base == 10:
        precision, scale, mantissa = 18 - digits, exponent, 1
    elif not denom:
        precision, scale, mantissa = 15 - len(num) - int(exponent * 3 / 10) - 1, 0, 1 << exponent
    else:
        precision, scale, mantissa = -1, 0, 1
    if precision >= 0:
        scale -= len(denom)
        if scale >= -9:
            value = int(num + denom) * mantissa
            if value <= _INT_MAX:
                value = -value if negative else value
                return Fraction(value) * Fraction(10) ** scale, (value, scale)
    amount = Fraction(int(num + denom), 10 ** len(denom)) * Fraction(base) ** exponent
    if negative:
        amount = -amount
    if amount % _NANO:  # away from zero: who asks for some gets some
        steps = abs(amount) / _NANO
        amount = (steps.__ceil__()) * _NANO * (-1 if amount < 0 else 1)
    if base == 2 and amount > _INT_MAX:
        amount = Fraction(_INT_MAX)
    return amount, None


_HOST_REFUSED = re.compile(r"[\x00-\x20\x7f\"#%/<>?@\\^`{|}]")


class Url:
    """A URL as Go's ``url.ParseRequestURI`` takes it: an absolute path, ``*``, or anything with a scheme."""

    __slots__ = ("host", "path", "query", "scheme")

    def __init__(self, text: Any) -> None:
        if not isinstance(text, str):
            raise CelError(f"no such overload: url({type_name(text)})")
        bad = CelError(f"URL parse error during conversion from string: invalid URI {text[:80]!r}")
        if not text or re.search(r"[\x00-\x1f\x7f]", text):
            raise bad
        self.scheme = self.host = self.query = ""
        self.path = text
        if text == "*":
            return
        rest = text
        if not text.startswith("/"):
            m = re.match(r"([A-Za-z][A-Za-z0-9+.-]*):", text)
            if m is None:
                raise bad
            self.scheme, rest = m.group(1).lower(), text[m.end() :]
        rest, _, self.query = rest.partition("?")
        if self.scheme and not rest.startswith("/"):
            self.path = ""  # opaque, as mailto:someone
            return
        if self.scheme and rest.startswith("//"):
            authority, slash, tail = rest[2:].partition("/")
            rest = slash + tail
            user, at, host = authority.rpartition("@")
            if at and re.search(r"[^A-Za-z0-9\-._:~!$&'()*+,;=%@]", user):
                raise bad
            if host.startswith("["):
                if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](:[0-9]*)?", host):
                    if "]" not in host or "%" in host:
                        raise bad if "]" not in host else Unsupported("a URL with a zone in its address")
                    raise bad
            else:
                name, colon, port = host.partition(":")
                if (colon and not port.isascii()) or (colon and not re.fullmatch(r"[0-9]*", port)) or ":" in port:
                    raise bad
                if "%" in name:
                    raise Unsupported("a URL with an escape in its host")
                if _HOST_REFUSED.search(name):
                    raise bad
            self.host = host
        if re.search(r"%(?![0-9A-Fa-f]{2})", rest):
            raise bad
        self.path = rest

    def hostname(self) -> str:
        if self.host.startswith("["):
            return self.host[1 : self.host.index("]")]
        return self.host.partition(":")[0]

    def port(self) -> str:
        tail = self.host[self.host.index("]") + 1 :] if self.host.startswith("[") else self.host
        return tail.partition(":")[2]


class Duration(dt.timedelta):
    """A duration to the nanosecond, as Go and CEL keep it; Python's own stops at microseconds."""

    ns: int

    def __new__(cls, ns: int) -> Duration:
        made = super().__new__(cls, microseconds=ns // 1000)
        made.ns = ns
        return made

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Duration) and self.ns == other.ns

    def __hash__(self) -> int:
        return hash(self.ns)

    def __lt__(self, other: Any) -> bool:
        return bool(self.ns < other.ns)

    def __gt__(self, other: Any) -> bool:
        return bool(self.ns > other.ns)

    def __add__(self, other: Any) -> Any:
        if isinstance(other, Duration):
            total = self.ns + other.ns
            if not _INT_MIN <= total <= _INT_MAX:
                raise CelError("duration overflow")
            return Duration(total)
        return dt.timedelta(microseconds=self.ns // 1000) + other

    __radd__ = __add__

    def __sub__(self, other: Any) -> Any:
        if isinstance(other, Duration):
            return self + Duration(-other.ns)
        return NotImplemented


class Unknown:
    """A value that exists only in a cluster. Reading it is :class:`Unsupported`, with this as the reason."""

    __slots__ = ("why",)

    def __init__(self, why: str) -> None:
        self.why = why


class Lazy:
    """``variables``: each one is worked out when it is first read, and once."""

    def __init__(self, compute: Mapping[str, Callable[[], Any]]) -> None:
        self._compute, self._done, self._busy = compute, dict[str, Any](), set[str]()

    def __contains__(self, name: object) -> bool:
        return name in self._compute

    def get(self, name: str) -> Any:
        if name not in self._compute:
            raise CelError(f"no such key: {name}")
        if name not in self._done:
            if name in self._busy:
                raise CelError(f"variables.{name} refers to itself")
            self._busy.add(name)
            try:
                try:
                    self._done[name] = (True, self._compute[name]())
                except CelError as exc:  # the server keeps the error and gives it to every reader
                    self._done[name] = (False, exc)
            finally:
                self._busy.discard(name)
        ok, value = self._done[name]
        if not ok:
            raise CelError(str(value))
        return value


_TYPES = {
    "bool": "bool", "int": "int", "uint": "uint", "double": "double", "string": "string", "bytes": "bytes",
    "list": "list", "map": "map", "null_type": "null_type", "type": "type", "optional_type": "optional_type",
}  # fmt: skip


def type_name(v: Any) -> str:
    if isinstance(v, Unknown):
        raise Unsupported(v.why)
    if v is None:
        return "null_type"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, Uint):
        return "uint"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "double"
    if isinstance(v, str):
        return "string"
    if isinstance(v, bytes):
        return "bytes"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict | Lazy):
        return "map"
    if isinstance(v, Opt):
        return "optional_type"
    if isinstance(v, TypeOf):
        return "type"
    if isinstance(v, Quantity):
        return "kubernetes.Quantity"
    if isinstance(v, Url):
        return "kubernetes.URL"
    if isinstance(v, Duration):
        return "google.protobuf.Duration"
    if isinstance(v, dt.datetime):
        return "google.protobuf.Timestamp"
    raise Unsupported(f"a value of the Python type {type(v).__name__}")


def _number(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _equal(a: Any, b: Any) -> bool:
    if _number(a) and _number(b):
        return bool(a == b) and not (isinstance(a, float) and math.isnan(a))
    ta, tb = type_name(a), type_name(b)
    if ta != tb:
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_equal(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict):
        if {(isinstance(k, bool), k) for k in a} != {(isinstance(k, bool), k) for k in b}:
            return False  # true is no 1
        return all(_equal(v, b[k]) for k, v in a.items())
    if isinstance(a, Url):
        return (a.scheme, a.host, a.path, a.query) == (b.scheme, b.host, b.path, b.query)
    return bool(a == b)


def _compare(a: Any, b: Any) -> int:
    if _number(a) and _number(b):
        if (isinstance(a, float) and math.isnan(a)) or (isinstance(b, float) and math.isnan(b)):
            raise CelError("NaN values cannot be ordered")
        return int(a > b) - int(a < b)
    ta = type_name(a)
    if ta != type_name(b) or ta not in {"bool", "string", "bytes", "google.protobuf.Duration",
                                        "google.protobuf.Timestamp"}:  # fmt: skip
        raise CelError(f"no such overload: {ta} compared with {type_name(b)}")
    return int(a > b) - int(a < b)


# -- the text ------------------------------------------------------------------------------------------------------

_TOKEN = re.compile(
    r"""\s+|//[^\n]*
    |(?P<num>0[xX][0-9a-fA-F]+[uU]?|(?:\d+\.\d+(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+|\.\d+(?:[eE][+-]?\d+)?)|\d+[uU]?)
    |(?P<str>[bB]?[rR]?(?:\"\"\"(?:\\.|[^\\])*?\"\"\"|'''(?:\\.|[^\\])*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'))
    |(?P<id>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<op>\.\?|\[\?|&&|\|\||==|!=|<=|>=|[-+*/%<>!?:.,()\[\]{}])""",
    re.VERBOSE | re.DOTALL | re.ASCII,
)
_ESCAPES = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'",
            '"': '"', "`": "`", "?": "?"}  # fmt: skip
_RESERVED = frozenset({"as", "break", "const", "continue", "else", "for", "function", "if", "import", "let", "loop",
                       "package", "namespace", "return", "var", "void", "while"})  # fmt: skip
#: A macro -> {how many arguments it is given: how many of them, the first ones, are names}.
_MACROS: dict[str, dict[int, int]] = {
    "all": {2: 1, 3: 2}, "exists": {2: 1, 3: 2}, "exists_one": {2: 1}, "existsOne": {3: 2}, "filter": {2: 1},
    "map": {2: 1, 3: 1}, "optMap": {2: 1}, "optFlatMap": {2: 1}, "sortBy": {2: 1}, "transformList": {3: 2, 4: 2},
    "transformMap": {3: 2, 4: 2}, "transformMapEntry": {3: 2, 4: 2},
}  # fmt: skip
_NAMESPACES = frozenset({"optional", "lists", "sets", "strings", "base64", "jsonpatch"})
Node = tuple[Any, ...]


def _unquote(token: str) -> Any:
    prefix = token[: len(token) - len(token.lstrip("bBrR"))].lower()
    body = token[len(prefix) :]
    body = body[3:-3] if body[:3] in {'"""', "'''"} else body[1:-1]
    if "r" not in prefix:
        out, i = [], 0
        while i < len(body):
            c = body[i]
            if c != "\\":
                out.append(c)
                i += 1
                continue
            e = body[i + 1] if i + 1 < len(body) else ""
            if e in _ESCAPES:
                out.append(_ESCAPES[e])
                i += 2
            elif e in "xX" and re.fullmatch(r"[0-9a-fA-F]{2}", body[i + 2 : i + 4]):
                out.append(chr(int(body[i + 2 : i + 4], 16)))
                i += 4
            elif e == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", body[i + 2 : i + 6]):
                out.append(chr(int(body[i + 2 : i + 6], 16)))
                i += 6
            elif e == "U" and re.fullmatch(r"[0-9a-fA-F]{8}", body[i + 2 : i + 10]):
                if int(body[i + 2 : i + 10], 16) > 0x10FFFF:
                    raise CelSyntaxError("an escape past the last character there is")
                out.append(chr(int(body[i + 2 : i + 10], 16)))
                i += 10
            elif re.fullmatch(r"[0-3][0-7]{2}", body[i + 1 : i + 4]):
                out.append(chr(int(body[i + 1 : i + 4], 8)))
                i += 4
            else:
                raise CelSyntaxError(f"an escape CEL does not have: \\{e}")
        body = "".join(out)
    if "b" in prefix:
        raise Unsupported("a bytes literal")
    return body


class _Parser:
    def __init__(self, source: str) -> None:
        if len(source) > MAX_SOURCE:
            raise TooLarge("the expression is too long")
        self.tokens: list[tuple[str, str]] = []
        at = 0
        while at < len(source):
            m = _TOKEN.match(source, at)
            if m is None:
                raise CelSyntaxError(f"not CEL at character {at}: {source[at : at + 20]!r}")
            at = m.end()
            if m.lastgroup:
                self.tokens.append((m.lastgroup, m.group()))
        self.at, self.depth = 0, 0

    def peek(self) -> str:
        return self.tokens[self.at][1] if self.at < len(self.tokens) and self.tokens[self.at][0] == "op" else ""

    def take(self, op: str) -> bool:
        if self.peek() == op:
            self.at += 1
            return True
        return False

    def need(self, op: str) -> None:
        if not self.take(op):
            found = self.tokens[self.at][1] if self.at < len(self.tokens) else "the end"
            raise CelSyntaxError(f"expected {op!r} and found {found!r}")

    def parse(self) -> Node:
        out = self.expr()
        if self.at != len(self.tokens):
            raise CelSyntaxError(f"unexpected {self.tokens[self.at][1]!r}")
        return out

    def expr(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise TooLarge("the expression is nested too deeply")
        cond = self.or_()
        if self.take("?"):
            yes = self.or_()
            self.need(":")
            cond = ("cond", cond, yes, self.expr())
        self.depth -= 1
        return cond

    def or_(self) -> Node:
        left = self.and_()
        while self.take("||"):
            left = ("or", left, self.and_())
        return left

    def and_(self) -> Node:
        left = self.relation()
        while self.take("&&"):
            left = ("and", left, self.relation())
        return left

    def relation(self) -> Node:
        left = self.addition()
        while True:
            op = self.peek()
            if op in {"<", "<=", ">", ">=", "==", "!="}:
                self.at += 1
            elif self.at < len(self.tokens) and self.tokens[self.at] == ("id", "in"):
                self.at += 1
                op = "in"
            else:
                return left
            left = ("bin", op, left, self.addition())

    def addition(self) -> Node:
        left = self.multiplication()
        while (op := self.peek()) in {"+", "-"}:
            self.at += 1
            left = ("bin", op, left, self.multiplication())
        return left

    def multiplication(self) -> Node:
        left = self.unary()
        while (op := self.peek()) in {"*", "/", "%"}:
            self.at += 1
            left = ("bin", op, left, self.unary())
        return left

    def unary(self) -> Node:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise TooLarge("the expression is nested too deeply")
        if self.take("!"):
            out: Node = ("not", self.unary())
        elif self.take("-"):
            inner = self.unary()
            # `-9223372036854775808` is one literal: the number without the sign does not fit.
            out = ("lit", -inner[1]) if inner[0] == "lit" and type(inner[1]) in {int, float} else ("neg", inner)
        else:
            out = self.member()
        self.depth -= 1
        return out

    def args(self) -> list[Node]:
        out: list[Node] = []
        if self.take(")"):
            return out
        while True:
            out.append(self.expr())
            if self.take(")"):
                return out
            self.need(",")

    def call(self, name: str, target: Node | None) -> Node:
        args = self.args()
        if target is None and name == "has":
            if len(args) != 1 or args[0][0] != "sel" or args[0][3]:
                raise CelSyntaxError("has() takes one field selection, such as has(object.spec.field)")
            return ("has", args[0][1], args[0][2])
        if target is not None and name in _MACROS:
            bound = _MACROS[name].get(len(args))
            if bound and all(a[0] == "id" for a in args[:bound]):
                return ("macro", name, target, [a[1] for a in args[:bound]], args[bound:])
        return ("call", name, target, args)

    def member(self) -> Node:
        node = self.primary()
        while True:
            if self.take("."):
                name = self.identifier()
                node = self.call(name, node) if self.take("(") else ("sel", node, name, False)
            elif self.take(".?"):
                node = ("sel", node, self.identifier(), True)
            elif self.take("["):
                node = ("idx", node, self.expr(), False)
                self.need("]")
            elif self.take("[?"):
                node = ("idx", node, self.expr(), True)
                self.need("]")
            else:
                return node

    def json_patch(self) -> Node:
        """``JSONPatch{op: ..., path: ...}``, the one message a MutatingAdmissionPolicy writes: held as a map."""
        self.need("{")
        pairs: list[tuple[Node, Node, bool]] = []
        while not self.take("}"):
            name = self.identifier()
            if name not in {"op", "path", "from", "value"} or name in [p[0][1] for p in pairs]:
                raise CelSyntaxError(f"JSONPatch has no field {name!r}, or has it twice")
            self.need(":")
            pairs.append((("lit", name), self.expr(), False))
            if not self.take(","):
                self.need("}")
                break
        return ("map", pairs)

    def identifier(self) -> str:
        if self.at < len(self.tokens) and self.tokens[self.at][0] == "id":
            self.at += 1
            return self.tokens[self.at - 1][1]
        raise CelSyntaxError("expected a name")

    def primary(self) -> Node:
        if self.at >= len(self.tokens):
            raise CelSyntaxError("the expression ends too early")
        kind, text = self.tokens[self.at]
        if kind == "num":
            self.at += 1
            return ("lit", _numeral(text))
        if kind == "str":
            self.at += 1
            return ("lit", _unquote(text))
        if kind == "id":
            self.at += 1
            if text in {"true", "false"}:
                return ("lit", text == "true")
            if text == "null":
                return ("lit", None)
            if text in _RESERVED or text == "in":
                raise CelSyntaxError(f"{text!r} is a reserved word")
            if self.take("("):
                return self.call(text, None)
            if self.peek() == "{" and text == "JSONPatch":
                return self.json_patch()
            if self.peek() == "{":
                raise Unsupported("a message literal")
            return ("id", text)
        if self.take("."):  # a leading dot names the root scope, which is the only one here
            name = self.identifier()
            return self.call(name, None) if self.take("(") else ("id", name)
        if self.take("("):
            out = self.expr()
            self.need(")")
            return out
        if self.peek() in {"[", "[?"}:
            first = self.peek() == "[?"
            self.at += 1
            items: list[tuple[Node, bool]] = []
            while not self.take("]"):
                optional = self.take("?") or first
                first = False
                items.append((self.expr(), optional))
                if not self.take(","):
                    self.need("]")
                    break
            return ("list", items)
        if self.take("{"):
            pairs: list[tuple[Node, Node, bool]] = []
            while not self.take("}"):
                optional = self.take("?")
                key = self.expr()
                self.need(":")
                pairs.append((key, self.expr(), optional))
                if not self.take(","):
                    self.need("}")
                    break
            return ("map", pairs)
        raise CelSyntaxError(f"unexpected {text!r}")


def _numeral(text: str) -> Any:
    unsigned = text[-1] in "uU"
    digits = text[:-1] if unsigned else text
    if digits[:2].lower() == "0x":
        value = int(digits, 16)
    elif re.fullmatch(r"\d+", digits):
        value = int(digits)
    else:
        if math.isinf(float(digits)):
            raise CelSyntaxError("a number too large to hold")
        return float(digits)
    if unsigned:
        if value > _UINT_MAX:
            raise CelSyntaxError("an unsigned integer that does not fit 64 bits")
        return Uint(value)
    if value > _INT_MAX + 1:  # one more is allowed for the sake of the most negative number
        raise CelSyntaxError("an integer that does not fit 64 bits")
    return value


#: Trees already made, the one asked for last at the end. A tree takes some eight times the memory of its text, so what
#: is kept goes by the length of the texts and not by their number.
_MAX_PARSED = 8_000_000


class _Parsed:
    def __init__(self) -> None:
        self.trees: OrderedDict[str, Node] = OrderedDict()
        self.size = 0
        self.lock = threading.Lock()

    def get(self, source: str) -> Node | None:
        with self.lock:
            tree = self.trees.get(source)
            if tree is not None:
                self.trees.move_to_end(source)
            return tree

    def put(self, source: str, tree: Node) -> None:
        with self.lock:
            if source not in self.trees:
                self.trees[source] = tree
                self.size += len(source)
            while self.size > _MAX_PARSED and len(self.trees) > 1:
                self.size -= len(self.trees.popitem(last=False)[0])


_parsed = _Parsed()


def parse(source: str) -> Node:
    """The expression as a tree. :class:`CelSyntaxError` where the server would refuse the policy."""
    tree = _parsed.get(source)
    if tree is None:
        try:
            tree = _Parser(source).parse()
        except RecursionError as exc:
            raise TooLarge("the expression is nested too deeply") from exc
        _parsed.put(source, tree)
    return tree


# -- regular expressions -------------------------------------------------------------------------------------------

#: Text or a list longer than this is past what is followed here: the server's own budget ends well before it.
MAX_SIZE = 4_000_000


def _sized(n: int) -> None:
    if n > MAX_SIZE:
        raise Unsupported("a text or a list too long to follow here")


# -- evaluation ----------------------------------------------------------------------------------------------------


def _int(v: int) -> int:
    if not _INT_MIN <= v <= _INT_MAX:
        raise CelError("integer overflow")
    return v


def _uint(v: int) -> Uint:
    if not 0 <= v <= _UINT_MAX:
        raise CelError("unsigned integer overflow")
    return Uint(v)


_UNITS = {"ns": 1, "us": 10**3, "µs": 10**3, "μs": 10**3, "ms": 10**6, "s": 10**9, "m": 60 * 10**9, "h": 3600 * 10**9}
_TOO_LONG = CelError("invalid duration: it does not fit 64 bits of nanoseconds")


def _duration(text: Any) -> Duration:
    """Go's ``time.ParseDuration``, to the nanosecond: ``1h30m``, ``.5s``, ``1.h``, a bare ``0``, and nothing else."""
    if isinstance(text, Duration):
        return text
    if not isinstance(text, str):
        raise CelError(f"type conversion error from '{type_name(text)}' to 'google.protobuf.Duration'")
    wrong = CelError(f"invalid duration {text[:40]!r}")
    body = text[1:] if text[:1] in {"+", "-"} else text
    if body == "0":
        return Duration(0)
    if not body:
        raise wrong
    total = 0
    while body:
        m = re.match(r"([0-9]*)(?:\.([0-9]*))?", body, re.ASCII)
        whole, part = (m.group(1), m.group(2) or "") if m else ("", "")
        if not whole and not part:
            raise wrong
        body = body[m.end() if m else 0 :]
        u = re.match(r"[^.0-9]+", body)
        if u is None or u.group(0) not in _UNITS:
            raise wrong
        body = body[u.end() :]
        unit = _UNITS[u.group(0)]
        v = int(whole or "0")
        if v > (1 << 63) or v > (1 << 63) // unit:
            raise _TOO_LONG
        v *= unit
        if part:
            f, scale = 0, 1.0
            for digit in part:  # as Go's leadingFraction: digits past what 63 bits hold are dropped
                if f > ((1 << 63) - 1) // 10 or f * 10 + int(digit) > (1 << 63) - 1:
                    break
                f, scale = f * 10 + int(digit), scale * 10
            v += int(float(f) * (float(unit) / scale))
            if v > (1 << 63):
                raise _TOO_LONG
        total += v
        if total > (1 << 63):
            raise _TOO_LONG
    if text[:1] == "-":
        return Duration(-total)
    if total > (1 << 63) - 1:
        raise _TOO_LONG
    return Duration(total)


#: The times CEL holds, in seconds since 1970: the years 1 to 9999.
_FIRST_SECOND, _LAST_SECOND = -62135596800, 253402300799


def _timestamp(text: Any) -> dt.datetime:
    if isinstance(text, dt.datetime):
        return text
    if isinstance(text, int) and not isinstance(text, bool | Uint):  # seconds since 1970
        if not _FIRST_SECOND <= text <= _LAST_SECOND:
            raise CelError("timestamp overflow")
        return dt.datetime(1970, 1, 1, tzinfo=dt.UTC) + dt.timedelta(seconds=int(text))
    shape = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)"
    if not isinstance(text, str) or not re.fullmatch(shape, text, re.ASCII):
        raise CelError("timestamp: not an RFC 3339 time")
    finer = re.search(r"\.[0-9]{6}([0-9]{1,3})", text)
    if finer and finer.group(1).strip("0"):
        raise Unsupported("a time finer than a microsecond")
    try:
        whole = re.sub(r"(\.[0-9]{6})[0-9]+", r"\1", text.replace("Z", "+00:00"))
        made = dt.datetime.fromisoformat(whole)
    except ValueError as exc:
        raise CelError(f"timestamp: {exc}") from exc
    if not _FIRST_SECOND <= _to_int(made) <= _LAST_SECOND:
        raise CelError("timestamp overflow")
    return made


def _string(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(int(v))
    if isinstance(v, float):
        return _shortest(v)
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CelError("invalid UTF-8 in bytes") from exc
    if isinstance(v, Duration):  # its seconds as a float (Go's `Duration.Seconds`), so a long one loses nanoseconds
        whole, part = divmod(abs(v.ns), 10**9)
        text = format(Decimal(repr(float(whole) + float(part) / 1e9)), "f")
        return ("-" if v.ns < 0 else "") + (text.rstrip("0").rstrip(".") if "." in text else text) + "s"
    if isinstance(v, dt.datetime):  # in the zone it was written in
        away = round((v.utcoffset() or dt.timedelta()).total_seconds() / 60)
        zone = f"{'-' if away < 0 else '+'}{abs(away) // 60:02d}:{abs(away) % 60:02d}" if away else "Z"
        finer = f".{v.microsecond:06d}".rstrip("0") if v.microsecond else ""
        return f"{v.replace(microsecond=0, tzinfo=None).isoformat()}{finer}{zone}"
    raise CelError(f"no such overload: string({type_name(v)})")


def _to_int(v: Any) -> int:
    if isinstance(v, bool):
        raise CelError("no such overload: int(bool)")
    if isinstance(v, int):
        return _int(int(v))
    if isinstance(v, float):
        if math.isnan(v) or abs(v) >= 2.0**63:
            raise CelError("integer overflow")
        return int(v)
    if isinstance(v, str):
        if not re.fullmatch(r"[+-]?[0-9]+", v, re.ASCII) or len(v.lstrip("+-").lstrip("0")) > 19:
            raise CelError(f"type conversion error from 'string' to 'int': {v[:40]!r}")
        return _int(int(v))
    if isinstance(v, Duration):
        return v.ns
    if isinstance(v, dt.datetime):
        since = v - dt.datetime(1970, 1, 1, tzinfo=dt.UTC)
        return since.days * 86400 + since.seconds  # the second it is in, as Go's Unix() has it
    raise CelError(f"no such overload: int({type_name(v)})")


def _to_double(v: Any) -> float:
    if _number(v):
        return float(v)
    if isinstance(v, str):
        return _go_float(v)
    raise CelError(f"no such overload: double({type_name(v)})")


_DECIMAL = re.compile(r"[+-]?(?:[0-9_]+\.?[0-9_]*|\.[0-9_]+)(?:[eE][+-]?[0-9_]+)?")
_HEX = re.compile(r"[+-]?0[xX](?:[0-9a-fA-F_]+\.?[0-9a-fA-F_]*|\.[0-9a-fA-F_]+)[pP][+-]?[0-9_]+")


def _go_float(text: str) -> float:
    """Go's ``strconv.ParseFloat``: no spaces, ``inf`` and ``nan`` in any case, hexadecimal with its ``p``, an
    underscore only between digits, and an error where the number is too large to hold."""
    wrong = CelError(f"type conversion error from 'string' to 'double': {text[:40]!r}")
    body = text[1:] if text[:1] in {"+", "-"} else text
    if body.lower() in {"inf", "infinity"}:
        return -math.inf if text[:1] == "-" else math.inf
    if text.lower() == "nan":
        return math.nan
    is_hex = _HEX.fullmatch(text) is not None
    if not is_hex and (_DECIMAL.fullmatch(text) is None or not re.search(r"[0-9]", text.lower().partition("e")[0])):
        raise wrong
    if "_" in text:
        # An underscore stands between two digits, or between the 0x and a digit.
        marked = re.sub(r"(?i)^([+-]?)0x", r"\g<1>0", text) if is_hex else text
        digit = "[0-9a-fA-F]" if is_hex else "[0-9]"
        if re.search(rf"(?<!{digit})_|_(?!{digit})", marked):
            raise wrong
    plain = text.replace("_", "")
    try:
        value = float.fromhex(plain) if is_hex else float(plain)
    except (ValueError, OverflowError) as exc:
        raise wrong from exc
    if math.isinf(value):
        raise wrong  # too large to hold: Go says so, and Python would have said infinity
    return value


def _shortest(v: float) -> str:
    """Go's ``strconv.FormatFloat(v, 'g', -1, 64)``, which is what ``string(double)`` gives: the fewest digits that
    read back as the same number, and an exponent once the number has seven digits before its point."""
    if math.isnan(v):
        return "NaN"
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    sign = "-" if math.copysign(1.0, v) < 0 else ""
    if v == 0:
        return sign + "0"
    text = repr(abs(v)).lower()  # the fewest digits that read back as the same number
    body, _, shown = text.partition("e")
    whole, _, part = body.partition(".")
    whole, zeros = whole.lstrip("0"), len(part) - len(part.lstrip("0"))
    figures = (whole + part).lstrip("0").rstrip("0") or "0"
    point = (len(whole) if whole else -zeros) + int(shown or 0)
    exponent = point - 1
    if exponent < -4 or exponent >= 6:
        tail = figures[1:]
        return f"{sign}{figures[0]}{'.' + tail if tail else ''}e{'+' if exponent >= 0 else '-'}{abs(exponent):02d}"
    if point <= 0:
        return f"{sign}0.{'0' * -point}{figures}"
    if point >= len(figures):
        return f"{sign}{figures}{'0' * (point - len(figures))}"
    return f"{sign}{figures[:point]}.{figures[point:]}"


def _to_bool(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        if v in {"1", "t", "T", "true", "TRUE", "True"}:
            return True
        if v in {"0", "f", "F", "false", "FALSE", "False"}:
            return False
        raise CelError(f"bool: {v[:40]!r} is neither true nor false")
    raise CelError(f"no such overload: bool({type_name(v)})")


def _format(template: str, args: list[Any]) -> str:
    out, at, used = [], 0, 0
    for m in re.finditer(r"%(%|\.\d+[fe]|[sdfexXbo])", template):
        out.append(template[at : m.start()])
        at = m.end()
        spec = m.group(1)
        if spec == "%":
            out.append("%")
            continue
        if used >= len(args):
            raise CelError("format: more places than arguments")
        value = args[used]
        used += 1
        if spec == "s":
            if isinstance(value, list | dict | bytes):
                raise Unsupported("%s of a list, a map or bytes")
            out.append(_show(value))
        elif spec == "d" and _number(value) and not isinstance(value, float):
            out.append(str(int(value)))
        elif spec[-1] == "e":
            raise Unsupported("%e, which the API server writes with a multiplication sign and raised digits")
        elif spec[-1] == "f" and _number(value):
            digits = int(spec[1:-1]) if spec[0] == "." else 6
            if digits > 300 or not math.isfinite(float(value)):
                raise Unsupported("%f of a number that is not finite, or to more places than are followed here")
            short = f"{Decimal(repr(float(value))).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_EVEN):f}"
            exact = f"{Decimal(float(value)).quantize(Decimal(1).scaleb(-digits), ROUND_HALF_EVEN):f}"
            if short != exact:  # rounded from the digits as written or from the number as held: servers differ
                raise Unsupported("%f of a number that stands halfway between two answers")
            out.append(short)
        elif spec in "xX" and isinstance(value, int | str) and not isinstance(value, bool):
            text = value.encode().hex() if isinstance(value, str) else f"{int(value):x}"
            out.append(text.upper() if spec == "X" else text)
        elif spec == "b" and isinstance(value, int):
            out.append(("true" if value else "false") if isinstance(value, bool) else f"{int(value):b}")
        elif spec == "o" and isinstance(value, int) and not isinstance(value, bool):
            out.append(f"{int(value):o}")
        else:
            raise CelError(f"format: %{spec} does not take {type_name(value)}")
    return "".join(out) + template[at:]


def _show(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, list):
        return "[" + ", ".join(_show(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{_show(k)}: {_show(x)}" for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))) + "}"
    return _string(v)


class _Run:
    def __init__(self, names: Mapping[str, Any]) -> None:
        self.names, self.steps = names, 0
        self.meter = re2.Meter(MAX_WORK)

    def regex(self, how: Callable[..., Any], pattern: Any, text: Any, *more: Any) -> Any:
        """Go's ``regexp`` on the text: an error where Go refuses the pattern, *cannot say* where it is not followed."""
        if not isinstance(pattern, str) or not isinstance(text, str):
            raise CelError("no such overload: matches")
        try:
            return how(pattern, text, *more, meter=self.meter)
        except re2.Re2Error as exc:
            raise CelError(f"regular expression: {exc}: {pattern[:60]!r}") from exc
        except re2.Re2Unsupported as exc:
            raise Unsupported(f"a regular expression with {exc}: {pattern[:60]}") from exc

    # -- the tree

    def eval(self, n: Node) -> Any:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Unsupported("an expression that takes too many steps to evaluate here")
        kind = n[0]
        if kind == "lit":
            return n[1]
        if kind == "id":
            return self.name(n[1])
        if kind == "sel":
            return self.select(self.eval(n[1]), n[2], n[3])
        if kind == "idx":
            return self.index(self.eval(n[1]), self.eval(n[2]), n[3])
        if kind == "has":
            return self.has(self.eval(n[1]), n[2])
        if kind in {"and", "or"}:
            return self.logic(kind == "or", n[1], n[2])
        if kind == "not":
            value = self.eval(n[1])
            if not isinstance(value, bool):
                raise CelError(f"no such overload: !{type_name(value)}")
            return not value
        if kind == "neg":
            value = self.eval(n[1])
            if isinstance(value, bool | Uint) or not _number(value):
                raise CelError(f"no such overload: -{type_name(value)}")
            return -value if isinstance(value, float) else _int(-value)
        if kind == "cond":
            which = self.eval(n[1])
            if not isinstance(which, bool):
                raise CelError(f"no such overload: {type_name(which)} ? :")
            return self.eval(n[2] if which else n[3])
        if kind == "bin":
            return self.binary(n[1], self.eval(n[2]), self.eval(n[3]))
        if kind == "list":
            out = []
            for item, optional in n[1]:
                value = self.eval(item)
                if optional:
                    if not isinstance(value, Opt):
                        raise CelError("an optional element that is no optional")
                    if value.has:
                        out.append(value.value)
                else:
                    out.append(value)
            return out
        if kind == "map":
            pairs: dict[Any, Any] = {}
            for key_node, value_node, optional in n[1]:
                key, value = self.eval(key_node), self.eval(value_node)
                if isinstance(key, float | list | dict) or key is None:
                    raise CelError(f"unsupported key type: {type_name(key)}")
                if optional:
                    if not isinstance(value, Opt):
                        raise CelError("an optional entry that is no optional")
                    if not value.has:
                        continue
                    value = value.value
                if key in pairs:
                    if any(k == key and isinstance(k, bool) != isinstance(key, bool) for k in pairs):
                        raise Unsupported("a map with true or false beside 1 or 0 as keys")
                    raise CelError(f"a key twice in one map: {key!r}")
                pairs[key] = value
            return pairs
        if kind == "macro":
            return self.macro(n[1], n[2], n[3], n[4])
        if kind == "call":
            return self.call(n[1], n[2], n[3])
        raise Unsupported(f"the construct {kind}")

    def name(self, name: str) -> Any:
        if name in self.names:
            value = self.names[name]
            if isinstance(value, Unknown):
                raise Unsupported(value.why)
            return value
        if name in _TYPES:
            return TypeOf(_TYPES[name])
        if name == "google":
            return {"protobuf": {"Duration": TypeOf("google.protobuf.Duration"),
                                 "Timestamp": TypeOf("google.protobuf.Timestamp")}}  # fmt: skip
        raise CelError(f"undeclared reference to {name!r}")

    def select(self, value: Any, field: str, optional: bool) -> Any:
        if isinstance(value, Opt):
            if not value.has:
                return _NONE
            value, optional = value.value, True
        if isinstance(value, Lazy):
            if optional:
                return Opt(True, value.get(field)) if field in value else _NONE
            return value.get(field)
        if not isinstance(value, dict):
            if optional and not isinstance(value, list):
                return _NONE  # a.?b.?c where b is null, a number or a text: nothing there, and no error
            if isinstance(value, list):
                raise CelError("unsupported index type 'string' in list")
            raise CelError(f"no such key: {field} (in a {type_name(value)})")
        if field not in value:
            if optional:
                return _NONE
            raise CelError(f"no such key: {field}")
        found = value[field]
        if isinstance(found, Unknown):
            raise Unsupported(found.why)
        return Opt(True, found) if optional else found

    def has(self, value: Any, field: str) -> bool:
        if isinstance(value, Opt):  # has(a.?b.c)
            return value.has and self.has(value.value, field)
        if isinstance(value, Lazy):
            return field in value
        if isinstance(value, list):
            raise CelError("unsupported index type 'string' in list")
        if not isinstance(value, dict):
            return False  # has(x.field) of a text, a number or null is false on the API server, not an error
        if isinstance(value.get(field), Unknown):
            raise Unsupported(value[field].why)
        return field in value

    def index(self, value: Any, key: Any, optional: bool) -> Any:
        if isinstance(value, Opt):
            if not value.has:
                return _NONE
            value, optional = value.value, True
        if isinstance(value, list):
            if isinstance(key, float) and key == int(key):
                key = int(key)
            if isinstance(key, bool) or not isinstance(key, int):
                raise CelError(f"no such overload: list[{type_name(key)}]")
            if not 0 <= key < len(value):
                if optional:
                    return _NONE
                raise CelError(f"index out of bounds: {key}")
            return Opt(True, value[key]) if optional else value[key]
        if isinstance(value, Lazy) and isinstance(key, str):
            return self.select(value, key, optional)
        if isinstance(value, dict):
            if isinstance(key, float) and key == int(key):
                key = int(key)
            if isinstance(key, bool):
                found = next((k for k in value if isinstance(k, bool) and k == key), _MISSING)
            elif isinstance(key, int):
                found = next((k for k in value if _number(k) and k == key), _MISSING)
            elif isinstance(key, str):
                found = key if key in value else _MISSING
            else:
                raise CelError(f"unsupported key type: {type_name(key)}")
            if found is _MISSING:
                if optional:
                    return _NONE
                raise CelError(f"no such key: {key}")
            item = value[found]
            if isinstance(item, Unknown):
                raise Unsupported(item.why)
            return Opt(True, item) if optional else item
        raise CelError(f"no such overload: {type_name(value)}[{type_name(key)}]")

    def logic(self, is_or: bool, left: Node, right: Node) -> bool:
        """`false && error` is false, `true || error` is true, and so on either side."""
        failed: CelError | None = None
        for side in (left, right):
            try:
                value = self.eval(side)
            except CelError as exc:
                failed = failed or exc
                continue
            if not isinstance(value, bool):
                failed = failed or CelError(f"no such overload: {type_name(value)} in a logical expression")
            elif value is is_or:
                return is_or
        if failed is not None:
            raise failed
        return not is_or

    def binary(self, op: str, a: Any, b: Any) -> Any:
        if op == "==":
            return _equal(a, b)
        if op == "!=":
            return not _equal(a, b)
        if op in {"<", "<=", ">", ">="}:
            c = _compare(a, b)
            return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0}[op]
        if op == "in":
            if isinstance(b, list):
                return any(_equal(a, x) for x in b)
            if isinstance(b, Lazy):
                return a in b
            if isinstance(b, dict):
                if isinstance(a, list | dict):
                    raise CelError(f"unsupported key type: {type_name(a)}")
                return any(_equal(a, k) for k in b) if _number(a) or isinstance(a, bool) else a in b
            raise CelError(f"no such overload: in {type_name(b)}")
        return self.arithmetic(op, a, b)

    def arithmetic(self, op: str, a: Any, b: Any) -> Any:
        ta, tb = type_name(a), type_name(b)
        if ta != tb:
            if {ta, tb} == {"google.protobuf.Timestamp", "google.protobuf.Duration"} and op in "+-":
                when, span = (a, b) if ta == "google.protobuf.Timestamp" else (b, a)
                if op == "+" or ta == "google.protobuf.Timestamp":
                    if span.ns % 1000:
                        raise Unsupported("a time moved by less than a microsecond")
                    return when + dt.timedelta(microseconds=(span.ns if op == "+" else -span.ns) // 1000)
            raise CelError(f"no such overload: {ta} {op} {tb}")
        if ta == "int":
            if op in "/%" and b == 0:
                raise CelError("division by zero" if op == "/" else "modulus by zero")
            if op == "/":
                return _int(abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1))
            if op == "%":
                if a == _INT_MIN and b == -1:
                    raise CelError("integer overflow")
                return _int(abs(a) % abs(b) * (1 if a >= 0 else -1))
            return _int({"+": a + b, "-": a - b, "*": a * b}[op])
        if ta == "uint":
            if op in "/%" and b == 0:
                raise CelError("division by zero" if op == "/" else "modulus by zero")
            return _uint({"+": a + b, "-": a - b, "*": a * b, "/": a // b if b else 0, "%": a % b if b else 0}[op])
        if ta == "double" and op != "%":
            if op == "/":
                if b == 0:
                    return math.nan if a == 0 or math.isnan(a) else math.copysign(math.inf, a) * math.copysign(1, b)
                return a / b
            return float({"+": a + b, "-": a - b, "*": a * b}[op])
        if op == "+" and ta in {"string", "list", "bytes", "google.protobuf.Duration"}:
            if ta != "google.protobuf.Duration":
                _sized(len(a) + len(b))
            return a + b
        if op == "-" and ta == "google.protobuf.Duration":
            return a - b
        if op == "-" and ta == "google.protobuf.Timestamp":
            apart = a - b
            return Duration((apart.days * 86400 + apart.seconds) * 10**9 + apart.microseconds * 1000)
        raise CelError(f"no such overload: {ta} {op} {tb}")

    # -- macros

    def bound(self, names: list[str], values: tuple[Any, ...], body: Node) -> Any:
        saved = self.names
        self.names = {**saved, **dict(zip(names, values, strict=True))}
        try:
            return self.eval(body)
        finally:
            self.names = saved

    def items(self, value: Any, names: list[str]) -> Iterator[tuple[Any, ...]]:
        if isinstance(value, list):
            for i, x in enumerate(value):
                yield (i, x) if len(names) == 2 else (x,)
        elif isinstance(value, dict):
            for k, x in value.items():
                yield (k, x) if len(names) == 2 else (k,)
        else:
            raise CelError(f"no such overload: a comprehension over a {type_name(value)}")

    def macro(self, name: str, target: Node, names: list[str], bodies: list[Node]) -> Any:
        value = self.eval(target)
        if name in {"optMap", "optFlatMap"}:
            if not isinstance(value, Opt) or len(names) != 1 or len(bodies) != 1:
                raise CelError(f"no such overload: {name}")
            if not value.has:
                return _NONE
            out = self.bound(names, (value.value,), bodies[0])
            if name == "optMap":
                return Opt(True, out)
            if not isinstance(out, Opt):
                raise CelError("optFlatMap: the expression gives no optional")
            return out
        if name == "sortBy":
            if not isinstance(value, list):
                raise CelError(f"no such overload: sortBy over a {type_name(value)}")
            keyed = [(self.bound(names, (x,), bodies[0]), x) for x in value]
            return [x for _, x in _sorted([k for k, _ in keyed], keyed)]
        if name in {"all", "exists"}:
            if len(bodies) != 1:
                raise CelError(f"no such overload: {name}")
            wanted = name == "exists"
            failed: CelError | None = None
            for item in self.items(value, names):
                try:
                    got = self.bound(names, item, bodies[0])
                except CelError as exc:
                    failed = failed or exc
                    continue
                if not isinstance(got, bool):
                    failed = failed or CelError(f"no such overload: {name} over a {type_name(got)}")
                elif got is wanted:
                    return wanted
            if failed is not None:
                raise failed
            return not wanted
        if name in {"exists_one", "existsOne"}:
            count = 0
            for item in self.items(value, names):  # an error here is an error: nothing is taken in
                got = self.bound(names, item, bodies[0])
                if not isinstance(got, bool):
                    raise CelError("no such overload: exists_one over a value that is no bool")
                count += got
            return count == 1
        if name == "filter":
            kept = []
            for item in self.items(value, names):
                got = self.bound(names, item, bodies[0])
                if not isinstance(got, bool):
                    raise CelError("no such overload: filter over a value that is no bool")
                if got:
                    kept.append(item[0])
            return kept
        if name in {"map", "transformList"}:
            made = []
            for item in self.items(value, names):
                if len(bodies) == 2:
                    keep = self.bound(names, item, bodies[0])
                    if not isinstance(keep, bool):
                        raise CelError("no such overload: map with a filter that is no bool")
                    if not keep:
                        continue
                made.append(self.bound(names, item, bodies[-1]))
            return made
        if name in {"transformMap", "transformMapEntry"} and len(names) == 2 and isinstance(value, dict | list):
            pairs: dict[Any, Any] = {}
            for item in self.items(value, names):
                if len(bodies) == 2 and self.bound(names, item, bodies[0]) is not True:
                    continue
                made_here = self.bound(names, item, bodies[-1])
                if name == "transformMap":
                    pairs[item[0]] = made_here
                    continue
                if not isinstance(made_here, dict):
                    raise CelError("transformMapEntry: the expression gives no map")
                for k, v in made_here.items():
                    if k in pairs:
                        raise CelError(f"insert failed: key {k!r} already exists")
                    pairs[k] = v
            return pairs
        raise CelError(f"no such overload: {name}")

    # -- functions

    def call(self, name: str, target: Node | None, arg_nodes: list[Node]) -> Any:
        if target is not None and target[0] == "id" and target[1] in _NAMESPACES and target[1] not in self.names:
            return self.namespaced(f"{target[1]}.{name}", [self.eval(a) for a in arg_nodes])
        args = [self.eval(a) for a in arg_nodes]
        if target is None:
            return self.function(name, args)
        return self.method(name, self.eval(target), args)

    def namespaced(self, name: str, args: list[Any]) -> Any:
        if name == "optional.of" and len(args) == 1:
            return Opt(True, args[0])
        if name == "optional.none" and not args:
            return _NONE
        if name == "optional.ofNonZeroValue" and len(args) == 1:
            v = args[0]
            zero = v is None or v is False or (_number(v) and v == 0) or (isinstance(v, str | list | dict) and not v)
            return _NONE if zero else Opt(True, v)
        if name == "jsonpatch.escapeKey" and len(args) == 1 and isinstance(args[0], str):
            return args[0].replace("~", "~0").replace("/", "~1")
        if name == "strings.quote" and len(args) == 1 and isinstance(args[0], str):
            return '"' + args[0].replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'
        if name == "lists.range" and len(args) == 1 and type(args[0]) is int:
            _sized(args[0])
            return list(range(args[0]))
        if name in {"sets.contains", "sets.intersects", "sets.equivalent"} and len(args) == 2:
            a, b = args
            if not isinstance(a, list) or not isinstance(b, list):
                raise CelError(f"no such overload: {name}")
            inside = [any(_equal(x, y) for y in a) for x in b]
            if name == "sets.contains":
                return all(inside)
            if name == "sets.intersects":
                return any(inside)
            return all(inside) and all(any(_equal(x, y) for y in b) for x in a)
        raise Unsupported(f"the function {name}")

    def function(self, name: str, args: list[Any]) -> Any:
        one = args[0] if len(args) == 1 else _MISSING
        if one is not _MISSING:
            if name == "size":
                return self.method("size", one, [])
            if name == "int":
                return _to_int(one)
            if name == "uint":
                if isinstance(one, float) and (math.isnan(one) or one < 0 or one >= 2.0**64):
                    raise CelError("unsigned integer overflow")
                if isinstance(one, str) and (not re.fullmatch(r"[0-9]+", one) or len(one.lstrip("0")) > 20):
                    raise CelError(f"type conversion error from 'string' to 'uint': {one[:40]!r}")
                if isinstance(one, bool) or not isinstance(one, int | float | str):
                    raise CelError(f"no such overload: uint({type_name(one)})")
                return _uint(int(one))
            if name == "double":
                return _to_double(one)
            if name == "string":
                return _string(one)
            if name == "bool":
                return _to_bool(one)
            if name == "type":
                return TypeOf(type_name(one))
            if name == "dyn":
                return one
            if name == "duration":
                return _duration(one)
            if name == "timestamp":
                return _timestamp(one)
            if name == "quantity":
                return Quantity(one)
            if name == "isQuantity":
                if not isinstance(one, str):
                    raise CelError(f"no such overload: isQuantity({type_name(one)})")
                return _works(Quantity, one)
            if name == "url":
                return Url(one)
            if name == "isURL":
                if not isinstance(one, str):
                    raise CelError(f"no such overload: isURL({type_name(one)})")
                return _works(Url, one)
        if name in {"matches", "contains", "startsWith", "endsWith"} and len(args) == 2:
            return self.method(name, args[0], [args[1]])
        raise Unsupported(f"the function {name}")

    def method(self, name: str, value: Any, args: list[Any]) -> Any:
        if isinstance(value, Opt):
            if name == "hasValue" and not args:
                return value.has
            if name == "value" and not args:
                if not value.has:
                    raise CelError("optional.none() dereference")
                return value.value
            if name == "orValue" and len(args) == 1:
                return value.value if value.has else args[0]
            if name == "or" and len(args) == 1 and isinstance(args[0], Opt):
                return value if value.has else args[0]
            raise CelError(f"no such overload: optional.{name}")
        if name == "orValue" and len(args) == 1:
            return value  # of a value that is no optional, the API server gives the value itself
        if name in {"hasValue", "value"} and not args:
            raise CelError(f"no such overload: {name}({type_name(value)})")
        if isinstance(value, str):
            return self.string_method(name, value, args)
        if isinstance(value, list):
            return self.list_method(name, value, args)
        if isinstance(value, dict | Lazy) and name == "size" and not args:
            return len(value) if isinstance(value, dict) else len(value._compute)
        if isinstance(value, Quantity):
            return self.quantity_method(name, value, args)
        if isinstance(value, Url) and not args:
            got = {"getScheme": value.scheme, "getHost": value.host, "getHostname": value.hostname(),
                   "getPort": value.port(), "getEscapedPath": value.path}.get(name)  # fmt: skip
            if got is not None:
                return got
        if isinstance(value, Duration) and not args:
            per = {"getHours": 3600 * 10**9, "getMinutes": 60 * 10**9, "getSeconds": 10**9, "getMilliseconds": 10**6}
            if name in per:  # each is the whole duration in that unit, cut toward zero
                return abs(value.ns) // per[name] * (-1 if value.ns < 0 else 1)
        if isinstance(value, dt.datetime) and not args:
            utc = value.astimezone(dt.UTC)
            parts = {"getFullYear": utc.year, "getMonth": utc.month - 1, "getDate": utc.day,
                     "getDayOfMonth": utc.day - 1, "getHours": utc.hour, "getMinutes": utc.minute,
                     "getSeconds": utc.second, "getDayOfWeek": (utc.weekday() + 1) % 7,
                     "getDayOfYear": utc.timetuple().tm_yday - 1}  # fmt: skip
            if name in parts:
                return parts[name]
        if isinstance(value, dict | bool | int | float | bytes) or value is None:
            raise CelError(f"no such overload: {type_name(value)}.{name}")
        raise Unsupported(f"the function {name} of a {type_name(value)}")

    def string_method(self, name: str, s: str, args: list[Any]) -> Any:
        texts = all(isinstance(a, str) for a in args)
        if len(args) == 1 and texts:
            a = args[0]
            if name == "contains":
                return a in s
            if name == "startsWith":
                return s.startswith(a)
            if name == "endsWith":
                return s.endswith(a)
            if name == "matches":
                return self.regex(re2.matches, a, s)
            if name == "find":
                return self.regex(re2.find, a, s) or ""
            if name == "findAll":
                return self.regex(re2.find_all, a, s)
            if name == "split":
                return s.split(a) if a else list(s)
            if name == "indexOf":
                return s.find(a)
            if name == "lastIndexOf":
                return s.rfind(a)
        if not args:
            if name == "size":
                return len(s)
            if name == "lowerAscii":
                return "".join(c.lower() if c.isascii() else c for c in s)
            if name == "upperAscii":
                return "".join(c.upper() if c.isascii() else c for c in s)
            if name == "trim":
                return s.strip(GO_SPACE)
            if name == "reverse":
                raise CelError("no such overload: string.reverse")  # the API server reverses lists only
        if name == "replace" and len(args) in {2, 3} and all(isinstance(a, str) for a in args[:2]):
            count = args[2] if len(args) == 3 else -1
            if type(count) is not int:
                raise CelError("no such overload: replace")
            turns = s.count(args[0]) if args[0] else len(s) + 1
            _sized(len(s) + (turns if count < 0 else min(turns, count)) * max(0, len(args[1]) - len(args[0])))
            return s.replace(args[0], args[1], count)
        if name == "split" and len(args) == 2 and isinstance(args[0], str) and type(args[1]) is int:
            limit = args[1]
            if limit == 0:
                return []
            if not args[0]:  # Go cuts after each character, and the last piece is what is left
                return list(s) if limit < 0 or limit >= len(s) else [*s[: limit - 1], s[limit - 1 :]]
            return s.split(args[0], limit - 1) if limit > 0 else s.split(args[0])
        if name == "substring" and len(args) in {1, 2} and all(type(a) is int for a in args):
            start, end = args[0], args[1] if len(args) == 2 else len(s)
            if not 0 <= start <= end <= len(s):
                raise CelError("substring: index out of range")
            return s[start:end]
        if name == "charAt" and len(args) == 1 and type(args[0]) is int:
            if not 0 <= args[0] <= len(s):
                raise CelError("charAt: index out of range")
            return s[args[0] : args[0] + 1]
        if name in {"indexOf", "lastIndexOf"} and len(args) == 2 and isinstance(args[0], str) and type(args[1]) is int:
            if args[1] > len(s) or (args[1] == len(s) and args[0]):
                raise Unsupported(f"{name} from past the end of the text, which API servers do not answer alike")
            if args[1] < 0:
                raise CelError(f"{name}: index out of range")
            return s.find(args[0], args[1]) if name == "indexOf" else s.rfind(args[0], 0, args[1] + len(args[0]))
        if name == "findAll" and len(args) == 2 and isinstance(args[0], str) and type(args[1]) is int:
            return self.regex(re2.find_all, args[0], s, args[1])
        if name == "format" and len(args) == 1 and isinstance(args[0], list):
            return _format(s, args[0])
        if name in {"contains", "startsWith", "endsWith", "matches", "find", "findAll", "split", "size", "replace",
                    "substring", "charAt", "indexOf", "lastIndexOf", "lowerAscii", "upperAscii", "trim", "reverse",
                    "format"}:  # fmt: skip
            raise CelError(f"no such overload: string.{name}")
        raise Unsupported(f"the function {name} of a string")

    def list_method(self, name: str, items: list[Any], args: list[Any]) -> Any:
        if name == "size" and not args:
            return len(items)
        if name == "join" and len(args) <= 1:
            if not all(isinstance(x, str) for x in [*items, *args]):
                raise CelError("no such overload: join")
            return (args[0] if args else "").join(items)
        if name == "isSorted" and not args:
            return all(_compare(a, b) <= 0 for a, b in itertools.pairwise(items))
        if name in {"min", "max"} and not args:
            if not items:
                raise CelError(f"{name} called on empty list")
            best = items[0]
            for x in items[1:]:
                if (_compare(x, best) > 0) == (name == "max") and not _equal(x, best):
                    best = x
            return best
        if name == "sum" and not args:
            total: Any = 0
            for i, x in enumerate(items):
                total = x if i == 0 else self.arithmetic("+", total, x)
            return total
        if name in {"indexOf", "lastIndexOf"} and len(args) == 1:
            where = [i for i, x in enumerate(items) if _equal(x, args[0])]
            return (where[0] if name == "indexOf" else where[-1]) if where else -1
        if name == "reverse" and not args:
            return items[::-1]
        if name == "distinct" and not args:
            seen: list[Any] = []
            for x in items:
                if not any(_equal(x, y) for y in seen):
                    seen.append(x)
            return seen
        if name == "flatten" and not args:
            flat: list[Any] = []
            for x in items:
                flat.extend(x) if isinstance(x, list) else flat.append(x)
            return flat
        if name == "slice" and len(args) == 2 and all(type(a) is int for a in args):
            if not 0 <= args[0] <= args[1] <= len(items):
                raise CelError("slice: index out of range")
            return items[args[0] : args[1]]
        if name in {"first", "last"} and not args:
            return Opt(True, items[0 if name == "first" else -1]) if items else _NONE
        if name == "sort" and not args:
            import functools

            return sorted(items, key=functools.cmp_to_key(_compare))
        if name == "contains" and len(args) == 1:
            raise CelError("no such overload: list.contains (use `in`)")
        raise Unsupported(f"the function {name} of a list")

    def quantity_method(self, name: str, q: Quantity, args: list[Any]) -> Any:
        if len(args) == 1 and isinstance(args[0], Quantity):
            other = args[0].amount
            if name == "isLessThan":
                return q.amount < other
            if name == "isGreaterThan":
                return q.amount > other
            if name == "compareTo":
                return (q.amount > other) - (q.amount < other)
            if name in {"add", "sub"}:
                return _sum(q, args[0], -1 if name == "sub" else 1)
        if len(args) == 1 and type(args[0]) is int and name in {"add", "sub"}:
            return _sum(q, Quantity(str(args[0])), -1 if name == "sub" else 1)
        if not args:
            if name == "isInteger":
                return q.whole() is not None
            if name == "asInteger":
                whole = q.whole()
                if whole is None:
                    raise CelError("cannot convert value to integer")
                return whole
            if name == "asApproximateFloat":
                return float(q.amount)
        raise CelError(f"no such overload: quantity.{name}")


def _sum(a: Quantity, b: Quantity, sign: int) -> Quantity:
    """``Quantity.Add``: two scaled numbers stay one, at the finer scale, while the sum fits 64 bits."""
    out = Quantity("0")
    out.amount = a.amount + sign * b.amount
    out.scaled = None
    if a.scaled is not None and b.scaled is not None:
        (av, ascale), (bv, bscale) = a.scaled, (sign * b.scaled[0], b.scaled[1])
        if bv == 0:
            out.scaled = a.scaled
        elif av == 0:
            out.scaled = (bv, bscale)
        else:
            scale = min(ascale, bscale)
            av, bv = av * 10 ** (ascale - scale), bv * 10 ** (bscale - scale)
            if all(_INT_MIN <= n <= _INT_MAX for n in (av, bv, av + bv)):
                out.scaled = (av + bv, scale)
    return out


def _sorted(keys: list[Any], items: list[Any]) -> list[Any]:
    kinds = {type_name(k) for k in keys}
    ordered = {"int", "uint", "double", "string", "bool", "bytes"} | {
        "google.protobuf.Duration",
        "google.protobuf.Timestamp",
    }
    if keys and (len(kinds) > 1 or not kinds <= ordered):
        raise CelError("no such overload: a list that cannot be put in order")
    return [x for _, x in sorted(zip(keys, items, strict=True), key=lambda kv: kv[0])]


_MISSING: Any = object()


def _works(make: Callable[[Any], Any], value: Any) -> bool:
    try:
        make(value)
    except CelError:
        return False
    return True


def duration(text: str) -> Duration:
    """Go's ``time.ParseDuration``; a :class:`CelError` where Go has an error."""
    return _duration(text)


def evaluate(source: str, names: Mapping[str, Any]) -> Any:
    """The value of the expression. Raises :class:`CelError` where the server's evaluation fails, :class:`Unsupported`
    where this cannot say, and :class:`CelSyntaxError` where the expression is not CEL."""
    tree = parse(source)
    try:
        return _Run(names).eval(tree)
    except RecursionError as exc:
        raise Unsupported("an expression nested too deeply to evaluate here") from exc
    except (OverflowError, ZeroDivisionError, ArithmeticError) as exc:
        raise CelError(f"arithmetic: {exc}") from exc
    except (ValueError, TypeError, IndexError, KeyError, AttributeError, MemoryError) as exc:
        # Python's own failure is no answer of the server's. It is said as what it is: not known.
        raise Unsupported(f"something this reader does not follow ({type(exc).__name__})") from exc


#: What an API server works out when it stores a policy where the argument is a constant (`decOptimize` in cel-go's
#: interpreter/decorators.go), whether or not the expression would ever get that far.
_FOLDED = {"bool", "bytes", "double", "duration", "dyn", "int", "string", "timestamp", "type", "uint"}
#: Its patterns are read then too, where they are constants.
_PATTERNS = {"matches", "find", "findAll"}
_NO_CONSTANT = object()


def constant_fault(source: str) -> str:
    """Why an API server would not store the expression for a constant in it, or nothing.

    It works out the conversions of constants while it stores a policy, and reads the constant patterns, also in a
    branch no object ever takes: ``false ? int(1e21) : 0`` is an expression it refuses."""
    tree = parse(source)
    run = _Run({})

    def constant(n: Any) -> Any:
        """The constant a node is, or that it is none. Raises for one that cannot be worked out."""
        if not isinstance(n, tuple):
            for x in n if isinstance(n, list) else ():
                constant(x)
            return _NO_CONSTANT
        kind = n[0]
        if kind == "lit":
            return n[1]
        if kind == "list":
            items = [(constant(x), optional) for x, optional in n[1]]
            return _NO_CONSTANT if any(x is _NO_CONSTANT or o for x, o in items) else [x for x, _ in items]
        if kind == "map":
            for k, v, _ in n[1]:
                constant(k)
                constant(v)
            return _NO_CONSTANT
        if kind == "call":
            name, target, args = n[1], n[2], n[3]
            if target is not None:
                constant(target)
            given = [constant(a) for a in args]
            if target is None and name in _FOLDED and len(given) == 1 and given[0] is not _NO_CONSTANT:
                try:
                    return run.eval(("call", name, None, [("lit", given[0])]))
                except Unsupported:
                    return _NO_CONSTANT
            pattern = given[0] if target is not None and given else given[1] if len(given) > 1 else None
            if name in _PATTERNS and isinstance(pattern, str):
                with contextlib.suppress(Unsupported):
                    run.eval(("call", "matches", ("lit", ""), [("lit", pattern)]))
            return _NO_CONSTANT
        for x in n[1:]:
            constant(x)
        return _NO_CONSTANT

    try:
        constant(tree)
    except CelError as exc:
        return str(exc)
    except RecursionError as exc:
        raise TooLarge("the expression is nested too deeply") from exc
    return ""


def lazy(sources: Mapping[str, str], names: Mapping[str, Any]) -> Lazy:
    """A policy's ``variables``, each of which may read the ones before it."""
    box: dict[str, Any] = dict(names)
    out = Lazy({name: (lambda text=text: evaluate(text, box)) for name, text in sources.items()})
    box["variables"] = out
    return out


__all__ = ["CelError", "CelSyntaxError", "Lazy", "Opt", "Quantity", "TypeOf", "Uint", "Unknown", "Unsupported", "Url",
           "constant_fault", "evaluate", "lazy", "parse", "type_name"]  # fmt: skip
