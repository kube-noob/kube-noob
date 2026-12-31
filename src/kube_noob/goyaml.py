"""YAML read to the values Kyverno and kubectl read it to (``sigs.k8s.io/yaml``, over go-yaml v2) (G655).

A scalar without quotes has no type until a reader gives it one, and readers differ. ``1e3``, ``0o17``, ``+.5`` and
``Y`` are a number or a truth value to the reader Kyverno and kubectl use, and a text to PyYAML; ``1:30`` is a text to
theirs and the number 90 to PyYAML. In a policy the type of a value decides what it is compared as, so a policy is
read here as they read it, and the same goes for the manifests it is held to.

What comes out is what is left after the JSON they turn it into: every key a text, a float that is whole an integer.
Nothing is built but plain values; a tag that is not of YAML itself is refused as `yaml.SafeLoader` refuses it.
"""

from __future__ import annotations

import datetime as dt
import math
import re
import struct
from typing import Any

import yaml

_TAG = "tag:yaml.org,2002:"
_WORDS: dict[str, Any] = {
    **dict.fromkeys(("y", "Y", "yes", "Yes", "YES", "true", "True", "TRUE", "on", "On", "ON"), True),
    **dict.fromkeys(("n", "N", "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF"), False),
    **dict.fromkeys(("", "~", "null", "Null", "NULL"), None),
    **dict.fromkeys((".nan", ".NaN", ".NAN"), math.nan),
    **dict.fromkeys((".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF"), math.inf),
    **dict.fromkeys(("-.inf", "-.Inf", "-.INF"), -math.inf),
}
_FLOAT = re.compile(r"[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?\Z")
_LONE_UNDERSCORE = re.compile(r"(?<![0-9])_|_(?![0-9])")
_INT = re.compile(r"([+-]?)(0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)\Z")
_SIGNED_BITS = re.compile(r"0b([+-][01]+)\Z")  # a sign after the 0b, which go-yaml's own reading of binary takes
_BASES = {"x": 16, "o": 8, "b": 2}
_DATE = re.compile(
    r"([0-9]{4})-([0-9]{1,2})-([0-9]{1,2})"
    r"(?:[Tt]([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,][0-9]+)?(?:Z|[-+][0-9]{2}:[0-9]{2})"
    r"| ([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[.,][0-9]+)?)?\Z"
)
#: A number written with more digits than this is no number anybody meant, and reading it costs the square of them.
_MAX_DIGITS = 4000


def _is_time(text: str) -> bool:
    """Whether go-yaml takes the text for a time. It then stays the text it was."""
    m = _DATE.match(text)
    if m is None:
        return False
    parts = [int(p) for p in m.groups() if p is not None]
    try:
        dt.datetime(*parts)  # type: ignore[arg-type]
    except ValueError:
        return False
    return True


def _whole(text: str) -> int | None:
    m = _INT.match(text)
    if m is None or len(text) > _MAX_DIGITS:
        return None
    digits = m.group(2)
    if len(digits) > 1 and digits[0] == "0":
        base = _BASES.get(digits[1].lower())
        number = int(digits[2:], base) if base else int(digits, 8)
    else:
        number = int(digits)
    if m.group(1) == "-":
        return -number if number <= 2**63 else None
    # A sign is taken by the reader of signed numbers only, which ends at 2^63.
    return number if number < (2**63 if m.group(1) else 2**64) else None


def scalar(text: str) -> Any:
    """What a scalar written without quotes is: go-yaml v2's ``resolve``."""
    if text in _WORDS:
        return _WORDS[text]
    first = text[0]
    if first == ".":
        # Handed to Go's ParseFloat as it is, which takes an underscore between two digits and nowhere else.
        bare = text if _LONE_UNDERSCORE.search(text) else text.replace("_", "")
        number = float(bare) if _FLOAT.match(bare) else None
        return number if number is not None and math.isfinite(number) else text
    if first not in "+-0123456789" or _is_time(text):
        return text
    plain = text.replace("_", "")
    whole = _whole(plain)
    if whole is not None:
        return whole
    if _FLOAT.match(plain):
        number = float(plain)
        if math.isfinite(number):
            return number
    odd = _SIGNED_BITS.match(plain)
    if odd and len(plain) <= 66:
        whole = int(odd.group(1), 2)
        if -(2**63) <= whole < 2**63:
            return whole
    return text


def _through_json(value: Any, mark: yaml.Mark | None) -> Any:
    """The value once it has been JSON: a float that is whole is written without a fraction and read as an integer."""
    if isinstance(value, float):
        if not math.isfinite(value):
            raise yaml.constructor.ConstructorError(None, None, "a number JSON cannot hold (.inf or .nan)", mark)
        if value.is_integer() and abs(value) < 2**63:
            return int(value)
    return value


def _short_float(value: float) -> str:
    """Go's ``FormatFloat(value, 'g', -1, 32)``, which is what a key that is a float becomes."""
    if math.isnan(value):
        return ".nan"
    try:
        held = struct.unpack("f", struct.pack("f", value))[0]
    except OverflowError:
        held = math.copysign(math.inf, value)
    if math.isinf(held):
        return "-.inf" if held < 0 else ".inf"
    short = f"{held:.8e}"
    for digits in range(8):
        tried = f"{held:.{digits}e}"
        if struct.unpack("f", struct.pack("f", min(max(float(tried), -3.4e38), 3.4e38)))[0] == held:
            short = tried
            break
    mantissa, _, power = short.partition("e")
    exponent = int(power)
    figures = mantissa.lstrip("-").replace(".", "").rstrip("0") or "0"
    if exponent < -4 or exponent >= 6:
        sign = "-" if mantissa.startswith("-") else ""
        rest = "." + figures[1:] if len(figures) > 1 else ""
        return f"{sign}{figures[0]}{rest}e{'-' if exponent < 0 else '+'}{abs(exponent):02d}"
    return f"{float(short):.{max(0, len(figures) - 1 - exponent)}f}"


def _key(value: Any, mark: yaml.Mark | None) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and value < 2**63:
        return str(value)
    if isinstance(value, float):
        return _short_float(value)
    raise yaml.constructor.ConstructorError(None, None, "a key that is no text, number or truth value", mark)


class GoLoader(yaml.SafeLoader):
    """`yaml.SafeLoader` with the types of go-yaml v2, and JSON's: see the module's text."""

    def resolve(self, kind: Any, value: Any, implicit: Any) -> str:
        if kind is yaml.ScalarNode and implicit[0]:
            if value == "<<":
                return _TAG + "merge"
            found = scalar(value)
            for test, tag in ((bool, "bool"), (int, "int"), (float, "float")):
                if isinstance(found, test):
                    return _TAG + tag
            return _TAG + ("null" if found is None else "str")
        return str(super().resolve(kind, value, implicit))  # type: ignore[no-untyped-call, unused-ignore]

    def construct_go_scalar(self, node: yaml.Node) -> Any:
        """A scalar with a type of its own, found or written (``!!int "5"``)."""
        text = str(self.construct_scalar(node))  # type: ignore[arg-type]
        found, wanted = scalar(text), node.tag.removeprefix(_TAG)
        fits = {"null": found is None, "bool": isinstance(found, bool),
                "int": isinstance(found, int) and not isinstance(found, bool),
                "float": isinstance(found, int | float) and not isinstance(found, bool)
                and (isinstance(found, float) or found < 2**63)}  # fmt: skip
        if not fits[wanted]:
            raise yaml.constructor.ConstructorError(None, None, f"a text that is no {wanted}", node.start_mark)
        return float(found) if wanted == "float" else found

    def construct_go_text(self, node: yaml.Node) -> str:
        return str(self.construct_scalar(node))  # type: ignore[arg-type]

    def construct_mapping(self, node: yaml.Node, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(None, None, "a map was expected here", node.start_mark)
        self.flatten_mapping(node)
        made: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=True)
            made[_key(key, key_node.start_mark)] = _through_json(
                self.construct_object(value_node, deep=deep), value_node.start_mark
            )
        return made

    def construct_go_seq(self, node: yaml.Node) -> Any:
        made: list[Any] = []
        yield made
        made.extend(_through_json(self.construct_object(n), n.start_mark) for n in node.value)

    def construct_go_map(self, node: yaml.Node) -> Any:
        made: dict[Any, Any] = {}
        yield made
        made.update(self.construct_mapping(node))


for _name in ("null", "bool", "int", "float"):
    GoLoader.add_constructor(_TAG + _name, GoLoader.construct_go_scalar)
GoLoader.add_constructor(_TAG + "seq", GoLoader.construct_go_seq)
GoLoader.add_constructor(_TAG + "map", GoLoader.construct_go_map)
GoLoader.add_constructor(_TAG + "merge", GoLoader.construct_go_text)
GoLoader.add_constructor(_TAG + "timestamp", GoLoader.construct_go_text)
