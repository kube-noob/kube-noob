"""JSON that a program written in Go will read (G641).

containerd, CRI-O and runc are written in Go. Its JSON reader takes a field in any spelling of upper and lower case, and
joins one that is written twice; Python keeps the exact name and the last copy. So a second ``Labels``, or a ``labels``,
is a way to show a scanner one file and the node another. `odd` names such fields, and what holds one is not settled.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

from kube_noob import sanitize


class Object(dict[str, Any]):
    """A JSON object that still knows which of its names were written twice."""

    twice: frozenset[str] = frozenset()


def _object(pairs: list[tuple[str, Any]]) -> Object:
    out = Object(pairs)
    if len(out) != len(pairs):
        out.twice = frozenset(k for k, n in Counter(k for k, _ in pairs).items() if n > 1)
    return out


def _no_number(word: str) -> Any:
    raise ValueError(f"{word} is no JSON number")


def loads(data: str | bytes) -> Any:
    """``json.loads`` with the depth bounded, without the NaN and Infinity that only Python takes, and with objects
    `odd` can judge."""
    limit = sanitize.MAX_JSON_DEPTH_FILE
    return sanitize.loads_bounded(data, limit, object_pairs_hook=_object, parse_constant=_no_number)


_SAME: dict[int, int | str] = {
    **{upper: upper + 32 for upper in range(ord("A"), ord("Z") + 1)},
    0x17F: "s",
    0x212A: "k",
}


def _fold(name: str) -> str:
    """A field's name as Go compares it: upper and lower case of ASCII, the long s and the Kelvin sign."""
    return name.translate(_SAME)


def odd(o: object, fields: Iterable[str]) -> list[str]:
    """Which of ``fields`` the object writes twice, or in another spelling."""
    if not isinstance(o, Object):
        return []
    known = {_fold(f): f for f in fields}
    return sorted({f for k in o if (f := known.get(_fold(k))) and (k != f or k in o.twice)})


def fields(o: dict[str, Any], names: Iterable[str]) -> tuple[dict[str, Any], list[str]]:
    """The object with each field under its own name, in whatever spelling it was written, and which of them it holds
    more than once. Go joins the copies of those, so what they come to is not settled."""
    known = {_fold(f): f for f in names}
    out: dict[str, Any] = {}
    twice = set()
    for k, v in o.items():
        if name := known.get(_fold(k)):
            if name in out or (isinstance(o, Object) and k in o.twice):
                twice.add(name)
            out[name] = v
    return out, sorted(twice)
