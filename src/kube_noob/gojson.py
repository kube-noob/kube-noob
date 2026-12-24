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


def loads(data: str | bytes) -> Any:
    """``json.loads`` with the depth bounded, and with objects `odd` can judge."""
    return sanitize.loads_bounded(data, sanitize.MAX_JSON_DEPTH_FILE, object_pairs_hook=_object)


def odd(o: object, fields: Iterable[str]) -> list[str]:
    """Which of ``fields`` the object writes twice, or in another spelling."""
    if not isinstance(o, Object):
        return []
    known = {f.casefold(): f for f in fields}
    return sorted({f for k in o if (f := known.get(k.casefold())) and (k != f or k in o.twice)})
