"""Whether a policy or an exception is one Kyverno takes: its shape, by Kyverno's own schema (G660).

Both the API server and Kyverno's command line hold what they are given to the schema of its CustomResourceDefinition.
What does not fit is no policy and no exception, whatever it reads like, so it is not read here either: a text where
a list is wanted (``names: "a*"``) is a list of letters to a program, and one of them is ``*``.

``data/kyverno_shapes.json`` is that schema for the kinds read here, written by ``scripts/kyverno_shapes.py``.
"""

from __future__ import annotations

import re
from importlib import resources
from typing import Any

from kube_noob import sanitize

_TABLE = sanitize.loads_bounded(
    resources.files("kube_noob").joinpath("data", "kyverno_shapes.json").read_text(encoding="utf-8")
)
_PARTS: list[dict[str, Any]] = _TABLE["parts"]
KINDS: dict[str, int] = _TABLE["kinds"]
_CALLED = {"object": "a map", "array": "a list", "string": "a text", "boolean": "true or false",
           "integer": "a whole number", "number": "a number"}  # fmt: skip


def _type_of(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    for kind, word in ((dict, "object"), (list, "array"), (str, "string"), (int, "integer"), (float, "number")):
        if isinstance(value, kind):
            return word
    return "string"  # a date of YAML's, which is a text to Kubernetes


def _fits(value: Any, wanted: str) -> bool:
    got = _type_of(value)
    return got == wanted or (got == "integer" and wanted == "number")


def _wrong(value: Any, part: dict[str, Any], at: str, strict: bool) -> str:
    """The first thing about a value that the schema does not take. A null is a field that is not there."""
    wanted = part.get("type")
    if wanted and not _fits(value, wanted):
        return f"{at} is {_CALLED[_type_of(value)]}, where {_CALLED[wanted]} is wanted"
    if "enum" in part and value not in part["enum"]:
        return f"{at} is {str(value)[:40]!r}, which is none of {', '.join(map(str, part['enum']))}"
    if isinstance(value, str):
        if len(value) < part.get("minLength", 0) or len(value) > part.get("maxLength", len(value)):
            return f"{at} is a text of {len(value)} letters, which is too {'long' if value else 'short'}"
        if "pattern" in part and not re.search(part["pattern"], value):
            return f"{at} is {value[:40]!r}, which does not fit {part['pattern']}"
    if _type_of(value) in {"integer", "number"} and value < part.get("minimum", value):
        return f"{at} is {value}, and the least is {part['minimum']}"
    if isinstance(value, list) and "items" in part:
        for n, one in enumerate(value):
            if one is None and _PARTS[part["items"]].get("type"):
                return f"{at}[{n}] is null"
            if said := "" if one is None else _wrong(one, _PARTS[part["items"]], f"{at}[{n}]", strict):
                return said
    if isinstance(value, dict):
        known = part.get("properties", {})
        for key in part.get("required", []):
            if value.get(key) is None:
                return f"{at} has no {key}"
        for key, one in value.items():
            here = f"{at}.{key}" if at else str(key)
            if key in known:
                below = known[key]
            elif "additionalProperties" in part:
                below = part["additionalProperties"]
            else:
                if strict and known and not part.get("open"):
                    return f"{here} is a field Kyverno does not know"
                continue
            if one is not None and (said := _wrong(one, _PARTS[below], here, strict)):
                return said
    if "not" in part and not _wrong(value, _PARTS[part["not"]], at, False):
        return f"{at} has both {' and '.join(_PARTS[part['not']].get('required', []))}"
    if "oneOf" in part and sum(not _wrong(value, _PARTS[p], at, False) for p in part["oneOf"]) != 1:
        choices = [" and ".join(_PARTS[p].get("required", [])) for p in part["oneOf"]]
        return f"{at} is not one of {', '.join(choices)}"
    return ""


def wrong(o: Any, strict: bool = False) -> str:
    """What of a policy or an exception Kyverno's schema does not take, or nothing. ``strict`` also looks for fields
    the schema does not have, which Kyverno's command line refuses and the API server leaves out."""
    if not isinstance(o, dict):
        return "it is no map"
    kind = f"{o.get('apiVersion')}/{o.get('kind')}"
    if kind not in KINDS:
        return ""
    meta = o.get("metadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("name"), str) or not meta["name"]:
        return "it has no name"
    if meta.get("namespace") is not None and not isinstance(meta["namespace"], str):
        return "its namespace is no text"
    for word in ("labels", "annotations"):
        held = meta.get(word)
        if held is not None and (not isinstance(held, dict) or any(not isinstance(v, str) for v in held.values())):
            return f"metadata.{word} is no map of texts"
    return _wrong(o, _PARTS[KINDS[kind]], "", strict)


__all__ = ["KINDS", "wrong"]
