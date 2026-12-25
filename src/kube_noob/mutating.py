"""What a MutatingAdmissionPolicy does to an object, worked out from files (G657).

``kube_noob.vap`` decides a ValidatingAdmissionPolicy from files; this applies a mutating one. A policy is shown a
request by its ``matchConstraints``, its bindings and its ``matchConditions`` as a validating one is. Then each of its
mutations is read in order as CEL (``kube_noob.cel``), its JSON patch is applied, and the next one is given the object
that leaves, which is what the API server does (``apiserver/pkg/admission/plugin/policy/mutating``).

Three things the API server does are not done here, because files do not say them. It fills in defaults before it asks
a policy. For a kind of its own it reads the patched object back into that kind between two mutations, which drops an
empty map and refuses a field the kind does not have. And it runs the policies again where another plugin changed the
object after them. A mutation written as an apply configuration is not followed: the object is then not determined.
"""

from __future__ import annotations

import copy
import dataclasses
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import cel, vap

Obj = dict[str, Any]
KINDS = ("MutatingAdmissionPolicy", "MutatingAdmissionPolicyBinding")


class PatchError(Exception):
    """A JSON patch that does not apply, which the API server answers by refusing the request."""


@dataclass
class Mutated:
    """What the policies made of one request."""

    #: The object as it leaves, or as it came where it is refused or not determined.
    object: Obj
    #: "mutated", "unchanged", "not-matched", "refused" or "undetermined".
    outcome: str = "not-matched"
    why: list[str] = field(default_factory=list)
    #: The policies that changed the object.
    by: list[str] = field(default_factory=list)
    #: For one policy: which of its mutations changed the object, in their order.
    changed: list[bool] = field(default_factory=list)


def _same(a: Any, b: Any) -> bool:
    """Two JSON values that are the same: Python takes true for 1, and JSON does not."""
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _token(text: str) -> str:
    return text.replace("~1", "/").replace("~0", "~")


def _index(text: str, size: int, adding: bool) -> int:
    """An index of a list, as evanphx/json-patch reads it: a number, or one counted from the end."""
    try:
        at = int(text)
    except ValueError as exc:
        raise PatchError(f"the index {text!r} is no number") from exc
    if text != str(at):
        raise PatchError(f"the index {text!r} is no number")
    if at < 0:
        at += size
    if at < 0 or at > (size if adding else size - 1):
        raise PatchError(f"the index {text} is past the list")
    return at


def _parent(doc: Any, path: str) -> tuple[Any, str]:
    if not path.startswith("/"):
        raise PatchError(f"the path {path!r} does not start at the object")
    parts = path[1:].split("/")
    at = doc
    for part in parts[:-1]:
        if isinstance(at, dict):
            if _token(part) not in at:
                raise PatchError(f"the object has nothing at {path!r}")
            at = at[_token(part)]
        elif isinstance(at, list):
            at = at[_index(part, len(at), False)]
        else:
            raise PatchError(f"the object has nothing at {path!r}")
    if not isinstance(at, dict | list):
        raise PatchError(f"the object has nothing at {path!r}")
    return at, parts[-1]


def _take(doc: Any, path: str) -> Any:
    at, last = _parent(doc, path)
    if isinstance(at, dict):
        if _token(last) not in at:
            raise PatchError(f"the object has nothing at {path!r}")
        return at.pop(_token(last))
    return at.pop(_index(last, len(at), False))


def _put(doc: Any, path: str, value: Any, replace: bool = False) -> None:
    at, last = _parent(doc, path)
    if isinstance(at, dict):
        if replace and _token(last) not in at:
            raise PatchError(f"the object has nothing at {path!r}")
        at[_token(last)] = value
    elif replace:
        at[_index(last, len(at), False)] = value
    elif last == "-":
        at.append(value)
    else:
        at.insert(_index(last, len(at), True), value)


def _json(value: Any) -> Any:
    """A CEL value as the JSON the API server writes of it: every number goes through a float."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value if abs(value) < 2**53 else int(float(value))
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PatchError("a value that is no number JSON has")
        return int(value) if value == int(value) and abs(value) < 2**63 else value
    if isinstance(value, list):
        return [_json(v) for v in value]
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise PatchError("a map with a key that is no text")
        return {k: _json(v) for k, v in value.items()}
    raise cel.Unsupported(f"a value of type {cel.type_name(value)} in a JSON patch")


def apply_patch(obj: Obj, operations: Any) -> Obj:
    """The object with an RFC 6902 patch applied the way the API server applies a policy's: an ``add`` needs the place
    it adds to, a ``remove`` needs what it removes, and a ``test`` that fails leaves the object as it was."""
    if not isinstance(operations, list):
        raise PatchError("the expression gives no list of JSONPatch")
    doc = copy.deepcopy(obj)
    for op in operations:
        if not isinstance(op, dict) or not isinstance(op.get("op"), str) or not isinstance(op.get("path"), str):
            raise PatchError("the expression gives something that is no JSONPatch")
        kind, path = op["op"], op["path"]
        if path == "":
            raise cel.Unsupported("a JSON patch of the whole object")
        if kind == "add":
            _put(doc, path, _json(op.get("value")))
        elif kind == "replace":
            _put(doc, path, _json(op.get("value")), replace=True)
        elif kind == "remove":
            _take(doc, path)
        elif kind in {"move", "copy"}:
            if not isinstance(op.get("from"), str):
                raise PatchError(f"a {kind} without from")
            moved = _take(doc, op["from"]) if kind == "move" else copy.deepcopy(_read(doc, op["from"]))
            _put(doc, path, moved)
        elif kind == "test":
            try:
                same = _same(_read(doc, path), _json(op.get("value")))
            except PatchError:
                same = False
            if not same:
                return copy.deepcopy(obj)
        else:
            raise PatchError(f"the operation {kind!r} is none of JSON patch")
    if not isinstance(doc, dict):
        raise PatchError("the patch leaves no object")
    return doc


def _read(doc: Any, path: str) -> Any:
    at, last = _parent(doc, path)
    if isinstance(at, dict):
        if _token(last) not in at:
            raise PatchError(f"the object has nothing at {path!r}")
        return at[_token(last)]
    return at[_index(last, len(at), False)]


def mutate(policy: Obj, bindings: Sequence[Obj], req: vap.Request) -> Mutated:
    """What one MutatingAdmissionPolicy does to the object of one request, through its bindings."""
    start = req.object or {}
    out = Mutated(start)
    name = str(vap.meta(policy).get("name") or "")
    spec = policy.get("spec")
    if not isinstance(spec, dict):
        return Mutated(start, "undetermined", [f"{name}: the policy has no spec"])
    if req.object is None:
        return out  # a delete has no object to change
    where = vap.resource_of(req.target)
    why: list[str] = []
    looks = vap._constraints(spec.get("matchConstraints") or {"resourceRules": []}, req, where, why)
    if looks is False:
        return out
    mine = [b for b in bindings if isinstance(b.get("spec"), dict) and b["spec"].get("policyName") == name]
    bound: bool | None = False
    for b in mine:
        hit = vap._constraints(b["spec"].get("matchResources"), req, where, why)
        if hit is True:
            bound = True
            break
        bound = None if hit is None else bound
    if bound is False:
        return out
    if bound is None or looks is None:
        return Mutated(start, "undetermined", [f"{name}: {r}" for r in why])
    if isinstance(spec.get("paramKind"), dict):
        return Mutated(start, "undetermined", [f"{name}: a policy with parameters is not followed"])
    fail_closed = (spec.get("failurePolicy") or "Fail") != "Ignore"

    def names_for(obj: Obj) -> dict[str, Any]:
        names = vap._names(dataclasses.replace(req, object=obj), where, None, False)
        sources = {
            str(v.get("name")): str(v.get("expression") or "")
            for v in spec.get("variables") or [] if isinstance(v, dict)
        }  # fmt: skip
        names["variables"] = cel.lazy(sources, names)
        return names

    names = names_for(start)
    for c in spec.get("matchConditions") or []:
        expression = str(c.get("expression") if isinstance(c, dict) else c)
        try:
            got = cel.evaluate(expression, names)
        except cel.Unsupported as exc:
            return Mutated(start, "undetermined", [f"{name}: {exc}"])
        except cel.CelError as exc:
            if fail_closed:
                return Mutated(start, "refused", [f"{name}: a match condition failed: {exc}"])
            return out
        if got is not True:
            return out
    current = start
    changed: list[bool] = []
    for i, m in enumerate(spec.get("mutations") or []):
        if not isinstance(m, dict) or m.get("patchType") != "JSONPatch" or not isinstance(m.get("jsonPatch"), dict):
            return Mutated(start, "undetermined", [f"{name}: mutation {i + 1} is no JSON patch, and is not followed"])
        try:
            operations = cel.evaluate(str(m["jsonPatch"].get("expression") or ""), names_for(current))
            after = apply_patch(current, operations)
            changed.append(not _same(after, current))
            current = after
        except cel.Unsupported as exc:
            return Mutated(start, "undetermined", [f"{name}: mutation {i + 1}: {exc}"])
        except (cel.CelError, PatchError) as exc:
            if fail_closed:
                return Mutated(start, "refused", [f"{name}: mutation {i + 1} failed: {exc}"])
            if not _same(current, start):
                return Mutated(start, "undetermined", [f"{name}: mutation {i + 1} failed after another had applied"])
            return Mutated(start, "unchanged")
    if _same(current, start):
        return Mutated(start, "unchanged", changed=changed)
    return Mutated(current, "mutated", by=[name], changed=changed)


def mutate_all(policies: Iterable[Obj], bindings: Sequence[Obj], req: vap.Request) -> Mutated:
    """Every policy on one request, each given the object the one before it left. They are taken in the order of
    their names; the API server promises no order, so policies that depend on one another are not sure here either."""
    start = req.object or {}
    total = Mutated(start)
    current = start
    for policy in sorted(policies, key=lambda p: str(vap.meta(p).get("name") or "")):
        one = mutate(policy, bindings, dataclasses.replace(req, object=current))
        if one.outcome in {"refused", "undetermined"}:
            return Mutated(start, one.outcome, one.why, total.by)
        if one.outcome == "mutated":
            current = one.object
            total.by += one.by
        if one.outcome != "not-matched" and total.outcome == "not-matched":
            total.outcome = "unchanged"
    if not _same(current, start):
        total.outcome, total.object = "mutated", current
    return total


__all__ = ["KINDS", "Mutated", "PatchError", "apply_patch", "mutate", "mutate_all"]
