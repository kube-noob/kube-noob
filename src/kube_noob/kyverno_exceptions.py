"""Kyverno's ``PolicyException``, written into the policy that a rule is compiled to (G660).

An exception names rules of a policy, and says of which requests they are not to be asked: by a match block, and by
conditions in JMESPath. Kyverno looks at it after the rule's own match and preconditions and before the rule itself
(``invokeRuleHandler``, ``MatchesException``), so an error of a precondition is one with an exception as well. An error
in the conditions of the exception only means that it does not apply.

An exception takes a guard away. So none is read unless it is given by name, and one that cannot be followed is no
exception that is left out in silence: the rule is refused with the reason.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterable, Mapping
from typing import Any

from kube_noob import kyverno_compile as kc

Obj = dict[str, Any]

#: The API versions of the exceptions for ClusterPolicy and Policy. That of ``policies.kyverno.io`` is another kind.
VERSIONS = ("kyverno.io/v2", "kyverno.io/v2beta1")
#: The operators the conditions of an exception may have, which are fewer than those of a rule.
OPERATORS = frozenset(
    {
        "Equals",
        "NotEquals",
        "AnyIn",
        "AllIn",
        "AnyNotIn",
        "AllNotIn",
        "GreaterThanOrEquals",
        "GreaterThan",
        "LessThanOrEquals",
        "LessThan",
        "DurationGreaterThanOrEquals",
        "DurationGreaterThan",
        "DurationLessThanOrEquals",
        "DurationLessThan",
    }
)
#: The variable of the policy that says whether an exception applies.
NAME = "excepted"


def is_exception(o: Any) -> bool:
    return isinstance(o, dict) and o.get("kind") == "PolicyException" and str(o.get("apiVersion")) in VERSIONS


def called(exception: Obj) -> str:
    meta = exception.get("metadata") or {}
    space = meta.get("namespace")
    return f"{space}/{meta.get('name')}" if space else str(meta.get("name"))


def for_rule(exceptions: Iterable[Obj], policy: Obj, rule: str) -> list[Obj]:
    """The exceptions that name a rule (``Exception.Contains``): the policy by its name, or by namespace and name, and
    the rule by a name that may have wildcards. A rule Kyverno writes for a controller has a name of its own."""
    meta = policy.get("metadata") or {}
    name = str(meta.get("name"))
    if policy.get("kind") == "Policy" and meta.get("namespace"):
        name = f"{meta['namespace']}/{name}"
    out = []
    for e in exceptions:
        spec = e.get("spec") or {}
        for one in spec.get("exceptions") or [] if isinstance(spec, dict) else []:
            rules = one.get("ruleNames") or [] if isinstance(one, dict) else []
            if (
                isinstance(rules, list)
                and one.get("policyName") == name
                and any(kc._wildcard_matches(str(r), rule) for r in rules)
            ):
                out.append(e)
                break
    return out


def _checked(e: Obj) -> tuple[Obj, Any]:
    """The match block and the conditions of an exception, or the refusal of one Kyverno does not take."""
    about = f"the exception {called(e)}"
    spec = e.get("spec") or {}
    match, conditions = spec.get("match"), spec.get("conditions")
    if not isinstance(match, dict) or set(match) - {"any", "all"} or bool(match.get("any")) == bool(match.get("all")):
        raise kc.Refused(f"{about}, whose match is not one of any and all")
    blocks = match.get("any") or match.get("all")
    if not isinstance(blocks, list) or not all(isinstance(b, dict) for b in blocks):
        raise kc.Refused(f"{about}, whose match is no list of blocks")
    if spec.get("background", True) is not False and any(
        set(b) & {"roles", "clusterRoles", "subjects"} for b in blocks
    ):
        raise kc.Refused(f"{about}, which looks at who asks and says nothing of background: false: Kyverno refuses it")
    if conditions is not None and (not isinstance(conditions, dict) or set(conditions) - {"any", "all"}):
        raise kc.Refused(f"{about}, whose conditions are not any and all")
    if conditions is not None and not conditions.get("any"):
        conditions = {k: v for k, v in conditions.items() if k != "any"}  # an empty any holds here, not as in a rule
    for one in [c for part in (conditions or {}).values() for c in (part if isinstance(part, list) else [part])]:
        if not isinstance(one, dict) or one.get("operator") not in OPERATORS:
            said = str(one.get("operator") if isinstance(one, dict) else one)[:40]
            raise kc.Refused(
                f"{about}, with the operator {said!r} in its conditions, which Kyverno does not take there"
            )
    return match, conditions


def written(
    exceptions: list[Obj], rule: Obj, plurals: Mapping[str, str], context: Any = None, *, cli: bool = False,
    root: str = "(object != null ? object : oldObject)", deletes: bool = True, namespace: str = "",
    config_maps: Mapping[tuple[str, str], Obj] | None = None, ints: str = "either",
) -> str:  # fmt: skip
    """CEL for whether one of the exceptions applies to the request. ``context`` is that of the rule, whose entries
    the conditions may read, and ``ints`` how a whole number of the object is held where the rule is read."""
    from kube_noob import kyverno_conditions as kcond
    from kube_noob import kyverno_context as kctx
    from kube_noob import kyverno_jmespath as kj

    out = []
    for e in exceptions:
        match, conditions = _checked(e)
        asked = {"match": match}
        # A part of a resource (pods/exec) is named by the rule or by the exception.
        where = dataclasses.replace(kc._asked_of(asked, plurals), root=root)
        parts = where.parts or kc._asked_of(rule, plurals).parts
        matched = kc.match_expression(asked, dataclasses.replace(where, parts=parts))
        if matched == "false":
            continue
        terms = [] if matched == "true" else [f"({matched})"]
        if conditions is not None:

            def met(world: kj.World, delete: bool, conditions: Any = conditions, e: Obj = e) -> str:
                names = kc._Names()
                try:
                    loaded = kctx.load(context, world, names, delete, namespace, config_maps=config_maps)
                    held, _ = kcond.written(conditions, loaded.world, names, delete)
                except kj.Unwritten as exc:
                    raise kc.Refused(f"the exception {called(e)}, whose conditions have {exc}") from exc
                return loaded.wrap(f"{held} == {kcond.TRUE}")

            now = met(kj.World(ints="float" if cli else ints, old_missing=cli, cli=cli), False)
            if deletes:
                gone = met(
                    kj.World(obj_null=True, old_null=False, ints="float" if cli else ints, old_missing=cli, cli=cli),
                    True,
                )
                now = now if gone == now else f'(request.operation == "DELETE" ? {gone} : {now})'
            terms.append(f"({now})")
        out.append(" && ".join(terms) or "true")
    return " || ".join(f"({o})" for o in dict.fromkeys(out)) or "false"
