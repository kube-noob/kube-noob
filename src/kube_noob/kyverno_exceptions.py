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
from kube_noob import kyverno_shape as shape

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
    meta = exception.get("metadata")
    meta = meta if isinstance(meta, dict) else {}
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
        if said := shape.wrong(e, strict=True):
            raise kc.Refused(f"the exception {called(e)}, which Kyverno does not take: {said}")
        if any(one.get("policyName") == name and any(kc._wildcard_matches(r, rule) for r in one["ruleNames"])
               for one in e["spec"]["exceptions"]):  # fmt: skip
            out.append(e)
    return out


def reach(exceptions: Iterable[Obj], policies: Iterable[Any]) -> list[str]:
    """What these exceptions do not take out of a rule although they read as if they did: a policy or a rule that is
    not there, and a rule Kyverno writes for the controllers of pods, whose name the exception does not give."""
    from kube_noob import kyverno_mutate as km

    names: dict[str, dict[str, str]] = {}
    for p in policies:
        if kc.is_legacy(p):
            meta = p.get("metadata") or {}
            of_one = p.get("kind") == "Policy" and meta.get("namespace")
            name = f"{meta['namespace']}/{meta.get('name')}" if of_one else str(meta.get("name"))
            every = [*kc.autogen_rules(p), *km.autogen_rules(p)]
            others = (p.get("spec") or {}).get("rules") or []
            names[name] = {str(r.get("name")): str(r.get("name")) for r in others if isinstance(r, dict)}
            names[name].update({str(r.get("name")): source for r, source in every})
    out = []
    for e in exceptions:
        spec = e.get("spec") or {}
        for one in spec.get("exceptions") or [] if isinstance(spec, dict) else []:
            if not isinstance(one, dict):
                continue
            policy, rules = str(one.get("policyName")), one.get("ruleNames")
            told = f"the exception {called(e)}"
            if policy not in names:
                out.append(f"{told} is for the policy {policy}, which is not among the files")
                continue
            given = [str(r) for r in rules] if isinstance(rules, list) else []
            hit = {n for n in names[policy] if any(kc._wildcard_matches(g, n) for g in given)}
            for g in given:
                if not any(kc._wildcard_matches(g, n) for n in names[policy]):
                    out.append(f"{told} is for the rule {g} of {policy}, which has none of that name")
            left = [n for n, source in names[policy].items() if n != source and source in hit and n not in hit]
            if left:
                out.append(
                    f"{told} is not for {', '.join(sorted(left))} of {policy}: Kyverno writes those for the "
                    "controllers of pods, and they are still asked"
                )
    return out


def _checked(e: Obj) -> tuple[Obj, Any]:
    """The match block and the conditions of an exception whose shape was looked at, or the refusal of one Kyverno
    does not take all the same."""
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


#: What each part of a match block reads of the object. A selector of namespaces reads the namespace's own labels.
_READ = {
    "name": ("name", "generateName"),
    "names": ("name", "generateName"),
    "namespaces": ("name", "namespace"),
    "annotations": ("annotations",),
    "selector": ("labels",),
}


def match_reads(exceptions: Iterable[Obj]) -> frozenset[tuple[str, ...]]:
    """The places of the object the match blocks of these exceptions look at."""
    out: set[tuple[str, ...]] = set()
    for e in exceptions:
        match, _ = _checked(e)
        for block in match.get("any") or match.get("all") or []:
            described = block.get("resources")
            for part in described if isinstance(described, dict) else ():
                out |= {("metadata", key) for key in _READ.get(part, ())}
    return frozenset(out)


def controls(exceptions: Iterable[Obj]) -> tuple[list[Obj], list[Obj]]:
    """The exceptions of a ``podSecurity`` rule: those that take all of it away, and those that take out the controls
    they name and no more. Of the second kind one is followed: which of two apply would be a rule for each case."""
    whole: list[Obj] = []
    some: list[Obj] = []
    for e in exceptions:
        (some if (e.get("spec") or {}).get("podSecurity") else whole).append(e)
    if len(some) > 1:
        raise kc.Refused(f"two exceptions that each leave some controls out ({', '.join(map(called, some))})")
    return whole, some


def written(
    exceptions: list[Obj], rule: Obj, plurals: Mapping[str, str], context: Any = None, *, cli: bool = False,
    root: str = "(object != null ? object : oldObject)", deletes: bool = True, namespace: str = "",
    config_maps: Mapping[tuple[str, str], Obj] | None = None, ints: str = "either", before: bool = False,
) -> str:  # fmt: skip
    """CEL for whether one of the exceptions applies to the request. ``context`` is that of the rule, whose entries
    the conditions may read, and ``ints`` how a whole number of the object is held where the rule is read. ``before``
    asks about the object as it was before an update, as if it were made now."""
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
        try:
            matched = kc.match_expression(asked, dataclasses.replace(where, parts=parts, excepting=True))
        except kc.Refused as exc:
            raise kc.Refused(f"the exception {called(e)}: {exc}") from exc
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

            asking = kj.World(ints="float" if cli else ints, old_missing=cli, cli=cli)
            if before:
                asking = kj.World(obj="oldObject", old=None, operation='dyn("CREATE")', ints="float" if cli else "int",
                                  cli=cli)  # fmt: skip
            now = met(asking, False)
            if deletes and not before:
                gone = met(
                    kj.World(obj_null=True, old_null=False, ints="float" if cli else ints, old_missing=cli, cli=cli),
                    True,
                )
                now = now if gone == now else f'(request.operation == "DELETE" ? {gone} : {now})'
            terms.append(f"({now})")
        out.append(" && ".join(terms) or "true")
    return " || ".join(f"({o})" for o in dict.fromkeys(out)) or "false"
