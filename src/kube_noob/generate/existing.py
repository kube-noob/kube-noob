"""Policies that block and still let what is there already be repaired (G672).

A policy that refuses stops more than new mistakes. A Deployment from before it that breaks the rule can no longer be
scaled or patched, not even to repair something else. And when its node is drained, its ReplicaSet makes a new Pod,
which the policy refuses, so the workload stays down. That is why policies stay on Warn for years.

With ``spare`` a validation asks what the change adds, and not what was there:

- of a list (containers, volumes, sysctls, the rules of a role) an entry that breaks the rule passes when the old object
  has it and it broke the rule there: a container by its name, anything else word for word;
- a single value that breaks the rule passes when the old object broke the same condition. What else would make it worse
  is held to the old object, rule by rule (``_held``): the subjects of a binding may become fewer and not more;
- a Pod, ReplicaSet or Job that a controller of Kubernetes itself makes passes, because its owner was judged. It is
  known by who asks and not by its ownerReference, which anybody may write.

What a policy says of a new object does not change.
"""

from __future__ import annotations

import re

_LISTS = ("containers", "appContainers", "resContainers")
_MAPS = (".annotations", ".labels", ".data")  # all() of a map goes over its keys
_ALL = re.compile(r"(!?)((?:variables|object)(?:\.\w+)+)\.(all|exists)\((\w+), ")
_WORD = re.compile(r"\bobject\b(?=[.)\]])")
_VARIABLE = re.compile(r"\bvariables\.(\w+)")
_CONTROLLERS = (
    "replicaset-controller", "replication-controller", "deployment-controller", "statefulset-controller",
    "daemon-set-controller", "job-controller", "cronjob-controller",
)  # fmt: skip

_QUOTED = re.compile(r"""r'[^']*'|r"[^"]*"|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*\"""")
_KEY = re.compile(r"'([^']+)' in (object(?:\.\w+)+)")

#: Whether the request changes an object that there is: an update has an old one, and a create has none
BEFORE = ("before", "request.operation == 'UPDATE'")
#: Who makes the Pods and ReplicaSets of a workload. Some clusters run all controllers under one name.
MADE = (
    "request.operation == 'CREATE' && request.userInfo.username in ['system:kube-controller-manager', "
    + ", ".join(f"'system:serviceaccount:kube-system:{c}'" for c in _CONTROLLERS)
    + "]"
)


def was(name: str) -> str:
    """The variable that holds for the old object what ``name`` holds for the new one."""
    return f"was{name[0].upper()}{name[1:]}"


def old(expression: str) -> str:
    """The same expression, asked of the old object. What is in quotes is a value and stays."""

    def turn(code: str) -> str:
        code = _WORD.sub("oldObject", code)
        return _VARIABLE.sub(lambda m: m[0] if m[1] in ("exempt", "before") else f"variables.{was(m[1])}", code)

    out, at = "", 0
    for m in _QUOTED.finditer(expression):
        out += turn(expression[at : m.start()]) + m[0]
        at = m.end()
    return out + turn(expression[at:])


def variables(own: list[dict[str, str]]) -> list[dict[str, str]]:
    """The variables of a policy again for the old object. Without one each is empty, and nothing asks for it."""
    out = [{"name": BEFORE[0], "expression": BEFORE[1]}]
    out += [
        {"name": was(v["name"]), "expression": f"variables.before ? ({old(v['expression'])}) : {_empty(v)}"}
        for v in own
        if v["name"] != "exempt"
    ]
    return out


def _empty(v: dict[str, str]) -> str:
    return "{}" if v["name"] in ("podSpec", "podSC") else "0" if ".size()" in v["expression"][-9:] else "[]"


def _closes(text: str, at: int) -> int:
    """Where the bracket that is open at ``at`` closes, past what is in quotes."""
    depth, quote, raw, i = 1, "", False, at
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and not raw:
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote, raw = c, i > 0 and text[i - 1] == "r"
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return -1


def _tail(validation: str) -> tuple[str, str, str, str] | None:
    """``before || LIST.all(x, BODY)`` in its four parts, and ``!LIST.exists(x, B)`` as the same with !(B). None for a
    validation of another form."""
    for m in _ALL.finditer(validation):
        front = validation[: m.start()]
        if (m[1] == "!") != (m[3] == "exists") or (front and not front.endswith(" || ")):
            continue
        if _closes(validation, m.end()) == len(validation) - 1:
            body = validation[m.end() : -1]
            return front.removesuffix(" || "), m[2], m[4], f"!({body})" if m[1] else body
    return None


def _either(validation: str) -> list[str]:
    """``before || !(A || B)`` as one validation for each of A and B, so that one can be repaired without the other."""
    at = validation.rfind("|| !((") + 4 if "|| !((" in validation else 1 if validation.startswith("!((") else -1
    if at < 0 or _closes(validation, at + 1) != len(validation) - 1:
        return [validation]
    inner, parts, i = validation[at + 1 : -1], [], 0
    while i < len(inner):
        end = _closes(inner, i + 1) + 1 if inner[i] == "(" else 0
        if not end or not (end == len(inner) or inner.startswith(" || ", end)):
            return [validation]
        parts.append(inner[i:end])
        i = end + 4
    return [f"{validation[: at - 1]}!{part}" for part in parts]


def _no_more(path: str) -> str:
    """Every entry of a list was there before."""
    return f"(!has({path}) || {path}.all(x, has({old(path)}) && {old(path)}.exists(was, was == x)))"


def _no_more_or_null(path: str) -> str:
    """The same for a list that OpenShift writes as null when it is empty."""

    def held(at: str) -> str:
        return f"(has({at}) && type(dyn({at})) == list ? {at} : [])"

    return f"{held(path)}.all(x, {held(old(path))}.exists(was, was == x))"


def _equal(path: str) -> str:
    return f"(has({path}) == has({old(path)}) && (!has({path}) || {path} == {old(path)}))"


def _keys(path: str, which: str, values: bool = True) -> str:
    """The keys of a map for which ``which`` holds were there before, with the same value."""
    there = f"has({old(path)}) && k in {old(path)}" + (f" && {old(path)}[k] == {path}[k]" if values else "")
    return f"(!has({path}) || {path}.all(k, !({which}) || ({there})))"


_PATHS = (
    "(!has(object.spec.rules) || object.spec.rules.all(r, !has(r.http) || !has(r.http.paths) || r.http.paths.all(p, "
    "!has(p.pathType) || p.pathType != 'ImplementationSpecific' || (has(oldObject.spec.rules) && "
    "oldObject.spec.rules.exists(w, has(w.http) && has(w.http.paths) && w.http.paths.exists(q, has(q.pathType) && "
    "q.pathType == p.pathType && (has(q.path) ? q.path : '') == (has(p.path) ? p.path : '')))))))"
)


#: A NetworkPolicy that opens something may come to hold for fewer pods, and not for others
_NARROWER = (
    "(!has(oldObject.spec.podSelector) || ((!has(oldObject.spec.podSelector.matchLabels) || "
    "oldObject.spec.podSelector.matchLabels.all(k, has(object.spec.podSelector) && "
    "has(object.spec.podSelector.matchLabels) && k in object.spec.podSelector.matchLabels && "
    "object.spec.podSelector.matchLabels[k] == oldObject.spec.podSelector.matchLabels[k])) && "
    "(!has(oldObject.spec.podSelector.matchExpressions) || oldObject.spec.podSelector.matchExpressions.all(e, "
    "has(object.spec.podSelector) && has(object.spec.podSelector.matchExpressions) && "
    "object.spec.podSelector.matchExpressions.exists(w, w == e)))))"
)


def _held(rule: str, validation: str) -> str:
    """What has to be no worse than before for something that broke this rule already to pass, "" for nothing more."""
    if rule == "KN-S016" or (rule == "KN-S017" and "object.roleRef" in validation):
        return _no_more("object.subjects")
    if rule == "KN-S019":
        return f"{_no_more_or_null('object.users')} && {_no_more_or_null('object.groups')}"
    if rule == "KN-S037":
        return _equal("object.spec.service")
    if rule == "KN-S042":
        return _equal("variables.podSC.seLinuxOptions")
    if rule == "KN-S043" and "podSC" in validation:
        return _equal("variables.podSC.appArmorProfile")
    if rule == "KN-N006":
        return "variables.catchAlls <= variables.wasCatchAlls"
    if rule == "KN-N007":
        return _NARROWER
    if rule == "KN-N008":
        return _no_more("object.spec.externalIPs")
    if rule == "KN-N011":
        return _PATHS
    if rule == "KN-V019" and "annotations.exists(" in validation:
        return _keys("object.metadata.annotations", "k.startsWith('nginx.ingress.kubernetes.io/')", values=False)
    if rule == "KN-N009":  # the keys it names, and no other: kubectl writes an annotation of its own
        named = dict.fromkeys((m[2], m[1]) for m in _KEY.finditer(validation))
        by_map: dict[str, list[str]] = {}
        for path, key in named:
            by_map.setdefault(path, []).append(f"'{key}'")
        return " && ".join(_keys(path, f"k in [{', '.join(keys)}]") for path, keys in by_map.items())
    return ""


def spare(rule: str, validation: str, n: int) -> tuple[str, dict[str, str] | None]:
    """The validation that lets pass what was there before, and the variable it needs."""
    parts, held = _tail(validation) if rule != "KN-V019" else None, _held(rule, validation)
    more = f" && {held}" if held else ""
    if parts:
        front, path, x, body = parts
        head = f"{front} || " if front else ""
        there = f"variables.before && !({old(front)}) && " if front else "variables.before && "
        name = path.partition("variables.")[2]
        if name in _LISTS:
            broken = f"broken{n}"
            names = f"variables.{was(name)}.filter({x}, !({old(body)})).map({x}, {x}.name)"
            needs = {"name": broken, "expression": f"variables.before ? {names} : []"}
            return f"{head}{path}.all({x}, ({body}) || {x}.name in variables.{broken})", needs
        if path.endswith(_MAPS):
            kept = f"({there}{x} in {old(path)} && {old(path)}[{x}] == {path}[{x}]{more})"
        else:
            kept = f"({there}{old(path)}.exists(was, was == {x}){more})"
        return f"{head}{path}.all({x}, ({body}) || {kept})", None
    each = [
        f"(({v}) || (variables.before && !({old(v)}){more}))" for v in ([validation] if held else _either(validation))
    ]
    return " && ".join(each), None
