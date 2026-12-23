"""``kube-noob policy exemptions``: which policy exemptions are wider than anybody meant (G615).

A policy engine is only as strict as its exemptions, and an exemption is approved once and then read by nobody. This
reads the exemption objects of Kyverno and Gatekeeper from files, so a pull request can be stopped before one is
merged, and says who each one lets through, from which policies, and whether the audit would still show it.

What is too wide is not this module's opinion. Kyverno: "it is considered a best practice to only allow very narrow
exceptions to a much broader rule", and its sample policy refuses an exception that does not name a resource
(kyverno.io, Policy Exceptions, 1.15, read 2026-12-23). So an exemption is wide when it names no workload and no
requester. It is narrow only when what narrows it was read in full; everything else is not determined.

What the documentation says, and this relies on (all read 2026-12-23):

- legacy PolicyException (kyverno.io): `ruleNames` takes wildcards; "There is no correlation between the Namespace in
  which the PolicyException exists and the Namespace where resources may be excepted"; `conditions` narrow it;
  `podSecurity` limits it to the controls it names.
- PolicyException (policies.kyverno.io): `matchConditions` "must be met for a resource to be excluded". An image- or
  value-based exception "does not exempt the resource". `validations` must hold for the exception to be granted, and
  only for ValidatingPolicy and NamespacedValidatingPolicy: "for other kinds the field is ignored".
- Gatekeeper's Config: only the object named `config` is read; `excludedNamespaces` takes `*`; `webhook` leaves out the
  admission check, `audit` the audit results, `*` every process. The label `admission.gatekeeper.sh/ignore` skips the
  webhook, its value is ignored, and the namespace is still audited.

CEL is not run. A few exact forms are read; an expression in any other form is not determined, never narrow.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.yamlio import Document

Obj = dict[str, Any]

IGNORE_LABEL = "admission.gatekeeper.sh/ignore"
_NEW = "policies.kyverno.io"
_LEGACY = "kyverno.io"
_VALIDATING = frozenset({"ValidatingPolicy", "NamespacedValidatingPolicy"})
#: Namespaces every cluster has, and Gatekeeper's own, which its documentation leaves out. Any other the platform runs
#: in is the user's to name: whoever may create a namespace can call it `openshift-anything` on plain Kubernetes.
_SYSTEM = ("kube-system", "kube-public", "kube-node-lease", "gatekeeper-system")
#: Every request, or every workload, is in these groups, so naming one names nobody.
_EVERYBODY = frozenset({"system:authenticated", "system:unauthenticated", "system:serviceaccounts"})
_PATTERN = re.compile(r"[A-Za-z0-9.:_*?-]+\Z")
_WORD = re.compile(r"[A-Za-z0-9]{2}")


@dataclass(frozen=True)
class Term:
    """One thing that must hold. ``kind``: name or namespace (``values`` are patterns with * and ?), label or
    requester (it narrows, by something other than a name), unread (it may narrow, and this cannot say), or aside (it
    says what is asked for and not whose it is, so it narrows nothing)."""

    kind: str
    values: tuple[str, ...] = ()
    text: str = ""


@dataclass
class Exemption:
    engine: str
    object: str
    where: str
    lifts: str
    #: Any one of these is enough, and every term of it must hold. No alternative at all: it exempts nothing.
    who: list[tuple[Term, ...]] = field(default_factory=list)
    audited: str = "yes"
    created: str | None = None
    notes: list[str] = field(default_factory=list)
    fix: str = ""
    #: Set when the object has no effect, with the reason.
    inert: str = ""


def _hit(patterns: Iterable[str], value: str) -> bool:
    # fnmatch also reads [ ] as a set; Kyverno and Gatekeeper have * and ? only.
    return any(fnmatch.fnmatchcase(value, p.replace("[", "[[]")) for p in patterns)


def _names(pattern: str) -> bool:
    """Whether a pattern names something: no wildcard, or two letters or digits in a row. `*`, `*-*-*`, `*-?????` and
    `a*` do not: each is, or with 36 of its kind becomes, every name there is."""
    return not set(pattern) & set("*?") or _WORD.search(pattern) is not None


def names_a_namespace(pattern: str) -> bool:
    return _PATTERN.match(pattern) is not None and _names(pattern)


def _whose(image: str) -> bool:
    """Whether an image pattern says whose image it is: a whole name, or a registry and an owner before a wildcard.
    docker.io/library is everybody's."""
    path = re.split(r"[:@]", image)[0] if "/" not in image else re.sub(r"[:@][^/]*\Z", "", image)
    if not set(path) & set("*?"):
        return _WORD.search(path) is not None
    start = path.split("/")[:2]
    owned = len(path.split("/")) > 2 and not set("".join(start)) & set("*?") and all(map(_WORD.search, start))
    return owned and start != ["docker.io", "library"]


def _patterns(v: Any, path: str) -> tuple[str, ...]:
    found = _texts(v, path)
    odd = [p for p in found if not _PATTERN.match(p)]
    if odd:
        raise _Unreadable(f"{path} holds {odd[0]!r}, which is not a name or a pattern of one")
    return found


def covers(e: Exemption, name: str, namespace: str) -> bool | None:
    """Whether a pod of this name in this namespace is exempt from what the exemption lifts, by the name and namespace
    alone. None when it depends on something else: a condition, a label, another kind, or who asks."""
    if e.inert:
        return False
    answers: list[bool | None] = []
    for terms in e.who:
        said: list[bool | None] = [
            _hit(t.values, name if t.kind == "name" else namespace) if t.kind in {"name", "namespace"} else None
            for t in terms
        ]
        answers.append(False if False in said else None if None in said else True)
    return True if True in answers else None if None in answers else False


def wide(e: Exemption, platform: Sequence[str] = ()) -> tuple[bool | None, str]:
    """Whether it lets through what nobody named, and what that is, in words. ``platform`` are namespaces the user says
    the platform runs in, as names or patterns, beside the ones every cluster has."""
    if e.inert:
        return False, e.inert
    known = (*_SYSTEM, *platform)
    found: list[tuple[bool | None, str]] = []
    for terms in e.who:
        spaces = [p for t in terms if t.kind == "namespace" for p in t.values]
        # A pattern is the platform's only when the user gave that very pattern: `kube-*` is wider than kube-system.
        rest = [p for p in spaces if p not in known and (set(p) & set("*?") or not _hit(known, p))]
        if spaces and not rest:
            found.append((False, f"everything in {', '.join(spaces)}, where the platform itself runs"))
            continue
        where = f"in {', '.join(rest)}" if spaces and all(map(_names, spaces)) else "in every namespace"
        names = [t for t in terms if t.kind == "name"]
        named = [t for t in names if all(map(_names, t.values))]
        by = [t.text for t in terms if t.kind in {"label", "requester"}]
        unread = [t.text for t in terms if t.kind == "unread"]
        if named:
            found.append((False, f"{' and '.join(', '.join(t.values) for t in named)} {where}"))
        elif by:
            found.append((False, f"{' and '.join(by)} {where}"))
        elif unread:
            found.append((None, f"everything {where}, unless this narrows it: {'; '.join(unread)}"))
        else:
            loose = [p for t in names for p in t.values if set(p) - set("*?")]
            found.append((True, f"{'every ' + ', '.join(loose[:4]) if loose else 'everything'} {where}"))
    verdicts = [v for v, _ in found]
    worst = True if True in verdicts else None if None in verdicts else False
    return worst, "; ".join(dict.fromkeys(t for v, t in found if v is worst))


# -- reading --------------------------------------------------------------------------------------------------------


class _Unreadable(Exception):
    """A field that is not of the type the API gives it."""


def _map(v: Any, path: str) -> Obj:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise _Unreadable(f"{path} is not a mapping")
    return v


def _list(v: Any, path: str) -> list[Any]:
    if v is None:
        return []
    if not isinstance(v, list):
        raise _Unreadable(f"{path} is not a list")
    return v


def _texts(v: Any, path: str) -> tuple[str, ...]:
    found = _list(v, path)
    if not all(isinstance(x, str) for x in found):
        raise _Unreadable(f"{path} holds something that is not a string")
    return tuple(found)


_CEL_TEXT = r"(?:'[^'\\]*'|\"[^\"\\]*\")"
_CEL_FIELD = {
    "object.metadata.name": "name",
    "request.name": "name",
    "object.metadata.namespace": "namespace",
    "request.namespace": "namespace",
    "namespaceObject.metadata.name": "namespace",
}
_CEL_ATOM = re.compile(
    rf"\s*(?P<field>{'|'.join(re.escape(f) for f in _CEL_FIELD)})\s*(?:"
    rf"==\s*(?P<is>{_CEL_TEXT})|\.startsWith\(\s*(?P<starts>{_CEL_TEXT})\s*\)|"
    rf"(?<=\s)in\s*\[\s*(?P<in>{_CEL_TEXT}(?:\s*,\s*{_CEL_TEXT})*)\s*\])\s*\Z"
)


#: Tests that say what is asked for and not whose it is, so they narrow nothing.
_CEL_ASIDE = re.compile(
    rf"\s*(?:true|(?P<kind>object\.kind|request\.kind\.kind|request\.operation)\s*(?:==\s*{_CEL_TEXT}|"
    rf"(?<=\s)in\s*\[\s*{_CEL_TEXT}(?:\s*,\s*{_CEL_TEXT})*\s*\]))\s*\Z"
)
#: What makes CEL end a string or an expression where this would not: a comment, a triple quote, an escape. Nothing in
#: an expression that holds one is read, so no part of it can pass for the part that narrows.
_CEL_TRAPS = ("//", "'''", '"""', "\\")


def _conjuncts(expression: str) -> list[str] | None:
    """The parts joined by && at the top level, or None when the text is not only that."""
    parts, depth, quote, start, i = [], 0, "", 0, 0
    while i < len(expression):
        c = expression[i]
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and expression.startswith("&&", i):
            parts.append(expression[start:i])
            i += 2
            start = i
            continue
        elif depth == 0 and (expression.startswith("||", i) or c == "?"):
            return None
        i += 1
    return None if quote or depth else [*parts, expression[start:]]


def _cel(expression: str, depth: int = 0) -> list[Term]:
    """The terms of one match condition: exact forms on the name and the namespace, and everything else as unread."""
    shown = " ".join(expression.split())
    shown = shown if len(shown) <= 120 else shown[:117] + "..."
    parts = None if any(t in expression for t in _CEL_TRAPS) else _conjuncts(expression)
    if parts is None:
        return [Term("unread", text=shown)]
    out: list[Term] = []
    for part in parts:
        inner = part.strip()
        if depth < 8 and inner.startswith("(") and inner.endswith(")") and _conjuncts(inner[1:-1]) is not None:
            out += _cel(inner[1:-1], depth + 1)
            continue
        aside = _CEL_ASIDE.match(part)
        if aside:
            usual = "CREATE" if aside["kind"] == "request.operation" else "Pod"
            if aside["kind"] and usual not in {t[1:-1] for t in re.findall(_CEL_TEXT, part)}:
                out.append(Term("aside", text=" ".join(part.split())))
            continue
        m = _CEL_ATOM.match(part)
        said = [t[1:-1] for t in re.findall(_CEL_TEXT, m["starts"] or m["is"] or m["in"])] if m else []
        # * and ? are plain characters in CEL, not the pattern they are elsewhere here. An empty name is what a pod made
        # by a controller has when it is asked for, so a test for one is not a narrow test.
        if m is None or any(set(t) & set("*?") or not (t or m["starts"]) for t in said):
            out.append(Term("unread", text=" ".join(part.split())[:120]))
            continue
        out.append(Term(_CEL_FIELD[m["field"]], (said[0] + "*",) if m["starts"] else tuple(said)))
    return out


def _new_exception(spec: Obj, e: Exemption) -> None:
    refs = [_map(r, "spec.policyRefs[]") for r in _list(spec.get("policyRefs"), "spec.policyRefs")]
    if not refs or not all(isinstance(r.get("name"), str) and isinstance(r.get("kind"), str) for r in refs):
        raise _Unreadable("spec.policyRefs does not name a policy and its kind")
    e.lifts = ", ".join(f"{r['kind']} {r['name']}" for r in refs)
    terms: list[Term] = []
    for c in _list(spec.get("matchConditions"), "spec.matchConditions"):
        expression = _map(c, "spec.matchConditions[]").get("expression")
        if not isinstance(expression, str):
            raise _Unreadable("spec.matchConditions[] has no expression")
        terms += _cel(expression)
    images = _texts(spec.get("images"), "spec.images")
    values = _texts(spec.get("allowedValues"), "spec.allowedValues")
    if images or values:
        what = [f"images {', '.join(images)}"] * bool(images) + [f"values {', '.join(values)}"] * bool(values)
        e.notes.append(f"it allows {' and '.join(what)}, and only where the policy's own CEL asks for them")
        # A registry and a name say whose image it is. What a value lifts, and for whom, is in the policy.
        mine = images and not values and all(map(_whose, images))
        terms.append(Term("label" if mine else "unread", text=f"what uses {' or '.join(what)}"))
    if _list(spec.get("validations"), "spec.validations"):
        ignored = [f"{r['kind']} {r['name']}" for r in refs if r["kind"] not in _VALIDATING]
        if ignored:
            e.notes.append(f"its validations are ignored for {', '.join(ignored)}: Kyverno reads them for {_kinds()}")
        else:
            terms.append(Term("unread", text="spec.validations, which must hold before it is granted"))
    e.who = [tuple(terms)]
    e.fix = "add a matchCondition on object.metadata.name, and one on object.metadata.namespace"


def _kinds() -> str:
    return " and ".join(sorted(_VALIDATING, reverse=True))


def _selector(v: Any, path: str) -> list[Term]:
    """A label selector: it narrows when it asks for a label, and not when it is empty."""
    selector = _map(v, path)
    labels = _map(selector.get("matchLabels"), f"{path}.matchLabels")
    asks = [_map(x, f"{path}.matchExpressions[]") for x in _list(selector.get("matchExpressions"), path)]
    if set(selector) - {"matchLabels", "matchExpressions"}:
        raise _Unreadable(f"{path} holds something other than matchLabels and matchExpressions")
    # A label with any value, such as `app`, may be on every workload there is.
    keys: list[Any] = [k for k, v in labels.items() if not set(str(v)) <= set("*?")]
    keys += [x.get("key") for x in asks if x.get("operator") == "In" and x.get("values")]
    if any(isinstance(k, str) and k and not set(k) & set("*?") for k in keys):
        return [Term("label", text="whatever carries the label it selects")]
    return [Term("unread", text=f"{path}, which asks for no label and value")] if labels or asks else []


def _requesters(f: Obj) -> list[Term]:
    out: list[Term] = []
    people = [_map(s, "subjects[]") for s in _list(f.get("subjects"), "subjects")]
    if any(not isinstance(p.get("name"), str) or not p["name"] for p in people):
        raise _Unreadable("a subject has no name")
    if any(not isinstance(p.get(k, ""), str) for p in people for k in ("kind", "namespace")):
        raise _Unreadable("a subject's kind or namespace is not a string")
    if people and not any(p.get("kind") == "Group" and p["name"] in _EVERYBODY for p in people):
        said = ", ".join(p["name"] for p in people)
        # A controller in kube-system makes the pods of every Deployment, so naming it names nobody.
        wide_ = [
            p
            for p in people
            if set(p["name"] + p.get("namespace", "")) & set("*?")
            or p["name"].startswith("system:")
            or p.get("namespace") == "kube-system"
        ]
        out.append(Term("unread" if wide_ else "requester", text=f"whatever {said} creates"))
    roles = [*_texts(f.get("roles"), "roles"), *_texts(f.get("clusterRoles"), "clusterRoles")]
    if roles:
        out.append(Term("unread", text=f"who holds {', '.join(roles)}, which the exemption does not say"))
    return out


def _filter(f: Obj) -> tuple[Term, ...]:
    """One entry of a legacy match block."""
    r = _map(f.get("resources"), "match resources")
    terms: list[Term] = []
    names = _patterns(r.get("names"), "resources.names")
    if r.get("name"):
        names = (*names, *_patterns([r["name"]], "resources.name"))
    if names:
        terms.append(Term("name", names))
    spaces = _patterns(r.get("namespaces"), "resources.namespaces")
    if spaces:
        terms.append(Term("namespace", spaces))
    kinds = _texts(r.get("kinds"), "resources.kinds")
    if kinds and not any(k.split("/")[-1] in {"Pod", "*"} for k in kinds):
        terms.append(Term("aside", text=f"kinds {', '.join(kinds)}"))
    terms += _selector(r.get("selector"), "resources.selector")
    if _map(r.get("annotations"), "resources.annotations"):
        terms.append(Term("unread", text="resources.annotations"))
    if _map(r.get("namespaceSelector"), "resources.namespaceSelector"):
        terms.append(Term("unread", text="resources.namespaceSelector, which picks whole namespaces by label"))
    return (*terms, *_requesters(f))


def _legacy_exception(spec: Obj, e: Exemption) -> None:
    lifted = [_map(x, "spec.exceptions[]") for x in _list(spec.get("exceptions"), "spec.exceptions")]
    if not lifted or not all(isinstance(x.get("policyName"), str) for x in lifted):
        raise _Unreadable("spec.exceptions does not name a policy")
    said = []
    for x in lifted:
        rules = _texts(x.get("ruleNames"), "spec.exceptions[].ruleNames")
        if not rules:
            raise _Unreadable(f"spec.exceptions names no rule of {x['policyName']}")
        every = "*" in rules
        said.append(f"{x['policyName']} ({'every rule' if every else ', '.join(rules)})")
        if every:
            e.notes.append(f"ruleNames * also covers rules added to {x['policyName']} later")
    e.lifts = "; ".join(said)
    match = _map(spec.get("match"), "spec.match")
    either = [_filter(_map(f, "spec.match.any[]")) for f in _list(match.get("any"), "spec.match.any")]
    every_ = [_filter(_map(f, "spec.match.all[]")) for f in _list(match.get("all"), "spec.match.all")]
    if bool(either) == bool(every_):
        raise _Unreadable("spec.match needs one of any and all")
    more: tuple[Term, ...] = ()
    if spec.get("conditions"):
        more = (Term("unread", text="spec.conditions"),)
    e.who = [(*terms, *more) for terms in either] or [(*(t for terms in every_ for t in terms), *more)]
    controls = [_map(c, "spec.podSecurity[]") for c in _list(spec.get("podSecurity"), "spec.podSecurity")]
    if controls:
        e.notes.append(f"only for the Pod Security controls {', '.join(str(c.get('controlName')) for c in controls)}")
    e.fix = "name the workload in spec.match.any[].resources.names, and its namespace in namespaces"


_PROCESSES = frozenset({"*", "audit", "webhook", "sync", "mutation-webhook"})


def _config(o: Obj, spec: Obj, base: Exemption) -> list[Exemption]:
    out = []
    for i, entry in enumerate(_list(spec.get("match"), "spec.match")):
        m = _map(entry, "spec.match[]")
        spaces = _patterns(m.get("excludedNamespaces"), "spec.match[].excludedNamespaces")
        does = set(_texts(m.get("processes"), "spec.match[].processes"))
        if spaces and (not does or does - _PROCESSES):
            raise _Unreadable(f"spec.match[{i}].processes does not name processes Gatekeeper documents")
        admission, audit = bool(does & {"*", "webhook"}), bool(does & {"*", "audit"})
        if not spaces or not (admission or audit):
            continue
        # The namespaces are part of the name, and so are the processes: accepting this entry accepts no
        # other, and not this one once it grows.
        name = f"{base.object} {','.join(spaces)} ({','.join(sorted(does))})"
        e = Exemption(base.engine, name, f"{base.where} (spec.match[{i}])", "", created=base.created)
        e.lifts = f"every constraint, {'at admission' if admission else 'in the audit only'}"
        e.audited = "no" if audit else "yes"
        e.who = [(Term("namespace", spaces),)]
        e.fix = (
            "leave the namespace out in the one constraint that needs it (spec.match.excludedNamespaces), or name it "
            "with --platform-namespace if your platform runs in it"
        )
        if any(set(s) & set("*?") for s in spaces):
            e.notes.append("a pattern also covers namespaces that do not exist yet: whoever can create one is exempt")
        if (o.get("metadata") or {}).get("name") != "config":
            e.inert = "nothing: Gatekeeper reads only the Config named config"
        out.append(e)
    return out


def _constraint(o: Obj, spec: Obj, base: Exemption) -> list[Exemption]:
    spaces = _patterns(_map(spec.get("match"), "spec.match").get("excludedNamespaces"), "excludedNamespaces")
    if not spaces:
        return []
    base.lifts = f"{o['kind']} {o['metadata']['name']} only"
    base.audited = "not stated in Gatekeeper's documentation"
    # One constraint and the namespaces it lists is the narrowest form Gatekeeper has: only a pattern for all is wide.
    if not all(map(_names, spaces)):
        base.who = [(Term("namespace", spaces),)]
        base.fix = "list the namespaces, or delete the constraint: it checks nothing in a namespace"
    else:
        base.who = [(Term("namespace", spaces), Term("requester", text="what this one constraint checks"))]
    return [base]


def _namespace(o: Obj, base: Exemption) -> list[Exemption]:
    labels = _map(o["metadata"].get("labels"), "metadata.labels")
    if IGNORE_LABEL not in labels:
        return []
    base.lifts = "every constraint, at admission: the API server does not ask Gatekeeper"
    base.who = [(Term("namespace", (o["metadata"]["name"],)),)]
    base.fix = "remove the label, and leave the namespace out in the one constraint that needs it"
    reason = str(labels[IGNORE_LABEL] or "")
    base.notes.append(f"the label gives {reason!r} as its reason" if reason else "the label gives no reason")
    return [base]


def _looks_like_one(o: Obj, kind: str, version: str) -> bool:
    """Whether an object this does not read may be an exemption, written so that this cannot tell."""
    lower, group = kind.lower(), version.lower().partition("/")[0]
    if any(t in kind + version for t in ("{{", "$")) or ("kind" in o and not isinstance(o["kind"], str)):
        return True
    if lower.startswith("policyexception") or group == "config.gatekeeper.sh":
        return True
    return lower == "namespace" and IGNORE_LABEL in str(o.get("metadata"))


def read(files: Sequence[tuple[str, Sequence[Document]]]) -> tuple[list[Exemption], list[str], list[str]]:
    """Every exemption in the files, what could not be read, and what the flags of Kyverno say about who may grant."""
    out: list[Exemption] = []
    missing: list[str] = []
    grants: list[str] = []
    for path, docs in files:
        for doc in docs:
            o, where = doc.data, f"{path}:{doc.start_line}"
            if not isinstance(o, dict):
                # A Kustomize JSON patch is a list too, and holds no object.
                if not isinstance(o, list) or any(isinstance(x, dict) and "kind" in x for x in o):
                    missing.append(f"{where}: a document that is not an object")
                continue
            kind, version = str(o.get("kind")), str(o.get("apiVersion"))
            group = version.partition("/")[0]
            exception = kind == "PolicyException" and group in {_NEW, _LEGACY}
            config = kind == "Config" and group == "config.gatekeeper.sh"
            constraint = group == "constraints.gatekeeper.sh"
            space = kind == "Namespace" and o.get("apiVersion") == "v1"
            if kind == "Deployment":
                grants += _flags(o)
            if not (exception or config or constraint or space):
                if _looks_like_one(o, kind, version):
                    missing.append(f"{where}: a {kind} of {version}, which this does not read")
                continue
            meta = o.get("metadata")
            if (
                not isinstance(o.get("kind"), str)
                or not isinstance(meta, dict)
                or not isinstance(meta.get("name"), str)
            ):
                missing.append(f"{where}: a {kind} of {version} without a kind or a name")
                continue
            full = f"{meta['namespace']}/{meta['name']}" if isinstance(meta.get("namespace"), str) else meta["name"]
            named = f"{kind} {full}" if space else f"{kind}.{group} {full}"
            made = meta.get("creationTimestamp")
            e = Exemption(
                "Kyverno" if exception else "Gatekeeper",
                named,
                where,
                "",
                created=str(made)[:10] if made else None,
            )
            try:
                if doc.duplicate_keys and not space:
                    raise _Unreadable("a key is written twice, and which one counts depends on the reader")
                spec = _map(o.get("spec"), "spec")
                if exception:
                    (_new_exception if group == _NEW else _legacy_exception)(spec, e)
                    out.append(e)
                elif config:
                    out += _config(o, spec, e)
                else:
                    out += _constraint(o, spec, e) if constraint else _namespace(o, e)
            except _Unreadable as exc:
                missing.append(f"{where}: {named}: {exc}")
    return out, missing, list(dict.fromkeys(grants))


def _flags(o: Obj) -> list[str]:
    """What a Kyverno Deployment's flags say about who may grant an exemption."""
    try:
        pod = _map(_map(_map(o.get("spec"), "").get("template"), "").get("spec"), "")
        args = [a for c in _list(pod.get("containers"), "") for a in _texts(_map(c, "").get("args"), "")]
    except _Unreadable:
        return []
    # Go's flags: --flag=value and --flag value, but a boolean on its own is true and takes nothing after it.
    flags: dict[str, str] = {}
    for a, after in zip(args, [*args, ""][1:], strict=True):
        key, given, value = a.partition("=")
        flags[key.lstrip("-")] = value if given else "true" if key.endswith("enablePolicyException") else after
    enabled = flags.get("enablePolicyException", "").lower()
    if enabled in {"true", "t", "1"} and flags.get("exceptionNamespace") == "*":
        return [
            "Kyverno accepts exceptions from every namespace (--exceptionNamespace=*), and an exception may exempt "
            "another namespace than its own: whoever can create one anywhere can exempt anything. Name one namespace."
        ]
    if enabled in {"false", "f", "0"}:
        return ["Kyverno runs with --enablePolicyException=false: its exceptions have no effect until that changes"]
    return []


# -- the report -----------------------------------------------------------------------------------------------------

_LIMITS = [
    "Only what the files hold is read: an exemption made in the cluster by hand is not in them.",
    "CEL and Kyverno conditions are not run: only an exact name or namespace in them is read.",
    "Other ways to leave something out are not read: exclude in a Kyverno policy, Kyverno's ConfigMap, a webhook's "
    "selectors, Gatekeeper's --exempt-namespace flags, an enforcementAction that only warns, and RHACS exclusions.",
]


def report(
    files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = (), platform: Sequence[str] = ()
) -> dict[str, Any]:
    """The report. ``accepted`` names objects, exactly as shown, that are wide on purpose: shown and not counted."""
    from kube_noob.sanitize import visible

    found, missing, grants = read(files)
    known = set(accepted)
    names = [e.object for e in found]
    for a in sorted(known):
        if names.count(a) > 1:
            missing.append(f"{names.count(a)} exemptions are named {a}, so accepting it does not say which")
            known.discard(a)
    missing += [f"no exemption is named {a}, so accepting it says nothing" for a in sorted(known - set(names))]
    rows = []
    for e in found:
        verdict, who = wide(e, platform)
        rows.append(
            {
                "object": e.object,
                "engine": e.engine,
                "where": e.where,
                "exempts": who,
                "from": e.lifts,
                "wide": verdict,
                "stillAudited": e.audited,
                "since": e.created,
                "accepted": e.object in known,
                "notes": e.notes,
                "fix": e.fix if verdict is not False else "",
            }
        )
    open_ = [r for r in rows if not r["accepted"]]
    risk = any(r["wide"] is True for r in open_)
    unsure = bool(missing) or any(r["wide"] is None for r in open_)

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        return [clean(x) for x in v] if isinstance(v, list) else v

    return {
        "verdict": "too-wide" if risk else "not-determined" if unsure else "ok",
        "exemptions": [{k: clean(v) for k, v in r.items()} for r in rows],
        "whoMayGrant": clean(grants),
        "notDetermined": clean(missing),
        "limits": _LIMITS,
    }


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "too-wide": 1}.get(str(r["verdict"]), 5)


def text(r: dict[str, Any]) -> str:
    lines = [f"kube-noob policy exemptions: {r['verdict']}"]
    if not r["exemptions"]:
        lines.append("the files hold no exemption of Kyverno or Gatekeeper that could be read")
    order = {True: 0, None: 1, False: 2}
    for x in sorted(r["exemptions"], key=lambda x: (x["accepted"], order[x["wide"]])):
        mark = "ok  " if x["wide"] is False else "kept" if x["accepted"] else "WIDE" if x["wide"] else "?   "
        since = f", since {x['since']}" if x["since"] else ""
        lines.append(f"{mark} {x['object']} ({x['where']}{since})")
        lines.append(f"  exempts: {x['exempts']}")
        lines.append(f"  from: {x['from']}")
        if x["stillAudited"] == "no":
            lines.append("  the audit leaves it out too, so nothing reports what it lets in")
        lines += [f"  note: {n}" for n in x["notes"]]
        if x["accepted"]:
            lines.append("  accepted with --accept: not counted")
        elif x["fix"]:
            lines.append(f"  fix: {x['fix']}")
    for title, rows in (
        ("who may grant one", r["whoMayGrant"]),
        ("not determined", r["notDetermined"]),
        ("limits", r["limits"]),
    ):
        if rows:
            lines.append(f"{title}:")
            lines += [f"  - {x}" for x in rows]
    return "\n".join(lines)
