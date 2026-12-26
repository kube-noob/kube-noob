"""Kyverno's validate rules over objects that are there already, and what each says of them as PolicyReports (G662).

Kyverno's reports controller asks its policies about everything in a cluster again and again and keeps the answers in
the cluster. This asks once, over files or a cluster that is only read, and writes the same reports to a file. Each
rule is decided by the admission policy it compiles to (`kyverno_compile`). A rule no admission policy can hold is
worked out here in Python instead, on Kyverno's own expressions (`kyverno_vars`): one that looks up other objects,
which are among the objects given (`kyverno_lookup`), or that uses a function CEL does not have.

Kyverno leaves out of its reports what it did not ask: a policy with ``background: false``, a rule that has an error
before it begins, a kind nobody has. Here every rule has a row of its own that says how many objects it looked at, and
what could not be determined is counted and named, and is no pass.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_exceptions as kexc
from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_image_parts as kimg
from kube_noob import kyverno_lookup as kl
from kube_noob import kyverno_patterns as kpat
from kube_noob import kyverno_vars as kv

Obj = dict[str, Any]

#: The words of a report, and what this adds to them: a rule whose answer the objects given do not settle.
WORDS = ("pass", "fail", "warn", "error", "skip", "undetermined")
#: The API versions a report can be written in, with the kinds they give it.
REPORT_APIS = {
    "wgpolicyk8s.io/v1alpha2": ("PolicyReport", "ClusterPolicyReport"),
    "openreports.io/v1alpha1": ("Report", "ClusterReport"),
}
SEVERITIES = ("critical", "high", "medium", "low", "info")
_UNTOLD = "cannot tell how Kyverno"
_NULL = (
    "the pattern has a key whose value is null, and the answer hangs on it: `kubectl create` sends it to Kyverno and "
    'Kyverno holds the object to it, `kubectl apply` leaves it out (write "null" in quotes, and it is there either way)'
)


@dataclass
class Options:
    #: The objects given are all there are of the kinds a rule looks up.
    complete: bool = False
    #: The time of the run for ``time_now_utc()``, as RFC 3339; without it that function is not followed.
    now: str | None = None
    skip_namespaces: tuple[str, ...] = ()
    #: Kyverno's PolicyExceptions, followed where they are given.
    exceptions: tuple[Obj, ...] = ()
    #: Decide as ``kyverno apply`` does, which holds every number as a float and has no name in the request.
    cli: bool = False


@dataclass
class Result:
    """One rule on one object."""

    policy: str
    rule: str
    word: str
    message: str
    object: Obj = field(repr=False, default_factory=dict)
    #: Not by the compiled admission policy, but by Kyverno's own expressions in Python.
    worked_out: bool = False


class Unsettled(Exception):
    """What the rule says of the object is not known here, and why."""


# -- one rule, worked out ----------------------------------------------------------------------------------------------


@dataclass
class _Answer:
    word: str
    message: str = ""


class _Reading:
    """One rule on one object, with the whole numbers of the object held one way (``validate_resource.go``)."""

    def __init__(self, policy: Obj, rule: Obj, o: Obj, source: kg.Source, options: Options, whole: bool) -> None:
        self.policy, self.rule, self.o, self.source, self.options = policy, rule, o, source, options
        self.whole = whole
        meta = kg._meta(o)
        # An object from a file is asked about as it is written, as `kyverno apply` does and as the compiled rule is.
        seen = kg.held(o, True, whole, "the object") if source.live else as_written(kg.stored(o, False), whole)
        request: Obj = {"object": seen, "operation": "CREATE", "namespace": str(meta.get("namespace") or "")}
        gone: dict[str, str] = {}
        if options.cli:
            pass
        elif _in_background(policy):
            # The background scan has made no request: the object, its namespace and CREATE is all it holds
            # (``NewPolicyContext``), and any other name is nothing. Of who asks Kyverno takes no such policy.
            gone = {k: f"request.{k}, which the background scan has nobody for"
                    for k in ("userInfo", "roles", "clusterRoles")}  # fmt: skip
        else:
            # A policy that does not run in the background is asked when the object is made, and then as at admission.
            gone = {k: f"request.{k}, which a request holds and an object that is there does not"
                    for k in kg.REQUEST_HIDDEN if k not in {"name", "oldObject"}}  # fmt: skip
            request["name"] = str(meta.get("name") or "")
            request["oldObject"] = None
            if o.get("kind") == "Namespace":
                request["namespace"] = request["name"]  # what the API server says when one is created
        hidden = {
            "serviceAccountName": "serviceAccountName: who made the request is not known",
            "serviceAccountNamespace": "serviceAccountNamespace: who made the request is not known",
            "target": "the target variable",
        }
        root: Obj = {"request": kv.Partial(request, gone, "request")}
        try:
            pictures = images(o, source.live)
        except cel.Unsupported as exc:
            hidden["images"] = f"the images variable: {exc}"
        else:
            if pictures is not None:
                root["images"] = pictures
        space = str((policy.get("metadata") or {}).get("namespace") or "") if policy.get("kind") == "Policy" else ""
        # Kyverno asks a policy with `background: false` only when an object is made, and then the object is in no list
        # yet. A rule that wants a host to be nobody else's would else find the object itself.
        made_now = not options.cli and not _in_background(policy)
        lookup = kl.Lookup(source, options.complete, options.now, space, o if made_now else None)
        self.names = kl.Names.of(kv.Partial(root, {} if options.cli else hidden, "the context"), lookup,
                                 rule.get("context"))  # fmt: skip

    def run(self) -> _Answer:
        rule, now = self.rule, self.options.now
        if rule.get("celPreconditions"):
            raise Unsettled("celPreconditions")
        try:
            if not kv.holds(rule.get("preconditions"), self.names, "CREATE", now):
                return _Answer("skip", "preconditions not met")
        except kv.KyvernoError as exc:
            return _Answer("error", f"failed to evaluate preconditions: {exc}")
        try:
            mine = kexc.for_rule(self.options.exceptions, self.policy, str(rule.get("name")))
        except kc.Refused as exc:
            raise Unsettled(str(exc)) from exc
        for e in mine:
            if self.excepts(e):
                return _Answer("skip", f"rule is skipped due to policy exceptions {kexc.called(e)}")
        validate = rule["validate"]
        got = self.body(validate, self.names, 0, validate.get("message"))
        return got or _Answer("not matched")

    def excepts(self, e: Obj) -> bool:
        try:
            match, conditions = kexc._checked(e)
        except kc.Refused as exc:
            raise Unsettled(str(exc)) from exc
        if not matches({"match": match}, self.o, self.source, "", f"the exception {kexc.called(e)}", excepting=True):
            return False
        try:
            return kv.holds(conditions, self.names, "CREATE", self.options.now, all_first=True)
        except kv.KyvernoError:
            return False  # an error in the conditions of an exception: it does not apply

    def body(self, part: Obj, names: kl.Names, nesting: int, message: Any) -> _Answer | None:
        """``validator.validate`` after its preconditions."""
        said = [k for k in ("deny", "pattern", "anyPattern", "foreach", "podSecurity", "cel", "manifests", "assert")
                if part.get(k) is not None]  # fmt: skip
        if len(said) != 1 or said[0] in {"podSecurity", "cel", "manifests", "assert"}:
            raise Unsettled(f"a validate rule with {' and '.join(said) or 'nothing'} in it")
        if said[0] == "deny":
            deny = part["deny"]
            if not isinstance(deny, dict) or set(deny) - {"conditions"}:
                raise Unsettled("a deny that is no map of conditions")
            try:
                met = kv.holds(deny.get("conditions"), names, "CREATE", self.options.now)
            except kv.KyvernoError as exc:
                return _Answer("error", f"failed to check deny conditions: {exc}")
            return _Answer("fail", self.told(message, names)) if met else _Answer("pass")
        if said[0] == "foreach":
            return self.loops(part["foreach"], names, nesting, message)
        if nesting:
            raise Unsettled("a pattern in a foreach of a rule that does not compile")
        try:
            pattern = kv.substitute(kv.read(part[said[0]]), names, "CREATE", self.options.now)
        except kv.KyvernoError as exc:
            return _Answer("error", f"variable substitution failed: {exc}")
        return self.pattern(said[0], kv.plain(pattern), self.told(message, names))

    def told(self, message: Any, names: kl.Names) -> str:
        """``getDenyMessage``, without the rule's own words where a variable of it has no value."""
        said = message if isinstance(message, str) and message else f"validation error: rule {self.rule['name']} failed"
        try:
            found = kv.substitute(said, names, "CREATE", self.options.now)
        except (kv.KyvernoError, kv.NotFollowed):
            return said
        return found if isinstance(found, str) else said

    def pattern(self, how: str, pattern: Any, message: str) -> _Answer | None:
        """A pattern whose variables are put in is a rule like any other: the compiler's reading of it decides."""
        group = str(self.o.get("apiVersion") or "v1")
        kinds = [f"{group}/{self.o.get('kind')}" if "/" in group else str(self.o.get("kind"))]
        policy = {
            "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy",
            "metadata": {"name": "worked-out", "annotations": {"pod-policies.kyverno.io/autogen-controllers": "none"}},
            "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [
                {"name": "r", "match": {"any": [{"resources": {"kinds": kinds}}]},
                 "validate": {"message": message.replace("{{", "\\{{"), how: pattern}}]},
        }  # fmt: skip
        c = kc.compile_policy(policy, cli=not self.whole)[0]
        if not c.objects:
            raise Unsettled(c.refused)
        word, why = kc.status(c, vap.Request(unknown(self.o, self.source.live)))
        if word == "undetermined" or _UNTOLD in why:
            raise Unsettled(why)
        return _Answer(word, message if word == "fail" else why)

    def loops(self, loops: Any, names: kl.Names, nesting: int, message: Any) -> _Answer | None:
        """``validateForEach`` and ``validateElements``."""
        if not isinstance(loops, list) or not all(isinstance(p, dict) for p in loops):
            raise Unsettled("a foreach that is no list of maps")
        count = 0
        failed = ""
        for loop in loops:
            if loop.get("elementScope") is not None or loop.get("order") is not None:
                raise Unsettled("a foreach with elementScope or order, in a rule that does not compile")
            try:
                elements = kv.elements(str(loop.get("list") or ""), names, self.options.now)
            except kv.KyvernoError as exc:
                failed = failed if "Unknown key" in str(exc) else str(exc)
                continue
            for index, element in enumerate(elements):
                if element is None:
                    continue
                inner = names.element(element, index, nesting, loop.get("context"))
                try:
                    if not kv.holds(loop.get("preconditions"), inner, "CREATE", self.options.now):
                        continue
                except kv.KyvernoError:
                    continue  # Kyverno skips an element whose preconditions end in an error
                got = self.body(loop, inner, nesting + 1, message)
                if got is None or got.word == "skip":
                    continue
                if got.word != "pass":
                    if got.word == "error" and "failed to evaluate preconditions" in got.message:
                        continue
                    return _Answer(got.word, f"validation failure: {got.message}")
                count += 1
        if count:
            return _Answer("pass")
        return _Answer("error", f"failed to evaluate list: {failed}") if failed else None


def _in_background(policy: Obj) -> bool:
    return (policy.get("spec") or {}).get("background") is not False


#: What a rule may ask of the request and get from a compiled policy what the background scan says.
_ASKS_REQUEST = re.compile(r"\brequest\s*\.\s*\"?(\w+)")


def _asks_more(policy: Obj, texts: list[Obj], o: Obj) -> str:
    """What a rule, the first of ``texts``, or an exception reads of a request that the background scan does not have,
    or ''. A compiled policy is told all that an admission request holds, so it is not the one to ask then."""
    if not _in_background(policy):
        return ""
    is_cel = (texts[0].get("validate") or {}).get("cel") is not None
    known = {"object", "operation", "namespace", *(("name", "kind") if is_cel else ())}
    if o.get("kind") == "Namespace":
        known.discard("namespace")
    said = _ASKS_REQUEST.findall(json.dumps(texts, ensure_ascii=False, default=str).replace('\\"', '"'))
    return next((f"request.{word}" for word in said if word not in known), "")


def as_written(o: Obj, whole: bool) -> Any:
    return kv.read(kg._integral(o) if whole else o, whole=whole)


def images(o: Obj, live: bool) -> Any:
    """The variable ``images`` for an object, or nothing where it has none."""
    names = vap._names(vap.Request(unknown(o, True) if live else o), vap.resource_of(o), None, False)
    try:
        found = cel.evaluate(kimg.table(), names)
    except cel.CelError as exc:
        raise cel.Unsupported(str(exc)) from exc
    return kv.read(found[0]) if found else None


def unknown(value: Any, live: bool = False) -> Any:
    """The object with a value that cannot be read wherever kube-noob's read of a cluster has put a mask, or (``live``)
    where it leaves out what the server holds."""
    if live and isinstance(value, dict) and isinstance(value.get("metadata"), dict):
        told = "metadata.managedFields, which kube-noob does not read from a cluster"
        meta = {"managedFields": cel.Unknown(told), **unknown(value["metadata"])}
        return {**unknown(value), "metadata": meta}
    if isinstance(value, dict):
        return {
            k: cel.Unknown(f"{k}, which kube-noob masks when it reads a cluster")
            if (isinstance(v, str) and kg.masked(v)) or (isinstance(v, list) and kg._masked_item(v)) else unknown(v)
            for k, v in value.items()
        }  # fmt: skip
    return [unknown(v) for v in value] if isinstance(value, list) else value


def matches(rule: Obj, o: Obj, source: kg.Source, namespace: str = "", about: str = "a match",
            excepting: bool = False) -> bool:  # fmt: skip
    """``MatchesResourceDescription`` for an object that is there, asked as a request to create it."""
    try:
        expression = kc.match_expression(rule, replace(kc._asked_of(rule, {}), excepting=excepting), namespace)
    except kc.Refused as exc:
        raise Unsettled(f"{about} with {exc}") from exc
    if expression in {"true", "false"}:
        return expression == "true"
    o = kg.stored(o, source.live)
    names = vap._names(
        vap.Request(unknown(o, source.live), namespace=_space(o, source)), vap.resource_of(o), None, False
    )
    try:
        return bool(cel.evaluate(expression, names))
    except cel.Unsupported as exc:
        raise Unsettled(f"{about} that reads {exc}") from exc
    except cel.CelError as exc:
        raise Unsettled(f"{about} that could not be worked out: {exc}") from exc


def _space(o: Obj, source: kg.Source) -> Obj | None:
    name = kg._meta(o).get("namespace")
    return source.space(str(name)) if name and vap.resource_of(o)[3] else None


def worked_out(policy: Obj, rule: Obj, o: Obj, source: kg.Source, options: Options, as_sent: bool = False) -> _Answer:
    """What the rule says of the object by Kyverno's expressions in Python, or `Unsettled`. Kyverno holds the whole
    numbers of an object as floats in one place and as integers in another, so it has to be the same either way.
    ``as_sent``: a key of a pattern whose value is null is there, as in the file."""
    answers = []
    for whole in (False,) if options.cli or as_sent else (False, True):
        try:
            answers.append(kv.at_both_ends(options.now, lambda at, whole=whole: _Reading(  # type: ignore[misc]
                policy, rule, o, source, replace(options, now=at), whole).run(), lambda a: a.word))  # fmt: skip
        except kv.NotFollowed as exc:
            raise Unsettled(str(exc)) from exc
        except RecursionError as exc:
            raise Unsettled("a rule or an object nested too deeply to follow") from exc
    if len({a.word for a in answers}) != 1:
        raise Unsettled("an expression that tells a whole number held as an integer from one held as a float: Kyverno "
                        "holds it as either, by which rule of the policy asks first")  # fmt: skip
    return answers[0]


# -- the scan ----------------------------------------------------------------------------------------------------------


@dataclass
class _Rule:
    policy: Obj
    #: The rule as Kyverno asks it, one it wrote for a controller among them, and what it compiled to.
    rule: Obj
    compiled: kc.Compiled
    #: Why no object is held to the rule at all.
    lost: str = ""
    #: The rule as ``kubectl apply`` sends it, where its pattern has a key whose value is null.
    applied: _Rule | None = None


def _rules(policies: Iterable[Any], options: Options, config_maps: Mapping[tuple[str, str], Obj]) -> list[_Rule]:
    out: list[_Rule] = []
    for given in policies:
        if not kc.is_legacy(given):
            continue
        policy, lost = given, ""
        sent = None if options.cli else _applied(given)
        applied = {r.compiled.rule: r for r in _rules([sent], options, config_maps)} if sent else {}
        try:
            policy = kc.placed(given, options.cli)
        except kc.Refused as exc:
            lost = str(exc)
        written = {str(r.get("name")): r for r, _ in kc.autogen_rules(policy, options.cli)
                   if isinstance(r.get("validate"), dict)}  # fmt: skip
        made = kc.compile_policy(policy, cli=options.cli, config_maps=config_maps, exceptions=options.exceptions)
        for c in made:
            if c.rule in written:
                # What Kyverno does not take, or does not ask as it stands, has no answer in any other way either.
                why = lost or (c.refused if c.not_taken else "")
                other = applied.get(c.rule) if kpat.null_keys(written[c.rule]["validate"]) else None
                out.append(_Rule(policy, written[c.rule], c, why, other))
        for rule in (policy.get("spec") or {}).get("rules") or []:
            if not isinstance(rule, dict) or isinstance(rule.get("validate"), dict):
                continue
            if rule.get("verifyImages"):
                why = "a rule about the signatures of images, which `kube-noob policy verify-images` checks"
            elif not any(rule.get(word) for word in ("mutate", "generate")):
                why = "a rule with nothing in it that Kyverno does: validate, mutate, generate or verifyImages"
            else:
                continue
            name = str(rule.get("name"))
            c = kc.Compiled(str((policy.get("metadata") or {}).get("name")), name, name, "nothing")
            out.append(_Rule(policy, rule, c, why))
    return out


def _applied(policy: Obj) -> Obj | None:
    """The policy without the keys of its patterns whose value is null, or None where it has none."""
    rules = [r for r in (policy.get("spec") or {}).get("rules") or [] if isinstance(r, dict)]
    if not any(isinstance(r.get("validate"), dict) and kpat.null_keys(r["validate"]) for r in rules):
        return None
    left = [{**r, "validate": kpat.without_nulls(r["validate"])} if isinstance(r.get("validate"), dict) else r
            for r in rules]  # fmt: skip
    return {**policy, "spec": {**policy["spec"], "rules": left}}


#: Documents of Kyverno's that are no policies with rules, and are nobody's answer when they lie among them.
_BESIDE = frozenset({"PolicyException", "CleanupPolicy", "ClusterCleanupPolicy", "Test", "Values", "UserInfo",
                     "ClusterResource", "GlobalContextEntry"})  # fmt: skip


def _not_policies(documents: Iterable[Any]) -> list[str]:
    """What lies among the policies, reads like one, and is asked of nothing here."""
    out = []
    for d in documents:
        if not isinstance(d, dict) or kc.is_legacy(d):
            continue
        group = str(d.get("apiVersion") or "").rpartition("/")[0]
        kind = str(d.get("kind") or "a document without a kind")
        ours = group == "admissionregistration.k8s.io" and kind.endswith("Policy")
        if (group.endswith("kyverno.io") and kind not in _BESIDE) or ours:
            what = f"{kind} {kg._meta(d).get('name')} ({d.get('apiVersion')})"
            told = "`kube-noob policy admit` asks those" if ours else "only ClusterPolicy and Policy are asked"
            out.append(f"{what}: {told}")
    return out


def _decide(r: _Rule, o: Obj, source: kg.Source, options: Options) -> tuple[_Answer, bool]:
    """The answer, and whether it was worked out here and not by the compiled policy."""
    if r.applied is not None:
        got, by_hand = _decide(r.applied, o, source, options)
        if got.word != "not matched" and worked_out(r.policy, r.rule, o, source, options, True).word != got.word:
            raise Unsettled(_NULL)
        return got, by_hand
    space = str((r.policy.get("metadata") or {}).get("namespace") or "") if r.policy.get("kind") == "Policy" else ""
    if not matches(r.rule, o, source, space):
        return _Answer("not matched"), False
    why = r.compiled.refused
    more = "" if options.cli else _asks_more(r.policy, [r.rule, *options.exceptions], o)
    if more and r.compiled.how == "cel":
        raise Unsettled(f"{more}, of which the background scan has no request to tell")
    if not options.cli and not _in_background(r.policy) and o.get("kind") == "ConfigMap" and r.rule.get("context"):
        more = "a ConfigMap that is only being made"  # the compiled policy may have it written in as one that is there
    if r.compiled.objects and not more:
        held = unknown(kg.stored(o, source.live), source.live)
        word, why = kc.status(r.compiled, vap.Request(held, namespace=_space(o, source)))
        if word != "undetermined" and _UNTOLD not in why:
            if word == "fail":
                # An admission policy has the rule's own words, and the variables in them have values only here.
                try:
                    reading = _Reading(r.policy, r.rule, o, source, options, False)
                    why = reading.told(r.rule["validate"].get("message"), reading.names)
                except kv.NotFollowed:
                    pass
            return _Answer(word, why), False
    try:
        return worked_out(r.policy, r.rule, o, source, options), True
    except Unsettled as exc:
        raise Unsettled(f"{why}; worked out here: {exc}" if r.compiled.objects and why else str(exc)) from exc


def _decide_any(r: _Rule, o: Obj, source: kg.Source, options: Options) -> tuple[_Answer, bool]:
    """`_decide`, for an object that may be of a namespace or not where no file says so: one answer or none."""
    answers = [_decide(r, reading, source, options) for reading in source.readings(o)]
    if len({a.word for a, _ in answers}) != 1:
        raise Unsettled(kg.SCOPE_UNTOLD)
    return answers[0]


def _config_maps(objects: Iterable[Obj]) -> dict[tuple[str, str], Obj]:
    """The ConfigMaps that can be written into a compiled policy, as Kyverno's loader has them: without ``data`` that
    is null. One that is there twice is none, and a rule that reads it is not determined."""
    found: dict[tuple[str, str], list[Obj]] = {}
    for o in objects:
        if o.get("kind") == "ConfigMap" and str(o.get("apiVersion") or "v1") == "v1" and kg._meta(o).get("name"):
            about = (str(kg._meta(o).get("namespace") or "default"), str(kg._meta(o)["name"]))
            found.setdefault(about, []).append(o)
    return {k: {**v[0], "data": v[0].get("data")} for k, v in found.items() if len(v) == 1}


def scan(policies: Iterable[Any], source: kg.Source, options: Options | None = None) -> dict[str, Any]:
    """Every validate rule on every object it is for. ``results`` holds one `Result` for each such pair, ``rules`` one
    row for each rule, also one that met no object, and ``unread`` what could not be looked at."""
    options = options or Options()
    policies = list(policies)
    held = {} if source.live else _config_maps(getattr(source, "objects", []))
    rules = _rules(policies, options, held)
    results: list[Result] = []
    listed: list[Obj] = []
    unread = [*_not_policies(policies), *source.passed]
    skipped = set(options.skip_namespaces)
    for r in rules:
        name = _policy_name(r.policy)
        row: Obj = {"policy": name, "rule": r.compiled.rule, "objects": 0,
                    "decidedBy": "admission policy" if r.compiled.objects else "expressions"}  # fmt: skip
        if r.compiled.source != r.compiled.rule:
            row["for"] = r.compiled.source
        if r.compiled.refused:
            row["notCompiled"] = r.compiled.refused
        listed.append(row)
        if r.lost:
            unread.append(f"{name} / {r.compiled.rule}: {r.lost}")
            row["notRead"] = r.lost
            continue
        try:
            objects = source.triggers(kc._kinds(r.rule))
        except kg.Unread as exc:
            unread.append(f"{name} / {r.compiled.rule}: {exc}")
            row["notRead"] = str(exc)
            continue
        for o in objects:
            meta = kg._meta(o)
            if meta.get("namespace") in skipped or (o.get("kind") == "Namespace" and meta.get("name") in skipped):
                continue
            by_hand = False
            try:
                got, by_hand = _decide_any(r, o, source, options)
            except Unsettled as exc:
                got = _Answer("undetermined", str(exc))
            if got.word == "not matched":
                continue
            row["objects"] += 1
            word = "warn" if got.word == "fail" and not _scored(r.policy) else got.word
            row[word] = row.get(word, 0) + 1
            results.append(Result(name, r.compiled.rule, word, got.message, o, by_hand))
    counts = {w: sum(1 for x in results if x.word == w) for w in WORDS}
    return {
        "summary": {
            "policies": len({r["policy"] for r in listed}), "rules": len(listed), "results": len(results), **counts,
            "rulesWithoutAnObject": sum(1 for r in listed if not r["objects"] and "notRead" not in r),
            "rulesNotRead": len(unread), "source": source.described,
        },
        "results": results, "rules": listed, "unread": unread, "policies": {_policy_name(r.policy): r.policy
                                                                             for r in rules},
    }  # fmt: skip


def _policy_name(policy: Obj) -> str:
    meta = policy.get("metadata") or {}
    space = meta.get("namespace") if policy.get("kind") == "Policy" else None
    return f"{space}/{meta.get('name')}" if space else str(meta.get("name"))


def _annotation(policy: Obj, name: str) -> str:
    notes = (policy.get("metadata") or {}).get("annotations")
    return str(notes.get(name) or "") if isinstance(notes, dict) else ""


def _scored(policy: Obj) -> bool:
    return _annotation(policy, "policies.kyverno.io/scored") != "false"


def exit_code(report: Mapping[str, Any]) -> int:
    """1 where a rule fails or ends in an error, 5 where none does and something was not determined or nothing was
    asked at all, else 0."""
    counts = report["summary"]
    if counts["fail"] or counts["error"]:
        return 1
    return 5 if counts["undetermined"] or counts["rulesNotRead"] or not counts["results"] else 0


# -- PolicyReports -----------------------------------------------------------------------------------------------------


def _slug(o: Obj) -> str:
    meta = kg._meta(o)
    name = meta.get("name") or meta.get("generateName")
    group = str(o.get("apiVersion") or "v1").rpartition("/")[0]
    whole = "/".join(str(x or "") for x in (group, o.get("kind"), meta.get("namespace"), name))
    clean = re.sub(r"[^a-z0-9]+", "-", f"{o.get('kind')}-{name}".lower()).strip("-")
    return f"{clean[:200].rstrip('-') or 'object'}-{hashlib.sha256(whole.encode()).hexdigest()[:8]}"


def policy_reports(report: Mapping[str, Any], api: str = "wgpolicyk8s.io/v1alpha2",
                   seconds: int | None = None) -> list[Obj]:  # fmt: skip
    """One report for each object a rule was for, as Kyverno's reports controller writes them. What was not determined
    is an ``error``, which is the word the report has for a policy that could not be evaluated, with a property that
    tells it from an error of the rule. A time is written only if it is given, so that one input makes one file."""
    spaced, wide = REPORT_APIS[api]
    by_object: dict[str, tuple[Obj, list[Obj]]] = {}
    for x in report["results"]:
        policy = report["policies"][x.policy]
        row: Obj = {
            "source": "kyverno", "policy": x.policy, "rule": x.rule,
            "result": "error" if x.word == "undetermined" else x.word, "scored": _scored(policy),
        }  # fmt: skip
        if x.message:
            row["message"] = x.message
        for key in ("category", "severity"):
            said = _annotation(policy, f"policies.kyverno.io/{key}")
            if said and (key != "severity" or said in SEVERITIES):
                row[key] = said
        row["properties"] = {"kube-noob.com/decided-by": "expressions" if x.worked_out else "admission policy"}
        if x.word == "undetermined":
            row["properties"] = {"kube-noob.com/result": "undetermined"}
        if seconds is not None:
            row["timestamp"] = {"seconds": seconds, "nanos": 0}
        # By what the object is called: two files may hold one object, and the cluster has one report for it.
        by_object.setdefault(_slug(x.object), (x.object, []))[1].append(row)
    out: list[Obj] = []
    for o, rows in by_object.values():
        meta = kg._meta(o)
        space = str(meta.get("namespace") or "")
        rows.sort(key=lambda r: (r["policy"], r["rule"]))
        about = {
            "apiVersion": str(o.get("apiVersion")),
            "kind": str(o.get("kind")),
            "name": kg._where(o).rpartition("/")[2],
        }
        if space:
            about["namespace"] = space
        if meta.get("uid"):
            about["uid"] = str(meta["uid"])
        made = {"name": _slug(o), "labels": {"app.kubernetes.io/managed-by": "kube-noob"}}
        if space:
            made["namespace"] = space
        summary = {w: sum(1 for r in rows if r["result"] == w) for w in ("pass", "fail", "warn", "error", "skip")}
        out.append({"apiVersion": api, "kind": spaced if space else wide, "metadata": made, "scope": about,
                    "results": rows, "summary": summary})  # fmt: skip
    out.sort(key=lambda r: (r["metadata"].get("namespace", ""), r["metadata"]["name"]))
    if report["unread"]:
        # Reports that are all pass must not stand for a run in which something was not asked.
        rows = []
        for line in report["unread"]:
            about, _, why = line.partition(": ")
            policy_name, _, rule = about.partition(" / ")
            rows.append({"source": "kyverno", "policy": policy_name, **({"rule": rule} if rule else {}),
                         "result": "error", "scored": True, "message": f"not read: {why}",
                         "properties": {"kube-noob.com/result": "undetermined"}})  # fmt: skip
        made = {"name": "kube-noob-not-read", "labels": {"app.kubernetes.io/managed-by": "kube-noob"}}
        summary = {w: len(rows) if w == "error" else 0 for w in ("pass", "fail", "warn", "error", "skip")}
        out.append({"apiVersion": api, "kind": wide, "metadata": made, "results": rows, "summary": summary})
    return out
