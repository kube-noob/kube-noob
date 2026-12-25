"""Kyverno's generate rules as files, and the check that stands in for ``synchronize`` (G658).

A generate rule has Kyverno's background controller create a resource whenever a trigger appears: a NetworkPolicy
for every Namespace, a copy of a Secret. Kyverno 1.20 no longer runs the ClusterPolicy that says so, and kube-noob
has no controller and writes nothing to a cluster. So the rule becomes what it produces: for each trigger among the
manifests, or read from a cluster, the resource Kyverno 1.19.2 would have created, as a file for Git; and a check
that says which triggers lack theirs and which have one that no longer is what the rule says.

What is written is what Kyverno creates, or the rule is refused for that trigger with the construct named. Three
answers are kept apart everywhere: Kyverno generates this; Kyverno generates nothing (the trigger is not matched,
the preconditions do not hold); Kyverno has an error and generates nothing, which is its silent failure. A fourth
is not Kyverno's: it cannot be told here, and that is never counted as nothing to do.

Two readings of the trigger are worked out for every rule. Kyverno's controller holds a whole number of the
trigger as an integer, its command line as a float, and a few expressions tell the two apart (``replicas > `2```).
A rule whose result differs between them is refused.

The labels Kyverno puts on what it generates (``app.kubernetes.io/managed-by: kyverno`` and
``generate.kyverno.io/*``) are left out unless asked for: with them, a Kyverno that still runs would take the
resource for its own and delete it with the policy.
"""

from __future__ import annotations

import copy
import hashlib
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_vars as kv

__all__ = ["FileSource", "LiveSource", "Options", "Row", "Unread", "check", "exit_code", "materialize", "write"]

Obj = dict[str, Any]

MANAGED_BY = "app.kubernetes.io/managed-by"
PREFIX = "generate.kyverno.io/"
#: What the API server sets on an object and a file of it need not hold.
SERVER_METADATA = ("uid", "resourceVersion", "creationTimestamp", "generation", "managedFields", "selfLink")
#: What an admission request holds beside the object, which no file of what exists says.
REQUEST_HIDDEN = ("name", "userInfo", "roles", "clusterRoles", "uid", "kind", "resource", "subResource",
                  "requestKind", "requestResource", "requestSubResource", "oldObject", "dryRun", "options")  # fmt: skip
#: The most resources one trigger may make through foreach and cloneList before the rule is refused.
MAX_PER_TRIGGER = 2_000
#: The longest file name written. A longer name is cut and told apart by a hash of the whole.
MAX_FILE_NAME = 120
_PATTERN_KEYS = ("apiVersion", "kind", "namespace", "name", "uid", "data", "clone", "cloneList")
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


class Unread(Exception):
    """Objects that could not be looked at, and why: they are in neither answer."""


class _Refused(Exception):
    """This rule on this trigger is not followed here, and why."""


class Source(Protocol):
    """Where the triggers, the sources of clones and the resources already there come from."""

    live: bool
    described: str

    def triggers(self, kinds: Iterable[str]) -> list[Obj]: ...

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None: ...

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]: ...

    def space(self, name: str) -> Obj | None: ...

    def unsure(self, obj: Obj) -> str: ...


def _meta(o: Mapping[str, Any]) -> Obj:
    m = o.get("metadata")
    return m if isinstance(m, dict) else {}


def _where(o: Mapping[str, Any]) -> str:
    ns = _meta(o).get("namespace")
    return f"{o.get('kind')}/{ns + '/' if ns else ''}{_meta(o).get('name')}"


def odd_scalars(text: str) -> tuple[set[str], bool]:
    """The plain scalars of a YAML text that Kubernetes' reader takes for another kind of value than this one does.

    ``n``, ``0o17`` and ``1e3`` are a truth value and numbers to the one, texts to the other; ``1:30`` the other way
    round. Returns the texts that are text only here, and whether there is one that is text only there."""
    texts: set[str] = set()
    other_way = False
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        return texts, False
    seen: set[int] = set()
    stack = [n for n in nodes if n is not None]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                stack += [key, value]
        elif isinstance(node, yaml.SequenceNode):
            stack += list(node.value)
        elif isinstance(node, yaml.ScalarNode) and node.style is None:
            theirs = kc._go_yaml_takes_for(node.value)
            mine_is_text = node.tag == "tag:yaml.org,2002:str"
            if mine_is_text and theirs != "text":
                texts.add(node.value)
            elif not mine_is_text and (theirs == "text" or (theirs == "a time") != node.tag.endswith(":timestamp")):
                other_way = True
    return texts, other_way


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def masked(value: Any) -> bool:
    """Whether kube-noob's read of a cluster has put a mask where a value was: it shows no ConfigMap's data, no
    value that looks like a credential. What is masked is not the object, so nothing exact follows from it."""
    if isinstance(value, str):
        return "<redacted" in value or value.startswith("***")
    if isinstance(value, dict):
        return any(masked(v) for v in value.values())
    return isinstance(value, list) and any(masked(v) for v in value)


def veiled(value: Any, what: str = "an object read from a cluster") -> Any:
    """The object with every masked part taken out and marked as held back, so that a rule which reads one is not
    followed and a rule which does not is."""
    if isinstance(value, dict):
        kept: Obj = {}
        hidden: dict[str, str] = {}
        for key, inner in value.items():
            if (isinstance(inner, str) and masked(inner)) or (isinstance(inner, list) and _masked_item(inner)):
                hidden[key] = f"{key}, {_MASKED_PART}"
            else:
                kept[key] = veiled(inner, what)
        return kv.Partial(kept, hidden, what) if hidden else kept
    if isinstance(value, list):
        return [veiled(v, what) for v in value]
    return value


def _masked_item(items: list[Any]) -> bool:
    return any((isinstance(v, str) and masked(v)) or (isinstance(v, list) and _masked_item(v)) for v in items)


class _Masked(Exception):
    """What is there cannot be compared: the read of the cluster put a mask in its place."""


_MASKED_PART = "which kube-noob masks when it reads a cluster (it looks like a credential, or is what was applied)"
_MASKED = "kube-noob's read of a cluster masks part of this object (a value that looks like a credential)"
_HELD_BACK = "what a ConfigMap holds, which kube-noob does not read from a cluster"


class FileSource:
    """Objects from files. What is not among them is not known to be absent from a cluster."""

    live = False
    described = "the files given"

    def __init__(self, objects: Iterable[Any], unsure: Mapping[int, str] | None = None, namespace: str = "") -> None:
        self.objects: list[Obj] = []
        self._unsure = dict(unsure or {})
        for given in objects:
            if not isinstance(given, dict) or not isinstance(given.get("kind"), str) or not _meta(given).get("name"):
                continue
            if kc.is_legacy(given) or given.get("kind") in {"CleanupPolicy", "ClusterCleanupPolicy"}:
                continue  # a policy among the manifests is what is asked about, and not an object it is asked of
            held = given
            if namespace and not _meta(given).get("namespace") and vap.resource_of(given)[3]:
                held = {**given, "metadata": {**_meta(given), "namespace": namespace}}
                if id(given) in self._unsure:
                    self._unsure[id(held)] = self._unsure[id(given)]
            self.objects.append(held)

    def triggers(self, kinds: Iterable[str]) -> list[Obj]:
        del kinds
        return self.objects

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None:
        near = [o for o in self.objects if o.get("kind") == kind and str(_meta(o).get("name")) == name
                and str(_meta(o).get("namespace") or "") == namespace]  # fmt: skip
        exact = [o for o in near if str(o.get("apiVersion") or "") == api_version]
        if len(exact) > 1:
            raise Unread(f"{kind} {namespace + '/' if namespace else ''}{name} is in the files more than once")
        if near and not exact:
            raise Unread(f"{kind} {name} is in the files under another apiVersion than {api_version}")
        return exact[0] if exact else None

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]:
        found = [o for o in self.objects if o.get("kind") == kind and str(o.get("apiVersion") or "") == api_version
                 and str(_meta(o).get("namespace") or "") == namespace]  # fmt: skip
        if not found:
            raise Unread(f"no {kind} of {namespace or 'the cluster'} is among the files, which does not say the "
                         "cluster has none")  # fmt: skip
        return found

    def space(self, name: str) -> Obj | None:
        try:
            return self.find("v1", "Namespace", "", name)
        except Unread:
            return None

    def unsure(self, obj: Obj) -> str:
        return self._unsure.get(id(obj), "")


class LiveSource:
    """A cluster, read-only through kube-noob's allowlist: only kinds it may read, and never a Secret."""

    live = True

    def __init__(self, world: Any) -> None:
        self.world = world
        self.described = str(world.source)

    @staticmethod
    def plural(api_version: str, kind: str) -> str:
        from kube_noob.debug.cluster import ALLOWED_RESOURCES

        group = api_version.rpartition("/")[0]
        if kind == "Secret" and group == "":
            raise Unread("a Secret is never read from a cluster")
        known = vap.BUILT_IN.get((group, kind))
        if known is None or known[0] not in ALLOWED_RESOURCES:
            raise Unread(f"{kind} ({api_version}) is not a kind kube-noob reads from a cluster")
        if ALLOWED_RESOURCES[known[0]].group_version != api_version:
            raise Unread(f"{kind} is read from a cluster as {ALLOWED_RESOURCES[known[0]].group_version} only")
        return known[0]

    def _items(self, plural: str, namespace: str) -> list[Obj]:
        found = self.world.items(plural, namespace or None)
        if found is None:
            where = f"{plural} in {namespace}" if namespace else plural
            raise Unread(f"{plural} could not be read: {self.world.unread.get(where, 'no answer')}")
        return [o for o in found if isinstance(o, dict)]

    def triggers(self, kinds: Iterable[str]) -> list[Obj]:
        out: list[Obj] = []
        for text in sorted(set(kinds)):
            group, version, kind, sub = kc.parse_kind(text)
            if sub or "*" in kind or "?" in kind:
                raise Unread(f"the kind {text!r}, which names more than one kind or a part of one")
            fits = [(g, k) for (g, k), v in vap.BUILT_IN.items() if k == kind and group in {"*", g}
                    and version in {"*", v[2]}]  # fmt: skip
            if len(fits) != 1:
                raise Unread(f"the kind {text!r} is not one kind kube-noob reads from a cluster")
            g, k = fits[0]
            api_version = (g + "/" if g else "") + vap.BUILT_IN[(g, k)][2]
            for o in self._items(self.plural(api_version, k), ""):
                out.append({"apiVersion": api_version, "kind": k, **o})
        return out

    def find(self, api_version: str, kind: str, namespace: str, name: str) -> Obj | None:
        for o in self._items(self.plural(api_version, kind), namespace):
            if str(_meta(o).get("name")) == name and str(_meta(o).get("namespace") or "") == namespace:
                return {"apiVersion": api_version, "kind": kind, **o}
        return None

    def every(self, api_version: str, kind: str, namespace: str) -> list[Obj]:
        return [{"apiVersion": api_version, "kind": kind, **o}
                for o in self._items(self.plural(api_version, kind), namespace)]  # fmt: skip

    def space(self, name: str) -> Obj | None:
        try:
            return self.find("v1", "Namespace", "", name)
        except Unread:
            return None

    def unsure(self, obj: Obj) -> str:
        del obj  # what is masked is held back field by field (`veiled`), and a rule that reads none of it is followed
        return ""


@dataclass
class Options:
    #: Write Kyverno's own labels on what is generated, as Kyverno does.
    kyverno_labels: bool = False
    #: The time of the run for ``time_now_utc()``, as RFC 3339; without it that function is not followed.
    now: str | None = None
    #: Namespaces Kyverno is configured not to look at (its resourceFilters), whose triggers generate nothing.
    skip_namespaces: tuple[str, ...] = ()


@dataclass
class Row:
    """One rule on one trigger."""

    policy: str
    rule: str
    trigger: str
    #: generated, nothing, error (Kyverno's own), refused (not determined here)
    outcome: str
    reason: str = ""
    objects: list[Obj] = field(default_factory=list)
    #: What is generated and not written, and from where, never its contents: a Secret always, and a ConfigMap
    #: copied from a cluster, whose data the read masks.
    secrets: list[Obj] = field(default_factory=list)
    synchronize: bool = False
    notes: list[str] = field(default_factory=list)


# -- one rule ----------------------------------------------------------------------------------------------------------


def _rules(policies: Iterable[Any]) -> list[tuple[Obj, Obj]]:
    out = []
    for policy in policies:
        if not kc.is_legacy(policy):
            continue
        for rule in (policy.get("spec") or {}).get("rules") or []:
            if isinstance(rule, dict) and isinstance(rule.get("generate"), dict):
                out.append((policy, rule))
    return out


def _match_kinds(rule: Obj) -> list[str]:
    kinds: list[str] = []
    match = rule.get("match") or {}
    blocks = [*(match.get("any") or []), *(match.get("all") or []), match]
    for block in blocks:
        resources = block.get("resources") if isinstance(block, dict) else None
        if isinstance(resources, dict):
            kinds += [str(k) for k in resources.get("kinds") or []]
    return kinds


def _operations(rule: Obj) -> list[list[str]]:
    match = rule.get("match") or {}
    found = []
    for block in [*(match.get("any") or []), *(match.get("all") or []), match]:
        resources = block.get("resources") if isinstance(block, dict) else None
        if isinstance(resources, dict) and resources.get("operations"):
            found.append([str(o) for o in resources["operations"]])
    return found


def static_refusal(policy: Obj, rule: Obj, odd: Iterable[str] = ()) -> str:
    """Why this rule is not followed for any trigger, or ''."""
    gen = rule["generate"]
    spec = policy.get("spec") or {}
    if policy.get("kind") == "Policy":
        return "a generate rule of a namespaced Policy, which Kyverno holds to scopes it reads from the cluster's API"
    if spec.get("applyRules") == "One":
        return "applyRules: One, where a rule runs or not by what the rules before it did"
    each = gen.get("foreach")
    if each is not None and not (isinstance(each, list) and all(isinstance(e, dict) for e in each)):
        return "a foreach that is no list of maps"
    entries = [e for e in rule.get("context") or [] if isinstance(e, dict)]
    for part in each or []:
        entries += [e for e in part.get("context") or [] if isinstance(e, dict)]
    for entry in entries:
        kind = next((k for k in ("apiCall", "configMap", "imageRegistry", "globalReference", "variable") if k in entry),
                    "of no known kind")  # fmt: skip
        told = {"apiCall": "which asks the cluster's API", "configMap": "which reads a ConfigMap of the cluster",
                "imageRegistry": "which asks an image registry", "globalReference": "which reads Kyverno's cache",
                "variable": "which is not followed yet"}.get(kind, "")  # fmt: skip
        return f"the context entry {str(entry.get('name'))[:40]!r} ({kind}), {told}".rstrip(", ")
    if rule.get("celPreconditions"):
        return "celPreconditions"
    if rule.get("skipBackgroundRequests") is False:
        return "skipBackgroundRequests: false, where the rule also runs on what Kyverno itself generates"
    clone, listed_kinds = gen.get("clone") or {}, (gen.get("cloneList") or {}).get("kinds")
    kinds_of = (
        (gen.get("data") is not None)
        + bool(isinstance(clone, dict) and (clone.get("name") or clone.get("namespace")))
        + (listed_kinds is not None)
        + (gen.get("foreach") is not None)
    )
    if kinds_of > 1:
        return "more than one of data, clone, cloneList and foreach, which Kyverno does not take"
    operations = _operations(rule)
    if operations and not any("CREATE" in ops for ops in operations):
        said = sorted({o for ops in operations for o in ops})
        return (f"a rule that runs on {', '.join(said)} only: something that happened, which files of what exists "
                "do not hold")  # fmt: skip
    odd_texts = set(odd)
    if odd_texts:
        for text in _strings({"generate": gen, "preconditions": rule.get("preconditions")}):
            if text in odd_texts:
                return (f"the text {text[:40]!r} written without quotes, which Kyverno's reader of YAML takes for "
                        f"{kc._go_yaml_takes_for(text)}")  # fmt: skip
    for part in each or [gen]:
        why = _scope(part)
        if why:
            return why
    return ""


def _scope(pattern: Obj) -> str:
    kind, api_version = pattern.get("kind"), pattern.get("apiVersion")
    if not isinstance(kind, str) or not kind or "{{" in kind or not isinstance(api_version, str):
        return ""
    group = api_version.rpartition("/")[0]
    known = vap.BUILT_IN.get((group, kind))
    if known is None:
        return ""
    if known[1] and not pattern.get("namespace"):
        return f"a {kind} without a namespace to put it in, which Kyverno does not take"
    if not known[1] and pattern.get("namespace"):
        return f"a namespace for a {kind}, which has none: Kyverno does not take it"
    return ""


def _text_field(made: Obj, key: str) -> str:
    value = made.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise kv.KyvernoError(f"generate.{key} is no text once its variables are worked out")
    return value


def held(obj: Obj, live: bool, whole: bool, what: str = "the trigger") -> Any:
    """The object as Kyverno holds it, as far as it is known here. From a file it lacks what only the API server
    puts on it; from a cluster it lacks what kube-noob's read leaves out or masks. What it lacks is marked, so
    that a rule which reads it is not followed."""
    value = kv.read(_integral(obj) if whole else obj, whole=whole)
    kept_out: dict[str, str] = {}
    if obj.get("kind") == "Secret" and str(obj.get("apiVersion") or "v1") == "v1":
        # What a Secret holds goes nowhere from here, a generated resource least of all.
        kept_out = dict.fromkeys(("data", "stringData"), "what a Secret holds, which kube-noob does not use")
        value = {k: v for k, v in value.items() if k not in kept_out}
    if live:
        gone = dict(kept_out)
        if obj.get("kind") == "ConfigMap":
            gone = dict.fromkeys(("data", "binaryData"), _HELD_BACK)
            value = {k: v for k, v in value.items() if k not in gone}
        value = veiled(value)
        gone.update(value.hidden if isinstance(value, kv.Partial) else {})
        meta = value.get("metadata")
        if isinstance(meta, dict) and "managedFields" not in meta:
            hidden = {"managedFields": "metadata.managedFields, which kube-noob does not read from a cluster"}
            hidden.update(meta.hidden if isinstance(meta, kv.Partial) else {})
            value["metadata"] = kv.Partial(meta, hidden, f"{what}'s metadata")
        return kv.Partial(value, gone, what)
    meta = value.get("metadata")
    if isinstance(meta, dict):
        missing = {k: f"metadata.{k} of {what}, which the API server sets and the file does not hold"
                   for k in SERVER_METADATA if k not in meta}  # fmt: skip
        value["metadata"] = kv.Partial(meta, missing, f"{what}'s metadata")
    gone = {} if "status" in value else {"status": f"the status of {what}, which the file does not hold"}
    return kv.Partial(value, {**gone, **kept_out}, what)


class _Reading:
    """One rule on one trigger, with whole numbers of the trigger held one way."""

    def __init__(self, policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, whole: bool) -> None:
        self.policy, self.rule, self.trigger, self.source, self.options = policy, rule, trigger, source, options
        self.whole = whole
        self.secrets: list[Obj] = []
        self.count = 0
        namespaced = vap.resource_of(trigger)[3]
        hidden = {name: f"request.{name}, which a request holds and a file of what exists does not"
                  for name in REQUEST_HIDDEN}  # fmt: skip
        request: Obj = {"object": held(trigger, source.live, whole), "operation": "CREATE"}
        if trigger.get("kind") == "Namespace" and not namespaced:
            hidden["namespace"] = ("request.namespace of a Namespace, which is its name when it is created and empty "
                                   "when Kyverno comes to it later")  # fmt: skip
        else:
            request["namespace"] = str(_meta(trigger).get("namespace") or "")
        root_hidden = {
            "images": "the images variable, which Kyverno works out from the pod",
            "serviceAccountName": "serviceAccountName: who made the request is not in a file",
            "serviceAccountNamespace": "serviceAccountNamespace: who made the request is not in a file",
            "target": "the target variable",
        }
        self.context: Any = kv.Partial({"request": kv.Partial(request, hidden, "request")}, root_hidden, "the context")

    # -- Kyverno's steps -----------------------------------------------------------------------------------------------

    def run(self) -> tuple[str, str, list[Obj]]:
        """(outcome, reason, objects): generated, nothing or error."""
        rule, gen = self.rule, self.rule["generate"]
        try:
            if not kv.holds(rule.get("preconditions"), self.context, "CREATE", self.options.now):
                return "nothing", "the preconditions do not hold", []
        except kv.KyvernoError as exc:
            return "error", f"failed to evaluate preconditions: {exc}", []
        made: list[Obj] = []
        errors: list[str] = []
        if gen.get("foreach") is not None:
            for i, part in enumerate(gen["foreach"]):
                try:
                    found = kv.search(str(part.get("list") or ""), self.context, self.options.now)
                except kv.KyvernoError as exc:
                    errors.append(f"failed to evaluate foreach list {i}: {exc}")
                    continue
                elements = found if isinstance(found, list) else [found]
                for index, element in enumerate(elements):
                    if element is None:
                        continue
                    self.spend(1)
                    # Kyverno puts the element in as JSON read again: every number of it is a float there.
                    as_json = kv.read(kv.plain(element))
                    entry = {"element": as_json, "element0": as_json, "elementIndex": kv.Int64(index),
                             "elementIndex0": kv.Int64(index)}  # fmt: skip
                    inner = kv.Partial({**self.context, **entry}, self.context.hidden, "the context")
                    try:
                        made += self.one(part, inner, part.get("preconditions"))
                    except kv.KyvernoError as exc:
                        errors.append(f"foreach {i}, element {index}: {exc}")
        else:
            try:
                made = self.one(gen, self.context, None)
            except kv.KyvernoError as exc:
                errors.append(str(exc))
        made = self.settled(made)
        if errors:
            return "error", "; ".join(errors)[:600], made
        return ("generated", "", made) if made or self.secrets else ("nothing", "the rule makes no resource here", [])

    def settled(self, made: list[Obj]) -> list[Obj]:
        """One trigger that makes the same resource twice (two elements of a foreach with one name): Kyverno makes
        them one after the other, so the later one overwrites where the rule synchronizes and is left out where
        it does not."""
        kept: dict[tuple[str, str, str, str], Obj] = {}
        synchronize = self.rule["generate"].get("synchronize") is True
        for o in made:
            key = _identity(o)
            if key not in kept or synchronize:
                kept[key] = o
        return list(kept.values())

    def spend(self, n: int) -> None:
        self.count += n
        if self.count > MAX_PER_TRIGGER:
            raise _Refused(f"more than {MAX_PER_TRIGGER} resources from one trigger")

    def one(self, pattern: Obj, context: Any, conditions: Any) -> list[Obj]:
        """``generator.generate``: one pattern over one context."""
        now = self.options.now
        if not kv.holds(conditions, context, "CREATE", now):
            return []
        document = kv.read({k: pattern[k] for k in _PATTERN_KEYS if k in pattern})
        made = kv.substitute(document, context, "CREATE", now)
        api_version, kind = _text_field(made, "apiVersion"), _text_field(made, "kind")
        namespace, name = _text_field(made, "namespace"), _text_field(made, "name")
        clone = made.get("clone") if isinstance(made.get("clone"), dict) else {}
        clone_list = made.get("cloneList") if isinstance(made.get("cloneList"), dict) else {}
        if _text_field(clone, "name"):
            found = self.clone(api_version, kind, namespace, name, _text_field(clone, "namespace"),
                               _text_field(clone, "name"))  # fmt: skip
            return [found] if found is not None else []
        kinds = clone_list.get("kinds") or []
        if kinds:
            return self.clone_list(clone_list, kinds, namespace)
        data = made.get("data")
        if data is None:
            data = {}  # a rule with no data makes the resource all the same: its name, its kind, and no more
        if not isinstance(data, dict):
            raise kv.KyvernoError("generate.data is no map once its variables are worked out")
        resource = kv.plain(data)
        if "metadata" in resource and not isinstance(resource["metadata"], dict):
            raise _Refused("generate.data whose metadata is no map")
        if not api_version or (not kind and not resource.get("kind")):
            raise _Refused("a generate rule without an apiVersion or a kind for what it makes")
        finished = self.finish(resource, api_version, kind, namespace, name)
        if finished.get("kind") == "Secret" and api_version == "v1":
            # A Secret is not written, whatever it is made of: a rule's data can hold what a variable brought.
            self.secrets.append({"kind": "Secret", "namespace": namespace, "name": name, "copyOf": None})
            return []
        return [finished]

    def finish(self, resource: Obj, api_version: str, kind: str, namespace: str, name: str) -> Obj:
        """What Kyverno sets on the resource before it creates it: name, namespace, kind, apiVersion, its labels."""
        self.spend(1)
        resource = dict(resource)
        meta = dict(resource.get("metadata") or {})
        for key, value in (("name", name), ("namespace", namespace)):
            if value:
                meta[key] = value
            else:
                meta.pop(key, None)
        if not resource.get("kind"):
            resource["kind"] = kind
        resource["apiVersion"] = api_version
        if not name or name in {".", ".."} or "/" in name or "%" in name:
            raise kv.KyvernoError(f"the API server takes no resource named {name[:60]!r}")
        labels = meta.get("labels")
        if labels is not None and not (isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values())):
            raise _Refused("labels that are not all texts, which Kyverno drops when it puts its own on")
        own = self.kyverno_labels() if self.options.kyverno_labels else {}
        kept = {k: v for k, v in (labels or {}).items() if self.options.kyverno_labels or not _kyverno_label(k)}
        if kept or own:
            meta["labels"] = {**kept, **own}
        else:
            meta.pop("labels", None)
        resource["metadata"] = meta
        return resource

    def kyverno_labels(self) -> dict[str, str]:
        t, p = self.trigger, self.policy
        group, _, version = str(t.get("apiVersion") or "").rpartition("/")
        return {
            MANAGED_BY: "kyverno",
            PREFIX + "policy-name": str(_meta(p).get("name") or ""),
            PREFIX + "policy-namespace": str(_meta(p).get("namespace") or "") if p.get("kind") == "Policy" else "",
            PREFIX + "rule-name": str(self.rule.get("name") or ""),
            PREFIX + "trigger-group": group,
            PREFIX + "trigger-kind": str(t.get("kind") or ""),
            PREFIX + "trigger-namespace": str(_meta(t).get("namespace") or ""),
            PREFIX + "trigger-uid": str(_meta(t).get("uid") or ""),
            PREFIX + "trigger-version": version,
        }

    def clone(
        self, api_version: str, kind: str, namespace: str, name: str, from_space: str, from_name: str
    ) -> Obj | None:
        """``manageClone``: the source as it is, without what belongs to the source alone."""
        if from_space == namespace and from_name == name:
            return None  # Kyverno does not clone a resource onto itself
        group = api_version.rpartition("/")[0]
        if kind == "Secret" and group == "":
            # The contents of a Secret are neither read nor written here: only that there is one to copy.
            self.spend(1)
            self.secrets.append({"kind": "Secret", "namespace": namespace, "name": name,
                                 "copyOf": {"namespace": from_space, "name": from_name}})  # fmt: skip
            return None
        try:
            source = self.source.find(api_version, kind, from_space, from_name)
        except Unread as exc:
            raise _Refused(f"the source of the clone: {exc}") from exc
        where = f"{kind} {from_space + '/' if from_space else ''}{from_name}"
        if source is None:
            if self.source.live:
                raise kv.KyvernoError(f"source resource {where} not found")
            raise _Refused(f"the source of the clone, {where}, is not among the files")
        why = self.source.unsure(source)
        if why:
            raise _Refused(f"the source of the clone, {where}: {why}")
        if self.source.live and masked(source):
            # Part of it was masked when it was read (what a ConfigMap holds, what kubectl applied last, a value
            # that looks like a credential), so a copy of it would be a copy of the masks.
            self.spend(1)
            self.secrets.append({"kind": kind, "apiVersion": api_version, "namespace": namespace, "name": name,
                                 "copyOf": {"namespace": from_space, "name": from_name}})  # fmt: skip
            return None
        made = copy.deepcopy(source)
        meta = dict(_meta(made))
        if self.options.kyverno_labels:
            labels = dict(meta.get("labels") or {})
            version = api_version.rpartition("/")[2]
            labels.update({PREFIX + "source-group": group, PREFIX + "source-version": version,
                           PREFIX + "source-kind": kind, PREFIX + "source-namespace": from_space,
                           PREFIX + "source-uid": str(meta.get("uid") or "")})  # fmt: skip
            labels[PREFIX + "clone-source"] = ""  # Kyverno marks the source before it copies it
            meta["labels"] = labels
        if from_space != namespace and meta.get("ownerReferences") is not None:
            meta.pop("ownerReferences", None)
        for key in ("uid", "selfLink", "creationTimestamp", "managedFields", "resourceVersion"):
            meta.pop(key, None)
        made["metadata"] = meta
        return self.finish(made, api_version, str(made.get("kind") or kind), namespace, name)

    def clone_list(self, clone_list: Obj, kinds: Any, namespace: str) -> list[Obj]:
        if not isinstance(kinds, list) or not all(isinstance(k, str) for k in kinds):
            raise kv.KyvernoError("cloneList.kinds is no list of texts")
        from_space = _text_field(clone_list, "namespace")
        selector = clone_list.get("selector")
        out: list[Obj] = []
        for text in kinds:
            api_version, _, kind = text.rpartition("/")
            if kind == "Secret" and api_version == "v1":
                raise _Refused("a cloneList of Secrets, which are not read, so which ones there are is not known")
            try:
                sources = self.source.every(api_version, kind, from_space)
            except Unread as exc:
                raise _Refused(f"the sources of the cloneList: {exc}") from exc
            for source in sorted(sources, key=lambda o: str(_meta(o).get("name"))):
                chosen = vap.selects(kv.plain(selector) if selector is not None else None, vap.labels(source))
                if chosen is None:
                    raise _Refused("a cloneList selector that is no label selector")
                if not chosen or str(_meta(source).get("namespace") or "") == namespace:
                    continue
                named = str(_meta(source).get("name"))
                found = self.clone(api_version, kind, namespace, named, from_space, named)
                if found is not None:
                    out.append(found)
        return out


def _kyverno_label(key: str) -> bool:
    return key == MANAGED_BY or key.startswith(PREFIX)


def _integral(value: Any) -> Any:
    """The object as Kubernetes decodes it from YAML: a float that is a whole number arrives as one."""
    if isinstance(value, float):
        return int(value) if abs(value) < 1e21 and value == int(value) else value
    if isinstance(value, dict):
        return {k: _integral(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_integral(v) for v in value]
    return value


def _matches(policy: Obj, rule: Obj, trigger: Obj, source: Source) -> bool:
    """Kyverno's ``MatchesResourceDescription`` for the trigger as a request to create it; `_Refused` if untold."""
    try:
        expression = kc.match_expression(rule, kc._Where(operation="CREATE"), "")
    except kc.Refused as exc:
        raise _Refused(f"a match with {exc}") from exc
    if expression in {"true", "false"}:
        return expression == "true"
    where = vap.resource_of(trigger)
    space = None
    if where[3] and _meta(trigger).get("namespace"):
        space = source.space(str(_meta(trigger)["namespace"]))
    names = vap._names(vap.Request(object=trigger, namespace=space), where, None, declared=False)
    try:
        return bool(cel.evaluate(expression, names))
    except cel.Unsupported as exc:
        raise _Refused(f"a match that reads {exc}") from exc
    except cel.CelError as exc:
        raise _Refused(f"a match that could not be worked out: {exc}") from exc


def _row(policy: Obj, rule: Obj, trigger: Obj, source: Source, options: Options, refusal: str) -> Row | None:
    """The rule on the trigger, or None where the rule does not look at it."""
    gen = rule["generate"]
    row = Row(str(_meta(policy).get("name") or ""), str(rule.get("name") or ""), _where(trigger), "refused",
              synchronize=gen.get("synchronize") is True)  # fmt: skip
    try:
        if not _matches(policy, rule, trigger, source):
            return None
        if refusal:
            raise _Refused(refusal)
        why = source.unsure(trigger)
        if why:
            raise _Refused(why)
        if not source.live and vap.resource_of(trigger)[3] and not _meta(trigger).get("namespace"):
            raise _Refused("the trigger has no namespace in its file: say which with -n, as kubectl apply -n does")
        if _meta(trigger).get("namespace") in options.skip_namespaces or (
            trigger.get("kind") == "Namespace" and _meta(trigger).get("name") in options.skip_namespaces
        ):
            row.outcome, row.reason = "nothing", "the namespace is one Kyverno is told to leave alone"
            return row
        answers = []
        for whole in (False, True):
            reading = _Reading(policy, rule, trigger, source, options, whole)
            outcome, reason, objects = reading.run()
            answers.append((outcome, objects, reading.secrets, reason))
        (outcome, objects, secrets, reason), other = answers
        if (outcome, objects, secrets) != other[:3]:
            raise _Refused("an expression that tells a whole number held as an integer (Kyverno's controller) from "
                           "one held as a float (its command line): the two would generate differently")  # fmt: skip
        row.outcome, row.reason, row.objects, row.secrets = outcome, reason, objects, secrets
    except (_Refused, kv.NotFollowed) as exc:
        row.outcome, row.reason = "refused", str(exc)
    except RecursionError:
        row.outcome, row.reason = "refused", "a rule or a trigger nested too deeply to follow"
    return row


def _existing(policy: Obj, rule: Obj) -> bool:
    """Whether Kyverno generates for triggers that were there before the policy: said on the rule, or (the older
    way) on the policy."""
    spec = policy.get("spec") or {}
    return rule["generate"].get("generateExisting") is True or spec.get("generateExisting") is True


def _notes(policy: Obj, rule: Obj) -> list[str]:
    gen = rule["generate"]
    notes = []
    if not _existing(policy, rule):
        notes.append(
            "generateExisting is not set: Kyverno generates for a trigger made after the policy, and this is worked "
            "out for every trigger there is"
        )
    if gen.get("synchronize") is True and gen.get("orphanDownstreamOnPolicyDelete") is not True:
        notes.append(
            "Kyverno deletes what this rule generated when the policy or the trigger is deleted; a file in Git "
            "stays until it is taken out"
        )
    return notes


def materialize(policies: Iterable[Any], source: Source, options: Options | None = None,
                odd: Iterable[str] = ()) -> dict[str, Any]:  # fmt: skip
    """Every generate rule on every trigger: what Kyverno 1.19.2 would generate, as a report.

    ``odd`` are texts of the policy files that Kyverno's reader of YAML takes for another kind of value
    (`odd_scalars`); a rule that holds one is refused."""
    options = options or Options()
    rules = _rules(policies)
    rows: list[Row] = []
    listed: list[Obj] = []
    unread: list[str] = []
    for policy, rule in rules:
        refusal = static_refusal(policy, rule, odd)
        try:
            triggers = source.triggers(_match_kinds(rule))
        except Unread as exc:
            triggers = []
            unread.append(f"{_meta(policy).get('name')} / {rule.get('name')}: {exc}")
        matched = 0
        for trigger in triggers:
            row = _row(policy, rule, trigger, source, options, refusal)
            if row is not None:
                matched += 1
                rows.append(row)
        gen = rule["generate"]
        listed.append({
            "policy": str(_meta(policy).get("name") or ""), "rule": str(rule.get("name") or ""),
            "triggers": matched, "refused": refusal,
            "synchronize": gen.get("synchronize") is True, "generateExisting": _existing(policy, rule),
            "orphanDownstreamOnPolicyDelete": gen.get("orphanDownstreamOnPolicyDelete") is True,
            "notes": _notes(policy, rule),
        })  # fmt: skip
    _own_output(rows)
    _collisions(rows)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.outcome] = counts.get(row.outcome, 0) + 1
    # A rule that is refused and matched no trigger as it was read is still a rule nobody followed.
    idle = sum(1 for r in listed if r["refused"] and not r["triggers"])
    return {
        "summary": {
            "rules": len(rules), "rulesRefused": sum(1 for r in listed if r["refused"]), "triggers": len(rows),
            "generated": counts.get("generated", 0), "nothing": counts.get("nothing", 0),
            "errors": counts.get("error", 0), "notDetermined": counts.get("refused", 0) + len(unread) + idle,
            "objects": sum(len(r.objects) for r in rows), "notWritten": sum(len(r.secrets) for r in rows),
            "kyvernoLabels": options.kyverno_labels, "source": source.described,
        },
        "rules": listed, "rows": rows, "unread": unread,
    }  # fmt: skip


def _identity(o: Obj) -> tuple[str, str, str, str]:
    return (str(o.get("apiVersion")), str(o.get("kind")), str(_meta(o).get("namespace") or ""),
            str(_meta(o).get("name")))  # fmt: skip


def _own_output(rows: list[Row]) -> None:
    """A trigger that is itself what a rule generates here is not one: Kyverno does not run a rule on what its own
    controller made (skipBackgroundRequests). Where that only follows from a row that is itself left out, whether
    Kyverno made the object cannot be told."""

    def made_by(kept: list[Row]) -> set[str]:
        return {_where(o) for row in kept for o in row.objects}

    first = made_by(rows)
    own = [row for row in rows if row.trigger in first]
    surely = made_by([row for row in rows if row.trigger not in first])
    for row in own:
        row.objects, row.secrets = [], []
        if row.trigger in surely:
            row.outcome = "nothing"
            row.reason = "it is itself generated here, and Kyverno does not run a rule on what it generated"
        else:
            row.outcome = "refused"
            row.reason = "whether Kyverno generated this object itself, and so leaves it alone, cannot be told"


def _collisions(rows: list[Row]) -> None:
    """Two rules or triggers that make the same resource: Kyverno has the later one overwrite or fail, by timing."""
    made: dict[tuple[str, str, str, str], tuple[Row, Obj]] = {}
    for row in rows:
        for o in list(row.objects):
            first = made.setdefault(_identity(o), (row, o))
            if first[0] is not row and first[1] != o:
                for r in (row, first[0]):
                    r.outcome = "refused"
                    r.reason = (f"{o.get('kind')} {_meta(o).get('name')} is generated twice and not the same: which "
                                "one Kyverno leaves there is a matter of timing")  # fmt: skip
    for row in rows:
        if row.outcome == "refused":
            row.objects, row.secrets = [], []


# -- the check ---------------------------------------------------------------------------------------------------------


def _differs(wanted: Any, have: Any, path: str = "") -> str:
    """Where what the rule generates is not in what is there, or ''. What is there may hold more: the API server
    fills in defaults and a status. A list is compared whole and in order."""
    if isinstance(wanted, dict):
        if not isinstance(have, dict):
            return path or "the whole"
        for key, value in wanted.items():
            where = f"{path}.{key}" if path else str(key)
            if key not in have:
                if value in (None, {}, [], ""):
                    continue
                return where
            found = _differs(value, have[key], where)
            if found:
                return found
        return ""
    if isinstance(wanted, list):
        if not isinstance(have, list) or len(have) != len(wanted):
            return path
        for i, (a, b) in enumerate(zip(wanted, have, strict=True)):
            found = _differs(a, b, f"{path}[{i}]")
            if found:
                return found
        return ""
    if isinstance(have, str) and masked(have):
        raise _Masked
    if isinstance(wanted, bool) or isinstance(have, bool) or wanted is None or have is None:
        return "" if type(wanted) is type(have) and wanted == have else path
    if isinstance(wanted, int | float) and isinstance(have, int | float):
        return "" if float(wanted) == float(have) else path
    return "" if type(wanted) is type(have) and wanted == have else path


def _comparable(o: Obj) -> Obj:
    """What of a generated resource is held against what is there: not what the API server makes its own."""
    meta = {k: v for k, v in _meta(o).items() if k not in SERVER_METADATA and k != "ownerReferences"}
    return {k: v for k, v in {**o, "metadata": meta}.items() if k != "status"}


def check(report: dict[str, Any], source: Source) -> dict[str, Any]:
    """`materialize`'s report held against what is there: each generated resource is present, missing, drifted,
    or not determined. A drift of a rule without ``synchronize`` is one Kyverno would have left, and is said so."""
    found: list[Obj] = []
    counts = {"present": 0, "missing": 0, "drifted": 0, "driftedUnsynchronized": 0, "notDetermined": 0}
    for row in report["rows"]:
        targets = [(o, False) for o in row.objects] + [(s, True) for s in row.secrets]
        for o, secret in targets:
            ident = _identity(o)
            if secret:
                ident = (str(o.get("apiVersion", "v1")), str(o["kind"]), o["namespace"], o["name"])
            entry: Obj = {"policy": row.policy, "rule": row.rule, "trigger": row.trigger, "apiVersion": ident[0],
                          "kind": ident[1], "namespace": ident[2], "name": ident[3]}  # fmt: skip
            try:
                have = source.find(*ident)
            except Unread as exc:
                entry.update(state="notDetermined", reason=str(exc))
            else:
                if have is None:
                    entry.update(state="missing")
                elif secret:
                    entry.update(state="present", reason=f"a {o['kind']}: that it is there, and not what it holds")
                else:
                    where: str | None
                    try:
                        where = _differs(_comparable(o), have)
                    except _Masked:
                        where = None
                    if where is None:
                        entry.update(state="notDetermined", reason="it is there, and " + _MASKED)
                    elif not where:
                        entry.update(state="present")
                    elif row.synchronize:
                        entry.update(state="drifted", reason=f"differs at {where}")
                    else:
                        entry.update(state="driftedUnsynchronized",
                                     reason=f"differs at {where}; the rule does not synchronize, so Kyverno "
                                     "would have left it")  # fmt: skip
            counts[entry["state"]] += 1
            found.append(entry)
    counts["notDetermined"] += report["summary"]["notDetermined"]
    return {"summary": {**report["summary"], **counts}, "resources": found, "unread": report["unread"]}


def exit_code(report: dict[str, Any], checked: dict[str, Any] | None = None) -> int:
    """0 nothing is wrong; 1 a resource is missing or drifted, or Kyverno itself has an error on a trigger; 5
    neither, and something could not be determined."""
    summary = report["summary"]
    failed = summary["errors"]
    unsure = summary["notDetermined"]
    if checked is not None:
        failed += checked["summary"]["missing"] + checked["summary"]["drifted"]
        unsure = checked["summary"]["notDetermined"]
    return 1 if failed else 5 if unsure else 0


# -- files -------------------------------------------------------------------------------------------------------------


def _slug(text: str) -> str:
    cleaned = _SAFE.sub("_", text).lstrip(".-") or "_"
    if cleaned == text and len(cleaned) <= MAX_FILE_NAME:
        return cleaned
    return cleaned[: MAX_FILE_NAME - 13] + "-" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def file_of(o: Obj) -> str:
    """The path, under the output directory, of one generated resource: its namespace, then kind and name.
    Nothing of the resource reaches the path but letters, digits, dot, dash and underscore."""
    _, kind, namespace, name = _identity(o)
    return f"{_slug(namespace) if namespace else '_cluster'}/{_slug(kind.lower())}-{_slug(name)}.yaml"


def write(report: dict[str, Any], directory: str | Path, dump: Any) -> list[str]:
    """Write each generated resource under the directory, one file each; a Secret is a note, never a manifest.

    Refuses to overwrite: a file that is there already is somebody's. Returns the paths written."""
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    base = root.resolve()
    planned: dict[str, str] = {}

    def plan(path: str, text: str, whole: str) -> None:
        # Two resources that would share a file (names that differ only in case, a kind of two groups) are told
        # apart by a hash of all that names them.
        taken = {p.lower(): p for p in planned}
        if path.lower() in taken and planned[taken[path.lower()]] != text:
            stem, dot, ending = path.partition(".")
            path = f"{stem}-{hashlib.sha256(whole.encode('utf-8', 'replace')).hexdigest()[:12]}{dot}{ending}"
        planned.setdefault(path, text)

    for row in report["rows"]:
        for o in row.objects:
            plan(file_of(o), "---\n" + dump(o), "/".join(_identity(o)))
        for s in row.secrets:
            kind = str(s["kind"])
            path = file_of({"kind": kind, "metadata": s})[: -len(".yaml")] + f".{kind.lower()}-not-written.txt"
            src = s["copyOf"]
            of = "made from the data of the rule"
            if src and kind == "Secret":
                of = f"a copy of Secret {src['namespace']}/{src['name']}, if that one is there (it is not looked at)"
            elif src:
                of = f"a copy of {kind} {src['namespace'] + '/' if src['namespace'] else ''}{src['name']}"
            end = (
                "kube-noob does not read or write what a Secret holds. Bring it there with what holds your secrets.\n"
                if kind == "Secret"
                else "kube-noob masks part of what it reads from a cluster (what a ConfigMap holds, what was applied "
                "last, a value that looks like a credential). Give the source as a file (-f) to have the copy "
                "written.\n"
            )
            text = f"{kind} {s['namespace']}/{s['name']} is {of} (policy {row.policy}, rule {row.rule}).\n{end}"
            plan(path, text, f"{kind}/{s['namespace']}/{s['name']}")
    targets = []
    for relative in sorted(planned):
        if (base / relative).is_symlink() or (base / relative).exists():
            raise FileExistsError(str(base / relative))
        target = (base / relative).resolve()
        if base not in target.parents:
            raise ValueError(f"a path that leaves the output directory through a link: {relative[:80]!r}")
        targets.append((relative, target))
    for relative, target in targets:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(planned[relative])
    return [relative for relative, _ in targets]
