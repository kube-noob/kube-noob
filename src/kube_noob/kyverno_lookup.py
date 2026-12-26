"""The ``context`` of a Kyverno rule in Python: what each name stands for when an expression first asks (G662).

An admission policy of Kubernetes cannot ask the API server for another object, so a rule with an ``apiCall`` in its
context does not compile. Over objects that are given, the call can be answered: ``/api/v1/namespaces/a/pods`` is the
Pods of ``a`` among them. This reads the entries as Kyverno 1.19.2 does (``pkg/engine/context``, ``loaders``,
``apicall``): an entry is loaded when an expression names it and not before, one that fails is not tried again before
the next element of a ``foreach``, and what it holds has gone through JSON.

What a call answers is only what is known. A list is every object of that kind there is, so it is followed when the
objects come from a cluster or are said to be all of them; an object that is not found is an error of the rule only
then too. A Secret is never read from a cluster, and what the API server sets on an object that comes from a file is
held back (`kyverno_generate.held`).
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from kube_noob import kyverno_context as kctx
from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_jmespath as kj
from kube_noob import kyverno_vars as kv
from kube_noob import vap

Obj = dict[str, Any]

#: The path of an object or a list of the API: its group and version, the namespace, the resource, the name.
_PATH = re.compile(
    r"/(?:api/(?P<core>[^/]+)|apis/(?P<group>[^/]+)/(?P<version>[^/]+))"
    r"(?:/namespaces/(?P<space>[^/]+)(?=/[^/]))?/(?P<plural>[^/]+)(?:/(?P<name>[^/]+))?(?P<more>/.*)?"
)
_VALUE = r"[A-Za-z0-9][-A-Za-z0-9_.]*"
#: A term of a selector that names a set, with one value or more: ``tier in (one, two)``.
_AMONG = re.compile(rf"\s*([^\s!=,()]+)\s+(in|notin)\s*\(\s*({_VALUE}(?:\s*,\s*{_VALUE})*)\s*\)\s*")
#: A term that holds the value of a label to a whole number: ``tier>1``.
_ORDER = re.compile(r"\s*([^\s!=,()<>]+)\s*([<>])\s*([^\s!=,()<>]+)\s*")
_TERMS = re.compile(r",(?![^()]*\))")
_LABEL = re.compile(r"\s*(?:(!)\s*([^\s!=,()]+)|([^\s!=,()]+)\s*(?:(==|=|!=)\s*([^\s!=,()]*))?)\s*")


def _map(value: Any) -> Obj:
    return value if isinstance(value, dict) else {}


def through_json(value: Any) -> Any:
    """The value as Kyverno holds it once an entry has written it as JSON and read it back: every number a float."""
    if value is None or isinstance(value, bool | str):
        return value
    if isinstance(value, int | float):
        number = float(value)
        if math.isnan(number) or math.isinf(number):
            raise kv.KyvernoError("a number that JSON cannot hold (NaN or infinity)")
        return number
    if isinstance(value, kv.Partial):
        return kv.Partial({k: through_json(v) for k, v in value.items()}, value.hidden, value.what)
    if isinstance(value, dict):
        return {k: through_json(v) for k, v in value.items()}
    if type(value) is kv.PartialList:
        return kv.PartialList(through_json(v) for v in value)
    return [through_json(v) for v in value] if type(value) is list else kv.read(kv.plain(value))


@dataclass
class Lookup:
    """What a rule may ask besides the object it looks at, and how much of it is known."""

    source: kg.Source
    #: The objects given are all there are of the kinds a rule looks up. Of a cluster that is so without saying.
    complete: bool = False
    now: str | None = None
    #: The namespace of a namespaced policy, which may look up nothing outside it.
    namespace: str = ""
    #: An object that is asked about as if it were not there yet, and so is in no answer.
    coming: Obj | None = None

    @property
    def whole(self) -> bool:
        return self.complete or self.source.live

    # -- a ConfigMap ---------------------------------------------------------------------------------------------------

    def config_map(self, space: str, name: str) -> Any:
        space = space or self.namespace or "default"
        if self.namespace and space != self.namespace:
            raise kv.KyvernoError(f"a ConfigMap of the namespace {space[:63]}, outside that of the policy")
        found = self._one("v1", "ConfigMap", space, name)
        whole = kg.held(found, self.source.live, False, f"the ConfigMap {space}/{name}")
        hidden = whole.hidden if isinstance(whole, kv.Partial) else {}
        kept = {"data": whole.get("data"), "metadata": whole.get("metadata")}
        if "data" in hidden:
            return kv.Partial({"metadata": kept["metadata"]}, {"data": hidden["data"]}, f"the ConfigMap {space}/{name}")
        return through_json(kept)

    def _one(self, api_version: str, kind: str, space: str, name: str) -> Obj:
        where = f"{kind} {space + '/' if space else ''}{name}"
        try:
            found = self.source.find(api_version, kind, space, name)
        except kg.Unread as exc:
            raise kv.NotFollowed(str(exc)) from exc
        if found is not None and not self._coming(found):
            return found
        if self.whole or found is not None:
            raise kv.KyvernoError(f"{where} not found")
        raise kv.NotFollowed(f"{where}, which the rule looks up and which is not among {self.source.described}")

    def _coming(self, o: Obj) -> bool:
        def about(x: Obj) -> tuple[Any, ...]:
            meta = kg._meta(x)
            return x.get("apiVersion"), x.get("kind"), meta.get("namespace"), meta.get("name")

        return self.coming is not None and about(o) == about(self.coming)

    # -- a call of the API server --------------------------------------------------------------------------------------

    def call(self, url: str) -> Any:
        """What ``GET url`` answers, or the error or the reason it is not known."""
        shown = url[:120]
        parts = urlsplit(url)
        if parts.scheme or parts.netloc or parts.fragment or re.search(r"[\s%\\]|//|/\.{1,2}(?:/|\Z)", parts.path):
            raise kv.NotFollowed(f"a call of {shown}, which is no plain path of the API")
        found = _PATH.fullmatch(parts.path)
        if found is None:
            raise kv.NotFollowed(f"a call of {shown}, which is no object or list of the API")
        if found["more"]:
            raise kv.NotFollowed(f"a call of {shown}, a part of an object")
        plural, name = found["plural"], found["name"] or ""
        space = found["space"] or ""
        version = found["core"] or f"{found['group']}/{found['version']}"
        if self.namespace and space != self.namespace:
            # `/api/v1/namespaces/<name>` is the Namespace itself, which such a policy may not read either.
            raise kv.KyvernoError(f"path {shown} is not in the namespace of the policy")
        kind, namespaced = self._kind(version, plural, shown)
        self._served(version, kind, shown)
        if name and namespaced and not space:
            raise kv.KyvernoError(f"{shown}: the server could not find the requested resource")
        if space and not namespaced:
            raise kv.KyvernoError(f"{shown}: the server could not find the requested resource")
        asked = parse_qsl(parts.query, keep_blank_values=True)
        if name:
            if asked:
                raise kv.NotFollowed(f"a call of {shown}, with a query on one object")
            return through_json(self._held(self._one(version, kind, space, name), kind))
        return self._list(version, kind, space, dict(asked), len(asked), shown)

    def _kind(self, api_version: str, plural: str, shown: str) -> tuple[str, bool]:
        group = api_version.rpartition("/")[0]
        if plural != plural.lower():
            # The path of a resource is in small letters, and the API server knows no other.
            raise kv.KyvernoError(f"{shown}: the server could not find the requested resource")
        for (g, kind), (called, namespaced, _) in vap.BUILT_IN.items():
            if g == group and called == plural:
                return kind, namespaced
        for o in self._every("apiextensions.k8s.io/v1", "CustomResourceDefinition"):
            spec = _map(o.get("spec"))
            names = _map(spec.get("names"))
            if spec.get("group") == group and names.get("plural") == plural:
                return str(names.get("kind")), spec.get("scope") != "Cluster"
        kinds = {
            (str(o.get("kind")), bool(kg._meta(o).get("namespace"))) for o in self._given(api_version)
            if plural in _plurals(str(o.get("kind")))
        }  # fmt: skip
        if len(kinds) != 1:
            raise kv.NotFollowed(f"a call of {shown}: what kind that is, the objects given do not say")
        return kinds.pop()

    def _served(self, api_version: str, kind: str, shown: str) -> None:
        """Whether the API server answers for the kind in that version: it has no other path than those it serves."""
        group, _, version = api_version.rpartition("/")
        missing = kv.KyvernoError(f"{shown}: the server could not find the requested resource")
        for o in self._every("apiextensions.k8s.io/v1", "CustomResourceDefinition"):
            spec = _map(o.get("spec"))
            names = _map(spec.get("names"))
            if spec.get("group") == group and names.get("kind") == kind:
                served = {v.get("name") for v in spec.get("versions") or [] if isinstance(v, dict) and v.get("served")}
                if version not in served:
                    raise missing
                return
        known = vap.BUILT_IN.get((group, kind))
        if known is None or known[2] == version or any(o.get("kind") == kind for o in self._given(api_version)):
            return
        if not group:
            raise missing  # the core group has one version
        raise kv.NotFollowed(f"a call of {shown}: whether the API server still serves {kind} as {api_version}")

    def _given(self, api_version: str) -> Iterable[Obj]:
        return [o for o in getattr(self.source, "objects", []) if o.get("apiVersion") == api_version]

    def _every(self, api_version: str, kind: str) -> list[Obj]:
        if self.source.live:
            return []
        return [o for o in self._given(api_version) if o.get("kind") == kind]

    def _held(self, o: Obj, kind: str) -> Any:
        meta = kg._meta(o)
        where = f"{kind} {str(meta.get('namespace')) + '/' if meta.get('namespace') else ''}{meta.get('name')}"
        if self.source.live:
            return kg.held(o, True, False, where)
        if not (meta.get("uid") and meta.get("resourceVersion")) or (kind == "Secret" and o.get("apiVersion") == "v1"):
            return kg.held(o, False, False, where)
        # An object as `kubectl get -o yaml` writes it is the one the server holds, but for the managed fields.
        why = f"metadata.managedFields of {where}, which kubectl leaves out"
        return kg._raised(kg._without(kv.read(o), ["metadata", "managedFields"], False, why), where)

    def _list(self, api_version: str, kind: str, space: str, asked: Mapping[str, str], n: int, shown: str) -> Any:
        if set(asked) - {"labelSelector", "fieldSelector"} or n != len(asked):
            raise kv.NotFollowed(f"a call of {shown}, with a query other than one selector of each kind")
        if not self.whole:
            raise kv.NotFollowed(
                f"the list {shown}, which is every {kind} there is: --complete says that the files hold them all"
            )
        if self.source.live:
            try:
                found = self.source.triggers([f"{api_version}/{kind}"])
            except kg.Unread as exc:
                raise kv.NotFollowed(str(exc)) from exc
        else:
            group = api_version.rpartition("/")[0]
            for o in getattr(self.source, "objects", []):
                other = str(o.get("apiVersion") or "")
                if o.get("kind") == kind and other != api_version and other.rpartition("/")[0] == group:
                    raise kv.NotFollowed(f"the list {shown}: a {kind} is among the files as {other}")
            found = self._every(api_version, kind)
        _selector(asked.get("labelSelector"), shown)
        kept = []
        seen = set()
        for o in found:
            meta = kg._meta(o)
            if (space and str(meta.get("namespace") or "") != space) or self._coming(o):
                continue
            if _labelled(kg.stored(o, self.source.live), asked.get("labelSelector")) and _fits(
                meta, asked.get("fieldSelector")
            ):
                about = (str(meta.get("namespace") or ""), str(meta.get("name")))
                if about in seen:
                    raise kv.NotFollowed(f"the list {shown}: {kind} {about[1]} is in the files more than once")
                if not meta.get("name"):
                    raise kv.NotFollowed(f"the list {shown}: a {kind} whose name the API server makes up")
                seen.add(about)
                kept.append(o)
        # The API server answers in the order of its keys, and leaves the kind out of the objects it knows itself.
        kept.sort(key=lambda o: f"{kg._meta(o).get('namespace') or ''}/{kg._meta(o).get('name')}".encode())
        built_in = (api_version.rpartition("/")[0], kind) in vap.BUILT_IN
        items = []
        for o in kept:
            whole = through_json(self._held(o, kind))
            if built_in:
                for key in ("apiVersion", "kind"):
                    whole.pop(key, None)
            items.append(whole)
        listed = kv.PartialList(items) if any(kv._partial(i) for i in items) else items
        return kv.Partial(
            {"kind": f"{kind}List", "apiVersion": api_version, "items": listed},
            {"metadata": "the metadata of a list, which only the API server knows"},
            f"the list {shown}",
        )


def _plurals(kind: str) -> set[str]:
    word = kind.lower()
    return {f"{word}s", f"{word}es", f"{word[:-1]}ies", word}


_LABEL_NAME = re.compile(r"([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]")
_LABEL_PREFIX = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")


def _selector(selector: str | None, shown: str) -> None:
    """Raise for a selector the API server refuses: a key or a value that no label can have."""

    def taken(key: str, values: Iterable[str]) -> bool:
        prefix, slash, name = key.rpartition("/")
        return (
            len(name) <= 63 and _LABEL_NAME.fullmatch(name) is not None
            and (not slash or (len(prefix) <= 253 and _LABEL_PREFIX.fullmatch(prefix) is not None))
            and all(not v or (len(v) <= 63 and _LABEL_NAME.fullmatch(v)) for v in values)
        )  # fmt: skip

    for term in _TERMS.split(selector) if selector else []:
        m, listed, order = _LABEL.fullmatch(term), _AMONG.fullmatch(term), _ORDER.fullmatch(term)
        if order is not None:
            # Anything but a whole number of 64 bits is refused there, and so is a sign, which no label begins with.
            key, values = order.group(1), [order.group(3) if _whole(order.group(3)) is not None else "-"]
        elif listed is not None:
            key, values = listed.group(1), re.split(r"\s*,\s*", listed.group(3))
        elif m is not None:
            key, values = m.group(2) or m.group(3), [m.group(5) or ""]
        else:
            raise kv.NotFollowed(f"the label selector {str(selector)[:80]}")
        if not taken(key, values):
            raise kv.KyvernoError(f"{shown}: the server rejected the request (the selector {term.strip()[:60]})")


def _whole(text: Any) -> int | None:
    """``strconv.ParseInt`` of the value of a label, which has no sign."""
    number = int(text) if isinstance(text, str) and re.fullmatch(r"[0-9]{1,40}", text) else None
    return number if number is not None and number < 1 << 63 else None


def _labelled(o: Obj, selector: str | None) -> bool:
    """A label selector of the API: names, equalities, sets of values, what is not there and whole numbers."""
    if not selector:
        return True
    labels = kg._meta(o).get("labels")
    labels = labels if isinstance(labels, dict) else {}
    for term in _TERMS.split(selector):  # at the commas outside brackets
        m, listed, order = _LABEL.fullmatch(term), _AMONG.fullmatch(term), _ORDER.fullmatch(term)
        if order is not None:
            has, limit = _whole(labels.get(order.group(1))), _whole(order.group(3))
            if has is None or limit is None or not (has > limit if order.group(2) == ">" else has < limit):
                return False
            continue
        if listed is not None:
            met = (labels.get(listed.group(1)) in re.split(r"\s*,\s*", listed.group(3))) == (listed.group(2) == "in")
            if not met:
                return False
            continue
        if m is None:
            raise kv.NotFollowed(f"the label selector {selector[:80]}")
        if m.group(1):
            met = m.group(2) not in labels
        elif m.group(4) is None:
            met = m.group(3) in labels
        else:
            met = (labels.get(m.group(3)) == m.group(5)) == (m.group(4) != "!=")
        if not met:
            return False
    return True


def _fits(meta: Obj, selector: str | None) -> bool:
    if not selector:
        return True
    for term in selector.split(","):
        key, equal, value = term.partition("=")
        if key not in {"metadata.name", "metadata.namespace"} or not equal or value.startswith("="):
            raise kv.NotFollowed(f"the field selector {selector[:80]}")
        if str(meta.get(key.partition(".")[2]) or "") != value:
            return False
    return True


# -- the names of a rule -----------------------------------------------------------------------------------------------


@dataclass
class _Entry:
    name: str
    kind: str
    said: Any
    level: int
    #: An expression has named it since the last element began: it is not tried again before the next.
    matched: bool = False
    loaded: bool = False
    value: Any = None


def _entries(context: Any, level: int, taken: Iterable[str]) -> list[_Entry]:
    if context is None:
        return []
    if not isinstance(context, list) or not all(isinstance(e, dict) for e in context):
        raise kv.NotFollowed("a context that is no list of entries")
    out: list[_Entry] = []
    names = set(taken)
    for e in context:
        name = str(e.get("name") or "")
        kinds = [k for k in e if k != "name"]
        if not kctx._NAME.match(name) or name in kctx._RESERVED or name.startswith("element") or name == "target":
            raise kv.NotFollowed(f"a context entry of the name {name[:40]!r}")
        if name in names:
            raise kv.NotFollowed(f"two context entries of the name {name}")
        if len(kinds) != 1:
            raise kv.NotFollowed(f"the context entry {name}, which is not of one kind")
        names.add(name)
        out.append(_Entry(name, kinds[0], e[kinds[0]], level))
    return out


@dataclass
class Names(kv.Deferred):
    """The JSON context of a rule. ``known`` is what the request says, and the rest is loaded when it is named."""

    known: kv.Partial
    lookup: Lookup
    entries: list[_Entry] = field(default_factory=list)
    level: int = 0
    upto: int | None = None

    @classmethod
    def of(cls, known: kv.Partial, lookup: Lookup, context: Any) -> Names:
        return cls(known, lookup, _entries(context, 0, ()))

    def ready(self, text: str) -> Any:
        """``LoadMatching``: the entries the text names are loaded, in the order they are written in."""
        for n, e in enumerate(self.entries[: self.upto]):
            if not e.matched and not e.loaded and kj.mentions(text, e.name):
                e.matched = True
                e.value, e.loaded = self._load(n, e), True
        loaded = {e.name: e.value for e in self.entries if e.loaded}
        return kv.Partial({**self.known, **loaded}, self.known.hidden, self.known.what) if loaded else self.known

    def element(self, element: Any, index: int, nesting: int, context: Any) -> Names:
        """The names inside a foreach: the element, its index, and the entries of the foreach itself."""
        for e in self.entries:
            e.matched = False
        inner = kv.with_element(self.known, element, index)
        about = {f"element{nesting}": inner["element"], f"elementIndex{nesting}": inner["elementIndex"]}
        kept = {k: inner[k] for k in inner if k not in {"element0", "elementIndex0"} or k in self.known}
        for k in ("element0", "elementIndex0"):
            if k in self.known:
                kept[k] = self.known[k]
        known = kv.Partial({**kept, **about}, self.known.hidden, self.known.what)
        level = self.level + 1
        own = _entries(context, level, (e.name for e in self.entries))
        return Names(known, self.lookup, [*self.entries, *own], level)

    # -- loaders -------------------------------------------------------------------------------------------------------

    def _load(self, n: int, e: _Entry) -> Any:
        below = Names(self.known, self.lookup, self.entries, self.level, n)
        if e.level < self.level and any(kj.mentions(t, w) for t in kctx._queries(e.kind, e.said)
                                        for w in ("element", "elementIndex")):  # fmt: skip
            raise kv.NotFollowed(f"the context entry {e.name} of the rule, which reads the element of a foreach")
        try:
            if e.kind == "variable":
                return self._variable(e, below)
            if e.kind == "configMap":
                name, space = (self._text(e, below, key) for key in ("name", "namespace"))
                return self.lookup.config_map(space, name)
            if e.kind == "apiCall":
                return self._call(e, below)
        except kv.NotFollowed:
            raise
        except kv.KyvernoError as exc:
            raise kv.KyvernoError(f"failed to load the context entry {e.name}: {exc}") from exc
        told = {"imageRegistry": "which asks an image registry", "globalReference": "which reads Kyverno's own cache"}
        raise kv.NotFollowed(f"the context entry {e.name} ({e.kind}), {told.get(e.kind, 'a kind not known here')}")

    def _text(self, e: _Entry, below: Names, key: str) -> str:
        said = e.said.get(key) if isinstance(e.said, dict) else None
        if said is None:
            return ""
        found = kv.substitute(kv.read(said), below, "CREATE", self.lookup.now)
        if not isinstance(found, str):
            raise kv.KyvernoError(f"{e.kind}.{key} is no text once its variables are worked out")
        return found

    def _variable(self, e: _Entry, below: Names) -> Any:
        """``variableLoader.loadVariable``."""
        if not isinstance(e.said, dict) or set(e.said) - {"value", "jmesPath", "default"}:
            raise kv.NotFollowed(f"the context entry {e.name}, which is no variable")
        now = self.lookup.now
        path = self._text(e, below, "jmesPath")
        default = None
        if e.said.get("default") is not None:
            default = kv.substitute(kv.read(e.said["default"]), below, "CREATE", now)
        output = default
        given = e.said.get("value") is not None
        value = kv.substitute(kv.read(e.said["value"]), below, "CREATE", now) if given else below
        if path:
            try:
                found = kv.search(path, value, now, partly=True)
                # Nothing found in a value given is nothing; nothing found in the request leaves the default.
                output = found if given or found is not None else default
            except kv.KyvernoError:
                if default is None:
                    raise
        elif given:
            output = value
        if output is None:
            raise kv.KyvernoError("it evaluated to nil")
        return through_json(output)

    def _call(self, e: _Entry, below: Names) -> Any:
        """``apiCall.FetchAndLoad``."""
        known = {"urlPath", "method", "data", "service", "jmesPath", "default"}
        if not isinstance(e.said, dict) or set(e.said) - known:
            raise kv.NotFollowed(f"the context entry {e.name}, which is no apiCall")
        if e.said.get("service"):
            raise kv.NotFollowed(f"the context entry {e.name}, which asks a service")
        if str(e.said.get("method") or "GET") != "GET" or e.said.get("data"):
            raise kv.NotFollowed(f"the context entry {e.name}, which posts to the API server")
        url = self._text(e, below, "urlPath")
        default = e.said.get("default")
        # `Fetch` puts the variables into the whole entry before it calls, and one without a value ends it there.
        kv.substitute(kv.read({k: e.said.get(k) for k in ("jmesPath", "default")}), below, "CREATE", self.lookup.now)
        try:
            found = self.lookup.call(url)
        except kv.KyvernoError:
            if default is None:
                raise
            return through_json(kv.read(default))  # as it is written: Kyverno puts no variable into it
        path = self._text(e, below, "jmesPath")
        return through_json(kv.search(path, found, self.lookup.now, partly=True)) if path else found
