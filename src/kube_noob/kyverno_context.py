"""The ``context`` of a Kyverno rule, as far as an admission policy of Kubernetes can have it (G659).

A context entry gives a name to something a rule reads: an expression (``variable``), a ConfigMap, the answer of the
API server, an image's data from a registry. Kubernetes has a place for three of them. An expression is a variable of
the policy. A ConfigMap named in the policy is the policy's parameter (``paramKind``), read by the API server from its
own cache. And the namespace of the request is ``namespaceObject``. Anything else is a call Kyverno makes while the
request waits, and is refused here by its name.

Kyverno loads an entry when an expression first has its name in it, and an entry that has no value is then an error of
that whole expression, also behind a ``||`` that would take a missing field for nothing (``deferred.go``).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import kyverno_conditions as kcond
from kube_noob import kyverno_jmespath as kj
from kube_noob.kyverno_jmespath import ERRS, NotTaken, Unwritten, Val, World

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_RESERVED = {"request", "serviceAccountName", "serviceAccountNamespace", "images", "element", "elementIndex"}
_PLAIN = re.compile(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?\Z")
#: The namespace a request is about, asked of the API server: what `namespaceObject` is.
_OWN = r"\{\{\s*(request\.namespace|request\.(object|oldObject)\.metadata\.namespace)\s*\}\}"
_OWN_NAMESPACE = re.compile(rf"/api/v1/namespaces/{_OWN}\Z")
_ELEMENT = re.compile(r"(?<![A-Za-z0-9_])element(Index)?[0-9]*(?![A-Za-z0-9_])")


@dataclass
class Loaded:
    """What came of a rule's entries: the names they give, and the ConfigMap the policy needs as its parameter."""

    world: World
    #: Its name and its namespace, "" for the namespace of the request.
    param: tuple[str, str] | None = None
    notes: list[str] = field(default_factory=list)
    #: Where the entries are not variables of the policy: the names to bind around what reads them.
    around: list[tuple[str, str]] = field(default_factory=list)

    def wrap(self, body: str) -> str:
        """The expression with the entries it reads worked out in front of it. Kyverno loads no other."""
        for name, value in reversed(self.around):
            if re.search(rf"\b{name}\b", body):
                body = f"[{value}].map({name}, {body})[0]"
        return body


def load(
    entries: Any,
    world: World,
    names: Any,
    delete: bool,
    namespace: str = "",
    asked: list[tuple[str, str]] | None = None,
    values: dict[str, Any] | None = None,
    config_maps: Mapping[tuple[str, str], Any] | None = None,
    first: Loaded | None = None,
    sure: frozenset[str] = frozenset(),
    nested: bool = False,
) -> Loaded:
    """The names a ``context`` gives, in ``world.bound``, each able to use those before it. An entry that cannot be had
    is refused where something asks for it. With ``asked`` each is put there as a variable of the policy. ``namespace``
    is that of a namespaced policy, and ``values`` what a values file of ``kyverno test`` says of the rule.
    ``config_maps``, by namespace and name, are written into the policy where a rule reads them. ``nested``:
    in a foreach inside another.

    ``first`` is given where Kyverno reads a rule again for the object as it was before an update. It does not load
    the entries again: one that the first reading asked for keeps what it was for the new object, and only one that
    nothing had asked for is worked out for the old. ``sure`` are those the first reading must have asked for."""
    out = Loaded(world)
    if entries is None:
        return out
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise Unwritten("a context that is no list of entries")
    called = [str(e.get("name") or "") for e in entries]
    for name, entry in zip(called, entries, strict=True):
        if not name or name.partition(".")[0] in _RESERVED:
            raise NotTaken(f"an entry of the name {name[:40]!r}, which Kyverno has for something else")
        if not _NAME.match(name) or name.startswith("element") or name == "target":
            raise Unwritten(f"a context entry of the name {name[:40]!r}")
        if name in world.bound or called.count(name) > 1:
            raise Unwritten(f"two context entries of the name {name}")
        kinds = [k for k in entry if k != "name"]
        if len(kinds) != 1:
            raise Unwritten(f"the context entry {name}, which is not of one kind")
        if first is not None and name in sure:
            kept = first.world.bound[name]
            out.world = replace(out.world, bound={**out.world.bound, name: kept}, entries=(*out.world.entries, name))
            continue
        try:
            val = _entry(
                name, kinds[0], entry[kinds[0]], out, names, delete, namespace, values or {}, config_maps or {}
            )
        except NotTaken:
            raise
        except Unwritten as exc:
            val = Val("", where=f"!{exc}")
        was = first.world.bound[name] if first is not None else None
        if was is not None and not val.where and not was.where:
            val = _either(was, _kept(val, out, names, asked), name, out, names)
        elif was is not None:
            val = was
        if not val.where:
            val = _kept(val, out, names, asked)
        out.world = replace(out.world, bound={**out.world.bound, name: val}, entries=(*out.world.entries, name))
        if nested:
            out.world = replace(out.world, unknown=(*out.world.unknown, name))
    return out


def _queries(kind: str, entry: Any) -> Iterator[str]:
    """Every expression an entry has Kyverno look up."""
    if isinstance(entry, str):
        yield from kj.template(entry)[1]
        return
    if isinstance(entry, dict):
        if kind == "variable" and isinstance(entry.get("jmesPath"), str) and entry.get("value") is None:
            yield entry["jmesPath"]
        for v in entry.values():
            yield from _queries("", v)
    elif isinstance(entry, list):
        for v in entry:
            yield from _queries("", v)


def _either(was: Val, now: Val, name: str, out: Loaded, names: Any) -> Val:
    """An entry in the second reading, where it cannot be told which of the two values Kyverno has: the one of both
    where they are the same."""
    if was.cel == now.cel:
        return was
    a, b = names.new("a"), names.new("b")
    cel = f"[{_ok(was, names)}].map({a}, [{_ok(now, names)}].map({b}, {a} == {b} ? {a} : [dyn({kj.UNDECIDED})])[0])[0]"
    out.notes.append(
        f"an update of an object that already broke this rule is refused where {name} of its context has changed and "
        "it is not known which of the two values Kyverno holds the old object to"
    )
    fails = was.fails or now.fails
    if not was.miss and not now.miss:
        cel = f"[{was.cel}].map({a}, [{now.cel}].map({b}, {a} == {b} ? {a} : dyn({kj.UNDECIDED}))[0])[0]"
        return Val(cel, fails=fails, kind=was.kind if was.kind == now.kind else "")
    return Val(cel, True, errs=True, fails=fails, unordered=was.unordered or now.unordered)


def loaded_by(texts: Any, entries: Any) -> frozenset[str]:
    """The entries that must have been loaded where every variable in ``texts`` was looked up."""
    listed = [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
    asked = [text for part in texts for text in _queries("", part)]
    out: set[str] = set()
    for e in reversed(listed):  # an entry reads only those before it
        name = str(e.get("name"))
        if any(kj.mentions(text, name) for text in asked):
            out.add(name)
            for kind in e:
                asked += list(_queries(kind, e[kind])) if kind != "name" else []
    return frozenset(out)


def _kept(val: Val, out: Loaded, names: Any, asked: list[tuple[str, str]] | None) -> Val:
    if asked is None:
        held = names.new("ctx")
        out.around.append((held, val.cel))
        return replace(val, cel=held)
    for held, same in asked:
        if same == val.cel:
            return replace(val, cel=f"variables.{held}")
    held = f"ctx{len(asked) + 1}"
    asked.append((held, val.cel))
    return replace(val, cel=f"variables.{held}")


def _entry(
    name: str, kind: str, entry: Any, out: Loaded, names: Any, delete: bool, namespace: str, values: dict[str, Any],
    config_maps: Mapping[tuple[str, str], Any],
) -> Val:  # fmt: skip
    if kind == "variable":
        return _variable(entry, out.world, names, delete)
    if kind in {"configMap", "apiCall", "imageRegistry", "globalReference"} and out.world.cli:
        # `kyverno test` asks nobody: such an entry is what the values file says it is, or nothing at all.
        if name not in values:
            raise Unwritten(f"the {kind} {name}, of which the values file of the test says nothing")
        return _given(values[name])
    if kind == "configMap":
        wanted = _config_map(entry, namespace)
        given = config_maps.get((wanted[1], wanted[0]))
        if given is not None:
            about = {k: v for k, v in (given.get("metadata") or {}).items() if k in {"name", "labels", "annotations"}}
            out.notes.append(
                f"what the ConfigMap {wanted[1]}/{wanted[0]} holds is written into the policy: compile again when it "
                "changes"
            )
            data = given.get("data")  # one without data has null there, and not an empty map
            return _given({"data": dict(data) if isinstance(data, dict) else None, "metadata": about})
        if out.param is not None and out.param != wanted:
            raise Unwritten("a second ConfigMap, where an admission policy has one parameter")
        out.param = wanted
        return Val("", where="configMap")
    if kind == "apiCall":
        return _api_call(entry, out, names)
    if kind == "imageRegistry":
        raise Unwritten("a lookup in an image registry while the request waits")
    if kind == "globalReference":
        raise Unwritten("an entry of Kyverno's global context, which is a call of the API server kept in memory")
    raise Unwritten(f"a context of the kind {kind}")


def _floats(value: Any) -> Any:
    """What an entry holds has been written as JSON and read again, so every number in it is a float."""
    if isinstance(value, list):
        return [_floats(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _floats(v) for k, v in value.items()}
    if isinstance(value, int) and not isinstance(value, bool):
        try:
            return float(value)
        except OverflowError as exc:
            raise Unwritten("a number that is past what a float holds") from exc
    return value


def _given(value: Any) -> Val:
    if "{{" in json.dumps(value):
        raise Unwritten("a context value with an escaped variable in it")
    value = _floats(value)
    texts = (value,) if isinstance(value, str) else None
    return Val(f"dyn({kj.literal(value)})", texts=texts, kind=kcond._kind(value), lit=(value,))


def _said(raw: Any, world: World, names: Any, delete: bool) -> Val:
    return _given(raw) if not kcond.has_variables(raw) else kcond.operand(_floats(raw), world, names, delete)


def _ok(val: Val, names: Any) -> str:
    """A list of one, or of two where there is no value, which is an error to whoever asks for it."""
    if not val.miss:
        return f"[dyn({val.cel})]"
    o = names.new("o")
    return f"[{val.cel}].map({o}, size({o}) != 1 ? {ERRS} : {o})[0]"


def _not_null(cel: str, names: Any) -> str:
    o = names.new("o")
    return f"[{cel}].map({o}, size({o}) != 1 || {o}[0] == null ? {ERRS} : {o})[0]"


def _variable(entry: Any, world: World, names: Any, delete: bool) -> Val:
    """``loadVariable``: the value or what the path finds in it, or in the request, and else the default."""
    if not isinstance(entry, dict) or set(entry) - {"jmesPath", "value", "default"}:
        raise NotTaken("a context variable that is no jmesPath, value and default")
    path, value, default = entry.get("jmesPath"), entry.get("value"), entry.get("default")
    if path is not None and (not isinstance(path, str) or not path.strip()):
        raise NotTaken("a context variable with a jmesPath that is no text")
    if path is None and (value is None or default is not None):
        raise NotTaken("a context variable without a jmesPath, with a default or without a value")
    given = _said(value, world, names, delete) if value is not None else None
    spare = _said(default, world, names, delete) if default is not None else None
    if path is None:
        assert given is not None  # noqa: S101 -- by the test above
        return given if given.lit is not None else _entered(given, _not_null(_ok(given, names), names), [given])
    if default is not None and value is None and any(kj.mentions(path, n) for n in world.fragile()):
        # Its error is hidden by the default, and Kyverno does not try that other entry a second time.
        raise Unwritten("a context variable with a default for another entry that may have no value")
    text, held = kj.template(path)
    if delete:  # in a variable only, and not in the path itself
        held = [h.replace("request.object", "request.oldObject") for h in held]
    for content in held:
        if not kcond._allowed(content, world):
            raise NotTaken(f"the variable {content.strip()[:60]!r}, which Kyverno does not take")
    o, a, d = names.new("o"), names.new("a"), names.new("d")
    try:
        if value is None:
            found = kj.write(text, world, names, held)
            listed = found.cel if found.miss else f"[dyn({found.cel})]"
        else:
            n = names.new("v")
            found = kj.write_on(text, world, names, held, Val(n))
            listed = f"[{o}[0]].map({n}, {found.cel if found.miss else f'[dyn({found.cel})]'})[0]"
    except kj.JmesSyntaxError as exc:
        raise NotTaken(f"a context variable whose jmesPath Kyverno does not take: {exc}") from exc
    # The default stands in for a path that finds nothing and for one that ends in an error. An error in the default
    # itself, or in the value, is one whether it is needed or not.
    if spare is None:
        cel = _not_null(listed, names)
    elif value is None:
        cel = f"[{listed}].map({a}, size({a}) == 1 && {a}[0] != null ? {a} : {d})[0]"
    else:  # a value that has null at the path is null, and then there is no value at all
        cel = f"[{listed}].map({a}, size({a}) == 1 ? ({a}[0] == null ? {ERRS} : {a}) : {d})[0]"
    if spare is not None and spare.lit is None:  # which may itself be null, and then there is no value
        cel = _not_null(cel, names)
    if given is not None:
        cel = f"[{_ok(given, names)}].map({o}, size({o}) == 2 ? {o} : {cel})[0]"
    # A variable inside the path is looked up before it, and no default stands in for that one.
    inner = [kj.Writer(world, names, held).inner(i) for i in kj.marks(text)] if spare is not None else []
    inner = [val for val in inner if val.miss]
    for val in inner:
        t = names.new("t")
        cel = f"[{_ok(val, names)}].map({t}, size({t}) == 2 ? {t} : {cel})[0]"
    if spare is not None:
        cel = f"[{_ok(spare, names)}].map({d}, size({d}) == 2 ? {d} : {cel})[0]"
    parts = [v for v in (given, found, spare) if v is not None]
    sure = value is None and spare is not None and spare.lit is not None and not inner
    return _entered(found if spare is None or found.kind == spare.kind else Val(""), cel, parts, sure=sure)


def _entered(like: Val, cel: str, parts: list[Val], sure: bool = False) -> Val:
    """An entry's value. ``sure``: whatever it reads, it has one."""
    made = Val(
        f"{cel}[0]" if sure else cel, not sure, kind=like.kind, errs=not sure,
        fails=any(p.fails for p in parts), unordered=any(p.unordered for p in parts),
    )  # fmt: skip
    return made


def _config_map(entry: Any, policy_namespace: str) -> tuple[str, str]:
    if not isinstance(entry, dict) or set(entry) - {"name", "namespace"}:
        raise Unwritten("a context configMap that is no name and namespace")
    name, namespace = entry.get("name"), entry.get("namespace") or policy_namespace or "default"
    if not isinstance(name, str) or not _PLAIN.match(name):
        raise Unwritten("a ConfigMap whose name is worked out while the rule runs")
    if isinstance(namespace, str) and re.fullmatch(_OWN, namespace) and not policy_namespace:
        return name, ""
    if not isinstance(namespace, str) or not _PLAIN.match(namespace):
        raise Unwritten("a ConfigMap whose namespace is worked out while the rule runs")
    if policy_namespace and namespace != policy_namespace:
        raise Unwritten("a ConfigMap of another namespace, which Kyverno refuses to a namespaced policy")
    return name, namespace


def _api_call(entry: Any, out: Loaded, names: Any) -> Val:
    """The one call an admission policy has the answer of: the namespace the request is about."""
    path = str(entry.get("urlPath") or "") if isinstance(entry, dict) else ""
    if not _OWN_NAMESPACE.match(path) or set(entry) - {"urlPath", "jmesPath", "method"} or (
        entry.get("method") not in {None, "", "GET"}
    ):  # fmt: skip
        shown = path or str((entry.get("service") or {}).get("url") if isinstance(entry, dict) else "") or "a service"
        raise Unwritten(f"a call of the API server while the request waits ({shown[:80]})")
    asked = entry.get("jmesPath")
    if not isinstance(asked, str) or not asked.strip() or "{{" in asked:
        raise Unwritten("the whole of a namespace")
    try:
        found = kj.write_on(asked, replace(out.world, bound={}, entries=()), names, [], Val("", where="namespace"))
    except kj.JmesSyntaxError as exc:
        raise Unwritten(f"a jmesPath Kyverno does not take: {exc}") from exc
    listed = found.cel if found.miss else f"[dyn({found.cel})]"
    out.notes.append(
        "the namespace of the request is read from the API server's own cache (namespaceObject), not by a call"
    )
    return _entered(found, f"(namespaceObject == null ? {ERRS} : {_ok(Val(listed, True), names)})", [found])


def check(entries: Any) -> None:
    """Refuse a context Kyverno's own check of a policy does not take, for a rule that reads none of it."""
    from kube_noob.kyverno_compile import _Names

    try:
        load(entries, World(), _Names(), False)
    except NotTaken:
        raise
    except Unwritten:
        return


def reads_element(entries: Any) -> bool:
    """Whether a rule's own entries name the element of a foreach, which Kyverno gives them only the first of."""
    return _ELEMENT.search(json.dumps(entries)) is not None
