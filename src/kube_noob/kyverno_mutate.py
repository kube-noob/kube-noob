"""Kyverno's legacy mutate rules, compiled to MutatingAdmissionPolicies that give the same object (G665).

Kyverno 1.20 no longer runs ``ClusterPolicy`` and ``Policy``. Their validate rules are compiled by
``kube_noob.kyverno_compile``; this compiles their mutate rules into the mutating admission policies of Kubernetes
itself. One Kyverno policy becomes one ``MutatingAdmissionPolicy`` and its binding, with one mutation for each rule in
the order Kyverno runs them: the API server hands each mutation the object the one before it left, as Kyverno hands
each rule the object the rule before it left, and nothing orders two separate policies.

**A rule is compiled exactly or not at all.** A mutation is a CEL expression whose value is a JSON patch. What it has
to give is the object Kyverno 1.19.2 gives, and that is the work of three things read from their source and held to
Kyverno's command line by ``scripts/kyverno_mutate_parity.py``:

- Kyverno's own reading of the overlay before it is merged (``pkg/engine/mutate/patch/strategicPreprocessing.go``):
  ``+(key)`` is added where the key is not there, ``(key)`` and ``<(key)`` are conditions that end the rule without a
  change, an element of a list with an anchor in it is held to every element of the object's list, and a map that
  ends up empty is taken out of the overlay, so an overlay cannot add an empty map.
- kustomize's strategic merge (kyaml ``merge2``), which Kyverno calls with new elements put first. It merges a list
  by a key only where its schema says so, and its schema is Kubernetes 1.21's (``kube_noob.kyverno_merge_keys``). An
  element the overlay names is moved to the front of its list; a list that has no merge key there is replaced whole.
- ``patchesJson6902``, which Kyverno applies with paths made where they are missing, with a remove of what is not
  there let through, and with negative indexes.

What is not followed is refused with the reason when the policy is compiled. Where only the object can tell (a list
whose elements have no name, an object that carries a ``kind`` of its own in a place the schema does not know), the
expression fails on purpose, and a mutation that fails refuses the request: the compiled policy may refuse what
Kyverno let through, and never leaves unchanged what Kyverno would have changed.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import math
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_conditions as kcond
from kube_noob import kyverno_context as kctx
from kube_noob import kyverno_exceptions as kexc
from kube_noob import kyverno_image_parts as kimg
from kube_noob import kyverno_jmespath as kj
from kube_noob.kyverno_merge_keys import ROOTS, TYPES

Obj = dict[str, Any]

#: The API versions a MutatingAdmissionPolicy is served at, and the Kubernetes that serves each.
#: 1.34 serves v1beta1 as well, but takes no list functions (`flatten`, `lists.range`) in a new policy.
VERSIONS = {"v1": "Kubernetes 1.36 or newer", "v1beta1": "Kubernetes 1.35, with the v1beta1 API turned on"}
GROUP = "admissionregistration.k8s.io"
MATCH = "kube-noob.kyverno.io/shown"
#: How Kyverno's reading of an overlay against an object ends: merged, ended by a conditional or by a global anchor
#: (both leave the object as it is), or an error of the rule.
_OK, _COND, _ERROR, _GLOBAL = 0, 1, 2, 3
#: A rule whose kinds fit more schemas than this is refused: the expression has one merge for each.
MAX_SCHEMAS = 8
UNDECIDED = kc.UNDECIDED
FAILS = kj.FAILS
#: A key Kubernetes' JSON patch takes in a path as it is written: the API server quotes a path the way Go does.
_PLAIN_KEY = re.compile(r"[\x20-\x7e]*\Z")


# The API server takes an expression only if its checker can tell that it is a list of patches, and a value read
# from the object (an element of a foreach, a variable) has no type it knows. Adding an empty list of patches gives
# the whole its type and changes nothing: measured on Kubernetes 1.35, where the same expression without it is
# turned down with "must evaluate to list(JSONPatch) but got dyn".
_TYPED = ' + lists.range(0).map(z, JSONPatch{op: "remove", path: "/"})'


class Refused(kc.Refused):
    """A mutate rule that is not compiled, and why."""


class _Undecided(Exception):
    """Only the object can tell, and for the one this stands for it cannot be told: the expression fails there."""


@dataclass
class Compiled:
    """One mutate rule of one policy: compiled into its policy's mutations, or why not."""

    policy: str
    rule: str
    #: The rule this one was written from, when Kyverno writes it again for the controllers of pods.
    source: str
    how: str
    #: The mutations of the rule, in order: CEL for a JSON patch each.
    expressions: list[str] = field(default_factory=list)
    refused: str = ""
    notes: list[str] = field(default_factory=list)
    #: The requests the API server has to show the policy for this rule.
    resource_rules: list[Obj] = field(default_factory=list)
    #: The kinds the rule is for, as it names them, and the places of an object its patch writes (`_writes`).
    kinds: list[str] = field(default_factory=list)
    writes: list[tuple[str, ...]] = field(default_factory=list)
    #: What it reads by the name ``images``, as the places those images are at.
    images: Places = frozenset()
    #: The ConfigMap it reads as the parameter of the policy: its name, and its namespace ("": that of the request).
    param: tuple[str, str] | None = None
    #: The PolicyExceptions that name it, and the places their match blocks look at, on the object as it was sent.
    exceptions: list[str] = field(default_factory=list)
    as_sent: Places = frozenset()


@dataclass
class CompiledPolicy:
    """A Kyverno policy's mutate rules, and the MutatingAdmissionPolicy and binding made of those that compiled."""

    policy: str
    rules: list[Compiled] = field(default_factory=list)
    objects: list[Obj] = field(default_factory=list)

    @property
    def name(self) -> str:
        return str(self.objects[0]["metadata"]["name"]) if self.objects else ""


# -- CEL, written ------------------------------------------------------------------------------------------------------


def _literal(value: Any) -> str:
    """A value of an overlay as CEL. Kyverno holds every number of a policy as a float, and writes a whole one as an
    integer."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        if isinstance(value, float) and not math.isfinite(value):
            raise Refused("a number that is no number")
        if value == int(value):
            if abs(value) >= 2**53:
                raise Refused(f"the number {value}, which is past what Kyverno's float holds exactly")
            return str(int(value))
        text = repr(float(value))
        return text if "." in text or "e" in text or "E" in text else text + ".0"
    if isinstance(value, str):
        return kc.q(value)
    if isinstance(value, list):
        return "[" + ", ".join(f"dyn({_literal(v)})" for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(f"{kc.q(str(k))}: dyn({_literal(v)})" for k, v in value.items()) + "}"
    raise Refused("a null in the patch, with which Kyverno 1.19 ends in an error")


def _number_text(value: Any) -> str:
    """A number or a truth value of an overlay as Go writes it in JSON, or "" where that is not followed."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if value == int(value):
        return str(int(value))
    return repr(float(value)) if 1e-4 <= abs(value) < 1e15 else ""


def _pointer(key: str) -> str:
    return key.replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True)
class _Path:
    """A JSON pointer, as the pieces of a CEL text: what is written, and what the object gives (an index)."""

    parts: tuple[tuple[bool, str], ...] = ()

    def key(self, key: str) -> _Path:
        return _Path((*self.parts, (False, "/" + _pointer(key))))

    def index(self, expression: str) -> _Path:
        return _Path((*self.parts, (False, "/"), (True, f"string({expression})")))

    def cel(self) -> str:
        out: list[str] = []
        text = ""
        for dynamic, part in self.parts:
            if dynamic:
                if text:
                    out.append(kc.q(text))
                    text = ""
                out.append(part)
            else:
                text += part
        if text or not out:
            out.append(kc.q(text))
        return " + ".join(out)


def _add(path: _Path, value: str) -> str:
    return f'JSONPatch{{op: "add", path: {path.cel()}, value: {value}}}'


def _concat(parts: Iterable[str]) -> str:
    kept = [p for p in parts if p != "[]"]
    if not kept:
        return "[]"
    return kept[0] if len(kept) == 1 else "(" + " + ".join(kept) + ")"


def _first(parts: list[str], names: kc._Names) -> str:
    """The first of these that is not 0, or 0: how a walk that stops at its first error ends."""
    parts = [p for p in parts if p != "0"]
    if not parts:
        return "0"
    out = parts[-1]
    for part in reversed(parts[:-1]):
        if part.isdigit():
            out = part
            continue
        s = names.new("s")
        out = kc.let(s, part, f"({s} != 0 ? {s} : {out})")
    return out


def _both(a: str, b: str) -> str:
    if a == "true":
        return b
    if b == "true" or a == "false":
        return a
    return "false" if b == "false" else f"({a} && {b})"


def _either(a: str, b: str) -> str:
    if a == "false":
        return b
    if b == "false" or a == "true":
        return a
    return "true" if b == "true" else f"({a} || {b})"


def _there(m: str, key: str) -> str:
    """Whether the map holds something under the key: Kyverno and kustomize take a null for nothing."""
    return f"({kc.has(m, key)} && {kc.at(m, key)} != null)"


# -- variables (pkg/engine/variables) ----------------------------------------------------------------------------------

#: A text Kyverno's patterns read as itself and nothing else: no wildcard, no operator, no number, no quantity.
_PLAIN_WORD = "^[A-Za-z][A-Za-z0-9_./:-]*$"
#: What may stand between double quotes, and between single ones, in YAML without meaning anything but itself.
_IN_DOUBLE = "^[ !#-\\[\\]-~]*$"
_IN_SINGLE = "^[ -&(-~]*$"
#: A value outside quotes that YAML reads as this text and nothing else: a name with a dot in it, from a letter on.
_IN_NONE = "^[A-Za-z][A-Za-z0-9-]*([.][A-Za-z0-9-]+)+$"
_INDEX_NAME = re.compile(r"elementIndex[0-9]*\Z")


def _dynamic(value: Any) -> bool:
    return isinstance(value, str) and ("{{" in value or "$(" in value)


def _within(world: kj.World, body: str) -> str:
    """An expression with the entries of the context it reads worked out in front of it, and no others."""
    for name, value in reversed(world.around):
        if re.search(rf"\b{name}\b", body):
            body = f"[{value}].map({name}, {body})[0]"
    return body


def _loaded(context: Any, world: kj.World, names: kc._Names, notes: list[str], namespace: str = "",
            config_maps: Mapping[tuple[str, str], Obj] | None = None, nested: bool = False
            ) -> tuple[kj.World, tuple[str, str] | None]:  # fmt: skip
    """The entries of a ``context`` as names in the world of what reads them, and the ConfigMap the policy needs as
    its parameter."""
    if not context:
        return world, None
    try:
        got = kctx.load(context, world, names, False, namespace, None, None, config_maps, nested=nested)
    except kj.Unwritten as exc:
        raise Refused(f"a context with {exc}") from exc
    notes += [n for n in got.notes if n not in notes]
    return dataclasses.replace(got.world, around=(*world.around, *got.around)), got.param


class _Vars:
    """Kyverno's ``{{ }}`` in a patch, written as CEL. A variable that names a field that is not there is an error of
    the rule. A leaf that is one variable and nothing else takes its value as it is; in a longer text a number is
    written as Go writes a float, a truth value as ``true`` or ``false``, and a null as ``null``."""

    def __init__(self, world: kj.World, names: kc._Names) -> None:
        self.world, self.names = world, names
        #: What each mark in a text stands for: a variable inside another (`kj.template`).
        self.held: list[str] = []
        #: Each variable that can name a field that is not there. Kyverno puts every value in before it reads the
        #: patch, so one that is missing ends the rule in an error wherever in the patch it stands.
        self.forced: list[str] = []
        self._written: dict[str, str] = {}

    def every(self, node: Any, anchors: bool | None = None) -> None:
        """Reads every variable of a patch, also one in a part the anchors beside it leave out: Kyverno puts the
        values in before it looks at an anchor, and one that is missing is the rule's error all the same. So is a
        value that holds a variable of its own, put into a longer text, which Kyverno reads again (`text`)."""
        anchors = _anchored(node) if anchors is None else anchors
        if isinstance(node, dict):
            for key, value in node.items():
                self.every(key, anchors)
                self.every(value, anchors)
        elif isinstance(node, list):
            for value in node:
                self.every(value, anchors)
        elif isinstance(node, str) and "{{" in node:
            parts = self.parts(node)
            for dynamic, part in parts:
                if dynamic:
                    self.value(part)
            if anchors and len(parts) > 1:
                self.forced.append(self.text(node))

    def first(self, patch: str) -> str:
        """The patch, read only once every variable has been: a missing one is the rule's error whatever else is."""
        if not self.forced:
            return patch
        u = self.names.new("u")
        return kc.let(u, "[" + ", ".join(f"dyn({v})" for v in dict.fromkeys(self.forced)) + "]", patch)

    def parts(self, raw: str) -> list[tuple[bool, str]]:
        """The text cut into what is written (False) and the JMESPath of each variable (True)."""
        if "$(" in raw:
            raise Refused("a reference $( ) to another part of the patch")
        if "\\{{" in raw or "\\}}" in raw:
            raise Refused("an escaped \\{{ in a patch")
        try:
            text, held = kj.template(raw)
        except kj.Unwritten as exc:
            raise Refused(f"a patch with {exc}") from exc
        first = len(self.held)

        def moved(t: str) -> str:
            return kj._MARKED.sub(lambda m: f"{kj._MARK}{int(m.group(1)) + first}{kj._END}", t)

        self.held += [moved(h) for h in held]
        out: list[tuple[bool, str]] = []
        for n, part in enumerate(kj._MARKED.split(moved(text))):
            if n % 2:
                out.append((True, self.held[int(part)].strip(kc._GO_SPACE)))
            elif part:
                out.append((False, part))
        if any(not dynamic and "{{" in text for dynamic, text in out):
            raise Refused(f"the text {raw[:60]!r}, whose braces Kyverno does not read as a variable")
        return out

    def as_written(self, text: str) -> str:
        """A text with the variables inside a variable back in the place of their marks."""
        while kj._MARK in text:
            text = kj._MARKED.sub(lambda m: "{{" + self.held[int(m.group(1))] + "}}", text)
        return text

    def value(self, text: str) -> str:
        """One variable's value, or the failure Kyverno has where its field is not there."""
        for said in (text, *(self.held[i].strip(kc._GO_SPACE) for i in kj.marks(text))):
            if said.startswith("-") or said == "@" or not said or not kcond._allowed(said, self.world):
                shown = kj._MARKED.sub("...", said)[:60]
                raise Refused(f"the variable {{{{ {shown} }}}}, which Kyverno does not take")
        if text in self._written:
            return self._written[text]
        try:
            val = kj.write(text, self.world, self.names, self.held)
        except kj.JmesSyntaxError as exc:
            raise Refused(f"a variable that is no JMESPath Kyverno takes: {exc}") from exc
        except kj.Unwritten as exc:
            raise Refused(f"a variable with {exc}") from exc
        made = _within(self.world, val.cel)
        if val.miss:
            o = self.names.new("o")
            made = kc.let(o, made, f"(size({o}) == 1 ? {o}[0] : {FAILS})")
            self.forced.append(made)
        self._written[text] = made
        return made

    def as_text(self, v: str) -> str:
        """``substituteVarInPattern``: a value where it stands inside a longer text."""
        # A number is written as JSON has it: a whole one in digits. One with a fraction is followed where CEL
        # writes it the same, without an exponent.
        whole = f"{v} == double(int({v})) && {v} < 1e15 && {v} > -1e15"
        other = f'(string({v}).contains("e") ? {UNDECIDED} : string({v}))'
        # Kyverno holds every number as a float: a whole number past 2^53 is not the one that was sent.
        exact = f"{v} < 9007199254740992 && {v} > -9007199254740992"
        number = f"(type({v}) == int ? ({exact} ? string({v}) : {UNDECIDED}) : ({whole} ? string(int({v})) : {other}))"
        return (
            f'(type({v}) == string ? {v} : type({v}) == bool ? string({v}) : {v} == null ? "null" : '
            f"type({v}) == int || type({v}) == double ? {number} : {UNDECIDED})"
        )

    def whole(self, raw: str) -> str | None:
        """The value of a text that is one variable and nothing else, or None."""
        parts = self.parts(raw)
        return self.value(parts[0][1]) if len(parts) == 1 and parts[0][0] else None

    def text(self, raw: str, fits: str = "") -> str:
        """A text with variables in it, as a CEL text. ``fits`` is a pattern every value put in has to meet, for a
        text that is read again after the values are in."""
        out = []
        for dynamic, part in self.parts(raw):
            if not dynamic:
                out.append(kc.q(part))
                continue
            x, t = self.names.new("x"), self.names.new("t")
            written = self.as_text(x)
            if fits:
                written = kc.let(t, written, f"({t}.matches({kc.q(fits)}) ? {t} : {UNDECIDED})")
            out.append(kc.let(x, f"dyn({self.value(part)})", written))
        if len(out) == 1 and not kcond.has_variables(raw):
            return out[0]
        # Kyverno reads the text again once the values are in: a value that is itself one {{ }} is looked up in its
        # turn, braces that come together across the end of a value are a variable, and \{{ loses its backslash. So
        # where the text as it is put together holds {{ at all, what Kyverno makes of it is not what stands here.
        r = self.names.new("r")
        joined = "(" + " + ".join(out) + ")" if len(out) > 1 else out[0]
        return kc.let(r, joined, f'({r}.contains("{{{{") ? {UNDECIDED} : {r})')

    def leaf(self, raw: str) -> str:
        """A plain value of an overlay: of one variable its value where that is a text, a number or a truth value
        (a map, a list or a null changes what the overlay is, and is not followed), else the text."""
        one = self.whole(raw)
        if one is None:
            return self.text(raw)
        x = self.names.new("x")
        plain = f"type({x}) == string || type({x}) == int || type({x}) == double || type({x}) == bool"
        return kc.let(x, f"dyn({one})", f"({plain} ? {x} : {UNDECIDED})")


# -- the overlay, checked ----------------------------------------------------------------------------------------------


def _tag(key: Any) -> tuple[str, str]:
    return kc._anchor(str(key))


def _anchored(node: Any) -> bool:
    """``hasAnchors``: an anchor of any kind, at any depth."""
    if isinstance(node, dict):
        return any(_tag(k)[0] or _anchored(v) for k, v in node.items())
    return isinstance(node, list) and any(_anchored(v) for v in node)


def _uses(node: Any, tag: str) -> bool:
    if isinstance(node, dict):
        return any(_tag(k)[0] == tag or _uses(v, tag) for k, v in node.items())
    return isinstance(node, list) and any(_uses(v, tag) for v in node)


def _no_plus_below(node: Any) -> None:
    """Below a ``+()`` of a list's element Kyverno has already decided, on the first element, what every ``+()``
    under it comes to for all the others: which element decides it there was not measured, so it is not followed."""
    if _uses(node, "+"):
        raise Refused(
            "a +() under a +() in an element of a list: Kyverno decides both on the first element it reads and "
            "keeps that for the others, whatever they hold"
        )


def _has_lists(node: Any) -> bool:
    if isinstance(node, dict):
        return any(_has_lists(v) for v in node.values())
    return isinstance(node, list)


def _only_conditions(node: Any) -> bool:
    """A value of a conditional anchor that Kyverno takes out of the overlay once it has held the object to it."""
    if isinstance(node, dict):
        return all(_tag(k)[0] in {"()", "<"} and _only_conditions(v) for k, v in node.items())
    return not isinstance(node, list)


def _check(node: Any, where: str = "the patch", under_plus: bool = False, in_element: str = "") -> None:
    """What of an overlay is not compiled. ``in_element`` is "" outside a list's element with an anchor, "cond" in one
    without a global anchor (below its top), "top" at such an element's top, and "global" in one with a global anchor.
    """
    if node is None:
        raise Refused("a null in the patch, with which Kyverno 1.19 ends in an error")
    if isinstance(node, dict):
        names: set[str] = set()
        for key, value in node.items():
            if not isinstance(key, str):
                raise Refused(f"a key that is no text in {where}")
            tag, name = _tag(key)
            if tag in {"=", "X", "^"}:
                raise Refused(f"the anchor {key[:40]!r}, which Kyverno has for validate rules")
            if name.startswith("$") or not _PLAIN_KEY.match(name) or not name:
                raise Refused(
                    f"the key {name[:40]!r}: a directive of kustomize's, or letters a JSON patch path is not sure of"
                )
            if name in names:
                raise Refused(f"the key {name[:40]!r} twice in one map, once with an anchor")
            if "{{" in key or "$(" in key:
                raise Refused(f"the key {key[:40]!r}, with a variable in it")
            names.add(name)
            if tag in {"()", "<"}:
                if under_plus:
                    raise Refused("a condition under a +() anchor")
                if in_element == "cond":
                    raise Refused("a condition below the top of a list's element, beside what the element adds")
                if not _only_conditions(value):
                    raise Refused(f"the anchor {key[:40]!r} over a value that Kyverno also merges into the object")
                if value is None:
                    raise Refused("a null in the patch, with which Kyverno 1.19 ends in an error")
                if not _dynamic(value):
                    if kcond.has_variables(value):
                        raise Refused(f"the anchor {key[:40]!r} over a map or a list with a variable in it")
                    kc._Pattern(kc._Names(), kc.Reading(True, True)).element(_as_pattern(value), "v")
            elif tag == "+":
                _check(value, where, True, "cond" if in_element in {"cond", "top"} else in_element)
            else:
                _check(value, where, under_plus, "cond" if in_element == "top" else in_element)
        if {"apiVersion", "kind"} <= names:
            raise Refused("a patch with an apiVersion and a kind of its own, by which kustomize picks its schema")
        return
    if isinstance(node, list):
        maps = [e for e in node if isinstance(e, dict)]
        if any(isinstance(e, list) for e in node) or (maps and len(maps) != len(node)):
            raise Refused("a list in the patch that holds lists, or maps beside plain values")
        marked = [e for e in maps if _anchored(e)]
        if marked and (under_plus or in_element):
            raise Refused("an anchor in a list that is itself under an anchor")
        if len(marked) > 1:
            raise Refused("two elements with anchors in one list, which Kyverno 1.19 takes apart wrongly")
        for e in node:
            if e is None:
                raise Refused("a null in the patch, with which Kyverno 1.19 ends in an error")
            if e in marked:
                _check(e, where, False, "global" if _uses(e, "<") else "top")
            else:
                _check(e, where, under_plus, in_element)
                if isinstance(e, dict) and not _keeps(e):
                    raise Refused("an element of a list that Kyverno would take out of it as empty")
        return
    if not _dynamic(node):
        _literal(node)


def _keeps(node: Any) -> bool:
    """Whether anything of a part of an overlay is left once Kyverno has taken out conditions and what they leave
    empty, where every ``+()`` is added."""
    if isinstance(node, dict):
        return any(_tag(k)[0] in {"", "+"} and _keeps(v) for k, v in node.items())
    if isinstance(node, list):
        return not node or any(not _anchored(e) for e in node)
    return True


def _as_pattern(value: Any) -> Any:
    """The value of a conditional anchor as the pattern Kyverno holds the object to: a plain value is its text."""
    if isinstance(value, dict | list):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return _literal(value)
    return str(value)


# -- an overlay against an object --------------------------------------------------------------------------------------


Context = int | tuple[str, int] | None
#: Says of a ``+()`` at a place in a list's element whether it is added, as CEL; None where the object's own value
#: says so.
State = Callable[[tuple[str, ...]], str] | None


def _field(ctx: Context, key: str) -> tuple[str, int, tuple[str, ...] | None] | None:
    if ctx is None:
        return None
    if isinstance(ctx, tuple):
        return ("", ctx[1], None)
    return TYPES.get(ctx, {}).get(key)


def _below(found: tuple[str, int, tuple[str, ...] | None] | None) -> Context:
    if found is None or found[1] < 0:
        return None
    return ("map", found[1]) if found[0] == "map" else found[1]


class _Overlay:
    """Writes what one ``patchStrategicMerge`` does to an object as CEL: how Kyverno's reading of it ends, and the
    JSON patch of the merge."""

    def __init__(self, names: kc._Names, variables: _Vars | None = None, root: str = "object") -> None:
        self.names = names
        self.vars = variables or _Vars(kj.World(), names)
        #: CEL for the object that is patched.
        self.root = root

    def leaf(self, value: Any) -> str:
        """A plain value of the overlay as CEL: what is written, or what its variables come to."""
        return self.vars.leaf(value) if _dynamic(value) else _literal(value)

    # -- how the reading ends (preProcessRecursive) ----------------------------------------------------------------

    def _text(self, v: str) -> str:
        """A plain value as the text Kyverno holds a conditional anchor's pattern to."""
        whole = f"({v} == double(int({v})) && {v} < 1e15 && {v} > -1e15 ? string(int({v})) : {UNDECIDED})"
        return (
            f"(type({v}) == string ? {v} : type({v}) == int || type({v}) == bool ? string({v}) : "
            f'{v} == null ? "null" : type({v}) == double ? {whole} : {v})'
        )

    def _met(self, value: Any, v: str) -> str:
        """``checkCondition``: whether the object's value meets the value of a conditional anchor."""
        t = self.names.new("t")
        if _dynamic(value):
            # Kyverno puts the value in and then reads the text as a pattern, with its wildcards and operators. It is
            # followed where the text is a plain word, which is a pattern for itself.
            p = self.names.new("p")
            same = f"(type({t}) == string ? {t} == {p} : type({t}) == map || type({t}) == list ? {UNDECIDED} : false)"
            held = f"({p}.matches({kc.q(_PLAIN_WORD)}) ? {same} : {UNDECIDED})"
            return kc.let(p, self.vars.text(value), kc.let(t, f"dyn({self._text(v)})", held))
        walk = kc._Pattern(self.names, kc.Reading(True, True))
        walk.typed = 1  # whether a failure is a skip or not is all the same here: either is no match
        return kc.let(t, f"dyn({self._text(v)})", f"{walk.element(_as_pattern(value), t)} == {kc.PASS}")

    def ends(self, pattern: Obj, d: str | None) -> str:
        """``walkMap``: 0, or how the reading of this map against the object's map ``d`` (None: nothing there) ends."""
        steps: list[str] = []
        for wanted, code in (("<", _GLOBAL), ("()", _COND)):
            for key in sorted(pattern):
                tag, name = _tag(key)
                if tag != wanted:
                    continue
                if d is None:
                    steps.append(str(code))
                    continue
                v = self.names.new("c")
                met = kc.let(v, kc.at(d, name), self._met(pattern[key], v))
                steps.append(f"({kc.has(d, name)} && {met} ? 0 : {code})")
        for key in sorted(pattern):
            tag, name = _tag(key)
            value = pattern[key]
            if tag != "":
                continue  # what a +() adds is read against nothing, and nothing in it can end the reading
            if isinstance(value, dict):
                nothing = self.ends(value, None)
                if d is None:
                    steps.append(nothing)
                    continue
                m = self.names.new("m")
                inside = self.ends(value, m)
                if inside == nothing:
                    steps.append(nothing)
                else:
                    steps.append(
                        f"({kc.has(d, name)} && type({kc.at(d, name)}) == map ? "
                        f"{kc.let(m, kc.at(d, name), inside)} : {nothing})"
                    )
            elif isinstance(value, list) and value and isinstance(value[0], dict):
                steps.append(self._list_ends(value, d, name))
        return _first(steps, self.names)

    def _list_ends(self, pattern: list[Any], d: str | None, name: str) -> str:
        """``processListOfMaps``: an element with an anchor is held to each element of the object's list."""
        marked = [e for e in pattern if _anchored(e)]
        nothing = "0"
        if marked:
            alone = self.ends(marked[0], None)
            nothing = str(_GLOBAL) if alone == str(_GLOBAL) else "0"
        if d is None:
            return nothing
        each = "0"
        if marked:
            e, ss = self.names.new("e"), self.names.new("ss")
            # An element that is no map has no key, so it fails every condition; an element with only +() passes.
            one = f"(type({e}) == map ? {self.ends(marked[0], e)} : {self.ends(marked[0], None)})"
            if _uses(marked[0], "<"):
                ended = (
                    f"({ss}.exists(s, s == {_ERROR}) ? {_ERROR} : "
                    f"({ss}.exists(s, s == 0) || !{ss}.exists(s, s == {_GLOBAL}) ? 0 : {_GLOBAL}))"
                )
            else:
                ended = f"({ss}.exists(s, s == {_ERROR}) ? {_ERROR} : 0)"
            each = kc.let(ss, f"{kc.at(d, name)}.map({e}, {one})", ended)
        if each == "0" and nothing == "0":
            return f"({_there(d, name)} && type({kc.at(d, name)}) != list ? {_ERROR} : 0)"
        # A key that holds null is a list of nothing to Kyverno, and a key that is not there is no list at all.
        held = f"({kc.at(d, name)} == null ? 0 : type({kc.at(d, name)}) == list ? {each} : {_ERROR})"
        return f"({kc.has(d, name)} ? {held} : {nothing})"

    # -- what is added where the object has nothing (the overlay as Kyverno leaves it) -----------------------------

    def clean(self, node: Any, ctx: Context, state: State = None, at: tuple[str, ...] = (), walk: bool = True
              ) -> tuple[str, str]:  # fmt: skip
        """The value this part of the overlay adds where the object has nothing there, and whether it adds anything:
        "true", "false", or CEL where the ``+()`` of a list's element decide (``state``)."""
        if isinstance(node, dict):
            entries: list[str] = []
            any_kept = "false"
            for key in sorted(node):
                tag, name = _tag(key)
                if tag in {"()", "<"}:
                    continue
                inner_state = state
                added = "true"
                if tag == "+" and state is not None:
                    _no_plus_below(node[key])
                    added, inner_state = state((*at, key)), None
                found = _field(ctx, name) if walk else None
                if isinstance(node[key], list):
                    value, kept = self._clean_list(node[key], found if walk else None)
                else:
                    value, kept = self.clean(node[key], _below(found), inner_state, (*at, key), walk)
                kept = _both(added, kept)
                if kept == "false":
                    continue
                any_kept = _either(any_kept, kept)
                if kept == "true":
                    entries.append(f"{kc.q(name)}: dyn({value})")
                else:
                    entries.append(f"?{kc.q(name)}: ({kept} ? optional.of(dyn({value})) : optional.none())")
            return "{" + ", ".join(entries) + "}", any_kept
        if isinstance(node, list):
            return self._clean_list(node, None)
        return self.leaf(node), "true"

    def _clean_list(self, node: list[Any], found: tuple[str, int, tuple[str, ...] | None] | None) -> tuple[str, str]:
        plain = [e for e in node if not _anchored(e)]
        if node and not plain:
            return "[]", "false"
        keys = found[2] if found is not None and found[0] == "list" else None
        if keys is None:
            # A list kustomize does not merge is taken as it is written, and nothing in it is walked.
            return "[" + ", ".join(f"dyn({self.clean(e, None, walk=False)[0]})" for e in plain) + "]", "true"
        if len(keys) > 1:
            self._stays(plain, keys)
        else:
            self._mergeable(plain, keys)
        if not keys:
            texts = list(dict.fromkeys(plain))
            return "[" + ", ".join(f"dyn({_literal(e)})" for e in texts) + "]", "true"  # no variable: _mergeable
        below = _below(("", found[1], None)) if found is not None else None
        return "[" + ", ".join(f"dyn({self.clean(e, below)[0]})" for e in plain) + "]", "true"

    @staticmethod
    def _stays(plain: list[Any], keys: tuple[str, ...]) -> None:
        """A list merged by several keys that is put where the object has none: followed where kustomize leaves it as
        it is written, which is where no two elements can be taken for one."""

        def said(e: Any, key: str) -> str:
            v = e.get(key) if isinstance(e, dict) else None
            return "" if isinstance(v, dict | list) or v is None or isinstance(v, float) or _dynamic(v) else str(v)

        firsts = [said(e, keys[0]) for e in plain]
        every = [tuple(said(e, k) for k in keys) for e in plain]
        apart = "" not in firsts and len(set(firsts)) == len(firsts)
        whole = all("" not in t for t in every) and len(set(every)) == len(every)
        if any(not isinstance(e, dict) or any(isinstance(e.get(k), bool) for k in keys) for e in plain) or not (
            apart or whole
        ):
            raise _Undecided("a list merged by several keys with elements kustomize may take for one")

    @staticmethod
    def _mergeable(plain: list[Any], keys: tuple[str, ...]) -> None:
        """What of a list kustomize merges is followed: one key, a text in every element, none twice."""
        if len(keys) > 1:
            raise _Undecided("a list merged by more than one key")
        if not keys:
            if any(not isinstance(e, str) or _dynamic(e) for e in plain):
                raise _Undecided("a merged list of values that are no texts")
            return
        said = [e.get(keys[0]) if isinstance(e, dict) else None for e in plain]
        if any(not isinstance(s, str) or not s or _dynamic(s) for s in said) or len(set(said)) != len(said):
            raise _Undecided("a merged list with an element that has no merge key, or two with one")

    # -- the merge, as a JSON patch --------------------------------------------------------------------------------

    def _added(self, path: _Path, node: Any, ctx: Context, state: State, at: tuple[str, ...]) -> str:
        """The patch that puts this part of the overlay where the object has nothing."""
        try:
            value, kept = self.clean(node, ctx, state, at)
        except _Undecided:
            return UNDECIDED
        if kept == "false":
            return "[]"
        made = f"[{_add(path, value)}]"
        return made if kept == "true" else f"({kept} ? {made} : [])"

    def merge(self, pattern: Obj, d: str, path: _Path, ctx: Context, state: State = None, at: tuple[str, ...] = (),
              skip: str = "") -> str:  # fmt: skip
        """The JSON patch that merges this map of the overlay into the object's map ``d`` at ``path``."""
        parts: list[str] = []
        for key in sorted(pattern):
            tag, name = _tag(key)
            value = pattern[key]
            if tag in {"()", "<"} or name == skip:
                continue
            found = _field(ctx, name)
            here = path.key(name)
            added = "true"
            inner_state = state
            if tag == "+":
                if state is None:
                    put = self._added(here, value, _below(found) if not isinstance(value, list) else None, None, ())
                    if isinstance(value, list):
                        put = self._added_list(here, value, found)
                    parts.append(put if put in {"[]", UNDECIDED} else f"({kc.has(d, name)} ? [] : {put})")
                    continue
                # In a list's element the first element Kyverno reads decides for all: the key is added to each, over
                # what is there, or to none.
                _no_plus_below(value)
                added, inner_state = state((*at, key)), None
            one = self._key(value, d, name, here, found, inner_state, (*at, key))
            parts.append(one if added == "true" or one == "[]" else f"({added} ? {one} : [])")
        made = _concat(parts)
        if made != "[]" and ctx is None and path.parts and _has_lists(pattern):
            # kustomize looks a schema up again for any map that says what it is, wherever it has none.
            made = f"({kc.has(d, 'kind')} && {kc.has(d, 'apiVersion')} ? {UNDECIDED} : {made})"
        return made

    def _added_list(self, path: _Path, value: list[Any], found: tuple[str, int, tuple[str, ...] | None] | None) -> str:
        try:
            made, kept = self._clean_list(value, found)
        except _Undecided:
            return UNDECIDED
        return f"[{_add(path, made)}]" if kept == "true" else "[]"

    def _key(self, value: Any, d: str, name: str, here: _Path, found: tuple[str, int, tuple[str, ...] | None] | None,
             state: State, at: tuple[str, ...]) -> str:  # fmt: skip
        """One plain key of the overlay against the map ``d``."""
        v = kc.at(d, name)
        there = _there(d, name)
        if isinstance(value, dict):
            below = _below(found)
            added = self._added(here, value, below, state, at)
            m = self.names.new("m")
            inside = self.merge(value, m, here, below, state, at)
            inside = inside if inside == "[]" else kc.let(m, v, inside)
            try:
                kept = self.clean(value, below, state, at)[1]
            except _Undecided:
                kept = "true"
            wrong = "[]" if kept == "false" else FAILS if kept == "true" else f"({kept} ? {FAILS} : [])"
            if inside == "[]" and wrong == "[]" and added == "[]":
                return "[]"
            return f"({there} ? (type({v}) == map ? {inside} : {wrong}) : {added})"
        if isinstance(value, list):
            return self._list(value, d, name, here, found)
        if _dynamic(value):
            x = self.names.new("x")
            whole = f"({x} == double(int({x})) && {x} < 1e15 && {x} > -1e15 ? string(int({x})) : {UNDECIDED})"
            as_text = f"(type({x}) == double ? {whole} : string({x}))"
            put = (
                f"({kc.has(d, name)} && type({v}) == string && type({x}) != string ? "
                f"[{_add(here, as_text)}] : [{_add(here, x)}])"
            )
            # What the variable comes to is settled first: a null would take the key away, whatever is there.
            wrong = f"({kc.has(d, name)} && (type({v}) == map || type({v}) == list) ? {FAILS} : {put})"
            return kc.let(x, f"dyn({self.leaf(value)})", wrong)
        put = f"[{_add(here, _literal(value))}]"
        if not isinstance(value, str):
            # kustomize writes the new value the way the old one was written: over a text, a number is its text.
            as_text = f"[{_add(here, kc.q(_number_text(value)))}]" if _number_text(value) else UNDECIDED
            put = f"({kc.has(d, name)} && type({v}) == string ? {as_text} : {put})"
        return f"({kc.has(d, name)} && (type({v}) == map || type({v}) == list) ? {FAILS} : {put})"

    def _list(self, value: list[Any], d: str, name: str, here: _Path,
              found: tuple[str, int, tuple[str, ...] | None] | None) -> str:  # fmt: skip
        v = kc.at(d, name)
        there = _there(d, name)
        plain = [e for e in value if not _anchored(e)]
        marked = [e for e in value if _anchored(e)]
        copies = bool(marked) and not _uses(marked[0], "<")
        keys = found[2] if found is not None and found[0] == "list" else None
        added = self._added_list(here, value, found)
        wrong = FAILS if _keeps(value) else "[]"
        if keys is None:
            if value and not plain and not copies:
                return "[]"
            # Without a merge key the overlay's list takes the place of the object's. What an element with a
            # condition would leave in it for each element of the object is not followed.
            if copies:
                held = f"(size({v}) > 0 ? {UNDECIDED} : {added})"
                return f"({there} ? (type({v}) == list ? {held} : {wrong}) : {added})"
            return f"({there} && type({v}) != list ? {wrong} : {added})"
        try:
            self._mergeable(plain, keys)
            if copies and keys != ("name",):
                raise _Undecided("an element with an anchor in a list that is not merged by name")
        except _Undecided:
            if value:
                return UNDECIDED
        if not value:
            # An empty list changes nothing of a list that is merged, and is put where there is none.
            return f"({there} ? (type({v}) == list ? [] : {wrong}) : {added})"
        if not keys:
            texts = "[" + ", ".join(_literal(e) for e in dict.fromkeys(plain)) + "]"
            merged = f"({texts} + {v}.filter(x, !(x in {texts}))).distinct()"
            held = f"({v}.all(x, type(x) == string) ? [{_add(here, merged)}] : {UNDECIDED})"
            return f"({there} ? (type({v}) == list ? {held} : {wrong}) : {added})"
        elements = _below(("", found[1], None)) if found is not None else None
        merged = self._by_key(plain, marked[0] if copies else None, v, here, elements, keys[0])
        if merged == "[]":
            return f"({there} && type({v}) != list ? {wrong} : {added})" if wrong != "[]" or added != "[]" else "[]"
        return f"({there} ? (type({v}) == list ? {merged} : {wrong}) : {added})"

    def _by_key(self, plain: list[Any], marked: Obj | None, v: str, here: _Path, below: Context, key: str) -> str:
        """A list kustomize merges by ``key``: each element the overlay names is merged where it is, then they are
        moved to the front in the overlay's order, with the new ones among them."""
        names = self.names
        items = names.new("l")
        said = [str(e[key]) for e in plain]
        listed = "[" + ", ".join(kc.q(s) for s in said) + "]"
        got = kc.at("e", key)
        sure = (
            f'{items}.all(e, type(e) == map && {kc.has("e", key)} && type({got}) == string && {got} != "") && '
            f"{items}.map(e, {got}).distinct().size() == size({items})"
        )
        # Where each named element is now, or -1.
        spots = names.new("at")
        where = "[" + ", ".join(
            f"lists.range(size({items})).filter(i, {kc.at(items + '[i]', key)} == {kc.q(s)})" for s in said
        ) + "].map(f, size(f) > 0 ? f[0] : -1)"  # fmt: skip
        if not said:
            where = "dyn([])"  # nothing is named: an empty list of no type is one the API server's checker guesses at
        first: list[str] = []
        for j, element in enumerate(plain):
            e = names.new("e")
            inside = self.merge(element, e, here.index(f"{spots}[{j}]"), below, skip=key)
            if inside != "[]":
                first.append(f"({spots}[{j}] >= 0 ? {kc.let(e, f'{items}[{spots}[{j}]]', inside)} : [])")
        passing, met = names.new("ps"), names.new("mt")
        chosen, fit = "lists.range(0)", "lists.range(0)"  # no index: an empty list the checker knows the type of
        moved_first = "[]"
        if marked is not None:
            fit, chosen, each = self._copies(marked, items, passing, met, here, below, key, listed)
            if each != "[]":
                first.append(each)
            # The elements a condition chose go behind the named ones, in the order they have.
            moved_first = (
                f'{passing}.reverse().map(i, JSONPatch{{op: "move", from: {here.cel()} + "/" + '
                f'string(i + {passing}.filter(x, x > i).size()), path: {here.cel()} + "/0"}})'
            )
        second: list[str] = [moved_first] if marked is not None else []
        for j in range(len(plain) - 1, -1, -1):
            later = [f"({spots}[{k}] < 0 || {spots}[{k}] > {spots}[{j}] ? 1 : 0)" for k in range(j + 1, len(plain))]
            shift = " + ".join([f"{spots}[{j}]", f"{passing}.filter(x, x > {spots}[{j}]).size()", *later])
            move = f'JSONPatch{{op: "move", from: {here.cel()} + "/" + string({shift}), path: {here.cel()} + "/0"}}'
            try:
                new = _add(_Path((*here.parts, (False, "/0"))), self.clean(plain[j], below)[0])
            except _Undecided:
                new = UNDECIDED
            second.append(f"[{spots}[{j}] >= 0 ? {move} : {new}]")
        body = _concat([*first, *second])
        body = kc.let(met, fit, kc.let(passing, chosen, body))
        body = kc.let(spots, where, body)
        return kc.let(items, v, f"({sure} ? {body} : {UNDECIDED})")

    def _flags(self, node: Obj, at: tuple[str, ...], reach: str, plus: dict[tuple[str, ...], str], top: str = ""
               ) -> None:  # fmt: skip
        """For each outermost ``+()`` of an element's overlay, CEL for whether it is added: whether the element of
        the object that decides (``reach``; ``top`` for one at the top of the overlay) lacks the key."""
        for k in sorted(node):
            tag, name = _tag(k)
            if tag == "+":
                base = top or reach
                plus[(*at, k)] = f"!({base} != null && type({base}) == map && {kc.has(base, name)})"
            elif tag == "" and isinstance(node[k], dict):
                inner = kc.at(reach, name)
                there = f"({reach} != null && type({reach}) == map && {kc.has(reach, name)} ? {inner} : null)"
                self._flags(node[k], (*at, k), there, plus)

    def _copies(self, marked: Obj, items: str, passing: str, met: str, here: _Path, below: Context, key: str,
                listed: str) -> tuple[str, str, str]:  # fmt: skip
        """An element with conditions (or with nothing but ``+()``): the indexes of the elements of the object that
        meet its conditions, of those it is merged into (one the overlay also names is merged with that), and the
        patch that merges it into each."""
        names = self.names
        first = f"{items}[{met}[0]]"
        plus: dict[tuple[str, ...], str] = {}
        # At the top of the element the first element of the list decides, and below it the first one that met the
        # conditions: Kyverno keeps what it decided for all that follow.
        self._flags(marked, (), first, plus, f"{items}[0]")
        flags = names.new("fl")
        order = list(plus)

        def state(at: tuple[str, ...]) -> str:
            return f"{flags}[{order.index(at)}]"

        content = {k: v for k, v in marked.items() if _tag(k)[0] in {"", "+"} and _tag(k)[1] != key}
        try:
            # A name of its own says nothing (each copy is given the name of the element it is for), but with it the
            # copy is not empty, and what it is for is moved to the front.
            kept = "true" if key in marked else self.clean(content, below, state)[1]
        except _Undecided:
            kept = "true"
        e = names.new("e")
        ended = self.ends(marked, e)
        fit = f"lists.range(size({items})).filter(i, {kc.let(e, items + '[i]', ended + ' == 0')})"
        chosen = f"{met}.filter(i, !({kc.at(items + '[i]', key)} in {listed}))"
        if kept == "false":
            return "lists.range(0)", "lists.range(0)", "[]"
        r = names.new("r")
        inside = self.merge(content, r, here.index("i"), below, state)
        each = f"{passing}.map(i, {kc.let(r, items + '[i]', inside)}).flatten()"
        decided = "[" + ", ".join(plus[at] for at in order) + "]"
        if kept != "true":
            # What is left of the element once its +() are decided may be nothing, and then it is merged into none.
            chosen = f"(size({met}) > 0 && {kc.let(flags, decided, kept)} ? {chosen} : [])" if order else chosen
        if order:
            each = f"(size({passing}) > 0 ? {kc.let(flags, decided, each)} : [])"
        return fit, chosen, each

    # -- one rule ----------------------------------------------------------------------------------------------------

    # -- what kustomize changes of an object the overlay does not name ---------------------------------------------

    def _well_formed(self, v: str, keys: tuple[str, ...]) -> str:
        """Whether a list kustomize merges is left as it is when it is merged with nothing. kustomize walks every such
        list of the object, named by the overlay or not, and makes one of two elements with one key: two variables
        of one name in a container are one after any patchStrategicMerge of Kyverno's."""
        plain = "(type(x) == string || type(x) == int || type(x) == bool)"
        if not keys:
            return f"({v}.all(x, {plain}) && {v}.map(x, string(x)).distinct().size() == size({v}))"

        def held(key: str) -> str:
            return f'({kc.has("e", key)} && [{kc.at("e", key)}].all(x, {plain} && string(x) != ""))'

        maps = f"{v}.all(e, type(e) == map && size(e) > 0)"
        first = (
            f"{v}.all(e, {held(keys[0])}) && {v}.map(e, string({kc.at('e', keys[0])})).distinct().size() == size({v})"
        )
        if len(keys) == 1:
            return f"({maps} && {first})"
        every = " && ".join(held(k) for k in keys)
        joined = ' + "\\u0000" + '.join(f"string({kc.at('e', k)})" for k in keys)
        both = f"{v}.all(e, {every}) && {v}.map(e, {joined}).distinct().size() == size({v})"
        return f"({maps} && (({both}) || ({first})))"

    def fixed(self, ctx: Context, v: str, stack: tuple[int, ...] = ()) -> str:
        """Whether kustomize's walk leaves this part of the object, of this type, as it is."""
        if isinstance(ctx, tuple):
            k = self.names.new("k")
            inside = self.fixed(ctx[1], f"{v}[{k}]", stack)
            return "true" if inside == "true" else f"{v}.all({k}, type({v}[{k}]) != map || {inside})"
        if ctx is None or ctx in stack:
            return "true" if ctx is None else "false"
        terms: list[str] = []
        for name, (shape, ref, keys) in sorted(TYPES.get(ctx, {}).items()):
            x = kc.at(v, name)
            there = _there(v, name)
            if ref in stack:
                terms.append(f"!{there}")  # a type that holds itself: not followed further down
                continue
            if shape == "list":
                if keys is None:
                    continue  # a list that is not merged is not walked
                e = self.names.new("g")
                each = self.fixed(ref, e, (*stack, ctx)) if ref >= 0 else "true"
                inside = self._well_formed(x, keys)
                if each != "true":
                    inside = f"({inside} && {x}.all({e}, {each}))"
                terms.append(f"(!{there} || type({x}) != list || {inside})")
            else:
                inside = self.fixed(("map", ref) if shape == "map" else ref, x, (*stack, ctx))
                if inside != "true":
                    terms.append(f"(!{there} || type({x}) != map || {inside})")
        return " && ".join(terms) or "true"

    def loose(self, v: str, depth: int = 6) -> str:
        """The same for an object of a kind kustomize has no schema for: nothing is walked but a map that says of
        itself, with an apiVersion and a kind, that it is of a kind kustomize knows. One with a list or a map in it is
        not followed, and neither is a map deeper than this looks."""
        if depth == 0:
            return f"type({v}) != map"
        k = self.names.new("k")
        x = f"{v}[{k}]"
        known = (
            f"({kc.has(x, 'kind')} && {kc.has(x, 'apiVersion')} && "
            f"{x}.exists(j, type({x}[j]) == map || type({x}[j]) == list))"
        )
        return f"{v}.all({k}, type({x}) != map || (!{known} && {self.loose(x, depth - 1)}))"

    def patch(self, overlay: Obj, kinds: list[str]) -> str:
        """The mutation for one ``patchStrategicMerge``: the JSON patch, nothing where a condition ends the rule, and
        a failure where Kyverno has an error. kustomize picks its schema by the object's apiVersion and kind, so the
        merge is written for each schema the rule's kinds can have, and for none."""
        ended = self.ends(overlay, self.root)

        def one(root: int | None) -> str:
            merged = self.merge(overlay, self.root, _Path(), root)
            if ended != "0":
                s = self.names.new("s")
                merged = kc.let(s, ended, f"({s} == 0 ? {merged} : ({s} == {_ERROR} ? {FAILS} : []))")
            return self.as_it_is(root, merged)

        return self.by_schema(one, kinds)

    def as_it_is(self, root: int | None, merged: str) -> str:
        """The patch, where kustomize's walk leaves the rest of the object as it is; else the failure on purpose."""
        same = self.loose(self.root) if root is None else self.fixed(root, self.root)
        return merged if same == "true" else f"({same} ? {merged} : {UNDECIDED})"

    def by_schema(self, one: Callable[[int | None], str], kinds: list[str]) -> str:
        """What ``one`` writes for each schema the rule's kinds can have, picked by the object's apiVersion and kind."""
        saved = self.names.n

        def made(root: int | None) -> str:
            self.names.n = saved  # the same names in each, so that what is the same is written the same
            return one(root)

        out = made(None)
        by_text: dict[str, list[str]] = {}
        for gvk, root in sorted(ROOTS.items()):
            kind = gvk.rpartition("/")[2]
            if not kinds or any(kc._wildcard_matches(k, kind) for k in kinds):
                text = made(root)
                if text not in by_text and len(by_text) == MAX_SCHEMAS:
                    named = ", ".join(kinds[:3]) or "every kind"
                    raise Refused(
                        f"a patchStrategicMerge for {named}, which kustomize merges by more than {MAX_SCHEMAS} "
                        "schemas: name the kinds it is for"
                    )
                by_text.setdefault(text, []).append(gvk)
        by_text.pop(out, None)
        for text, gvks in by_text.items():
            listed = "[" + ", ".join(kc.q(g) for g in gvks) + "]"
            out = f'(({self.root}.apiVersion + "/" + {self.root}.kind) in {listed} ? {text} : {out})'
        return out


def _dynamic_key(node: Any) -> bool:
    if isinstance(node, dict):
        return any("{{" in str(k) or _dynamic_key(v) for k, v in node.items())
    return isinstance(node, list) and any(_dynamic_key(v) for v in node)


def _checked(overlay: Any, keys: bool = False) -> Obj:
    """The overlay of a ``patchStrategicMerge``, or the refusal of what is not compiled in it. ``keys``: one with a
    variable in a key is looked at by who asks (`_OwnKey`)."""
    if not isinstance(overlay, dict):
        raise Refused("a patchStrategicMerge that is no map")
    if keys and _dynamic_key(overlay):
        return overlay
    if "apiVersion" in overlay or "kind" in overlay:
        raise Refused("a patch of the apiVersion or the kind, by which kustomize picks its schema")
    _check(overlay)
    template = ((overlay.get("spec") or {}).get("template") or {}) if isinstance(overlay.get("spec"), dict) else {}
    for meta in (overlay.get("metadata"), template.get("metadata") if isinstance(template, dict) else None):
        for word in ("labels", "annotations"):
            held = meta.get(word) if isinstance(meta, dict) else None
            if isinstance(held, dict) and any(not isinstance(v, str) for v in held.values()):
                raise Refused(f"{word} with a value that is no text, which Kyverno does not take")
    return overlay


def strategic(
    overlay: Any,
    kinds: list[str] | None = None,
    names: kc._Names | None = None,
    world: kj.World | None = None,
    root: str = "object",
) -> str:
    """CEL for the JSON patch Kyverno's ``patchStrategicMerge`` with this overlay comes to on ``object``. ``kinds`` are
    the kinds the rule is for, as it names them: the merge keys of no other kind are written out."""
    names = names or kc._Names()
    made = _Overlay(names, _Vars(world or kj.World(), names), root)
    made.vars.every(overlay)
    return made.vars.first(made.patch(_checked(overlay), [kc._kind_only(k) for k in kinds or []]))


# -- patchesJson6902 ---------------------------------------------------------------------------------------------------

_INDEX = re.compile(r"(0|[1-9][0-9]{0,8})\Z")


def _any_literal(value: Any) -> str:
    """A value of a JSON patch as CEL: as `_literal`, and a null is a null."""
    if value is None:
        return "null"
    if isinstance(value, list):
        return "[" + ", ".join(f"dyn({_any_literal(v)})" for v in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise Refused("a value in a patchesJson6902 with a key that is no text")
        return "{" + ", ".join(f"{kc.q(k)}: dyn({_any_literal(v)})" for k, v in value.items()) + "}"
    return _literal(value)


@dataclass(frozen=True)
class _Token:
    """One part of a JSON pointer: as the path writes it, or the index a foreach gives it (CEL for a number)."""

    raw: str = ""
    index: str = ""

    @property
    def key(self) -> str:
        return self.raw.replace("~1", "/").replace("~0", "~")

    @property
    def number(self) -> str:
        """CEL for the index this part is in a list, or "" where it can be none."""
        return self.index or (str(int(self.key)) if _INDEX.match(self.key) else "")

    @property
    def text(self) -> str:
        return f"string({self.index})" if self.index else kc.q(self.key)


@dataclass
class _Tpl:
    """A scalar of a patchesJson6902 with variables in it: its text, and how it is quoted."""

    text: str
    style: str


def _path_of(tokens: list[_Token]) -> str:
    out: list[str] = []
    text = ""
    for t in tokens:
        if t.index:
            out += [kc.q(text + "/"), t.text]
            text = ""
        else:
            text += "/" + t.raw
    if text or not out:
        out.append(kc.q(text))
    return " + ".join(out)


def _made(tokens: list[_Token], value: str) -> str:
    """What Kyverno puts where a path ends in nothing: a list for an index, padded with nulls, and a map for a key."""
    out = value
    for part in reversed(tokens):
        if part.key == "-" and not part.index:
            out = f"[dyn({out})]"
        elif part.index:
            out = f"(lists.range({part.index}).map(i, dyn(null)) + [dyn({out})])"
        elif part.number:
            out = "[" + ", ".join(["dyn(null)"] * int(part.number) + [f"dyn({out})"]) + "]"
        else:
            out = f"{{{kc.q(part.key)}: dyn({out})}}"
    return out


def _operation(kind: str, tokens: list[_Token], value: str, names: kc._Names, own: int = -1, root: str = "object"
               ) -> str:  # fmt: skip
    """One operation of a ``patchesJson6902`` as the JSON patch that does to ``object`` what Kyverno's does: it makes
    the path of an ``add`` where it is missing, and lets a ``remove`` of what is not there through.

    ``own`` is where the path has the index of a foreach's element. Up to there the object is shared by the elements,
    and an ``add`` that would make something there is not followed: the next element would find it made."""
    escaped = any("~" in t.raw for t in tokens[:-1])

    def write(word: str, upto: int, what: str) -> str:
        path = _path_of(tokens[:upto])
        return f"[JSONPatch{{op: {kc.q(word)}, path: {path}" + (f", value: {what}}}]" if what else "}]")

    missing = {"add": "", "remove": "[]", "replace": FAILS}[kind]

    def level(cur: str, i: int) -> str:
        token = tokens[i]
        last = i == len(tokens) - 1
        index = token.number
        held = f"({token.text} in {cur})"
        if last:
            if kind == "add":
                in_map = write("add", i + 1, value)
                in_list = FAILS
                if token.key == "-" and not token.index:
                    in_list = in_map
                elif index:
                    in_list = f"({index} <= size({cur}) ? {in_map} : {FAILS})"
                other = FAILS
            else:
                found = write(kind, i + 1, value)
                in_map = f"({held} ? {found} : {missing})"
                in_list = f"({index} < size({cur}) ? {found} : {missing})" if index else FAILS
                other = missing
            return f"(type({cur}) == map ? {in_map} : type({cur}) == list ? {in_list} : {other})"
        n = names.new("n")
        below = kc.let(n, f"{cur}[{token.text}]", level(n, i + 1))
        shared = i <= own
        if kind == "add":
            # A path that ends in nothing, or in a null, is made. Kyverno 1.19 fails to make a part of the way that is
            # written with ~, and makes the last part.
            nothing = UNDECIDED if escaped or shared else write("add", i + 1, _made(tokens[i + 1 :], value))
        else:
            nothing = missing
        in_map = f"({held} && {cur}[{token.text}] != null ? {below} : {nothing})"
        if not index:
            in_list = FAILS if kind != "remove" else UNDECIDED
        else:
            e = names.new("n")
            inside = kc.let(e, f"{cur}[{index}]", f"({e} == null ? {UNDECIDED} : {level(e, i + 1)})")
            beyond = missing
            if kind == "add":
                # An index past the end of a list on the way: Kyverno fills the list up to it with nulls.
                end = f'{_path_of(tokens[:i])} + "/-"'
                fill = f'lists.range({index} - size({cur})).map(i, JSONPatch{{op: "add", path: {end}, value: null}})'
                last_one = f'[JSONPatch{{op: "add", path: {end}, value: {_made(tokens[i + 1 :], value)}}}]'
                beyond = UNDECIDED if escaped or shared else f"({fill} + {last_one})"
            in_list = f"({index} < size({cur}) ? {inside} : {beyond})"
        other = "[]" if kind == "remove" else FAILS
        return f"(type({cur}) == map ? {in_map} : type({cur}) == list ? {in_list} : {other})"

    return level(root, 0)


def _operations(text: Any, variables: _Vars, indexes: Mapping[str, str]) -> list[tuple[str, list[_Token], str]]:
    """The operations of a ``patchesJson6902``: the word, the path and CEL for the value of each.

    Kyverno puts the values of the variables into the text and reads the text as YAML after that. So a value is
    followed where it stands between quotes and has nothing in it that ends them; the index of a foreach, which is a
    number, is followed anywhere."""
    import yaml

    from kube_noob.goyaml import GoLoader

    if not isinstance(text, str) or not text.strip():
        raise Refused("a patchesJson6902 that is no text")
    held: list[str] = []
    plain = ""
    for dynamic, part in variables.parts(text):
        if dynamic:
            plain += f"KNV{len(held)}Z"
            held.append(part)
        else:
            plain += part
    mark = re.compile(r"KNV([0-9]+)Z")
    if mark.search(text):
        raise Refused("a patchesJson6902 with the letters this reader marks a variable by")
    loader = GoLoader(plain)
    read: list[str] = []
    try:
        top = loader.get_single_node()

        def build(node: Any) -> Any:
            if isinstance(node, yaml.MappingNode):
                out = {}
                for k, v in node.value:
                    key = loader.construct_object(k, deep=True)
                    if not isinstance(key, str) or mark.search(key):
                        raise Refused("a patchesJson6902 with a key that is no plain text")
                    out[key] = build(v)
                return out
            if isinstance(node, yaml.SequenceNode):
                return [build(v) for v in node.value]
            if isinstance(node, yaml.ScalarNode) and mark.search(node.value):
                read.extend(mark.findall(node.value))
                return _Tpl(node.value, node.style or "")
            return loader.construct_object(node, deep=True)

        operations = build(top) if top is not None else None
    except yaml.YAMLError as exc:
        raise Refused("a patchesJson6902 that is not YAML") from exc
    finally:
        loader.dispose()
    if not isinstance(operations, list) or not operations or any(not isinstance(op, dict) for op in operations):
        raise Refused("a patchesJson6902 that is no list of operations")
    if len(read) != len(held):
        # Kyverno puts the value in before it reads the YAML: a field that is missing is the rule's error there
        # too, and a value with a line break in it would end the comment.
        raise Refused("a variable in a comment of a patchesJson6902, which Kyverno looks up all the same")

    def index_of(text: str) -> str:
        m = mark.fullmatch(text)
        return indexes.get(held[int(m.group(1))], "") if m else ""

    def restored(text: str) -> str:
        return variables.as_written(mark.sub(lambda m: "{{" + held[int(m.group(1))] + "}}", text))

    def value(v: Any) -> str:
        if isinstance(v, _Tpl):
            if index_of(v.text):
                return index_of(v.text) if v.style == "" else f"string({index_of(v.text)})"
            if v.style == "" and mark.fullmatch(v.text):
                return variables.text(restored(v.text), _IN_NONE)
            if v.style not in {'"', "'"}:
                raise Refused(
                    "a variable outside quotes in a patchesJson6902: Kyverno reads the text again as YAML once the "
                    "value is in, and what the value then is depends on its letters"
                )
            return variables.text(restored(v.text), _IN_DOUBLE if v.style == '"' else _IN_SINGLE)
        if isinstance(v, list):
            return "[" + ", ".join(f"dyn({value(x)})" for x in v) + "]"
        if isinstance(v, dict):
            return "{" + ", ".join(f"{kc.q(k)}: dyn({value(x)})" for k, x in v.items()) + "}"
        return _any_literal(v)

    out = []
    for op in operations:
        kind, path = op.get("op"), op.get("path")
        if kind not in {"add", "remove", "replace"}:
            raise Refused(f"the operation {str(kind)[:20]!r} in a patchesJson6902")
        written = path.text if isinstance(path, _Tpl) else path
        if not isinstance(written, str) or not written.startswith("/") or not _PLAIN_KEY.match(written):
            raise Refused(f"the path {str(written)[:60]!r} in a patchesJson6902")
        if kind != "remove" and "value" not in op:
            raise Refused(f"{kind} without a value in a patchesJson6902, which Kyverno does not take")
        if set(op) - {"op", "path", "value"}:
            raise Refused(f"{sorted(set(op) - {'op', 'path', 'value'})[0]!r} in an operation of a patchesJson6902")
        tokens = []
        for raw in written[1:].split("/"):
            if mark.search(raw):
                if not index_of(raw):
                    raise Refused(
                        f"the path {restored(written)[:60]!r}: a variable in a path that is not the index of a foreach"
                    )
                tokens.append(_Token(index=index_of(raw)))
            else:
                tokens.append(_Token(raw))
        keys = [t.key for t in tokens if not t.index]
        if any(k.startswith("-") and k != "-" for k in keys) or any(
            t.key == "-" and not t.index for t in tokens[: -1 if kind == "add" else None]
        ):
            raise Refused(
                f"the path {restored(written)[:60]!r}: an index counted from the end, or - where nothing is added"
            )
        if "" in keys:
            raise Refused(f"the path {restored(written)[:60]!r}: an empty key")
        if any(re.match(r"\+[0-9]|0[0-9]", k) for k in keys):
            raise Refused(f"the path {restored(written)[:60]!r}: a number written as no index is, which Kyverno takes")
        whose = keys[-2:-1] if len(keys) > 2 and keys[-3] == "metadata" else []
        if whose and whose[0] in {"labels", "annotations"} and kind != "remove" and not isinstance(
            op.get("value"), str | _Tpl
        ):  # fmt: skip
            raise Refused(f"{whose[0]} with a value that is no text, which the API server does not keep")
        out.append((str(kind), tokens, value(op.get("value")) if kind != "remove" else ""))
    return out


def _apart(operations: list[tuple[str, list[_Token], str]], root: str) -> str | None:
    """CEL for whether these operations cannot meet: each pair parts ways at a key of a map that is there, or at two
    elements of a list that are both there and that each of the two only reaches into, so that what one changes is
    not what another reads. None where two of them are on one path, which only the order settles."""
    forks: dict[tuple[str, ...], int] = {}
    for n, (_, a, _) in enumerate(operations):
        for _, b, _ in operations[:n]:
            at = next((k for k, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), None)
            if at is None or any(t.index for t in (*a, *b)):
                return None
            fork = tuple(t.key for t in a[:at])
            # An operation on an element's own place (an add before it, a remove of it) moves the ones after it.
            inside = len(a) > at + 1 and len(b) > at + 1 and _INDEX.match(a[at].raw) and _INDEX.match(b[at].raw)
            top = max(int(a[at].raw), int(b[at].raw)) if inside else -1
            forks[fork] = top if forks.get(fork, top) >= 0 and top >= 0 else -1
    terms: list[str] = []
    for fork in sorted(forks):
        cur = root
        for key in fork:
            there = f"type({cur}) == map && {kc.q(key)} in {cur} && {cur}[{kc.q(key)}] != null"
            below = f"{cur}[{kc.q(key)}]"
            if _INDEX.match(key):
                listed = f"type({cur}) == list && size({cur}) > {key} && {cur}[{key}] != null"
                there, below = f"(({there}) || ({listed}))", f"(type({cur}) == map ? {below} : {cur}[{key}])"
            terms.append(there)
            cur = below
        if forks[fork] >= 0:
            terms.append(f"(type({cur}) == map || (type({cur}) == list && size({cur}) > {forks[fork]}))")
        else:
            terms.append(f"type({cur}) == map")
    return " && ".join(dict.fromkeys(terms))


def json6902(text: Any, names: kc._Names | None = None, world: kj.World | None = None, root: str = "object",
             once: bool = False, notes: list[str] | None = None) -> list[str]:  # fmt: skip
    """CEL for the operations of a ``patchesJson6902``. Kyverno makes them one after another, each on what the one
    before it left, and so does a policy with a mutation for each: that is what is written where nothing stands in
    the way. Two things do. Kyverno works the variables out once, before the first operation; and a mutation asks
    again whether the rule is for the object (``once``: the rule has preconditions or a match on what the object
    holds). There the operations are one JSON patch, written from the object as it came, which is the same only
    where no two of them can meet; on an object where they can the expression fails on purpose, and ``notes`` says
    so when the policy is compiled."""
    names = names or kc._Names()
    variables = _Vars(world or kj.World(), names)
    operations = _operations(text, variables, {})
    if len(operations) == 1:
        return [variables.first(_operation(*operations[0], names, root=root))]
    dynamic = kcond.has_variables(text)
    apart = _apart(operations, root)
    if apart is None and dynamic:
        raise Refused(
            "several operations on one path with variables in one patchesJson6902: Kyverno works every value out "
            "before the first operation, and the second operation here would read the object the first one left"
        )
    if apart is None or not (dynamic or once):
        return [_operation(k, t, v, names, root=root) for k, t, v in operations]
    if notes is not None:
        notes.append(
            f"the {len(operations)} operations of its patchesJson6902 are made as one patch, because the rule has "
            + ("variables" if dynamic else "preconditions or a match on what the object holds")
            + ". That is what Kyverno does only where every part of the object that two of them go through is there; "
            "a request for an object where one is missing is refused, not let through"
        )
    whole = " + ".join(_operation(k, t, v, names, root=root) for k, t, v in operations)
    return [variables.first(f"({apart} ? ({whole}) : {UNDECIDED})")]


# -- foreach (pkg/engine/handlers/mutation/common.go) ------------------------------------------------------------------

_LOOP_KEYS = {"list", "context", "preconditions", "patchStrategicMerge", "patchesJson6902", "foreach", "order"}


class _Loops:
    """Writes a ``mutate.foreach`` as CEL.

    Kyverno works out the list once, from the object as the rule found it, and so every ``{{ element }}``. Then it
    patches the object once for each element, one after another, each patch on the object the one before it left. A
    JSON patch written from the object as it was is the same only where the patches of two elements cannot meet, and
    that is what is compiled:

    - a ``patchesJson6902`` of one operation whose path goes through the element's own index
      (``/spec/containers/{{elementIndex}}/...``), so that each element changes a part of its own. An operation on
      the place of the element itself (a ``remove`` of it, an ``add`` before it) moves what comes after it, and is
      followed where the elements are taken from the last to the first (``order: Descending``);
    - a ``patchStrategicMerge`` that is one element of one list, picked by ``(name): "{{ element.name }}"``, so that
      each element of the foreach is merged into the one element of the object with its name.

    Anything else of a foreach is refused when the policy is compiled.
    """

    def __init__(self, names: kc._Names, kinds: list[str], cli: bool, root: str = "object",
                 notes: list[str] | None = None) -> None:  # fmt: skip
        self.names, self.kinds, self.cli, self.root = names, kinds, cli, root
        self.notes = notes if notes is not None else []

    def entry(self, loop: Any, world: kj.World, depth: int = 0, outer: tuple[str, ...] = ()) -> str:
        """One entry of a foreach: the JSON patch of all its elements."""
        if not isinstance(loop, dict):
            raise Refused("a foreach that is no list of maps")
        if set(loop) - _LOOP_KEYS:
            raise Refused(f"a foreach with {sorted(set(loop) - _LOOP_KEYS)[0]}, which Kyverno does not take")
        text = loop.get("list")
        if not isinstance(text, str) or not text.strip():
            raise Refused("a foreach without a list")
        bodies = [k for k in ("patchStrategicMerge", "patchesJson6902", "foreach") if loop.get(k) not in (None, "", [])]
        if len(bodies) != 1:
            raise Refused("a foreach with not just one of patchStrategicMerge, patchesJson6902 and foreach")
        order = loop.get("order")
        if order not in (None, "Ascending", "Descending"):
            raise Refused(f"the order {str(order)[:20]!r} of a foreach")
        # Kyverno takes the elements from the last for a patchStrategicMerge, and from the first otherwise.
        backwards = order == "Descending" or (order is None and bodies[0] == "patchStrategicMerge")
        names = self.names
        try:
            listed = kj.write(text.strip(kc._GO_SPACE), world, names)
            listed = dataclasses.replace(listed, cel=_within(world, listed.cel))
        except kj.JmesSyntaxError as exc:
            raise Refused(f"a foreach over a list that is no JMESPath Kyverno takes: {exc}") from exc
        except kj.Unwritten as exc:
            raise Refused(f"a foreach over a list with {exc}") from exc
        if listed.unordered:
            raise Refused("a foreach over the keys or values of a map, whose order Kyverno leaves to chance")
        o, items, i = names.new("o"), names.new("fe"), names.new("i")
        element = kj.Val(f"dyn({items}[{i}])", objnum=True)
        index = kj.Val(f"dyn(double({i}))")
        bound = {**world.bound, "element": element, f"element{depth}": element, "elementIndex": index,
                 f"elementIndex{depth}": index}  # fmt: skip
        inner = dataclasses.replace(world, bound=bound)
        if bodies[0] == "foreach" and (loop.get("context") or loop.get("preconditions") is not None):
            raise Refused("a foreach within a foreach beside a context or preconditions, which Kyverno does not take")
        inner, param = _loaded(loop.get("context"), inner, names, self.notes, nested=depth > 0)
        if param is not None:
            raise Refused("a ConfigMap in the context of a foreach: put it in the context of the rule")
        indexes = {**{f"elementIndex{d}": n for d, n in enumerate(outer)}, "elementIndex": i, f"elementIndex{depth}": i}
        met = str(kcond.TRUE)
        pre = loop.get("preconditions")
        if pre is not None:
            try:
                met = _within(inner, kcond.written(pre, inner, names)[0])
            except kj.Unwritten as exc:
                raise Refused(f"preconditions of a foreach with {exc}") from exc
        taken = f"lists.range(size({items})).filter({i}, {items}[{i}] != null)"
        if backwards:
            taken += ".reverse()"
        if met != str(kcond.TRUE):
            # A condition that ends in an error ends the rule in one, whichever element it is.
            m = names.new("m")
            taken += f".filter({i}, {kc.let(m, met, f'({m} == {kcond.ERROR} ? {FAILS} : {m} == {kcond.TRUE})')})"
        if bodies[0] == "patchStrategicMerge":
            if depth:
                raise Refused("a patchStrategicMerge in a foreach within a foreach")
            overlay = _checked(loop["patchStrategicMerge"], keys=True)
            own = _OwnKey if _dynamic_key(overlay) else _OwnElement
            body = own(names, _Vars(inner, names), self.kinds, items, i, backwards, self.root).patch(overlay, taken)
        else:
            if bodies[0] == "foreach":
                within = loop["foreach"]
                if not isinstance(within, list) or not within:
                    raise Refused("a foreach that is no list of maps")
                if len(within) != 1:
                    raise Refused(
                        "several entries in a foreach within a foreach: each reads the object the one before it left"
                    )
                one = self.entry(within[0], inner, depth + 1, (*outer, i))
            else:
                one = self._one_operation(loop["patchesJson6902"], inner, indexes, depth, outer, backwards)
            # dyn: the API server's checker takes a list of lists whose inside it cannot name for no JSON patch.
            body = f"dyn({taken}.map({i}, {one}).flatten())"
        whole = f"dyn(type({o}) == list ? dyn({o}) : dyn([{o}]))"
        found = f"({o} == null ? [] : {kc.let(items, whole, body)})"
        if not listed.miss:
            return kc.let(o, f"dyn({listed.cel})", found)
        # A list that is not there, or that ends in an error, is an error of the rule.
        h = names.new("h")
        return kc.let(h, listed.cel, f"(size({h}) == 1 ? {kc.let(o, f'dyn({h}[0])', found)} : {FAILS})")

    def _one_operation(self, text: Any, world: kj.World, indexes: Mapping[str, str], depth: int,
                       outer: tuple[str, ...], backwards: bool) -> str:  # fmt: skip
        variables = _Vars(world, self.names)
        operations = _operations(text, variables, indexes)
        if len(operations) != 1:
            raise Refused(
                "several operations in the patchesJson6902 of a foreach: each reads the object the one before it left"
            )
        kind, tokens, value = operations[0]
        mine = indexes[f"elementIndex{depth}"]
        at = [n for n, t in enumerate(tokens) if t.index == mine]
        if len(at) != 1:
            raise Refused(
                "a patchesJson6902 in a foreach whose path does not go through {{elementIndex}}: every element would "
                "change the same place, each on what the one before it left"
            )
        for n in outer:
            if n not in [t.index for t in tokens[: at[0]]]:  # nothing before it goes through that index: refused
                raise Refused(
                    "a patchesJson6902 in a foreach within a foreach whose path does not go through the index of the "
                    "outer element first"
                )
        if at[0] == len(tokens) - 1 and kind != "replace" and not backwards:
            raise Refused(
                f"a foreach that makes a {kind} at the place of each element from the first to the last: each moves "
                "the ones after it, and Kyverno then finds another element under the next index. With "
                "order: Descending it does not"
            )
        return variables.first(_operation(kind, tokens, value, self.names, own=at[0], root=self.root))


class _OwnElement(_Overlay):
    """The ``patchStrategicMerge`` of a foreach that is one element of one list, picked by the name of the foreach's
    element: each is merged into the element of the object that has its name, and none into another's."""

    def __init__(self, names: kc._Names, variables: _Vars, kinds: list[str], items: str, i: str, backwards: bool,
                 root: str = "object") -> None:  # fmt: skip
        super().__init__(names, variables, root)
        self.kinds, self.items, self.i, self.backwards = kinds, items, i, backwards

    _SHAPE = (
        "a patchStrategicMerge in a foreach that is not one element of one list picked by "
        'name: "{{ element.name }}" or (name): "{{ element.name }}": each element\'s patch is made on the object the '
        "one before it left, and only patches that each change an element of their own are followed"
    )

    def patch(self, overlay: Obj, taken: str) -> str:  # type: ignore[override]
        chain: list[str] = []
        node: Any = overlay
        # What stands beside the way to the list and has no variable is the same for every element, and once it is
        # merged, merging it again changes nothing: it is merged once.
        beside: Obj = {}
        at = beside
        while isinstance(node, dict):
            own = [k for k in node if "{{" in json.dumps(node[k])]
            if len(own) != 1 or any(_tag(k)[0] for k in node):
                raise Refused(self._SHAPE)
            at.update({k: v for k, v in node.items() if k != own[0]})
            at = at.setdefault(own[0], {})
            chain.append(own[0])
            node = node[own[0]]
        for n in reversed(range(len(chain))):  # the maps on the way that hold nothing else
            parent = beside
            for step in chain[:n]:
                parent = parent[step]
            if not parent[chain[n]]:
                del parent[chain[n]]
        if _anchored(beside):
            raise Refused(self._SHAPE)
        if not isinstance(node, list) or len(node) != 1 or not isinstance(node[0], dict) or not chain:
            raise Refused(self._SHAPE)
        marked = node[0]
        # Picked by a condition, or merged by the key of the list: both come to the one element of that name.
        said = marked.get("(name)", marked.get("name"))
        if not isinstance(said, str) or self.vars.parts(said) != [(True, "element.name")] or len(
            {"(name)", "name"} & set(marked)
        ) != 1:  # fmt: skip
            raise Refused(self._SHAPE)
        if "name" in marked and _anchored(marked):
            raise Refused(
                'name: "{{ element.name }}" beside an anchor, in the patch of a foreach: Kyverno then holds every '
                'element of the list to it, whatever its name. (name): "{{ element.name }}" picks the one'
            )
        if any(_tag(k)[0] == "+" for k in marked) or _uses(marked, "<"):
            raise Refused("a +() at the top of the element of a foreach's patch, or a global anchor in it")
        self.vars.every(marked)
        names = self.names
        processed = names.new("pr")
        picks = "(name)" in marked  # a condition nothing meets; a plain name is a merge, which makes what is not there

        def one(root: int | None) -> str:
            ctx: Context = root
            found = None
            for key in chain:
                found = _field(ctx, key)
                ctx = _below(found)
            keyed = found is not None and found[0] == "list" and found[2] == ("name",)
            here = _Path()
            for key in chain:
                here = here.key(key)
            v, rows = names.new("l"), names.new("rs")
            if keyed:
                body = self._rows(marked, v, here, _below(("", found[1], None)) if found else None, processed, rows)
            else:
                # Without a merge by name the patch's list takes the place of the object's, which is not followed.
                empty = "[]" if picks else UNDECIDED
                body = f"(size({v}) > 0 ? {UNDECIDED} : {empty})"
            nothing = "[]" if picks else ""
            if not nothing and keyed:
                try:
                    new = self.clean(marked, _below(("", found[1], None)) if found else None)[0]
                    nothing = f"{processed}.map({self.i}, {new}).reverse()"
                except _Undecided:
                    pass

            def missing(level: int) -> str:
                """What is made where the way to the list ends in nothing, at this step of it."""
                if picks:
                    return "[]"
                if not nothing or (beside and level < len(chain) - 1):
                    return UNDECIDED  # what stands beside it would make the same map
                value = nothing
                for key in reversed(chain[level + 1 :]):
                    value = f"{{{kc.q(key)}: dyn({value})}}"
                put = _Path()
                for key in chain[: level + 1]:
                    put = put.key(key)
                apart = f"{processed}.map({self.i}, {self.items}[{self.i}].name).distinct().size() == size({processed})"
                plain = f"{processed}.all({self.i}, {self._plain_name(self.items + f'[{self.i}].name')})"
                return f"({plain} && {apart} ? [{_add(put, value)}] : {UNDECIDED})"

            cur = self.root
            steps = []
            for key in chain[:-1]:
                steps.append((cur, key))
                cur = kc.at(cur, key)
            last = chain[-1]
            inner = (
                f"({_there(cur, last)} ? (type({kc.at(cur, last)}) == list ? "
                f"{kc.let(v, kc.at(cur, last), body)} : {FAILS}) : {missing(len(chain) - 1)})"
            )
            for level, (d, key) in reversed(list(enumerate(steps))):
                # A condition looks for nothing in what is no map, and a merge cannot be made there.
                wrong = "[]" if picks else FAILS
                inner = f"({_there(d, key)} ? (type({kc.at(d, key)}) == map ? {inner} : {wrong}) : {missing(level)})"
            return self.as_it_is(root, inner)

        made = self.by_schema(one, self.kinds)
        if beside:
            made = f"dyn({made}) + dyn({_Overlay(names, self.vars, self.root).patch(beside, self.kinds)})"
        # Every variable is read for every element before a patch is made of it, also where that has nothing to do.
        read = f"{processed}.map({self.i}, {self.vars.first('0')})"
        made = kc.let(names.new("z"), read, f"dyn({made})")
        # Where no element is patched Kyverno does not touch the object at all.
        return kc.let(processed, taken, f"(size({processed}) == 0 ? [] : {made})")

    @staticmethod
    def _plain_name(name: str) -> str:
        return f"type({name}) == string && {name}.matches({kc.q(_PLAIN_WORD)})"

    def _rows(self, marked: Obj, v: str, here: _Path, below: Context, processed: str, rows: str) -> str:
        names, i = self.names, self.i
        got = kc.at("e", "name")
        sure = (
            f'{v}.all(e, type(e) == map && has(e.name) && type({got}) == string && {got} != "") && '
            f"{v}.map(e, {got}).distinct().size() == size({v})"
        )
        name, j, r = names.new("nm"), names.new("j"), names.new("r")
        rest = {k: val for k, val in marked.items() if k not in {"(name)", "name"}}
        # An element of a condition that nothing meets is left out (-1); one of a merge that is not there is new (-2)
        # and is put in front, as one that is merged is.
        out = "[dyn(-1), dyn([]), dyn(null)]"
        other = out
        if "(name)" not in marked:
            try:
                other = f"[dyn(-2), dyn([]), dyn({self.clean(marked, below)[0]})]"
            except _Undecided:
                other = UNDECIDED
        content = {k: val for k, val in rest.items() if _tag(k)[0] == "" and k != "name"}
        plus: dict[tuple[str, ...], str] = {}
        self._flags(content, (), r, plus)
        order = list(plus)
        flags = names.new("fl")

        def state(at: tuple[str, ...]) -> str:
            return f"{flags}[{order.index(at)}]"

        try:
            kept = self.clean(content, below, state)[1]
        except _Undecided:
            kept = "true"
        ended = self.ends(rest, r)
        inside = self.merge(content, r, here.index(j), below, state)
        hit = f"[dyn({j}), dyn({inside}), dyn(null)]"
        if kept != "true":
            hit = f"({kept} ? {hit} : {out})"
        if order:
            hit = kc.let(flags, "[" + ", ".join(plus[a] for a in order) + "]", hit)
        s = names.new("s")
        held = kc.let(s, ended, f"({s} == {_ERROR} ? {FAILS} : {s} == 0 ? {hit} : {out})")
        held = kc.let(r, f"{v}[{j}]", held)
        where = f"lists.range(size({v})).filter(x, {v}[x].name == {name})"
        row = kc.let(j, f"[{where}].map(f, size(f) > 0 ? f[0] : -1)[0]", f"({j} >= 0 ? {held} : {other})")
        # The name is a pattern to Kyverno once it is put in: a plain word is a pattern for itself and no other.
        plain = self._plain_name(name)
        row = kc.let(name, f"dyn({self.vars.value('element.name')})", f"({plain} ? {row} : {UNDECIDED})")
        front = names.new("ff")
        spot = f"int({front}[t][0])"
        behind = (
            f"lists.range(size({front})).filter(u, u > t && (int({front}[u][0]) == -2 || int({front}[u][0]) > {spot}))"
            ".size()"
        )
        move = (
            f'JSONPatch{{op: "move", from: {here.cel()} + "/" + string({spot} + {behind}), path: {here.cel()} + "/0"}}'
        )
        if "(name)" not in marked:
            put = f'JSONPatch{{op: "add", path: {here.cel()} + "/0", value: {front}[t][2]}}'
            move = f"({spot} == -2 ? {put} : {move})"
        moves = f"lists.range(size({front})).map(q, size({front}) - 1 - q).map(t, {move})"
        # Each element that is merged goes to the front of the list, so the last one Kyverno takes ends up first.
        moved = kc.let(front, f"{rows}.filter(w, w[0] != -1).reverse()", moves)
        apart = f"{processed}.map({i}, {self.items}[{i}].name).distinct().size() == size({processed})"
        body = kc.let(rows, f"{processed}.map({i}, {row})", f"dyn({rows}.map(w, w[1]).flatten() + {moved})")
        return f"({sure} && {apart} ? {body} : {UNDECIDED})"


class _OwnKey(_Overlay):
    """The ``patchStrategicMerge`` of a foreach that puts one written text under a key with the element in it, as an
    annotation for each container: every element has a key of its own, and two of one name write the same."""

    def __init__(self, names: kc._Names, variables: _Vars, kinds: list[str], items: str, i: str, backwards: bool,
                 root: str = "object") -> None:  # fmt: skip
        super().__init__(names, variables, root)
        self.kinds, self.i = kinds, i

    def patch(self, overlay: Obj, taken: str) -> str:  # type: ignore[override]
        chain: list[str] = []
        node: Any = overlay
        while isinstance(node, dict) and len(node) == 1 and not _tag(next(iter(node)))[0]:
            chain.append(next(iter(node)))
            node = node[chain[-1]]
        if len(chain) < 2 or any("{{" in k for k in chain[:-1]) or not isinstance(node, str) or "{{" in node:
            raise Refused(f"the key {chain[-1][:40] if chain else ''!r} of a patch, with a variable in it or beside it")
        names = self.names
        self.vars.every(chain[-1])
        keys, k, processed = names.new("ks"), names.new("k"), names.new("pr")
        # The name of a container, or a word like it: nothing Kyverno would read as an anchor, and no ~ in a pointer.
        plain = f'{k}.matches("^[A-Za-z0-9][A-Za-z0-9._/-]*$")'
        text = kc.let(k, self.vars.text(chain[-1]), f"({plain} ? {k} : {UNDECIDED})")
        # A key takes the place of its variable only where that is a text: Kyverno leaves the braces standing else.
        texts = [f"type({self.vars.value(part)}) == string" for dynamic, part in self.vars.parts(chain[-1]) if dynamic]
        text = f"({' && '.join(texts)} ? {text} : {UNDECIDED})"
        *above, last = chain[:-1]
        cur, here = self.root, _Path()
        steps = []
        for key in above:
            steps.append(f"{_there(cur, key)} && type({kc.at(cur, key)}) == map")
            cur, here = kc.at(cur, key), here.key(key)
        there, below, spot = _there(cur, last), kc.at(cur, last), here.key(last)
        put = (
            f'{keys}.map({k}, JSONPatch{{op: "add", path: {spot.cel()} + "/" + {k}.replace("/", "~1"), '
            f"value: {kc.q(node)}}})"
        )
        odd = f"{keys}.exists({k}, {k} in {below} && type({below}[{k}]) != string)"
        body = f"({there} ? (type({below}) != map || {odd} ? {UNDECIDED} : {put}) : [{_add(spot, '{}')}] + {put})"
        body = f"({' && '.join(steps) or 'true'} ? {body} : {UNDECIDED})"
        made = self.by_schema(lambda root: self.as_it_is(root, body), self.kinds)
        found = kc.let(keys, self.vars_of_each(processed, text), f"(size({keys}) == 0 ? [] : {made})")
        return kc.let(processed, taken, found)

    def vars_of_each(self, processed: str, text: str) -> str:
        return f"{processed}.map({self.i}, {self.vars.first(text)}).distinct()"


# -- the controllers of pods (pkg/autogen) -----------------------------------------------------------------------------


def _wrap(rule: Obj, key: str) -> bool:
    """``generateRule``: the patch of a rule for pods, moved to where a controller keeps its pod."""
    mutate = rule.get("mutate") or {}
    if mutate.get("patchStrategicMerge") is not None:
        rule["mutate"] = {"patchStrategicMerge": {"spec": {key: mutate["patchStrategicMerge"]}}}
        return True
    if mutate.get("foreach"):
        moved = []
        for each in mutate["foreach"]:
            one = {k: each[k] for k in ("list", "context", "preconditions") if each.get(k) is not None}
            one["patchStrategicMerge"] = {"spec": {key: each.get("patchStrategicMerge")}}
            moved.append(one)
        rule["mutate"] = {"foreach": moved}
        return True
    return False


def autogen_rules(policy: Obj) -> list[tuple[Obj, str]]:
    """The mutate rules of `computed`."""
    return [(r, s) for r, s in computed(policy) if isinstance(r.get("mutate"), dict)]


def computed(policy: Obj) -> list[tuple[Obj, str]]:
    """``computeRules``: the rules written, then those Kyverno writes for the controllers of pods, each with the rule
    it comes from, in the order Kyverno runs them."""
    spec = policy.get("spec") or {}
    rules = [r for r in spec.get("rules") or [] if isinstance(r, dict)]
    out = [(r, str(r.get("name"))) for r in rules]
    controllers = kc.autogen_controllers(policy)
    made: list[tuple[Obj, str]] = []
    for rule in rules if controllers else []:
        name = str(rule.get("name"))
        if name.startswith("autogen-"):
            continue
        described = list(kc._descriptions(rule.get("match")))
        kinds = [kc._kind_only(k) for d in described for k in map(str, d.get("kinds") or [])]
        left_out = [
            kc._kind_only(k) for d in kc._descriptions(rule.get("exclude")) for k in map(str, d.get("kinds") or [])
        ]
        if "Pod" not in kinds or (left_out and "Pod" not in left_out):
            continue
        others = sorted(c for c in controllers if c != "CronJob")
        written: Obj = copy.deepcopy(rule)
        written["name"] = f"autogen-{name}"[:63]
        kc._for_kinds(written, others or ["CronJob"], every_block=False)
        wrapped = _wrap(written, "template") if rule.get("mutate") else kc._wrap(written, "template")
        if not wrapped:
            continue
        if others:
            pairs = [(f"request.{o}.{part}", f"request.{o}.spec.template.{part}")
                     for part in ("spec", "metadata") for o in ("object", "oldObject")]  # fmt: skip
            made.append((kc._replace(written, pairs), name))
        if "CronJob" in controllers:
            for_cron = copy.deepcopy(written)
            for_cron["name"] = f"autogen-cronjob-{name}"[:63]
            kc._for_kinds(for_cron, ["CronJob"], every_block=True)
            if _wrap(for_cron, "jobTemplate") if rule.get("mutate") else kc._wrap(for_cron, "jobTemplate"):
                pairs = [(f"request.{o}.{part}", f"request.{o}.spec.jobTemplate.spec.template.{part}")
                         for part in ("spec", "metadata") for o in ("object", "oldObject")]  # fmt: skip
                made.append((kc._replace(for_cron, pairs), name))
    return out + made


# -- a policy, compiled ------------------------------------------------------------------------------------------------


def _may_share(some: list[str], others: list[str]) -> bool:
    """Whether a rule for these kinds and one for those can be for one object."""
    if not some or not others:
        return True
    return any(kc._wildcard_matches(a, b) or kc._wildcard_matches(b, a) for a in some for b in others)


_PATH_IN_TEXT = re.compile(r"""path["']?\s*:\s*["']?(/[^\s'",}]*)""")


def _writes(mutate: Any) -> list[tuple[str, ...]]:
    """The places of an object a rule's patch writes, each as the keys down to it, with ``*`` for an element of a
    list. It is read off the patch as written and is a guide for a note, not a proof: a place is rather named once
    too often than missed."""
    out: list[tuple[str, ...]] = []

    def overlay(node: Any, at: tuple[str, ...]) -> None:
        if isinstance(node, dict) and node:
            for key, value in node.items():
                tag, name = _tag(key)
                if tag not in {"()", "<"}:
                    overlay(value, (*at, name))
        elif isinstance(node, list) and node:
            for value in node:
                overlay(value, (*at, "*"))
        else:
            out.append(at)

    def body(part: Any) -> None:
        if not isinstance(part, dict):
            return
        if part.get("patchStrategicMerge") is not None:
            overlay(part["patchStrategicMerge"], ())
        text = part.get("patchesJson6902")
        if isinstance(text, str) and text.strip():
            found = _PATH_IN_TEXT.findall(text)
            for path in found or ["/"]:
                keys = [k.replace("~1", "/").replace("~0", "~") for k in path[1:].split("/") if k]
                out.append(tuple("*" if _INDEX.match(k) or k == "-" or "{{" in k else k for k in keys))
        for loop in part.get("foreach") or [] if isinstance(part.get("foreach"), list) else []:
            body(loop)

    body(mutate)
    return list(dict.fromkeys(out))


# -- what a rule reads and what it changes, where the order of its patches matters -----------------------------------

#: Where the containers of a pod and of its controllers are.
_PODS = (("spec",), ("spec", "template", "spec"), ("spec", "jobTemplate", "spec", "template", "spec"))
_GROUPS = ("containers", "initContainers", "ephemeralContainers")
Places = frozenset[tuple[str, ...]]
_ALL: Places = frozenset({()})


def _looked_up(node: Any) -> list[str]:
    """Every expression in the texts and the keys of a part of a rule."""
    if isinstance(node, str):
        try:
            return kj.template(node)[1]
        except kj.Unwritten:
            return ["request.object"]
    if isinstance(node, dict):
        return [t for k, v in node.items() for part in (k, v) for t in _looked_up(part)]
    return [t for v in node for t in _looked_up(v)] if isinstance(node, list) else []


def _images_of(group: str) -> Places:
    return frozenset((*pod, g, "*", "image") for pod in _PODS for g in _GROUPS if group in (g, "*"))


def _reads(texts: Iterable[str], known: Mapping[str, Places]) -> tuple[Places, Places]:
    """The places of the object a rule's expressions read, each as the keys down to it, and apart from them the images
    they read by the name ``images``. A place stands for all that is under it, and ``()`` for the whole object: what
    cannot be told is read as that. ``known`` is what the names beside ``request`` stand for."""
    out: set[tuple[str, ...]] = set()
    pictures: set[tuple[str, ...]] = set()

    def record(path: tuple[str, ...] | None) -> None:
        if path is None:
            return
        first, rest = (path[0], path[1:]) if path else ("", ())
        if first == "request" and rest and rest[0] != "object":
            return  # the request itself is the same whatever a patch does to its object
        if first == "request" and len(rest) > 1:
            out.add(tuple("*" if kj._MARK in k else k for k in rest[1:]))
        elif first == "images":
            pictures.update(_images_of(rest[0] if rest and kj._MARK not in rest[0] else "*"))
        elif first in known:
            out.update(known[first])
        elif first not in {"serviceAccountName", "serviceAccountNamespace"}:
            out.add(())

    def walk(node: kj.Node, cur: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if node.kind == "current":
            return cur
        if node.kind == "field":
            return None if cur is None else (*cur, str(node.value[0]))
        if node.kind == "sub":
            return walk(node.children[1], walk(node.children[0], cur))
        moves = node.kind in {"projection", "valueprojection", "filter", "flatten", "indexexpr", "pipe"}
        for n, child in enumerate(node.children):
            record(walk(child, cur if n == 0 or not moves else None))
        return None

    for text in texts:
        try:
            record(walk(kj.parse(text.strip(kc._GO_SPACE)), ()))
        except (kj.JmesSyntaxError, RecursionError):
            out.add(())
        for name, places in known.items():
            if kj.mentions(text, name):  # Kyverno loads an entry whose name is anywhere in the text
                out |= places
    return frozenset(out), frozenset(pictures)


def _entries(context: Any, known: Mapping[str, Places]) -> dict[str, Places]:
    """What each entry of a context reads of the object."""
    out = dict(known)
    for entry in context if isinstance(context, list) else []:
        kinds = [k for k in entry if k != "name"]
        read, pictures = _reads([t for k in kinds for t in kctx._queries(k, entry[k])], out)
        out[str(entry.get("name"))] = read | pictures
    return out


def _images_read(rule: Obj) -> Places:
    """The images a rule reads by the name ``images``, anywhere in it."""
    contexts = [rule.get("context")]

    def loops(part: Any) -> None:
        for loop in (part.get("foreach") or []) if isinstance(part, dict) else []:
            if isinstance(loop, dict):
                contexts.append(loop.get("context"))
                texts.append(str(loop.get("list")))
                loops(loop)

    texts = _looked_up({k: rule.get(k) for k in ("preconditions", "mutate")})
    loops(rule.get("mutate"))
    for context in contexts:
        for entry in context if isinstance(context, list) else []:
            texts += [t for k in entry if k != "name" for t in kctx._queries(k, entry[k])]
    return _reads(texts, {})[1]


def _changes(part: Any) -> Places:
    """The places of the object that a patch, or the patches of a foreach, can change. Of a list whose elements it
    moves or takes out, that is the whole list."""
    out: set[tuple[str, ...]] = set()

    def overlay(node: Any, at: tuple[str, ...]) -> None:
        if isinstance(node, dict) and node:
            for key, value in node.items():
                tag, name = _tag(key)
                if name.startswith("$") or "{{" in name:
                    out.add(at)
                elif tag not in {"()", "<"}:
                    overlay(value, (*at, name))
        else:
            out.add(at)  # a list is merged by moving its elements

    if not isinstance(part, dict):
        return _ALL
    if part.get("patchStrategicMerge") is not None:
        overlay(part["patchStrategicMerge"], ())
    if part.get("patchesJson6902"):
        out |= _operated(part["patchesJson6902"])
    for loop in part.get("foreach") or []:
        out |= _changes(loop)
    return frozenset(out)


def _operated(text: Any) -> Places:
    import yaml

    from kube_noob.goyaml import GoLoader

    try:
        plain = kj._MARKED.sub("0", kj.template(str(text))[0])
        loader = GoLoader(plain)
        try:
            operations = loader.get_single_data()
        finally:
            loader.dispose()
    except (yaml.YAMLError, kj.Unwritten):
        return _ALL
    out: set[tuple[str, ...]] = set()
    for op in operations if isinstance(operations, list) else [None]:
        if not isinstance(op, dict) or not isinstance(op.get("path"), str) or not op["path"].startswith("/"):
            return _ALL
        path = op["path"]
        keys = [k.replace("~1", "/").replace("~0", "~") for k in path[1:].split("/")]
        place = ["*" if _INDEX.match(k) or k == "-" else k for k in keys]
        if op.get("op") != "replace" and place[-1] == "*" and keys[-1] != "-":
            place.pop()  # the elements after it move
        out.add(tuple(place))
    return frozenset(out)


def _touch(changed: Places, read: Places) -> bool:
    return any(_same_place(a, b) for a in changed for b in read)


def _in_one(loops: list[Any], made: list[str], known: Mapping[str, Places], sure: frozenset[str], root: str) -> str:
    """The entries of a foreach as one patch written from the object as it came, or "" where that can be another object
    than the one Kyverno leaves: an entry reads what one before it changes, or two change one place."""
    changed = [_changes(loop) for loop in loops]
    terms: list[str] = []
    for n, loop in enumerate(loops):
        before: Places = frozenset().union(*changed[:n])
        own = {k: frozenset() if k in sure else v for k, v in known.items()}
        if n and _touch(before, frozenset().union(*_all_of(loop, own))):
            return ""
        if loop.get("patchStrategicMerge") is not None and any(map(_into_lists, loops[:n])):
            return ""  # kustomize walks the lists of the whole object, and these are not yet as it would find them
        for a in before:
            for b in changed[n]:
                if _same_place(a, b):
                    return ""
                fork = [x for x, y in zip(a, b, strict=False) if x == y]
                fork = fork[: next(k for k, (x, y) in enumerate(zip(a, b, strict=False)) if x != y)]
                if "*" in fork:
                    return ""
                cur = root
                for key in fork:
                    cur, above = f"{cur}[{kc.q(key)}]", cur
                    terms.append(f"{kc.has(above, key)} && type({cur}) == map")
    whole = " + ".join(f"dyn({m})" for m in made)
    return f"({' && '.join(dict.fromkeys(terms))} ? dyn({whole}) : {UNDECIDED})" if terms else f"dyn({whole})"


def _into_lists(loop: Any) -> bool:
    """Whether the JSON patches of an entry change something in a list, or put a list or a map in: two elements of
    one name that come of it are one after the next patchStrategicMerge, whatever that is about."""
    if any(_into_lists(within) for within in loop.get("foreach") or []):
        return True
    text = loop.get("patchesJson6902")
    if not text:
        return False
    return any("*" in place for place in _operated(text)) or _puts_more(text)


def _puts_more(text: Any) -> bool:
    import yaml

    from kube_noob.goyaml import GoLoader

    try:
        loader = GoLoader(kj._MARKED.sub("0", kj.template(str(text))[0]))
        try:
            operations = loader.get_single_data()
        finally:
            loader.dispose()
    except (yaml.YAMLError, kj.Unwritten):
        return True
    for op in operations or []:
        if not isinstance(op, dict) or isinstance(op.get("value"), dict | list):
            return True
        if op.get("op") == "add" and _INDEX.match(str(op.get("path")).rpartition("/")[2]):
            return True
    return False


def _all_of(loop: Any, known: Mapping[str, Places], depth: int = 0) -> list[Places]:
    """All that one entry of a foreach reads: its list, its context, its conditions and its patches."""
    if not isinstance(loop, dict):
        return [_ALL]
    listed = _reads([str(loop.get("list"))], known)
    names = {n: frozenset().union(*listed) for n in ("element", f"element{depth}")}
    inner = _entries(loop.get("context"), {**known, **names, "elementIndex": frozenset(),
                                           f"elementIndex{depth}": frozenset()})  # fmt: skip
    rest = {k: v for k, v in loop.items() if k not in {"list", "context", "foreach", "order"}}
    out = [*listed, *_reads(_looked_up(rest), inner)]
    for within in loop.get("foreach") or []:
        out += _all_of(within, inner, depth + 1)
    return out


def _same_place(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    return all(x == y or "*" in (x, y) for x, y in zip(a, b, strict=False))


def both_write(rules: list[Compiled]) -> list[tuple[Compiled, Compiled, str]]:
    """Pairs of compiled rules of two policies that can be for one kind and write one place of the object, with
    the place. Kyverno takes its policies in no order it promises, and neither does the API server."""
    out = []
    done = [c for c in rules if c.expressions]
    for n, a in enumerate(done):
        for b in done[:n]:
            if a.policy == b.policy or not _may_share(a.kinds, b.kinds):
                continue
            place = next((x if len(x) >= len(y) else y for x in a.writes for y in b.writes if _same_place(x, y)), None)
            if place is not None:
                out.append((b, a, ".".join(place) or "the whole object"))
    return out


def _how(mutate: Obj) -> str:
    for word in ("targets", "foreach", "patchStrategicMerge", "patchesJson6902"):
        if mutate.get(word) is not None and mutate.get(word) != "" and mutate.get(word) != []:
            return word
    return "nothing"


def _refusals(policy: Obj, rule: Obj) -> None:
    spec, mutate = policy.get("spec") or {}, rule["mutate"]
    if mutate.get("targets"):
        raise Refused(
            "mutate.targets: a change of objects that are already there. No admission policy of Kubernetes makes one, "
            "and in a cluster it takes a controller; `kube-noob policy mutate` says from files which objects it changes"
        )
    if spec.get("applyRules") == "One" and len(spec.get("rules") or []) > 1:
        raise Refused("applyRules: One, where a rule depends on whether a rule before it changed anything")
    if (spec.get("webhookConfiguration") or {}).get("matchConditions"):
        raise Refused("match conditions on Kyverno's webhook")
    if rule.get("celPreconditions"):
        raise Refused("celPreconditions on a mutate rule")
    for word in ("validate", "generate", "verifyImages"):
        if rule.get(word):
            raise Refused(f"mutate and {word} in one rule, which Kyverno does not take")
    if len([w for w in ("patchStrategicMerge", "patchesJson6902", "foreach") if mutate.get(w)]) > 1:
        raise Refused("more than one of patchStrategicMerge, patchesJson6902 and foreach in one rule")
    if mutate.get("mutateExistingOnPolicyUpdate"):
        raise Refused("mutateExistingOnPolicyUpdate without targets, which Kyverno does not take")
    extra = set(mutate) - {
        "patchStrategicMerge",
        "patchesJson6902",
        "foreach",
        "targets",
        "mutateExistingOnPolicyUpdate",
    }
    if extra:
        raise Refused(f"mutate.{sorted(extra)[0]}")
    kc._own_name(policy, rule)
    kc._kyverno_takes(policy, {**rule, "validate": {}})


def _patches(how: str, mutate: Obj, kinds: list[str], names: kc._Names, world: kj.World, cli: bool,
             root: str = "object", once: bool = False, notes: list[str] | None = None,
             known: Mapping[str, Places] | None = None, sure: frozenset[str] = frozenset()) -> list[str]:  # fmt: skip
    """The JSON patches of a rule's mutation, as CEL: each is made on the object the one before it left.

    ``once``: whether the rule is for the object is asked again before each, and a patch can change the answer, where
    Kyverno asks once. So there can then be only one patch. ``known`` is what the entries of its context read, and
    ``sure`` those that were worked out before the first patch."""
    if how == "patchStrategicMerge":
        return [strategic(mutate["patchStrategicMerge"], kinds, names, world, root)]
    if how == "patchesJson6902":
        return json6902(mutate["patchesJson6902"], names, world, root, once, notes)
    if how == "foreach":
        if not isinstance(mutate["foreach"], list) or not mutate["foreach"]:
            raise Refused("a foreach that is no list of maps")
        loops = _Loops(names, [kc._kind_only(k) for k in kinds], cli, root, notes)
        made = [loops.entry(loop, world) for loop in mutate["foreach"]]
        if len(made) == 1 or not once:
            return made
        whole = _in_one(mutate["foreach"], made, known or {}, sure, root)
        if not whole:
            raise Refused(
                "several entries in one foreach, where the first changes what the rule asks about, or what an entry "
                "after it reads or changes: Kyverno asks once, and works each entry out on what the one before it left"
            )
        return [whole]
    raise Refused(f"mutate.{how}, which is not compiled")


def _excepted(mine: list[Obj], rule: Obj, plurals: Mapping[str, str], cli: bool, namespace: str,
              config_maps: Mapping[tuple[str, str], Obj] | None = None) -> str:  # fmt: skip
    """CEL for whether one of these exceptions applies, or nothing where none can."""
    got = kexc.written(mine, rule, plurals, rule.get("context"), cli=cli, root="object", deletes=False,
                       namespace=namespace, config_maps=config_maps) if mine else "false"  # fmt: skip
    return "" if got == "false" else got


def _compile_rule(c: Compiled, policy: Obj, rule: Obj, plurals: Mapping[str, str], cli: bool,
                  config_maps: Mapping[tuple[str, str], Obj] | None = None,
                  exceptions: Iterable[Obj] = ()) -> None:  # fmt: skip
    _refusals(policy, rule)
    mutate = rule["mutate"]
    names = kc._Names()
    namespace = str((policy.get("metadata") or {}).get("namespace") or "") if policy.get("kind") == "Policy" else ""
    matched = kc.match_expression(rule, kc._Where(), namespace)
    if matched == "false":
        raise Refused("a match that no request can meet")
    c.resource_rules, notes = kc.resource_rules(rule, ["CREATE", "UPDATE"], plurals)
    c.notes += notes
    kinds = kc._kinds(rule)
    world = kj.World(ints="float" if cli else "either", old_missing=cli)
    if rule.get("context") is not None and c.how == "foreach" and kctx.reads_element(rule["context"]):
        raise Refused("a context entry that reads the element of a foreach: put it in the foreach")
    world, c.param = _loaded(rule.get("context"), world, names, c.notes, namespace, config_maps)
    pre = rule.get("preconditions")
    known = _entries(rule.get("context"), {})
    c.images = _images_read(rule)
    asked = frozenset().union(
        *_reads(_looked_up(pre), known),
        *known.values(),
        {("metadata",)} if "object" in matched.replace("namespaceObject", "") else (),
    )
    mine = kexc.for_rule(exceptions, policy, c.rule)
    excepted = _excepted(mine, rule, plurals, cli, namespace, config_maps)
    if excepted:
        c.exceptions, c.as_sent = [kexc.called(e) for e in mine], kexc.match_reads(mine)
        conditions = [(e.get("spec") or {}).get("conditions") for e in mine]
        read, pictures = _reads(_looked_up(conditions), known)
        asked, c.images = asked.union(c.as_sent, read, pictures), c.images | pictures
    always = [pre]
    if isinstance(pre, dict):
        some = pre.get("any")
        always = [pre.get("all"), some[:1] if isinstance(some, list) else None]
    patches = _patches(
        c.how, mutate, kinds, names, world, cli, once=_touch(_changes(mutate), asked), notes=c.notes, known=known,
        sure=kctx.loaded_by(always, rule.get("context")),
    )  # fmt: skip
    met = str(kcond.TRUE)
    if pre is not None:
        try:
            met = _within(world, kcond.written(pre, world, names)[0])
        except kj.Unwritten as exc:
            raise Refused(f"preconditions with {exc}") from exc
    if len(patches) > 1 and _touch(_changes(mutate), asked):
        # Each operation is a mutation of its own, and each mutation asks again whether the rule is for the object.
        raise Refused(
            "several operations in one patchesJson6902, in a rule that asks about what they change: Kyverno asks once, "
            "and the object the second one sees is no longer the one it asked about"
        )
    for patch in patches:
        # After the rule's own preconditions, and before it is read any further (`mutate_resource.go`).
        made = then = f"(({excepted}) ? [] : {patch})" if excepted else patch
        if met != str(kcond.TRUE):
            p = names.new("p")
            made = kc.let(p, met, f"({p} == {kcond.ERROR} ? {FAILS} : ({p} == {kcond.FALSE} ? [] : {then}))")
        whole = f"({made if matched == 'true' else f'({matched}) ? {made} : []'}){_TYPED}"
        kc.storable(whole)
        c.expressions.append(whole)


def _placed(policy: Obj, cli: bool) -> tuple[Obj, str]:
    """The policy in its namespace, or why it is in none that is known (`kyverno_compile.placed`)."""
    try:
        return kc.placed(policy, cli), ""
    except kc.Refused as exc:
        return policy, str(exc)


def compile_policy(
    policy: Obj, plurals: Mapping[str, str] | None = None, cli: bool = False, version: str = "v1",
    config_maps: Mapping[tuple[str, str], Obj] | None = None, exceptions: Iterable[Obj] = (),
) -> CompiledPolicy:  # fmt: skip
    """The mutate rules of a Kyverno ClusterPolicy or Policy as one MutatingAdmissionPolicy and its binding.

    ``cli`` compiles for what ``kyverno apply`` says, which holds the numbers of an object as floats. ``version`` is the
    API version the objects are written in. A rule that one of the ``exceptions`` (PolicyException) names changes
    nothing where the exception applies. A rule that is not compiled is left out and named with the reason, and so
    is every rule after it: Kyverno would have handed those the object the missing rule left."""
    if version not in VERSIONS:
        raise Refused(f"the API version {version!r}: a MutatingAdmissionPolicy is v1 or v1beta1")
    policy, nowhere = _placed(policy, cli)
    meta = policy.get("metadata") or {}
    out = CompiledPolicy(str(meta.get("name") or ""))
    exceptions = list(exceptions)
    broken: list[tuple[str, list[str]]] = []
    param: tuple[str, str] | None = None
    changed: list[tuple[list[str], Places]] = []
    for rule, source in autogen_rules(policy):
        c = Compiled(out.policy, str(rule.get("name")), source, _how(rule["mutate"]))
        out.rules.append(c)
        mine = [kc._kind_only(k) for k in kc._kinds(rule)]
        c.kinds, c.writes = mine, _writes(rule["mutate"])
        # A rule that is left out changes what the rules after it are handed, where they are for a kind it is for.
        before = next((name for name, kinds in broken if _may_share(kinds, mine)), "")
        if before:
            c.refused = (
                f"it comes after the rule {before}, which is not compiled: Kyverno hands a rule the object the rules "
                "before it left"
            )
            broken.append((c.rule, mine))
            continue
        try:
            if nowhere:
                raise Refused(nowhere)
            _compile_rule(c, policy, rule, plurals or {}, cli, config_maps, exceptions)
            if any(_may_share(kinds, mine) and _touch(places, c.as_sent) for kinds, places in changed):
                raise Refused(
                    f"the exception {', '.join(c.exceptions)}, which matches by what a rule before it changes: Kyverno "
                    "holds the match of an exception to the object as it was sent, and an admission policy has it as "
                    "it is by then"
                )
            if any(_may_share(kinds, mine) and _touch(places, c.images) for kinds, places in changed):
                raise Refused(
                    "images after a rule that changes them: Kyverno has them as they were sent, and an admission "
                    "policy as they are by then"
                )
            if param is not None and c.param not in {None, param}:
                raise Refused("a second ConfigMap in one policy, where an admission policy has one parameter")
            param = param or c.param
            if c.how != "targets":
                changed.append((mine, _changes(rule["mutate"])))
        except kc.Refused as exc:
            c.refused, c.expressions = str(exc), []
            if c.how != "targets":  # a change of other objects leaves the object that is admitted as it is
                broken.append((c.rule, mine))
    done = [c for c in out.rules if c.expressions]
    if not done:
        return out
    param = next((c.param for c in done if c.param is not None), None)
    kind = str(policy.get("kind") or "ClusterPolicy")
    spec = policy.get("spec") or {}
    name = kc._name(str(meta.get("namespace") or "") if kind == "Policy" else "", out.policy, "mutate")
    where = f"{meta.get('namespace')}/{out.policy}" if kind == "Policy" else out.policy
    made_meta: Obj = {
        "name": name,
        "labels": {"app.kubernetes.io/managed-by": "kube-noob"},
        "annotations": {"kube-noob.com/compiled-from": f"{kind} {where}, rules {', '.join(c.rule for c in done)}"},
    }
    rules: list[Obj] = []
    for c in done:
        rules += [r for r in c.resource_rules if r not in rules]
        if c.exceptions:
            c.notes.append(f"changes nothing where a PolicyException applies: {', '.join(c.exceptions)}")
    if excepting := list(dict.fromkeys(e for c in done for e in c.exceptions)):
        made_meta["annotations"]["kube-noob.com/exceptions"] = ", ".join(excepting)
    made: Obj = {
        "failurePolicy": "Fail",
        # Never again in one request: the API server runs an IfNeeded policy a second time on the object it changed
        # itself, and a patch that puts an element in front of a list is not the same patch the second time.
        "reinvocationPolicy": "Never",
        "matchConstraints": {"resourceRules": rules},
        "mutations": [{"patchType": "JSONPatch", "jsonPatch": {"expression": e}} for c in done for e in c.expressions],
    }
    if any("variables.images" in e for c in done for e in c.expressions):
        made["variables"] = [{"name": kimg.NAME, "expression": kimg.table()}]
        for c in done:
            if any("variables.images" in e for e in c.expressions):
                c.notes.append(f"an image without a registry is taken to be of {kimg.REGISTRY}, Kyverno's own default")
                c.notes.append(
                    "images are read as they are when this policy is asked. Kyverno has them as they were sent, which "
                    "is another image where another policy changes it first"
                )
    if param is not None:
        made["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
        done[0].notes.append(
            f"the policy reads the ConfigMap {param[1] or '(the namespace of the request)'}/{param[0]} as its "
            "parameter: while the API server finds none, it refuses every request for the kinds of its rules; give "
            "the ConfigMap's file with --config-map to have it written into the policy instead"
        )
    if kc._failure_policy(spec) == "Ignore":
        done[0].notes.append(
            "the policy says failurePolicy: Ignore, and the compiled one refuses a request where a rule has an error: "
            "Kyverno would have let it through without any of this policy's changes"
        )
    binding: Obj = {"policyName": name}
    if kind == "Policy" and meta.get("namespace"):
        binding["matchResources"] = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": str(meta["namespace"])}}
        }
    if param is not None:
        where_it_is = {"namespace": param[1]} if param[1] else {}
        binding["paramRef"] = {"name": param[0], **where_it_is, "parameterNotFoundAction": "Deny"}
    api = f"{GROUP}/{version}"
    out.objects = [
        {"apiVersion": api, "kind": "MutatingAdmissionPolicy", "metadata": made_meta, "spec": made},
        {"apiVersion": api, "kind": "MutatingAdmissionPolicyBinding", "metadata": copy.deepcopy(made_meta),
         "spec": binding},
    ]  # fmt: skip
    return out


# -- mutate.targets: objects that are already there (pkg/engine/handlers/mutation/mutate_existing.go) ------------------


@dataclass
class _Target:
    """One entry of ``mutate.targets``: CEL for the texts that pick the objects, and for its own preconditions."""

    api: str
    kind: str
    namespace: str
    name: str
    selector: Any
    met: str


@dataclass
class Existing:
    """A rule that changes objects that are already there when another object is admitted, written so that files can
    answer what a cluster's controller would do: which objects, and into what."""

    policy: str
    rule: str
    source: str
    refused: str = ""
    #: CEL over the admitted object: whether the rule is for it, and how its preconditions end.
    matched: str = "true"
    met: str = str(kcond.TRUE)
    #: CEL over the admitted object for whether a PolicyException applies, and the exceptions that name the rule.
    excepted: str = "false"
    exceptions: list[str] = field(default_factory=list)
    targets: list[_Target] = field(default_factory=list)
    #: CEL for the JSON patches of the object ``target``, each made on what the one before it left.
    patches: list[str] = field(default_factory=list)
    namespace: str = ""
    #: The kinds of the objects that set the rule off, as the rule names them.
    kinds: list[str] = field(default_factory=list)


def compile_existing(policy: Obj, cli: bool = False, exceptions: Iterable[Obj] = ()) -> list[Existing]:
    """Each rule of a policy with ``mutate.targets``, or why it is not followed.

    Kyverno reads such a rule when an object is admitted, with that object as ``request.object``. It looks up the
    objects each target names, holds each to the target's preconditions as ``target``, and patches each on its own.
    """
    policy, nowhere = _placed(policy, cli)
    meta = policy.get("metadata") or {}
    space = str(meta.get("namespace") or "") if policy.get("kind") == "Policy" else ""
    out: list[Existing] = []
    exceptions = list(exceptions)
    for rule, source in autogen_rules(policy):
        mutate = rule["mutate"]
        if not mutate.get("targets"):
            continue
        e = Existing(str(meta.get("name") or ""), str(rule.get("name")), source, namespace=space)
        e.kinds = [kc._kind_only(k) for k in kc._kinds(rule)]
        out.append(e)
        try:
            if nowhere:
                raise Refused(nowhere)
            _refusals(policy, {**rule, "mutate": {k: v for k, v in mutate.items() if k != "targets"}})
            if rule.get("context"):
                raise Refused("a context in a rule with targets, which is loaded again for each target")
            names = kc._Names()
            e.matched = kc.match_expression(rule, kc._Where(), space)
            bound = {"target": kj.Val("target", shape="map", objnum=True)}
            world = kj.World(ints="float" if cli else "either", old_missing=cli, bound=bound)
            how = _how({k: v for k, v in mutate.items() if k != "targets"})
            if rule.get("preconditions") is not None:
                e.met = _conditions(rule["preconditions"], world, names, "preconditions")
            mine = kexc.for_rule(exceptions, policy, e.rule)
            e.excepted = _excepted(mine, rule, {}, cli, space) or "false"
            e.exceptions = [kexc.called(x) for x in mine]
            if not isinstance(mutate["targets"], list):
                raise Refused("targets that are no list")
            kinds: list[str] = []
            for spec in mutate["targets"]:
                if not isinstance(spec, dict):
                    raise Refused("a target that is no map")
                if spec.get("context"):
                    raise Refused("a context in a target: a lookup of a ConfigMap, of the API server or of a registry")
                extra = set(spec) - {"apiVersion", "kind", "namespace", "name", "selector", "preconditions", "context"}
                if extra:
                    raise Refused(f"a target with {sorted(extra)[0]}")
                if spec.get("selector") is not None:
                    raise Refused(
                        "a target picked by a selector: Kyverno's command line, which this reading is held to, takes "
                        "the objects of the kind whatever their labels, so what a cluster does was not seen"
                    )
                variables = _Vars(world, names)
                texts = []
                for word in ("apiVersion", "kind", "namespace", "name"):
                    said = spec.get(word, "")
                    if not isinstance(said, str):
                        raise Refused(f"a target whose {word} is no text")
                    texts.append(variables.first(variables.text(said)) if _dynamic(said) else kc.q(said))
                if any(c in str(spec.get("kind")) + str(spec.get("apiVersion")) for c in "*?{"):
                    raise Refused("a target whose kind or apiVersion is a wildcard or a variable")
                kinds.append(str(spec.get("kind")))
                met = str(kcond.TRUE)
                if spec.get("preconditions") is not None:
                    met = _conditions(spec["preconditions"], world, names, "preconditions of a target")
                api, kind, namespace, name = texts
                e.targets.append(_Target(api, kind, namespace, name, spec.get("selector"), met))
            e.patches = _patches(how, mutate, kinds, names, world, cli, "target")
        except kc.Refused as exc:
            e.refused = str(exc)
    return out


def _conditions(raw: Any, world: kj.World, names: kc._Names, what: str) -> str:
    try:
        return kcond.written(raw, world, names)[0]
    except kj.Unwritten as exc:
        raise Refused(f"{what} with {exc}") from exc


def existing(rules: Iterable[Existing], trigger: Obj, others: Iterable[Obj], namespace: Obj | None = None
             ) -> list[dict[str, Any]]:  # fmt: skip
    """What these rules do to the objects that are there when ``trigger`` is admitted: for each object a rule
    changes, the rule, the outcome (``mutated``, ``refused`` where Kyverno has an error or the patch is not followed,
    ``undetermined``) and the object as it is left."""
    from kube_noob import cel, vap

    names = vap._names(vap.Request(trigger, namespace=namespace), vap.resource_of(trigger), None, False)
    rows: list[dict[str, Any]] = []
    pool = [o for o in others if isinstance(o, dict) and isinstance(o.get("metadata"), dict)]

    def told(e: Existing, o: Obj | None, outcome: str, why: str = "", left: Obj | None = None) -> None:
        row: dict[str, Any] = {"policy": e.policy, "rule": e.rule, "outcome": outcome}
        if o is not None:
            row.update(kind=str(o.get("kind")), name=str(vap.meta(o).get("name")),
                       namespace=str(vap.meta(o).get("namespace") or ""))  # fmt: skip
        if why:
            row["why"] = why
        if left is not None:
            row["left"] = left
        rows.append(row)

    for e in rules:
        if e.refused:
            continue
        try:
            said = [e.met, e.excepted, *e.patches, *(x for t in e.targets for x in (t.namespace, t.name, t.met))]
            if "variables" not in names and any("variables.images" in x for x in said):
                names = {**names, "variables": {kimg.NAME: cel.evaluate(kimg.table(), names)}}
            if cel.evaluate(e.matched, names) is not True:
                continue
            ended = cel.evaluate(e.met, names)
            if ended == kcond.ERROR:
                told(e, None, "refused", "Kyverno has an error in the rule's preconditions")
            if ended != kcond.TRUE or cel.evaluate(e.excepted, names) is True:
                continue
            for t in e.targets:
                api, kind, space, name = (str(cel.evaluate(x, names)) for x in (t.api, t.kind, t.namespace, t.name))
                space = e.namespace or space
                for o in pool:
                    meta = vap.meta(o)
                    if o is trigger or str(o.get("apiVersion")) != api or str(o.get("kind")) != kind:
                        continue
                    own_space, own_name = str(meta.get("namespace") or ""), str(meta.get("name") or "")
                    if not _named(space, name, own_space, own_name):
                        continue
                    told(e, o, *_one_target(e, t, o, names))
        except cel.Unsupported as exc:
            told(e, None, "undetermined", str(exc))
        except cel.CelError as exc:
            told(e, None, "refused", str(exc))
    # Each change is worked out on the object as it is in the files. Two of them on one object would be made one
    # after the other by a cluster's controller, in an order nothing fixes.
    changed: dict[tuple[str, str, str], int] = {}
    for row in rows:
        if "kind" in row and row["outcome"] != "unchanged":
            key = (row["kind"], row["namespace"], row["name"])
            changed[key] = changed.get(key, 0) + 1
    for row in rows:
        if "kind" in row and changed.get((row["kind"], row["namespace"], row["name"]), 0) > 1:
            row.update(outcome="undetermined", why="two targets or two rules change this object, in no sure order")
            row.pop("left", None)
    return rows


def _named(space_pattern: str, name_pattern: str, space: str, name: str) -> bool:
    """``match`` of load_targets.go: a namespace and a name against the two patterns of a target."""
    if not space_pattern and not name_pattern:
        return True
    if not space_pattern:
        return kc._wildcard_matches(name_pattern, name)
    return kc._wildcard_matches(space_pattern, space) and (not name_pattern or kc._wildcard_matches(name_pattern, name))


def _one_target(e: Existing, t: _Target, o: Obj, names: Mapping[str, Any]) -> tuple[str, str, Obj | None]:
    from kube_noob import cel, mutating

    current = o
    try:
        ended = cel.evaluate(t.met, {**names, "target": o})
        if ended == kcond.ERROR:
            return "refused", "Kyverno has an error in the target's preconditions", None
        if ended != kcond.TRUE:
            return "unchanged", "", None
        for patch in e.patches:
            current = mutating.apply_patch(current, cel.evaluate(patch, {**names, "target": current}))
    except cel.Unsupported as exc:
        return "undetermined", str(exc), None
    except (cel.CelError, mutating.PatchError) as exc:
        return "refused", str(exc), None
    if mutating._same(current, o):
        return "unchanged", "", None
    return "mutated", "", current


def keepers(objects: Iterable[Obj], version: str) -> list[Obj]:
    """`kyverno_compile.keepers` for mutating policies, whose parameters the API server watches on their own."""
    out = kc.keepers(objects)
    for o in out:
        o["apiVersion"], o["kind"] = f"{GROUP}/{version}", o["kind"].replace("Validating", "Mutating")
        o["spec"].pop("validationActions", None)
        if o["spec"].pop("validations", None) is not None:
            o["spec"]["mutations"] = [{"patchType": "JSONPatch", "jsonPatch": {"expression": f"([]){_TYPED}"}}]
            o["spec"]["reinvocationPolicy"] = "Never"
    return out


def report(
    documents: Iterable[Any], plurals: Mapping[str, str] | None = None, cli: bool = False, version: str = "v1",
    exclude_namespaces: Iterable[str] = (), kyverno_kinds: bool = False,
    config_maps: Mapping[tuple[str, str], Obj] | None = None, exceptions: Iterable[Obj] = (),
) -> dict[str, Any]:  # fmt: skip
    """Every legacy policy among the documents with a mutate rule, compiled: the rules with what became of each, and
    the objects. The same shape as `kyverno_compile.report`, so that one command can give both."""
    rules: list[dict[str, Any]] = []
    objects: list[Obj] = []
    names: set[str] = set()
    skipped = sorted(set(exclude_namespaces))
    every: list[Compiled] = []
    documents, exceptions = list(documents), list(exceptions)
    for d in documents:
        if kc.is_legacy(d):
            every += compile_policy(d, plurals, cli, version, config_maps, exceptions).rules
    for first, second, place in both_write(every):
        for mine, other in ((first, second), (second, first)):
            said = (
                f"{other.policy} / {other.rule} writes {place} too. Neither Kyverno nor the API server promises which "
                "of two policies comes first, so what is left there is whichever came last"
            )
            if said not in mine.notes:
                mine.notes.append(said)
    held = {(c.policy, c.rule): c.notes for c in every}
    for d in documents:
        if not kc.is_legacy(d):
            continue
        made = compile_policy(d, plurals, cli, version, config_maps, exceptions)
        for c in made.rules:
            c.notes = held.get((c.policy, c.rule), c.notes)
            row: dict[str, Any] = {"policy": c.policy, "rule": c.rule, "written": f"mutate.{c.how}", "action": "Mutate"}
            if c.source != c.rule:
                row["for"] = c.source
            if c.expressions:
                row["compiled"] = made.name
                row["objects"] = 0
            else:
                row["notCompiled"] = c.refused
            if c.notes:
                row["notes"] = list(c.notes)
            rules.append(row)
        if not made.objects:
            continue
        if made.name in names:
            raise Refused(f"two policies compile to MutatingAdmissionPolicy {made.name}: two of one name, or one twice")
        names.add(made.name)
        next(r for r in rules if r.get("compiled") == made.name)["objects"] = len(made.objects)
        policy, binding = made.objects
        if skipped:
            selector = binding["spec"].setdefault("matchResources", {}).setdefault("namespaceSelector", {})
            selector.setdefault("matchExpressions", []).append(
                {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": skipped}
            )
        if kyverno_kinds:
            policy["spec"]["matchConstraints"]["excludeResourceRules"] = [
                {"apiGroups": [group], "apiVersions": ["*"], "operations": ["*"], "resources": list(resources)}
                for group, resources in kc.KYVERNO_SKIPPED_KINDS
            ]
        objects += made.objects
    objects += keepers(objects, version)
    done = sum(1 for r in rules if "compiled" in r)
    why: dict[str, int] = {}
    for r in rules:
        if "notCompiled" in r:
            why[r["notCompiled"]] = why.get(r["notCompiled"], 0) + 1
    return {
        "summary": {
            "rules": len(rules), "compiled": done, "notCompiled": len(rules) - done, "objects": len(objects),
            "reasons": dict(sorted(why.items(), key=lambda kv: -kv[1])),
        },
        "rules": rules,
        "objects": objects,
    }  # fmt: skip


def rule_status(made: CompiledPolicy, rule: str, o: Obj, namespace: Obj | None = None, operation: str = "CREATE"
                ) -> tuple[str, str, Obj]:  # fmt: skip
    """Kyverno's word for what a compiled mutate rule makes of an object, why, and the object the whole policy
    leaves: ``pass`` where the rule changed it, ``skip`` where it did not, ``error``, or ``undetermined``."""
    from kube_noob import mutating

    mine = [c for c in made.rules if rule in {c.rule, c.source}]
    refused = next((c.refused for c in mine if c.refused), "")
    if refused or not made.objects:
        return "undetermined", f"not compiled: {refused or 'no rule of the policy is'}", o
    got = mutating.mutate(made.objects[0], made.objects[1:], kc.test_request(o, operation, namespace))
    if got.outcome == "refused":
        why = "; ".join(got.why)
        if "has an error here" in why:
            return "error", "Kyverno has an error here", o
        return "undetermined", why, o
    if got.outcome == "undetermined":
        return "undetermined", "; ".join(got.why), o
    at = 0
    changed = False
    for c in made.rules:
        if c in mine:
            changed = changed or any(got.changed[at : at + len(c.expressions)])
        at += len(c.expressions)
    return ("pass" if changed else "skip"), "", got.object


class InTurn:
    """The mutate policies of a ``kyverno-test.yaml`` as Kyverno's command line asks them: one after the other, each
    about the object the one before it left, and all of them before a validate rule sees the object."""

    def __init__(self, policies: Iterable[Any], values: Obj | None = None, exceptions: Iterable[Obj] = ()) -> None:
        self.values, exceptions = values, list(exceptions)
        listed = (values or {}).get("namespaceSelector") or []
        self.labels = {str(n.get("name")): dict(n.get("labels") or {}) for n in listed}
        self.made: list[tuple[set[str], CompiledPolicy]] = []
        for p in policies:
            if kc.is_legacy(p) and autogen_rules(p):
                meta = p.get("metadata") or {}
                called = {str(meta.get("name"))} | (
                    {f"{meta['namespace']}/{meta.get('name')}"} if meta.get("namespace") else set()
                )
                self.made.append((called, compile_policy(p, cli=True, exceptions=exceptions)))

    def of(self, policy: str) -> CompiledPolicy | None:
        return next((made for called, made in self.made if policy in called), None)

    def has(self, result: Any) -> bool:
        """Whether a result of the test is about a mutate rule."""
        made = self.of(str(result.get("policy"))) if isinstance(result, dict) else None
        return made is not None and any(str(result.get("rule")) in {c.rule, c.source} for c in made.rules)

    def space(self, o: Obj) -> Obj | None:
        name = str(o["metadata"].get("namespace") or "")
        about = {"name": name, "labels": self.labels.get(name, {})}
        return {"apiVersion": "v1", "kind": "Namespace", "metadata": about} if name else None

    def request(self, made: CompiledPolicy, o: Obj, entry: str, rules: Iterable[Compiled]) -> tuple[str, str]:
        """The operation these rules are asked with, or what of the request is set and not followed."""
        asked = {"CREATE"}
        for c in rules:
            name = str(o["metadata"].get("name"))
            operation, says, told, others = kc.test_operation(self.values, made.policy, c.rule, name, entry)
            if says is not None or told or others:
                named = ", ".join([*others, *told]) or "request.operation"
                return "", f"the values file sets {named}, which is not followed here"
            asked = {operation}
        operation = asked.pop()
        return (operation, "") if operation != "DELETE" else ("", "a mutate rule asked about an object that is deleted")

    def left(self, o: Obj, entry: str = "", until: CompiledPolicy | None = None) -> tuple[Obj | None, str]:
        """The object as these policies leave it (those before ``until``), or nothing and why it is not known."""
        from kube_noob import mutating

        kind = str(o.get("kind"))
        for _, made in self.made:
            if made is until:
                break
            mine = [c for c in made.rules if c.how != "targets" and _may_share(c.kinds, [kind])]
            if not mine:
                continue
            missing = next((c for c in mine if c.refused), None)
            if missing is not None:
                rule = f"{made.policy} / {missing.rule}"
                return None, f"{rule} may change it first and is not compiled: {missing.refused}"
            operation, why = self.request(made, o, entry, mine)
            if why:
                return None, f"{made.policy} may change it first: {why}"
            got = mutating.mutate(made.objects[0], made.objects[1:], kc.test_request(o, operation, self.space(o)))
            if got.outcome in {"refused", "undetermined"}:
                return None, f"{made.policy} may change it first: {'; '.join(got.why)}"
            o = got.object
        return o, ""


def run_test(
    spec: Obj, policies: Iterable[Any], resources: Iterable[Any], patched: Any, values: Obj | None = None,
    exceptions: Iterable[Obj] = (), turn: InTurn | None = None,
) -> list[dict[str, Any]]:  # fmt: skip
    """The results of a ``kyverno-test.yaml`` that are about mutate rules, against the compiled policies.

    ``patched`` reads the objects of a file the test names under ``patchedResources``, and ``values`` is the file it
    names under ``variables``: the labels of the namespaces are taken from it. A result is ``ok`` where the
    rule ended as expected and the policy left the object in that file; ``differs``; or ``not determined`` with the
    reason. One that names no object is held to each the rule is for."""
    turn = turn or InTurn(policies, values, exceptions)
    objects = [
        _as_loaded(o) for o in resources
        if isinstance(o, dict) and o.get("kind") and isinstance(o.get("metadata"), dict)
    ]  # fmt: skip
    rows: list[dict[str, Any]] = []
    for r in spec.get("results") or []:
        made_for = turn.of(str(r.get("policy"))) if turn.has(r) else None
        if made_for is None:
            continue
        mine = [c for c in made_for.rules if str(r.get("rule")) in {c.rule, c.source}]
        for name, found in kc.test_objects(r, objects):
            row: dict[str, Any] = {"policy": str(r.get("policy")), "rule": str(r.get("rule")), "kind": r.get("kind"),
                                   "resource": name, "expected": str(r.get("result"))}  # fmt: skip
            rows.append(row)
            if len(found) != 1:
                row.update(outcome="not determined", why=f"{len(found)} objects of that kind and name among the files")
                continue
            o, short, entry = found[0], name.rpartition("/")[2], str(r.get("operation") or "")
            row["kind"] = o.get("kind")
            if not kc.test_names(r) and not any(_may_share(c.kinds, [str(o.get("kind"))]) for c in mine):
                rows.pop()  # nothing was said about an object the rule is not for
                continue
            operation, unsaid = turn.request(made_for, o, entry, mine)
            handed, first = turn.left(o, entry, made_for) if not unsaid else (None, unsaid)
            if handed is None:
                row.update(outcome="not determined", why=first)
                continue
            word, why, left = rule_status(made_for, row["rule"], handed, turn.space(o), operation)
            row["got"] = word
            if word == "undetermined":
                row.update(outcome="not determined", why=why)
                continue
            wanted = None
            if r.get("patchedResources") or r.get("patchedResource"):
                try:
                    given = [g for g in patched(r.get("patchedResources") or r.get("patchedResource"))
                             if isinstance(g, dict)]  # fmt: skip
                except OSError as exc:
                    row.update(outcome="not determined", why=f"the patched object could not be read: {exc}")
                    continue
                same_name = [g for g in given if str((g.get("metadata") or {}).get("name")) == short]
                if len(same_name) != 1:
                    row.update(outcome="not determined", why="the file of the patched object does not hold just it")
                    continue
                wanted = _as_loaded(same_name[0])
            # The object is compared whatever word is expected, as long as the rule said anything of it.
            if word != "error" and wanted is not None and not mutating_same(_tidy(left), _tidy(wanted)):
                row.update(outcome="differs", why="the object the policy leaves is not the one the test expects")
                row["got"] = "another object"
            elif word == row["expected"]:
                row["outcome"] = "ok"
            else:
                row.update(outcome="differs", why=why or f"the rule ends as {word}")
    return rows


def _tidy(value: Any) -> Any:
    """An object as ``kyverno test`` compares it: without what is null or empty, at any depth (``Tidy``)."""
    if isinstance(value, dict):
        return {k: t for k, v in value.items() if (t := _tidy(v)) is not None} or None
    if isinstance(value, list):
        return [t for v in value if (t := _tidy(v)) is not None] or None
    return value


def mutating_same(a: Any, b: Any) -> bool:
    from kube_noob import mutating

    return mutating._same(a, b)


def _as_loaded(o: Obj) -> Obj:
    """An object as Kyverno's command line reads it from a file: in the namespace ``default`` where it names none and
    its kind has one, and with an empty map for a null under labels, annotations or nodeSelector."""
    from kube_noob import vap

    def nulls(v: Any) -> Any:
        if isinstance(v, dict):
            return {k: {} if x is None and k in {"labels", "annotations", "nodeSelector"} else nulls(x)
                    for k, x in v.items()}  # fmt: skip
        return [nulls(x) for x in v] if isinstance(v, list) else v

    made: Obj = nulls(o)
    if vap.resource_of(made)[3] and not made["metadata"].get("namespace"):
        made["metadata"] = {**made["metadata"], "namespace": "default"}
    return made


def dumps(objects: Iterable[Obj]) -> str:
    return json.dumps(list(objects), indent=2, ensure_ascii=False)


__all__ = [
    "VERSIONS",
    "Compiled",
    "CompiledPolicy",
    "Existing",
    "Refused",
    "autogen_rules",
    "compile_existing",
    "compile_policy",
    "existing",
    "json6902",
    "report",
    "rule_status",
    "run_test",
    "strategic",
]
