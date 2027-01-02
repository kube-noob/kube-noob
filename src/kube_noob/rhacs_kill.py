"""RHACS's policies on processes as Tetragon tracing policies, so that the kernel itself tells of them or kills (G731).

RHACS enforces such a policy by deleting the pod, after the program has run. Tetragon can end the program before its
first instruction. What its filters can say is less than a StackRox policy can ask: a name has to be one of a known
few, or known from its end. :func:`compile_process` writes what is the same, and refuses the rest with the reason.

The hook is the call itself (``execve``, ``execveat``), which has the name that was asked for, as the caller wrote it.
That is the name StackRox goes by. The kernel's check of an exec (``security_bprm_check``) has the file that is run
instead: with links followed, so that a kill of ``adduser`` would reach ``addgroup``, and once more for the program
that reads a script, so that a kill of ``bash`` would end every container that starts with a script.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Sequence
from re import _constants as _sre  # type: ignore[attr-defined]
from re import _parser as _parse  # type: ignore[attr-defined]
from typing import Any

from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_files
from kube_noob.rhacs_enforce import CannotCarry, Compiled, _name

Obj = dict[str, Any]
MAX_NAMES = 128
#: The kernel keeps 15 letters of a name, and StackRox goes by those. A name of that length can be the start of another.
_KEPT = 15
_ANY = "\0"
_PLAIN = re.compile(r"[A-Za-z0-9_.+-]+\Z")
_NAMESPACE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")


class _Endless(ValueError):
    """A pattern that stands for more names than can be written down."""


def _slashed(tree: Any) -> bool:
    """Whether every text of a parsed pattern has a slash in it."""
    return any((op is _sre.LITERAL and held == ord("/")) or (op is _sre.SUBPATTERN and _slashed(held[3]))
               or (op is _sre.BRANCH and all(_slashed(b) for b in held[1])) for op, held in tree)  # fmt: skip


def _spell(tree: Any) -> list[str]:
    """Every text of a parsed pattern, with :data:`_ANY` where anything can stand."""
    out = [""]
    for op, held in tree:
        if op is _sre.LITERAL:
            more = [chr(held)]
        elif op is _sre.ANY:
            raise _Endless
        elif op is _sre.IN:
            more = []
            for kind, value in held:
                if kind is _sre.LITERAL:
                    more.append(chr(value))
                elif kind is _sre.RANGE and value[1] - value[0] < 64:
                    more += [chr(c) for c in range(value[0], value[1] + 1)]
                else:
                    raise _Endless
        elif op is _sre.BRANCH:
            more = [x for branch in held[1] for x in _spell(branch)]
        elif op is _sre.SUBPATTERN:
            more = _spell(held[3])
        elif op is _sre.MAX_REPEAT:
            low, high, inner = held
            if list(inner) and len(inner) == 1 and inner[0][0] is _sre.ANY and low == 0 and high is _sre.MAXREPEAT:
                more = [_ANY]
            elif low == 0 and _slashed(inner):
                more = [""]  # No name has a slash, so this can only be there no times
            elif high is _sre.MAXREPEAT or high > 4:
                raise _Endless
            else:
                one, more = _spell(inner), [""] if low == 0 else []
                made = [""]
                for n in range(1, high + 1):
                    made = [a + b for a in made for b in one]
                    more += made if n >= low else []
        else:
            raise _Endless
        out = [a + b for a in out for b in more]
        if len(out) > MAX_NAMES * 4:
            raise _Endless
    return list(dict.fromkeys(out))


def names(value: str) -> tuple[list[str], list[str]]:
    """The names that a value of ``Process Name`` stands for, and the ends of names. :class:`CannotCarry` else."""
    pattern = value.removeprefix("r/")
    branches = _split(pattern)
    whole: list[str] = []
    ends: list[str] = []
    for b in branches:
        try:
            spelled = _spell(_parse.parse(b))
        except (_Endless, re.error, RecursionError, OverflowError) as exc:
            raise CannotCarry(f"Process Name: {b[:60]!r} stands for more names than a filter of the kernel can "
                              "hold") from exc  # fmt: skip
        for text in spelled:
            if "/" in text:
                continue  # A name has no slash, so this can never be one
            said = text.replace(_ANY, "")
            if not said or not _PLAIN.match(said):
                raise CannotCarry(f"Process Name: {b[:60]!r} is not a name or the end of one")
            if text == said:
                if len(said) >= _KEPT:
                    raise CannotCarry(f"Process Name: {said!r} has all the letters that the kernel keeps of a name, so "
                                      "it stands for every longer one as well")  # fmt: skip
                whole += [said, said.lower()]  # StackRox knows no upper case, and programs seldom have it
            elif text == _ANY + said:
                ends += [said, said.lower()]
            else:
                raise CannotCarry(f"Process Name: {b[:60]!r} asks how a name begins or what is in it, and a filter of "
                                  "the kernel knows how a path ends")  # fmt: skip
    return list(dict.fromkeys(whole)), list(dict.fromkeys(ends))


def _split(pattern: str) -> list[str]:
    """The alternatives at the top of a pattern, each by itself, so that one that is not carried can be named."""
    out, depth, start, i, inside = [], 0, 0, 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 1
        elif inside:
            inside = c != "]"
        elif c == "[":
            inside = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and not depth:
            out.append(pattern[start:i])
            start = i + 1
        i += 1
    return [*out, pattern[start:]]


def _spaces(pattern: str | None) -> list[str] | None:
    """The namespaces a pattern of a scope names, or None where it takes any. Not every pattern names a few."""
    if pattern is None:
        return None
    inner = pattern.removeprefix("^(?i:").removesuffix(")$")
    try:
        found = _spell(_parse.parse(inner.lower()))
    except (_Endless, re.error, RecursionError, OverflowError) as exc:
        raise CannotCarry(f"a scope by the pattern {inner[:60]!r}, which stands for no known few namespaces") from exc
    if any(not _NAMESPACE.match(x) for x in found):
        raise CannotCarry(f"a scope by the pattern {inner[:60]!r}, which stands for no known few namespaces")
    return found


_SPACE_KEY = "k8s:io.kubernetes.pod.namespace"


def _pods(p: eng.Policy, now: dt.datetime, notes: list[str], gone: list[str] | None) -> Obj:
    """The pods that the policy is about, as Tetragon selects them: by namespace alone. With ``gone`` a workload that
    the policy spares has its whole namespace spared, which is said there."""
    wanted: list[str] = []
    for s in p.scopes:
        if s.cluster or s.cluster_label or s.namespace_label or s.label:
            raise CannotCarry("a scope by cluster or by labels, which are not the pod's own")
        found = _spaces(s.namespace)
        if found is None:
            wanted = []
            break
        wanted += found
    without: list[str] = []
    for x in p.exclusions:
        if x.broken or (x.expires is not None and x.expires < now):
            continue
        if x.kinds:
            raise CannotCarry("an exclusion by the kind of the workload, which the kernel does not know")
        scope = x.scope
        if gone is not None and scope is not None and scope.namespace is not None:
            if x.deployment is not None:
                gone.append(f"everything in {', '.join(_spaces(scope.namespace) or [])}, where the policy spares one "
                            "workload")  # fmt: skip
        elif x.deployment is not None or scope is None:
            raise CannotCarry(f"the exclusion {x.name or 'without a name'!r} is of a workload by its name, which the "
                              "kernel does not know: a kill would reach what the policy spares")  # fmt: skip
        if scope.cluster or scope.cluster_label or scope.namespace_label or scope.label:
            raise CannotCarry("an exclusion by cluster or by labels, which are not the pod's own")
        found = _spaces(scope.namespace)
        if found is None:
            raise CannotCarry(f"the exclusion {x.name!r} leaves out everything")
        if x.expires is not None:
            notes.append(f"the exclusion {x.name or 'without a name'!r} ends on {x.expires:%Y-%m-%d}: write this again "
                         "then")  # fmt: skip
        without += found
    rows = [{"key": _SPACE_KEY, "operator": op, "values": sorted(set(v))} for op, v in (
        ("In", wanted), ("NotIn", without)) if v]  # fmt: skip
    return {"matchExpressions": rows} if rows else {}


def _hooks(whole: Sequence[str], ends: Sequence[str], kill: bool) -> list[Obj]:
    tails = sorted({*(f"/{n}" for n in whole), *ends})
    acts = [{"action": "Sigkill"}] if kill else [{"action": "Post"}]

    def asks(index: int) -> list[Obj]:
        rows = [{"matchArgs": [{"index": index, "operator": "Postfix", "values": tails}], "matchActions": acts}]
        if whole:  # A program of the folder that the caller is in has no slash before it
            rows.append({"matchArgs": [{"index": index, "operator": "Equal", "values": sorted(whole)}],
                         "matchActions": acts})  # fmt: skip
        return rows

    return [
        {"call": "sys_execve", "syscall": True, "args": [{"index": 0, "type": "string"}], "selectors": asks(0)},
        {"call": "sys_execveat", "syscall": True, "args": [{"index": 1, "type": "string"}],
         "selectors": asks(1)},
    ]  # fmt: skip


def compile_process(p: eng.Policy, *, kill: bool = False, partly: bool = False, now: dt.datetime | None = None
                    ) -> Compiled:  # fmt: skip
    """The tracing policy, or :class:`CannotCarry`. ``partly`` leaves out the names that no filter can say."""
    now = now or dt.datetime.now(dt.UTC)
    if p.source != eng.WORKLOAD or any(eng.PROCESS not in s.kinds or s.files for s in p.sections):
        raise CannotCarry("it is not about a program that a container runs")
    whole: list[str] = []
    ends: list[str] = []
    gone: list[str] = []
    for s in p.sections:
        for q in s.queries:
            if q.name == "Unexpected Process Executed":
                raise CannotCarry("it is about programs that were not run before: `posture harden` writes the list of "
                                  "those that were")  # fmt: skip
            if q.name != "Process Name":
                raise CannotCarry(f"{q.name}: no filter of the kernel holds it to what StackRox asks, and without it "
                                  "the policy would reach more")  # fmt: skip
            if q.negate or (q.every and len(q.values) > 1):
                raise CannotCarry("Process Name: every name but some, or several at once")
            for value in (b for v in q.values for b in _split(v.removeprefix("r/"))):
                try:
                    a, b = names(value)
                except CannotCarry as exc:
                    if not partly:
                        raise
                    gone.append(str(exc))
                    continue
                whole += a
                ends += b
    if not whole and not ends:
        raise CannotCarry("; ".join(gone) or "no name of it can be one")
    if p.skip_init or p.skip_regular:
        raise CannotCarry("it leaves out a kind of container, which the kernel does not know")
    if len(whole) + len(ends) > MAX_NAMES:
        raise CannotCarry(f"more than {MAX_NAMES} names")
    notes = list(p.notes)
    pods = _pods(p, now, notes, gone if partly else None)
    notes += [
        "Central deletes the pod, and this ends the program: a pod whose first program it is does not start. That "
        "needs Tetragon's hooks in the container runtime (tetragon.rthooks): without them the first moments of a pod "
        "can pass" if kill
        else "this tells of the program and lets it run: --action Deny kills it",
        "a program under another name is not found, here and by Central, and neither is one that is run by its open "
        "file (fexecve) or whose name is changed while the kernel reads it: this stops a habit, and not somebody who "
        "knows of it",
        *(["a name that is looked for where it is not ends the one who looks as well: some programs try each folder "
           "of PATH"] if kill else []),
        "a name is found as the policy writes it and in lower case, and Central finds it in any",
        *(f"not in it: {x}" for x in gone),
    ]  # fmt: skip
    name = _name(p)
    body = {
        "apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
        "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "kube-noob"},
                     "annotations": {"kube-noob.com/rhacs-policy": p.name,
                                     **({"kube-noob.com/left-out": "; ".join(gone)[:1000]} if gone else {})}},
        "spec": {"podSelector": pods, "kprobes": _hooks(list(dict.fromkeys(whole)), list(dict.fromkeys(ends)), kill)},
    }  # fmt: skip
    return Compiled(p.name, name, "Sigkill" if kill else "Post", [body], notes)


def is_runtime(p: eng.Policy) -> bool:
    """Whether the policy is about what a sensor of the kernel sees, and no request tells of."""
    return "RUNTIME" in p.stages and p.source != eng.AUDIT and not any(
        s.kinds & {eng.KUBE, eng.FLOW} for s in p.sections)  # fmt: skip


def compile_all(policies: Iterable[eng.Policy], *, action: str = "", partly: bool = False
                ) -> tuple[list[Compiled], list[Obj]]:  # fmt: skip
    """A tracing policy for each policy on processes, and one for all that are about files, which only tells.

    Without ``action`` a program is killed where Central would delete the pod."""
    done: list[Compiled] = []
    left: list[Obj] = []
    files = []
    for p in policies:
        if p.source == eng.NODE or any(s.files for s in p.sections):
            files.append(p)
            continue
        kill = action == "Deny" or (not action and "KILL_POD_ENFORCEMENT" in p.actions)
        try:
            made = compile_process(p, kill=kill, partly=partly)
            if any(made.name == c.name for c in done):
                raise CannotCarry("another policy here has the same name and id, and one would replace the other")
            done.append(made)
        except (CannotCarry, eng.Unsettled) as exc:
            left.append({"policy": p.name, "why": str(exc)})
    if files:
        bodies, gaps = rhacs_files.tracing_policies(files)
        if bodies:
            name = ", ".join(b["metadata"]["name"] for b in bodies)
            done.append(Compiled(", ".join(p.name for p in files)[:400], name, "Post", bodies, [
                "this makes Tetragon tell of the files, and stops nothing: `rhacs runtime --events` asks the policies",
                "its filters let through what begins like the path of a policy, so more is told than is asked for",
                *(f"not in it: {g}" for g in gaps),
            ]))  # fmt: skip
        else:
            left += [{"policy": p.name, "why": "; ".join(gaps) or "it names no path"} for p in files]
    return done, left
