#!/usr/bin/env python3
"""Hold the compiled mutate rules to Kyverno itself: the same policy, the same objects, the same object out (G670).

`kube-noob policy compile` turns the mutate rules of a legacy Kyverno policy into a MutatingAdmissionPolicy. This runs
policies through both: the official Kyverno 1.19 command line (`kyverno apply`, which prints the object each policy
leaves), and the compiled policy applied by kube-noob from files (`kube_noob.mutating`). For each policy and each object
the two objects are compared.

Two sets of policies are run:
- every policy of kyverno/policies (the release-1.19 branch) with a mutate rule, on the objects its own tests bring
  and on made-up objects of the kinds it is for;
- made-up policies (`--fuzz`), each a patchStrategicMerge, a patchesJson6902 or a foreach built from a small
  alphabet so that anchors, merge keys, lists that are replaced and values of the wrong shape all meet.

What counts:
- **differs**: the two objects are not the same, or one side has an error and the other an object. None is allowed.
- **refused more**: the compiled policy fails on purpose where Kyverno gave an object. Counted, and held to a limit.
- rules that are not compiled are counted with their reason, and never as agreement.
The run fails when a pair differs, when nothing was compared, and when too few pairs were really decided.

Usage:
  git clone --depth 1 --branch release-1.19 https://github.com/kyverno/policies <library>
  python scripts/kyverno_mutate_parity.py --kyverno <kyverno 1.19 binary> --library <library> [--fuzz N]
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_mutate as km
from kube_noob import mutating, vap
from kube_noob.errors import ManifestError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
_HEAD = re.compile(r"^policy (\S+) applied to (\S+):[ \t]*$", re.M)
_FAILED = re.compile(r"^error while applying mutate policy \S+ -> resource (\S+)[ \t]*$", re.M)
ERROR = "error"


def load(path: Path) -> list[Obj]:
    """The objects of a file, with the types kubectl and Kyverno give what is written without quotes."""
    try:
        return [d.data for d in load_documents(path.read_text(encoding="utf-8"), as_kubectl=True)
                if isinstance(d.data, dict)]  # fmt: skip
    except (OSError, ManifestError, yaml.YAMLError, UnicodeDecodeError):
        return []


def key_of(o: Obj) -> str:
    meta = o.get("metadata") or {}
    space = meta.get("namespace") or ("default" if vap.resource_of(o)[3] else "")
    return f"{space}/{o.get('kind')}/{meta.get('name')}" if space else f"{o.get('kind')}/{meta.get('name')}"


def excepting(exceptions: list[Obj] | None, directory: str) -> list[str]:
    """What the command line is given for some exceptions, written to a file there."""
    if not exceptions:
        return []
    path = Path(directory) / "exceptions.yaml"
    path.write_text("\n---\n".join(json.dumps(e) for e in exceptions), encoding="utf-8")
    return ["--exception", str(path)]


def oracle(kyverno: str, policy: Obj, objects: list[Obj], exceptions: list[Obj] | None = None) -> dict[str, Any] | str:
    """The object `kyverno apply` leaves of each object, ERROR where the policy ends in one, or why it said nothing."""
    with tempfile.TemporaryDirectory() as d:
        pp, rp = Path(d) / "policy.yaml", Path(d) / "objects.yaml"
        pp.write_text(json.dumps(policy), encoding="utf-8")
        rp.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
        try:
            done = subprocess.run([kyverno, "apply", str(pp), "-r", str(rp), *excepting(exceptions, d)],
                                  capture_output=True, text=True, timeout=300, check=False)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"kyverno did not run: {exc}"
    if "panic:" in done.stderr or "goroutine " in done.stderr:
        if len(objects) > 1:  # one object makes Kyverno fall over: ask about each on its own
            out_each: dict[str, Any] = {}
            for o in objects:
                one = oracle(kyverno, policy, [o], exceptions)
                if isinstance(one, dict):
                    out_each.update(one)
            return out_each
        return "kyverno fell over: " + next((line for line in done.stderr.splitlines() if "panic" in line), "")[:300]
    if "Applying" not in done.stdout:
        return "kyverno did not take the policy: " + (done.stderr.strip().splitlines() or ["no reason given"])[-1][:300]
    parts = _HEAD.split(done.stdout)
    out: dict[str, Any] = {}
    for i in range(1, len(parts) - 2, 3):
        text = parts[i + 2].split("\n---", 1)[0]
        try:
            made = yaml.safe_load(text)
        except yaml.YAMLError:
            continue
        out[parts[i + 1]] = made if isinstance(made, dict) and made else ERROR
    # An error before the patch (in the preconditions) leaves the object printed as it came: the error is said below.
    for key in _FAILED.findall(done.stdout):
        out[key] = ERROR
    return out


def oracle_existing(kyverno: str, policy: Obj, trigger: Obj, others: list[Obj]) -> dict[str, Any] | str:
    """The objects `kyverno apply` says a policy with targets patches when ``trigger`` is admitted, by their keys. It
    prints only those it changed: one it left alone and one it had an error on look the same."""
    with tempfile.TemporaryDirectory() as d:
        pp, rp, tp = Path(d) / "policy.yaml", Path(d) / "trigger.yaml", Path(d) / "targets.yaml"
        pp.write_text(json.dumps(policy), encoding="utf-8")
        rp.write_text(json.dumps(trigger), encoding="utf-8")
        tp.write_text("\n---\n".join(json.dumps(o) for o in others), encoding="utf-8")
        try:
            done = subprocess.run([kyverno, "apply", str(pp), "-r", str(rp), "--target-resource", str(tp)],
                                  capture_output=True, text=True, timeout=300, check=False)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"kyverno did not run: {exc}"
    if "panic:" in done.stderr or "goroutine " in done.stderr:
        return "kyverno fell over"
    if "Applying" not in done.stdout or "Policies Skipped" in done.stdout:
        return "kyverno did not take the policy: " + (done.stdout + done.stderr).strip().splitlines()[-2][:300]
    out: dict[str, Any] = {}
    _, _, after = done.stdout.partition("patched targets:")
    for part in after.split("\nMutation:", 1)[0].split("\n---"):
        try:
            made = yaml.safe_load(part)
        except yaml.YAMLError:
            return "kyverno printed a target that is no YAML"
        if isinstance(made, dict) and made:
            out[key_of(made)] = made
    return out


def compare_existing(kyverno: str, policy: Obj, triggers: list[Obj], others: list[Obj], totals: Counter[str],
                     listed: dict[str, list[Any]], where: str, record: list[Any] | None = None) -> None:  # fmt: skip
    rules = km.compile_existing(policy, cli=CLI)
    for trigger in triggers:
        said = oracle_existing(kyverno, policy, trigger, others)
        if isinstance(said, str):
            totals["kyverno said nothing"] += 1
            listed.setdefault("kyverno said nothing", []).append([where, said])
            continue
        rows = km.existing(rules, loaded(trigger), [loaded(o) for o in others])
        mine = {key_of(r["left"]): r for r in rows if r["outcome"] == "mutated"}
        odd = {f"{r['namespace']}/{r['kind']}/{r['name']}": r for r in rows
               if "kind" in r and r["outcome"] in {"refused", "undetermined"}}  # fmt: skip
        if any("kind" not in r for r in rows):  # the rule itself could not be read for this trigger
            totals["cannot say"] += 1
            continue
        answers = []
        for o in others:
            key = key_of(o)
            theirs = said.get(key)
            answers.append([loaded(o), theirs])
            if key in odd:
                why = str(odd[key].get("why"))
                if "has an error here" in why and theirs is None:
                    totals["same"] += 1
                    totals["same: an error"] += 1
                elif "has an error here" in why:
                    totals["DIFFERS"] += 1
                    listed.setdefault("DIFFERS", []).append({"where": where, "policy": policy, "object": o,
                                             "trigger": trigger, "kyverno": theirs, "compiled": why})  # fmt: skip
                else:
                    totals["refused more"] += 1
                    listed.setdefault("refused more", []).append([where, key, why[:300]])
                continue
            got = mine[key]["left"] if key in mine else None
            if (got is None and theirs is None) or (got is not None and theirs is not None and same(got, theirs)):
                totals["same"] += 1
                totals["same: changed" if got is not None else "same: as it was"] += 1
            else:
                totals["DIFFERS"] += 1
                listed.setdefault("DIFFERS", []).append({"where": where, "policy": policy, "object": o,
                                             "trigger": trigger, "kyverno": theirs, "compiled": got})  # fmt: skip
        if record is not None:
            record.append({"policy": policy, "trigger": loaded(trigger), "answers": answers})


def same(a: Any, b: Any) -> bool:
    """Two JSON values with the same content: a number is the same whether it is written 1 or 1.0."""
    if isinstance(a, bool) or isinstance(b, bool) or a is None or b is None:
        return a is b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b, strict=True))
    return type(a) is type(b) and bool(a == b)


def loaded(o: Any) -> Any:
    """The object as `kyverno apply` reads it from a file: a null under labels, annotations or nodeSelector is an
    empty map to it, before any policy runs."""
    if isinstance(o, dict):
        made = {
            k: {} if v is None and k in {"labels", "annotations", "nodeSelector"} else loaded(v) for k, v in o.items()
        }
        whole_object = "apiVersion" in made and "kind" in made and isinstance(made.get("metadata"), dict)
        if whole_object and vap.resource_of(made)[3] and not made["metadata"].get("namespace"):
            made["metadata"] = {**made["metadata"], "namespace": "default"}  # and it puts it in a namespace
        return made
    return [loaded(v) for v in o] if isinstance(o, list) else o


def ours(compiled: km.CompiledPolicy, o: Obj) -> tuple[str, Any]:
    """What the compiled policy leaves of the object: ("object", it), ("error", why) where it fails as Kyverno does,
    ("refused more", why) where it fails on purpose, or ("cannot say", why)."""
    meta = o.get("metadata") or {}
    space = meta.get("namespace") or ("default" if vap.resource_of(o)[3] else "")
    about = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": space, "labels": {}}}
    req = vap.Request(o, namespace=about if space else None, user={"username": "", "groups": []})
    got = mutating.mutate(compiled.objects[0], compiled.objects[1:], req)
    if got.outcome == "refused":
        why = "; ".join(got.why)
        return ("error" if "has an error here" in why else "refused more"), why
    if got.outcome == "undetermined":
        return "cannot say", "; ".join(got.why)
    return "object", got.object


def whole(policy: Obj) -> tuple[Obj | None, km.CompiledPolicy, list[km.Compiled]]:
    """The policy cut down to the mutate rules that are compiled with every rule Kyverno writes from them, so that
    Kyverno and the compiled policy are asked about the same rules; and the rules that were left out."""
    first = km.compile_policy(policy, cli=CLI)
    bad = {c.source for c in first.rules if c.refused}
    left_out = [c for c in first.rules if c.refused]
    cut = copy.deepcopy(policy)
    kept = []
    for r in (cut.get("spec") or {}).get("rules") or []:
        if not isinstance(r, dict) or not isinstance(r.get("mutate"), dict) or str(r.get("name")) in bad:
            if bad and isinstance(r, dict) and isinstance(r.get("mutate"), dict):
                break  # a rule after one that is left out is left out too
            continue
        kept.append(r)
    if not kept:
        return None, first, left_out
    cut["spec"]["rules"] = kept
    again = km.compile_policy(cut, cli=CLI)
    if any(c.refused for c in again.rules) or not again.objects:
        return None, first, left_out
    return cut, again, left_out


def compare(kyverno: str, policy: Obj, compiled: km.CompiledPolicy, objects: list[Obj], totals: Counter[str],
            listed: dict[str, list[Any]], where: str, record: list[Any] | None = None,
            exceptions: list[Obj] | None = None) -> None:  # fmt: skip
    said = oracle(kyverno, policy, objects, exceptions)
    if isinstance(said, str):
        totals["kyverno said nothing"] += 1
        listed.setdefault("kyverno said nothing", []).append([where, said])
        return
    answers = []
    for o in objects:
        theirs = said.get(key_of(o))
        if theirs is None:
            totals["kyverno did not print the object"] += 1
            listed.setdefault("kyverno did not print the object", []).append([where, key_of(o)])
            continue
        answers.append([loaded(o), theirs])
        word, mine = ours(compiled, loaded(o))
        if word in {"cannot say", "refused more"}:
            totals[word] += 1
            listed.setdefault(word, []).append([where, key_of(o), str(mine)[:300]])
            continue
        if theirs == ERROR or word == "error":
            agree = theirs == ERROR and word == "error"
        else:
            agree = same(theirs, mine)
        if agree:
            totals["same"] += 1
            totals[
                "same: an error"
                if word == "error"
                else "same: changed"
                if not same(mine, loaded(o))
                else "same: as it was"
            ] += 1
        else:
            totals["DIFFERS"] += 1
            listed.setdefault("DIFFERS", []).append(
                {
                    "where": where,
                    "policy": policy,
                    "object": o,
                    "kyverno": theirs,
                    "compiled": mine,
                    "exceptions": exceptions or [],
                }
            )
    if record is not None:
        record.append({"policy": policy, "answers": answers, **({"exceptions": exceptions} if exceptions else {})})


# -- the library -------------------------------------------------------------------------------------------------------


def variants(o: Obj, rng: random.Random) -> list[Obj]:
    """The object of a test, and the same object with parts taken away and changed, each under a name of its own."""
    out = []
    for n in range(4):
        made = copy.deepcopy(o)
        made.setdefault("metadata", {})["name"] = f"{(o.get('metadata') or {}).get('name')}-v{n}"
        stack: list[Any] = [made]
        while stack:
            at = stack.pop()
            if isinstance(at, dict):
                for k in list(at):
                    if k in {"apiVersion", "kind", "name", "namespace"}:
                        continue
                    roll = rng.random()
                    if roll < 0.12:
                        del at[k]
                    elif roll < 0.16 and isinstance(at[k], str):
                        at[k] = rng.choice(["", "x", at[k] + ":latest", "true"])
                    else:
                        stack.append(at[k])
            elif isinstance(at, list):
                if at and rng.random() < 0.2:
                    at.pop(rng.randrange(len(at)))
                if len(at) > 1 and rng.random() < 0.2:
                    rng.shuffle(at)
                stack.extend(at)
        out.append(made)
    return out


def library(kyverno: str, root: Path, totals: Counter[str], listed: dict[str, list[Any]], only: str,
            record: list[Any] | None) -> None:  # fmt: skip
    rng = random.Random(657)  # noqa: S311  # made-up test data, and the seed is what makes a pair again
    for path in sorted(root.rglob("*.yaml")):
        if any(part.startswith(".") for part in path.relative_to(root).parts) or (only and only not in str(path)):
            continue
        for policy in load(path):
            if not kc.is_legacy(policy):
                continue
            mutates = [r for r in (policy.get("spec") or {}).get("rules") or [] if isinstance(r.get("mutate"), dict)]
            if not mutates:
                continue
            totals["library rules"] += len(mutates)
            cut, compiled, left_out = whole(policy)
            totals["library rules compiled"] += (
                sum(1 for r in mutates if not any(c.source == str(r.get("name")) and c.refused for c in compiled.rules))
                if cut is not None or not left_out
                else 0
            )
            for c in left_out:
                if c.source == c.rule:
                    listed.setdefault("not compiled", []).append([str(path.relative_to(root)), c.rule, c.refused])
                    totals["not compiled: " + c.refused[:90]] += 1
            if cut is None:
                continue
            objects: list[Obj] = []
            tests = path.parent / ".kyverno-test"
            for f in sorted(tests.glob("*.yaml")) if tests.is_dir() else []:
                if f.name == "kyverno-test.yaml":
                    continue
                for o in load(f):
                    named = o.get("kind") and isinstance(o.get("metadata"), dict) and o["metadata"].get("name")
                    if named and not kc.is_legacy(o) and "List" not in str(o.get("kind")):
                        objects.append(o)
            unique = list({key_of(o): o for o in reversed(objects)}.values())[::-1]
            unique += [v for o in list(unique) for v in variants(o, rng)]
            if not unique:
                totals["library policies without objects"] += 1
                continue
            totals["library policies compared"] += 1
            compare(kyverno, cut, compiled, unique, totals, listed, str(path.relative_to(root)), record)


# -- made-up policies --------------------------------------------------------------------------------------------------

_NAMES = ("a", "b", "c")
_TEXTS = ("x", "y", "nginx", "nginx:latest", "busybox:1", "Always", "true", "1", "", "a b")
# What whoever sends the object may write into it: Kyverno reads a value that is one {{ }} a second time, and takes
# the backslash off an escaped one.
_BRACES = ("{{ request.object.metadata.name }}", "{{ request.object.nothing }}", "\\{{ a }}", "a{{b", "{")
#: Whether the policies are compiled for what `kyverno apply` says (numbers as floats) or as they are shipped.
CLI = True
_PATTERNS = ("*", "?*", "*:latest", "x", "!x", "nginx*", "x | y", ">0", "1", "true", "a?")


#: A registry taken off the front of an image and another put there, as the library's rule does it.
_REGISTRY = "{{ regex_replace_all('^(localhost/|(?:[a-z0-9]+\\\\.)+[a-z0-9]+/)?(.*)$', '%s', 'my.registry/$2' )}}"
#: An image put together again from its parts.
_OF_IMAGES = 'r.io/{{ images.WHERE."{{element.name}}".path }}:{{ images.WHERE."{{element.name}}".tag }}'
#: A variable inside another.
_WITHIN = ["{{ to_upper('{{ request.object.%s }}') }}", "{{ replace_all('{{request.object.%s}}', 'a', 'b') }}",
           "{{ regex_replace_all('^([a-m]+)?(.*)$', '{{ request.object.%s }}', '${2}-$1$$') }}"]  # fmt: skip


class Maker:
    """Made-up objects shaped like a pod, and made-up overlays for them."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a pair again
        #: The names the context of the rule at hand gives.
        self.known: list[str] = []

    def scalar(self) -> Any:
        if self.rng.random() < 0.04:
            return self.rng.choice(_BRACES)
        return self.rng.choice([*_TEXTS, 1, 0, 80, True, False, 1.5])

    def odd(self, value: Any, chance: float = 0.06) -> Any:
        """Now and then a value of the wrong shape, as a broken object has it."""
        if self.rng.random() < chance:
            return self.rng.choice(["x", 1, None, [], {}, ["x"], {"a": "x"}])
        return value

    def strings(self) -> Obj:
        return {k: self.rng.choice(_TEXTS) for k in self.rng.sample(_NAMES, self.rng.randint(0, 3))}

    def container(self, name: str) -> Obj:
        rng = self.rng
        images = ["nginx", "nginx:latest", "busybox:1", "x", "ghcr.io/a/b:2", "localhost/z"]
        c: Obj = {"name": name, "image": rng.choice(images)}
        if rng.random() < 0.4:
            c["imagePullPolicy"] = rng.choice(["Always", "IfNotPresent"])
        if rng.random() < 0.5:
            c["env"] = self.odd(
                [{"name": n, "value": rng.choice(_TEXTS)} for n in rng.sample(_NAMES, rng.randint(0, 3))]
            )
        if rng.random() < 0.4:
            c["securityContext"] = self.odd(
                {k: rng.choice([True, False]) for k in rng.sample(_NAMES, rng.randint(0, 2))}
            )
        if rng.random() < 0.3:
            c["args"] = self.odd(rng.sample(_TEXTS, rng.randint(0, 3)))
        if rng.random() < 0.3:
            ports: Any = [{"containerPort": p} for p in rng.sample([80, 81, 82], rng.randint(1, 2))]
            c["ports"] = self.odd(ports)
        if rng.random() < 0.3:
            c["resources"] = {"limits": self.strings()}
        return c

    def pod_spec(self) -> Obj:
        rng = self.rng
        spec: Obj = {}
        if rng.random() < 0.93:
            spec["containers"] = self.odd(
                [self.odd(self.container(n), 0.02) for n in rng.sample(_NAMES, rng.randint(0, 3))]
            )
        if rng.random() < 0.4:
            spec["initContainers"] = self.odd([self.container(n) for n in rng.sample(_NAMES, rng.randint(0, 2))])
        if rng.random() < 0.5:
            kinds = [{"emptyDir": {}}, {"hostPath": {"path": "/x"}}, {"configMap": {"name": "x"}}, {}]
            spec["volumes"] = self.odd(
                [{"name": n, **rng.choice(kinds)} for n in rng.sample(_NAMES, rng.randint(0, 3))]
            )
        if rng.random() < 0.3:
            spec["tolerations"] = self.odd(
                [{"key": n, "operator": "Exists"} for n in rng.sample(_NAMES, rng.randint(0, 2))]
            )
        if rng.random() < 0.4:
            spec["nodeSelector"] = self.odd(self.strings())
        if rng.random() < 0.3:
            spec["securityContext"] = self.odd({k: rng.choice([True, False, 1]) for k in rng.sample(_NAMES, 2)})
        for k in rng.sample(_NAMES, rng.randint(0, 2)):
            spec[k] = self.odd(self.scalar(), 0.3)
        return spec

    def meta(self, name: str) -> Obj:
        rng = self.rng
        meta: Obj = {"name": name, "namespace": "default"}
        if rng.random() < 0.6:
            meta["labels"] = self.odd(self.strings())
        if rng.random() < 0.5:
            meta["annotations"] = self.odd(self.strings())
        if rng.random() < 0.3:
            meta["finalizers"] = self.odd(rng.sample(["x", "y", "z"], rng.randint(0, 3)))
        return meta

    def thing(self, name: str, kind: str) -> Obj:
        if kind == "Free":
            return {"apiVersion": "example.com/v1", "kind": "Free", "metadata": {"name": name, "namespace": "default"},
                    "spec": {k: self.free() for k in self.rng.sample(_NAMES, self.rng.randint(0, 3))}}  # fmt: skip
        if kind == "Pod":
            return {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": self.meta(name),
                "spec": self.odd(self.pod_spec(), 0.03),
            }
        if kind == "Deployment":
            template = {"metadata": {"labels": self.strings()}, "spec": self.pod_spec()}
            return {"apiVersion": self.rng.choice(["apps/v1"] * 5 + ["apps/v1beta9"]), "kind": "Deployment",
                    "metadata": self.meta(name),
                    "spec": {"replicas": 1, "template": self.odd(template, 0.03)}}  # fmt: skip
        spec = self.pod_spec()
        if self.rng.random() < 0.15:
            spec.update(apiVersion="v1", kind="Pod")  # an object inside an object, which kustomize knows again
        return {"apiVersion": "example.com/v1", "kind": "Thing", "metadata": self.meta(name), "spec": spec}

    # -- overlays

    def condition(self) -> Any:
        roll = self.rng.random()
        if roll < 0.75:
            return self.rng.choice(_PATTERNS)
        if roll < 0.85:
            return self.rng.choice([1, 80, True])
        return self.rng.choice([{}, {"(a)": "?*"}, {"<(b)": "x"}])

    def leaf_map(self, plus: float) -> Obj:
        out: Obj = {}
        for k in self.rng.sample(_NAMES, self.rng.randint(1, 2)):
            out[f"+({k})" if self.rng.random() < plus else k] = self.scalar()
        return out

    def element(self, anchors: float) -> Obj:
        rng = self.rng
        e: Obj = {}
        marked = rng.random() < anchors
        if marked:
            roll = rng.random()
            if roll < 0.45:
                e["(name)"] = rng.choice(["*", "a", "?", "a*", "b | c"])
            elif roll < 0.7:
                e["(image)"] = rng.choice(["*:latest", "nginx*", "*", "!x"])
            elif roll < 0.85:
                e[rng.choice(["<(emptyDir)", "<(hostPath)"])] = {}
            elif roll < 0.92:
                e["<(name)"] = rng.choice(["a", "*"])
        if "(name)" not in e and "<(name)" not in e and rng.random() < 0.8:
            e["name"] = rng.choice(_NAMES)
        plus = 0.4 if marked or rng.random() < 0.1 else 0.0
        for k in rng.sample(
            ["image", "imagePullPolicy", "securityContext", "env", "args", "resources", "emptyDir", "ports"],
            rng.randint(0, 3),
        ):
            if k == "securityContext":
                key = "+(securityContext)" if rng.random() < plus / 2 else k
                e[key] = self.leaf_map(plus)
            elif k == "resources":
                e[k] = {"limits": self.leaf_map(plus)}
            elif k == "env":
                e[k] = [{"name": n, "value": rng.choice(_TEXTS)} for n in rng.sample(_NAMES, rng.randint(0, 2))]
            elif k == "args":
                e[k] = rng.sample(_TEXTS, rng.randint(0, 2))
            elif k == "emptyDir":
                e[k] = rng.choice([{}, {"medium": "Memory"}])
            elif k == "ports":  # merged by two keys, and an empty one is put where there is none
                e[k] = rng.choice([[], [], [{"containerPort": 80, "protocol": "TCP"}]])
            else:
                e[f"+({k})" if rng.random() < plus else k] = rng.choice(_TEXTS[:6])
        return e

    def spec_overlay(self) -> Obj:
        rng = self.rng
        out: Obj = {}
        for k in rng.sample(["containers", "initContainers", "volumes", "tolerations", "nodeSelector",
                             "securityContext", "a", "b"], rng.randint(1, 3)):  # fmt: skip
            if k in {"containers", "initContainers", "volumes"}:
                marked_at = rng.randrange(3) if rng.random() < 0.5 else -1
                out[k] = [self.element(1.0 if i == marked_at else 0.0) for i in range(rng.randint(0, 3))]
                if rng.random() < 0.9:  # mostly a list as a policy has it: every element named, none twice
                    for e, n in zip(out[k], rng.sample(_NAMES, 3), strict=False):
                        if not any(key.startswith(("(", "<")) for key in e):
                            e["name"] = n
                if rng.random() < 0.08:
                    out[k] = rng.choice([[], ["x"], "x", {"a": "x"}])
            elif k == "tolerations":
                out[k] = [{"key": n, "operator": "Exists"} for n in rng.sample(_NAMES, rng.randint(0, 2))]
            elif k in {"nodeSelector", "securityContext"}:
                out[rng.choice([k, k, f"+({k})"])] = rng.choice([self.leaf_map(0.4), {}])
            else:
                key = rng.choice([k, k, f"+({k})", f"({k})", f"<({k})"])
                out[key] = self.condition() if key[0] in "(<" else rng.choice([self.scalar(), self.leaf_map(0.3)])
        return out

    def overlay(self, kind: str) -> Obj:
        rng = self.rng
        out: Obj = {}
        if rng.random() < 0.6:
            meta: Obj = {}
            for k in rng.sample(["labels", "annotations", "finalizers"], rng.randint(1, 2)):
                if k == "finalizers":
                    meta[k] = rng.sample(["x", "y", "w"], rng.randint(0, 2))
                else:
                    held: Obj = {}
                    for n in rng.sample(_NAMES, rng.randint(0, 2)):
                        key = rng.choice([n, n, f"+({n})", f"({n})", f"<({n})"])
                        held[key] = self.condition() if key[0] in "(<" else rng.choice(_TEXTS)
                    meta[rng.choice([k, k, k, f"+({k})"])] = held
            out["metadata"] = meta
        if rng.random() < 0.8 or not out:
            spec = self.spec_overlay()
            out["spec"] = {"template": {"spec": spec}} if kind == "Deployment" else spec
        return out

    def free(self, depth: int = 0) -> Any:
        """Any JSON at all, for a kind nothing has a schema for."""
        rng = self.rng
        roll = rng.random()
        if depth > 2 or roll < 0.3:
            return rng.choice(["x", "y", 1, 0, True, None, "", 1.5])
        if roll < 0.7:
            return {k: self.free(depth + 1) for k in rng.sample(["a", "b", "c", "0", "1"], rng.randint(0, 3))}
        return [self.free(depth + 1) for _ in range(rng.randint(0, 3))]

    def operations(self) -> str:
        rng = self.rng
        ops = []
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            path = "/spec/" + "/".join(
                rng.choice(["a", "b", "c", "0", "1", "2", "-", "a~1b"]) for _ in range(rng.randint(1, 4))
            )
            if rng.random() < 0.15:
                path = rng.choice(["/metadata/annotations/x.io~1a", "/spec/n/x.io~1a", "/metadata/labels/a~0b"])
            kind = rng.choice(["add", "add", "add", "remove", "replace"])
            op: Obj = {"op": kind, "path": path}
            if kind != "remove":
                op["value"] = rng.choice(["v", 2, True, {"k": "v"}, ["v"], {}, [], None, {"a": {"b": [1]}},
                                          "{{ request.object.metadata.name }}", "p-{{ request.object.spec.a }}",
                                          {"k": "{{ request.object.spec.b }}", "l": ["{{request.object.kind}}"]},
                                          ])  # fmt: skip
            ops.append(op)
        return json.dumps(ops)

    def variable(self) -> str:
        """A text with a variable in it: a name every object has, or a field that may be anything or not there."""
        rng = self.rng
        path = rng.choice(["metadata.name", "metadata.name", "spec.a", "spec.b", "spec.c", "kind"])
        if self.known and rng.random() < 0.5:
            return rng.choice(["{{ %s }}", "c-{{ %s }}", "{{ %s || 'x' }}"]) % rng.choice(self.known)
        if rng.random() < 0.2:
            return rng.choice(_WITHIN) % path
        return rng.choice(["{{ request.object.%s }}", "{{request.object.%s}}", "v-{{ request.object.%s }}",
                           "{{ request.object.%s }}/{{ request.operation }}"]) % path  # fmt: skip

    def with_variables(self, node: Any) -> Any:
        """The overlay with some of its plain texts made of variables."""
        if isinstance(node, dict):
            return {k: self.with_variables(v) for k, v in node.items()}
        if isinstance(node, list):
            return [self.with_variables(v) for v in node]
        return self.variable() if isinstance(node, str) and self.rng.random() < 0.3 else node

    def context(self, base: str) -> list[Obj]:
        """Entries that read the object: a field that may not be there, a list worked out of the volumes, another."""
        rng = self.rng
        out: list[Obj] = []
        for name in rng.sample(["vols", "one", "lit"], rng.randint(1, 3)):
            paths = ["request.object.spec.a", "request.object.metadata.labels.a", f"{base}.nodeSelector.b",
                     "request.object.metadata.name"]  # fmt: skip
            entry: Obj = {"jmesPath": rng.choice(paths)}
            if name == "vols":
                entry = {"jmesPath": f"{base}.volumes[?{rng.choice(['hostPath', 'emptyDir', 'configMap'])}].name"}
            elif name == "lit":
                entry = {"value": rng.choice(["x", "a", {"k": "a"}])}
                if isinstance(entry["value"], dict):
                    entry["jmesPath"] = "k"
            if name != "lit" and rng.random() < 0.4:
                entry["default"] = rng.choice(["", "a", []] if name == "vols" else ["", "a"])
            out.append({"name": name, "variable": entry})
        self.known = [e["name"] for e in out]
        return out

    def asked(self, base: str) -> Obj:
        """Preconditions of a rule: what the request is, what the object holds, or an entry of the context."""
        rng = self.rng
        some = [
            {"key": "{{ request.operation }}", "operator": "AnyIn", "value": ["CREATE", "UPDATE"]},
            {"key": f"{{{{ {base}.volumes[] || `[]` | length(@) }}}}", "operator": "GreaterThan", "value": 0},
            {"key": "{{ request.object.metadata.labels.a || '' }}", "operator": "NotEquals", "value": "x"},
        ]
        if "vols" in self.known:
            some.append({"key": "{{ length(vols) }}", "operator": "GreaterThan", "value": 0})
        return {rng.choice(["all", "all", "any"]): rng.sample(some, rng.randint(1, 2))}

    def exceptions(self, policy: Obj, kind: str) -> list[Obj]:
        """A PolicyException for one or two rules of a policy: by what the object is called or carries, and at times
        under conditions, which may read an entry of the rule's own context."""
        rng = self.rng
        base = "request.object.spec.template.spec" if kind == "Deployment" else "request.object.spec"
        out: list[Obj] = []
        for n in range(rng.choice([1, 1, 2])):
            blocks = []
            for _ in range(rng.choice([1, 1, 2])):
                about: Obj = {"kinds": [rng.choice([kind, kind, "*", "Secret"])]}
                if rng.random() < 0.5:
                    about["names"] = rng.sample(["o1*", "o2", "o?", "*3*"], rng.choice([1, 2]))
                if rng.random() < 0.3:
                    about["selector"] = {"matchLabels": {"a": rng.choice(["x", "a", "1"])}}
                if rng.random() < 0.2:
                    about["annotations"] = {"a": rng.choice(["?*", "x"])}
                if rng.random() < 0.15:
                    about["operations"] = rng.choice([["UPDATE"], ["CREATE"], ["DELETE", "CONNECT"]])
                if rng.random() < 0.1:
                    about["namespaceSelector"] = {"matchLabels": {"a": "x"}}
                blocks.append({"resources": about})
            rule = rng.choice(policy["spec"]["rules"])
            self.known = [e["name"] for e in rule.get("context") or []]
            spec: Obj = {
                "exceptions": [{"policyName": policy["metadata"]["name"],
                                "ruleNames": [rng.choice([rule["name"], rule["name"], "r*"])]}],
                "match": {rng.choice(["any", "any", "all"]): blocks},
            }  # fmt: skip
            if rng.random() < 0.5:
                spec["conditions"] = self.asked(base)
                if rng.random() < 0.3:
                    group = rng.choice(["containers", "initContainers"])
                    word = rng.choice(["Equals", "NotEquals"])
                    asks = {"key": f"{{{{ images.{group}.a.tag || '' }}}}", "operator": word, "value": "latest"}
                    spec["conditions"] = {"all": [asks]}
            out.append({"apiVersion": "kyverno.io/v2", "kind": "PolicyException",
                        "metadata": {"name": f"e{n}", "namespace": "default"}, "spec": spec})  # fmt: skip
        return out

    def loops(self, kind: str) -> list[Obj]:
        """Two entries of a foreach, where the second may read what the first changes."""
        if self.rng.random() < 0.4:
            return [self.loop(kind), self.loop(kind)]
        base = "request.object.spec.template.spec" if kind == "Deployment" else "request.object.spec"
        at = "/spec/template/spec" if kind == "Deployment" else "/spec"
        if self.rng.random() < 0.3:  # an element more in a list, and a merge that walks the whole object after it
            value = {"name": self.rng.choice(["a", "HTTP"]), "value": "new"}
            put = [{"op": "add", "path": f"{at}/containers/{{{{elementIndex}}}}/env/-", "value": value}]
            return [{"list": f"{base}.containers", "patchesJson6902": json.dumps(put)},
                    {"list": f"{base}.volumes[]", "patchStrategicMerge": {
                        "metadata": {"annotations": {"{{ element.name }}": "seen"}}}}]  # fmt: skip
        asks = {"all": [{"key": "{{ element.name }}", "operator": "AnyIn",
                         "value": "{{ vols }}" if "vols" in self.known else ["a", "b"]}]}  # fmt: skip
        first: Obj = {"list": f"{base}.volumes[]", "order": "Descending", "preconditions": asks, "patchesJson6902":
                      json.dumps([{"op": "remove", "path": f"{at}/volumes/{{{{elementIndex}}}}"}])}  # fmt: skip
        within = f"{at}/containers/{{{{elementIndex0}}}}/env/{{{{elementIndex1}}}}"
        inner = {"list": "element.env || `[]`", "order": "Descending", "preconditions": asks,
                 "patchesJson6902": json.dumps([{"op": "remove", "path": within}])}  # fmt: skip
        return [first, {"list": f"{base}.containers[]", "foreach": [inner]}]

    def loop(self, kind: str) -> Obj:
        """A foreach over a list of the object, with a patch for each element."""
        rng = self.rng
        where = rng.choice(["containers", "containers", "initContainers", "volumes"])
        base = "request.object.spec.template.spec" if kind == "Deployment" else "request.object.spec"
        loop: Obj = {"list": rng.choice([f"{base}.{where}", f"{base}.{where}", f"{base}.{where} || `[]`",
                                         f"{base}.{where}[]"])}  # fmt: skip
        if rng.random() < 0.4:
            loop["order"] = rng.choice(["Ascending", "Descending"])
        if rng.random() < 0.4:
            key = rng.choice(["{{ element.name }}", "{{ element.image }}", "{{ elementIndex }}"])
            value: Any = 1 if "Index" in key else rng.choice(["a", "b", "nginx", "nginx:latest"])
            op = rng.choice(["Equals", "NotEquals"])
            loop["preconditions"] = {rng.choice(["all", "any"]): [{"key": key, "operator": op, "value": value}]}
        at = "/spec/template/spec" if kind == "Deployment" else "/spec"
        roll = rng.random()
        mine = "{{ element.image }}"
        if rng.random() < 0.2:
            loop["context"] = [{"name": "each", "variable": {"jmesPath": "element.image", **rng.choice(
                [{}, {"default": "d"}])}}]  # fmt: skip
            mine = "{{ each }}"
        if roll < 0.08:
            key = rng.choice(["{{ element.name }}", "x.io/{{element.name}}", "{{ element.image }}"])
            loop["patchStrategicMerge"] = {"metadata": {"annotations": {key: "set"}}}
        elif roll < 0.45:
            content: Obj = {rng.choice(["(name)", "name"]): "{{ element.name }}"}
            if rng.random() < 0.3:
                content["(image)"] = rng.choice(["nginx*", "*:latest", "?*"])
            for k in rng.sample(["image", "imagePullPolicy", "securityContext", "env", "resources"], rng.randint(1, 3)):
                if k == "securityContext":
                    content[k] = self.leaf_map(0.5)
                elif k == "resources":
                    content[k] = {"limits": self.leaf_map(0.5)}
                elif k == "env":
                    content[k] = [
                        {"name": n, "value": "{{ element.name }}"} for n in rng.sample(_NAMES, rng.randint(1, 2))
                    ]
                else:
                    shown = ["reg/" + mine, "{{ element.name }}", "Always", "x", _REGISTRY % mine]
                    if where != "volumes":
                        shown.append(_OF_IMAGES.replace("WHERE", where))
                    content[k] = rng.choice(shown)
            # Mostly the list the foreach goes over; at times another, which can be missing.
            into = where if rng.random() < 0.7 else rng.choice(["containers", "initContainers", "volumes"])
            spec: Obj = {into: [content]}
            if rng.random() < 0.2:
                beside = rng.choice([w for w in ("volumes", "containers", "tolerations") if w != into])
                spec[beside] = [{"key" if beside == "tolerations" else "name": "a", "a": "beside"}]
            loop["patchStrategicMerge"] = {"spec": {"template": {"spec": spec}} if kind == "Deployment" else spec}
        elif roll < 0.9:
            tail, op, value = rng.choice([
                ("/tag", "add", "{{ element.image }}:v"), ("/env/-", "add", {"name": "I", "value": "{{element.name}}"}),
                ("", "remove", None), ("/image", "replace", "r/" + mine), ("/image", "remove", None),
                ("/image", "replace", _REGISTRY % mine),
                ("/securityContext/a", "add", "{{ elementIndex }}"), ("", "add", {"name": "n-{{ element.name }}"}),
                ("/args/0", "add", "{{ element.name }}"),
            ])  # fmt: skip
            one: Obj = {"op": op, "path": f"{at}/{where}/{{{{elementIndex}}}}{tail}"}
            if op != "remove":
                one["value"] = value
            loop["patchesJson6902"] = json.dumps([one])
        else:
            path = f"{at}/{where}/{{{{elementIndex0}}}}/env/{{{{elementIndex1}}}}"
            inner = {"list": "element.env", "order": "Descending",
                     "patchesJson6902": json.dumps([{"op": "remove", "path": path}])}  # fmt: skip
            if rng.random() < 0.5:
                inner["preconditions"] = {"all": [{"key": "{{ element.name }}", "operator": "Equals", "value": "a"}]}
            loop["foreach"] = [inner]
        return loop

    def existing_policy(self, name: str, kind: str) -> Obj:
        """A rule that changes the objects of ``kind`` that are there when a Free is admitted."""
        rng = self.rng
        api = {"Pod": "v1", "Thing": "example.com/v1"}[kind]
        target: Obj = {"apiVersion": api, "kind": kind}
        if rng.random() < 0.7:
            target["namespace"] = rng.choice(["default", "{{ request.object.metadata.namespace }}", "def*", "other"])
        if rng.random() < 0.7:
            target["name"] = rng.choice(["o1*", "*", "o?", "{{ request.object.spec.pick }}", "o2"])
        if rng.random() < 0.05:
            target["selector"] = {"matchLabels": {"a": rng.choice(_TEXTS[:3])}}
        if rng.random() < 0.4:
            key = rng.choice(["{{ target.metadata.name }}", "{{ target.spec.a || '' }}", "{{ target.spec.b }}"])
            op = rng.choice(["Equals", "NotEquals"])
            target["preconditions"] = {"all": [{"key": key, "operator": op, "value": rng.choice(["o3", "x", ""])}]}
        roll = rng.random()
        mutate: Obj
        if roll < 0.5:
            overlay = self.with_variables(self.overlay(kind))
            if rng.random() < 0.5:
                overlay.setdefault("metadata", {}).setdefault("annotations", {})["from"] = rng.choice(
                    ["{{ request.object.metadata.name }}", "{{ target.metadata.name }}-{{ request.object.spec.pick }}"]
                )
            mutate = {"patchStrategicMerge": overlay}
        elif roll < 0.75:
            loop = self.loop(kind)
            mutate = {"foreach": [json.loads(json.dumps(loop).replace("request.object.spec", "target.spec"))]}
        else:
            value = rng.choice(["{{ request.object.metadata.name }}", "{{ target.metadata.name }}", "v", 2])
            path = rng.choice(["/spec/from", "/metadata/labels/from", "/spec/a/b", "/spec/containers/0/from"])
            mutate = {"patchesJson6902": json.dumps([{"op": rng.choice(["add", "add", "replace"]), "path": path,
                                                      "value": value}])}  # fmt: skip
        mutate["targets"] = [target]
        rule = {"name": "r0", "match": {"any": [{"resources": {"kinds": ["Free"]}}]}, "mutate": mutate}
        return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name},
                "spec": {"rules": [rule]}}  # fmt: skip

    def policy(self, name: str, kind: str, rules: int) -> Obj:
        made = []
        for i in range(rules):
            rule: Obj = {"name": f"r{i}", "match": {"any": [{"resources": {"kinds": [kind]}}]},
                         "mutate": {"patchStrategicMerge": self.overlay(kind)}}  # fmt: skip
            roll = self.rng.random()
            base = "request.object.spec.template.spec" if kind == "Deployment" else "request.object.spec"
            self.known = []
            if self.rng.random() < 0.25:
                rule["context"] = self.context(base)
            if self.rng.random() < 0.25:
                rule["preconditions"] = self.asked(base)
            if kind == "Free":
                rule["mutate"] = {"patchesJson6902": self.operations()}
            elif roll < 0.25:
                rule["mutate"] = {"foreach": [self.loop(kind)] if roll < 0.17 else self.loops(kind)}
            elif roll < 0.45:
                rule["mutate"] = {"patchStrategicMerge": self.with_variables(rule["mutate"]["patchStrategicMerge"])}
            made.append(rule)
        return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy",
                "metadata": {"name": name, "annotations": {"pod-policies.kyverno.io/autogen-controllers": "none"}},
                "spec": {"rules": made}}  # fmt: skip


def fuzz(kyverno: str, rounds: int, seed: int, totals: Counter[str], listed: dict[str, list[Any]],
         record: list[Any] | None, policies: int = 30, objects: int = 24,
         kinds: tuple[str, ...] = ("Pod", "Pod", "Deployment", "Thing", "Free"),
         excepted: bool = False) -> None:  # fmt: skip
    for n in range(rounds):
        maker = Maker(seed + n)
        for p in range(policies):
            kind = maker.rng.choice(kinds)
            policy = maker.policy(f"made-{seed + n}-{p}", kind, maker.rng.choice([1, 1, 1, 2]))
            totals["made-up rules"] += len(policy["spec"]["rules"])
            exceptions = maker.exceptions(policy, kind) if excepted else []
            totals["made-up exceptions"] += len(exceptions)
            compiled = km.compile_policy(policy, cli=CLI, exceptions=exceptions)
            refused = [c for c in compiled.rules if c.refused]
            if refused:
                for c in refused:
                    totals["made-up rules not compiled"] += 1
                    totals["not compiled: " + c.refused[:90]] += 1
                continue
            things = [maker.thing(f"o{i}", kind) for i in range(objects)]
            keep = record if record is not None and p % 6 == 0 else None
            compare(
                kyverno, policy, compiled, things, totals, listed, f"seed {seed + n}, policy {p}", keep, exceptions
            )  # fmt: skip


def fuzz_existing(kyverno: str, rounds: int, seed: int, totals: Counter[str], listed: dict[str, list[Any]],
                  record: list[Any] | None, policies: int = 20, objects: int = 10) -> None:  # fmt: skip
    """Made-up rules with targets: what each changes of made-up objects when one of two made-up objects is admitted."""
    for n in range(rounds):
        maker = Maker(seed + n)
        for p in range(policies):
            kind = maker.rng.choice(["Pod", "Thing"])
            policy = maker.existing_policy(f"made-{seed + n}-{p}", kind)
            totals["made-up rules with targets"] += 1
            refused = [e.refused for e in km.compile_existing(policy, cli=CLI) if e.refused]
            if refused:
                totals["made-up rules with targets not followed"] += 1
                totals["not followed: " + refused[0][:90]] += 1
                continue
            things = [maker.thing(f"o{i}", kind) for i in range(objects)]
            triggers = [
                {"apiVersion": "example.com/v1", "kind": "Free", "metadata": {"name": f"t{i}", "namespace": "default"},
                 "spec": {"pick": maker.rng.choice(["o1", "o*", "o3"]), "a": maker.scalar()}}
                for i in range(2)
            ]  # fmt: skip
            keep = record if record is not None and p % 5 == 0 else None
            compare_existing(kyverno, policy, triggers, things, totals, listed, f"seed {seed + n}, targets {p}", keep)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--kyverno", required=True, help="the kyverno command line, version 1.19")
    ap.add_argument("--library", type=Path, help="a clone of kyverno/policies, branch release-1.19")
    ap.add_argument("--only", default="", help="only library policies whose path has this text")
    ap.add_argument("--fuzz", type=int, default=0, help="rounds of 30 made-up policies on 24 made-up objects each")
    ap.add_argument("--seed", type=int, default=1, help="the seed of the first round")
    ap.add_argument(
        "--shipped",
        action="store_true",
        help="compile as `policy compile` does, and not for the command line's reading of numbers",
    )
    ap.add_argument("--kinds", default="Pod,Pod,Deployment,Thing,Free", help="the kinds made-up policies are for")
    ap.add_argument("--existing", type=int, default=0, help="rounds of 20 made-up rules with targets")
    ap.add_argument("--exceptions", type=int, default=0, help="rounds of 30 such policies, each with PolicyExceptions")
    ap.add_argument("--json", type=Path, help="write every count and every listed pair to this file")
    ap.add_argument("--record", type=Path, help="write what Kyverno said, for tests to replay")
    ap.add_argument("--least-decided", type=float, default=0.6, help="the share of pairs that must be decided")
    a = ap.parse_args()
    global CLI  # noqa: PLW0603
    CLI = not a.shipped
    totals: Counter[str] = Counter()
    listed: dict[str, list[Any]] = {}
    record: list[Any] | None = [] if a.record else None
    if a.library:
        library(a.kyverno, a.library, totals, listed, a.only, record)
    if a.fuzz:
        fuzz(a.kyverno, a.fuzz, a.seed, totals, listed, record, kinds=tuple(a.kinds.split(",")))
    if a.exceptions:
        fuzz(a.kyverno, a.exceptions, a.seed + 700, totals, listed, record, kinds=tuple(a.kinds.split(",")),
             excepted=True)  # fmt: skip
    existing_record: list[Any] | None = [] if a.record else None
    if a.existing:
        fuzz_existing(a.kyverno, a.existing, a.seed, totals, listed, existing_record)
    for word, count in sorted(totals.items()):
        print(f"{count:7d}  {word}")
    for d in listed.get("DIFFERS", [])[:5]:
        print("DIFFERS", json.dumps(d)[:3000])
    for word in ("refused more", "cannot say", "kyverno said nothing"):
        for row in listed.get(word, [])[:5]:
            print(word.upper(), json.dumps(row)[:400])
    if a.json:
        a.json.write_text(json.dumps({"totals": totals, "listed": listed}, indent=1), encoding="utf-8")
    if a.record and record is not None:
        kept = {"kyverno": "1.19.2", "cases": record, "existing": existing_record or []}
        a.record.write_text(json.dumps(kept, separators=(",", ":")), encoding="utf-8")
    asked = totals["same"] + totals["DIFFERS"] + totals["refused more"] + totals["cannot say"]
    if not totals["same"]:
        print("nothing was compared", file=sys.stderr)
        return 1
    if totals["same"] < a.least_decided * asked:
        print(f"only {totals['same']} of {asked} pairs were decided", file=sys.stderr)
        return 1
    return 1 if totals["DIFFERS"] else 0


if __name__ == "__main__":
    sys.exit(main())
