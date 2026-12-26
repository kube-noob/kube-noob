#!/usr/bin/env python3
"""Hold `kube-noob policy scan` to Kyverno's own command line (G662).

- `--library DIR`: the validate policies of kyverno/policies on the objects of their own tests.
- `--by-hand N`: rounds of 30 made-up rules with conditions, loops, contexts and exceptions on 40 made-up objects.
  Each is worked out by Kyverno's expressions in Python, also where it compiles to an admission policy, and held to
  `kyverno apply`. So the two ways `policy scan` has of deciding a rule are held to one thing.
- `--config-maps N`: rounds of 24 made-up rules that read ConfigMaps, held to `kyverno test`, which can be given what a
  cluster holds. `kyverno apply` loads no ConfigMap, also with `--cluster`.
- `--lookups N` with KUBECONFIG: rounds of 24 made-up rules that look other objects up by an `apiCall`.
  The objects are created in that cluster, `kyverno apply --cluster` asks its API server, and `policy scan` gets the
  same objects as files, as `kubectl get -o json` gives them, with `--complete`. It writes to the cluster (names that
  begin with `scan-`, and a CustomResourceDefinition of kn.test) and takes out what it wrote. Any API server will do:
  nothing has to run.

What is not determined is counted and never taken for agreement. Exit 1 when an answer differs, when nothing was
compared, or when fewer than `--least-decided` of the pairs were decided.

Usage:
  python scripts/kyverno_scan_parity.py --kyverno kyverno --by-hand 4 --seed 1
  KUBECONFIG=<a cluster to scribble in> python scripts/kyverno_scan_parity.py --kyverno kyverno --lookups 10
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_scan as ks

Obj = dict[str, Any]
KINDS = {
    ("v1", "ConfigMap"): "configmaps",
    ("v1", "Pod"): "pods",
    ("networking.k8s.io/v1", "Ingress"): "ingresses",
    ("kn.test/v1", "Probe"): "probes",
}
CRD: Obj = {
    "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "probes.kn.test"},
    "spec": {
        "group": "kn.test", "scope": "Namespaced", "names": {"plural": "probes", "singular": "probe", "kind": "Probe"},
        "versions": [{"name": "v1", "served": True, "storage": True, "schema": {
            "openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}],
    },
}  # fmt: skip


def parity() -> Any:
    spec = importlib.util.spec_from_file_location("kyverno_parity", Path(__file__).with_name("kyverno_parity.py"))
    if spec is None or spec.loader is None:
        raise RuntimeError("scripts/kyverno_parity.py is not beside this script")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def policy_of(name: str, rule: Obj) -> Obj:
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name},
            "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [rule]}}  # fmt: skip


#: What Kyverno said, for a test to replay: the objects of a round, its exceptions, and each rule with the answers.
RECORD: list[Obj] = []


def recorded(what: str, objects: list[Obj], exceptions: list[Obj]) -> list[Obj]:
    rules: list[Obj] = []
    RECORD.append({"what": what, "objects": objects, "exceptions": exceptions, "rules": rules})
    return rules


_AS_RUN: dict[int, tuple[Obj, ks._Rule]] = {}


def as_run(policy: Obj, options: ks.Options, source: kg.Source) -> tuple[ks._Rule, ks.Options]:
    """The rule as `policy scan` has it, and how it asks: a policy of the background scan, through the admission policy
    it compiles to where it does. Kyverno's command line holds the same of a request as its background scan."""
    asked = replace(options, cli=False)
    if id(policy) not in _AS_RUN:
        there = {**policy, "spec": {**policy["spec"], "background": True}}
        rules = ks._rules([there], asked, ks._config_maps(getattr(source, "objects", [])))
        _AS_RUN[id(policy)] = (policy, next(r for r in rules if r.compiled.rule == policy["spec"]["rules"][0]["name"]))
    return _AS_RUN[id(policy)][1], asked


def hold(policy: Obj, o: Obj, theirs: str, source: kg.Source, options: ks.Options, t: Counter[str],
         listed: list[Any], where: str) -> None:  # fmt: skip
    """One rule on one object: by the expressions as Kyverno's command line holds its numbers, and as the command asks,
    which has an answer only where the numbers of an object may be held either way."""
    rule = policy["spec"]["rules"][0]
    t[f"Kyverno said {theirs}"] += 1
    for way in ("", "as the command asks: "):
        try:
            if way:
                r, asked = as_run(policy, options, source)
                if r.lost:
                    raise ks.Unsettled(r.lost)
                got = ks._decide_any(r, o, source, asked)[0]
            else:
                got = ks.worked_out(policy, rule, o, source, options) if ks.matches(rule, o, source) else None
        except ks.Unsettled as exc:
            t[f"{way}not determined"] += 1
            t[f"{way}not determined: {str(exc)[-90:]}"] += 1
            continue
        word = got.word if got else "not matched"
        if word == theirs:
            t[f"{way}same"] += 1
            continue
        t["DIFFERS"] += 1
        listed.append([way + where, word, theirs, got.message[:200] if got else "", json.dumps(rule), json.dumps(o)])


def by_hand(kyverno: str, rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    p = parity()
    for n in range(rounds):
        make, patterns = p.Conditions(seed + n), p.Maker(seed + n, "=,X,<,(),^,plain")
        objects = [{"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": patterns.metadata(i),
                    **{k: patterns.value(1) for k in patterns.r.sample(p.KEYS, patterns.r.randint(0, 4))}}
                   for i in range(40)]  # fmt: skip
        make.held = p.held_by(objects)
        policies = [policy_of(f"c{seed + n}-{i}", make.rule(f"r{i}", patterns)) for i in range(30)]
        exceptions = [make.exception(x["metadata"]["name"], x["spec"]["rules"][0]) for x in policies] if n % 2 else []
        source = kg.FileSource(objects, "default")
        options = ks.Options(cli=True, exceptions=tuple(exceptions))
        kept = recorded("by hand", objects, exceptions)
        for policy in policies:
            with tempfile.TemporaryDirectory() as tmp:
                pp, rp, ep = (Path(tmp) / x for x in ("policy.yaml", "objects.yaml", "exceptions.yaml"))
                pp.write_text(json.dumps(policy), encoding="utf-8")
                rp.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
                ep.write_text("\n---\n".join(json.dumps(e) for e in exceptions), encoding="utf-8")
                told = p.oracle(kyverno, pp, [rp], None, ep if exceptions else None)
            if isinstance(told, str):
                t["rules Kyverno gave no report for"] += 1
                continue
            name, rule = policy["metadata"]["name"], policy["spec"]["rules"][0]["name"]
            kept.append({"policy": policy, "answers": []})
            for o in objects:
                theirs = told.get((name, rule, "Probe", "default", o["metadata"]["name"]), "not matched")
                kept[-1]["answers"].append(theirs)
                hold(policy, o, theirs, source, options, t, listed, f"seed {seed + n}")


def library(kyverno: str, root: Path, t: Counter[str], listed: list[Any]) -> None:
    """The validate policies of kyverno/policies on the objects of their own tests: what `policy scan` says of each
    pair, and what the expressions say of it where an admission policy decided."""
    p = parity()
    for test in sorted(root.glob("**/.kyverno-test/kyverno-test.yaml")):
        spec = (p.load(test) or [{}])[0]
        if spec.get("variables"):
            t["test files with values, which `kyverno apply` is not given"] += 1
            continue
        files = [test.parent / str(r) for r in spec.get("resources") or []]
        objects = [o for f in files for o in p.load(f) if o.get("kind") and (o.get("metadata") or {}).get("name")]
        seen = Counter((o["kind"], p.space_of(o), o["metadata"]["name"]) for o in objects)
        spaces = {(o["kind"], o["metadata"]["name"]): p.space_of(o) for o in objects}
        for path in ((test.parent / str(said)).resolve() for said in spec.get("policies") or []):
            for policy in p.load(path):
                if not ks.kc.is_legacy(policy):
                    continue
                told = p.oracle(kyverno, path, files, None)
                if isinstance(told, str):
                    t["policies Kyverno gave no report for"] += 1
                    continue
                source = kg.FileSource(objects, "default")
                name = policy["metadata"]["name"]
                said_of = {(n, r, k, spaces.get((k, x), s) if s == "default" else s, x): w
                           for (n, r, k, s, x), w in told.items()}  # fmt: skip
                # "scan" is what the command does. The other two hold the numbers of an object as `kyverno apply` does.
                for way in ("scan", "scan, as the command line", "expressions"):
                    options = ks.Options(cli=way != "scan", complete=True)
                    for r in ks._rules([policy], options, ks._config_maps(source.objects)):
                        t["rules"] += way == "scan"
                        if way == "expressions" and (not r.compiled.objects or r.compiled.how == "cel"):
                            continue
                        for o in source.objects:
                            key = (o["kind"], p.space_of(o), o["metadata"]["name"])
                            if seen[key] > 1:
                                continue
                            theirs = said_of.get((name, r.compiled.rule, *key), "not matched")
                            try:
                                if r.lost:
                                    raise ks.Unsettled(r.lost)
                                if way != "expressions":
                                    mine = ks._decide_any(r, o, source, options)[0].word
                                elif ks.matches(r.rule, o, source):
                                    mine = ks.worked_out(policy, r.rule, o, source, options).word
                                else:
                                    continue
                            except ks.Unsettled as exc:
                                t[f"{way}: not determined"] += 1
                                t[f"{way}: not determined: {str(exc)[:80]}"] += 1
                                continue
                            t["same" if mine == theirs else "DIFFERS"] += 1
                            t[f"{way}: {'same' if mine == theirs else 'DIFFERS'}"] += 1
                            t[f"Kyverno said {theirs}"] += 1
                            if mine != theirs:
                                listed.append(
                                    [str(path.relative_to(root.resolve())), r.compiled.rule, key, way, mine, theirs]
                                )
                            elif way == "scan" and not r.compiled.objects and theirs != "not matched":
                                t["decided by the expressions, for a rule that does not compile"] += 1


# -- lookups -----------------------------------------------------------------------------------------------------------


class Rules:
    """Made-up objects of a few kinds in three namespaces, and rules that look some of them up."""

    def __init__(self, seed: int, spaces: tuple[str, ...], entries: str) -> None:
        self.spaces = spaces
        self.entries = entries  # "apiCall" or "configMap"
        self.r = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a round again
        self.maps: set[str] = set()  # the entries that are ConfigMaps

    def objects(self) -> list[Obj]:
        r = self.r
        out: list[Obj] = []
        for i in range(26):
            api, kind = r.choice([("v1", "ConfigMap"), ("v1", "Pod"), ("networking.k8s.io/v1", "Ingress"),
                                  ("kn.test/v1", "Probe"), ("kn.test/v1", "Probe")])  # fmt: skip
            meta: Obj = {"name": r.choice(["one", "two", "three", f"n{i}"]), "namespace": r.choice(self.spaces)}
            if r.random() < 0.6:
                meta["labels"] = {
                    k: r.choice(["x", "y", "one", "3", "9"]) for k in r.sample(["app", "tier"], r.randint(1, 2))
                }
            o: Obj = {"apiVersion": api, "kind": kind, "metadata": meta}
            if kind == "ConfigMap":
                if r.random() < 0.9:
                    o["data"] = {k: r.choice(["one", "x", '["one","x"]', "3", ""])
                                 for k in r.sample(["a", "b"], r.randint(1, 2))}  # fmt: skip
            elif kind == "Pod":
                o["spec"] = {"containers": [{"name": "c", "image": r.choice(["nginx", "nginx:1", "r.io/a:2"])}]}
                if r.random() < 0.3:
                    o["spec"]["hostNetwork"] = True
            elif kind == "Ingress":
                o["spec"] = {"rules": [{"host": r.choice(["one.org", "two.org"])} for _ in range(r.randint(1, 2))]}
            else:
                o["a"] = r.choice(["one", "two", 1, 3, ["one", "x"], [{"b": "one"}, {"b": "n1"}], None, {"b": "one"}])
                if r.random() < 0.5:
                    o["b"] = r.choice(["one", "two", 2, True])
            if (kind, meta["namespace"], meta["name"]) not in {
                (x["kind"], x["metadata"]["namespace"], x["metadata"]["name"]) for x in out
            }:
                out.append(o)
        return out

    def url(self, element: bool) -> str:
        r = self.r
        (api, _), plural = r.choice(sorted(KINDS.items()))
        base = f"/api/{api}" if "/" not in api else f"/apis/{api}"
        space = r.choice(["{{ request.namespace }}", "{{request.namespace}}", "{{ request.object.metadata.namespace }}",
                          *self.spaces, "scan-none"])  # fmt: skip
        names = ["{{ request.object.metadata.name }}", "one", "two", "{{ request.object.a }}", "none"]
        if element:
            names += ["{{ element.b }}", "{{ element }}", "{{ element.b }}"]
        roll = r.random()
        if roll < 0.35:
            return f"{base}/namespaces/{space}/{plural}/{r.choice(names)}"
        path = f"{base}/{plural}" if roll < 0.5 else f"{base}/namespaces/{space}/{plural}"
        if r.random() < 0.25:
            path += "?labelSelector=" + r.choice(["app=x", "app%3Dx", "app", "!app", "app!=x", "app=x,tier=y", "app==y",
                                                  "app%20in%20(x,y)", "tier%20notin%20(one),app", "app%20in%20(one)",
                                                  "app%20in%20(x,%20y)", "app=", "app!=", "app%20in%20()", "app=x,",
                                                  "app%3E1", "app%3C5",
                                                  "app%3Ex", "app%3E=1", "app%20tier", "!app,tier",
                                                  "app=a%20b", "app=x&limit=1",
                                                  "app={{ request.object.metadata.labels.app }}"])  # fmt: skip
        elif r.random() < 0.1:
            path += "?fieldSelector=metadata.name=" + r.choice(["one", "{{ request.object.metadata.name }}"])
        elif r.random() < 0.05:
            path = path.replace(plural, plural.capitalize())
        elif r.random() < 0.06:  # a version the API server does not serve
            path = path.replace("/v1/", r.choice(["/v2/", "/v1beta1/"]), 1)
        return path

    def entry(self, name: str, element: bool, before: list[str]) -> Obj:
        r = self.r
        plain = [b for b in before if b not in self.maps]
        ask_variable = r.random() < 0.18
        if self.entries == "configMap" and not (ask_variable and before):
            said: Obj = {"name": r.choice(["one", "two", "{{ request.object.metadata.name }}"])}
            if r.random() < 0.8:
                said["namespace"] = r.choice([*self.spaces, "{{ request.namespace }}"])
            self.maps.add(name)
            return {"name": name, "configMap": said}
        if ask_variable and before:
            other = r.choice(plain) if plain else f"{r.choice(before)}.data"
            said = {"jmesPath": r.choice([other, f"{other}[0]", f"length({other})", f"{other} || `[]`", f"{other}.a"])}
            if r.random() < 0.4:
                said["default"] = r.choice(["", [], "x"])
            return {"name": name, "variable": said}
        call: Obj = {"urlPath": self.url(element)}
        one = "?" not in call["urlPath"] and call["urlPath"].count("/") % 2 == (1 if "/apis/" in call["urlPath"] else 0)
        if r.random() < 0.92:
            mine = "{{ request.object.metadata.name }}"
            call["jmesPath"] = r.choice([
                "metadata.labels.app || ''", "metadata.name", "data", "data.a", "a", "kind", "metadata.labels", "nope",
                "spec.containers[].image", "metadata.labels.app", "b", "a[].b", "metadata.namespace",
            ] if one and r.random() < 0.95 else [
                "items[].metadata.name", "items | length(@)", f"items[?metadata.name == '{mine}'] || `[]` | length(@)",
                "items[].spec.rules[].host", "items[?metadata.labels.app == 'x'].metadata.name", "items[].a[]",
                "items[].kind", "items[0].metadata.name", "items[].metadata.namespace | sort(@)", "items[].b",
                "items[*].metadata.labels.app", "items[-1].metadata.name", "items[?a == 'one'] | length(@)",
                "items[].data.a", "items[].spec.containers[].image | [?contains(@, ':')]",
            ])  # fmt: skip
        if r.random() < 0.25:
            call["default"] = r.choice(["", [], 0, "x", {"a": "one"}, "{{ request.namespace }}",
                                        "{{ request.object.nope }}", "{{ request.object.a }}"])  # fmt: skip
        return {"name": name, "apiCall": call}

    def context(self, prefix: str, element: bool, before: list[str]) -> list[Obj]:
        out = []
        for i in range(self.r.choice([1, 1, 2, 3])):
            name = f"{prefix}{i}"
            out.append(self.entry(name, element, before))
            before.append(name)
        return out

    def condition(self, names: list[str], element: bool) -> Obj:
        r = self.r
        name = r.choice(names)
        key = r.choice([name, name, name, f"{name}.a", f"{name}[0]", f"length({name})", f"{name} || ''",
                        f"{name} || `[]`", f"to_string({name})", f"type({name})"])  # fmt: skip
        if name in self.maps:  # Kyverno's check of a policy knows only the data and the metadata of a ConfigMap
            key = r.choice(["{0}.data.a", "{0}.data.a", "{0}.data.b", "{0}.data.a || ''", "{0}.metadata.name",
                            "{0}.data.nope || 'x'", "length({0}.data)"]).format(name)  # fmt: skip
        value: Any = r.choice(["one", "x", 0, 1, ["one", "two"], "", "{{ request.object.metadata.name }}",
                               "{{ request.object.a }}", '["one"]', "string", []])  # fmt: skip
        if element and r.random() < 0.4:
            value = r.choice(["{{ element.b }}", "{{ element }}"])
        made = {"key": "{{ " + key + " }}", "operator": r.choice([
            "Equals", "NotEquals", "AnyIn", "AnyNotIn", "AllIn", "AllNotIn", "GreaterThan", "LessThan"]),
            "value": value}  # fmt: skip
        if r.random() < 0.25:
            made["key"], made["value"] = made["value"], made["key"]
        return made

    def rule(self, i: int) -> Obj:
        r = self.r
        names: list[str] = []
        self.maps = set()
        made: Obj = {"name": f"r{i}", "match": {"any": [{"resources": {"kinds": [r.choice(
            ["kn.test/v1/Probe", "kn.test/v1/Probe", "ConfigMap"])], "namespaces": ["scan-*"]}}]}}  # fmt: skip
        made["context"] = self.context("v", False, names)
        if r.random() < 0.3:
            made["preconditions"] = {r.choice(["any", "all"]): [self.condition(names, False)]}
        if r.random() < 0.35:
            loop: Obj = {"list": r.choice(["request.object.a", "request.object.a || `[]`", "request.object.a[]",
                                           f"{names[0]}[]"])}  # fmt: skip
            own: list[str] = []  # beside a context of the foreach Kyverno's check knows none of the rule's names
            loop["context"] = self.context("w", True, own)
            if r.random() < 0.3:
                loop["preconditions"] = {"all": [self.condition(own, True)]}
            loop["deny"] = {"conditions": {r.choice(["any", "all"]): [
                self.condition(own, True) for _ in range(r.choice([1, 1, 2]))]}}  # fmt: skip
            made["validate"] = {"message": "no", "foreach": [loop]}
        else:
            made["validate"] = {"message": "no", "deny": {"conditions": {r.choice(["any", "all"]): [
                self.condition(names, False) for _ in range(r.choice([1, 1, 2, 3]))]}}}  # fmt: skip
        return made


def kubectl(binary: str, *args: str, stdin: str = "") -> tuple[int, str, str]:
    done = subprocess.run([binary, *args], input=stdin, capture_output=True, text=True, timeout=300, check=False)
    return done.returncode, done.stdout, done.stderr


def told_by(kyverno: str, policies: list[Obj]) -> dict[tuple[str, str, str, str, str], str] | str:
    """What ``kyverno apply --cluster`` says of everything in the cluster the policies are for."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "policy.yaml"
        path.write_text("\n---\n".join(json.dumps(p) for p in policies), encoding="utf-8")
        done = subprocess.run([kyverno, "apply", str(path), "--cluster", "--policy-report", "--output-format", "json"],
                              capture_output=True, text=True, timeout=300, check=False)  # fmt: skip
    at = done.stdout.find('{"kind":')
    if at < 0:
        return (done.stderr or done.stdout).strip()[-300:]
    report = json.JSONDecoder().raw_decode(done.stdout[at:])[0]
    out = {}
    for row in report.get("results") or []:
        for about in row.get("resources") or []:
            out[(str(row["policy"]), str(row["rule"]), str(about["kind"]), str(about.get("namespace") or ""),
                 str(about["name"]))] = str(row["result"])  # fmt: skip
    return out


def told_in_test(kyverno: str, policy: Obj, objects: list[Obj], kind: str) -> dict[tuple[str, str], str] | str:
    """What ``kyverno test`` says of the objects of ``kind``, by namespace and name. All of them, ConfigMaps too, are
    what the cluster it makes up holds; it asks for the namespaces beside them.
    """
    name, rule = policy["metadata"]["name"], policy["spec"]["rules"][0]["name"]
    spaces = sorted({o["metadata"]["namespace"] for o in objects})
    asked = [f"{o['metadata']['namespace']}/{o['metadata']['name']}" for o in objects if o["kind"] == kind]
    files = {
        "policy.yaml": json.dumps(policy),
        "objects.yaml": "\n---\n".join(map(json.dumps, objects)),
        "cluster.yaml": json.dumps({
            "apiVersion": "cli.kyverno.io/v1alpha1", "kind": "ClusterResource", "metadata": {"name": "there"},
            "spec": {"resources": [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": x}} for x in spaces]},
        }),
        "kyverno-test.yaml": json.dumps({
            "apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "scan"},
            "policies": ["policy.yaml"], "resources": ["objects.yaml"], "clusterResources": ["cluster.yaml"],
            "results": [{"policy": name, "rule": rule, "kind": kind, "resources": asked, "result": "pass"}],
        }),
    }  # fmt: skip
    with tempfile.TemporaryDirectory() as tmp:
        for file, text in files.items():
            (Path(tmp) / file).write_text(text, encoding="utf-8")
        done = subprocess.run([kyverno, "test", tmp, "--remove-color", "--detailed-results", "-o", "json"],
                              capture_output=True, text=True, timeout=300, check=False)  # fmt: skip
    at = done.stdout.find("\n[\n")
    if at < 0:
        return (done.stderr or done.stdout).strip()[-300:]
    out: dict[tuple[str, str], str] = {}
    for row in json.JSONDecoder().raw_decode(done.stdout[at + 1 :])[0]:
        space, _, of = str(row["RESOURCE"]).removeprefix("v1/").removeprefix("kn.test/v1/").removeprefix(
            f"{kind}/").partition("/")  # fmt: skip
        why = str(row["REASON"])
        out[space, of] = {"Ok": "pass", "Excluded": "not matched"}.get(why, why.removeprefix("Want pass, got "))
    if "Invalid Policy" in out.values():
        return "Kyverno does not take the policy"
    return out


def config_maps(kyverno: str, rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    for n in range(rounds):
        make = Rules(seed + n, ("scan-a", "scan-b", "scan-b-c"), "configMap")
        objects = [o for _ in range(2) for o in make.objects() if o["kind"] in ("ConfigMap", "Probe")]
        objects = list({(o["kind"], o["metadata"]["namespace"], o["metadata"]["name"]): o for o in objects}.values())
        source = kg.FileSource(objects)
        options = ks.Options(complete=True, cli=True)
        kept = recorded("ConfigMaps", source.objects, [])
        for i in range(24):
            policy = policy_of(f"scan-{seed + n}-{i}", make.rule(i))
            kind = policy["spec"]["rules"][0]["match"]["any"][0]["resources"]["kinds"][0].rpartition("/")[2]
            told = told_in_test(kyverno, policy, objects, kind)
            if isinstance(told, str):
                t["rules Kyverno gave no report for"] += 1
                t[f"no report: {told[-90:]}"] += 1
                continue
            kept.append({"policy": policy, "answers": []})
            for o in source.objects:
                if o["kind"] == kind:
                    theirs = told[o["metadata"]["namespace"], o["metadata"]["name"]]
                    kept[-1]["answers"].append(theirs)
                    hold(policy, o, theirs, source, options, t, listed, f"seed {seed + n}")


def lookups(kyverno: str, binary: str, rounds: int, seed: int, t: Counter[str], listed: list[Any]) -> None:
    """One run at a time on a cluster: the rules are for every namespace a run has made."""
    kubectl(binary, "apply", "-f", "-", stdin=json.dumps(CRD))
    kubectl(binary, "wait", "--for=condition=Established", "crd/probes.kn.test", "--timeout=60s")
    # Names of this run alone: without a controller manager a namespace that is deleted stays, and takes nothing new.
    spaces = tuple(f"scan-{seed}-{x}" for x in ("a", "b", "b-c"))
    for space in spaces:
        kubectl(binary, "create", "namespace", space)
    for n in range(rounds):
        make = Rules(seed + n, spaces, "apiCall")
        code, _, err = kubectl(binary, "create", "-f", "-", stdin="\n---\n".join(map(json.dumps, make.objects())))
        if code:
            t["objects the API server did not take"] += err.count("Error")
        try:
            there: list[Obj] = [CRD]
            for (api, kind), plural in KINDS.items():
                _, out, _ = kubectl(binary, "get", f"{plural}.{api.rpartition('/')[0]}".rstrip("."), "-A", "-o", "json")
                there += [{"apiVersion": api, "kind": kind, **o} for o in json.loads(out)["items"]]
            source = kg.FileSource(there)
            options = ks.Options(complete=True, cli=True)
            kept = recorded("lookups", source.objects, [])
            policies = [policy_of(f"scan-{seed + n}-{i}", make.rule(i)) for i in range(24)]
            for policy in policies:
                told = told_by(kyverno, [policy])
                if isinstance(told, str):
                    t["rules Kyverno gave no report for"] += 1
                    t[f"no report: {told[:90]}"] += 1
                    continue
                name, rule = policy["metadata"]["name"], policy["spec"]["rules"][0]
                wanted = rule["match"]["any"][0]["resources"]["kinds"][0].rpartition("/")[2]
                kept.append({"policy": policy, "answers": []})
                for o in source.objects:
                    meta = o["metadata"]
                    if o["kind"] != wanted or not str(meta.get("namespace") or "").startswith("scan-"):
                        continue
                    theirs = told.get((name, rule["name"], o["kind"], meta["namespace"], meta["name"]), "not matched")
                    kept[-1]["answers"].append(theirs)
                    hold(policy, o, theirs, source, options, t, listed, f"seed {seed + n}")
        finally:
            for plural in KINDS.values():
                for space in spaces:
                    kubectl(binary, "delete", plural, "--all", "-n", space, "--force", "--grace-period=0")
    for space in spaces:
        kubectl(binary, "delete", "namespace", space, "--wait=false")
    kubectl(binary, "delete", "crd", "probes.kn.test", "--wait=false")


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--kyverno", required=True, help="the kyverno command line, version 1.19")
    ap.add_argument("--kubectl", default="kubectl")
    ap.add_argument("--library", type=Path, help="a clone of kyverno/policies, branch release-1.19")
    ap.add_argument("--by-hand", type=int, default=0, help="rounds of 30 made-up rules on 40 made-up objects each")
    ap.add_argument("--config-maps", type=int, default=0, help="rounds of 24 made-up rules that read ConfigMaps")
    ap.add_argument("--lookups", type=int, default=0, help="rounds of 24 rules that look objects up in a cluster")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--least-decided", type=float, default=0.6)
    ap.add_argument("--json", type=Path, help="write every count and every difference to this file")
    ap.add_argument("--record", type=Path, help="write what Kyverno said, for tests to replay")
    a = ap.parse_args()
    failed = False
    every: Obj = {}
    for what, rounds in (
        ("library", int(a.library is not None)),
        ("by hand", a.by_hand),
        ("ConfigMaps", a.config_maps),
        ("lookups", a.lookups),
    ):
        if not rounds:
            continue
        t: Counter[str] = Counter()
        listed: list[Any] = []
        if what == "library":
            library(a.kyverno, a.library, t, listed)
        elif what == "by hand":
            by_hand(a.kyverno, rounds, a.seed, t, listed)
        elif what == "ConfigMaps":
            config_maps(a.kyverno, rounds, a.seed, t, listed)
        else:
            lookups(a.kyverno, a.kubectl, rounds, a.seed, t, listed)
        print(f"-- {what}")
        for word, count in sorted(t.items()):
            print(f"{count:7d}  {word}")
        for row in listed[:12]:
            print("DIFFERS", *row)
        every[what] = {"totals": t, "listed": listed}
        decided = t["same"] + t["DIFFERS"]
        t["not determined"] += sum(
            t[f"{w}: not determined"] for w in ("scan", "scan, as the command line", "expressions")
        )
        wanted = {"pass", "fail"} if what == "library" else {"pass", "fail", "error"}
        seen = {w for w in wanted if t[f"Kyverno said {w}"]}
        if t["DIFFERS"] or seen != wanted or decided < a.least_decided * (decided + t["not determined"]):
            print(
                f"FAILED: {t['DIFFERS']} differ, {decided} decided, answers seen: {', '.join(sorted(seen)) or 'none'}"
            )
            failed = True
    if not every:
        ap.error("--library, --by-hand, --config-maps or --lookups is needed")
    if a.json:
        a.json.write_text(json.dumps(every, indent=1) + "\n", encoding="utf-8")
    if a.record and not failed:
        about = {"kyverno": subprocess.run([a.kyverno, "version"], capture_output=True, text=True, timeout=60,
                                           check=True).stdout.split()[1], "rounds": RECORD}  # fmt: skip
        a.record.write_text(json.dumps(about, separators=(",", ":")) + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
