#!/usr/bin/env python3
"""Hold the compiled policies to Kyverno itself: the same policies, the same objects, rule by rule (G649).

`kube-noob policy compile` turns a legacy Kyverno validate rule into a ValidatingAdmissionPolicy. This runs every
policy of kyverno/policies (the release-1.19 branch, the last with the legacy samples) that has test resources through
both: the official Kyverno 1.19 command line (`kyverno apply`), and the compiled policy decided by kube-noob. For each
rule and each object the two words are compared: pass, fail, skip, or the rule does not look at the object.

What counts, in this order:
- **let through**: Kyverno fails the object and the compiled rule does not. There must be none.
- **refused more**: the compiled rule fails an object Kyverno passes or skips. Each one is listed.
- **cannot say**: kube-noob does not decide from files (who asks, a namespace it was not given).
- rules that were not compiled are counted with their reason, and never as agreement.

It also counts the results the library's own `kyverno-test.yaml` files expect, against the compiled rules.

Usage:
  git clone --depth 1 --branch release-1.19 https://github.com/kyverno/policies <library>
  python scripts/kyverno_parity.py --kyverno <kyverno 1.19 binary> --library <library> [--json FILE] [--only TEXT]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob.goyaml import GoLoader

Obj = dict[str, Any]
Key = tuple[str, str, str, str, str]  # policy, rule, kind, namespace, name


def load(path: Path) -> list[Obj]:
    try:
        return [d for d in yaml.load_all(path.read_text(encoding="utf-8"), Loader=GoLoader) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return []


def namespaced(o: Obj) -> bool:
    return vap.resource_of(o)[3]


def space_of(o: Obj) -> str:
    said = (o.get("metadata") or {}).get("namespace")
    return str(said) if said else ("default" if namespaced(o) else "")


def oracle(
    kyverno: str, policy: Path, resources: list[Path], values: Path | None, exceptions: Path | None = None,
    messages: dict[Key, str] | None = None,
) -> dict[Key, str] | str:  # fmt: skip
    """What `kyverno apply` says of each rule and object, or the reason it said nothing. Its messages are put into
    ``messages``."""
    cmd = [kyverno, "apply", str(policy), "--policy-report", "--output-format", "json"]
    if exceptions is not None:
        cmd += ["--exception", str(exceptions)]
    for r in resources:
        cmd += ["--resource", str(r)]
    if values is not None:
        cmd += ["--values-file", str(values)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    except subprocess.TimeoutExpired:
        return "kyverno apply did not end"
    # The report, and not a brace in what Kyverno says of a policy it does not take.
    at = p.stdout.find('{"kind":')
    if at < 0:
        return f"kyverno apply printed no report: {(p.stderr or p.stdout).strip()[-300:]}"
    try:
        report = json.JSONDecoder().raw_decode(p.stdout[at:])[0]
    except json.JSONDecodeError as exc:
        return f"kyverno apply printed a report that is no JSON: {exc}"
    out: dict[Key, str] = {}
    for r in report.get("results") or []:
        for res in r.get("resources") or []:
            key = (str(r.get("policy")), str(r.get("rule")), str(res.get("kind")), str(res.get("namespace") or ""),
                   str(res.get("name")))  # fmt: skip
            out[key] = "twice" if key in out and out[key] != r.get("result") else str(r.get("result"))
            if messages is not None:
                messages[key] = str(r.get("message") or "")
    return out


def request(o: Obj, labels: dict[str, dict[str, str]], operation: str = "CREATE") -> vap.Request:
    """The request `kyverno apply` makes of an object: a creation, in the namespace it names, by nobody."""
    ns = space_of(o)
    if ns and not (o.get("metadata") or {}).get("namespace"):
        o = {**o, "metadata": {**(o.get("metadata") or {}), "namespace": ns}}
    space = (
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels.get(ns, {})}}
        if ns
        else None
    )
    return kc.test_request(o, operation, space)


def run_test(kyverno: str, test: Path, totals: Counter[str], listed: dict[str, list[Any]], only: str) -> None:
    spec = (load(test) or [{}])[0]
    here = test.parent
    values_path = here / str(spec["variables"]) if spec.get("variables") else None
    values = (load(values_path) or [{}])[0] if values_path else {}
    labels = {str(n.get("name")): dict(n.get("labels") or {}) for n in values.get("namespaceSelector") or []}
    resource_paths = [here / str(r) for r in spec.get("resources") or []]
    objects = [o for p in resource_paths for o in load(p) if o.get("kind") and (o.get("metadata") or {}).get("name")]
    seen = Counter((str(o["kind"]), space_of(o), str(o["metadata"]["name"])) for o in objects)
    expected: dict[tuple[str, str, str, str], str] = {}
    for r in spec.get("results") or []:
        for name in r.get("resources") or []:
            expected[(str(r.get("policy")), str(r.get("rule")), str(r.get("kind")), str(name))] = str(r.get("result"))
    for said in spec.get("policies") or []:
        policy_path = (here / str(said)).resolve()
        for policy in load(policy_path):
            if policy.get("kind") not in {"ClusterPolicy", "Policy"} or only not in str(policy_path):
                continue
            name = str((policy.get("metadata") or {}).get("name"))
            compiled = kc.compile_policy(policy, cli=True)
            if not compiled:
                continue
            for c in compiled:
                totals["rules"] += 1
                totals["rules compiled" if c.objects else "rules not compiled"] += 1
            told = oracle(kyverno, policy_path, resource_paths, values_path)
            if isinstance(told, str):
                totals["policies Kyverno gave no report for"] += 1
                listed["no report"].append([str(policy_path), told])
                continue
            sources = {c.source for c in compiled}
            contexts = {str(r.get("name")): r.get("context") for r in policy["spec"].get("rules") or []}
            told_so: dict[tuple[str | None, str, str], kc.Compiled] = {}
            for o in objects:
                ident = (str(o["kind"]), space_of(o), str(o["metadata"]["name"]))
                if seen[ident] > 1:
                    continue
                # A test file names the rule as written; the rule Kyverno wrote for a controller answers for it.
                said_here: dict[str, list[str]] = {s: [] for s in sources}
                for c in compiled:
                    # Kyverno's command line puts an object of a kind it does not know in "default".
                    theirs = told.get((name, c.rule, *ident)) or told.get((name, c.rule, ident[0], "default", ident[2]))
                    theirs = theirs or "not matched"
                    operation, says, given, others = kc.test_operation(values, name, c.rule, ident[2])
                    if others and c.conditional:
                        totals["pairs where a values file sets what is not followed"] += 1
                        continue
                    asked = c
                    if (says is not None and c.conditional) or given:
                        about = (says, c.rule, json.dumps(given, default=str))
                        if about not in told_so:
                            values_of = {c.rule: given} if given else None
                            made = kc.compile_policy(policy, cli=True, operation=says, values=values_of)
                            told_so[about] = next(x for x in made if x.rule == c.rule)
                        asked = told_so[about]
                    if not asked.objects:
                        totals["pairs of a rule that is not compiled"] += 1
                        said_here[c.source].append("not compiled")
                        continue
                    mine, why = kc.status(asked, request(o, labels, operation), objects)
                    if given and any(isinstance(e, dict) and e.get("apiCall") for e in contexts.get(c.source) or []):
                        # `kyverno test` takes what the values file says. `kyverno apply`, asked here, has a cluster
                        # of its own made of the objects in the file, and asks that.
                        totals["pairs only `kyverno test` can answer"] += 1
                        said_here[c.source].append(mine)
                        continue
                    totals["pairs compared"] += 1
                    totals[f"pairs where Kyverno said {theirs}"] += 1
                    row = [name, c.rule, "/".join(ident), theirs, mine, why[:300]]
                    if mine == "undetermined":
                        kind = "cannot say"
                    elif mine == theirs:
                        kind = "same"
                    elif theirs in {"fail", "error"} and mine != "fail":
                        kind = "LET THROUGH"
                    elif mine == "fail":
                        kind = "refused more"
                    elif {mine, theirs} <= {"pass", "skip", "not matched"}:
                        kind = "same decision, other word"
                    else:
                        kind = "other"
                    totals[kind] += 1
                    if kind != "same":
                        listed[kind].append(row)
                    said_here[c.source].append(mine)
                for source, words in said_here.items():
                    wanted = expected.get((name, source, ident[0], ident[2]))
                    if not wanted:
                        continue
                    totals["expected results"] += 1
                    looked = [w for w in words if w != "not matched"] or ["not matched"]
                    if "not compiled" in looked:
                        totals["expected results of rules not compiled"] += 1
                    elif looked == [wanted] or (wanted == "skip" and looked == ["not matched"]):
                        totals["expected results met"] += 1
                    else:
                        totals["expected results not met"] += 1
                        listed["expected result not met"].append([name, source, "/".join(ident), looked, wanted])


# -- made-up patterns and made-up objects ----------------------------------------------------------------------------

#: Patterns for one value, chosen for where Kyverno's reading is least obvious: operators, ranges, quantities,
#: durations, wildcards, numbers written as text and text written as numbers.
PATTERNS: list[Any] = [
    "*", "?*", "a*", "*c", "*b*", "a?c", "abc", "", "!abc", "!a*", "!*", "a | b", "abc | 1", "a* & *c", ">1 & <5",
    "1", "0", "5", ">0", ">1", ">=1", "<1", "<=1", "<10", "!0", "!1", "1-5", "0-0", "1!-5", "-5-5", "1.5", ">1.5",
    "100m", "<=100m", ">100m", "1Gi", "<1Gi", ">=1Gi", "1Gi-2Gi", "1k", "1e3", "<1e3", "1h", ">30s", "<=1h", "0s",
    "!1h", "true", "false", "!true", "null", "1 | 2", "> 1", ">= 1Gi", "<2 | >8", "1.0", "01", "+1", "-1", ">-1",
    "m", "Ki", "*1", "1*", "?", "??", "1?", "0x10", "1_000", "inf", "!", ">", "<", "-", "a-b", "1-", "1-b", "2-1",
    0, 1, 2, -1, 10, 1.5, 0.5, True, False, None, 1000, 1e21,
    # a quantity past what Kubernetes' reader holds, which Kyverno then compares as a text
    "!1e4001", ">1e4001", "1e4001", "<1E-4001", "1e400", "<=1e400", "!1e-400",
]  # fmt: skip
VALUES: list[Any] = [
    "", "a", "b", "c", "abc", "abcabc", "ac", "a\nc", "1", "0", "2", "5", "6", "10", "-1", "+1", "01", "1.0", "1.5",
    "0.5", "100m", "50m", "1000m", "1Gi", "2Gi", "1024Mi", "1k", "1e3", "1E3", "1000", "999", "1h", "60m", "30s",
    "0s", "1h30m", "1.5h", "0x10", "1_000", "1_0", "inf", "nan", " 1", "1 ", "true", "false", "null", "1e400", ".5",
    "1.", "5.", "m", "Ki", "1m", "1u", "1n", "0.0000000001", "1e-10", "9223372036854775807", "9223372036854775808",
    0, 1, 2, 5, 10, -1, 1000, 1024, 1.5, 0.5, 2.5, 0.0000001, 1e21, 1234567.5, 0.25, True, False, None,
    1000000, 1000650000,
    # Kyverno tells a skip from a failure by the words of the error, and the error quotes the value
    "conditional anchor mismatch", "x global anchor mismatch y", "negation anchor matched in resource",
    "1e4001", "1E-4001", "1e4000",
    # a list of texts written as JSON, as a ConfigMap holds one
    '["a","b"]', '["1"]', "[]", ' [ "abc" , "a" ] ', '["a*"]', '["a",1]',
    # a text that is a variable itself: Kyverno looks into what it has just put in place of one
    "{{ request.object.b }}", "{{ nope }}", "\\{{ a }}", "x{{ request.object.a }}",
]  # fmt: skip
KEYS = ["a", "b", "c", "d"]


class Maker:
    """Patterns and objects from a seed, so that a pair that disagrees can be made again."""

    def __init__(self, seed: int, anchors: str) -> None:
        import random

        self.r = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a pair again
        self.anchors = anchors

    def value(self, depth: int = 0) -> Any:
        roll = self.r.random()
        if depth < 3 and roll < 0.22:
            return {k: self.value(depth + 1) for k in self.r.sample(KEYS, self.r.randint(0, 3))}
        if depth < 3 and roll < 0.36:
            return [self.value(depth + 1) for _ in range(self.r.randint(0, 3))]
        if depth < 3 and roll < 0.42:
            return [{k: self.value(depth + 2) for k in self.r.sample(KEYS, self.r.randint(1, 3))}
                    for _ in range(self.r.randint(1, 3))]  # fmt: skip
        return self.r.choice(VALUES)

    def metadata(self, i: int) -> dict[str, Any]:
        """The metadata of a made-up object: its name, and labels and annotations that share the start of a key."""
        out: dict[str, Any] = {"name": f"o{i}", "namespace": "default"}
        for tag in ("labels", "annotations"):
            if self.r.random() < 0.5:
                keys = self.r.sample(["x.io/a", "x.io/b", "y"], self.r.choice([1, 1, 1, 2, 3]))
                out[tag] = {k: self.r.choice(["a", "b", "ab", "1", "true"]) for k in keys}
        return out

    def about(self) -> dict[str, Any]:
        """A pattern for the metadata of an object, most of them with a wildcard in a key."""
        key = self.r.choice(["x.io/*", "x.io/*", "x.io/?", "*", "x.io/a", "z*"])
        anchor = self.r.choice(["", "", "=(", "X(", "("])
        entries = {f"{anchor}{key})" if anchor else key: self.r.choice(["a", "a*", "?*", "!b", "b | 1", "true"])}
        if not anchor and self.r.random() < 0.2:
            entries["y"] = "?*"
        tag = self.r.choice(["labels", "annotations"])
        return {f"=({tag})" if self.r.random() < 0.3 else tag: entries}

    def top(self) -> dict[str, Any]:
        """A pattern for a whole object."""
        body = self.pattern()
        while not isinstance(body, dict):
            body = self.pattern()
        if self.r.random() < 0.15:
            body["=(metadata)" if self.r.random() < 0.2 else "metadata"] = self.about()
        return body

    def pattern(self, depth: int = 0) -> Any:
        roll = self.r.random()
        if depth < 3 and roll < (0.9 if depth == 0 else 0.3):
            out: dict[str, Any] = {}
            for k in self.r.sample(KEYS, self.r.randint(1, 3)):
                anchor = self.r.choice(self.anchors.split(",")) if self.r.random() < 0.45 else ""
                key = f"{anchor}({k})" if anchor != "plain" and (anchor or self.r.random() < 0) else k
                if anchor == "()":
                    key = f"({k})"
                if anchor == "^":
                    out[key] = [{j: self.pattern(depth + 2) for j in self.r.sample(KEYS, self.r.randint(1, 2))}]
                    if self.r.random() < 0.15:  # an item that is no map, which Kyverno answers with an error
                        out[key].insert(self.r.randint(0, 1), self.r.choice(PATTERNS))
                else:
                    out[key] = self.pattern(depth + 1)
            return out
        if depth < 3 and roll < 0.42:
            return [{k: self.pattern(depth + 2) for k in self.r.sample(KEYS, self.r.randint(1, 2))}]
        if depth < 3 and roll < 0.47:
            return [self.r.choice(PATTERNS)]
        return self.r.choice(PATTERNS)


def without_names(o: Obj) -> Obj:
    """An object as a record keeps it: its own fields, and what its metadata has beside a name and a namespace."""
    about = {k: v for k, v in o["metadata"].items() if k not in {"name", "namespace"}}
    return {**{k: v for k, v in o.items() if k not in {"apiVersion", "kind", "metadata"}},
            **({"metadata": about} if about else {})}  # fmt: skip


def fuzz(
    kyverno: str, rounds: int, seed: int, anchors: str, totals: Counter[str], listed: dict[str, list[Any]],
    record: list[Any] | None = None,
) -> None:  # fmt: skip
    import tempfile

    for n in range(rounds):
        make = Maker(seed + n, anchors)
        rules = []
        for i in range(40):
            body = make.top()
            how = {"anyPattern": [body, make.pattern() or {}]} if make.r.random() < 0.12 else {"pattern": body}
            if "anyPattern" in how and not all(isinstance(p, dict) for p in how["anyPattern"]):
                how = {"pattern": body}
            rules.append({
                "name": f"r{i}", "match": {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]},
                "validate": {"message": "no", **how},
            })  # fmt: skip
        policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"fuzz{seed + n}"},
                  "spec": {"validationFailureAction": "Enforce", "background": True, "rules": rules}}  # fmt: skip
        objects = [{"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": make.metadata(i),
                    **{k: make.value(1) for k in make.r.sample(KEYS, make.r.randint(0, 4))}}
                   for i in range(60)]  # fmt: skip
        with tempfile.TemporaryDirectory() as tmp:
            pp, rp = Path(tmp) / "policy.yaml", Path(tmp) / "resources.yaml"
            pp.write_text(json.dumps(policy), encoding="utf-8")
            rp.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
            told = oracle(kyverno, pp, [rp], None)
        if isinstance(told, str):
            totals["rounds Kyverno gave no report for"] += 1
            listed["no report"].append([f"seed {seed + n}", told])
            continue
        if record is not None:
            name = policy["metadata"]["name"]
            said = [[told.get((name, r["name"], "Probe", "default", o["metadata"]["name"]), "not matched")
                     for o in objects] for r in rules]  # fmt: skip
            bare = [without_names(o) for o in objects]
            record.append({"seed": seed + n, "rules": [r["validate"] for r in rules], "objects": bare, "kyverno": said})
        compiled = {c.rule: c for c in kc.compile_policy(policy, cli=True)}
        for rule in rules:
            c = compiled[rule["name"]]
            if not c.objects:
                totals[f"made-up rules not compiled: {c.refused[:60]}"] += 1
                continue
            totals["made-up rules compiled"] += 1
            for o in objects:
                theirs = told.get((policy["metadata"]["name"], c.rule, "Probe", "default", o["metadata"]["name"]),
                                  "not matched")  # fmt: skip
                mine, why = kc.status(c, vap.Request(o))
                totals["made-up pairs compared"] += 1
                totals[f"made-up pairs where Kyverno said {theirs}"] += 1
                if mine == theirs:
                    continue
                row = [f"seed {seed + n}", json.dumps(rule["validate"]), json.dumps(o), theirs, mine, why[:200]]
                if mine == "undetermined":
                    # kube-noob's own reader does not follow what the API server does with this value. That is said
                    # as "not determined", never as a pass; the cluster job asks a real API server about the same.
                    kind = "cannot say"
                elif theirs in {"fail", "error"} and mine not in {"fail", "error"}:
                    kind = "LET THROUGH"
                elif mine == "fail":
                    kind = "refused more"
                else:
                    kind = "other"
                totals[f"made-up: {kind}"] += 1
                totals[kind] += 1 if kind == "LET THROUGH" else 0
                listed[kind].append(row)


LITERALS: list[Any] = [
    "", "a", "b", "abc", "a*", "*", "?", "1", "0", "5", "1.0", "1e3", "100m", "1Gi", "1h", "60m", "0s", "1-5", "0-2",
    "a-b", "CREATE", "UPDATE", "DELETE", "BACKGROUND", '["a","b"]', '["1"]', "[1]", '"a"', "null", "true", "{}", "!a",
    ">1", " a", 0, 1, 2, 5, 1.5, 1000, 1000000, True, False,
]  # fmt: skip
OPERATORS = ["Equals", "NotEquals", "AnyIn", "AnyNotIn", "Equals", "NotEquals", "AnyIn", "AnyNotIn", "AllIn",
             "AllNotIn", "In", "NotIn", "GreaterThan", "GreaterThanOrEquals", "LessThan", "LessThanOrEquals",
             "DurationGreaterThan", "DurationGreaterThanOrEquals", "DurationLessThan",
             "DurationLessThanOrEquals"]  # fmt: skip


class Conditions:
    """Made-up preconditions and deny conditions: Kyverno's variables over made-up objects, and its operators."""

    def __init__(self, seed: int, old: float = 0) -> None:
        import random

        self.r = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a pair again
        self.old = old  # how often a path begins at the old object
        self.held: list[Any] = []  # values of the objects the rules are held to
        self.within = 0  # how many foreach a condition is inside
        self.named: list[str] = []  # the entries of a context a condition can read

    def expression(self) -> str:
        r, key = self.r, lambda: self.r.choice(KEYS)
        roll = r.random()
        path = ("request.oldObject." if self.old and r.random() < self.old else "request.object.") + key()
        if self.within and r.random() < 0.8:
            path = r.choice(["element", "element", f"element{r.randint(0, self.within - 1)}"])
            path += "." + key() if r.random() < 0.6 else ""
        if self.named and r.random() < 0.5:
            path = r.choice(self.named)
            if r.random() < 0.4:
                return path
        if roll < 0.10:
            return r.choice(["request.operation", "request.operation || 'BACKGROUND'"])
        if roll < 0.35:
            path += r.choice(["", "." + key(), "[0]", "[0]." + key(), "." + key() + "." + key(), "[-1]"])
        elif roll < 0.50:
            path += r.choice([
                "[]", "[]." + key(), "[*]." + key(), "[*]", "[]." + key() + "[]", ".*", ".*." + key(), ".*[]",
                ".*.to_string(@)", "[]." + key() + ".*",
                "[?" + key() + "=='" + r.choice(["a", "1", "b"]) + "']." + key(), "[?" + key() + "]",
                "[?" + key() + " > `1`]." + key(),
            ])  # fmt: skip
        elif roll < 0.58:
            path += r.choice([" > `1`", " == `1`", " != 'a'", " <= `5`", " == request.object." + key()])
        elif roll < 0.63:
            path = "!" + path
        elif roll < 0.68:
            path += " && request.object." + key()
        elif roll < 0.73:
            path += " | [0]"
        elif roll < 0.78:
            path = "request.object.[" + key() + ", " + key() + "]"
        elif roll < 0.81:
            return r.choice(["`5`", "'a'", '`["a", "b"]`', "`null`", "`true`", "`{}`"])
        elif roll < 0.84:
            path = "request.oldObject." + key()
        elif roll < 0.97:
            text, json_ = r.choice(["a", "1", "b"]), r.choice(["1", "true", "[]"])
            path = r.choice([
                f"length({path})", f"{path}.keys(@)", f"{path}.values(@)", f"keys({path}) | length(@)",
                f"contains({path}, '{text}')", f"contains({path}, `{json_}`)", f"{path}.keys(@)[?contains(@, 'a')]",
                f"regex_match('^[a-c]+$', {path})", f"{path}[].regex_match('1', @)", f"length({path}) > `1`",
                f"{path}.values(@)[]", f"regex_match('[0-9', {path})", f"contains(keys({path}), '{key()}')",
                f"length({path}[])",
            ])  # fmt: skip
        if r.random() < 0.15:
            texts = f"to_string({path})"
            path = r.choice([
                f"to_upper({texts})", f"to_lower({path})", texts, f"split({texts}, '{r.choice(['a', '.', '', '0'])}')",
                f"starts_with({texts}, 'a')", f"ends_with({path}, 'c')", f"replace_all({texts}, 'a', 'b')",
                f"trim_prefix({texts}, 'a')", f"to_array({path})", f"not_null({path}, 'x')", f"type({path})",
                f"to_number({path})", f"join('-', {path})", f"join(',', to_array({texts}))", f"sort({path})",
                f"equal_fold({texts}, 'ABC')", f"label_match({path}, request.object.{key()})",
                f"{{ a: {path}, b: 'x' }}", f"{{ a: {path} }}.a", f"split({texts}, 'a')[0]",
            ])  # fmt: skip
        if r.random() < 0.45:
            path += " || " + r.choice(["''", "'a'", "`[]`", "`0`", "`false`", "'1'", "`{}`", "request.object." + key()])
        if r.random() < 0.04:
            inner = self.expression()
            path = r.choice([
                f"request.object.{key()}[?{key()} == '{{{{ {inner} }}}}']", f"'{{{{ {inner} }}}}-x'",
                f"contains(request.object.{key()}, '{{{{{inner}}}}}')",
                f'request.object.{key()}."{{{{{inner}}}}}"', f'request.object."{{{{ {inner} }}}}".{key()}',
            ])  # fmt: skip
        return path

    def literal(self) -> Any:
        roll = self.r.random()
        if self.held and self.r.random() < 0.25:
            return self.near()
        if roll < 0.2:
            return [self.r.choice(LITERALS) for _ in range(self.r.randint(0, 3))]
        if roll < 0.24:
            return {k: self.r.choice(LITERALS) for k in self.r.sample(KEYS, self.r.randint(0, 2))}
        return self.r.choice(LITERALS)

    def near(self) -> Any:
        """What some object really holds, whole or in part, or a list of it: what a policy is written to find."""
        r = self.r
        value = r.choice(self.held)
        for _ in range(2):
            if isinstance(value, dict) and value and r.random() < 0.3:
                value = r.choice(list(value.values()))
            elif isinstance(value, list) and value and r.random() < 0.3:
                value = r.choice(value)
        if value is None:
            return "null"
        return [value] if r.random() < 0.3 else value

    def side(self, variable: float) -> Any:
        roll = self.r.random()
        if roll >= variable:
            return self.literal()
        whole = "{{ " + self.expression() + " }}"
        if roll < variable * 0.1:
            return self.r.choice([f"{whole}*", f"a{whole}", f"{whole}-{whole}", f"*{whole}", f"{whole}/*"])
        return [whole, self.r.choice(["a", "1", "*", "a*"])] if roll < variable * 0.15 else whole

    def context(self, prefix: str) -> list[Obj]:
        """Entries of a context: what a path finds in the request or in a value, with a default or without."""
        out: list[Obj] = []
        for i in range(self.r.choice([1, 1, 2, 3])):
            entry: Obj = {}
            how = self.r.random()
            if how < 0.8:
                entry["jmesPath"] = self.expression()
            if how > 0.65:
                entry["value"] = self.side(0.4)
                if how < 0.8:
                    entry["jmesPath"] = self.r.choice(["@", "a", "[0]", "a.b", "[]", "length(@)", "b || 'x'", "[?a]"])
            if self.r.random() < 0.45:
                entry["default"] = self.side(0.15)
            out.append({"name": f"{prefix}{i}", "variable": entry})
            self.named.append(f"{prefix}{i}")
        return out

    def condition(self) -> Obj:
        made = {"key": self.side(0.85), "operator": self.r.choice(OPERATORS), "value": self.side(0.2)}
        if isinstance(made["key"], str) and made["key"].replace(" ", "") == "{{request.operation}}":
            # Kyverno's check of a policy takes only an operation as the value of this one key.
            made["value"] = self.r.choice(["CREATE", "UPDATE", ["CREATE", "DELETE"], ["UPDATE"], "DELETE"])
        return made

    def block(self) -> Any:
        def some() -> list[Obj]:
            n = self.r.randint(0, 3) if self.r.random() < 0.15 else self.r.randint(1, 2)
            return [self.condition() for _ in range(n)]

        roll = self.r.random()
        if roll < 0.35:
            return {"any": some()}
        if roll < 0.7:
            return {"all": some()}
        return {"any": some(), "all": some()} if roll < 0.9 else some()

    def filled(self, body: Any) -> Any:
        """The pattern, one time in four with variables among its texts."""
        if self.r.random() < 0.75:
            return body

        def walk(part: Any) -> Any:
            if isinstance(part, dict):
                return {k: walk(v) for k, v in part.items()}
            if isinstance(part, list):
                return [walk(v) for v in part]
            if self.r.random() < 0.4:
                return self.r.choice(["{{ %s }}", "{{ %s }}", "{{ %s }}", "a{{ %s }}", "{{ %s }}*"]) % self.expression()
            return part

        return walk(body)

    def loop(self, patterns: Maker) -> Obj:
        """One foreach: over a list of the object or what is no list, holding each element to one thing."""
        r, key = self.r, lambda: self.r.choice(KEYS)
        path = ("element." if self.within and r.random() < 0.7 else "request.object.") + key()
        path += r.choice(["", "", "", "[]", "." + key(), "[]." + key(), "[?" + key() + "]", " || `[]`", ".values(@)[]"])
        made: Obj = {
            "list": path if r.random() < 0.95 else r.choice(["`[1, 2]`", "request.object", "request.operation"])
        }
        self.within += 1
        before = list(self.named)
        if r.random() < 0.2:
            made["context"] = self.context("abc"[self.within - 1] + "loop")
        if r.random() < 0.3:
            made["preconditions"] = {r.choice(["any", "all"]): [self.condition()]}
        if r.random() < 0.15:
            made["elementScope"] = r.random() < 0.5
        roll = r.random()
        if roll < 0.6:
            made["deny"] = {"conditions": self.block()}
        elif roll < 0.9:
            body = self.filled(patterns.top())
            made["pattern" if r.random() < 0.8 else "anyPattern"] = body
            if "anyPattern" in made:
                made["anyPattern"] = [body]
        else:
            made["foreach"] = [self.loop(patterns)] if self.within < 3 else []
        self.within -= 1
        self.named = before
        return made

    def exception(self, policy: str, rule: Obj) -> Obj:
        """A made-up exception for a rule: which objects it is for, and at times under which conditions."""
        r = self.r

        def block() -> Obj:
            about: Obj = {"kinds": [r.choice(["kn.test/v1/Probe", "kn.test/v1/Probe", "Probe", "Pod", "*/Pro?e"])]}
            for word, some in (("names", ["o1*", "o2", "o?", "*3*"]), ("namespaces", ["def*", "other"])):
                if r.random() < 0.4:
                    about[word] = r.sample(some, r.choice([1, 2]))
            if r.random() < 0.3:
                about["annotations"] = {r.choice(["x.io/a", "x.io/*", "y"]): r.choice(["a", "a*", "?*"])}
            if r.random() < 0.3:
                about["selector"] = {"matchLabels": {r.choice(["x.io/a", "y"]): r.choice(["a", "b", "true"])}}
            if r.random() < 0.15:  # Kyverno reads these of a rule, and not of an exception
                about["operations"] = r.choice([["UPDATE"], ["CREATE"], ["DELETE", "CONNECT"]])
            if r.random() < 0.1:
                about["namespaceSelector"] = {"matchLabels": {"y": "a"}}
            return {"resources": about}

        some = [block() for _ in range(r.choice([1, 1, 2]))]
        spec: Obj = {"exceptions": [{"policyName": policy, "ruleNames": [r.choice([rule["name"], "r*", "r*", "x"])]}],
                     "match": {r.choice(["any", "any", "all"]): some}}  # fmt: skip
        if r.random() < 0.6:
            asked = self.block()
            asked = asked if isinstance(asked, dict) else {"all": asked}
            # One exception with an operator that is only for rules, and Kyverno's command line reads none of them.
            for one in [c for part in asked.values() for c in part]:
                one["operator"] = {"In": "AnyIn", "NotIn": "AnyNotIn", "Equal": "Equals", "NotEqual": "NotEquals"}.get(
                    one["operator"], one["operator"]
                )
            spec["conditions"] = asked
        return {"apiVersion": "kyverno.io/v2", "kind": "PolicyException",
                "metadata": {"name": f"e-{policy}", "namespace": "default"}, "spec": spec}  # fmt: skip

    def rule(self, name: str, patterns: Maker) -> Obj:
        rule: Obj = {"name": name, "match": {"any": [{"resources": {"kinds": ["kn.test/v1/Probe"]}}]}}
        self.named = []
        if self.r.random() < 0.3:
            rule["context"] = self.context("var")
        if self.r.random() < 0.3:
            loops = [self.loop(patterns) for _ in range(self.r.choice([1, 1, 2, 3]))]
            rule["validate"] = {"message": "no", "foreach": loops}
            if self.r.random() < 0.15:
                rule["preconditions"] = self.block()
        elif self.r.random() < 0.7:
            rule["validate"] = {"message": "no", "deny": {"conditions": self.block()} if self.r.random() < 0.95 else {}}
            if self.r.random() < 0.2:
                rule["preconditions"] = self.block()
        else:
            body = self.filled(patterns.top())
            if self.r.random() < 0.7:
                rule["preconditions"] = self.block()
            rule["validate"] = {"message": "no", "pattern": body}
        return rule


def held_by(objects: list[Obj]) -> list[Any]:
    return [o[k] for o in objects for k in KEYS if k in o]


def judge(theirs: str, mine: str, why: str) -> str:
    """What a pair comes to: the only one that lets a request through is LET THROUGH."""
    if mine == theirs:
        return "same"
    if mine == "undetermined":
        return "cannot say"  # kube-noob's own reader does not follow the value, and says so
    if theirs in {"fail", "error"} and mine not in {"fail", "error"}:
        return "LET THROUGH"
    if mine in {"fail", "error"} and "cannot tell" in why:
        return "refused more"
    return "other"


def shown_too_little(totals: Counter[str], what: str) -> list[str]:
    """Why a run of made-up pairs shows nothing, or shows a difference nobody meant."""
    pairs = totals[f"{what} pairs compared"]
    told = {k: totals[f"{what} pairs: {k}"] for k in ("same", "cannot say", "refused more", "LET THROUGH", "other")}
    out = [f"0 {what} pairs where Kyverno said {word}" for word in ("pass", "fail", "skip", "error")
           if not totals[f"{what} pairs where Kyverno said {word}"]]  # fmt: skip
    if not pairs or told["same"] < 0.9 * pairs:
        out.append(f"{told['same']} of {pairs} {what} pairs answered as Kyverno does, where nine in ten are asked for")
    if told["LET THROUGH"] or told["other"]:
        out.append(f"{told['LET THROUGH']} {what} pairs let through, and {told['other']} refused for no stated reason")
    if totals[f"{what} rules compiled"] < 0.5 * totals[f"{what} rules"]:
        out.append(f"{totals[f'{what} rules compiled']} of {totals[f'{what} rules']} {what} rules compiled")
    return out


def fuzz_operations(
    kyverno: str, rounds: int, seed: int, totals: Counter[str], listed: dict[str, list[Any]],
    record: list[Any] | None = None,
) -> None:  # fmt: skip
    """The same made-up rules on an object that is updated and on one that is deleted, enforced and audited.

    ``kyverno apply`` only creates. ``kyverno test`` takes the operation from its values file: an object that is
    updated is then its own old one, and one that is deleted is the old one alone."""
    import tempfile

    what = "made-up operation"
    for n in range(rounds):
        make, patterns = Conditions(seed + n, old=0.5), Maker(seed + n, "=,X,<,(),^,plain")
        objects = [{"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": patterns.metadata(i),
                    **{k: patterns.value(1) for k in patterns.r.sample(KEYS, patterns.r.randint(0, 4))}}
                   for i in range(25)]  # fmt: skip
        make.held = held_by(objects)
        rules = [make.rule("r", patterns) for _ in range(30)]
        for rule in rules:
            if make.r.random() < 0.5:  # a rule without preconditions, whose failure before the update is asked for
                rule.pop("preconditions", None)
        action = {f"c{i}": make.r.choice(["Enforce", "Enforce", "Audit"]) for i in range(len(rules))}
        policies = [{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"c{i}"},
                     "spec": {"validationFailureAction": action[f"c{i}"], "background": False, "rules": [rule]}}
                    for i, rule in enumerate(rules)]  # fmt: skip
        said: dict[str, dict[tuple[str, str], str]] = {}
        for operation in ("UPDATE", "DELETE"):
            with tempfile.TemporaryDirectory() as tmp:
                said[operation] = ask_test(kyverno, Path(tmp), policies, objects, operation)
        kept = []
        for policy in policies:
            name = policy["metadata"]["name"]
            rows = {op: [answers.get((name, o["metadata"]["name"])) for o in objects] for op, answers in said.items()}
            if not any(any(row) for row in rows.values()):
                totals[f"{what} rules Kyverno does not take"] += 1
                continue
            totals[f"{what} rules"] += 1
            c = kc.compile_policy(policy, cli=True)[0]
            rule = policy["spec"]["rules"][0]
            own = {k: rule[k] for k in ("context", "preconditions", "validate") if k in rule}
            kept.append({"action": action[name], **own, "kyverno": rows})
            if not c.objects:
                continue
            totals[f"{what} rules compiled"] += 1
            for operation, row in rows.items():
                for o, theirs in zip(objects, row, strict=True):
                    if theirs is None:
                        continue
                    mine, why = kc.status(c, kc.test_request(o, operation, None))
                    kind = judge(theirs, mine, why)
                    if kind == "other" and (operation, theirs, mine) == ("UPDATE", "skip", "fail"):
                        # An old object that holds the words Kyverno tells a skip by is taken not to have failed.
                        kind = "refused more" if "anchor" in json.dumps(o) else kind
                    totals[f"{what} pairs compared"] += 1
                    totals[f"{what} pairs where Kyverno said {theirs}"] += 1
                    totals[f"{what} pairs: {kind}"] += 1
                    totals[kind] += 1 if kind == "LET THROUGH" else 0
                    if kind != "same":
                        row_ = [f"seed {seed + n}", operation, action[name], json.dumps(rule), json.dumps(o)]
                        listed[kind].append([*row_, theirs, mine, why[:200]])
        if record is not None:
            bare = [without_names(o) for o in objects]
            record.append({"seed": seed + n, "rules": kept, "objects": bare})


def ask_test(
    kyverno: str, where: Path, policies: list[Obj], objects: list[Obj], operation: str
) -> dict[tuple[str, str], str]:
    """By policy and object, what ``kyverno test`` got: a status, or "not matched" where it leaves the object out."""
    import re

    (where / "policy.yaml").write_text("\n---\n".join(json.dumps(p) for p in policies), encoding="utf-8")
    (where / "resources.yaml").write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
    values = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Values", "metadata": {"name": "v"},
              "globalValues": {"request.operation": operation}}  # fmt: skip
    (where / "values.yaml").write_text(json.dumps(values), encoding="utf-8")
    expected = [{"policy": p["metadata"]["name"], "rule": "r", "kind": o["kind"], "resources": [o["metadata"]["name"]],
                 "result": "pass"} for p in policies for o in objects]  # fmt: skip
    test = {"apiVersion": "cli.kyverno.io/v1alpha1", "kind": "Test", "metadata": {"name": "t"}, "results": expected,
            "policies": ["policy.yaml"], "resources": ["resources.yaml"], "variables": "values.yaml"}  # fmt: skip
    (where / "kyverno-test.yaml").write_text(json.dumps(test), encoding="utf-8")
    asked = [kyverno, "test", str(where), "--detailed-results", "--remove-color", "--output-format", "json"]
    ran = subprocess.run(asked, capture_output=True, text=True, timeout=300, check=False)
    start = ran.stdout.find("\n[\n")
    if start < 0:
        if len(policies) == 1:
            return {}  # one rule can make Kyverno's command line fall over, or is not taken by it
        half = len(policies) // 2
        return {**ask_test(kyverno, where, policies[:half], objects, operation),
                **ask_test(kyverno, where, policies[half:], objects, operation)}  # fmt: skip
    out = {}
    for row in json.JSONDecoder().raw_decode(ran.stdout[start + 1 :])[0]:
        reason, got = str(row["REASON"]), re.search(r"got (\w+)", str(row["REASON"]))
        if got or reason in {"Ok", "Excluded"}:
            word = got.group(1) if got else "pass" if reason == "Ok" else "not matched"
            out[str(row["POLICY"]), str(row["RESOURCE"]).rsplit("/", 1)[-1]] = word
    return out


def fuzz_conditions(
    kyverno: str, rounds: int, seed: int, totals: Counter[str], listed: dict[str, list[Any]],
    record: list[Any] | None = None, excepted: bool = False,
) -> None:  # fmt: skip
    """Made-up rules with preconditions and deny conditions, and with ``excepted`` an exception for each. Each rule is
    a policy of its own, because Kyverno's command line leaves out a whole policy for one rule it does not take."""
    import re
    import tempfile

    for n in range(rounds):
        make, patterns = Conditions(seed + n), Maker(seed + n, "=,X,<,(),^,plain")
        objects = [{"apiVersion": "kn.test/v1", "kind": "Probe", "metadata": patterns.metadata(i),
                    **{k: patterns.value(1) for k in patterns.r.sample(KEYS, patterns.r.randint(0, 4))}}
                   for i in range(60)]  # fmt: skip
        make.held = held_by(objects)
        rules = [make.rule(f"r{i}", patterns) for i in range(40)]
        policies = [{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"c{seed + n}-{i}"},
                     "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [rule]}}
                    for i, rule in enumerate(rules)]  # fmt: skip
        exceptions = [make.exception(p["metadata"]["name"], p["spec"]["rules"][0]) for p in policies if excepted]
        fell: set[str] = set()
        with tempfile.TemporaryDirectory() as tmp:
            pp, rp = Path(tmp) / "policy.yaml", Path(tmp) / "resources.yaml"
            rp.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
            ep = Path(tmp) / "exceptions.yaml"
            ep.write_text("\n---\n".join(json.dumps(e) for e in exceptions), encoding="utf-8")

            def ask(some: list[Obj], pp: Path = pp, rp: Path = rp, ep: Path = ep) -> tuple[dict[Key, str] | str, str]:
                pp.write_text("\n---\n".join(json.dumps(p) for p in some), encoding="utf-8")
                shown = subprocess.run([kyverno, "apply", str(pp), "--resource", str(rp)], capture_output=True,
                                       text=True, timeout=300, check=False).stdout  # fmt: skip
                return oracle(kyverno, pp, [rp], None, ep if excepted else None), shown

            told, said = ask(policies)
            if isinstance(told, str):
                # One rule can make Kyverno's command line fall over, and it then says nothing of the other 39.
                told, said = {}, ""
                for policy in policies:
                    one, shown = ask([policy])
                    if isinstance(one, str):
                        fell.add(policy["metadata"]["name"])
                        totals["made-up conditions Kyverno's command line falls over on"] += 1
                        listed["no report"].append([f"seed {seed + n}", json.dumps(policy["spec"]["rules"][0]), one])
                    else:
                        told.update(one)
                        said += shown
        # The policies Kyverno's own check does not take: it names them, and no cluster would have run them.
        refused = set(re.findall(r"^\d+\. (c\d+-\d+): ", said, re.MULTILINE))
        kept = []
        for policy, rule in zip(policies, rules, strict=True):
            name = policy["metadata"]["name"]
            c = kc.compile_policy(policy, cli=True, exceptions=exceptions)[0]
            if name in fell:
                continue
            if name in refused:
                totals["made-up conditions Kyverno does not take" + (", and yet compiled" if c.objects else "")] += 1
                if c.objects:
                    listed["other"].append([f"seed {seed + n}", "compiled though Kyverno does not take it",
                                            json.dumps(rule)])  # fmt: skip
                continue
            theirs_row = [
                told.get((name, c.rule, "Probe", "default", o["metadata"]["name"]), "not matched") for o in objects
            ]
            its_own = [e["spec"] for e in exceptions if e["metadata"]["name"] == f"e-{name}"]
            kept.append({k: rule[k] for k in ("context", "preconditions", "validate") if k in rule}
                        | ({"exception": {k: v for k, v in its_own[0].items() if k != "exceptions"},
                            "ruleNames": its_own[0]["exceptions"][0]["ruleNames"]} if its_own else {})
                        | {"rule": c.rule, "kyverno": theirs_row})  # fmt: skip
            totals["made-up condition rules"] += 1
            if not c.objects:
                totals[f"made-up conditions not compiled: {c.refused[:60]}"] += 1
                continue
            totals["made-up condition rules compiled"] += 1
            for o, theirs in zip(objects, theirs_row, strict=True):
                mine, why = kc.status(c, vap.Request(o))
                kind = judge(theirs, mine, why)
                totals["made-up condition pairs compared"] += 1
                totals[f"made-up condition pairs where Kyverno said {theirs}"] += 1
                totals[f"made-up condition pairs: {kind}"] += 1
                totals[kind] += 1 if kind == "LET THROUGH" else 0
                if kind != "same":
                    row = [
                        f"seed {seed + n}",
                        json.dumps(rule),
                        json.dumps(o),
                        theirs,
                        mine,
                        why[:200],
                        *map(json.dumps, its_own),
                    ]
                    listed[kind].append(row)  # fmt: skip
        if record is not None:
            bare = [without_names(o) for o in objects]
            record.append({"seed": seed + n, "rules": kept, "objects": bare})


# -- the Pod Security Standards ----------------------------------------------------------------------------------------

_APPARMOR = "container.apparmor.security.beta.kubernetes.io/"
_SECCOMP = "container.seccomp.security.alpha.kubernetes.io/"
#: For each control a policy can name: the fields it reads, on the pod and in a container, and values worth excluding.
STANDARDS: dict[str, tuple[list[str], list[str], list[str]]] = {
    "HostProcess": (["spec.securityContext.windowsOptions.hostProcess"],
                    ["securityContext.windowsOptions.hostProcess"], ["true", "false", "t*"]),
    "Host Namespaces": (["spec.hostNetwork", "spec.hostPID", "spec.hostIPC"], [], ["true", "false", "*"]),
    "Privileged Containers": ([], ["securityContext.privileged"], ["true", "false", "tru?"]),
    "Capabilities": ([], ["securityContext.capabilities.add", "securityContext.capabilities.drop"],
                     ["NET_ADMIN", "SYS_*", "KILL", "*", "CHOWN", "NET_*"]),
    "HostPath Volumes": (["spec.volumes[*].hostPath"], [], ["/var/*", "/etc", "/", "*"]),
    "Host Ports": ([], ["ports[*].hostPort"], ["80", "443", "8*", "?0", "*"]),
    "AppArmor": (["spec.securityContext.appArmorProfile.type", "metadata.annotations",
                  f"metadata.annotations[{_APPARMOR}app*]", f"metadata.annotations[{_APPARMOR}web]",
                  f"metadata.annotations[{_APPARMOR}app1]"],
                 ["securityContext.appArmorProfile.type"], ["Unconfined", "unconfined", "*", "local*"]),
    "SELinux": ([f"spec.securityContext.seLinuxOptions.{part}" for part in ("type", "user", "role")],
                [f"securityContext.seLinuxOptions.{part}" for part in ("type", "user", "role")],
                ["spc_t", "sys*", "container_engine_t", "*"]),
    "/proc Mount Type": ([], ["securityContext.procMount"], ["Unmasked", "Un*", "Default"]),
    "Seccomp": (["spec.securityContext.seccompProfile.type", "spec.containers[*].securityContext.seccompProfile.type"],
                ["securityContext.seccompProfile.type"], ["Unconfined", "Un*", "Localhost", "*"]),
    "Sysctls": (["spec.securityContext.sysctls[*].name"], [],
                ["kernel.msgmax", "kernel.*", "net.core.somaxconn", "net.*", "*"]),
    "Volume Types": (["spec.volumes[*].hostPath", "spec.volumes[*].nfs", "spec.volumes[*].iscsi",
                      "spec.volumes[*].unknown", "spec.volumes[*]"], [], ["x", "*"]),
    "Privilege Escalation": ([], ["securityContext.allowPrivilegeEscalation"], ["true", "nil", "false", "*"]),
    "Running as Non-root": (["spec.securityContext.runAsNonRoot", "spec.containers[*].securityContext.runAsNonRoot"],
                            ["securityContext.runAsNonRoot"], ["false", "true", "*"]),
    "Running as Non-root user": (["spec.securityContext.runAsUser"], ["securityContext.runAsUser"], ["0", "1000", "*"]),
}  # fmt: skip
_ONLY_IMAGES = {"Capabilities", "Privileged Containers", "Host Ports", "/proc Mount Type", "Privilege Escalation"}
_NO_IMAGES = {"Host Namespaces", "HostPath Volumes", "Sysctls", "Volume Types"}
_RESTRICTED = {"Volume Types", "Privilege Escalation", "Running as Non-root", "Running as Non-root user"}
#: What Kyverno's message calls each control, and the names of the policy's variables for it.
REASON_OF = {
    "privileged": ["privileged"], "hostPort": ["hostPorts"], "procMount": ["procMount"],
    "non-default capabilities": ["capabilitiesBaseline"], "hostProcess": ["windowsHostProcess"],
    "seLinuxOptions": ["seLinuxOptions"], "host namespaces": ["hostNamespaces"],
    "hostPath volumes": ["hostPathVolumes"], "forbidden sysctls": ["sysctls"],
    "forbidden AppArmor profile": ["appArmorProfile"], "forbidden AppArmor profiles": ["appArmorProfile"],
    "seccompProfile": ["seccompBaseline", "seccompRestricted"], "probe or lifecycle host": ["hostProbes"],
    "restricted volume types": ["restrictedVolumes"], "allowPrivilegeEscalation != false": ["allowPrivilegeEscalation"],
    "unrestricted capabilities": ["capabilitiesRestricted"], "runAsNonRoot != true": ["runAsNonRoot"],
    "runAsUser=0": ["runAsUser"],
}  # fmt: skip
#: A record keeps one letter for what Kyverno said of an object, and a point where it was not asked.
WORDS = {"pass": "p", "fail": "f", "skip": "s", "error": "e", "not matched": "n", None: "."}
IMAGES = ["nginx", "nginx:1.27", "ghcr.io/x/app:1", "redis:7", "busybox", "docker.io/library/redis"]
PATTERNS_OF_IMAGES = ["nginx*", "nginx", "*", "redis*", "*/x/*", "busybox", "*redis:?", "none", "ghcr.io/x/app:1"]


class Pods:
    """Made-up ``podSecurity`` rules, and made-up pods that meet the standards but for a control or two.

    The rules of a round and its pods are drawn to the same few controls, so that what a rule leaves out is there."""

    def __init__(self, seed: int, versions: list[str | None] | None = None) -> None:
        import random

        self.r = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a pair again
        self.versions = versions or [None, "latest", "latest", *(f"v1.{n}" for n in range(19, 33))]
        self.drawn = self.r.sample(sorted(STANDARDS), 5)

    def control(self) -> str:
        return self.r.choice(self.drawn if self.r.random() < 0.8 else sorted(STANDARDS))

    # -- rules

    def exclude(self, level: str | None) -> Obj:
        r, control = self.r, self.control()
        while level == "baseline" and control in _RESTRICTED:
            control = r.choice(sorted(STANDARDS))
        of_pod, of_container, values = STANDARDS[control]
        made: Obj = {"controlName": control}
        images = control in _ONLY_IMAGES or (control not in _NO_IMAGES and r.random() < 0.55)
        if images:
            made["images"] = [r.choice(PATTERNS_OF_IMAGES) for _ in range(r.choice([1, 1, 2, 3]))]
        if r.random() < 0.5:
            paths = [f"spec.{r.choice(['containers', 'containers', 'initContainers', 'ephemeralContainers'])}[*].{p}"
                     for p in of_container] if images else of_pod  # fmt: skip
            every = [p for a, b, _ in STANDARDS.values() for p in [*a, *(f"spec.containers[*].{q}" for q in b)]]
            made["restrictedField"] = r.choice(paths if r.random() < 0.9 else every)
            made["values"] = [r.choice(values) for _ in range(r.choice([1, 1, 2]))]
            if r.random() < 0.1:
                made["values"] = [r.choice(["nothing", "", "*", "?*"])]
        return made

    def exception(self, policy: Obj, objects: list[Obj]) -> Obj:
        """An exception for some of the objects: from the whole rule, or from the controls it names."""
        r = self.r
        rule = policy["spec"]["rules"][0]
        named = r.sample([str(o["metadata"]["name"]) for o in objects], len(objects) * 2 // 3)
        spec: Obj = {
            "exceptions": [{"policyName": policy["metadata"]["name"], "ruleNames": ["*"]}],
            "match": {"any": [{"resources": {"kinds": ["*"], "names": named}}]},
        }
        if r.random() < 0.8:
            level = rule["validate"]["podSecurity"].get("level")
            spec["podSecurity"] = [self.exclude(level) for _ in range(r.choice([1, 2, 3, 6]))]
        about = {"name": f"e-{policy['metadata']['name']}", "namespace": "default"}
        return {"apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": about, "spec": spec}

    def standard(self) -> Obj:
        r = self.r
        level = r.choice(["baseline"] * 6 + ["restricted"] * 10 + ["privileged", None])
        made: Obj = {} if level is None else {"level": level}
        version = r.choice(self.versions)
        if version is not None or level is None:
            made["version"] = version or "latest"
        excludes = [self.exclude(level) for _ in range(r.choice([0, 1, 1, 2, 2, 3, 4]))]
        if excludes and r.random() < 0.3:  # a second exclude of the same control, as the documentation has it
            again = self.exclude(level)
            excludes.insert(r.randint(0, len(excludes)), again)
            if r.random() < 0.6 and excludes[0]["controlName"] not in _ONLY_IMAGES | _NO_IMAGES:
                excludes.append({"controlName": excludes[0]["controlName"], "images": [r.choice(PATTERNS_OF_IMAGES)]})
                excludes.insert(0, {"controlName": excludes[0]["controlName"]})
        if excludes:
            made["exclude"] = excludes
        return made

    def rule(self) -> Obj:
        r = self.r
        kinds = r.choice([["Pod"]] * 12 + [["Pod", "Deployment", "CronJob"], ["Deployment", "StatefulSet"], ["CronJob"],
                                          ["apps/v1/Deployment", "Pod", "v1/Service"], ["Job", "Service"]])  # fmt: skip
        rule: Obj = {"name": "r", "match": {"any": [{"resources": {"kinds": kinds}}]},
                     "validate": {"podSecurity": self.standard()}}  # fmt: skip
        if r.random() < 0.5:
            rule["validate"]["message"] = "no"
        if r.random() < 0.1:
            by = r.choice([{"names": ["o1*"]}, {"namespaces": ["other"]}, {"selector": {"matchLabels": {"app": "a"}}}])
            rule["exclude"] = {"any": [{"resources": {"kinds": kinds, **by}}]}
        if r.random() < 0.12:
            key, value = r.choice([
                ("{{ request.object.metadata.labels.app || '' }}", "a"), ("{{ request.object.metadata.name }}", "o*"),
                ("{{ request.object.metadata.labels.app }}", "a"), ("{{ request.operation }}", "CREATE"),
                ("{{ kind }}", "Pod"),
            ])  # fmt: skip
            if "kind" in key:
                rule["context"] = [{"name": "kind", "variable": {"jmesPath": "request.object.kind"}}]
            rule["preconditions"] = {"all": [{"key": key, "operator": r.choice(["Equals", "NotEquals"]),
                                              "value": value}]}  # fmt: skip
            if "operation" in key:
                rule["preconditions"]["all"][0]["operator"] = "Equals"
        if r.random() < 0.15:
            rule["validate"]["allowExistingViolations"] = False
        if r.random() < 0.2:
            rule["validate"]["failureAction"] = r.choice(["Enforce", "Audit"])
        return rule

    def policies(self, many: int) -> list[Obj]:
        return [{"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": f"p{i}"},
                 "spec": {"validationFailureAction": self.r.choice(["Enforce", "Enforce", "Audit"]),
                          "background": False, "rules": [self.rule()]}} for i in range(many)]  # fmt: skip

    # -- pods

    def pod(self) -> tuple[Obj, dict[str, Any]]:
        """The spec of a pod, and its annotations."""
        r = self.r
        spec: Obj = {"securityContext": {}}
        annotations: dict[str, Any] = {}
        names = r.sample(["app1", "app2", "web", "db", "side", "x3", "fake"], 6)
        for where, many in (("initContainers", [0, 0, 1, 2]), ("containers", [1, 1, 2, 3]),
                            ("ephemeralContainers", [0, 0, 0, 1])):  # fmt: skip
            made = [{"name": names.pop(), "image": r.choice(IMAGES),
                     "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}}
                    for _ in range(min(r.choice(many), len(names)))]  # fmt: skip
            if made:
                spec[where] = made
        for key, value in (("runAsNonRoot", True), ("seccompProfile", {"type": "RuntimeDefault"})):
            for c in [spec] if r.random() < 0.7 else self._containers(spec):
                c["securityContext"][key] = json.loads(json.dumps(value))
        for control in {self.control() for _ in range(r.choice([0, 1, 1, 1, 2, 2, 3]))}:
            self.broken(control, spec, annotations)
        if r.random() < 0.08:
            self.hosted(spec)
        if r.random() < 0.08:
            spec["os"] = {"name": r.choice(["windows", "windows", "linux"])}
        if r.random() < 0.1:
            spec["hostUsers"] = r.choice([False, False, True])
        return spec, annotations

    @staticmethod
    def _containers(spec: Obj) -> list[Obj]:
        return [c for where in ("initContainers", "containers", "ephemeralContainers") for c in spec.get(where) or []]

    def broken(self, control: str, spec: Obj, annotations: dict[str, Any]) -> None:
        """One control is broken, or nearly: a value the standards allow is among those drawn from."""
        r = self.r
        every = self._containers(spec)
        some = [c["securityContext"] for c in every if r.random() < 0.6] or [every[0]["securityContext"]]
        places = [spec["securityContext"], *some] if r.random() < 0.4 else [spec["securityContext"]] \
            if r.random() < 0.4 else some  # fmt: skip
        if control == "HostProcess":
            for p in places:
                p["windowsOptions"] = {"hostProcess": r.choice([True, True, False])}
        elif control == "Host Namespaces":
            for key in r.sample(["hostNetwork", "hostPID", "hostIPC"], r.choice([1, 1, 2])):
                spec[key] = r.choice([True, True, False])
        elif control == "Privileged Containers":
            for p in some:
                p["privileged"] = r.choice([True, True, False])
        elif control == "Capabilities":
            for p in some:
                p["capabilities"] = r.choice([
                    {"drop": ["ALL"], "add": r.sample(["NET_ADMIN", "SYS_TIME", "SYS_ADMIN", "CHOWN", "KILL",
                                                       "NET_BIND_SERVICE", "all"], r.choice([1, 1, 2, 3]))},
                    {"drop": r.choice([["KILL"], ["NET_RAW", "KILL"], ["ALL", "KILL"], ["all"], []])}, {},
                    {"add": ["CHOWN"]}, {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
                ])  # fmt: skip
        elif control in {"HostPath Volumes", "Volume Types"}:
            of = [{"hostPath": {"path": "/var/log"}}, {"hostPath": {"path": "/etc"}}, {"hostPath": {"path": "/"}},
                  {"emptyDir": {}}, {"nfs": {"server": "n", "path": "/"}}, {},
                  {"iscsi": {"targetPortal": "a:1", "iqn": "iqn.2001-04.com.example:s", "lun": 0}},
                  {"secret": {"secretName": "s"}}, {"image": {"reference": "x"}}, {"csi": {"driver": "d"}},
                  {"rbd": {"monitors": ["a"], "image": "i"}}, {"photonPersistentDisk": {"pdID": "p"}},
                  {"ephemeral": {}}, {"flexVolume": {"driver": "f"}}]  # fmt: skip
            of = [v for v in of if "hostPath" in v or r.random() < 0.3] if control == "HostPath Volumes" else of
            spec["volumes"] = [{"name": f"v{i}", **json.loads(json.dumps(r.choice(of)))}
                               for i in range(r.choice([1, 1, 2, 3]))]  # fmt: skip
        elif control == "Host Ports":
            for c in every:
                if r.random() < 0.6:
                    c["ports"] = [{"containerPort": 80 + i, "hostPort": r.choice([80, 443, 8080, 90, 0])}
                                  for i in range(r.choice([1, 2, 2, 3]))]  # fmt: skip
        elif control == "AppArmor":
            if r.random() < 0.5:
                for p in places:
                    p["appArmorProfile"] = {"type": r.choice(["Unconfined", "Unconfined", "Localhost", "", "odd"])}
            else:
                for name in r.sample(["app1", "app2", "app12", "web", "db", "gone"], r.choice([1, 2, 3])):
                    annotations[_APPARMOR + name] = r.choice(["unconfined", "unconfined", "runtime/default",
                                                              "localhost/a", "", "local"])  # fmt: skip
        elif control == "SELinux":
            for p in places:
                of_selinux = {"type": ["spc_t", "container_t", "container_engine_t", "", "container_init_t"],
                              "user": ["system_u", "sysadm_u", ""], "role": ["sysadm_r", ""]}  # fmt: skip
                p["seLinuxOptions"] = {k: r.choice(v) for k, v in of_selinux.items() if r.random() < 0.5}
        elif control == "/proc Mount Type":
            for p in some:
                p["procMount"] = r.choice(["Unmasked", "Unmasked", "Default", ""])
        elif control == "Seccomp":
            if r.random() < 0.5:
                for c in [spec, *every]:
                    c["securityContext"].pop("seccompProfile", None)
            for p in places if r.random() < 0.7 else []:
                p["seccompProfile"] = {
                    "type": r.choice(["Unconfined", "Unconfined", "Localhost", "RuntimeDefault", ""])
                }
            for c in every:
                if r.random() < 0.2:
                    annotations[_SECCOMP + c["name"]] = r.choice(["unconfined", "runtime/default", "localhost/x", ""])
            if r.random() < 0.2:
                pod = "seccomp.security.alpha.kubernetes.io/pod"
                annotations[pod] = r.choice(["unconfined", "docker/default", "Unconfined", ""])
        elif control == "Sysctls":
            of_kernel = ["kernel.msgmax", "kernel.sem", "net.core.somaxconn", "kernel.shm_rmid_forced",
                         "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_fin_timeout",
                         "net.ipv4.tcp_rmem"]  # fmt: skip
            some_ = r.sample(of_kernel, r.choice([1, 2, 3]))
            spec["securityContext"]["sysctls"] = [{"name": n, "value": "1"} for n in some_]
        elif control == "Privilege Escalation":
            for c in every:
                if r.random() < 0.6:
                    how = r.random()
                    if how < 0.4:
                        c["securityContext"]["allowPrivilegeEscalation"] = True
                    elif how < 0.8:
                        c["securityContext"].pop("allowPrivilegeEscalation", None)
                    else:
                        del c["securityContext"]
                        c["securityContext"] = {} if r.random() < 0.3 else None
        elif control == "Running as Non-root":
            if r.random() < 0.6:
                for c in [spec, *every]:
                    (c["securityContext"] or {}).pop("runAsNonRoot", None)
            for p in places if r.random() < 0.6 else []:
                p["runAsNonRoot"] = r.choice([False, False, True])
        elif control == "Running as Non-root user":
            for p in places:
                p["runAsUser"] = r.choice([0, 0, 1000])
        for c in every:  # what the next control is put into, and what a pod without one looks like
            if c["securityContext"] is None:
                c["securityContext"] = {}
                c["bare"] = True

    def hosted(self, spec: Obj) -> None:
        r, c = self.r, self.r.choice(self._containers(spec))
        handler = {r.choice(["httpGet", "tcpSocket"]): {"port": 80, "host": r.choice(["10.0.0.1", "10.0.0.1", ""])}}
        if r.random() < 0.6:
            c[r.choice(["livenessProbe", "readinessProbe", "startupProbe"])] = handler
        else:
            c["lifecycle"] = {r.choice(["postStart", "preStop"]): handler}

    def odd(self, spec: Obj, annotations: dict[str, Any]) -> None:
        """A null, or a value of a type that does not belong, in a place the controls read."""
        r = self.r
        c = r.choice(self._containers(spec))
        wrong = r.choice([None, None, "x", 1, True, [], {}, ["x"], 1.5, [None], {"a": None}])
        whole = ["securityContext", "hostNetwork", "hostPID", "hostUsers", "os", "volumes", "containers",
                 "initContainers"]  # fmt: skip
        within = ["privileged", "allowPrivilegeEscalation", "runAsNonRoot", "runAsUser", "capabilities", "procMount",
                  "seccompProfile", "seLinuxOptions", "windowsOptions", "appArmorProfile"]  # fmt: skip
        how = r.random()
        if how < 0.25:
            spec[r.choice(whole)] = wrong
        elif how < 0.45:
            c[r.choice(["image", "name", "ports", "securityContext", "livenessProbe", "lifecycle"])] = wrong
        elif how < 0.75:
            c["securityContext"][r.choice(within)] = wrong
        elif how < 0.85:
            spec["securityContext"][r.choice([*within, "sysctls"])] = wrong
        elif how < 0.95:
            c["securityContext"][r.choice(["capabilities", "seccompProfile", "seLinuxOptions", "windowsOptions"])] = {
                r.choice(["add", "drop", "type", "user", "hostProcess"]): wrong
            }
        else:
            annotations[_APPARMOR + "web"] = wrong

    def objects(self, many: int, odd: float = 0.04) -> list[Obj]:
        """Pods and what makes pods. The annotations of a CronJob are put where Kyverno reads them, or on its pods."""
        r = self.r
        out: list[Obj] = []
        for i in range(many):
            spec, annotations = self.pod()
            if r.random() < odd:
                self.odd(spec, annotations)
            for where in ("initContainers", "containers", "ephemeralContainers"):
                for c in spec[where] if isinstance(spec.get(where), list) else []:
                    if isinstance(c, dict) and c.pop("bare", False) and c.get("securityContext") == {}:
                        del c["securityContext"]
            if spec.get("securityContext") == {} and r.random() < 0.5:
                del spec["securityContext"]
            meta: Obj = {"name": f"o{i}", "namespace": r.choice(["default", "default", "default", "other"])}
            if r.random() < 0.6:
                meta["labels"] = {"app": r.choice(["a", "b"])}
            noted = {"annotations": annotations} if annotations else {}
            kind = r.choice(["Pod"] * 12 + ["Deployment", "Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet",
                                            "ReplicationController", "CronJob", "CronJob"])  # fmt: skip
            group = {"Pod": "v1", "ReplicationController": "v1", "Job": "batch/v1", "CronJob": "batch/v1"}
            o: Obj = {"apiVersion": group.get(kind, "apps/v1"), "kind": kind, "metadata": meta}
            template: Obj = {"metadata": dict(noted), "spec": spec}
            if kind == "Pod":
                o["metadata"] |= noted
                o["spec"] = spec
            elif kind == "CronJob":
                job: Obj = {"spec": {"template": template}}
                if r.random() < 0.6:
                    job["metadata"] = template.pop("metadata")
                o["spec"] = {"schedule": "* * * * *", "jobTemplate": job}
            else:
                o["spec"] = {"template": template}
            out.append(o)
        out.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "svc", "namespace": "default"},
                    "spec": {"ports": [{"port": 80}]}})  # fmt: skip
        return out


def fuzz_standards(
    kyverno: str, rounds: int, seed: int, totals: Counter[str], listed: dict[str, list[Any]],
    record: list[Any] | None = None,
) -> None:  # fmt: skip
    """Made-up podSecurity rules on made-up pods and what makes pods, that are made, updated and deleted.

    For each control it counts how often Kyverno failed it, by the reasons in its message, and how often an exclude
    of the rule let it through: failed by the rule without its excludes, and not named by Kyverno."""
    import tempfile

    what = "podSecurity"
    for n in range(rounds):
        make = Pods(seed + n)
        policies, objects = make.policies(24), make.objects(48)
        for o in objects:
            o["metadata"]["namespace"] = "default" if n % 2 else o["metadata"]["namespace"]
        # Every fourth round each policy has a PolicyException, which leaves the rule out or the controls it names.
        exceptions = [make.exception(p, objects) for p in policies] if n % 4 == 2 else []
        totals[f"{what} exceptions"] += len(exceptions)
        messages: dict[Key, str] = {}
        said: dict[str, dict[tuple[str, str], str]] = {"CREATE": {}}
        with tempfile.TemporaryDirectory() as tmp:
            pp, rp = Path(tmp) / "policy.yaml", Path(tmp) / "resources.yaml"
            pp.write_text("\n---\n".join(json.dumps(p) for p in policies), encoding="utf-8")
            rp.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
            ep = Path(tmp) / "exceptions.yaml"
            ep.write_text("\n---\n".join(json.dumps(e) for e in exceptions), encoding="utf-8")
            told = oracle(kyverno, pp, [rp], None, ep if exceptions else None, messages)
        if isinstance(told, str):
            totals["rounds Kyverno gave no report for"] += 1
            listed["no report"].append([f"seed {seed + n}", told])
            continue
        why_not = {(k[0], k[4]): m for k, m in messages.items() if told[k] == "fail"}
        said["CREATE"] = {(k[0], k[4]): word for k, word in told.items()}
        asked = [o for o in objects if o["metadata"]["namespace"] == "default"]
        for operation in ("UPDATE", "DELETE") if n % 2 else ():
            with tempfile.TemporaryDirectory() as tmp:
                said[operation] = ask_test(kyverno, Path(tmp), policies, asked, operation)
        kept = []
        for policy in policies:
            name, rule = policy["metadata"]["name"], policy["spec"]["rules"][0]
            totals[f"{what} rules"] += 1
            compiled = kc.compile_policy(policy, cli=True, exceptions=exceptions)
            if not all(c.objects for c in compiled):
                totals[f"{what} rules not compiled: {next(c.refused for c in compiled if not c.objects)[:70]}"] += 1
                continue
            totals[f"{what} rules compiled"] += 1
            bare = json.loads(json.dumps(policy))
            bare["spec"]["rules"][0]["validate"]["podSecurity"].pop("exclude", None)
            whole = kc.compile_policy(bare, cli=True)
            rows: dict[str, list[str | None]] = {op: [] for op in said}
            for operation, answers in said.items():
                for o in objects:
                    ident = (name, str(o["metadata"]["name"]))
                    theirs = answers.get(ident, None if operation != "CREATE" else "not matched")
                    rows[operation].append(theirs)
                    if theirs is None:
                        continue
                    req = request(o, {}, operation)
                    words = [(c, *kc.status(c, req)) for c in compiled]
                    looked = [w for w in words if w[1] != "not matched"] or words[:1]
                    c, mine, why = looked[0]
                    kind = judge(theirs, mine, why)
                    if kind != "same" and {theirs, mine} <= {"fail", "error"}:
                        kind = "same decision, other word"
                    elif kind == "other" and mine == "fail" and any("this refuses more" in note for note in c.notes):
                        kind = "refused more"
                    if theirs == mine == "not matched":
                        totals[f"{what} pairs no rule looks at"] += 1
                        continue
                    totals[f"{what} pairs compared"] += 1
                    totals[f"{what} pairs of {operation}"] += 1
                    totals[f"{what} pairs where Kyverno said {theirs}"] += 1
                    totals[f"{what} pairs: {kind}"] += 1
                    if kind == "LET THROUGH":
                        totals[kind] += 1
                    if kind != "same":
                        listed[kind].append([f"seed {seed + n}", operation, json.dumps(rule), json.dumps(o), theirs,
                                             mine, why[:200]])  # fmt: skip
                    if operation == "CREATE" and theirs in {"pass", "fail"} and not exceptions:
                        reasons_of(
                            rule, why_not.get(ident, ""), next(w for w in whole if w.rule == c.rule), req, totals
                        )
            if exceptions:
                continue  # the record is of the rules alone
            short = {op: "".join(WORDS[word] for word in row) for op, row in rows.items()}
            kept.append({"action": policy["spec"]["validationFailureAction"], "rule": rule, "kyverno": short})
        if record is not None and kept:
            record.append({"seed": seed + n, "rules": kept, "objects": objects})


def reasons_of(rule: Obj, message: str, whole: kc.Compiled, req: vap.Request, totals: Counter[str]) -> None:
    """Which controls Kyverno failed a pod for, by its message, and which the excludes of the rule took out: those the
    rule fails without its excludes, and Kyverno does not name. Its message has one name for the two of seccomp."""
    import re

    reasons = re.findall(r"\(Forbidden reason: ([^,]+), field error list", message)
    named = {name for reason in reasons for name in REASON_OF[reason]}
    without = vap.variables(whole.objects[0], req)
    try:
        if not without.get("typed"):
            return
    except cel.CelError:  # an item that is null: the policy refuses it on purpose, and reads no control
        return
    given = {v["name"] for v in whole.objects[0]["spec"]["variables"]}
    for name in sorted({name for names in REASON_OF.values() for name in names}):
        broken = name in given and bool(without.get(name))
        if name in named and (broken or not name.startswith("seccomp")):
            totals[f"podSecurity control {name}: failed"] += 1
        elif broken:
            totals[f"podSecurity control {name}: left out by an exclude"] += 1


def standards_shown(totals: Counter[str]) -> list[str]:
    """Why a run of podSecurity rules shows nothing, or nothing of one control."""
    out = shown_too_little(totals, "podSecurity")
    for name in sorted({name for names in REASON_OF.values() for name in names}):
        for how in ("failed", "left out by an exclude"):
            # No control a policy can name is about the host of a probe.
            if not totals[f"podSecurity control {name}: {how}"] and (name, how[0]) != ("hostProbes", "l"):
                out.append(f"0 pods where the control {name} was {how}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kyverno", required=True, help="the kyverno command line, version 1.19")
    ap.add_argument("--library", required=True, type=Path, help="a clone of kyverno/policies, branch release-1.19")
    ap.add_argument("--json", type=Path, help="write every count and every listed pair to this file")
    ap.add_argument("--only", default="", help="only policies whose path has this text")
    ap.add_argument("--fuzz", type=int, default=0, help="rounds of 40 made-up rules on 60 made-up objects each")
    ap.add_argument("--seed", type=int, default=1, help="the seed of the first round")
    ap.add_argument("--anchors", default="=,X,<,plain", help="the anchors made-up patterns may use")
    ap.add_argument("--no-library", action="store_true", help="only the made-up rounds")
    ap.add_argument("--conditions", type=int, default=0, help="rounds of 40 made-up rules with conditions")
    ap.add_argument("--record-conditions", type=Path, help="write what Kyverno said of those rounds")
    ap.add_argument("--exceptions", type=int, default=0, help="rounds of 40 such rules, each with a PolicyException")
    ap.add_argument("--record-exceptions", type=Path, help="write what Kyverno said of those rounds")
    ap.add_argument("--operations", type=int, default=0, help="rounds of 30 made-up rules on an update and a deletion")
    ap.add_argument("--record-operations", type=Path, help="write what Kyverno said of those rounds")
    ap.add_argument("--standards", type=int, default=0,
                    help="rounds of 24 made-up podSecurity rules on 48 made-up pods and what makes pods")  # fmt: skip
    ap.add_argument("--record-standards", type=Path, help="write what Kyverno said of those rounds")
    ap.add_argument("--record", type=Path, help="write what Kyverno said of the made-up rounds, for tests to replay")
    args = ap.parse_args()
    totals: Counter[str] = Counter()
    listed: dict[str, list[Any]] = {k: [] for k in (
        "LET THROUGH", "refused more", "cannot say", "same decision, other word", "other", "no report",
        "expected result not met")}  # fmt: skip
    tests = [] if args.no_library else sorted(args.library.glob("**/.kyverno-test/kyverno-test.yaml"))
    record: list[Any] | None = [] if args.record else None
    fuzz(args.kyverno, args.fuzz, args.seed, args.anchors, totals, listed, record)
    if args.record and record is not None:
        said = subprocess.run([args.kyverno, "version"], capture_output=True, text=True, check=False).stdout
        version = next((ln.split()[-1] for ln in said.splitlines() if ln.lower().startswith("version")), "?")
        doc = {"kyverno": version, "anchors": args.anchors, "rounds": record}
        args.record.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

    def write(path: Path | None, held: list[Any] | None) -> None:
        if path and held is not None:
            said = subprocess.run([args.kyverno, "version"], capture_output=True, text=True, check=False).stdout
            version = next((ln.split()[-1] for ln in said.splitlines() if ln.lower().startswith("version")), "?")
            text = json.dumps({"kyverno": version, "rounds": held}, separators=(",", ":"))
            path.write_text(text + "\n", encoding="utf-8")

    for ask, times, path in ((fuzz_conditions, args.conditions, args.record_conditions),
                             (fuzz_operations, args.operations, args.record_operations),
                             (fuzz_standards, args.standards, args.record_standards)):  # fmt: skip
        held: list[Any] | None = [] if path else None
        ask(args.kyverno, times, args.seed, totals, listed, held)
        write(path, held)
    if args.exceptions:
        beside: Counter[str] = Counter()
        kept: list[Any] | None = [] if args.record_exceptions else None
        fuzz_conditions(args.kyverno, args.exceptions, args.seed + 500, beside, listed, kept, excepted=True)
        write(args.record_exceptions, kept)
        for k, count in beside.items():
            totals[k.replace("made-up condition", "made-up rules with an exception: condition")] += count
    for n, test in enumerate(tests):
        run_test(args.kyverno, test, totals, listed, args.only)
        if n % 50 == 49:
            print(f"  {n + 1} of {len(tests)} test files", file=sys.stderr, flush=True)
    for k in sorted(totals):
        print(f"{totals[k]:7d}  {k}")
    for kind in ("LET THROUGH", "refused more", "other"):
        for row in listed[kind][: 40 if kind == "LET THROUGH" else 8]:
            print(f"{kind}: {row}")
    if args.json:
        args.json.write_text(json.dumps({"totals": dict(totals), "listed": listed}, indent=1) + "\n", encoding="utf-8")
    # A run that compared nothing, or in which Kyverno never said fail or never said pass, has shown nothing.
    needed = (
        [] if args.no_library else ["pairs compared", "pairs where Kyverno said fail", "pairs where Kyverno said pass"]
    )
    if args.fuzz:
        needed += [
            "made-up pairs compared",
            "made-up pairs where Kyverno said fail",
            "made-up pairs where Kyverno said pass",
        ]
    empty = [f"0 {k}" for k in needed if totals[k] == 0]
    for wanted, what in (
        (args.conditions, "made-up condition"),
        (args.operations, "made-up operation"),
        (args.exceptions, "made-up rules with an exception: condition"),
    ):
        empty += shown_too_little(totals, what) if wanted else []
    empty += standards_shown(totals) if args.standards else []
    for k in empty:
        print(f"NOT SHOWN: {k}")
    return 1 if totals["LET THROUGH"] or empty else 0


if __name__ == "__main__":
    sys.exit(main())
