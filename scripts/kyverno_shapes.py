#!/usr/bin/env python3
"""Write `src/kube_noob/data/kyverno_shapes.json`: what Kyverno's own kinds have to look like (G660).

Kyverno's command line and the API server hold a policy and an exception to the schema of its
CustomResourceDefinition, and take none that does not fit: `names: "a*"` where a list is wanted is no exception at
all. This is that schema for the kinds kube-noob reads, without its descriptions, and with each part that is written
more than once kept once:

  python scripts/kyverno_shapes.py <kyverno>/config/crds/kyverno          # writes the file
  python scripts/kyverno_shapes.py <kyverno>/config/crds/kyverno --check  # fails where it differs

`--kyverno kyverno --rounds N --seed S` holds the check to Kyverno's command line: N policies and exceptions with one
thing in them changed for another, each of which Kyverno takes or does not. It prints each on which the two part, and
fails where kube-noob refuses what Kyverno takes, or takes an exception Kyverno refuses. A policy it takes and Kyverno
does not is counted: what Kyverno holds beside its schema (preconditions, a policy without rules) is looked at where a
rule is read.
"""

from __future__ import annotations

import argparse
import copy
import json
import random
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

OUT = Path(__file__).resolve().parents[1] / "src" / "kube_noob" / "data" / "kyverno_shapes.json"
FILES = ("clusterpolicies", "policies", "policyexceptions", "cleanuppolicies", "clustercleanuppolicies")
KEPT = ("type", "required", "enum", "minLength", "maxLength", "minimum", "pattern")
#: The short names the file has for the words that hold other schemas.
ANY, OPEN = "x-kubernetes-preserve-unknown-fields", "open"


def made(crds: Path) -> dict[str, Any]:
    parts: list[Any] = []
    known: dict[str, int] = {}

    def slim(node: dict[str, Any]) -> int:
        out: dict[str, Any] = {k: node[k] for k in KEPT if k in node}
        if node.get(ANY):
            out[OPEN] = True
        if "properties" in node:
            out["properties"] = {k: slim(v) for k, v in sorted(node["properties"].items())}
        for word in ("items", "additionalProperties", "not"):
            if isinstance(node.get(word), dict):
                out[word] = slim(node[word])
        for word in ("oneOf", "anyOf", "allOf"):
            if node.get(word):
                out[word] = [slim(v) for v in node[word]]
        unknown = set(node) - {*KEPT, ANY, "properties", "items", "additionalProperties", "not", "oneOf", "anyOf",
                               "allOf", "description", "default", "format"}  # fmt: skip
        if left := {u for u in unknown if u not in {"x-kubernetes-list-type", "x-kubernetes-map-type"}}:
            raise SystemExit(f"a word of the schema this script does not know: {sorted(left)}")
        text = json.dumps(out, sort_keys=True)
        if text not in known:
            known[text] = len(parts)
            parts.append(out)
        return known[text]

    kinds: dict[str, int] = {}
    for file in FILES:
        crd = yaml.safe_load((crds / f"kyverno.io_{file}.yaml").read_text(encoding="utf-8"))
        for version in crd["spec"]["versions"]:
            top = version["schema"]["openAPIV3Schema"]
            # The status is not written by hand, and the metadata is the same for every kind.
            top = {"type": "object", "required": top.get("required", []),
                   "properties": {"spec": top["properties"]["spec"]}, ANY: True}  # fmt: skip
            kinds[f"{crd['spec']['group']}/{version['name']}/{crd['spec']['names']['kind']}"] = slim(top)
    return {"kinds": dict(sorted(kinds.items())), "parts": parts}


_POD = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a", "namespace": "default"},
        "spec": {"containers": [{"name": "c", "image": "x"}]}}  # fmt: skip
_ASKED = [{"key": "{{ request.object.metadata.name }}", "operator": "Equals", "value": "x"}]
_ABOUT = {"kinds": ["Pod"], "names": ["a*"], "namespaces": ["default"], "annotations": {"a": "b"},
          "operations": ["CREATE"], "selector": {"matchLabels": {"x": "z"}, "matchExpressions": [
              {"key": "k", "operator": "In", "values": ["a"]}]}}  # fmt: skip
EXCEPTION: dict[str, Any] = {
    "apiVersion": "kyverno.io/v2", "kind": "PolicyException", "metadata": {"name": "e", "namespace": "default"},
    "spec": {
        "background": False,
        "match": {"any": [{"resources": _ABOUT, "subjects": [{"kind": "User", "name": "x"}], "roles": ["a"]}]},
        "conditions": {"all": _ASKED, "any": [{"key": "a", "operator": "AnyIn", "value": ["x"]}]},
        "exceptions": [{"policyName": "p", "ruleNames": ["r"]}],
        "podSecurity": [{"controlName": "Capabilities", "images": ["x"], "restrictedField": "spec.a", "values": ["b"]}],
    },
}  # fmt: skip
_PODS = {"any": [{"resources": {"kinds": ["Pod"], "names": ["a*"]}}]}
POLICY: dict[str, Any] = {
    "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
    "spec": {"background": False, "validationFailureAction": "Enforce", "rules": [
        {"name": "r", "match": _PODS, "exclude": {"all": [{"resources": {"namespaces": ["x"]}}]},
         "context": [{"name": "v", "variable": {"value": "x"}}], "preconditions": {"all": _ASKED},
         "validate": {"message": "no", "pattern": {"spec": {"hostNetwork": "false"}}}},
        {"name": "m", "match": _PODS, "mutate": {"foreach": [
            {"list": "request.object.spec.containers", "patchStrategicMerge": {"spec": {"containers": [
                {"name": "x"}]}}}]}},
    ]},
}  # fmt: skip


def _places(node: Any, at: tuple[Any, ...]) -> list[tuple[Any, ...]]:
    below = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else []
    return [at, *(p for k, v in below for p in _places(v, (*at, k)))]


def changed(rng: random.Random, of: dict[str, Any]) -> tuple[dict[str, Any], tuple[Any, ...]]:
    """The same object with one part of it another thing, taken out, or with a field more."""
    o = copy.deepcopy(of)
    at = rng.choice(_places(o["spec"], ("spec",)))
    cur: Any = o
    for key in at[:-1]:
        cur = cur[key]
    roll = rng.random()
    if roll < 0.1 and isinstance(cur[at[-1]], dict):
        cur[at[-1]]["odd"] = "x"
    elif roll < 0.2:
        cur.pop(at[-1])
    else:
        cur[at[-1]] = rng.choice([3, "a*", [], ["a"], {}, {"a": "b"}, [3], [{}], True, None, 1.5, ""])
    return o, at


def held_to(kyverno: str, rounds: int, seed: int) -> int:
    from kube_noob import kyverno_shape

    rng = random.Random(seed)  # noqa: S311  # made-up test data, and the seed is what makes a round again
    totals: Counter[str] = Counter()
    wrong = 0
    for _ in range(rounds):
        excepting = rng.random() < 0.6
        o, at = changed(rng, EXCEPTION if excepting else POLICY)
        with tempfile.TemporaryDirectory() as tmp:
            files = {"p": POLICY if excepting else o, "e": o, "o": _POD}
            for name, held in files.items():
                (Path(tmp) / f"{name}.yaml").write_text(json.dumps(held), encoding="utf-8")
            told = [f"{tmp}/p.yaml", "-r", f"{tmp}/o.yaml", *(["--exception", f"{tmp}/e.yaml"] if excepting else [])]
            done = subprocess.run([kyverno, "apply", *told], capture_output=True, text=True, timeout=300, check=False)
        said = done.stdout + done.stderr
        refused = "Error: " in said or "Applying 0 policy rule" in said
        ours = kyverno_shape.wrong(o, strict=True)
        what = "exception" if excepting else "policy"
        totals[f"{what}: Kyverno {'refuses' if refused else 'takes'}, {'refused' if ours else 'taken'} here"] += 1
        if (ours and not refused) or (excepting and refused and not ours):
            wrong += 1
            print("DIFFERS", at, json.dumps(o["spec"]), "|", ours, "|", said.strip()[-300:])
    for word, count in sorted(totals.items()):
        print(f"{count:7d}  {word}")
    return 1 if wrong or not totals else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("crds", nargs="?", type=Path, help="config/crds/kyverno of a clone of Kyverno")
    ap.add_argument("--check", action="store_true", help="fail where the file is not what the schemas come to")
    ap.add_argument("--kyverno", help="the kyverno command line, version 1.19, to hold the check to")
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if a.crds is None and not a.kyverno:
        ap.error("the schemas of Kyverno, or --kyverno, is needed")
    if a.crds is not None:
        text = json.dumps(made(a.crds), sort_keys=True, separators=(",", ":")) + "\n"
        if not a.check:
            OUT.write_text(text, encoding="utf-8")
            print(f"wrote {OUT} ({len(text)} bytes)")
        elif OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.name} is STALE")
            return 1
        else:
            print(f"{OUT.name} is what these schemas come to")
    return held_to(a.kyverno, a.rounds, a.seed) if a.kyverno else 0


if __name__ == "__main__":
    sys.exit(main())
