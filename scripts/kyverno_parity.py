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

from kube_noob import kyverno_compile as kc
from kube_noob import vap

Obj = dict[str, Any]
Key = tuple[str, str, str, str, str]  # policy, rule, kind, namespace, name


def load(path: Path) -> list[Obj]:
    try:
        return [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return []


def namespaced(o: Obj) -> bool:
    return vap.resource_of(o)[3]


def space_of(o: Obj) -> str:
    said = (o.get("metadata") or {}).get("namespace")
    return str(said) if said else ("default" if namespaced(o) else "")


def oracle(kyverno: str, policy: Path, resources: list[Path], values: Path | None) -> dict[Key, str] | str:
    """What `kyverno apply` says of each rule and object, or the reason it said nothing."""
    cmd = [kyverno, "apply", str(policy), "--policy-report", "--output-format", "json"]
    for r in resources:
        cmd += ["--resource", str(r)]
    if values is not None:
        cmd += ["--values-file", str(values)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=False)
    except subprocess.TimeoutExpired:
        return "kyverno apply did not end"
    at = p.stdout.find("{")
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
    return out


def request(o: Obj, labels: dict[str, dict[str, str]]) -> vap.Request:
    """The request `kyverno apply` makes of an object: a creation, in the namespace it names, by nobody."""
    ns = space_of(o)
    if ns and not (o.get("metadata") or {}).get("namespace"):
        o = {**o, "metadata": {**(o.get("metadata") or {}), "namespace": ns}}
    space = (
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": labels.get(ns, {})}}
        if ns
        else None
    )
    return vap.Request(o, namespace=space)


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
            compiled = kc.compile_policy(policy)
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
                    if not c.objects:
                        totals["pairs of a rule that is not compiled"] += 1
                        said_here[c.source].append("not compiled")
                        continue
                    mine, why = kc.status(c, request(o, labels))
                    totals["pairs compared"] += 1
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
                    elif looked == [wanted]:
                        totals["expected results met"] += 1
                    else:
                        totals["expected results not met"] += 1
                        listed["expected result not met"].append([name, source, "/".join(ident), looked, wanted])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kyverno", required=True, help="the kyverno command line, version 1.19")
    ap.add_argument("--library", required=True, type=Path, help="a clone of kyverno/policies, branch release-1.19")
    ap.add_argument("--json", type=Path, help="write every count and every listed pair to this file")
    ap.add_argument("--only", default="", help="only policies whose path has this text")
    args = ap.parse_args()
    totals: Counter[str] = Counter()
    listed: dict[str, list[Any]] = {k: [] for k in (
        "LET THROUGH", "refused more", "cannot say", "same decision, other word", "other", "no report",
        "expected result not met")}  # fmt: skip
    tests = sorted(args.library.glob("**/.kyverno-test/kyverno-test.yaml"))
    for n, test in enumerate(tests):
        run_test(args.kyverno, test, totals, listed, args.only)
        if n % 50 == 49:
            print(f"  {n + 1} of {len(tests)} test files", file=sys.stderr, flush=True)
    for k in sorted(totals):
        print(f"{totals[k]:7d}  {k}")
    for kind in ("LET THROUGH", "refused more", "other"):
        for row in listed[kind][:40]:
            print(f"{kind}: {row}")
    if args.json:
        args.json.write_text(json.dumps({"totals": dict(totals), "listed": listed}, indent=1) + "\n", encoding="utf-8")
    return 1 if totals["LET THROUGH"] else 0


if __name__ == "__main__":
    sys.exit(main())
