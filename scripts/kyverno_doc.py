#!/usr/bin/env python3
"""Write docs/kyverno.md: what of Kyverno's legacy policies kube-noob does without Kyverno, found out by asking it.

Each row of the tables is a small policy. The script gives it to the code behind `kube-noob policy compile`, `scan`,
`mutate`, `materialize`, `cleanup` and `verify-images`, and writes what came back: that it is followed, or the reason
why not. So the page cannot promise what the code refuses, and a construct that begins to compile changes the page.
Whether the answers are Kyverno's is another question, which `scripts/kyverno_*_parity.py` ask Kyverno.

Usage:
  python scripts/kyverno_doc.py           write docs/kyverno.md
  python scripts/kyverno_doc.py --check   exit 1 if the committed page differs from what the code says (CI, check.sh)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs" / "kyverno.md"
sys.path.insert(0, str(ROOT / "src"))

from kube_noob import kyverno_cleanup, kyverno_images, kyverno_scan  # noqa: E402
from kube_noob import kyverno_compile as kc  # noqa: E402
from kube_noob import kyverno_generate as kg  # noqa: E402
from kube_noob import kyverno_mutate as km  # noqa: E402

Obj = dict[str, Any]
YES = "yes"
NOW = "2026-02-01T00:00:00Z"

CASES: Obj = yaml.safe_load((ROOT / "scripts" / "kyverno_doc.yaml").read_text(encoding="utf-8"))
#: What is there: a rule is asked about these, and its lookups are answered from them.
THERE: list[Obj] = CASES["there"]


def cases(section: str, key: str) -> list[tuple[str, Obj]]:
    return [(c["what"], c[key]) for c in CASES[section]]


def policy(body: Obj, kind: str) -> Obj:
    """The policy of a case. ``background: false`` beside the parts of the rule is the policy's: Kyverno takes a rule
    that reads who asks in such a policy only."""
    body = {"background": True, **body}
    background = body.pop("background")
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": [kind]}}]}, **body}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "p"},
            "spec": {"background": background, "rules": [rule]}}  # fmt: skip


def cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def no(why: str) -> str:
    return f"no: {cell(why)}"


def compiled(rows: list[Obj]) -> str:
    refused = [r["notCompiled"] for r in rows if "notCompiled" in r and "for" not in r]
    if refused:
        return no(refused[0])
    return YES if rows else no("the rule is not looked at")


def scanned(p: Obj, complete: bool = True) -> str:
    options = kyverno_scan.Options(complete=complete, now=NOW)
    got = kyverno_scan.scan([p], kg.FileSource(THERE), options)
    if got["unread"]:
        return no(got["unread"][0].partition(": ")[2])
    untold = [r for r in got["results"] if r.word == "undetermined"]
    if untold:
        return no(untold[0].message)
    return YES if got["results"] else no("no object was held to it")


def mutated(p: Obj) -> str:
    made = km.compile_existing(p)
    if made:
        return no(made[0].refused) if made[0].refused else YES
    refused = [c.refused for c in km.compile_policy(p).rules if c.refused]
    return no(refused[0]) if refused else YES


def generated(p: Obj) -> str:
    got = kg.materialize([p], kg.FileSource(THERE), kg.Options(complete=True, now=NOW))
    refused = [r["refused"] for r in got["rules"] if r["refused"]]
    refused += [r.reason for r in got["rows"] if r.outcome == "refused"]
    if refused:
        return no(refused[0])
    return YES if any(r.outcome in {"generated", "error"} for r in got["rows"]) else no("nothing was generated")


def cleanup(body: Obj) -> Obj:
    return {"apiVersion": "kyverno.io/v2", "kind": "ClusterCleanupPolicy", "metadata": {"name": "c"},
            "spec": {"schedule": "0 3 * * *", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                     **body}}  # fmt: skip


def cleaned(body: Obj) -> str:
    there = [{**o, "metadata": {**o["metadata"], "creationTimestamp": "2026-01-01T00:00:00Z"}} for o in THERE]
    got = kyverno_cleanup.dry_run([cleanup(body)], kg.FileSource(there), NOW, complete=True)
    refused = [r["refused"] for r in got["policies"] if r["refused"]]
    refused += [r.reason for r in got["rows"] if r.outcome == "refused"]
    if refused:
        return no(refused[0])
    return YES if got["rows"] else no("no object was looked at")


def images(entry: Obj) -> Obj:
    entry = {"imageReferences": ["ghcr.io/*"], "failureAction": "Enforce", **entry}
    return policy({"verifyImages": [entry]}, "Pod")


def verified(entry: Obj) -> str:
    refused = [r.refused for r in kyverno_images.rules_of(images(entry)) if r.refused]
    return no(refused[0]) if refused else YES


def table(head: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    return "\n".join([*lines, *("| " + " | ".join(r) + " |" for r in rows)])


def page() -> str:
    validate = [
        [cell(what), compiled(kc.report([policy(body, "Pod")])["rules"]), scanned(policy(body, "Pod"))]
        for what, body in cases("validate", "rule")
    ]
    mutate = [
        [cell(what), compiled(km.report([policy(body, "Pod")])["rules"]), mutated(policy(body, "Pod"))]
        for what, body in cases("mutate", "rule")
    ]
    generate = [[cell(what), generated(policy(body, "Namespace"))] for what, body in cases("generate", "rule")]
    signed = [[cell(what), verified(entry)] for what, entry in cases("images", "entry")]
    deleted = [[cell(what), cleaned(body)] for what, body in cases("cleanup", "spec")]
    deleted.append(["the label `cleanup.kyverno.io/ttl`", ttl()])
    return f"""# Kyverno's policies without Kyverno

<!-- Generated by scripts/kyverno_doc.py from what the code answers; do not edit. `--check` holds it in CI. -->

Kyverno 1.20 no longer runs `ClusterPolicy`, `Policy`, `CleanupPolicy` and the `PolicyException` that goes with them.
This page says what kube-noob makes of each part of them, as it says itself: every row was a small policy given to
the commands. A "no" carries the reason the command gives. Nothing is compiled to something close, and nothing is left
out in silence. How the answers were held to Kyverno 1.19.2, and to an API server, is in
[use-cases.md](use-cases.md).

| You used Kyverno to | Without it | Command |
|---|---|---|
| refuse objects | a ValidatingAdmissionPolicy that the API server runs itself | `kube-noob policy compile` |
| change objects | a MutatingAdmissionPolicy, or the changed manifests | `policy compile`, `policy mutate` |
| know what is wrong already | an answer for each rule on each object, and PolicyReports | `policy scan` |
| create objects for new namespaces | files for Git, and a check that they are there | `policy materialize --check` |
| delete objects on a schedule | a dry run of what would go | `policy cleanup` |
| check signatures | the check from saved signatures, and a policy with the digests | `policy verify-images` |
| make exceptions | the exception written into the compiled rule | `--exception` on each of these |
| test policies | the same `kyverno-test.yaml` files | `policy test` |

## Validate rules

`compile` writes an admission policy, which cannot look anything up while a request waits. `scan` answers for the
objects that are there, from files or a cluster. Files hold every object of a kind only if you say so with
`--complete`.

{table(["In the rule", "`policy compile`", "`policy scan`"], validate)}

## Mutate rules

{table(["In the rule", "`policy compile`", "`policy mutate`, from files"], mutate)}

## Generate rules

{table(["In the rule", "`policy materialize`"], generate)}

## Images

A signature is checked against what `cosign save` wrote to a directory. No registry and no log is asked.

{table(["In `verifyImages`", "`policy verify-images`"], signed)}

## Cleanup

{table(["Policy", "`policy cleanup`"], deleted)}

## What is not here

- **Something that runs.** kube-noob installs nothing in the cluster. A generate rule makes files, and a cleanup
  policy a list; what applies them is yours (GitOps, a CronJob).
- **A lookup while a request waits.** An admission policy of Kubernetes cannot call the API server, a registry or a
  service. A rule that needs one is answered by `policy scan` after the fact, or stays with Kyverno.
- **The new policy types** of `policies.kyverno.io` are run by Kyverno itself. `kube-noob policy migrate-check` says
  what a move to them takes.
"""


def ttl() -> str:
    o = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {
        "name": "t", "namespace": "shop", "creationTimestamp": "2026-01-01T00:00:00Z",
        "labels": {"cleanup.kyverno.io/ttl": "24h"}}}  # fmt: skip
    got = kyverno_cleanup.dry_run([], kg.FileSource([o]), NOW)
    refused = [r.reason for r in got["rows"] if r.outcome == "refused"]
    return no(refused[0]) if refused or not got["rows"] else YES


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if the committed page differs")
    a = ap.parse_args()
    text = page()
    if not a.check:
        DOC.write_text(text, encoding="utf-8")
        print(f"wrote {DOC.relative_to(ROOT)}")
        return 0
    if not DOC.is_file() or DOC.read_text(encoding="utf-8") != text:
        print("docs/kyverno.md is stale; run: python scripts/kyverno_doc.py", file=sys.stderr)
        return 1
    print("docs/kyverno.md is what the code says")
    return 0


if __name__ == "__main__":
    sys.exit(main())
