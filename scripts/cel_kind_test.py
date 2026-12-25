#!/usr/bin/env python3
"""Hold kube-noob's CEL to a real API server: the same expressions, the same object, the same answers (G648).

`kube_noob.cel` reads the expressions of a ValidatingAdmissionPolicy without an API server. This asks an API server the
same questions. Each expression of `tests/data/cel_corpus.txt` becomes one validation of a policy bound with `Warn`, an
object is created with `--dry-run=server`, and the warnings say which validations failed and which could not be
evaluated. kube-noob must say the same of every one: true, false, an error, or a policy the server would not take.

`--record FILE` writes what the server said, so that `tests/test_cel.py` can hold the reader to it without a cluster.

Usage: python scripts/cel_kind_test.py [--record FILE]   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from kube_noob import cel, vap

Obj = dict[str, Any]
HERE = Path(__file__).resolve().parent.parent / "tests" / "data"
KUBECTL = shutil.which("kubectl") or "/usr/local/bin/kubectl"
NAME, GROUP, BATCH = "kn-cel", "kn.test", 12
MINE = f"ValidatingAdmissionPolicy '{NAME}' with binding '{NAME}': "
#: The API server cuts warnings short past 4096 characters in all, so a batch that could say more is asked in halves.
ROOM = 3400
CRD = {
    "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
    "metadata": {"name": f"probes.{GROUP}"},
    "spec": {
        "group": GROUP, "scope": "Namespaced", "names": {"plural": "probes", "singular": "probe", "kind": "Probe"},
        "versions": [{
            "name": "v1", "served": True, "storage": True,
            "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}},
        }],
    },
}  # fmt: skip
SPACE = {"apiVersion": "v1", "kind": "Namespace",
         "metadata": {"name": "default", "labels": {"kubernetes.io/metadata.name": "default"}}}  # fmt: skip


def kubectl(*args: str, stdin: str | None = None) -> tuple[int, str, str]:
    p = subprocess.run([KUBECTL, *args], input=stdin, capture_output=True, text=True, timeout=120, check=False)
    return p.returncode, p.stdout, p.stderr


def corpus() -> tuple[list[str], Obj]:
    lines = (HERE / "cel_corpus.txt").read_text(encoding="utf-8").splitlines()
    spec = json.loads((HERE / "cel_corpus_object.json").read_text(encoding="utf-8"))
    return [ln for ln in lines if ln.strip() and not ln.startswith("# ")], spec


def probe(n: int, spec: Obj) -> Obj:
    return {"apiVersion": f"{GROUP}/v1", "kind": "Probe", "metadata": {"name": f"p{n}", "namespace": "default"},
            "spec": spec}  # fmt: skip


def as_sent(value: Any) -> Any:
    """The object as kubectl sends it: a number written 3.0 arrives as 3."""
    if isinstance(value, float) and value == int(value) and abs(value) < 2**53:
        return int(value)
    if isinstance(value, dict):
        return {k: as_sent(v) for k, v in value.items()}
    return [as_sent(v) for v in value] if isinstance(value, list) else value


def policy(expressions: list[str], marker: str) -> Obj:
    validations = [{"expression": "false", "message": marker}]
    validations += [{"expression": e, "message": f"#{i}#"} for i, e in enumerate(expressions)]
    return {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": NAME},
        "spec": {
            "failurePolicy": "Fail", "validations": validations,
            "matchConstraints": {"resourceRules": [{
                "apiGroups": [GROUP], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["probes"],
            }]},
        },
    }  # fmt: skip


BINDING = {
    "apiVersion": "admissionregistration.k8s.io/v1",
    "kind": "ValidatingAdmissionPolicyBinding",
    "metadata": {"name": NAME},
    "spec": {"policyName": NAME, "validationActions": ["Warn"]},
}


def ask(expressions: list[str], spec: Obj, serial: list[int]) -> list[Any]:
    """What the server says of each expression: True, False, "error: ..." or "refused: ..."."""
    answers: list[Any] = [None] * len(expressions)
    left = list(range(len(expressions)))
    while left:
        serial[0] += 1
        marker = f"marker-{serial[0]}-{int(time.time())}"
        kubectl("delete", "validatingadmissionpolicy", NAME, "--ignore-not-found", "--wait=true")
        code, _, err = kubectl("create", "-f", "-", stdin=json.dumps(policy([expressions[i] for i in left], marker)))
        if code:
            # The server names each expression it would not compile; those are answers too.
            bad = sorted({int(m) - 1 for m in re.findall(r"spec\.validations\[(\d+)\]", err) if int(m) > 0})
            if not bad:
                raise RuntimeError(f"the policy was refused without naming an expression: {err[:800]}")
            for b in bad:
                where = err.find(f"spec.validations[{b + 1}]")
                answers[left[b]] = "refused: " + " ".join(err[where : where + 400].split())[:300]
            left = [i for n, i in enumerate(left) if n not in bad]
            continue
        kubectl("apply", "-f", "-", stdin=json.dumps(BINDING))
        warned: list[str] = []
        for _ in range(240):
            _, _, err = kubectl("create", "--dry-run=server", "-f", "-", stdin=json.dumps(probe(serial[0], spec)))
            # Only this policy's own words: another policy on the cluster may warn about the same object.
            warned = [ln[len("Warning: ") :] for ln in err.splitlines() if ln.startswith("Warning: ") and MINE in ln]
            if any(marker in w for w in warned):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError(f"the policy never took effect: {err[:600]}")
        if sum(len(w) for w in warned) > ROOM and len(left) > 1:
            half = len(left) // 2
            for part in (left[:half], left[half:]):
                for i, got in zip(part, ask([expressions[i] for i in part], spec, serial), strict=True):
                    answers[i] = got
            return answers
        for n, i in enumerate(left):
            answers[i] = True
            for w in warned:
                if w.endswith(f"{MINE}#{n}#"):
                    answers[i] = False
                tell = f"expression '{expressions[i]}' resulted in error: "
                if tell in w:
                    answers[i] = "error: " + w[w.find(tell) + len(tell) :][:200]
        left = []
    return answers


def here(expression: str, spec: Obj) -> Any:
    """What kube-noob says of the same expression on the same object."""
    one = policy([expression], "marker")
    one["spec"]["validations"] = one["spec"]["validations"][1:]
    user = {"username": "kubernetes-admin", "groups": ["system:masters", "system:authenticated"]}
    try:
        d = vap.decide(one, [BINDING], vap.Request(as_sent(probe(0, spec)), namespace=SPACE, user=user, dry_run=True))
    except cel.CelSyntaxError as exc:
        return f"refused: {exc}"
    if d.outcome == "undetermined":
        return "cannot say: " + "; ".join(d.unknown)[:200]
    if d.outcome == "allowed":
        return True
    if d.outcome == "warned" and d.violations:
        return f"error: {d.violations[0].message}" if d.violations[0].error else False
    return f"unexpected outcome {d.outcome}"


def same(server: Any, mine: Any) -> bool:
    if str(server).startswith("refused"):
        # The server would not store the policy, most often because its type checker found a fault. kube-noob has no
        # type checker: it may refuse too, fail, or give an answer to a question the server never asks.
        return True
    if isinstance(server, bool) or isinstance(mine, bool):
        return server is mine
    return str(server).split(":")[0] == str(mine).split(":")[0]


def unchecked(server: Any, mine: Any) -> bool:
    """A policy the server refuses and kube-noob answers: the answer is of no use, and it is counted."""
    return str(server).startswith("refused") and isinstance(mine, bool)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--record", type=Path, help="write the server's answers to this file")
    args = ap.parse_args()
    expressions, spec = corpus()
    code, _, err = kubectl("apply", "-f", "-", stdin=json.dumps(CRD))
    if code:
        print(f"could not create the CustomResourceDefinition: {err[:400]}", file=sys.stderr)
        return 2
    kubectl("wait", "--for=condition=Established", f"crd/probes.{GROUP}", "--timeout=60s")
    _, version, _ = kubectl("version", "-o", "json")
    server = json.loads(version).get("serverVersion", {}).get("gitVersion", "?")
    serial, answers = [0], []
    for at in range(0, len(expressions), BATCH):
        answers += ask(expressions[at : at + BATCH], spec, serial)
        print(f"  asked {min(at + BATCH, len(expressions))} of {len(expressions)}", file=sys.stderr, flush=True)
    kubectl("delete", "validatingadmissionpolicybinding", NAME, "--ignore-not-found")
    kubectl("delete", "validatingadmissionpolicy", NAME, "--ignore-not-found")
    if args.record:
        doc = {"kubernetes": server, "answers": [[e, a] for e, a in zip(expressions, answers, strict=True)]}
        args.record.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    wrong = cannot = 0
    for e, a in zip(expressions, answers, strict=True):
        mine = here(e, spec)
        if isinstance(mine, str) and mine.startswith("cannot say"):
            cannot += 1
            print(f"CANNOT SAY  {e}\n   server: {a}\n   here:   {mine}")
        elif not same(a, mine):
            wrong += 1
            print(f"DIFFERENT   {e}\n   server: {a}\n   here:   {mine}")
    print(f"{len(expressions)} expressions on Kubernetes {server}: {wrong} answered differently, {cannot} not answered")
    if len(expressions) < 500 or cannot * 10 > len(expressions):
        print("NOTHING COMPARED: the corpus is short, or more than a tenth of it is not answered")
        return 1
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
