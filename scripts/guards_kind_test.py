"""Whether a policy blocks, as `kube-noob posture guards` says, against a real API server and Kyverno (G619).

Usage (in CI, on a kind cluster with Kyverno installed): python scripts/guards_kind_test.py

Every case is a policy against Pods with one label. The script asks `guards.judge` whether it blocks, then sends such
a Pod with a server-side dry-run. A policy said to block must refuse it, having let it in before the policy was there.
One said to only report must let it in, and that is asked only after the same policy in its blocking form was seen
refusing the Pod: otherwise a policy nobody had loaded yet would look like one that only reports. What the report
should say of each case is written beside it, so a report that settles nothing fails too. A case it rightly leaves
open is not compared; what the cluster did is printed. The results are GitHub annotations.
"""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import time
from typing import Any

from kube_noob import guards
from kube_noob.yamlio import documents_from_objects

KUBECTL = shutil.which("kubectl") or "kubectl"
SPACE, OTHER = "guards-a", "guards-b"
LABEL = {"guards": "on"}
Obj = dict[str, Any]


def old(failure: Obj, **spec: Any) -> Obj:
    match = {"any": [{"resources": {"kinds": ["Pod"], "selector": {"matchLabels": LABEL}}}]}
    rule = {"name": "refuse", "match": match, "validate": {"message": "guards refused", "deny": {}, **failure}}
    meta = {"name": "guards-old"}
    return {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": meta, "spec": {"rules": [rule], **spec}}


def _cel(actions: list[str] | None, **spec: Any) -> Obj:
    return {
        "matchConstraints": {
            "resourceRules": [
                {"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}
            ]
        },
        "matchConditions": [{"name": "probe", "expression": "object.metadata.?labels.?guards.orValue('') == 'on'"}],
        "validations": [{"expression": "false", "message": "guards refused"}],
        **({} if actions is None else {"validationActions": actions}),
        **spec,
    }


def new(actions: list[str] | None, **spec: Any) -> Obj:
    meta = {"name": "guards-new"}
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": meta,
        "spec": _cel(actions, **spec),
    }


def native(actions: list[str] | None) -> list[Obj]:
    api = "admissionregistration.k8s.io/v1"
    policy = {
        "apiVersion": api,
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "guards-vap"},
        "spec": {**_cel(None), "failurePolicy": "Fail"},
    }
    binding = {
        "apiVersion": api,
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": "guards-vap"},
        "spec": {"policyName": "guards-vap", "validationActions": actions},
    }
    return [policy] if actions is None else [policy, binding]


ENFORCE, AUDIT = {"failureAction": "Enforce"}, {"failureAction": "Audit"}
OLD, NEW, VAP = [old(ENFORCE)], [new(["Deny"])], native(["Deny"])
ELSEWHERE = {"failureActionOverrides": [{"action": "Enforce", "namespaces": [OTHER]}]}
SPARED = {"failureActionOverrides": [{"action": "Audit", "namespaces": [SPACE]}]}
NOBODY = {"failureActionOverrides": [{"action": "Audit", "namespaces": ["*"]}]}
#: (title, what the report should say, the case, the same in its blocking form)
CASES: list[tuple[str, bool | None, list[Obj], list[Obj]]] = [
    ("old: the rule enforces", True, OLD, OLD),
    ("old: the policy enforces", True, [old({}, validationFailureAction="Enforce")], OLD),
    ("old: nothing said", False, [old({})], OLD),
    ("old: the rule audits, the policy enforces", False, [old(AUDIT, validationFailureAction="Enforce")], OLD),
    ("old: the policy audits, the rule enforces", True, [old(ENFORCE, validationFailureAction="Audit")], OLD),
    ("old: not in admission", False, [old(ENFORCE, admission=False, background=True)], OLD),
    ("old: enforces in one namespace only", True, [old({**AUDIT, **ELSEWHERE})], OLD),
    ("old: audits in one namespace only", True, [old({**ENFORCE, **SPARED})], OLD),
    ("old: enforces, and audits everywhere", None, [old({**ENFORCE, **NOBODY})], OLD),
    ("new: denies", True, NEW, NEW),
    ("new: audits", False, [new(["Audit"])], NEW),
    ("new: nothing said", None, [new(None)], NEW),
    ("new: not in admission", False, [new(["Deny"], evaluation={"admission": {"enabled": False}})], NEW),
    ("built in: denies", True, VAP, VAP),
    ("built in: warns and audits", False, native(["Warn", "Audit"]), VAP),
    ("built in: no binding", None, native(None), VAP),
]


def kubectl(*args: str, stdin: Any = None) -> tuple[int, str]:
    sent = json.dumps(stdin) if stdin is not None else None
    out = subprocess.run([KUBECTL, *args], input=sent, capture_output=True, text=True, timeout=120, check=False)
    return out.returncode, " ".join((out.stdout + out.stderr).split())


def apply(objects: list[Obj]) -> None:
    """Kyverno checks its own objects through a webhook, which can time out right after it started: only that is
    tried again."""
    end = time.monotonic() + 180
    for o in objects:
        while True:
            code, said = kubectl("apply", "-f", "-", stdin=o)
            if not code:
                break
            if "failed calling webhook" not in said or time.monotonic() > end:
                raise SystemExit(f"::error title=guards setup::{o['kind']}: {said[:800]}")
            time.sleep(3)


def refused(space: str) -> bool:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "probe", "namespace": space, "labels": LABEL},
        "spec": {"containers": [{"name": "c", "image": "registry.k8s.io/pause:3.10"}]},
    }
    code, said = kubectl("create", "--dry-run=server", "-f", "-", stdin=pod)
    if code and "guards refused" not in said:
        raise SystemExit(f"::error title=guards setup::the probe was stopped by something else: {said[:600]}")
    return bool(code)


def settles(want: bool, seconds: int = 90) -> bool:
    """Whether some namespace refuses the probe, once that has been the same answer for ten seconds."""
    end = time.monotonic() + seconds
    since = time.monotonic()
    seen = None
    while time.monotonic() < end:
        now = refused(SPACE) or refused(OTHER)
        if now is not seen:
            seen, since = now, time.monotonic()
        if seen is want and time.monotonic() - since > 10:
            break
        time.sleep(2)
    return bool(seen)


def said_of(objects: list[Obj]) -> bool | None:
    policies = guards.report([("case", documents_from_objects(copy.deepcopy(objects)))])["policies"]
    if len(policies) != 1:
        raise SystemExit(f"::error title=guards::{len(policies)} policies were read from one case")
    blocks: bool | None = policies[0]["blocks"]
    return blocks


def main() -> int:
    for space in (SPACE, OTHER):
        kubectl("create", "namespace", space)
        for _ in range(60):  # a Pod is refused until its namespace has this account, by something that is no policy
            if not kubectl("-n", space, "get", "serviceaccount", "default")[0]:
                break
            time.sleep(1)
    bad = held = 0
    for title, expected, case, blocking in CASES:
        said = said_of(case)
        if said is not expected:
            print(f"::error title=guards {title}::the report says {said} and should say {expected}")
            bad += 1
        if settles(False):
            raise SystemExit(f"::error title=guards setup::before {title}, something still refuses the Pod")
        if not said:
            apply(blocking)
        if not said and not settles(True):
            print(f"::error title=guards {title}::the blocking form never refused the Pod, so nothing is proven")
            bad += 1
        else:
            for o in () if said else blocking:  # an apply does not take out a binding the case leaves out
                if o["kind"] not in {c["kind"] for c in case}:
                    kubectl("delete", o["kind"], o["metadata"]["name"], "--wait")
            apply(case)
            did = settles(bool(said))
            ok = said is None or said is did
            bad, held = bad + (not ok), held + (said is not None and ok)
            print(
                f"::{'notice' if ok else 'error'} title=guards {title}::{'ok' if ok else 'FAIL'} said {said}, did {did}"
            )
        for o in reversed(blocking):
            kubectl("delete", o["kind"], o["metadata"]["name"], "--ignore-not-found", "--wait")
    print(f"guards: {held} held, {bad} did not")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
