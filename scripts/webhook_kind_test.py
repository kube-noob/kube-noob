#!/usr/bin/env python3
"""Hold `kube-noob policy outage` to a real API server: predict, break a webhook, ask it to admit objects (G613).

Each webhook here points at a Service with nothing behind it, which is what an outage looks like to the API server.
It is limited to namespaces and objects this script makes, so the cluster itself keeps working. For each one the script
asks kube-noob whether a request goes to the webhook, sends that request, and compares. Then a workload loses a pod
while such a webhook is down, and `kube-noob plan` must have said that no replacement comes. `EDITS` ask `plan` about
the webhook object itself, before it is added, changed and deleted (G714).

Usage: python scripts/webhook_kind_test.py --out webhook-outage.json   (needs kubectl on a disposable cluster)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plan_kind_test import IMAGE, KUBE_NOOB, KUBECTL, items, kubectl

from kube_noob import webhooks

ON, OFF, HOME = "outage-on", "outage-off", "outage-guard"
LABEL = {"outage-test": "yes"}
#: What the API server says when it could not reach a webhook that fails closed.
REFUSED = "failed calling webhook"


def rule(resources: list[str], group: str = "", operations: list[str] | None = None, **more: Any) -> dict[str, Any]:
    ops = operations or ["CREATE"]
    return {"operations": ops, "apiGroups": [group], "apiVersions": ["*"], "resources": resources, **more}


def config(name: str, **fields: Any) -> dict[str, Any]:
    hook = {
        "name": f"{name}.outage.example.com",
        "clientConfig": {"service": {"namespace": HOME, "name": "guard", "path": "/"}},
        "admissionReviewVersions": ["v1"],
        "sideEffects": "None",
        "timeoutSeconds": 2,
        "failurePolicy": "Fail",
        **fields,
    }
    meta = {"name": f"outage-{name}"}
    return {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration",
            "metadata": meta, "webhooks": [hook]}  # fmt: skip


def pod(namespace: str, labels: dict[str, str] | None = None) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "probe", "namespace": namespace,
            "labels": labels or {}}, "spec": {"containers": [{"name": "c", "image": IMAGE}]}}  # fmt: skip


PRIORITY = {"apiVersion": "scheduling.k8s.io/v1", "kind": "PriorityClass", "metadata": {"name": "outage-probe"},
            "value": 1}  # fmt: skip
CHECKED = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "outage-probe", "labels": LABEL}}
UNCHECKED = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "outage-probe"}}
CONFIGMAP = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "probe", "namespace": ON}}
BY_LABEL = {"namespaceSelector": {"matchLabels": LABEL}}

#: (case, the webhook's fields, the objects to ask about)
CASES: list[tuple[str, dict[str, Any], list[dict[str, Any]]]] = [
    ("namespace-label", {"rules": [rule(["pods"])], **BY_LABEL}, [pod(ON), pod(OFF), CONFIGMAP]),
    ("namespace-name", {"rules": [rule(["pods"])], "namespaceSelector": {"matchExpressions": [
        {"key": "kubernetes.io/metadata.name", "operator": "In", "values": [OFF]}]}}, [pod(ON), pod(OFF)]),
    ("object-label", {"rules": [rule(["pods"])], "objectSelector": {"matchLabels": {"probe": "yes"}}, **BY_LABEL},
     [pod(ON), pod(ON, {"probe": "yes"}), pod(OFF, {"probe": "yes"})]),
    ("every-resource", {"rules": [rule(["*"], "*", scope="Namespaced")], **BY_LABEL}, [pod(ON), CONFIGMAP, pod(OFF)]),
    # Documented as "all subresources of pods"; the API server sends pods themselves too (first seen here).
    ("subresources-and-all", {"rules": [rule(["pods/*"])], **BY_LABEL}, [pod(ON), pod(OFF)]),
    ("one-subresource", {"rules": [rule(["*/status"])], **BY_LABEL}, [pod(ON)]),
    ("other-operation", {"rules": [rule(["pods"], operations=["DELETE"])], **BY_LABEL}, [pod(ON)]),
    # A cluster-scoped object is sent whatever the namespaceSelector says, unless the rule's scope leaves it out.
    ("cluster-scoped", {"rules": [rule(["priorityclasses"], "scheduling.k8s.io")], **BY_LABEL}, [PRIORITY]),
    ("cluster-scope-off", {"rules": [rule(["priorityclasses"], "scheduling.k8s.io", scope="Namespaced")], **BY_LABEL},
     [PRIORITY]),
    # A Namespace is matched on its own labels.
    ("namespace-object", {"rules": [rule(["namespaces"])], **BY_LABEL}, [CHECKED, UNCHECKED]),
    ("fails-open", {"rules": [rule(["pods"])], "failurePolicy": "Ignore", **BY_LABEL}, [pod(ON)]),
]  # fmt: skip


def apply(*objects: dict[str, Any], dry: bool = False) -> tuple[bool, str]:
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)})
    extra = ["--dry-run=server"] if dry else []
    p = subprocess.run([KUBECTL, "create", *extra, "-f", "-"], input=text, capture_output=True, text=True,
                       timeout=120, check=False)  # fmt: skip
    return p.returncode == 0, p.stderr.strip()


def until(check: Any, seconds: int = 30) -> bool:
    """Ask again until ``check()`` is true: the API server reads webhook objects from a cache that follows them."""
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            return False
        time.sleep(1)
    return True


def refused(o: dict[str, Any]) -> tuple[bool, str]:
    admitted, err = apply(o, dry=True)
    if not admitted and REFUSED not in err:
        raise RuntimeError(f"refused for another reason: {err[:300]}")
    return not admitted, err


def remove(name: str, canary: dict[str, Any] | None) -> None:
    """Delete the webhook and wait until the API server has stopped asking it, so the next case starts clean."""
    kubectl("delete", "validatingwebhookconfiguration", f"outage-{name}", "--ignore-not-found")
    if canary is None:
        time.sleep(3)
    elif not until(lambda: not refused(canary)[0]):
        raise RuntimeError(f"outage-{name} is deleted and still asked")


def asked(hook: webhooks.Hook, o: dict[str, Any], labels: dict[str, dict[str, str]]) -> bool | None:
    group, _, _ = o["apiVersion"].rpartition("/")
    namespace = o["metadata"].get("namespace")
    plural = {"Pod": "pods", "ConfigMap": "configmaps", "PriorityClass": "priorityclasses", "Namespace": "namespaces"}[
        o["kind"]
    ]
    return webhooks.matches(hook, "CREATE", group, plural, namespace=namespace,
                            namespace_labels=labels.get(namespace) if namespace else None,
                            labels=o["metadata"].get("labels") or {})  # fmt: skip


def report_of(name: str) -> tuple[int, dict[str, Any]]:
    p = subprocess.run([KUBE_NOOB, "--cluster-enabled", "--format", "json", "policy", "outage"],
                       capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    return p.returncode, next(r for r in json.loads(p.stdout)["webhooks"] if r["webhook"].startswith(name + "."))


def run_case(name: str, fields: dict[str, Any], objects: list[dict[str, Any]]) -> dict[str, Any]:
    labels = {n["metadata"]["name"]: n["metadata"].get("labels") or {} for n in items("namespaces")}
    problems: list[str] = []
    rows: list[dict[str, Any]] = []
    canary = None
    made = config(name, **fields)
    ok, err = apply(made)
    if not ok:
        raise RuntimeError(f"{name}: {err}")
    try:
        live = next(w for w in items("validatingwebhookconfigurations") if w["metadata"]["name"] == f"outage-{name}")
        (hook,), missing = webhooks.read_hooks([("ValidatingWebhookConfiguration", live)])
        problems += missing
        predictions = [asked(hook, o, labels) for o in objects]
        if None in predictions:
            problems.append("a prediction was not determined, and every case here can be settled")
        canary = next((o for o, p in zip(objects, predictions, strict=True) if p and hook.closed), None)
        if canary is None:
            time.sleep(5)  # nothing should change, so there is nothing to wait for
        elif not until(lambda: refused(canary)[0]):
            problems.append("the API server never refused what was predicted to be refused")
        for o, p in zip(objects, predictions, strict=True):
            who = f"{o['kind']} {o['metadata'].get('namespace', '')} {o['metadata'].get('labels') or ''}".strip()
            predicted, (was, err) = bool(p) and hook.closed, refused(o)
            rows.append({"object": who, "predictedRefused": predicted, "refused": was})
            if was is not predicted:
                problems.append(
                    f"{who}: predicted {'refused' if predicted else 'admitted'}, and it was not: {err[:200]}"
                )
        code, report = report_of(name)
        want = "refuses" if hook.closed else "stops checking"
        if (code, report["state"], report["whenDown"]) != (1, "down", want):
            problems.append(f"policy outage: exit {code}, {report['state']}, {report['whenDown']}")
    finally:
        remove(name, canary)
    return {"case": name, "correct": not problems, "problems": problems, "requests": rows}


def running(name: str) -> int:
    """Pods of this Deployment that a Service would send to, and that are not on their way out."""
    return sum(
        1
        for p in items("pods", ON)
        if (p["metadata"].get("labels") or {}).get("app") == name
        and not p["metadata"].get("deletionTimestamp")
        and any(c["type"] == "Ready" and c["status"] == "True" for c in p["status"].get("conditions") or [])
    )


def workload(name: str) -> dict[str, Any]:
    spec = {"replicas": 2, "selector": {"matchLabels": {"app": name}}, "template": {
        "metadata": {"labels": {"app": name}},
        "spec": {"terminationGracePeriodSeconds": 0, "containers": [{"name": "c", "image": IMAGE}]}}}  # fmt: skip
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ON}, "spec": spec}


def not_replaced(name: str, what: dict[str, Any] | None) -> dict[str, Any]:
    """A pod is deleted while a webhook that matches ``what`` is down (None: while no webhook is). `kube-noob plan`
    must have said whether the workload gets its pod back; a refused binding or status is as good as no pod."""
    problems: list[str] = []
    ok, err = apply(workload(name))
    if not ok:
        raise RuntimeError(err)
    if not until(lambda: running(name) == 2, 120):
        raise RuntimeError(f"{name} never had its two pods ready")
    try:
        if what is not None:
            ok, err = apply(config(name, rules=[what], **BY_LABEL))
            if not ok:
                raise RuntimeError(err)
            time.sleep(8)  # a refused binding or status has no dry run to ask, so the cache is given its time
        pods = [p["metadata"]["name"] for p in items("pods", ON) if p["metadata"]["labels"].get("app") == name]
        line = f"kubectl -n {ON} delete pod {pods[0]}"
        p = subprocess.run([KUBE_NOOB, "--cluster-enabled", "--format", "json", "plan", line], capture_output=True,
                           text=True, timeout=120, check=False)  # fmt: skip
        predicted = json.loads(p.stdout)
        said = any("refuses new pods" in b for b in predicted.get("breaks", []))
        kubectl(*line.split()[1:])
        until(lambda: running(name) == 1, 20)
        back = until(lambda: running(name) == 2, 45)
        verdict = predicted.get("verdict")
        if back is said or verdict != ("allow" if what is None else "deny"):
            problems.append(f"plan said {verdict}, refused new pods: {said}; the pod came back: {back}")
        row = {"verdict": verdict, "predictedBack": not said, "back": back}
    finally:
        remove(name, None)
        kubectl("-n", ON, "delete", "deploy", name, "--ignore-not-found", "--wait=false", check=False)
    return {"case": name, "correct": not problems, "problems": problems, "requests": [row]}


#: Each request that starting a pod needs, and none at all as the control.
STARTS: list[tuple[str, dict[str, Any] | None]] = [
    ("start-control", None),
    ("start-create", rule(["pods"])),
    ("start-binding", rule(["pods/binding"])),
    ("start-status", rule(["pods/status"], operations=["UPDATE"])),
]


#: name, the policy of a webhook that is there before, the one the command leaves (None: no such object), whether the
#: API server then refuses a pod, and the verdict. Nothing answers any of them.
EDITS: list[tuple[str, str | None, str | None, bool, str]] = [
    ("hook-added", None, "Fail", True, "deny"),
    ("hook-added-open", None, "Ignore", False, "allow"),
    ("hook-closed", "Ignore", "Fail", True, "deny"),
    ("hook-deleted", "Fail", None, False, "allow"),
]


def edited(name: str, was: str | None, then: str | None, refuses: bool, verdict: str) -> dict[str, Any]:
    """`plan` is asked first, the command runs, and a pod is sent to the API server."""
    problems: list[str] = []
    fields = {"rules": [rule(["pods"])], **BY_LABEL}
    target = f"validatingwebhookconfiguration outage-{name}"
    try:
        if was is not None:
            ok, err = apply(config(name, **fields, failurePolicy=was))
            if not ok:
                raise RuntimeError(err)
            if was == "Fail" and not until(lambda: refused(pod(ON))[0]):
                raise RuntimeError("the webhook that was there never refused a pod")
        path = Path(f"outage-{name}.json")
        path.write_text(json.dumps(config(name, **fields, failurePolicy=then or "")), encoding="utf-8")
        line = f"kubectl delete {target}" if then is None else f"kubectl apply -f {path}"
        p = subprocess.run([KUBE_NOOB, "--cluster-enabled", "--format", "json", "plan", line], capture_output=True,
                           text=True, timeout=120, check=False)  # fmt: skip
        said = json.loads(p.stdout)
        kubectl(*line.split()[1:])
        path.unlink()
        now = until(lambda: refused(pod(ON))[0] is refuses)
        time.sleep(5)
        if not now or refused(pod(ON))[0] is not refuses:
            problems.append(f"a pod is refused: {not refuses}, and the case expects {refuses}")
        if said["verdict"] != verdict or bool(said["breaks"]) is not refuses:
            problems.append(f"plan said {said['verdict']}, breaks {said['breaks']}, {said['notDetermined']}")
    finally:
        remove(name, pod(ON))
    return {"case": name, "correct": not problems, "problems": problems, "requests": [{"verdict": said["verdict"]}]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    a = parser.parse_args()
    version = json.loads(kubectl("version", "-o", "json"))["serverVersion"]["gitVersion"]
    apply(
        *[{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n, "labels": LABEL if n == ON else {}}}
          for n in (ON, OFF, HOME)]
    )  # fmt: skip
    apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "guard", "namespace": HOME},
           "spec": {"selector": {"app": "guard"}, "ports": [{"port": 443}]}})  # fmt: skip
    # A pod is admitted only once its namespace's default ServiceAccount exists.
    for n in (ON, OFF):
        for _ in range(30):
            if items("serviceaccounts", n):
                break
            time.sleep(1)
    rows = []
    runs = [(c[0], lambda c=c: run_case(*c)) for c in CASES] + [(c[0], lambda c=c: not_replaced(*c)) for c in STARTS]
    runs += [(c[0], lambda c=c: edited(*c)) for c in EDITS]
    for name, run in runs:
        try:
            rows.append(run())
        except Exception as exc:  # noqa: BLE001 - a case that did not run is a failure of that case, and is recorded
            rows.append({"case": name, "correct": False, "problems": [f"did not run: {exc!r}"], "requests": []})
    for row in rows:
        print(f"{'ok  ' if row['correct'] else 'FAIL'} {row['case']}: {'; '.join(row['problems']) or 'as predicted'}")
        for p in row["problems"]:
            print(f"::error title=webhook {row['case']} on {version}::{p}")
    right = sum(r["correct"] for r in rows)
    a.out.write_text(json.dumps({"kubernetes": version, "cases": len(rows), "correct": right, "rows": rows}, indent=2))
    for n in (ON, OFF, HOME):
        kubectl("delete", "ns", n, "--wait=false", check=False)
    print(f"{right} of {len(rows)} webhook predictions matched Kubernetes {version}")
    return 0 if rows and right == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
