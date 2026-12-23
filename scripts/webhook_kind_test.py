#!/usr/bin/env python3
"""Hold `kube-noob policy outage` to a real API server: predict, break a webhook, ask it to admit objects (G613).

Each webhook here points at a Service with nothing behind it, which is what an outage looks like to the API server.
It is limited to namespaces and objects this script makes, so the cluster itself keeps working. For each one the script
asks kube-noob whether a request goes to the webhook, sends that request, and compares. Then a workload loses a pod
while such a webhook is down, and `kube-noob plan` must have said that no replacement comes.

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
    ("subresources-only", {"rules": [rule(["pods/*"])], **BY_LABEL}, [pod(ON)]),
    ("other-operation", {"rules": [rule(["pods"], operations=["DELETE"])], **BY_LABEL}, [pod(ON)]),
    # A cluster-scoped object is sent whatever the namespaceSelector says, unless the rule's scope leaves it out.
    ("cluster-scoped", {"rules": [rule(["priorityclasses"], "scheduling.k8s.io")], **BY_LABEL}, [PRIORITY]),
    ("cluster-scope-off", {"rules": [rule(["priorityclasses"], "scheduling.k8s.io", scope="Namespaced")], **BY_LABEL},
     [PRIORITY]),
    ("fails-open", {"rules": [rule(["pods"])], "failurePolicy": "Ignore", **BY_LABEL}, [pod(ON)]),
]  # fmt: skip


def apply(*objects: dict[str, Any], dry: bool = False) -> tuple[bool, str]:
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)})
    extra = ["--dry-run=server"] if dry else []
    p = subprocess.run([KUBECTL, "create", *extra, "-f", "-"], input=text, capture_output=True, text=True,
                       timeout=120, check=False)  # fmt: skip
    return p.returncode == 0, p.stderr.strip()


def settled(name: str, present: bool) -> None:
    """The API server reads webhook objects from a cache: wait until a canary in ON shows the change arrived."""
    time.sleep(3)
    found = [w["metadata"]["name"] for w in items("validatingwebhookconfigurations")]
    if (name in found) is not present:
        raise RuntimeError(f"{name} is {'not ' if present else 'still '}there")


def asked(hook: webhooks.Hook, o: dict[str, Any], labels: dict[str, dict[str, str]]) -> bool | None:
    group, _, _ = o["apiVersion"].rpartition("/")
    namespace = o["metadata"].get("namespace")
    plural = {"Pod": "pods", "ConfigMap": "configmaps", "PriorityClass": "priorityclasses"}[o["kind"]]
    return webhooks.matches(hook, "CREATE", group, plural, namespace=namespace,
                            namespace_labels=labels.get(namespace) if namespace else None,
                            labels=o["metadata"].get("labels") or {})  # fmt: skip


def run_case(name: str, fields: dict[str, Any], objects: list[dict[str, Any]]) -> dict[str, Any]:
    made = config(name, **fields)
    labels = {n["metadata"]["name"]: n["metadata"].get("labels") or {} for n in items("namespaces")}
    ok, err = apply(made)
    if not ok:
        raise RuntimeError(f"{name}: {err}")
    problems, rows = [], []
    try:
        settled(made["metadata"]["name"], True)
        live = next(w for w in items("validatingwebhookconfigurations") if w["metadata"]["name"] == f"outage-{name}")
        (hook,), missing = webhooks.read_hooks([("ValidatingWebhookConfiguration", live)])
        problems += missing
        for o in objects:
            who = f"{o['kind']} {o['metadata'].get('namespace', '')} {o['metadata'].get('labels') or ''}".strip()
            predicted = hook.closed and asked(hook, o, labels) is True
            admitted, err = apply(o, dry=True)
            refused = not admitted and REFUSED in err
            rows.append({"object": who, "predictedRefused": predicted, "refused": refused})
            if not admitted and not refused:
                problems.append(f"{who}: refused for another reason: {err[:200]}")
            elif refused is not predicted:
                problems.append(
                    f"{who}: predicted {'refused' if predicted else 'admitted'}, and it was not: {err[:200]}"
                )
        p = subprocess.run([KUBE_NOOB, "--cluster-enabled", "--format", "json", "policy", "outage"],
                           capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
        report = next(r for r in json.loads(p.stdout)["webhooks"] if r["webhook"].startswith(name + "."))
        want = "refuses" if hook.closed else "stops checking"
        if (p.returncode, report["state"], report["whenDown"]) != (1, "down", want):
            problems.append(f"policy outage: exit {p.returncode}, {report['state']}, {report['whenDown']}")
    finally:
        kubectl("delete", "validatingwebhookconfiguration", f"outage-{name}", "--ignore-not-found")
        settled(f"outage-{name}", False)
    return {"case": name, "correct": not problems, "problems": problems, "requests": rows}


def not_replaced() -> dict[str, Any]:
    """A pod is deleted while a webhook that fails closed is down, once predicted and once without the webhook."""
    spec = {"replicas": 2, "selector": {"matchLabels": {"app": "web"}}, "template": {
        "metadata": {"labels": {"app": "web"}},
        "spec": {"terminationGracePeriodSeconds": 0, "containers": [{"name": "c", "image": IMAGE}]}}}  # fmt: skip
    ok, err = apply({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": ON},
                     "spec": spec})  # fmt: skip
    if not ok:
        raise RuntimeError(err)
    kubectl("-n", ON, "rollout", "status", "deploy/web", "--timeout=120s")
    problems, rows = [], []
    for down in (False, True):
        if down:
            apply(config("not-replaced", rules=[rule(["pods"])], **BY_LABEL))
            settled("outage-not-replaced", True)
        name = next(p["metadata"]["name"] for p in items("pods", ON) if not p["metadata"].get("deletionTimestamp"))
        line = f"kubectl -n {ON} delete pod {name}"
        p = subprocess.run([KUBE_NOOB, "--cluster-enabled", "--format", "json", "plan", line], capture_output=True,
                           text=True, timeout=120, check=False)  # fmt: skip
        predicted = json.loads(p.stdout)
        said = any("refuses new pods" in b for b in predicted["breaks"])
        kubectl(*line.split()[1:])
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            left = [x for x in items("pods", ON) if x["metadata"]["name"] != name]
            if len(left) == spec["replicas"]:
                break
            time.sleep(2)
        replaced = len(left) == spec["replicas"]
        rows.append({"webhookDown": down, "verdict": predicted["verdict"], "predicted": not said, "replaced": replaced})
        if replaced is said or predicted["verdict"] != ("deny" if down else "allow"):
            problems.append(f"webhook down {down}: plan said {predicted['verdict']}, and the pod came back: {replaced}")
    kubectl("delete", "validatingwebhookconfiguration", "outage-not-replaced", "--ignore-not-found")
    return {"case": "pod-not-replaced", "correct": not problems, "problems": problems, "requests": rows}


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
    for run in (*(lambda c=c: run_case(*c) for c in CASES), not_replaced):
        try:
            rows.append(run())
        except (RuntimeError, subprocess.SubprocessError, ValueError, StopIteration) as exc:
            rows.append({"case": "a case did not run", "correct": False, "problems": [repr(exc)], "requests": []})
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
