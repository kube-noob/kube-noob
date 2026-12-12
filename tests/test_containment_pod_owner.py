"""An exported Pod's runtime evidence reaches the workload that owns it (G516).

`_Workloads.of_pod` returned only the Pod itself when the input held it. A cluster export holds both the Deployment and
its Pods (`kube-noob collect` writes both), so a command run in `web-7c9d8-abcde` took the Pod's verdict away and left
`Deployment/shop/web` contained (found by red team rt20 while reviewing G513). Every audit, sensor and chain reading
went through the same call. The rules held here:

- **The owner is found by the Pod's ownerReferences**: a ReplicaSet, Job, StatefulSet or DaemonSet the input holds,
  else the Deployment or CronJob whose name the ReplicaSet's or Job's is made from.
- **Negative control: a bare Pod (no ownerReferences) whose name only looks like a Deployment's stays its own.**
"""

from __future__ import annotations

import copy
from typing import Any

from tests.test_containment_runtime import T0, _event, _run
from tests.test_containment_sideways import BASE, NS, _dep

Doc = dict[str, Any]
POD = "web-7c9d8-abcde"


def _pod(name: str = POD, owner: tuple[str, str] | None = ("ReplicaSet", "web-7c9d8")) -> Doc:
    d = copy.deepcopy(_dep("web"))
    spec = d["spec"]["template"]["spec"]
    meta: Doc = {"name": name, "namespace": NS, "labels": d["spec"]["template"]["metadata"].get("labels", {})}
    if owner:
        meta["ownerReferences"] = [{"apiVersion": "apps/v1", "kind": owner[0], "name": owner[1], "controller": True}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec, "status": {"phase": "Running"}}


def _verdicts(report: Doc) -> dict[str, str]:
    return {w["workload"]: w["verdict"] for w in report["workloads"]}


def _exec(pod: str = POD) -> Doc:
    return _event("create", "pods", pod, sub="exec", at="2026-12-08T10:30:00Z")


def test_a_command_run_in_an_exported_pod_takes_its_deployments_verdict_away() -> None:
    report = _run([_exec()], [_dep("web"), _pod(), *BASE], since=T0)
    got = _verdicts(report)
    assert got[f"Pod/{NS}/{POD}"] != "contained"
    assert got[f"Deployment/{NS}/web"] != "contained", got


def test_the_negative_control_a_bare_pod_that_only_looks_like_the_deployments_is_its_own() -> None:
    report = _run([_exec()], [_dep("web"), _pod(owner=None), *BASE], since=T0)
    got = _verdicts(report)
    assert got[f"Pod/{NS}/{POD}"] != "contained"
    assert got[f"Deployment/{NS}/web"] == "contained", got


def test_a_replicaset_the_input_holds_is_the_owner() -> None:
    rs = copy.deepcopy(_dep("web-7c9d8"))
    rs["kind"] = "ReplicaSet"
    report = _run([_exec()], [rs, _pod(), *BASE], since=T0)
    assert _verdicts(report)[f"ReplicaSet/{NS}/web-7c9d8"] != "contained"


def test_a_job_pod_reaches_its_cronjob() -> None:
    cron = copy.deepcopy(_dep("nightly"))
    cron["kind"], cron["apiVersion"] = "CronJob", "batch/v1"
    cron["spec"] = {"schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": cron["spec"]["template"]}}}
    pod = _pod("nightly-29012345-q7z2k", ("Job", "nightly-29012345"))
    report = _run([_exec("nightly-29012345-q7z2k")], [cron, pod, *BASE], since=T0)
    assert _verdicts(report)[f"CronJob/{NS}/nightly"] != "contained", _verdicts(report)
