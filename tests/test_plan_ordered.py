"""`kube-noob plan`: a StatefulSet that does nothing with a change, because of a pod that is broken (G630)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from kube_noob import impact

Obj = dict[str, Any]
CRASH: Obj = {"containerStatuses": [{"ready": False, "restartCount": 5,
                                     "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}  # fmt: skip


def _pod(n: int, broken: Obj | None) -> Obj:
    owner = [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "controller": True, "uid": "u"}]
    ready = {"type": "Ready", "status": "True" if broken is None else "False"}
    more = dict(broken or {})
    return {"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": f"db-{n}", "namespace": "shop", "labels": {"app": "db"}, "ownerReferences": owner},
            "spec": {"containers": [{"name": "c", "image": "db:1"}]},
            "status": {"phase": "Running", "conditions": [ready, *more.pop("conditions", [])], **more}}  # fmt: skip


def _world(broken: dict[int, Obj], count: int = 3, replicas: int = 3, **spec: Any) -> list[Obj]:
    start = (spec.get("ordinals") or {}).get("start", 0)
    template = {"metadata": {"labels": {"app": "db"}}, "spec": {"containers": [{"name": "c", "image": "db:1"}]}}
    held = {"replicas": replicas, "serviceName": "db", "selector": {"matchLabels": {"app": "db"}}, "template": template}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}},
        {"apiVersion": "apps/v1", "kind": "StatefulSet", "metadata": {"name": "db", "namespace": "shop", "uid": "u"},
         "spec": {**held, **spec}},
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "db", "namespace": "shop"},
         "spec": {"selector": {"app": "db"}, "ports": [{"port": 5432}]}},
        *(_pod(n, broken.get(n)) for n in range(start, start + count)),
    ]  # fmt: skip


def _plan(command: str, objects: list[Obj], *files: Obj) -> Obj:
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}), complete=True)
    return impact.plan(command, lambda _: (world, None, "shop"), lambda _: [json.dumps(f) for f in files])


RESTART = "kubectl rollout restart sts/db"


def test_a_fix_never_reaches_the_pod_that_needs_it() -> None:
    objects = _world({1: CRASH}, count=2)
    fixed = json.loads(json.dumps(objects[1]))
    fixed["spec"]["template"]["spec"]["containers"][0]["image"] = "db:2"
    r = _plan("kubectl apply -f db.yaml", objects, fixed)
    assert r["verdict"] == "deny" and not r["replaces"] and not r["interrupts"]
    assert r["blocks"] == [
        "the update of StatefulSet shop/db does not start: pod shop/db-1 is not ready (CrashLoopBackOff), and its "
        "controller waits for that before it replaces any pod. The new template does not reach that pod either, until "
        "you delete it after the change"
    ]
    assert _plan(RESTART, objects)["blocks"] == r["blocks"]


def test_when_all_are_ready_or_nothing_says_that_one_is_broken() -> None:
    assert _plan(RESTART, _world({}))["verdict"] == "allow"
    r = _plan(RESTART, _world({1: {}}))
    assert r["verdict"] == "not-determined" and not r["blocks"]
    assert "starts only when pod shop/db-1 is ready" in str(r["notDetermined"])


@pytest.mark.parametrize(
    ("broken", "says"),
    [
        ({"containerStatuses": [{"ready": False, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}, "ImagePull"),
        ({"initContainerStatuses": [{"ready": False, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}, "Crash"),
        ({"containerStatuses": [{"ready": False, "restartCount": 7, "state": {"running": {}}}]}, "7 restarts"),
        ({"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}, "Unschedulable"),
        ({"containerStatuses": [{"ready": False, "state": {"waiting": {"reason": "ContainerCreating"}}}]}, ""),
        ({"containerStatuses": [{"ready": True, "restartCount": 7, "state": {"running": {}}}]}, ""),
    ],
)
def test_what_does_not_get_better_by_itself(broken: Obj, says: str) -> None:
    r = _plan(RESTART, _world({0: broken}))
    assert (r["verdict"], bool(r["blocks"])) == (("deny", True) if says else ("not-determined", False))
    assert says in str(r["blocks"])


def test_the_directions_of_a_scale() -> None:
    r = _plan("kubectl scale sts/db --replicas=2", _world({0: CRASH}))
    assert r["verdict"] == "deny" and not r["stops"] and "removes no pod: pod shop/db-0" in r["blocks"][0]
    r = _plan("kubectl scale sts/db --replicas=5", _world({1: CRASH}))
    assert "adds no pod: pod shop/db-1" in r["blocks"][0]
    r = _plan("kubectl scale sts/db --replicas=1", _world({1: CRASH}))
    assert not r["blocks"] and sorted(r["stops"]) == ["shop/db-1", "shop/db-2"]
    # The first broken one may go, a second one above it may not.
    r = _plan("kubectl scale sts/db --replicas=0", _world({0: CRASH, 1: CRASH}))
    assert r["stops"] == ["shop/db-2"] and "stops after 1 pod: pod shop/db-1" in r["blocks"][0]
    assert not _plan("kubectl scale sts/db --replicas=0", _world({2: CRASH}))["blocks"]


def test_parallel_pods_and_other_ordinals() -> None:
    r = _plan(RESTART, _world({1: CRASH}, podManagementPolicy="Parallel"))
    assert r["verdict"] == "not-determined" and "from Kubernetes 1.35" in str(r["notDetermined"])
    two = {"rollingUpdate": {"maxUnavailable": 2}}
    r = _plan(RESTART, _world({1: CRASH}, podManagementPolicy="Parallel", updateStrategy=two))
    assert not r["blocks"] and not r["notDetermined"]
    assert not _plan("kubectl scale sts/db --replicas=2", _world({0: CRASH}, podManagementPolicy="Parallel"))["blocks"]
    r = _plan(RESTART, _world({6: CRASH}, ordinals={"start": 5}))
    assert "pod shop/db-6 is not ready" in r["blocks"][0]
    r = _plan(RESTART, _world({0: CRASH}, updateStrategy={"rollingUpdate": {"partition": 1}}))
    assert "does not start" in r["blocks"][0] and "delete it" not in r["blocks"][0], "below the partition it stays old"


def test_a_deployment_is_not_held_up() -> None:
    objects = json.loads(json.dumps(_world({1: CRASH})).replace("StatefulSet", "Deployment"))
    assert not _plan("kubectl rollout restart deploy/db", objects)["blocks"]
