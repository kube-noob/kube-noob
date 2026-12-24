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
        ({"containerStatuses": [{"ready": False, "restartCount": 7, "state": {"running": {}}}]}, ""),
        ({"conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}, ""),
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
    assert r["verdict"] == "not-determined" and "in Kubernetes 1.35.0 to 1.35.3" in str(r["notDetermined"])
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


# -- found by the review ------------------------------------------------------------------------------------------


def _file(objects: list[Obj], image: str = "db:2", **spec: Any) -> Obj:
    file: Obj = json.loads(json.dumps(objects[1]))
    file["spec"]["template"]["spec"]["containers"][0]["image"] = image
    file["spec"].update(spec)
    return file


def test_a_template_and_a_number_in_one_file() -> None:
    objects = _world({2: CRASH})
    r = _plan("kubectl apply -f db.yaml", objects, _file(objects, replicas=2))
    assert not r["blocks"] and r["stops"] == ["shop/db-2"], "the broken pod is one too many now, and goes"
    assert "2 pods" in str(r["replaces"])
    objects = _world({0: CRASH})
    r = _plan("kubectl apply -f db.yaml", objects, _file(objects, replicas=2))
    assert len(r["blocks"]) == 1 and "removes no pod: pod shop/db-0" in r["blocks"][0] and not r["stops"]


def _gone(node: str | None = "n1") -> tuple[dict[int, Obj], list[Obj]]:
    ready = {"type": "Ready", "status": "True" if node == "n1" else "Unknown"}
    return {1: {}}, [{"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}, "spec": {},
                      "status": {"conditions": [ready]}}]  # fmt: skip


@pytest.mark.parametrize("command", [RESTART, "kubectl scale sts/db --replicas=5", "kubectl scale sts/db --replicas=1"])
@pytest.mark.parametrize(("node", "verdict"), [("n1", "not-determined"), ("dead", "deny")])
def test_a_pod_that_is_being_deleted_holds_it_up(command: str, node: str, verdict: str) -> None:
    broken, nodes = _gone(node)
    objects = [*_world(broken), *nodes]
    pod = next(o for o in objects if o["metadata"]["name"] == "db-1")
    pod["metadata"]["deletionTimestamp"] = "2026-12-24T12:00:00Z"
    pod["spec"]["nodeName"] = "n1"
    r = _plan(command, objects)
    assert r["verdict"] == verdict and "db-1" in str([*r["blocks"], *r["notDetermined"]])


def test_a_failed_pod_above_a_broken_one() -> None:
    objects = _world({1: CRASH, 2: {}})
    objects[-1]["status"] = {"phase": "Failed"}
    r = _plan("kubectl scale sts/db --replicas=1", objects)
    assert r["verdict"] == "deny" and not r["stops"]
    assert "removes no pod: pod shop/db-2 is not ready (it has failed)" in r["blocks"][0]
    assert "Delete that pod" in r["blocks"][0]


def test_ordinals_that_start_later_and_a_partition() -> None:
    spec: Obj = {"ordinals": {"start": 5}, "updateStrategy": {"rollingUpdate": {"partition": 1}}}
    r = _plan(RESTART, _world({5: CRASH}, **spec))
    assert "does not start" in r["blocks"][0] and "delete it" not in r["blocks"][0]
    r = _plan(RESTART, _world({}, **spec))
    assert "2 pods" in str(r["replaces"]) and "below ordinal 6" in str(r["notes"])
    nothing = {"updateStrategy": {"rollingUpdate": {"partition": 9}}}
    assert _plan(RESTART, _world({0: CRASH}, **nothing))["blocks"] == [], "nothing would be replaced anyway"


def test_what_the_same_files_may_repair() -> None:
    waits: Obj = {
        "containerStatuses": [{"ready": False, "state": {"waiting": {"reason": "CreateContainerConfigError"}}}]
    }
    objects = _world({1: waits})
    settings = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "db"}, "data": {}}
    assert _plan("kubectl apply -f x", objects, _file(objects))["blocks"]
    r = _plan("kubectl apply -f x", objects, _file(objects), settings)
    assert not r["blocks"] and r["verdict"] == "not-determined"


def test_a_scale_goes_by_ordinals_and_not_by_the_number_of_pods() -> None:
    objects = [o for o in _world({}, replicas=2, count=2) if o["metadata"]["name"] != "db-0"]
    assert _plan("kubectl scale sts/db --replicas=1", objects)["stops"] == ["shop/db-1"]


def test_ready_and_not_running_is_not_ready() -> None:
    objects = _world({1: {}})
    pod = objects[-2]
    pod["status"] = {"phase": "Pending", "conditions": [{"type": "Ready", "status": "True"}]}
    assert _plan(RESTART, objects)["verdict"] == "not-determined"


def test_recreate_does_not_wait() -> None:
    r = _plan(RESTART, _world({1: CRASH}, updateStrategy={"type": "Recreate"}))
    assert not r["blocks"] and len(r["replaces"]) == 3


def test_a_lower_pod_that_only_starts_comes_first() -> None:
    r = _plan(RESTART, _world({0: {}, 1: CRASH}))
    assert r["blocks"][0].endswith("until you delete it after the change and pod shop/db-0, which is not ready now, is")


def test_a_node_that_is_not_there_is_not_a_dead_one() -> None:
    objects = _world({1: {}})
    pod = next(o for o in objects if o["metadata"]["name"] == "db-1")
    pod["metadata"]["deletionTimestamp"] = "2026-12-24T12:00:00Z"
    pod["spec"]["nodeName"] = "n1"
    other = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n2"}, "spec": {}}
    silent = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}, "spec": {}}
    for nodes in ([], [other], [silent]):
        assert _plan(RESTART, [*objects, *nodes])["verdict"] == "not-determined"
    dead = {**silent, "status": {"conditions": [{"type": "Ready", "status": "Unknown"}]}}
    r = _plan(RESTART, [*objects, dead])
    assert "until you remove its node or force its deletion after the change" in r["blocks"][0]


@pytest.mark.parametrize("above", [{}, CRASH])
def test_a_pod_above_one_that_only_starts_goes_in_a_moment(above: Obj) -> None:
    objects = _world({1: {}, 2: above})
    if not above:
        objects[-1]["status"] = {"phase": "Failed"}
    r = _plan("kubectl scale sts/db --replicas=1", objects)
    assert r["verdict"] == "not-determined" and not r["blocks"]


@pytest.mark.parametrize("status", ["x", 5, ["x"], True, {"conditions": 5}, {"containerStatuses": "x"}])
def test_an_odd_status_is_no_allow_and_no_crash(status: Any) -> None:
    for at in (0, 1):
        objects = _world({})
        objects[-1 - at]["status"] = status
        for command in (RESTART, "kubectl scale sts/db --replicas=1"):
            assert _plan(command, objects)["verdict"] != "allow"
    node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}, "spec": {}, "status": {"conditions": 5}}
    objects = [*_world({}), node]
    objects[-2]["metadata"]["deletionTimestamp"] = "2026-12-24T12:00:00Z"
    objects[-2]["spec"]["nodeName"] = "n1"
    assert _plan(RESTART, objects)["verdict"] == "not-determined"
