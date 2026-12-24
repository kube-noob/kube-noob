"""`kube-noob plan`: whether the ResourceQuotas of the namespace let a command make the pods it needs (G625).

The rules are the API server's own, read from its source at v1.35.0. scripts/quota_kind_test.py holds the same
predictions to real clusters.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import impact, proof, quota
from kube_noob.cli import main
from tests import bounds
from tests.test_plan_impact import Cluster, _o, _says

Obj = dict[str, Any]


def _box(name: str = "c", **more: Any) -> Obj:
    sizes = {k: more.pop(k) for k in ("requests", "limits") if k in more}
    return {"name": name, **more, **({"resources": sizes} if sizes else {})}


def _app(
    n: int = 3, kind: str = "Deployment", name: str = "web", *, run: int | None = None, ready: bool = True,
    boxes: list[Obj] | None = None, pod: Obj | None = None, **spec: Any,
) -> list[Obj]:  # fmt: skip
    """A workload that asks for ``n`` pods and runs ``run``, with a Service in front."""
    pod_spec = {"containers": boxes or [_box()], **(pod or {})}
    labels = {"app": name}
    top = _o(kind, name, api="apps/v1", spec={
        **({} if kind == "DaemonSet" else {"replicas": n}),
        "selector": {"matchLabels": labels},
        "template": {"metadata": {"labels": labels}, "spec": pod_spec}, **spec})  # fmt: skip
    if kind == "DaemonSet":
        top["status"] = {"desiredNumberScheduled": n, "currentNumberScheduled": n if run is None else run}
    above, out = top, [top]
    if kind == "Deployment":
        body = {"replicas": n, "template": top["spec"]["template"]}
        above = _o("ReplicaSet", f"{name}-1", api="apps/v1", owner=top, spec=body)
        out.append(above)
    runs = {"phase": "Running", "conditions": [{"type": "Ready", "status": str(ready)}]}
    for i in range(n if run is None else run):
        out.append(_o("Pod", f"{above['metadata']['name']}-{i}", owner=above, meta={"labels": labels},
                      spec={"nodeName": "n1", **copy.deepcopy(pod_spec)},
                      status=copy.deepcopy(runs)))  # fmt: skip
    return [*out, _o("Service", name, spec={"selector": labels})]


def _quota(used: Obj, hard: Obj, name: str = "compute", **spec: Any) -> Obj:
    return _o("ResourceQuota", name, spec={"hard": hard, **spec}, status={"hard": hard, "used": used})


def _plan(command: str, objects: list[Obj], refuse: set[str] | None = None) -> Obj:
    world = Cluster([_o("Namespace", "shop", None), *objects], refuse)
    return impact.plan(command, lambda context: (impact.LiveWorld(world), context or "here", "shop"))


UP = "kubectl scale deploy/web --replicas=5"
RESTART = "kubectl rollout restart deploy/web"
ROLL = {"strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": 1, "maxUnavailable": 1}}}
FULL = _quota({"pods": "3"}, {"pods": "3"})


# -- a scale-up ----------------------------------------------------------------------------------------------------


def test_a_scale_up_says_how_many_of_the_new_pods_are_let_in() -> None:
    r = _plan(UP, [*_app(), _quota({"pods": "3"}, {"pods": "4"})])
    assert r["verdict"] == "deny" and _says(r["refuses"], "asks for 5 pods and runs 4", "3 of 4 pods used now")
    assert _plan(UP, [*_app(), _quota({"pods": "3"}, {"pods": "5"})])["verdict"] == "allow"
    assert _plan(UP, _app())["verdict"] == "allow", "no quota, no limit"


def test_what_the_pods_ask_for_counts_and_not_only_how_many_there_are() -> None:
    web = _app(boxes=[_box(requests={"cpu": "500m"}, limits={"memory": "1Gi"}), _box("log", requests={"cpu": "250m"})])
    cpu = _quota({"requests.cpu": "2250m"}, {"requests.cpu": "3"})
    # The quota demands an amount of every container, and both have one.
    r = _plan(UP, [*web, cpu])
    assert _says(r["refuses"], "runs 4", "2250m of 3 requests.cpu used now", "each pod adds 750m")
    memory = _plan(UP, [*web, _quota({"limits.memory": "3Gi"}, {"limits.memory": "9Gi"})])
    assert _says(memory["refuses"], "runs 3", "demands a memory limit of every container", "container log has none")


def test_a_quota_of_other_pods_does_not_count() -> None:
    small = _quota({"pods": "3"}, {"pods": "3"}, scopes=["NotBestEffort"])
    assert _plan(UP, [*_app(), small])["verdict"] == "allow", "these pods ask for nothing, so they are BestEffort"
    sized = _app(boxes=[_box(requests={"cpu": "1"})])
    assert _plan(UP, [*sized, small])["verdict"] == "deny"
    high = {"matchExpressions": [{"scopeName": "PriorityClass", "operator": "In", "values": ["high"]}]}
    by_class = _quota({"pods": "3"}, {"pods": "3"}, scopeSelector=high)
    assert _plan(UP, [*_app(pod={"priorityClassName": "low"}), by_class])["verdict"] == "allow"
    assert _plan(UP, [*_app(pod={"priorityClassName": "high"}), by_class])["verdict"] == "deny"


def test_a_limit_range_gives_what_the_quota_demands() -> None:
    q = _quota({"limits.memory": "300Mi"}, {"limits.memory": "1Gi"})
    given = {"limits": [{"type": "Container", "default": {"memory": "100Mi"}}]}
    none_running = _app(2, run=0)
    assert _says(_plan(UP, [*none_running, q])["refuses"], "demands a memory limit")
    assert _plan(UP, [*none_running, q, _o("LimitRange", "d", spec=given)])["verdict"] == "allow"
    unread = _plan(UP, [*none_running, q], refuse={"limitranges"})
    assert unread["verdict"] == "not-determined" and _says(unread["notDetermined"], "LimitRanges in shop")


def test_a_stateful_set_is_also_held_by_the_quota_on_its_claims() -> None:
    spec: Obj = {"storageClassName": "fast", "resources": {"requests": {"storage": "10Gi"}}}
    claim = {"metadata": {"name": "data"}, "spec": spec}
    db = _app(2, "StatefulSet", "db", volumeClaimTemplates=[claim])
    up = "kubectl scale sts/db --replicas=5"
    size = "fast.storageclass.storage.k8s.io/requests.storage"
    storage = _quota({size: "20Gi"}, {size: "45Gi"})
    r = _plan(up, [*db, storage])
    assert r["verdict"] == "deny" and _says(r["refuses"], "asks for 5 pods and runs 4", "claims of each pod adds 10Gi")
    # The claim of db-2 is left from before, so only two new ones are made.
    old = _o("PersistentVolumeClaim", "data-db-2", spec={})
    assert _plan(up, [*db, old, storage])["verdict"] == "allow"
    del spec["storageClassName"]
    assert _says(_plan(up, [*db, storage])["notDetermined"], "storage class", "default was not read")


def test_two_workloads_that_want_the_same_room_are_judged_together() -> None:
    both = [*_app(1), *_app(1, name="api")]
    up = "kubectl scale deploy web api --replicas=2"
    r = _plan(up, [*both, _quota({"pods": "2"}, {"pods": "3"})])
    assert r["verdict"] == "deny" and _says(r["refuses"], "not all of the new pods", "web", "api", "add 2")
    assert _plan(up, [*both, _quota({"pods": "2"}, {"pods": "4"})])["verdict"] == "allow"


# -- a restart -----------------------------------------------------------------------------------------------------


def test_a_restart_needs_room_for_one_more_pod_when_none_may_be_down() -> None:
    r = _plan(RESTART, [*_app(), FULL])  # 25% of 3 rounds to one more and none less
    assert r["verdict"] == "deny" and _says(r["refuses"], "stops with 3 old and 0 new pods", "old pods keep running")
    assert r["breaks"] == [] and not _says(r["replaces"], "Deployment shop/web")
    assert _plan(RESTART, [*_app(), _quota({"pods": "3"}, {"pods": "4"})])["verdict"] == "allow"


def test_a_restart_that_may_take_one_down_makes_its_own_room() -> None:
    r = _plan(RESTART, [*_app(**ROLL), FULL])
    assert r["verdict"] == "allow" and _says(
        r["notes"], "gets through as its old pods go", "can take a quarter of an hour"
    )
    assert not _says(_plan(RESTART, [*_app(**ROLL), _quota({"pods": "3"}, {"pods": "9"})])["notes"], "minutes")
    over = _plan(RESTART, [*_app(4, **ROLL), _quota({"pods": "4"}, {"pods": "3"})])
    assert _says(over["refuses"], "stops with 3 old and 0 new pods, 1 fewer than now")
    assert _says(over["reduces"], "Service shop/web goes from 4 to 3")


def test_a_deployment_that_recreates_can_lose_every_pod() -> None:
    web = _app(strategy={"type": "Recreate"})
    assert _plan(RESTART, [*web, FULL])["breaks"] == []
    cut = _plan(RESTART, [*web, _quota({"pods": "3"}, {"pods": "1"})])
    assert _says(cut["refuses"], "2 of 3 pods", "are not made again") and cut["breaks"] == []
    none = _plan(RESTART, [*web, _quota({"limits.cpu": "0"}, {"limits.cpu": "4"})])
    assert _says(none["breaks"], "Service shop/web", "last ready endpoint") and _says(none["ends"], "left with no pod")
    sets = _plan(RESTART, [*web, _quota({"count/replicasets.apps": "1"}, {"count/replicasets.apps": "1"})])
    assert _says(sets["breaks"], "Service shop/web"), "the old pods go before the new ReplicaSet is refused"


def test_a_rolling_update_that_gets_no_replica_set_leaves_the_old_pods() -> None:
    r = _plan(RESTART, [*_app(**ROLL), _quota({"count/replicasets.apps": "5"}, {"count/replicasets.apps": "5"})])
    assert _says(r["refuses"], "stops with 3 old and 0 new pods", "5 of 5 count/replicasets.apps")


def test_a_stateful_set_over_its_quota_loses_the_last_pod_and_stops() -> None:
    db = _app(3, "StatefulSet", "db")
    r = _plan("kubectl rollout restart sts/db", [*db, _quota({"pods": "3"}, {"pods": "2"})])
    assert r["stops"] == ["shop/db-2"] and _says(r["refuses"], "does not get through, 1 fewer than now")
    assert _plan("kubectl rollout restart sts/db", [*db, FULL])["verdict"] == "allow"


def test_a_daemon_set_that_starts_the_new_pod_first_needs_the_room() -> None:
    how = {"updateStrategy": {"rollingUpdate": {"maxSurge": 1, "maxUnavailable": 0}}}
    agents = "kubectl rollout restart ds/agent"
    assert _says(_plan(agents, [*_app(3, "DaemonSet", "agent", **how), FULL])["refuses"], "old pods keep running")
    assert _plan(agents, [*_app(3, "DaemonSet", "agent"), FULL])["verdict"] == "allow"


def test_a_restart_that_was_already_short_of_pods() -> None:
    r = _plan(RESTART, [*_app(5, run=3, **ROLL), FULL])
    assert _says(r["refuses"], "stops with 3 old and 0 new pods"), "the room it frees was never there"


# -- a pod that is deleted or evicted ------------------------------------------------------------------------------


def test_a_deleted_pod_comes_back_only_while_the_quota_has_room() -> None:
    delete = "kubectl delete pod web-1-0"
    assert _plan(delete, [*_app(), FULL])["verdict"] == "allow"
    r = _plan(delete, [*_app(), _quota({"pods": "3"}, {"pods": "2"})])
    assert r["verdict"] == "deny" and r["stops"] == ["shop/web-1-0"] and _says(r["refuses"], "is not made again")
    last = _plan(delete, [*_app(1), _quota({"pods": "1"}, {"pods": "0"})])
    assert _says(last["breaks"], "Service shop/web") and last["interrupts"] == [], "for good, and not for a moment"


def test_a_pod_a_quota_refuses_waits_for_no_node() -> None:
    nodes = [_o("Node", "n1", None, spec={}, status={"allocatable": {"cpu": "4", "pods": "9"}})]
    r = _plan("kubectl drain n1", [*nodes, *_app(1), _quota({"pods": "1"}, {"pods": "0"})])
    assert _says(r["refuses"], "shop/web-1-0", "not made again") and r["strands"] == []


def test_another_workload_may_take_the_room_first() -> None:
    r = _plan("kubectl delete pod web-1-0", [*_app(2), *_app(3, name="api", run=1), FULL])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "ReplicaSet shop/api-1", "may take the room")


# -- what is not known ---------------------------------------------------------------------------------------------


def test_what_was_not_read_is_not_an_allow() -> None:
    delete = "kubectl delete pod web-1-0"
    r = _plan(delete, _app(), refuse={"resourcequotas"})
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "resourcequotas in shop could not be read")
    bare = _o("ResourceQuota", "compute", spec={"hard": {"pods": "9"}})
    assert _says(_plan(delete, [*_app(), bare])["notDetermined"], "carries no status")
    changed = _quota({"pods": "3"}, {"pods": "9"})
    changed["spec"] = {"hard": {"pods": "1"}}
    assert _says(_plan(delete, [*_app(), changed])["notDetermined"], "was changed a moment ago")


def test_pods_on_their_way_out_are_not_taken_for_room_or_for_none() -> None:
    going = _o("Pod", "old", meta={"deletionTimestamp": "2026-12-24T00:00:00Z"}, spec={"containers": [_box()]},
               status={"phase": "Running"})  # fmt: skip
    r = _plan(UP, [*_app(4), going, _quota({"pods": "5"}, {"pods": "5"})])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "being deleted right now")


def test_pods_that_differ_from_their_template_are_taken_both_ways() -> None:
    web = _app(boxes=[_box(requests={"cpu": "1"})])
    for p in (o for o in web if o["kind"] == "Pod"):  # as an autoscaler of requests leaves them
        p["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "2"
    tight = _plan(UP, [*web, _quota({"requests.cpu": "6"}, {"requests.cpu": "8"})])
    assert _says(tight["notDetermined"], "do not ask for what their template now gives")
    assert _plan(UP, [*web, _quota({"requests.cpu": "6"}, {"requests.cpu": "10"})])["verdict"] == "allow"
    for p in (o for o in web if o["kind"] == "Pod"):  # a sidecar that a webhook adds is in every pod
        p["spec"]["containers"] = [_box(requests={"cpu": "1"}), _box("proxy", requests={"cpu": "1"})]
    assert _says(_plan(UP, [*web, _quota({"requests.cpu": "6"}, {"requests.cpu": "8"})])["refuses"], "runs 4")


def test_a_webhook_that_changes_pods_none_of_which_runs() -> None:
    hook = _o("MutatingWebhookConfiguration", "mesh", None, api="admissionregistration.k8s.io/v1")
    rule = {"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"]}
    hook["webhooks"] = [{"name": "mesh.x", "failurePolicy": "Ignore", "rules": [rule],
                         "clientConfig": {"url": "https://mesh"}}]  # fmt: skip
    q = _quota({"requests.cpu": "0"}, {"requests.cpu": "8"})
    web = _app(1, run=0, boxes=[_box(requests={"cpu": "1"})])
    assert _plan(UP, [*web, q])["verdict"] == "allow"
    assert _says(_plan(UP, [*web, q, hook])["notDetermined"], "a mutating webhook may change")


# -- found by the review -------------------------------------------------------------------------------------------


def test_a_set_that_is_short_of_pods_never_starts_its_restart() -> None:
    two = _quota({"pods": "2"}, {"pods": "2"})
    r = _plan("kubectl rollout restart sts/db", [*_app(3, "StatefulSet", "db", run=2), two])
    assert _says(r["refuses"], "does not get through, and the old pods keep running") and r["stops"] == []
    agent = _app(3, "DaemonSet", "agent", run=2)
    assert _says(_plan("kubectl rollout restart ds/agent", [*agent, two])["refuses"], "old pods keep running")


def test_a_job_or_a_replication_controller_may_take_the_room() -> None:
    job = _o("Job", "load", api="batch/v1", spec={"parallelism": 3, "completions": 9}, status={})
    running = _o("Pod", "load-a", owner=job, spec={"containers": [_box()]}, status={"phase": "Running"})
    delete = "kubectl delete pod web-1-0"
    r = _plan(delete, [*_app(2), job, running, FULL])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "Job shop/load", "may take the room")
    job["status"] = {"succeeded": 8}
    assert _plan(delete, [*_app(2), job, running, FULL])["verdict"] == "allow", "it wants no more than the one it runs"
    old = _o("ReplicationController", "old", spec={})
    pod = _o("Pod", "old-a", owner=old, spec={"containers": [_box()]}, status={"phase": "Running"})
    assert _says(_plan(delete, [*_app(2), pod, FULL])["notDetermined"], "ReplicationController shop/old")


def test_finished_pods_count_as_objects_in_a_new_quota() -> None:
    done = [_o("Pod", f"done-{i}", spec={"containers": [_box()]}, status={"phase": "Succeeded"}) for i in range(5)]
    r = _plan("kubectl create quota small --hard=count/pods=5,pods=5", [*_app(), *done])
    assert r["verdict"] == "deny" and _says(r["later"], "8 of 5 count/pods used now")


def test_pods_of_one_set_that_differ_in_size() -> None:
    db = _app(3, "StatefulSet", "db", boxes=[_box(requests={"cpu": "2"})])
    pods = [o for o in db if o["kind"] == "Pod"]
    for p, cpu, when in zip(pods, ("2", "3", "1"), ("3", "2", "1"), strict=True):
        p["spec"]["containers"][0]["resources"]["requests"]["cpu"] = cpu
        p["metadata"]["creationTimestamp"] = f"2026-12-0{when}T00:00:00Z"
    r = _plan("kubectl rollout restart sts/db", [*db, _quota({"requests.cpu": "6"}, {"requests.cpu": "6"})])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "do not all count for the same")


def test_pods_that_are_not_ready_in_a_restart() -> None:
    over = _quota({"pods": "5"}, {"pods": "2"})
    db = _app(3, "StatefulSet", "db")
    db[1]["status"]["conditions"][0]["status"] = "False"
    r = _plan("kubectl rollout restart sts/db", [*db, _quota({"pods": "3"}, {"pods": "2"})])
    assert r["stops"] == [] and _says(r["notDetermined"], "a StatefulSet may replace nothing until it is")
    agent = _app(5, "DaemonSet", "agent")
    for o in agent[1:4]:
        o["status"]["conditions"][0]["status"] = "False"
    assert _says(_plan("kubectl rollout restart ds/agent", [*agent, over])["refuses"], "3 fewer than now")


def test_a_partition_and_its_share_go_by_all_the_pods_of_the_set() -> None:
    def how(**roll: Any) -> Obj:
        return {"updateStrategy": {"rollingUpdate": roll}}

    db = _app(4, "StatefulSet", "db", **how(partition=2))
    over = _quota({"pods": "4"}, {"pods": "3"})
    restart = "kubectl rollout restart sts/db"
    assert _plan(restart, [*db, over])["stops"] == ["shop/db-3"]
    db[1]["status"]["conditions"][0]["status"] = "False"  # below the partition, and waited for all the same
    assert _says(_plan(restart, [*db, over])["notDetermined"], "may replace nothing until it is")
    third = _app(3, "StatefulSet", "db", **how(maxUnavailable="50%"))
    assert _plan(restart, [*third, _quota({"pods": "3"}, {"pods": "1"})])["stops"] == ["shop/db-2"], "rounded down"
    half = _app(4, "StatefulSet", "db", **how(maxUnavailable="50%"))
    r = _plan(restart, [*half, _quota({"pods": "4"}, {"pods": "2"})])
    assert _says(r["notDetermined"], "only some versions follow")


def test_fields_no_api_server_writes_do_not_end_in_an_error() -> None:
    web = _app()
    web[1]["spec"]["replicas"] = None
    assert _plan(RESTART, [*web, FULL])["verdict"] == "deny"
    job = _o("Job", "load", api="batch/v1", spec={}, status={"conditions": [{"type": ["Complete"]}]})
    assert _plan("kubectl delete pod web-1-0", [*_app(), job, FULL])["verdict"] == "not-determined"
    agent = _app(2, "DaemonSet", "agent")
    del agent[0]["status"]
    r = _plan("kubectl rollout restart ds/agent", [*agent, FULL])
    assert _says(r["notDetermined"], "does not say how many pods it wants")


def test_a_rollout_that_is_under_way_already() -> None:
    web = _app(4, **ROLL)
    second = copy.deepcopy(web[1])
    second["metadata"].update(name="web-2", uid="web-2")
    r = _plan(RESTART, [*web, second, _quota({"pods": "4"}, {"pods": "2"})])
    assert r["refuses"] == [] and _says(r["notDetermined"], "a rollout is under way already")


def test_several_pods_of_one_workload_are_counted_together() -> None:
    r = _plan("kubectl delete pod web-1-0 web-1-1", [*_app(), _quota({"pods": "3"}, {"pods": "2"})])
    assert _says(r["refuses"], "1 of 2 pods of ReplicaSet shop/web-1 is not made again")
    assert _says(r["reduces"], "Service shop/web goes from 3 to 2")


def test_a_limit_range_that_is_newer_than_the_pods_fills_the_next_one() -> None:
    q = _quota({"limits.memory": "0"}, {"limits.memory": "1Gi"})
    given = _o("LimitRange", "d", spec={"limits": [{"type": "Container", "default": {"memory": "100Mi"}}]})
    delete = "kubectl delete pod web-1-0"
    assert _says(_plan(delete, [*_app(), q])["refuses"], "demands a memory limit")
    assert _plan(delete, [*_app(), q, given])["verdict"] == "allow"


@pytest.mark.parametrize("amount", [".inf", ".nan", "1e1000000", "1e999999", "-.inf", "x", "[]"])
def test_an_amount_no_api_server_holds_is_not_read(tmp_path: Path, amount: str) -> None:
    text = yaml.safe_dump_all([_o("Namespace", "shop", None), *_app(), _quota({"pods": 3}, {"pods": 7777})])
    path = tmp_path / "x.yaml"
    for old in ("7777", "pods: 3"):
        path.write_text(text.replace(old, amount if old == "7777" else f"pods: {amount}"), encoding="utf-8")
        for command in ("scale deploy/web --replicas=5", "delete pod web-1-0", _patch({"pods": "1"})[8:]):
            assert main(["plan", "-f", str(path), "--complete", f"kubectl -n shop {command}"]) == 5


def test_deleting_many_pods_does_not_read_all_of_them_for_each() -> None:
    n = 1500
    objects = [*_app(n), _quota({"pods": str(n)}, {"pods": str(n)})]
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.6, guards=f"the pods of a namespace read once for {n} of them"):
        r = _plan("kubectl delete pods --all", objects)
    assert r["refuses"] == [] and _says(r["interrupts"], "Service shop/web")


# -- an edit of the quota itself -----------------------------------------------------------------------------------


def _patch(hard: Obj, name: str = "compute") -> str:
    return f"kubectl patch quota {name} --type merge -p '{json.dumps({'spec': {'hard': hard}})}'"


def test_a_quota_cut_stops_nothing_and_says_what_cannot_come_back() -> None:
    r = _plan(_patch({"pods": "2"}), [*_app(), FULL])
    assert r["verdict"] == "deny" and _says(r["later"], "Deployment shop/web", "is not made again", "3 of 2 pods")
    assert r["stops"] == [] and _says(r["notes"], "over its own limit", "3 of 2 pods")
    fine = _plan(_patch({"pods": "3"}), [*_app(), _quota({"pods": "3"}, {"pods": "9"})])
    assert fine["verdict"] == "allow" and _says(fine["notes"], "no room for one more pod")
    assert _plan(_patch({"pods": None}), [*_app(), FULL])["verdict"] == "allow", "a limit taken away"


def test_what_could_not_come_back_before_is_not_blamed_on_the_edit() -> None:
    r = _plan(_patch({"services": "9"}), [*_app(), _quota({"pods": "3"}, {"pods": "2"})])
    assert r["verdict"] == "allow" and _says(r["notes"], "before this change as well")


def test_a_new_quota_is_counted_from_the_pods_there_are() -> None:
    job = {"spec": {"template": {"spec": {"containers": [_box()]}}}}
    nightly = _o("CronJob", "nightly", api="batch/v1", spec={"jobTemplate": job})
    web = _app(boxes=[_box(requests={"cpu": "1"})])
    r = _plan("kubectl create quota small --hard=requests.cpu=2,services=5", [*web, nightly])
    assert _says(r["later"], "Deployment shop/web", "3 of 2 requests.cpu")
    assert _says(r["later"], "CronJob shop/nightly", "its next run is refused", "demands a cpu request")
    assert _plan("kubectl create quota ok --hard=requests.cpu=4", web)["verdict"] == "allow"
    assert _says(_plan("kubectl create quota compute --hard=pods=9", [*web, FULL])["blocks"], "exists already")


@pytest.mark.parametrize(
    "command",
    [
        "kubectl create deployment x --image=y",
        "kubectl create quota x --hard=pods",
        "kubectl patch ns shop -p '{}'",
        "kubectl patch quota compute --type=json -p '[]'",
        "kubectl patch quota compute -p '{'",
    ],
)
def test_any_other_create_or_patch_is_not_planned(command: str) -> None:
    r = _plan(command, [*_app(), FULL])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "this command is not planned")


# -- the promise ---------------------------------------------------------------------------------------------------


class _Live(Cluster):
    def get(self, resource: str, name: str | None = None, namespace: str | None = None, **kw: Any) -> Obj:
        found = super().get(resource, name, namespace, **kw)
        if resource.partition(".")[0] == "endpointslices":
            found["items"] = [
                {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                 "metadata": {"name": s["metadata"]["name"], "namespace": "shop",
                              "labels": {"kubernetes.io/service-name": s["metadata"]["name"]}},
                 "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": True}}]}
                for s in self.objects if s["kind"] == "Service"
            ]  # fmt: skip
        return found


def _promise(world: _Live, command: str) -> Obj:
    result, model = impact.study(command, lambda c: (impact.LiveWorld(world), c or "here", "shop"))
    return proof.promise(result, model)


def _settle(doc: Obj, world: _Live) -> Obj:
    now = [0.0]
    return proof.settle(
        doc, lambda: impact.LiveWorld(world), 90, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)
    )


def _world(objects: list[Obj]) -> _Live:
    return _Live([_o("Namespace", "shop", None), _o("Namespace", "kube-system", None), *copy.deepcopy(objects)])


def _more(world: _Live, n: int, failing: bool) -> None:
    """The cluster after a scale to 5: ``n`` new pods, and whether the ReplicaSet says that it is refused more."""
    rs = next(o for o in world.objects if o["kind"] == "ReplicaSet")
    for o in world.objects:
        if o["kind"] in {"Deployment", "ReplicaSet"}:
            o["spec"]["replicas"] = 5
    pod = next(o for o in world.objects if o["kind"] == "Pod")
    for i in range(n):
        new = copy.deepcopy(pod)
        new["metadata"].update(name=f"web-1-n{i}", uid=f"n{i}")
        world.objects.append(new)
    rs["status"] = {"conditions": [{"type": "ReplicaFailure", "status": str(failing), "reason": "FailedCreate"}]}


def test_what_a_quota_refuses_is_looked_up_and_scored() -> None:
    objects = [*_app(), _quota({"pods": "3"}, {"pods": "4"})]
    world = _world(objects)
    doc = _promise(world, UP)
    assert doc["scored"] and doc["claims"]["short"] == [
        {"namespace": "shop", "kind": "Deployment", "name": "web", "want": 4}
    ]
    _more(world, 1, failing=True)
    held = _settle(doc, world)
    assert held["outcome"] == "held" and held["held"]["short"] == 1
    for n, failing, says in ((2, False, "and has 5"), (1, False, "nothing says that a new one is refused")):
        other = _world(objects)
        doc = _promise(other, UP)
        _more(other, n, failing)
        wrong = _settle(doc, other)
        assert wrong["outcome"] == "wrong" and says in wrong["why"][0]


def test_a_miss_can_be_shared_without_names_and_gives_the_same_answer() -> None:
    sized = _app(boxes=[_box("secretname", requests={"cpu": "1", "acme.com/gpu": "1"})])
    hard = {"requests.cpu": "4", "requests.acme.com/gpu": "9"}
    doc = _promise(_world([*sized, _quota({"requests.cpu": "3", "requests.acme.com/gpu": "3"}, hard)]), UP)
    text = str(doc["case"].get("objects"))
    assert "requests.cpu" in text and not any(x in text for x in ("secretname", "acme", "compute", "shop"))
    again = impact.plan(doc["case"]["command"], lambda _: (impact.FileWorld(text, complete=True), None, None))
    assert again["verdict"] == "deny" and len(again["refuses"]) == 1


# -- the command line ----------------------------------------------------------------------------------------------


def test_from_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "shop.yaml"
    path.write_text(yaml.safe_dump_all([_o("Namespace", "shop", None), *_app(), FULL]), encoding="utf-8")
    assert main(["plan", "-f", str(path), "--complete", "kubectl -n shop rollout restart deploy web"]) == 1
    assert "new pods that are refused:" in capsys.readouterr().out
    assert main(["plan", "-f", str(path), "--complete", f"{_patch({'pods': '1'})} -n shop"]) == 1
    assert "cannot be made again once lost:" in capsys.readouterr().out


def test_a_long_rollout_is_not_followed_for_ever() -> None:
    web = _app(1, **ROLL)
    web[0]["spec"]["replicas"] = web[1]["spec"]["replicas"] = 10**9
    r = _plan(RESTART, [*web, _quota({"cpu": "0"}, {"cpu": "1"})])
    assert r["verdict"] in {"deny", "not-determined"}


def test_usage_follows_init_containers_sidecars_and_overhead() -> None:
    def box(cpu: str, **more: Any) -> Obj:
        return {"name": cpu, "resources": {"requests": {"cpu": cpu}, "limits": {"cpu": cpu}}, **more}

    pod = {"spec": {"containers": [box("1"), box("1")], "overhead": {"cpu": "500m"},
                    "initContainers": [box("1", restartPolicy="Always"), box("3")]}}  # fmt: skip
    got = quota.usage(pod)
    assert (got["requests.cpu"], got["limits.cpu"], got["pods"]) == (quota.Decimal("4.5"), quota.Decimal("4.5"), 1)
