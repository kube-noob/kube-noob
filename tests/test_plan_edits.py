"""`kube-noob plan`: what `kubectl apply -f`, `kubectl patch` and `kubectl set image` do to what is running (G626).

scripts/edits_kind_test.py holds the same predictions to real clusters.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import change, impact, proof
from kube_noob.cli import main
from kube_noob.debug import cluster
from tests.applied import as_applied
from tests.test_plan_impact import Cluster, _o, _says
from tests.test_plan_quota import FULL, ROLL, _app, _box, _Live, _quota

Obj = dict[str, Any]


def _world(objects: list[Obj]) -> list[Obj]:
    """What `kubectl apply` made of files that said the same, unless a test says what was applied last."""
    return [_o("Namespace", "shop", None), *as_applied(objects)]


def _plan(command: str, objects: list[Obj], *files: Obj, refuse: set[str] | None = None) -> Obj:
    world = Cluster(_world(objects), refuse)
    text = yaml.safe_dump_all(copy.deepcopy(list(files)))
    return impact.plan(command, lambda c: (impact.LiveWorld(world), c or "here", "shop"), lambda paths: [text])


def _apply(objects: list[Obj], *files: Obj, refuse: set[str] | None = None) -> Obj:
    return _plan("kubectl apply -f app.yaml", objects, *files, refuse=refuse)


def _file(o: Obj, **spec: Any) -> Obj:
    """What a person keeps in a file: no uid, no status, and what is given here instead."""
    meta = {k: v for k, v in o["metadata"].items() if k in {"name", "namespace", "labels"}}
    return {"apiVersion": o["apiVersion"], "kind": o["kind"], "metadata": meta,
            "spec": {**copy.deepcopy(o["spec"]), **spec}}  # fmt: skip


def _known(o: Obj, file: Obj) -> Obj:
    """The object as `kubectl apply` of that file left it."""
    o["metadata"]["annotations"] = {change.LAST: json.dumps(file)}
    return o


def _served(objects: list[Obj], **spec: Any) -> list[Obj]:
    objects[-1]["spec"].update(spec)
    return objects


# -- the merge -----------------------------------------------------------------------------------------------------


def test_apply_takes_away_what_the_last_file_had_and_leaves_what_others_put_there() -> None:
    live = {"spec": {"replicas": 9, "paused": True, "template": {"spec": {"containers": [
        {"name": "web", "image": "a", "env": [{"name": "A", "value": "1"}, {"name": "B", "value": "2"}]},
        {"name": "mesh", "image": "m"}, {"name": "old", "image": "o"}]}}}}  # fmt: skip
    first = {"name": "web", "image": "a", "env": [{"name": "A", "value": "1"}]}
    last = {"spec": {"paused": True, "template": {"spec": {"containers": [first, {"name": "old", "image": "o"}]}}}}
    second = {"name": "web", "image": "b", "env": [{"name": "C", "value": "3"}]}
    file = {"spec": {"template": {"spec": {"containers": [second]}}}}
    live["metadata"] = {"annotations": {change.LAST: json.dumps(last)}}
    got = change.applied(live, file)["spec"]
    assert got["replicas"] == 9 and "paused" not in got
    boxes = {c["name"]: c for c in got["template"]["spec"]["containers"]}
    assert set(boxes) == {"web", "mesh"}, "a sidecar somebody else put there stays"
    assert boxes["web"]["image"] == "b" and [e["name"] for e in boxes["web"]["env"]] == ["C", "B"]


def test_a_merge_patch_replaces_a_list_and_a_strategic_one_does_not() -> None:
    live = {"spec": {"containers": [{"name": "a", "image": "1"}, {"name": "b"}], "x": 1}}
    patch = {"spec": {"containers": [{"name": "a", "image": "2"}], "x": None}}
    names = lambda o: [c["name"] for c in o["spec"]["containers"]]  # noqa: E731
    assert names(change.patched(live, patch, "strategic")) == ["a", "b"]
    assert names(change.patched(live, patch, "merge")) == ["a"]
    with pytest.raises(change.NotMerged):
        change.patched(live, {"spec": {"containers": [{"name": "b", "$patch": "delete"}]}}, "strategic")


def test_what_the_api_server_writes_differently_is_no_change() -> None:
    a = {"containers": [{"name": "c", "resources": {"limits": {"cpu": "0.5", "memory": "1Gi"}}}]}
    b = {"containers": [{"name": "c", "resources": {"limits": {"cpu": "500m", "memory": "1024Mi"}}, "env": []}],
         "restartPolicy": "Always", "terminationGracePeriodSeconds": 30}  # fmt: skip
    assert change.plain({"spec": a}) == change.plain({"spec": b})
    b["terminationGracePeriodSeconds"] = 5
    assert change.plain({"spec": a}) != change.plain({"spec": b})
    volume = {"name": "v", "emptyDir": {}}
    assert change.plain([volume]) != change.plain([{"name": "v"}]) == [{"name": "v"}]
    assert change.plain([volume]) == change.plain([{"name": "v", "emptyDir": {"medium": ""}}])


# -- a workload ----------------------------------------------------------------------------------------------------


def test_a_file_that_says_what_is_there_changes_nothing() -> None:
    web = _app()
    r = _apply(web, _file(web[0]), _file(web[-1]))
    assert r["verdict"] == "allow" and _says(r["notes"], "Deployment shop/web already is as this leaves it")
    assert r["replaces"] == r["reduces"] == []


def test_a_new_image_is_a_rollout_and_needs_its_room() -> None:
    web = _app(boxes=[_box(image="a")])
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"][0]["image"] = "b"
    ok = _apply(web, file)
    assert ok["verdict"] == "allow" and _says(ok["replaces"], "Deployment shop/web", "3 pods")
    assert _says(ok["notes"], "is not judged")
    assert _says(_apply([*web, FULL], file)["refuses"], "stops with 3 old and 0 new pods")
    command = "kubectl set image deploy/web c=b"
    assert _says(_plan(command, [*web, FULL])["refuses"], "stops with 3 old and 0 new pods")
    assert _says(_plan("kubectl set image deploy/web x=b", web)["blocks"], "no container named x")


def test_the_new_template_decides_what_the_new_pods_ask_for() -> None:
    web = _app(boxes=[_box(requests={"cpu": "1"})], **ROLL)
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "2"
    quota = _quota({"requests.cpu": "3"}, {"requests.cpu": "4"})
    r = _apply([*web, quota], file)
    assert _says(r["refuses"], "each pod adds 2") and r["verdict"] == "deny"
    file["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "500m"
    assert _apply([*web, quota], file)["verdict"] == "allow"


def test_a_file_that_stops_naming_replicas_sets_one() -> None:
    web = _app(5)
    _known(web[0], _file(web[0]))
    file = _file(web[0])
    del file["spec"]["replicas"]
    r = _apply(web, file)
    assert _says(r["notes"], "no longer names replicas", "sets 1") and _says(r["reduces"], "from 5 to 1 pods")
    _known(web[0], file)
    assert _apply(web, file)["reduces"] == [], "no file ever set it, so it stays"


def test_zero_replicas_in_a_file_is_a_scale_to_zero() -> None:
    web = _app()
    r = _apply(web, _file(web[0], replicas=0))
    assert r["verdict"] == "deny" and _says(r["ends"], "is left with no pod") and _says(r["breaks"], "Service shop/web")


@pytest.mark.parametrize(
    ("kind", "spec", "why"),
    [
        ("Deployment", {"selector": {"matchLabels": {"app": "web", "x": "y"}}}, "selector does not match"),
        ("StatefulSet", {"serviceName": "other"}, "serviceName of a StatefulSet cannot be changed"),
    ],
)
def test_what_the_api_server_refuses(kind: str, spec: Obj, why: str) -> None:
    web = _app(kind=kind, selector={"matchLabels": {"app": "web"}})
    assert _says(_apply(web, _file(web[0], **spec))["blocks"], why)


def test_a_merge_patch_that_drops_a_sidecar() -> None:
    web = _app(boxes=[_box(), _box("log")])
    body = json.dumps({"spec": {"template": {"spec": {"containers": [{"name": "c", "image": "b"}]}}}})
    r = _plan(f"kubectl patch deploy web --type merge -p '{body}'", web)
    assert r["verdict"] == "deny" and _says(r["ends"], "loses its container log", "merge patch")
    assert _plan(f"kubectl patch deploy web -p '{body}'", web)["verdict"] == "allow"


# -- a Service and who it reaches ----------------------------------------------------------------------------------


def test_a_service_that_selects_nothing_any_more() -> None:
    web = _app()
    r = _apply(web, _file(web[-1], selector={"app": "wbe"}))
    assert r["verdict"] == "deny" and _says(r["breaks"], "Service shop/web", "last ready endpoint")
    assert _plan("""kubectl patch svc web -p '{"spec":{"selector":{"v":"2"}}}'""", web)["verdict"] == "deny"


def test_new_labels_on_the_pods_leave_the_service_behind() -> None:
    web = _app(selector={"matchLabels": {"app": "web"}})
    web[-1]["spec"]["selector"] = {"app": "web", "tier": "a"}
    for o in web:
        if o["kind"] in {"Pod"}:
            o["metadata"]["labels"]["tier"] = "a"
    web[0]["spec"]["template"]["metadata"]["labels"] = {"app": "web", "tier": "a"}
    web[1]["spec"]["template"] = web[0]["spec"]["template"]
    file = _file(web[0])
    file["spec"]["template"]["metadata"]["labels"]["tier"] = "b"
    r = _apply(web, file)
    assert _says(r["breaks"], "Service shop/web loses its last") and _says(r["notes"], "no longer has the labels")
    wider = _file(web[-1], selector={"app": "web"})
    _known(web[-1], wider)
    assert _apply(web, file, wider)["breaks"], "no file named tier before, so apply leaves it in the selector"
    _known(web[-1], _file(web[-1]))
    r = _apply(web, file, wider)
    assert r["breaks"] == r["interrupts"] == [], "the Service changes with them, and finds the old pods as well"
    other = _file(web[-1], selector={"app": "web", "tier": "b"})
    r = _apply(web, file, other)
    assert r["breaks"] == [] and _says(r["interrupts"], "finds none of the pods that run now"), "it changes at once"


def test_a_named_port_that_no_container_has() -> None:
    web = _served(_app(boxes=[{"name": "c", "ports": [{"containerPort": 80, "name": "http"}]}]),
                  ports=[{"port": 80, "targetPort": "http"}])  # fmt: skip
    assert _says(_apply(web, _file(web[-1], ports=[{"port": 80, "targetPort": "htpp"}]))["breaks"], "Service shop/web")
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"][0]["ports"] = [{"containerPort": 80, "name": "web"}]
    r = _apply(web, file)
    assert _says(r["breaks"], "Service shop/web loses its last") and _says(
        r["notes"], "no longer has a port named http"
    )
    both = _served(copy.deepcopy(web), ports=[{"port": 80, "targetPort": "http"}, {"port": 81, "targetPort": 81}])
    assert _says(_apply(both, file)["breaks"], "sends to the port named http")


def test_what_else_a_service_can_lose() -> None:
    web = _served(_app(), type="LoadBalancer", clusterIP="10.0.0.1",
                  ports=[{"port": 80, "name": "http"}, {"port": 443, "name": "tls"}])  # fmt: skip
    path = {"backend": {"service": {"name": "web", "port": {"number": 80}}}}
    rules = [{"host": "a.example", "http": {"paths": [path]}}]
    front = _o("Ingress", "front", api="networking.k8s.io/v1", spec={"rules": rules})
    _known(web[-1], _file(web[-1]))
    r = _apply([*web, front], _file(web[-1], type="ClusterIP", ports=[{"port": 443, "name": "tls"}]))
    assert _says(r["breaks"], "outside address") and _says(r["breaks"], "Ingress shop/front sends to port 80")
    assert _says(_apply(web, _file(web[-1], clusterIP="10.0.0.2"))["blocks"], "clusterIP cannot be changed")
    gone = copy.deepcopy(front)
    gone["spec"]["rules"][0].update(host="b.example")
    gone["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] = "wbe"
    r = _apply([*web, front], gone)
    assert _says(r["breaks"], "sends to Service shop/wbe, which is not there") and _says(
        r["breaks"], "routes a.example"
    )


def test_what_a_service_does_with_pods_that_are_not_ready() -> None:
    web = _served(_app(ready=False), publishNotReadyAddresses=True)
    assert _says(_apply(web, _file(web[-1], publishNotReadyAddresses=False))["breaks"], "loses its last")


@pytest.mark.parametrize(
    "spec",
    [
        {"ports": [{"port": 80, "targetPort": 9999}]},
        {"ports": [{"port": 80, "targetPort": 8080, "nodePort": 30081}]},
        {"externalTrafficPolicy": "Local"},
        {"selector": {"app": "db"}},
    ],
)
def test_a_service_that_sends_somewhere_else_is_no_allow(spec: Obj) -> None:
    web = _served(_app(), ports=[{"port": 80, "targetPort": 8080, "protocol": "TCP", "nodePort": 30080}])
    assert _apply([*_app(name="db"), *web], _file(web[-1], **spec))["verdict"] in {"not-determined", "deny"}
    udp = _known(web[-1], _file(web[-1])) and _file(
        web[-1], ports=[{"port": 80, "targetPort": 8080, "protocol": "UDP"}]
    )
    assert _says(_apply(web, udp)["breaks"], "no longer has port 80/TCP")


def test_a_service_whose_file_does_not_name_its_address() -> None:
    web = _served(_app(), clusterIP="10.0.0.1", clusterIPs=["10.0.0.1"])
    _known(web[-1], _file(web[-1]))
    file = _file(web[-1])
    del file["spec"]["clusterIP"], file["spec"]["clusterIPs"]
    assert _apply(web, file)["verdict"] == "allow"


# -- an autoscaler -------------------------------------------------------------------------------------------------


def _hpa(name: str = "web", low: int = 2, high: int = 5) -> Obj:
    spec = {"minReplicas": low, "maxReplicas": high, "scaleTargetRef": {"kind": "Deployment", "name": "web"}}
    return _o("HorizontalPodAutoscaler", name, api="autoscaling/v2", spec=spec)


def test_an_autoscaler_against_the_change() -> None:
    web = _app(4)
    assert _says(_apply([*web, _hpa()], _file(web[0], replicas=9))["fights"], "between 2 and 5, so 9 does not last")
    assert _says(_plan("kubectl scale deploy web --replicas=1", [*web, _hpa()])["fights"], "so 1 does not last")
    assert _plan("kubectl scale deploy web --replicas=3", [*web, _hpa()])["fights"] == []


def test_an_autoscaler_that_changes() -> None:
    web = _app(4)
    lower = _apply([*web, _hpa()], _file(_hpa(high=2)))
    assert _says(lower["reduces"], "from 4 to 2 pods") and _says(lower["notes"], "sets Deployment shop/web to 2")
    higher = _apply([*web, _hpa(), _quota({"pods": "4"}, {"pods": "5"})], _file(_hpa(low=7, high=9)))
    assert _says(higher["refuses"], "asks for 7 pods and runs 5")
    assert _says(_apply([*web, _hpa()], _file(_hpa("second")))["fights"], "both size Deployment shop/web")
    assert _says(_apply(web, _file(_hpa(low=6)))["blocks"], "minimum of 6 is above its maximum of 5")
    assert _apply([*_app(0), _hpa()], _file(_hpa(high=3)))["verdict"] == "allow"
    rollout = _hpa()
    rollout["spec"]["scaleTargetRef"] = {"kind": "Rollout", "name": "x"}
    assert _says(_apply(web, _file(rollout))["notDetermined"], "scales a Rollout")


# -- found by the review -------------------------------------------------------------------------------------------


RECREATE: Obj = {"strategy": {"type": "Recreate"}}


def test_a_change_that_sets_a_waiting_rollout_going() -> None:
    web = _app(**RECREATE, paused=True)
    web[0]["spec"]["template"] = copy.deepcopy(web[0]["spec"]["template"])
    web[0]["spec"]["template"]["spec"]["containers"][0]["image"] = "new"
    line = """kubectl patch deploy web -p '{"spec":{"paused":false}}'"""
    assert _says(_plan(line, web)["notDetermined"], "has pods of an older template", "can set it going")
    assert _plan(line, _app(**RECREATE, paused=True))["verdict"] == "allow", "nothing waits"
    db = _app(1, "StatefulSet", "db", updateStrategy={"rollingUpdate": {"partition": 1}})
    line = """kubectl patch sts db -p '{"spec":{"updateStrategy":{"rollingUpdate":{"partition":0}}}}'"""
    db[0]["status"] = {"currentRevision": "a", "updateRevision": "b"}
    assert _plan(line, db)["verdict"] == "not-determined"
    db[0]["status"]["updateRevision"] = "a"
    assert _plan(line, db)["verdict"] == "allow"


def test_the_order_of_containers_is_part_of_a_template() -> None:
    web = _app(boxes=[_box("a"), _box("b")], **RECREATE)
    _known(web[0], _file(web[0]))
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"].reverse()
    assert _says(_apply(web, file)["interrupts"], "Service shop/web")
    first = _app(pod={"initContainers": [{"name": "i", "image": "x"}]}, **RECREATE)
    _known(first[0], _file(first[0]))
    file = _file(first[0])
    file["spec"]["template"]["spec"]["initContainers"][0]["restartPolicy"] = "Always"
    assert _apply(first, file)["verdict"] == "deny", "that makes a sidecar of it, and is no default"


def test_what_the_api_server_leaves_out_is_no_rollout() -> None:
    web = _app(**RECREATE)
    file = _file(web[0])
    file["spec"]["template"]["spec"]["hostNetwork"] = False
    file["spec"]["template"]["metadata"]["creationTimestamp"] = None
    _known(web[0], copy.deepcopy(file))
    assert _apply(web, file)["verdict"] == "allow"
    claim = {"metadata": {"name": "d"}, "spec": {"resources": {"requests": {"storage": "1Gi"}}}}
    db = _app(1, "StatefulSet", "db", volumeClaimTemplates=[claim])
    file = _file(db[0])
    _known(db[0], copy.deepcopy(file))
    stored = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "status": {"phase": "Pending"},
              "metadata": {"name": "d", "creationTimestamp": None},
              "spec": {**claim["spec"], "volumeMode": "Filesystem"}}  # fmt: skip
    db[0]["spec"]["volumeClaimTemplates"] = [stored]
    assert _apply(db, file)["verdict"] == "allow"


def test_a_daemon_set_leaves_the_nodes_it_no_longer_wants() -> None:
    nodes = [_o("Node", "n1", None, meta={"labels": {"disk": "ssd"}}, spec={})]
    agent = _app(2, "DaemonSet", "agent")
    file = _file(agent[0])
    file["spec"]["template"]["spec"]["nodeSelector"] = {"disk": "hdd"}
    r = _apply([*agent, *nodes], file)
    assert r["verdict"] == "deny" and len(r["stops"]) == 2 and _says(r["breaks"], "Service shop/agent")
    file["spec"]["template"]["spec"]["nodeSelector"] = {"disk": "ssd"}
    assert _apply([*agent, *nodes], file)["verdict"] == "not-determined"


def test_objects_of_one_command_are_judged_with_each_other() -> None:
    web = _app(boxes=[_box(image="a")])
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"][0]["image"] = "b"
    cut = _file(_quota({"pods": "3"}, {"pods": "3"}))
    wide = _quota({"pods": "3"}, {"pods": "10"})
    for order in ([cut, file], [file, cut]):
        assert _says(_apply([*web, wide], *order)["refuses"], "stops with 3 old and 0 new pods")
    grown = _file(_quota({"pods": "3"}, {"pods": "9"}))
    assert _apply([*web, FULL], file, grown)["verdict"] == "allow"
    four = _app(4)
    r = _apply([*four, _hpa(high=9)], _file(four[0], replicas=8), _file(_hpa(high=3)))
    assert _says(r["fights"], "between 2 and 3, so 8 does not last") and r["reduces"] == []
    assert _says(_apply(four, _file(four[0], replicas=1), _file(_hpa(low=3)))["fights"], "so 1 does not last")
    assert _apply([*web, FULL], _file(_app(2, name="new")[0]))["verdict"] == "deny"
    job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j"},
           "spec": {"template": {"spec": {"containers": [_box()]}}}}  # fmt: skip
    assert _says(_apply([*web, FULL], job)["refuses"], "Job shop/j asks for 1 pod and runs 0")
    assert _apply([*web, FULL], _file(_app(2, "DaemonSet", "ds")[0]))["verdict"] == "not-determined"


def test_a_new_limit_nobody_has_counted_yet_is_not_known() -> None:
    web = _app(boxes=[_box(image="a")])
    file = _file(web[0])
    file["spec"]["template"]["spec"]["containers"][0]["image"] = "b"
    sets = {"count/replicasets.apps": "1"}
    new = {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "sets"}, "spec": {"hard": sets}}
    r = _apply(web, new, file)
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "gets a limit on count/replicasets.apps")
    old = _quota({"pods": "3"}, {"pods": "9"}, "sets")
    assert _apply([*web, old], {**new, "spec": {"hard": {"pods": "9", **sets}}}, file)["verdict"] == "not-determined"
    assert _apply([*web, old], new)["verdict"] == "allow", "on its own it takes no pod away"


def test_a_container_a_webhook_adds_gets_the_limit_range_too() -> None:
    web = _app(boxes=[_box(image="a")])
    for p in (o for o in web if o["kind"] == "Pod"):
        p["spec"]["containers"].append(_box("proxy"))
    given = _o("LimitRange", "d", spec={"limits": [{"type": "Container", "default": {"memory": "100Mi"}}]})
    objects = [*web, given, _quota({"limits.memory": "0"}, {"limits.memory": "8Gi"})]
    assert _plan("kubectl set image deploy/web c=b", objects)["refuses"] == []
    objects[-1] = _quota({"limits.memory": "0"}, {"limits.memory": "150Mi"})
    assert _says(_plan("kubectl set image deploy/web c=b", objects)["refuses"], "each pod adds 200Mi")


def test_a_scale_down_in_the_middle_of_a_rollout() -> None:
    web = _app(2)
    second = copy.deepcopy(web[1])
    second["metadata"].update(name="web-2", uid="web-2")
    r = _plan("kubectl scale deploy/web --replicas=1", [*web, second])
    assert r["verdict"] == "not-determined" and _says(
        r["notDetermined"], "a rollout of Deployment shop/web is under way"
    )


def test_more_that_the_api_server_refuses() -> None:
    web = _app()
    size: Obj = {"requests": {"storage": "2Gi"}}
    claim = _o("PersistentVolumeClaim", "d", spec={"storageClassName": "a", "resources": size})
    small, large = ({"resources": {"requests": {"storage": n}}} for n in ("1Gi", "3Gi"))
    assert _says(_apply([claim], _file(claim, storageClassName="b"))["blocks"], "storageClassName of a claim")
    assert _says(_apply([claim], _file(claim, **small))["blocks"], "cannot be made smaller")
    assert _apply([claim], _file(claim, **large))["verdict"] == "allow"
    away = _file(web[0])
    away["metadata"]["namespace"] = "nope"
    assert _says(_apply(web, away)["blocks"], "no namespace nope")
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "nope"}}
    assert _apply(web, space, away)["blocks"] == []
    none = """kubectl patch deploy web -p '{"spec":{"template":{"spec":{"containers":null}}}}'"""
    assert _says(_plan(none, web)["blocks"], "would have no container")
    assert _apply(web, {**_file(web[0], replicas=0), "apiVersion": "apps/v1beta1"})["verdict"] == "not-determined"
    assert _plan("kubectl apply -f x --overwrite=false", web, _file(web[0]))["verdict"] == "not-determined"
    frozen = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}, "immutable": True}
    assert _apply(web, frozen)["verdict"] == "not-determined"


def test_a_job_that_is_there() -> None:
    job = _o("Job", "j", api="batch/v1", spec={"parallelism": 1, "template": {"spec": {"containers": [_box()]}}})
    assert _apply([job], _file(job, parallelism=2))["verdict"] == "not-determined"
    assert _says(_apply([job], _file(job, completions=2))["blocks"], "completions of a Job cannot be changed")


@pytest.mark.parametrize("body", ['{"metadata":5}', '{"metadata":"x"}', '{"metadata":[1]}', '{"spec":{"5":1}}', "[]"])
def test_a_patch_that_is_no_object_ends_in_no_error(body: str) -> None:
    assert _plan(f"kubectl patch deploy web -p '{body}'", _app())["verdict"] in {"not-determined", "allow"}


def test_no_value_of_a_patch_or_a_file_is_shown() -> None:
    web = _app()
    env = {"spec": {"template": {"spec": {"containers": [{"name": "c", "env": [{"name": "X", "value": "hunter2"}]}]}}}}
    for line in (
        f"kubectl patch deploy web -p '{json.dumps(env)}'",
        """kubectl patch cm c --type merge -p '{"data":{"a":"hunter2"}}'""",
        "kubectl set image deploy/web 'https://user:hunter2@host/x=1'",
    ):
        assert "hunter2" not in json.dumps(_plan(line, web)), line
    odd = _file(_quota({"pods": "3"}, {"pods": "3"}), hard={5: 6})
    assert _apply(web, odd)["verdict"] == "not-determined"


class _Masked(Cluster):
    """Answers as the live backend does: what looks like a credential is masked before anybody sees it."""

    def get(self, *args: Any, **kwargs: Any) -> Obj:
        return dict(cluster._redact_obj(super().get(*args, **kwargs)))


def _masked(objects: list[Obj], *files: Obj) -> tuple[Obj, Any]:
    world = _Masked(_world(objects))
    text = yaml.safe_dump_all(copy.deepcopy(list(files)))
    return impact.study(
        "kubectl apply -f x.yaml", lambda c: (impact.LiveWorld(world), c or "here", "shop"), lambda _: [text]
    )


def test_a_credential_that_changes_is_seen_and_not_shown() -> None:
    web = _app(boxes=[_box(image="a", env=[{"name": "DB_PASSWORD", "value": "hunter1"}])], **RECREATE)
    web[0]["spec"]["template"]["metadata"]["annotations"] = {"checksum/secret": "aaa"}
    _known(web[0], _file(web[0]))
    same = _file(web[0])
    assert _masked(web, same)[0]["verdict"] == "allow"
    for change_it in (
        lambda t: t["spec"]["containers"][0]["env"][0].update(value="hunter2"),
        lambda t: t["metadata"]["annotations"].update({"checksum/secret": "other-word"}),
    ):
        file = _file(web[0], revisionHistoryLimit=5)
        change_it(file["spec"]["template"])
        r, model = _masked(web, file)
        assert _says(r["interrupts"], "Service shop/web"), "it recreates its pods"
        assert not any(x in f"{r} {model.effects if model else ''}" for x in ("hunter", "other-word"))
    assert cluster._KEEP_APPLIED.get() is None


@pytest.mark.parametrize("field", ["labels", "annotations"])
def test_an_empty_word_is_a_word(field: str) -> None:
    web = _app(**RECREATE)
    file = _file(web[0])
    file["spec"]["template"]["metadata"][field] = {"app": "web", "x": ""}
    assert _apply(web, file)["verdict"] == "deny"
    agent = _app(2, "DaemonSet", "agent")
    file = _file(agent[0])
    file["spec"]["template"]["spec"]["nodeSelector"] = {"infra": ""}
    assert _apply([*agent, _o("Node", "n1", None, spec={})], file)["verdict"] == "deny"
    assert _says(_apply(web, _file(web[-1], selector={"app": "web", "matchExpressions": ""}))["breaks"], "Service")


def test_zero_and_what_is_filled_in_again_are_no_rollout() -> None:
    token = {"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "t", "expirationSeconds": 3600}}]}}
    web = _app(boxes=[_box(ports=[{"containerPort": 80}], readinessProbe={"tcpSocket": {"port": 80}})],
               pod={"volumes": [token]}, **RECREATE)  # fmt: skip
    file = _file(web[0])
    pod = file["spec"]["template"]["spec"]
    pod["containers"][0]["ports"][0]["hostPort"] = 0
    pod["containers"][0]["readinessProbe"]["initialDelaySeconds"] = 0
    del pod["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["expirationSeconds"]
    _known(web[0], copy.deepcopy(file))
    assert _apply(web, file)["verdict"] == "allow"
    db = _app(1, "StatefulSet", "db", podManagementPolicy="OrderedReady")
    _known(db[0], _file(db[0]))
    file = _file(db[0])
    del file["spec"]["podManagementPolicy"]
    assert _apply(db, file)["verdict"] == "allow"


def test_a_promise_keeps_no_value_and_no_mark_that_is_there_before() -> None:
    limits = {"cpu": "1", "memory": "1Gi"}
    web = _app(boxes=[_box(image="a", limits=limits, args=["--pw=hunter2"])])
    space = _o("Namespace", "kube-system", None)
    file = _file(web[0])
    del file["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"]
    _known(web[0], _file(web[0]))
    world = _Live(_world([space, *web]))
    result, model = impact.study("kubectl apply -f x", lambda c: (impact.LiveWorld(world), c or "here", "shop"),
                                 lambda _: [yaml.safe_dump(file)])  # fmt: skip
    doc = proof.promise(result, model)
    assert "hunter2" not in json.dumps(doc) and doc["ran"][0]["how"] == "applied"
    look = proof._Look(doc, impact.LiveWorld(world))
    assert "does not carry the change" in str(look.ran()), "nobody ran it yet"
    world.objects = copy.deepcopy(world.objects)
    live = next(o for o in world.objects if o["kind"] == "Deployment")
    live["spec"]["template"]["spec"]["containers"][0]["resources"] = {"limits": {"cpu": "1000m"}}
    live["spec"]["template"]["spec"]["containers"][0]["terminationMessagePolicy"] = "File"
    assert proof._Look(doc, impact.LiveWorld(world)).ran() is None


def test_an_ingress_that_sends_elsewhere_is_no_allow() -> None:
    web = _served(_app(), ports=[{"port": 80, "name": "http"}])

    def front(port: Obj, path: str = "/", **more: Any) -> Obj:
        way = {"path": path, "backend": {"service": {"name": "web", "port": port}}}
        spec = {"rules": [{"host": "a.example", "http": {"paths": [way]}}], **more}
        return _o("Ingress", "front", api="networking.k8s.io/v1", spec=spec)

    now = front({"number": 80})
    assert _apply([*web, now], _file(now))["verdict"] == "allow"
    assert _says(_apply([*web, now], _file(front({"number": 81})))["breaks"], "port 81 of Service shop/web")
    assert _apply([*web, now], _file(front({"name": "http"})))["verdict"] == "not-determined"
    assert _apply([*web, now], _file(front({"number": 80}, "/api")))["verdict"] == "not-determined"
    assert _apply([*web, now], _file(front({"number": 80}, ingressClassName="other")))["verdict"] == "not-determined"


# -- what is not judged --------------------------------------------------------------------------------------------


def test_kinds_that_are_not_judged_are_no_allow() -> None:
    web = _app()
    lease = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease", "metadata": {"name": "p"}, "spec": {}}
    r = _apply(web, lease)
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "Lease shop/p", "not modelled")
    knative = {"apiVersion": "serving.knative.dev/v1", "kind": "Service", "metadata": {"name": "web"}, "spec": {}}
    assert _apply(web, knative)["verdict"] == "not-determined"
    config = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}, "data": {"a": "secret-value"}}
    r = _apply(web, config)
    assert r["verdict"] == "allow" and _says(r["notes"], "ConfigMap shop/c", "not judged")
    assert "secret-value" not in json.dumps(r)


def test_what_is_there_and_was_not_read_is_no_allow() -> None:
    web = _app()
    assert _apply(web, _file(web[0]), refuse={"deployments"})["verdict"] == "not-determined"
    broken = copy.deepcopy(web)
    broken[0]["spec"]["replicas"] = "3"
    assert _apply(broken, _file(web[0], replicas=0))["verdict"] == "not-determined"
    broken = _app()
    broken[0]["metadata"]["annotations"] = {change.LAST: "{"}
    assert _says(_apply(broken, _file(web[0], replicas=0))["notDetermined"], "applied last cannot be read")


@pytest.mark.parametrize(
    "command",
    [
        "kubectl apply -f x.yaml --server-side",
        "kubectl apply -f x.yaml --prune",
        "kubectl apply -k .",
        "kubectl apply --dry-run=server -f x.yaml",
        "cd sub && kubectl apply -f x.yaml",
        "cat x.yaml | kubectl apply -f -",
        "kubectl set env deploy/web A=b",
        "kubectl patch deploy web --type json -p '[]'",
    ],
)
def test_other_ways_to_apply_are_not_planned(command: str) -> None:
    web = _app()
    r = _plan(command, web, _file(web[0], replicas=0))
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "this command is not planned")


def test_a_here_document_is_read_from_the_line() -> None:
    web = _app()
    text = json.dumps(_file(web[0], replicas=0))
    r = _plan(f"kubectl apply -f - <<'EOF'\n{text}\nEOF", web)
    assert _says(r["ends"], "is left with no pod")
    assert _plan(f"kubectl apply -f - <<EOF\n{text} $X\nEOF", web)["verdict"] == "not-determined"


def test_the_files_are_read_from_the_working_directory_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    web = _app()
    work = tmp_path / "work"
    work.mkdir()
    (work / "live.yaml").write_text(yaml.safe_dump_all(_world([*web, FULL])), encoding="utf-8")
    for where in (work / "new.yaml", tmp_path / "outside.yaml"):
        where.write_text(yaml.safe_dump(_file(web[0], replicas=0)), encoding="utf-8")
    monkeypatch.chdir(work)
    line = ["plan", "-f", "live.yaml", "--complete"]
    assert main([*line, "kubectl -n shop apply -f new.yaml"]) == 1
    assert "is left with no pod" in capsys.readouterr().out
    assert main([*line, "kubectl -n shop apply -f ../outside.yaml"]) == 5
    assert main([*line, "kubectl -n shop apply -f missing.yaml"]) == 5


def test_only_a_planned_apply_sees_what_was_applied_last_and_masked() -> None:
    from kube_noob.debug.cluster import _redact_obj, keeping_applied

    last = {"kind": "Deployment", "spec": {"env": [{"name": "TOKEN", "value": "hunter2"}, {"name": "A", "value": "1"}]}}
    live = {"kind": "Deployment", "metadata": {"annotations": {change.LAST: json.dumps(last)}}}
    assert _redact_obj(live)["metadata"]["annotations"][change.LAST] == "<redacted>"
    with keeping_applied():
        kept = _redact_obj(live)["metadata"]["annotations"][change.LAST]
        broken = _redact_obj({"metadata": {"annotations": {change.LAST: "{hunter2"}}})
    assert "hunter2" not in kept and [e["name"] for e in json.loads(kept)["spec"]["env"]] == ["TOKEN", "A"]
    assert "hunter2" not in str(broken)
    assert _redact_obj(live)["metadata"]["annotations"][change.LAST] == "<redacted>"


@pytest.mark.parametrize("held", [5, ["x"], "{cut", "[]", "7", '{"a":' * 5000 + "1" + "}" * 5000])
def test_an_annotation_of_the_last_apply_that_cannot_be_read_is_said(held: object) -> None:
    with pytest.raises(change.NotMerged, match="cannot be read from its annotation"):
        change._last({"metadata": {"annotations": {change.LAST: held}}})


@pytest.mark.parametrize("kind", ["Deployment", "StatefulSet", "DaemonSet"])
def test_a_status_that_is_no_object_is_no_status(kind: str) -> None:
    app = _app(2, kind, "web")
    app[0]["status"] = "odd"
    file = _file(app[0])
    file["spec"]["strategy" if kind == "Deployment" else "updateStrategy"] = {"type": "OnDelete"}
    assert _apply(app, file)["verdict"]
