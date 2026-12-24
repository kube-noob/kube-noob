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

from kube_noob import change, impact
from kube_noob.cli import main
from tests.test_plan_impact import Cluster, _o, _says
from tests.test_plan_quota import FULL, ROLL, _app, _box, _quota

Obj = dict[str, Any]


def _world(objects: list[Obj]) -> list[Obj]:
    return [_o("Namespace", "shop", None), *objects]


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
    assert change.plain(a) == change.plain(b)
    b["terminationGracePeriodSeconds"] = 5
    assert change.plain(a) != change.plain(b)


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
    web[0]["metadata"]["annotations"] = {}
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
    assert _apply(web, file, wider)["breaks"], "no file named tier before, so apply leaves it in the selector"
    _known(web[-1], _file(web[-1]))
    assert _apply(web, file, wider)["breaks"] == [], "the Service changes with them"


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
    assert _says(_apply([*web, _hpa()], _file(_hpa("second")))["fights"], "both set the size of Deployment shop/web")
    assert _says(_apply(web, _file(_hpa(low=6)))["blocks"], "minimum of 6 is above its maximum of 5")
    assert _apply([*_app(0), _hpa()], _file(_hpa(high=3)))["verdict"] == "allow"
    rollout = _hpa()
    rollout["spec"]["scaleTargetRef"] = {"kind": "Rollout", "name": "x"}
    assert _says(_apply(web, _file(rollout))["notDetermined"], "scales a Rollout")


# -- what is not judged --------------------------------------------------------------------------------------------


def test_kinds_that_are_not_judged_are_no_allow() -> None:
    web = _app()
    policy = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "p"}, "spec": {}}
    r = _apply(web, policy)
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "NetworkPolicy shop/p", "not modelled")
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
