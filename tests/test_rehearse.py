"""Whether an upgrade that drains every node of a pool gets to the end (G633).

scripts/rehearse_kind_test.py holds the same answers to real clusters, draining three nodes one after the other."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, rehearse
from kube_noob.cli import main

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_plan_impact import Cluster, _node, _o, _says
from test_plan_room import ANTI, HOST, _asks, _pod, _web

Obj = dict[str, Any]


def _pool(*names: str) -> list[Obj]:
    return [_node(n) for n in names]


def _budget(expected: int, wanted: int, healthy: int | None = None, **spec: Any) -> Obj:
    healthy = expected if healthy is None else healthy
    return _o(
        "PodDisruptionBudget", "web", api="policy/v1",
        spec={"selector": {"matchLabels": {"app": "web"}}, **spec},
        status={"expectedPods": expected, "desiredHealthy": wanted, "currentHealthy": healthy,
                "disruptionsAllowed": max(0, healthy - wanted)},
    )  # fmt: skip


def _ask(objects: list[Obj], surge: bool = False, refuse: set[str] | None = None, only: str = "") -> Obj:
    world = impact.LiveWorld(Cluster([_o("Namespace", "shop", None), *objects], refuse))
    return rehearse.rehearse(world, lambda n: not only or n["metadata"]["name"] == only, surge)


def _at(r: Obj, node: str) -> Obj:
    return next(n for n in r["nodes"] if n["node"] == node)


def test_a_pool_that_can_be_drained_gets_to_the_end() -> None:
    r = _ask([*_pool("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3")), _budget(3, 2)])
    assert (r["verdict"], r["finishes"]) == ("allow", "yes") and rehearse.exit_code(r) == 0
    assert "gets to the end" in rehearse.text(r) and r["never"] == [] and r["waits"] == []


def test_a_budget_that_wants_every_pod_stops_the_rollout_at_the_nodes_it_guards() -> None:
    r = _ask([*_pool("n1", "n2", "n3"), *_web(1, ("n2",)), _budget(1, 1)])
    assert r["finishes"] == "no" and rehearse.exit_code(r) == 1
    assert r["never"][0]["nodes"] == ["n2"] and "wants 1 ready and there are to be 1" in r["never"][0]["why"]
    assert _says(_at(r, "n2")["stops"], "shop/web", "at all") and _at(r, "n1")["stops"] == []
    assert "stops there, whatever the order" in rehearse.text(r)


def test_a_budget_that_is_short_today_is_not_said_to_be_short_for_good() -> None:
    web = _web(3, ("n1", "n2", "n3"))
    web[-1]["status"]["conditions"][0]["status"] = "False"
    r = _ask([*_pool("n1", "n2", "n3"), *web, _budget(3, 2, healthy=2)])
    assert r["never"] == [] and r["finishes"] == "no"
    assert _says(_at(r, "n1")["stops"], "allows no disruption now")
    assert _at(r, "n3")["stops"] == [], "the pod that is not ready may leave: as many are ready as the budget wants"


@pytest.mark.parametrize(
    ("healthy", "wanted", "policy", "leaves"),
    [(1, 1, None, True), (0, 1, None, False), (1, 2, None, False), (0, 0, None, False),
     (0, 1, "AlwaysAllow", True), (0, 1, "IfHealthyBudget", False)],
)  # fmt: skip
def test_a_pod_that_is_not_ready_leaves_by_the_rule_of_the_eviction_api(
    healthy: int, wanted: int, policy: str | None, leaves: bool
) -> None:
    budget = _budget(2, wanted, healthy=healthy, **({"unhealthyPodEvictionPolicy": policy} if policy else {}))
    pod = _pod("web-0", None, "n1")
    assert impact.leaves_unasked(budget, pod) is False, "a ready pod always asks"
    pod["status"]["conditions"][0]["status"] = "False"
    assert impact.leaves_unasked(budget, pod) is leaves


def test_a_budget_its_controller_cannot_work_out_never_allows() -> None:
    budget = _budget(3, 0)
    budget["status"] |= {
        "disruptionsAllowed": 0,
        "conditions": [{"type": "DisruptionAllowed", "status": "False", "reason": "SyncFailed",
                        "message": "found no controllers for pod web-0"}],
    }  # fmt: skip
    r = _ask([*_pool("n1", "n2"), *_web(1), budget])
    assert r["finishes"] == "no" and "found no controllers" in r["never"][0]["why"]


def test_copies_the_nodes_left_cannot_hold_wait_whatever_the_order() -> None:
    r = _ask([*_pool("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3"), affinity=ANTI)])
    assert r["finishes"] == "yes", "a pod that waits holds no drain up"
    assert r["waits"] == [{"workload": "ReplicaSet shop/web-1", "pods": 3, "room": 2, "nodes": ["n1", "n2", "n3"]}]
    spare = _ask([*_pool("n1", "n2", "n3", "n4"), *_web(3, ("n1", "n2", "n3"), affinity=ANTI)])
    assert spare["waits"] == [] and spare["verdict"] == "allow"


def test_a_crowd_on_another_node_is_no_proof_because_it_can_move() -> None:
    crowd = _o("ReplicaSet", "crowd", api="apps/v1", spec={"replicas": 1})
    objects = [*_pool("n1", "n2", "n3"), *_web(2, ("n1", "n2"), **_asks(cpu="3")), crowd,
               _pod("crowd-0", crowd, "n3", {"app": "crowd"}, **_asks(cpu="2"))]  # fmt: skip
    r = _ask(objects)
    assert r["waits"] == [], "in another order the crowd is elsewhere"
    assert _says(_at(r, "n1")["waits"], "shop/web-1-0", "too little cpu"), "as things stand it has no node"


def test_a_pod_that_runs_where_it_could_not_be_placed_proves_nothing_about_places() -> None:
    objects = [*_pool("n1", "n2"), _node("n3", taints=[{"key": "x", "effect": "NoSchedule"}])]
    assert _ask([*objects, *_web(3, ("n1", "n2", "n3"), affinity=ANTI)])["waits"] == []


def test_a_node_that_comes_back_and_one_that_does_not_are_two_answers() -> None:
    pinned = [*_pool("n1", "n2"), *_web(1, nodeSelector={HOST: "n1"})]
    r = _ask(pinned)
    assert _says(_at(r, "n1")["dark"], "shop/web") and _says(_at(r, "n1")["waits"], "shop/web-1-0")
    assert _at(r, "n1")["lost"] == [] and "until the node is back" in rehearse.text(r)
    gone = _ask(pinned, surge=True)
    assert _says(_at(gone, "n1")["lost"], "not coming back") and "for good" in rehearse.text(gone)


def test_a_new_node_that_is_there_first_takes_what_the_others_cannot() -> None:
    objects = [*_pool("n1", "n2"), *_web(2, ("n1", "n2"), service=False, **_asks(cpu="3"))]
    assert _says(_at(_ask(objects), "n1")["waits"], "too little cpu")
    r = _ask(objects, surge=True)
    assert r["verdict"] == "allow", r


def test_the_new_node_is_like_the_old_one_but_for_its_name_and_its_trouble() -> None:
    taints = [{"key": k, "effect": "NoSchedule"} for k in ("team", "node.kubernetes.io/unschedulable")]
    old = _node("n1", labels={"zone": "a"}, taints=taints)
    old["spec"]["unschedulable"] = True
    before = copy.deepcopy(old)
    new = rehearse.twin(old)
    assert new["metadata"]["labels"] == {HOST: "n1-new", "zone": "a"} and old == before
    assert new["spec"] == {"taints": [{"key": "team", "effect": "NoSchedule"}]}


def test_pods_nobody_makes_again_are_lost_and_an_empty_dir_is_only_told() -> None:
    lone = _pod("lone", None, "n1", {"app": "lone"})
    cache = _web(1, ("n2",), volumes=[{"name": "tmp", "emptyDir": {}}], service=False)
    r = _ask([*_pool("n1", "n2"), lone, *cache])
    assert _says(_at(r, "n1")["lost"], "shop/lone", "nothing recreates") and r["verdict"] == "deny"
    assert _at(r, "n2")["lost"] == [] and _says(_at(r, "n2")["emptyDirs"], "shop/web-1-0")


def test_a_service_is_not_interrupted_when_a_budget_lets_its_pods_go_one_by_one() -> None:
    objects = [*_pool("n1", "n2"), *_web(2, ("n1", "n1"))]
    assert _says(_ask(objects)["interrupted"], "Service shop/web")
    assert _ask([*objects, _budget(2, 1)])["interrupted"] == []
    wider = _budget(3, 1)
    wider["spec"]["selector"] = {"matchExpressions": [{"key": "app", "operator": "Exists"}]}
    other = _pod("api-0", _o("ReplicaSet", "api", api="apps/v1"), "n2", {"app": "api"})
    r = _ask([*objects, other, wider])
    assert _says(r["interrupted"], "shop/web"), "the pod that stays ready may be one that is not behind the Service"


def test_pods_that_nothing_keeps_apart_are_named() -> None:
    objects = [*_pool("n1", "n2"), *_web(2, ("n1", "n2"))]
    assert _says(_ask(objects)["may"], "Service shop/web", "2 ready pods")
    assert _ask([*objects, _budget(2, 1)])["may"] == []
    assert _ask(objects, only="n1")["may"] == [], "one node is no walk"


def test_what_holds_a_node_up_for_long_is_named() -> None:
    web = _web(1, service=False, terminationGracePeriodSeconds=3600)
    web[-1]["metadata"]["finalizers"] = ["batch.kubernetes.io/job-tracking", "acme.io/backup"]
    slow = _ask([*_pool("n1", "n2"), *web])["slow"]
    assert _says(slow, "shop/web-1-0", "60 minutes") and _says(slow, "acme.io/backup")
    assert not _says(slow, "job-tracking")


@pytest.mark.parametrize("kind", ["nodes", "pods", "poddisruptionbudgets"])
def test_what_could_not_be_read_is_never_a_rollout_that_gets_through(kind: str) -> None:
    r = _ask([*_pool("n1", "n2"), *_web(2, ("n1", "n2"), service=False)], refuse={kind})
    assert (r["verdict"], r["finishes"]) == ("not-determined", "not known") and rehearse.exit_code(r) == 5
    assert "gets to the end" not in rehearse.text(r)


def test_no_node_that_matches_is_not_a_pass() -> None:
    r = _ask(_pool("n1"), only="n9")
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "no node matches")


def test_a_node_with_nothing_to_move_is_judged_without_a_reading() -> None:
    agent = _o("DaemonSet", "agent", api="apps/v1", spec={})
    r = _ask([*_pool("n1", "n2"), agent, _pod("agent-1", agent, "n1", {"app": "agent"})])
    assert r["verdict"] == "allow" and _at(r, "n1")["pods"] == 0


def test_the_command_reads_files_and_picks_nodes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    nodes = [_node("n1", labels={"pool": "a"}), _node("n2", labels={"pool": "b"})]
    held = [_o("Namespace", "shop", None), *nodes, *_web(1, ("n1",)), _budget(1, 1)]
    f = tmp_path / "all.json"
    f.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": held}))
    base = ["--format", "json", "rehearse", "-f", str(f), "--complete"]

    def run(*more: str) -> tuple[int, Obj]:
        code = main([*base, *more])
        return code, json.loads(capsys.readouterr().out or "{}")

    assert run()[0] == 1 and run("-l", "pool=a")[1]["never"] and run("-l", "pool")[1]["finishes"] == "no"
    code, r = run("-l", "pool=b")
    assert code == 0 and [n["node"] for n in r["nodes"]] == ["n2"]
    assert run("node/n2")[0] == 0 and run("n1")[0] == 1
    assert main([*base[2:], "n1"]) == 1 and "does not get to the end" in capsys.readouterr().out
    for wrong in (["n1", "-l", "pool=a"], ["n1", "n9"], ["-l", "pool!=a"], ["-l", "pool in (a)"]):
        assert main([*base, *wrong]) == 2, wrong
    assert main(["rehearse"]) == 2 and main(["rehearse", "--complete"]) == 2
    assert main(["--cluster-enabled", "rehearse", "-f", str(f)]) == 2


def test_names_from_the_cluster_cannot_write_to_the_terminal() -> None:
    objects = [*_pool("n1"), *_web(1), _budget(1, 1)]
    objects[-1]["status"]["conditions"] = [
        {"type": "DisruptionAllowed", "reason": "SyncFailed", "message": "bad\x1b[2J\u202e"}
    ]
    shown = rehearse.text(_ask(objects))
    assert "\x1b" not in shown and "\u202e" not in shown
