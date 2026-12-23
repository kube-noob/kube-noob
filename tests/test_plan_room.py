"""Whether another node takes what a drain evicts (G618).

The rules are kube-scheduler's own filters at v1.35.0. scripts/drain_kind_test.py holds the same predictions to real
clusters: it drains a node and counts the pods that no node took."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import impact, proof, room

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_plan_impact import Cluster, _node, _o, _says

Obj = dict[str, Any]
HOST = "kubernetes.io/hostname"
DRAIN = "kubectl drain n1 --ignore-daemonsets"


def _web(n: int = 1, on: tuple[str, ...] = ("n1",), service: bool = True, **spec: Any) -> list[Obj]:
    """A Deployment of ``n`` ready pods, on these nodes in turn, with a Service."""
    web = _o("Deployment", "web", api="apps/v1", spec={"replicas": n})
    rs = _o("ReplicaSet", "web-1", api="apps/v1", owner=web, spec={"replicas": n})
    out = [web, rs, *([_o("Service", "web", spec={"selector": {"app": "web"}})] if service else [])]
    for i in range(n):
        out.append(_pod(f"web-1-{i}", rs, on[i % len(on)], **copy.deepcopy(spec)))
    return out


def _pod(name: str, owner: Obj | None, node: str, labels: Obj | None = None, **spec: Any) -> Obj:
    return _o(
        "Pod", name, owner=owner, meta={"labels": labels or {"app": "web"}}, spec={"nodeName": node, **spec},
        status={"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
    )  # fmt: skip


def _asks(**requests: str) -> Obj:
    return {"containers": [{"name": "c", "resources": {"requests": requests}}]}


def _drain(objects: list[Obj], refuse: set[str] | None = None, command: str = DRAIN) -> Obj:
    # A kind the cluster holds none of is read as none, as a live list is.
    world = Cluster([_o("Namespace", "shop", None), *objects], refuse)
    return impact.plan(command, lambda context: (impact.LiveWorld(world), "here", "shop"))


def _nodes(*names: str) -> list[Obj]:
    return [_node(n) for n in names]


def test_a_pod_that_fits_elsewhere_leaves_the_drain_allowed() -> None:
    r = _drain([*_nodes("n1", "n2"), *_web(2, ("n1", "n2"))])
    assert r["verdict"] == "allow" and r["strands"] == []
    assert _says(r["notes"], "1 evicted pod has another node")


def test_with_no_other_node_the_pod_waits_and_its_service_goes_dark_for_good() -> None:
    r = _drain([*_nodes("n1"), *_web()])
    assert r["verdict"] == "deny" and _says(r["strands"], "shop/web-1-0", "there is no other node")
    assert _says(r["breaks"], "Service shop/web", "last ready endpoint") and r["interrupts"] == []


ANTI = {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
    {"topologyKey": HOST, "labelSelector": {"matchLabels": {"app": "web"}}}]}}  # fmt: skip
SPREAD = [{"maxSkew": 1, "topologyKey": HOST, "whenUnsatisfiable": "DoNotSchedule",
           "labelSelector": {"matchLabels": {"app": "web"}}}]  # fmt: skip


@pytest.mark.parametrize(
    ("spec", "why"),
    [
        ({"nodeSelector": {"disk": "ssd"}}, "nodeSelector or node affinity"),
        (_asks(cpu="5"), "too little cpu left (5 asked, 4 free)"),
        (_asks(memory="9Gi"), "too little memory left (9Gi asked, 8Gi free)"),
    ],
)
def test_each_reason_a_node_refuses_is_named(spec: Obj, why: str) -> None:
    r = _drain([_node("n1", labels={"disk": "ssd"}, cpu="8", memory="16Gi"), _node("n2"), *_web(**spec)])
    assert r["verdict"] == "deny" and _says(r["strands"], "shop/web-1-0", "node n2", why)


def test_a_taint_is_in_the_way_only_of_a_pod_that_does_not_tolerate_it() -> None:
    n2 = _node("n2", taints=[{"key": "gpu", "value": "yes", "effect": "NoSchedule"}])
    assert _says(_drain([_node("n1"), n2, *_web()])["strands"], "gpu=yes:NoSchedule")
    for ok in ({"key": "gpu", "operator": "Exists"}, {"key": "gpu", "value": "yes", "effect": "NoSchedule"}):
        assert _drain([_node("n1"), n2, *_web(tolerations=[ok])])["strands"] == [], ok
    n2["spec"]["taints"][0]["effect"] = "PreferNoSchedule"
    assert _drain([_node("n1"), n2, *_web()])["strands"] == []


def test_one_replica_per_node_has_nowhere_to_go_when_every_node_has_one() -> None:
    r = _drain([*_nodes("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3"), affinity=ANTI)])
    assert r["verdict"] == "deny" and len(r["strands"]) == 1 and _says(r["strands"], "kept apart from")
    assert r["breaks"] == [] and _says(r["reduces"], "from 3 to 2 ready endpoints"), "two replicas still answer"
    free = _drain([*_nodes("n1", "n2", "n3", "n4"), *_web(3, ("n1", "n2", "n3"), affinity=ANTI)])
    assert free["verdict"] == "allow"


def test_a_pod_already_there_can_be_the_one_that_keeps_the_other_away() -> None:
    lone = _pod("lone", None, "n2", {"app": "lone"}, affinity=ANTI)
    assert _says(_drain([*_nodes("n1", "n2"), lone, *_web()])["strands"], "shop/lone")


def test_the_drained_node_still_counts_in_a_topology_spread() -> None:
    objects = [*_nodes("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3"), topologySpreadConstraints=SPREAD)]
    r = _drain(objects)
    assert r["verdict"] == "deny" and _says(r["strands"], "topology spread", "maxSkew 1", "drained node still counts")
    honor = [{**SPREAD[0], "nodeTaintsPolicy": "Honor"}]
    assert _drain([*_nodes("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3"), topologySpreadConstraints=honor)])[
        "verdict"
    ] == ("allow"), "with Honor the cordoned node is left out"


def test_a_volume_that_lives_on_the_node_keeps_its_pod_there() -> None:
    db = _o("StatefulSet", "db", api="apps/v1", spec={"replicas": 1})
    pod = _pod("db-0", db, "n1", {"app": "db"}, volumes=[{"name": "d", "persistentVolumeClaim": {"claimName": "d-0"}}])
    where = {"required": {"nodeSelectorTerms": [
        {"matchExpressions": [{"key": HOST, "operator": "In", "values": ["n1"]}]}]}}  # fmt: skip
    volume = _o("PersistentVolume", "pv-0", None, spec={"nodeAffinity": where})
    claim = _o("PersistentVolumeClaim", "d-0", spec={"volumeName": "pv-0"})
    objects = [*_nodes("n1", "n2"), db, pod, claim, volume]
    assert _says(_drain(objects)["strands"], "shop/db-0", "cannot reach its volume pv-0")
    r = _drain(objects, refuse={"persistentvolumes"})
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "volume of its claim d-0")


def test_copies_are_counted_together_and_not_only_one_by_one() -> None:
    r = _drain([*_nodes("n1", "n2"), *_web(4, ("n1",), **_asks(cpu="1500m"))])
    assert len(r["strands"]) == 2 and _says(r["strands"], "room for 2 of the 4 like it")


def test_different_pods_that_do_not_fit_together_are_said_without_naming_one() -> None:
    objects = [*_nodes("n1", "n2")]
    for name, cpu in (("a", "2500m"), ("b", "2")):
        rs = _o("ReplicaSet", name, api="apps/v1", spec={"replicas": 1})
        objects += [rs, _pod(f"{name}-0", rs, "n1", {"app": name}, **_asks(cpu=cpu))]
    r = _drain(objects)
    assert r["verdict"] == "deny" and _says(r["strands"], "2 evicted pods ask for 4500m cpu together", "4 left")


def test_the_budget_a_waiting_pod_uses_up_hangs_the_drain() -> None:
    budget = _o("PodDisruptionBudget", "web", api="policy/v1", spec={"selector": {"matchLabels": {"app": "web"}}},
                status={"disruptionsAllowed": 1})  # fmt: skip
    pinned = {"nodeSelector": {HOST: "n1"}}
    r = _drain([*_nodes("n1", "n2"), budget, *_web(2, **pinned)])
    assert _says(r["blocks"], "PodDisruptionBudget shop/web", "stay Pending", "hangs after the first 1")
    assert _drain([*_nodes("n1", "n2"), budget, *_web(2)])["blocks"] == []


def test_a_pod_of_a_lower_priority_makes_way() -> None:
    low = _pod("batch", None, "n2", {"app": "batch"}, priority=-10, **_asks(cpu="3"))
    r = _drain([*_nodes("n1", "n2"), low, *_web(priority=0, **_asks(cpu="2"))])
    assert r["strands"] == [] and _says(r["notes"], "shop/web-1-0", "lower priority")
    never = _drain([*_nodes("n1", "n2"), low, *_web(priority=0, preemptionPolicy="Never", **_asks(cpu="2"))])
    assert _says(never["strands"], "too little cpu")


@pytest.mark.parametrize(
    ("spec", "why"),
    [
        ({"schedulerName": "volcano"}, "scheduler volcano"),
        ({"resourceClaims": [{"name": "gpu"}]}, "claims a device"),
        (_asks(**{"example.com/gpu": "1"}), "DeviceClass"),
        ({"tolerations": [{"key": "x", "operator": "Gt", "value": "3"}]}, "operator Gt"),
    ],
)
def test_what_the_rules_do_not_cover_is_not_an_allow(spec: Obj, why: str) -> None:
    n2 = _node("n2", taints=[{"key": "x", "value": "5", "effect": "NoSchedule"}] if "tolerations" in spec else [])
    r = _drain([_node("n1"), n2, *_web(service=False, **spec)])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "shop/web-1-0", why)


def test_nodes_that_could_not_be_read_are_not_room() -> None:
    objects = [*_nodes("n1", "n2"), *_web(2, ("n1", "n2"))]
    assert _drain(objects, refuse={"nodes"})["verdict"] == "not-determined"
    assert _drain(objects[1:])["verdict"] == "not-determined", "the drained node is not among those read"
    silent = copy.deepcopy(objects)
    del silent[1]["status"]["allocatable"]["pods"]
    assert _says(_drain(silent)["notDetermined"], "does not say how much pods")


def test_a_malformed_amount_is_not_read_as_nothing() -> None:
    assert _drain([*_nodes("n1", "n2"), *_web(service=False, **_asks(cpu="lots"))])["verdict"] == "not-determined"


def test_a_job_and_a_daemonset_pod_are_not_said_to_be_stranded() -> None:
    objects = _nodes("n1")
    for kind in ("Job", "DaemonSet"):
        owner = _o(kind, kind.lower(), api="v1", spec={})
        objects += [owner, _pod(f"{kind.lower()}-0", owner, "n1", {"app": kind})]
    assert _drain(objects)["strands"] == []


@pytest.mark.parametrize(
    ("spec", "total"),
    [
        ({"containers": [{"resources": {"requests": {"cpu": "1"}}},
                         {"resources": {"requests": {"cpu": "500m"}}}]}, "1.5"),
        ({"containers": [{"resources": {"requests": {"cpu": "1"}}}],
          "initContainers": [{"resources": {"requests": {"cpu": "3"}}}]}, "3"),
        ({"containers": [{"resources": {"requests": {"cpu": "1"}}}],
          "initContainers": [{"restartPolicy": "Always", "resources": {"requests": {"cpu": "1"}}},
                             {"resources": {"requests": {"cpu": "2"}}}]}, "3"),
        ({"containers": [{"resources": {"requests": {"cpu": "1"}}}], "resources": {"requests": {"cpu": "4"}},
          "overhead": {"cpu": "250m"}}, "4.25"),
    ],
)  # fmt: skip
def test_a_pod_asks_for_what_the_scheduler_counts(spec: Obj, total: str) -> None:
    assert str(room.requests({"spec": spec})["cpu"]).rstrip("0").rstrip(".") == total


# Three answers the first version had wrong, found by comparing it with the scheduler's own code on random clusters.


def test_a_volume_is_matched_by_the_labels_of_a_node_and_not_its_name() -> None:
    terms = [{"matchFields": [{"key": "metadata.name", "operator": "NotIn", "values": ["n2"]}]}]
    assert not room._terms(terms, _node("n2")) and room._terms(terms, _node("n2"), by_name=False)


def test_a_group_that_follows_itself_starts_where_its_pods_have_no_such_place() -> None:
    follow = {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
        {"topologyKey": "zone", "labelSelector": {"matchLabels": {"app": "web"}}}]}}  # fmt: skip
    objects = [_node("n1"), _node("n2", labels={"zone": "z1"}), _node("n3"), *_web(2, ("n1", "n3"), affinity=follow)]
    assert _drain(objects)["strands"] == [], "the pod on n3 is in no zone, so it holds no place"
    objects[2]["metadata"]["labels"]["zone"] = "z2"
    objects[2]["spec"]["unschedulable"] = True
    assert _says(_drain(objects)["strands"], "n2 runs none of the pods its pod affinity asks for")


def test_another_evicted_pod_that_may_go_back_to_the_drained_node_evens_the_spread_out() -> None:
    back = {"tolerations": [{"operator": "Exists"}], "topologySpreadConstraints": SPREAD}
    objects = [*_nodes("n1", "n2"), *_web(3, ("n1", "n1", "n2"), **back)]
    r = _drain(objects)
    assert r["strands"] == [], "one goes back to n1, and then the other may join the one on n2"


# -- the promise ----------------------------------------------------------------------------------------------------


class Live(Cluster):
    def __init__(self, objects: list[Obj]) -> None:
        super().__init__([_o("Namespace", "kube-system", None), _o("Namespace", "shop", None), *objects])

    def get(self, resource: str, name: str | None = None, namespace: str | None = None, **kw: Any) -> Obj:
        if resource != "endpoints":
            return super().get(resource, name, namespace, **kw)
        up = [o for o in self.objects if o["kind"] == "Pod" and o["status"]["conditions"][0]["status"] == "True"]
        addresses = [{"ip": "10.0.0.1"}] if up else []
        return {"kind": "List", "items": [_o("Endpoints", "web", subsets=[{"addresses": addresses}] if up else [])]}


def _promise(world: Live) -> Obj:
    result, model = impact.study(DRAIN, lambda context: (impact.LiveWorld(world), "here", "shop"))
    return proof.promise(result, model)


def _settle(doc: Obj, world: Live) -> Obj:
    now = [0.0]
    return proof.settle(
        doc, lambda: impact.LiveWorld(world), 90, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)
    )


def _drained(world: Live, lands: str | None) -> None:
    """What the cluster shows after the drain: a new pod, on a node or waiting."""
    for o in world.objects:
        if o["kind"] == "Node" and o["metadata"]["name"] == "n1":
            o["spec"]["unschedulable"] = True
        if o["kind"] == "Pod" and o["spec"].get("nodeName") == "n1":
            o["metadata"].update(name=o["metadata"]["name"] + "x", uid=o["metadata"]["uid"] + "x")
            o["spec"]["nodeName"] = lands
            o["status"]["conditions"][0]["status"] = "True" if lands else "False"
            o["status"]["phase"] = "Running" if lands else "Pending"


def test_a_pod_said_to_wait_is_looked_up_and_scored() -> None:
    objects = [*_nodes("n1", "n2", "n3"), *_web(3, ("n1", "n2", "n3"), affinity=ANTI)]
    world = Live(copy.deepcopy(objects))
    doc = _promise(world)
    assert doc["scored"] and doc["claims"]["stuck"][0]["want"] == 1 and doc["claims"]["back"][0]["want"] == 2
    _drained(world, None)
    held = _settle(doc, world)
    assert held["outcome"] == "held" and held["held"]["stuck"] == 1
    other = Live(copy.deepcopy(objects))
    doc = _promise(other)
    _drained(other, "n2")
    wrong = _settle(doc, other)
    assert wrong["outcome"] == "wrong" and "no node takes" in wrong["why"][0], "a node took it, so plan was wrong"


def test_no_promise_when_which_pod_waits_is_chance() -> None:
    objects = _nodes("n1", "n2")
    for name, cpu in (("a", "2500m"), ("b", "2")):
        rs = _o("ReplicaSet", name, api="apps/v1", spec={"replicas": 1})
        objects += [rs, _pod(f"{name}-0", rs, "n1", {"app": name}, **_asks(cpu=cpu))]
    with pytest.raises(proof.ProofError, match="which ones is not predicted"):
        _promise(Live(objects))


def test_a_case_keeps_what_decides_where_a_pod_goes_and_no_name() -> None:
    secret = [{"key": "acme-team", "operator": "Equal", "value": "payments", "effect": "NoSchedule"}]
    n2 = _node("n2", labels={"acme-rack": "r7"}, taints=[{"key": "acme-other", "effect": "NoSchedule"}])
    asks = _asks(cpu="250m", **{"acme.com/card": "1"})
    n1 = _node("n1", **{"acme.com/card": "2"})
    case = _promise(Live([n1, n2, *_web(tolerations=secret, **asks)]))["case"]
    assert "none" not in case, case
    text = case["objects"]
    assert "acme" not in text and "payments" not in text and "250m" in text
    kinds = {o["kind"] for o in yaml.safe_load(text)["items"]}
    assert "Node" in kinds
