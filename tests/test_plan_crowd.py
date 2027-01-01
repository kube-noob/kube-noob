"""Whom new pods push out (G638)."""

from __future__ import annotations

import json
from typing import Any

from kube_noob import impact

Obj = dict[str, Any]


def _o(kind: str, name: str, ns: str = "", api: str = "v1", **rest: Any) -> Obj:
    meta = {"name": name, **({"namespace": ns} if ns else {}), **rest.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def _node(name: str, cpu: str = "4", **spec: Any) -> Obj:
    labels = {"kubernetes.io/hostname": name}
    return _o(
        "Node",
        name,
        meta={"labels": labels},
        spec=spec,
        status={"allocatable": {"cpu": cpu, "memory": "16Gi", "pods": "110"}},
    )


def _class(name: str, value: int, default: bool = False, **rest: Any) -> Obj:
    return _o("PriorityClass", name, api="scheduling.k8s.io/v1", value=value, globalDefault=default, **rest)


def _work(name: str, cpu: str, replicas: int, ns: str = "shop", **spec: Any) -> Obj:
    box = {"name": "c", "image": "x:1", "resources": {"requests": {"cpu": cpu, "memory": "1Gi"}}}
    template = {"metadata": {"labels": {"app": name}}, "spec": {"containers": [box], **spec}}
    selector = {"matchLabels": {"app": name}}
    return _o(
        "Deployment", name, ns, "apps/v1", spec={"replicas": replicas, "selector": selector, "template": template}
    )


def _pods(work: Obj, *nodes: str, priority: int = 0) -> list[Obj]:
    """What a Deployment runs: its ReplicaSet and one pod on each of these nodes."""
    name, ns = work["metadata"]["name"], work["metadata"]["namespace"]
    above = [{"kind": "Deployment", "name": name, "controller": True}]
    rs = _o("ReplicaSet", f"{name}-1", ns, "apps/v1", spec={"replicas": len(nodes)}, meta={"ownerReferences": above})
    owner = [{"kind": "ReplicaSet", "name": f"{name}-1", "controller": True}]
    spec = work["spec"]["template"]["spec"]
    status = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
    meta = {"labels": {"app": name}, "ownerReferences": owner}
    pods = [_o("Pod", f"{name}-{i}", ns, meta=meta, spec={**spec, "priority": priority, "nodeName": n}, status=status)
            for i, n in enumerate(nodes)]  # fmt: skip
    return [rs, *pods]


SPACES = [_o("Namespace", "shop"), _o("Namespace", "new"), _o("ServiceAccount", "default", "new")]


def _apply(new: Obj | list[Obj], *there: Obj, complete: bool = True) -> Obj:
    held = json.dumps({"apiVersion": "v1", "kind": "List", "items": [*SPACES, *there]})
    world = impact.FileWorld(held, complete=complete)
    files = json.dumps({"apiVersion": "v1", "kind": "List", "items": new if isinstance(new, list) else [new]})
    return impact.plan("kubectl apply -f x.yaml", lambda context: (world, context, "shop"), lambda names: [files])


def _grafana() -> list[Obj]:
    """19 July 2019: a default class was there for a day, and production had been made before it."""
    old = _work("ingester", "3", 2)
    classes = [_class("high", 1000), _class("medium", 500, default=True), _class("low", 100)]
    return [_node("n1"), _node("n2"), *classes, old, *_pods(old, "n1", "n2")]


def test_a_new_workload_with_the_default_priority_pushes_out_production() -> None:
    r = _apply(_work("ingester", "3", 2, ns="new"), *_grafana())
    assert r["verdict"] == "deny"
    assert r["pushes"] == [
        "Deployment new/ingester asks for 2 new pods of priority 500, and the nodes have room for 0: the scheduler "
        "evicts pods of a lower priority to make more, from among those of shop/ingester"
    ]
    assert any("shop/ingester come back with a higher priority" in n for n in r["notes"]), "one after another"
    assert "pushes out pods of a lower priority" in impact.text(r)


def test_nobody_is_pushed_out_where_there_is_room_or_no_lower_priority() -> None:
    r = _apply(_work("ingester", "1", 2, ns="new"), *_grafana())
    assert r["verdict"] == "allow" and any("the 2 new pods find room" in n for n in r["notes"])
    r = _apply(_work("ingester", "3", 2, ns="new", priorityClassName="low"), *[
        {**o, "spec": {**o["spec"], "priority": 100}} if o["kind"] == "Pod" else o for o in _grafana()])  # fmt: skip
    assert r["verdict"] == "allow" and not r["pushes"] and any("stay Pending" in n for n in r["notes"])


def test_a_class_that_never_preempts_waits() -> None:
    there = [*_grafana(), _class("patient", 900, preemptionPolicy="Never")]
    r = _apply(_work("batch", "3", 1, ns="new", priorityClassName="patient"), *there)
    assert r["verdict"] == "allow" and not r["pushes"] and any("stay Pending" in n for n in r["notes"])


def test_only_the_pods_past_the_free_room_push() -> None:
    there = [*_grafana(), _node("n3", "3")]
    assert not _apply(_work("a", "3", 1, ns="new"), *there)["pushes"]
    r = _apply(_work("a", "3", 2, ns="new"), *there)
    assert "asks for 2 new pods of priority 500, and the nodes have room for 1" in r["pushes"][0]


def test_a_node_it_may_not_use_gives_no_room() -> None:
    taint = {"taints": [{"key": "gpu", "effect": "NoSchedule"}]}
    r = _apply(_work("a", "3", 1, ns="new"), *_grafana(), _node("n3", "8", **taint))
    assert r["pushes"], "the free node does not take it"


def test_a_scale_up_is_asked_the_same() -> None:
    more = _work("web", "3", 1)
    more["spec"]["template"]["spec"]["priorityClassName"] = "high"
    there = [*_grafana(), _node("n3", "3"), more, *_pods(more, "n3", priority=1000)]
    world = impact.FileWorld(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": [*SPACES, *there]}), complete=True
    )
    r = impact.plan("kubectl scale deploy/web --replicas=2", lambda context: (world, context, "shop"))
    assert r["verdict"] == "deny" and "Deployment shop/web asks for 1 new pod of priority 1000" in r["pushes"][0]


def test_a_class_that_is_not_there_is_refused() -> None:
    new = _work("a", "1", 1, ns="new", priorityClassName="typo")
    r = _apply(new, *_grafana())
    assert not r["refuses"] and any("PriorityClass typo is not in the files" in n for n in r["notes"])

    class Live(impact.LiveWorld):
        """The same objects as a cluster, which holds all it has."""

        def __init__(self) -> None:
            self.source, self.unread = "a cluster", {}
            text = json.dumps({"apiVersion": "v1", "kind": "List", "items": [*SPACES, *_grafana()]})
            self.held = impact.FileWorld(text, complete=True)

        def items(self, resource: str, namespace: str | None = None) -> list[Obj] | None:
            return self.held.items(resource, namespace)

    files = json.dumps(new)
    r = impact.plan("kubectl apply -f x.yaml", lambda context: (Live(), context, "shop"), lambda names: [files])
    assert r["verdict"] == "deny" and "there is no PriorityClass typo" in r["refuses"][0]


def test_what_is_not_read_is_said_and_claims_nothing() -> None:
    no_nodes = [o for o in _grafana() if o["kind"] != "Node"]
    r = _apply(_work("a", "3", 1, ns="new"), *no_nodes)
    assert not r["pushes"] and any("not judged without nodes" in n for n in r["notes"])
    no_classes = [o for o in _grafana() if o["kind"] != "PriorityClass"]
    r = _apply(_work("a", "3", 1, ns="new"), *no_classes)
    assert not r["pushes"] and any("PriorityClasses were not read" in n for n in r["notes"])
    volume = _work("a", "3", 1, ns="new", volumes=[{"name": "d", "persistentVolumeClaim": {"claimName": "d"}}])
    r = _apply(volume, *_grafana(), _o("PersistentVolumeClaim", "d", "new", spec={}))
    assert not r["pushes"] and any("where its volumes can be reached" in n for n in r["notes"])


def test_the_lowest_of_two_defaults_counts() -> None:
    there = [*_grafana(), _class("other", 0, default=True)]
    assert not _apply(_work("a", "3", 1, ns="new"), *there)["pushes"]


def _apart(name: str) -> Obj:
    term = {"labelSelector": {"matchLabels": {"app": name}}, "topologyKey": "kubernetes.io/hostname"}
    return {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [term]}}


def _spread(name: str, key: str = "zone", **rest: Any) -> Obj:
    rule = {"maxSkew": 1, "topologyKey": key, "whenUnsatisfiable": "DoNotSchedule"}
    return {**rule, "labelSelector": {"matchLabels": {"app": name}}, **rest}


def _zoned(name: str, zone: str, cpu: str = "4") -> Obj:
    node = _node(name, cpu)
    node["metadata"]["labels"]["zone"] = zone
    return node


def test_pods_that_must_be_apart_push_nobody_from_a_node_that_has_one() -> None:
    """Room for one is on each node. A third has no node to go to, and evicting somebody would not give it one."""
    low = _work("batch", "2", 2)
    there = [_node("n1"), _node("n2"), _class("high", 1000), low, *_pods(low, "n1", "n2")]
    new = _work("db", "1", 3, ns="new", priorityClassName="high", affinity=_apart("db"))
    r = _apply(new, *there)
    assert r["verdict"] == "allow" and not r["pushes"]
    assert any("3 new pods and room for 2, so some stay Pending" in n for n in r["notes"])
    r = _apply(new, *there[:-1], _node("n3", "0"))
    assert not r["pushes"], "a node too small for one is no help"


def test_a_place_the_spread_closes_now_opens_when_the_others_have_theirs() -> None:
    web = _work("web", "1", 1, topologySpreadConstraints=[_spread("web")])
    more = [_zoned("a", "a"), _zoned("b", "b", "2"), _class("other", 1), web, *_pods(web, "a", priority=5)]
    low = _work("batch", "1", 1)
    there = [*more, low, *_pods(low, "a")]
    world = impact.FileWorld(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": [*SPACES, *there]}), complete=True
    )

    def scale(n: int) -> Obj:
        return impact.plan(f"kubectl scale deploy/web --replicas={n}", lambda context: (world, context, "shop"))

    assert any("the 3 new pods find room" in n for n in scale(4)["notes"]), "b, a, b, though a is closed at first"


def test_only_what_leaves_the_same_node_makes_room() -> None:
    """The scheduler evicts from one node for one pod. What keeps the new one away runs on another in the same zone."""
    low = _work("batch", "2", 1, ns="new")
    rule = _apart("batch")
    rule["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]["topologyKey"] = "zone"
    new = _work("db", "3", 1, ns="new", priorityClassName="high", affinity=rule)
    big = _work("cache", "2", 1, ns="new")
    there = [_zoned("n1", "a", "2"), _zoned("n2", "a"), _class("high", 1000)]
    r = _apply(new, *there, low, *_pods(low, "n1"), big, *_pods(big, "n2"))
    assert not r["pushes"], "n1 is too small, and on n2 the pod of n1 is still in the way"
    r = _apply(new, *there, low, *_pods(low, "n2"))
    assert "from among those of new/batch" in r["pushes"][0]


def test_the_pod_it_has_to_follow_does_not_make_way_for_it() -> None:
    low = _work("app", "4", 1, ns="new")
    near = {"podAffinity": _apart("app")["podAntiAffinity"]}
    new = _work("sidekick", "1", 1, ns="new", priorityClassName="high", affinity=near)
    r = _apply(new, _node("n1"), _class("high", 1000), low, *_pods(low, "n1"))
    assert not r["pushes"] and any("Pending" in n for n in r["notes"])


def test_two_rules_that_move_with_each_pod_are_not_counted() -> None:
    both = [_spread("db"), _spread("db", "kubernetes.io/hostname")]
    r = _apply(_work("db", "1", 3, ns="new", topologySpreadConstraints=both), _zoned("n1", "a"), _class("c", 1))
    assert not r["pushes"] and any("depend on where each one goes" in n for n in r["notes"])


def test_with_fewer_places_than_min_domains_the_spread_never_opens() -> None:
    rule = _spread("db", "kubernetes.io/hostname", minDomains=4)
    r = _apply(
        _work("db", "1", 5, ns="new", topologySpreadConstraints=[rule]), _node("n1"), _node("n2"), _class("c", 1)
    )
    assert not r["pushes"] and any("5 new pods and room for 2" in n for n in r["notes"]), "one on each, and no more"
