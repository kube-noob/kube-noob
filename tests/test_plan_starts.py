"""Whether the new pods a command needs can start at all (G711, G712, G713).

scripts/edits_kind_test.py holds the same predictions to real clusters.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from kube_noob import change, impact, proof
from tests.applied import as_applied
from tests.test_plan_crowd import _class, _node, _o, _pods, _work
from tests.test_plan_impact import Cluster

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import edits_kind_test as kind

Obj = dict[str, Any]

SPACE = _o("Namespace", "shop")
SYSTEM = [_class("system-node-critical", 2000001000), _class("system-cluster-critical", 2000000000)]
ROOT = _o("ConfigMap", "kube-root-ca.crt", "shop", data={"ca.crt": "x"})
DEFAULT = _o("ServiceAccount", "default", "shop")


def _base(work: Obj, *nodes: str) -> list[Obj]:
    """A workload that runs, its Service, and what every namespace and every cluster has."""
    labels = work["spec"]["selector"]["matchLabels"]
    front = _o("Service", work["metadata"]["name"], "shop", spec={"selector": labels})
    return [SPACE, *SYSTEM, ROOT, DEFAULT, work, *_pods(work, *nodes), front]


def _plan(command: str, there: list[Obj], *files: Obj, live: bool = False, complete: bool = True,
          refuse: set[str] | None = None) -> Obj:  # fmt: skip
    there, text = (
        as_applied(copy.deepcopy(there)),
        json.dumps({"apiVersion": "v1", "kind": "List", "items": list(files)}),
    )
    if live:
        world: impact.World = impact.LiveWorld(Cluster(there, refuse))
    else:
        world = impact.FileWorld(json.dumps({"kind": "List", "apiVersion": "v1", "items": there}), complete=complete)
    return impact.plan(command, lambda c: (world, c, "shop"), lambda paths: [text])


def _apply(there: list[Obj], *files: Obj, **how: Any) -> Obj:
    return _plan("kubectl -n shop apply -f x.yaml", there, *files, **how)


def _web(cpu: str = "1", replicas: int = 3, down: Any = 0, surge: Any = 1, **spec: Any) -> Obj:
    web = _work("web", cpu, replicas, **spec)
    web["spec"]["strategy"] = {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": down, "maxSurge": surge}}
    return web


def _changed(web: Obj, **spec: Any) -> Obj:
    out = copy.deepcopy(web)
    out["spec"]["template"]["spec"] |= spec
    if spec.get("volumes"):
        out["spec"]["template"]["spec"]["containers"][0]["volumeMounts"] = [{"name": "v", "mountPath": "/v"}]
    return out


def _box(web: Obj, **more: Any) -> Obj:
    out = copy.deepcopy(web)
    out["spec"]["template"]["spec"]["containers"][0] |= more
    return out


NODES = [_node("n1"), _node("n2"), _node("n3")]
WEB = _web()
SHOP = [*NODES, *_base(WEB, "n1", "n2", "n3")]


# -- a node (G711) --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("live", [False, True])
def test_a_size_no_node_has_is_a_deny_with_the_numbers(live: bool) -> None:
    r = _apply(SHOP, _web("6"), live=live)
    assert r["verdict"] == "deny" and r["reduces"] == r["breaks"] == []
    assert "stops with 3 old and 0 new pods, and the old pods keep running" in r["strands"][0]
    assert "each of n1, n2, n3 has too little cpu left (6 asked, 4 free)" in r["strands"][0]


def test_a_rollout_that_may_take_one_pod_away_loses_it() -> None:
    there = [*NODES, *_base(_web(down=1, surge=0), "n1", "n2", "n3")]
    r = _apply(there, _web("6", down=1, surge=0))
    assert "stops with 2 old and 0 new pods, 1 fewer than now" in r["strands"][0]
    assert r["reduces"] == ["Service shop/web goes from 3 to 2 ready endpoints"]


def test_recreate_leaves_nothing() -> None:
    web = _web()
    web["spec"]["strategy"] = {"type": "Recreate"}
    r = _apply([*NODES, *_base(web, "n1", "n2", "n3")], _changed(web, nodeSelector={"disk": "nvme"}))
    assert "is not a node its nodeSelector or node affinity allows" in r["strands"][0]
    assert any("Service shop/web loses its last ready endpoint" in b for b in r["breaks"])


@pytest.mark.parametrize(
    ("rule", "why"),
    [
        ({"nodeSelector": {"disk": "nvme"}}, "nodeSelector or node affinity"),
        ({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["z"]}]}]}}}}, "node affinity"),
    ],
)  # fmt: skip
def test_a_rule_no_node_meets(rule: Obj, why: str) -> None:
    r = _apply(SHOP, _changed(WEB, **rule))
    assert r["verdict"] == "deny" and why in r["strands"][0]


def test_a_taint_that_is_no_longer_tolerated() -> None:
    nodes = [_node(f"n{i}", taints=[{"key": "team", "value": "a", "effect": "NoSchedule"}]) for i in (1, 2, 3)]
    web = _web(tolerations=[{"key": "team", "operator": "Exists"}])
    there = [*nodes, *_base(web, "n1", "n2", "n3")]
    assert _apply(there, _box(web, image="x:2"))["verdict"] == "allow"
    r = _apply(there, _box(_web(), image="x:2"))
    assert r["verdict"] == "deny" and "taint team=a:NoSchedule" in r["strands"][0]


def test_apart_on_every_node_and_none_may_go_first() -> None:
    """The usual one: as many replicas as nodes, each on its own, and a rollout that starts the new pod first."""
    apart = {"affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [
        {"topologyKey": "kubernetes.io/hostname", "labelSelector": {"matchLabels": {"app": "web"}}}]}}}  # fmt: skip
    web = _web(**apart)
    r = _apply([*NODES, *_base(web, "n1", "n2", "n3")], _box(web, image="x:2"))
    assert r["verdict"] == "deny" and "which it must be kept apart from" in r["strands"][0]
    ok = _web(down=1, surge=0, **apart)
    assert _apply([*NODES, *_base(ok, "n1", "n2", "n3")], _box(ok, image="x:2"))["verdict"] == "allow"
    four = [*NODES, _node("n4")]
    assert _apply([*four, *_base(web, "n1", "n2", "n3")], _box(web, image="x:2"))["verdict"] == "allow"


def test_a_spread_over_the_pods_of_one_rollout_does_not_count_the_old_ones() -> None:
    spread = {"maxSkew": 1, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "DoNotSchedule",
              "labelSelector": {"matchLabels": {"app": "web"}}}  # fmt: skip
    nodes = [_node("n1"), _node("n2", "2")]
    web = _web(replicas=3, topologySpreadConstraints=[{**spread, "matchLabelKeys": ["pod-template-hash"]}])
    there = [*nodes, *_base(web, "n1", "n1", "n2"), *_pods(_work("busy", "1", 1), "n2")]
    assert _apply(there, _box(web, image="x:2"))["verdict"] == "allow"
    web = _web(replicas=3, topologySpreadConstraints=[spread])
    there = [*nodes, *_base(web, "n1", "n1", "n2"), *_pods(_work("busy", "1", 1), "n2")]
    assert "would break its topology spread" in _apply(there, _box(web, image="x:2"))["strands"][0]


def test_a_full_cluster_has_room_once_an_old_pod_goes() -> None:
    full = [_node("n1", "1"), _node("n2", "1"), _node("n3", "1")]
    stuck = _apply([*full, *_base(WEB, "n1", "n2", "n3")], _box(WEB, image="x:2"))
    assert stuck["verdict"] == "deny" and "too little cpu left (1 asked, 0 free)" in stuck["strands"][0]
    web = _web(down=1, surge=0)
    assert _apply([*full, *_base(web, "n1", "n2", "n3")], _box(web, image="x:2"))["verdict"] == "allow"


def test_with_an_autoscaler_a_full_cluster_is_not_determined() -> None:
    full = [_node("n1", "1"), _node("n2", "1"), _node("n3", "1")]
    scaler = _o("Pod", "cluster-autoscaler-1", "kube-system", spec={"nodeName": "n9", "containers": []},
                status={"phase": "Running"})  # fmt: skip
    there = [*full, scaler, *_base(WEB, "n1", "n2", "n3")]
    r = _apply(there, _box(WEB, image="x:2"))
    assert r["verdict"] == "not-determined" and any("autoscaler" in x for x in r["notDetermined"])
    assert _apply(there, _web("6"))["verdict"] == "not-determined", "it may add one of another size"
    karpenter = copy.deepcopy([*full, *_base(WEB, "n1", "n2", "n3")])
    karpenter[0]["metadata"]["labels"]["karpenter.sh/nodepool"] = "general"
    assert _apply(karpenter, _changed(WEB, nodeSelector={"disk": "nvme"}))["verdict"] == "not-determined"


def test_pods_of_a_lower_priority_make_room() -> None:
    low = _work("batch", "3", 3)
    there = [*NODES, _class("high", 1000), *_base(_web(priorityClassName="high"), "n1", "n2", "n3"), low]
    there = [{**o, "spec": {**o["spec"], "priority": 1000}} if o["kind"] == "Pod" else o for o in there]
    there += _pods(low, "n1", "n2", "n3")
    new = _box(_web(priorityClassName="high"), image="x:2")
    assert _apply(there, new)["verdict"] == "allow"
    same = [{**o, "spec": {**o["spec"], "priority": 1000}} if o["kind"] == "Pod" else o for o in there]
    assert "no node takes a new pod" in _apply(same, new)["strands"][0]


def test_a_new_workload_no_node_could_take() -> None:
    r = _apply(SHOP, _work("big", "9", 2))
    assert r["verdict"] == "deny" and "Deployment shop/big asks for 2 pods and runs 0" in r["strands"][0]
    full = _apply(SHOP, _work("waits", "4", 1))
    assert full["verdict"] == "allow" and any("stay Pending" in n for n in full["notes"]), "it only waits for room"
    closed = [_node(n, unschedulable=True) for n in ("n1", "n2", "n3")]
    assert _apply([*closed, *_base(WEB, "n1", "n2", "n3")], _work("new", "1", 1))["verdict"] == "allow"


def test_a_statefulset_loses_the_pod_it_replaces_first() -> None:
    db = _work("db", "1", 1)
    db["kind"] = "StatefulSet"
    owner = [{"kind": "StatefulSet", "name": "db", "controller": True}]
    pod = _pods(_work("db", "1", 1), "n1")[1]
    pod["metadata"] |= {"name": "db-0", "ownerReferences": owner}
    there = [
        *NODES,
        SPACE,
        *SYSTEM,
        ROOT,
        DEFAULT,
        db,
        pod,
        _o("Service", "db", "shop", spec={"selector": {"app": "db"}}),
    ]
    big = copy.deepcopy(db)
    big["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "6"
    r = _apply(there, big)
    assert r["stops"] == ["shop/db-0"] and any("loses its last ready endpoint" in b for b in r["breaks"])


def test_a_daemonset_has_its_own_node_and_no_other() -> None:
    agent = _work("agent", "1", 3)
    agent["kind"] = "DaemonSet"
    del agent["spec"]["replicas"]
    agent["status"] = {"desiredNumberScheduled": 2, "currentNumberScheduled": 2}
    pods = []
    for i, n in enumerate(("n1", "n2")):
        p = _pods(_work("agent", "1", 1), n)[1]
        p["metadata"] |= {
            "name": f"agent-{i}",
            "ownerReferences": [{"kind": "DaemonSet", "name": "agent", "controller": True}],
        }
        pods.append(p)
    busy = _pods(_work("busy", "3", 1), "n1")
    there = [_node("n1"), _node("n2"), SPACE, *SYSTEM, ROOT, DEFAULT, agent, *pods, *busy]
    assert _apply(there, _box(agent, image="x:2"))["verdict"] == "allow"
    more = copy.deepcopy(agent)
    more["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "2"
    r = _apply(there, more)
    assert r["verdict"] == "deny" and "does not fit on 1 of 2 nodes: node n1 has too little cpu" in r["strands"][0]


def test_without_nodes_only_what_leans_on_them_is_not_determined() -> None:
    there = _base(WEB, "n1", "n2", "n3")
    assert _apply(there, _box(WEB, image="x:2"))["verdict"] == "allow", "it asks for what its pods ask for"
    r = _apply(there, _web("6"))
    assert r["verdict"] == "not-determined" and "more cpu than its pods ask for now" in r["notDetermined"][0]
    r = _apply(there, _changed(WEB, nodeSelector={"disk": "nvme"}))
    assert r["verdict"] == "not-determined" and "where it may run change" in r["notDetermined"][0]
    assert _apply(there, _work("small", "1", 1))["verdict"] == "allow", "a pod of that size runs"
    assert "more cpu than any pod that was read" in _apply(there, _work("big", "2", 1))["notDetermined"][0]
    assert _apply(there, _work("pinned", "1", 1, nodeSelector={"a": "b"}))["verdict"] == "not-determined"


def test_a_restart_and_a_new_image_are_asked_the_same() -> None:
    there = [_node("n1", "1"), *_base(_web(replicas=1), "n1")]
    for command in ("kubectl rollout restart deploy/web", "kubectl set image deploy/web c=x:2"):
        r = _plan(command, there)
        assert r["verdict"] == "deny" and "no node takes a new pod" in r["strands"][0], command


# -- what the template names (G712) ---------------------------------------------------------------------------------


def _ref(kind: str, name: str = "c", **more: Any) -> Obj:
    return {"envFrom": [{f"{kind}Ref": {"name": name, **more}}]}


def _key(kind: str, key: str, name: str = "c", **more: Any) -> Obj:
    return {"env": [{"name": "A", "valueFrom": {f"{kind}KeyRef": {"name": name, "key": key, **more}}}]}


CONFIG = _o("ConfigMap", "c", "shop", data={"a": "1"}, binaryData={"b": "eA=="})
SECRET = _o("Secret", "s", "shop", data={"token": "aHVudGVyMg=="})


@pytest.mark.parametrize("live", [False, True])
@pytest.mark.parametrize(
    ("web", "says"),
    [
        (_box(WEB, **_ref("configMap")), "container c takes its environment from ConfigMap shop/c, which is not there"),
        (_box(WEB, **_key("configMap", "x", "kube-root-ca.crt")), "key x of ConfigMap shop/kube-root-ca.crt"),
        (_changed(WEB, volumes=[{"name": "v", "configMap": {"name": "c"}}]), "volume v is ConfigMap shop/c"),
        (_changed(WEB, volumes=[{"name": "v", "projected": {"sources": [{"configMap": {"name": "c"}}]}}]), "volume v"),
        (_changed(WEB, volumes=[{"name": "v", "persistentVolumeClaim": {"claimName": "d"}}]),
         "PersistentVolumeClaim shop/d, which is not there"),
        (_changed(WEB, initContainers=[{"name": "i", "image": "x", **_ref("configMap")}]), "container i"),
    ],
)  # fmt: skip
def test_what_is_not_there_leaves_the_new_pods_waiting(web: Obj, says: str, live: bool) -> None:
    r = _apply(SHOP, web, live=live)
    assert r["verdict"] == "deny" and says in r["fails"][0] and "stops with 3 old and 0 new pods" in r["fails"][0]
    assert r["refuses"] == r["strands"] == []


@pytest.mark.parametrize("live", [False, True])
def test_an_account_or_class_that_is_not_there_is_refused(live: bool) -> None:
    r = _apply(SHOP, _changed(WEB, serviceAccountName="nope"), live=live)
    assert r["verdict"] == "deny" and "ServiceAccount shop/nope, which is not there" in r["refuses"][0]
    r = _apply(SHOP, _changed(WEB, priorityClassName="nope"), live=live)
    assert r["verdict"] == "deny" and "there is no PriorityClass nope" in r["refuses"][0]


def test_what_is_there_or_optional_or_made_by_the_same_files_is_fine() -> None:
    there = [*SHOP, CONFIG, _o("PersistentVolumeClaim", "d", "shop", spec={})]
    for web in (
        _box(WEB, **_ref("configMap")), _box(WEB, **_key("configMap", "a")), _box(WEB, **_key("configMap", "b")),
        _changed(WEB, volumes=[{"name": "v", "configMap": {"name": "c", "items": [{"key": "a", "path": "p"}]}}]),
        _changed(WEB, volumes=[{"name": "v", "persistentVolumeClaim": {"claimName": "d"}}]),
        _changed(WEB, serviceAccountName="default"),
        _changed(WEB, volumes=[{"name": "v", "configMap": {"name": "kube-root-ca.crt"}}]),
    ):  # fmt: skip
        assert _apply(there, web)["verdict"] == "allow"
    for web in (_box(WEB, **_ref("configMap", "no", optional=True)),
                _box(WEB, **_key("configMap", "no", optional=True)),
                _changed(WEB, volumes=[{"name": "v", "secret": {"secretName": "no", "optional": True}}])):  # fmt: skip
        assert _apply(there, web)["verdict"] == "allow"
    assert _apply(SHOP, _box(WEB, **_ref("configMap")), CONFIG)["verdict"] == "allow"
    assert _apply(SHOP, _changed(WEB, serviceAccountName="n"), _o("ServiceAccount", "n", "shop"))["verdict"] == "allow"
    r = _apply(SHOP, _box(WEB, **_key("configMap", "zz")), CONFIG)
    assert r["verdict"] == "deny" and "key zz of ConfigMap shop/c, which has no such key" in r["fails"][0]


def test_an_export_that_left_a_kind_out_does_not_say_that_there_is_none() -> None:
    web = _box(WEB, **_ref("configMap"))
    without = [o for o in SHOP if o["kind"] != "ConfigMap"]
    for r in (
        _apply(without, web),
        _apply(SHOP, web, complete=False),
        _apply(SHOP, web, live=True, refuse={"configmaps"}),
    ):
        assert r["verdict"] == "not-determined" and r["fails"] == []
        assert any("ConfigMap c, and whether that is there is not known" in x for x in r["notDetermined"])
    bare = [o for o in SHOP if o["kind"] not in {"ServiceAccount", "PriorityClass"}]
    assert _apply(bare, _changed(WEB, serviceAccountName="x"))["verdict"] == "not-determined"
    assert _apply(bare, _changed(WEB, priorityClassName="x"))["verdict"] == "not-determined"


@pytest.mark.parametrize("live", [False, True])
def test_what_a_ready_pod_uses_already_is_not_asked_about_again(live: bool) -> None:
    """An export without ConfigMaps and Secrets still answers for a new image."""
    web = _changed(_box(WEB, **_ref("configMap")), volumes=[{"name": "v", "secret": {"secretName": "tls"}}])
    there = [o for o in [*NODES, *_base(web, "n1", "n2", "n3")] if o["kind"] != "ConfigMap"]
    r = _apply(there, _box(web, image="x:2"), live=live, refuse={"configmaps"})
    assert r["verdict"] == "allow" and r["notDetermined"] == []
    for p in there:
        if p["kind"] == "Pod":
            p["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]}
    r = _apply(there, _box(web, image="x:2"), live=live, refuse={"configmaps"})
    assert any("ConfigMap c, Secret tls" in x for x in r["notDetermined"]), "one that never started shows nothing"
    for p in there:
        if p["kind"] == "Pod":
            p["status"]["containerStatuses"] = [{"name": "c", "restartCount": 4, "state": {"waiting": {}}}]
    assert _apply(there, _box(web, image="x:2"), live=live, refuse={"configmaps"})["verdict"] == "allow"


def test_secrets_are_never_read_from_a_cluster_and_no_value_is_kept_of_a_file() -> None:
    web = _box(WEB, **_key("secret", "token", "s"))
    world = Cluster([*SHOP, SECRET])
    text = json.dumps(web)
    r = impact.plan("kubectl apply -f x", lambda c: (impact.LiveWorld(world), c, "shop"), lambda p: [text])
    assert r["verdict"] == "not-determined" and "secrets" not in {x for x, _ in world.asked}
    assert any("Secrets are never read from a cluster" in x for x in r["notDetermined"])
    held = impact.FileWorld(json.dumps({"kind": "List", "apiVersion": "v1", "items": [*SHOP, SECRET]}), complete=True)
    assert held.secrets == {"shop": {"s": frozenset({"token"})}} and "aHVudGVyMg" not in repr(vars(held))
    assert _apply([*SHOP, SECRET], web)["verdict"] == "allow"
    gone = _apply([*SHOP, SECRET], _box(WEB, **_key("secret", "other", "s")))
    assert gone["verdict"] == "deny" and "key other of Secret shop/s" in gone["fails"][0]
    assert _apply(SHOP, web)["verdict"] == "not-determined", "files with no Secret left them out"


def test_what_a_controller_makes_from_the_same_files_is_not_called_missing() -> None:
    web = _changed(WEB, volumes=[{"name": "v", "secret": {"secretName": "tls"}}])
    cert = {"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "metadata": {"name": "x", "namespace": "shop"},
            "spec": {"secretName": "tls"}}  # fmt: skip
    assert _apply([*SHOP, SECRET], web)["verdict"] == "deny"
    assert _apply([*SHOP, SECRET], web, cert)["verdict"] == "not-determined"


def test_a_new_namespace_holds_what_the_files_make_and_nothing_else() -> None:
    def new(**more: Any) -> Obj:
        web = _box(_work("app", "1", 1, ns="fresh"), **more)
        return _plan("kubectl apply -f x.yaml", SHOP, _o("Namespace", "fresh"), web)

    assert new()["verdict"] != "deny"
    assert "ConfigMap fresh/c, which is not there" in new(**_ref("configMap"))["fails"][0]


def test_a_cronjob_and_a_paused_deployment_are_asked_about_their_next_pod() -> None:
    bad = {"containers": [{"name": "c", "image": "x", **_ref("configMap")}]}
    job = _o("CronJob", "night", "shop", "batch/v1",
             spec={"schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": {"spec": bad}}}})  # fmt: skip
    r = _apply(SHOP, job)
    assert r["verdict"] == "deny" and "CronJob shop/night: its next run does not start" in r["later"][0]
    still = _box(WEB, **_ref("configMap"))
    still["spec"]["paused"] = True
    paused = [{**o, "spec": {**o["spec"], "paused": True}} if o["kind"] == "Deployment" else o for o in SHOP]
    assert "no pod of its template starts" in _apply(paused, still)["later"][0]


def test_a_rollout_that_waits_is_not_promised() -> None:
    """`prove` counts pods, and those that wait are made as well."""
    there = copy.deepcopy([*SHOP, _o("Namespace", "kube-system")])
    for i, o in enumerate(there):
        o["metadata"]["uid"] = f"u{i}"
    world = impact.LiveWorld(Cluster(there))
    result, model = impact.study(
        "kubectl -n shop apply -f x", lambda c: (world, c, "shop"), lambda p: [json.dumps(_web("6"))]
    )
    with pytest.raises(proof.ProofError, match="would be made and wait"):
        proof.promise(result, model)


# -- a key that goes, a claim, a budget, a token (G713) -------------------------------------------------------------


def _config(**data: str) -> Obj:
    return _o("ConfigMap", "c", "shop", data=data)


def _applied(config: Obj) -> Obj:
    return {**config, "metadata": {**config["metadata"], "annotations": {change.LAST: json.dumps(config)}}}


@pytest.mark.parametrize("live", [False, True])
def test_a_key_that_goes_while_a_template_needs_it(live: bool) -> None:
    web = _box(WEB, **_key("configMap", "a"))
    there = [*NODES, *_base(web, "n1", "n2", "n3"), _applied(_config(a="1", b="2"))]
    r = _apply(there, _config(b="2"), live=live)
    assert r["verdict"] == "deny" and r["stops"] == []
    assert "Deployment shop/web: a pod that is lost does not start again" in r["later"][0]
    assert "key a of ConfigMap shop/c, and this takes the key out" in r["later"][0]
    assert _apply(there, _config(a="other"), live=live)["verdict"] == "allow", "it takes out the one nobody names"
    by_hand = [*there[:-1], _config(a="1", b="2")]
    assert _apply(by_hand, _config(b="2"), live=live)["verdict"] == "allow", "an apply leaves what it never set"


def test_a_key_of_a_cronjob_an_optional_one_and_one_the_same_files_stop_using() -> None:
    spec = {"containers": [{"name": "c", "image": "x", **_key("configMap", "a")}]}
    job = _o("CronJob", "night", "shop", "batch/v1",
             spec={"schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": {"spec": spec}}}})  # fmt: skip
    had = _applied(_config(a="1"))
    assert "CronJob shop/night: its next run does not start" in _apply([*SHOP, had, job], _config(b="2"))["later"][0]
    soft = _box(WEB, **_key("configMap", "a", optional=True))
    assert _apply([*NODES, *_base(soft, "n1"), had], _config(b="2"))["verdict"] == "allow"
    web = _box(WEB, **_key("configMap", "a"))
    there = [*NODES, *_base(web, "n1", "n2", "n3"), had]
    assert _apply(there, _config(b="2"), _box(web, **_key("configMap", "b")))["verdict"] == "allow"
    assert "which has no such key" in _apply(there, _config(b="2"), _box(web, image="x:2"))["fails"][0]


def test_a_key_is_not_known_to_go_where_the_configmap_was_not_read() -> None:
    web = _box(WEB, **_key("configMap", "a"))
    there = [o for o in [*NODES, *_base(web, "n1")] if o["kind"] != "ConfigMap"]
    r = _apply(there, _config(b="2"))
    assert r["verdict"] == "not-determined" and "whether the key goes is not known" in r["notDetermined"][0]
    assert _apply(there, _config(a="2"))["verdict"] == "allow"


def _claim(name: str | None, **spec: Any) -> Obj:
    named = {} if name is None else {"storageClassName": name}
    return _o(
        "PersistentVolumeClaim", "d", "shop", spec={**named, "resources": {"requests": {"storage": "1Gi"}}, **spec}
    )


def _storage(name: str, default: bool = False) -> Obj:
    notes = {"annotations": {"storageclass.kubernetes.io/is-default-class": str(default).lower()}}
    return _o("StorageClass", name, api="storage.k8s.io/v1", provisioner="x", meta=notes)


@pytest.mark.parametrize("live", [False, True])
def test_a_claim_whose_class_is_not_there_waits(live: bool) -> None:
    there = [*SHOP, _storage("fast")]
    r = _apply(there, _claim("nope"), live=live)
    assert r["verdict"] == "deny" and "there is no StorageClass nope" in r["fails"][0]
    assert _apply(there, _claim("fast"), live=live)["verdict"] == "allow"
    assert _apply(there, _claim(""), live=live)["verdict"] == "allow", "it asks for a volume somebody made"
    assert "has no default one" in _apply(there, _claim(None), live=live)["fails"][0]
    assert _apply([*SHOP, _storage("fast", True)], _claim(None), live=live)["verdict"] == "allow"
    by_hand = _o("PersistentVolume", "v", spec={"storageClassName": "nope", "capacity": {"storage": "1Gi"}})
    assert _apply([*there, by_hand], _claim("nope"), live=live)["verdict"] == "allow"
    assert _apply(SHOP, _claim("nope"))["verdict"] == "not-determined", "no StorageClass was exported"


def test_the_claims_of_a_new_statefulset_are_asked_the_same() -> None:
    db = _work("db", "1", 1)
    db["kind"], db["spec"]["volumeClaimTemplates"] = "StatefulSet", [{**_claim("nope"), "metadata": {"name": "data"}}]
    r = _apply([*SHOP, _storage("fast")], db)
    assert r["verdict"] == "deny" and "claim data of StatefulSet shop/db waits for a volume" in r["fails"][0]


def _budget(labels: Obj | None = None, **spec: Any) -> Obj:
    return _o("PodDisruptionBudget", "web", "shop", "policy/v1",
              spec={"selector": {"matchLabels": labels or {"app": "web"}}, **spec})  # fmt: skip


@pytest.mark.parametrize("live", [False, True])
@pytest.mark.parametrize(
    ("spec", "trap"),
    [({"minAvailable": 3}, True), ({"minAvailable": "100%"}, True), ({"maxUnavailable": 0}, True),
     ({"minAvailable": "67%"}, True), ({"minAvailable": 2}, False), ({"maxUnavailable": 1}, False),
     ({"maxUnavailable": "1%"}, False), ({"minAvailable": "50%"}, False)],
)  # fmt: skip
def test_a_budget_that_lets_no_pod_go(spec: Obj, trap: bool, live: bool) -> None:
    r = _apply(SHOP, _budget(**spec), live=live)
    assert (r["verdict"] == "deny") is trap and bool(r["traps"]) is trap and r["notDetermined"] == []
    if trap:
        assert "wants 3 ready and there are to be 3, so it lets no pod go" in r["traps"][0]


def test_a_budget_goes_by_the_replicas_the_files_leave() -> None:
    more = _web(replicas=4)
    assert _apply(SHOP, _budget(minAvailable=3), more)["verdict"] == "allow"
    assert _apply(SHOP, _budget(minAvailable=3, labels={"app": "other"}))["verdict"] == "allow"
    only_pods = [o for o in SHOP if o["kind"] not in {"Deployment", "ReplicaSet"}]
    r = _apply(only_pods, _budget(minAvailable=3), complete=False)
    assert "wants 3 ready and there are to be 3" in r["traps"][0]
    there = [*SHOP, _budget(minAvailable=3)]
    r = _apply(there, _budget(minAvailable="100%"))
    assert r["traps"] == [] and any("before this change as well" in n for n in r["notes"])


RIGHTS = [_o("ClusterRole", "r", api="rbac.authorization.k8s.io/v1", rules=[]),
          _o("ClusterRoleBinding", "b", api="rbac.authorization.k8s.io/v1",
             roleRef={"kind": "ClusterRole", "name": "r"},
             subjects=[{"kind": "ServiceAccount", "name": "robot", "namespace": "shop"}]),
          _o("RoleBinding", "other", "shop", api="rbac.authorization.k8s.io/v1", subjects=[],
             roleRef={"kind": "ClusterRole", "name": "r"})]  # fmt: skip


def _with_token(account: str) -> list[Obj]:
    there = copy.deepcopy([*NODES, *_base(_web(serviceAccountName=account), "n1", "n2", "n3"), *RIGHTS])
    there += [_o("ServiceAccount", n, "shop") for n in ("robot", "plain")]
    for p in there:
        if p["kind"] == "Pod":
            p["spec"]["volumes"] = [{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "t"}}]}}]
    return there


@pytest.mark.parametrize("live", [False, True])
def test_a_volume_that_no_container_mounts_stops_nothing(live: bool) -> None:
    """Every cluster of CI run 53093148987 started these pods, and plan had said deny. A claim is another matter: the
    scheduler asks for it, mounted or not."""
    for held in ({"configMap": {"name": "c"}}, {"projected": {"sources": [{"configMap": {"name": "c"}}]}}):
        web = _changed(WEB, volumes=[{"name": "v", **held}])
        assert _apply(SHOP, web, live=live)["verdict"] == "deny"
        del web["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
        assert _apply(SHOP, web, live=live)["verdict"] == "allow"
        web["spec"]["template"]["spec"]["initContainers"] = [
            {"name": "i", "image": "x", "volumeMounts": [{"name": "v", "mountPath": "/v"}]}
        ]
        assert _apply(SHOP, web, live=live)["verdict"] == "deny"
    web = _changed(WEB, volumes=[{"name": "v", "persistentVolumeClaim": {"claimName": "d"}}])
    del web["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
    assert _apply(SHOP, web, live=live)["verdict"] == "deny"


@pytest.mark.parametrize("live", [False, True])
def test_a_token_that_is_taken_from_an_account_with_rights(live: bool) -> None:
    off = {"automountServiceAccountToken": False}
    r = _apply(_with_token("robot"), _web(serviceAccountName="robot", **off), live=live)
    assert r["verdict"] == "not-determined" and "ClusterRoleBinding b gives rights" in r["notDetermined"][0]
    r = _apply(_with_token("plain"), _web(serviceAccountName="plain", **off), live=live)
    assert r["verdict"] == "allow" and any("which no binding gives a right" in n for n in r["notes"])
    r = _apply(_with_token("robot"), {**_o("ServiceAccount", "robot", "shop"), **off}, live=live)
    assert r["verdict"] == "not-determined" and "Deployment/web of shop" in r["notDetermined"][0]
    unread = [o for o in _with_token("robot") if "RoleBinding" not in o["kind"]]
    assert _apply(unread, _web(serviceAccountName="robot", **off))["verdict"] == "not-determined"


def test_a_file_that_says_where_each_object_belongs_needs_no_namespace() -> None:
    text = json.dumps(_box(WEB, image="x:2"))
    world = impact.FileWorld(json.dumps({"kind": "List", "apiVersion": "v1", "items": as_applied(SHOP)}), complete=True)
    r = impact.plan("kubectl apply -f x.yaml", lambda c: (world, c, None), lambda p: [text])
    assert r["verdict"] == "allow"
    bare = copy.deepcopy(WEB)
    del bare["metadata"]["namespace"]
    r = impact.plan("kubectl apply -f x.yaml", lambda c: (world, c, None), lambda p: [json.dumps(bare)])
    assert r["verdict"] == "not-determined" and "add -n NAMESPACE" in r["notDetermined"][0]


@pytest.mark.parametrize("case", kind.STARTS, ids=lambda c: c[0])
def test_the_cases_ci_runs_on_a_cluster(case: Any) -> None:
    """The prediction alone. That the cluster does as much is what CI adds."""
    name, more, old, _, where, verdict = case
    (config, web, service), files = kind.start(name, "shop", more)
    root = _o("ServiceAccount", "default", "shop")
    there = [_node("n1"), SPACE, *SYSTEM, ROOT, root, config, web, *_pods(web, "n1", "n1", "n1"), service]
    there[5] = _applied(config)
    r = _apply(there, *files, live=True)
    assert r["verdict"] == verdict and (not where or r[where]), r["notDetermined"]
    if where in {"strands", "refuses"} or (where == "fails" and name != "start-claim-class"):
        assert f"stops with {old} old and 0 new pods" in r[where][0]
