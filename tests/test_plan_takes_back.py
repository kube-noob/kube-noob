"""`kube-noob plan`: what an apply takes back of what somebody changed since the last one (G632)."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from kube_noob import change, impact
from kube_noob.debug.cluster import _redact_obj, keeping_applied
from tests import bounds

Obj = dict[str, Any]


def _file(**box: Any) -> Obj:
    c = {"name": "c", "image": "web:1", "resources": {"limits": {"memory": "512Mi"}},
         "env": [{"name": "MODE", "value": "a"}], "ports": [{"containerPort": 80}], **box}  # fmt: skip
    template = {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": [c]}}
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "shop", "annotations": {"note": "x"}},
            "spec": {"replicas": 3, "selector": {"matchLabels": {"app": "web"}}, "template": template}}  # fmt: skip


def _live(file: Obj, managers: list[Obj] | None = None) -> Obj:
    out = copy.deepcopy(file)
    out["metadata"]["annotations"][change.LAST] = json.dumps(file)
    out["metadata"]["managedFields"] = managers or []
    return out


def _box(o: Obj) -> Obj:
    found: Obj = o["spec"]["template"]["spec"]["containers"][0]
    return found


def _by(manager: str, time: str, *path: str) -> Obj:
    fields: Obj = {}
    for step in reversed(path):
        fields = {step: fields}
    return {"manager": manager, "operation": "Update", "time": time, "fieldsV1": fields}


MEMORY = ("f:spec", "f:template", "f:spec", "f:containers", 'k:{"name":"c"}', "f:resources", "f:limits", "f:memory")


def _plan(live: Obj, *files: Obj, others: tuple[Obj, ...] = ()) -> Obj:
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}}
    items = {"apiVersion": "v1", "kind": "List", "items": [space, live, *others]}
    world = impact.FileWorld(json.dumps(items), complete=True)
    return impact.plan("kubectl apply -f x", lambda _: (world, None, "shop"), lambda _: [json.dumps(f) for f in files])


def test_a_file_nobody_edited_takes_back_what_was_changed_by_hand() -> None:
    file = _file()
    live = _live(file, [_by("kubectl-edit", "2026-12-20T10:00:00Z", *MEMORY),
                        _by(change.APPLIES, "2026-12-01T10:00:00Z", *MEMORY)])  # fmt: skip
    _box(live)["resources"]["limits"]["memory"] = "2Gi"
    r = _plan(live, file)
    assert r["verdict"] == "deny"
    assert r["undoes"] == [
        "Deployment shop/web: spec.template.spec.containers[c].resources.limits.memory goes back from 2Gi to 512Mi "
        "(set by kubectl-edit, last seen 2026-12-20)"
    ]
    assert "takes back what somebody changed since the last apply" in impact.text(r)
    assert _plan(_live(file), file)["undoes"] == []


def test_a_field_the_file_changes_as_well_is_said_and_no_reason_to_stop() -> None:
    live = _live(_file())
    _box(live)["resources"]["limits"]["memory"] = "2Gi"
    r = _plan(live, _file(resources={"limits": {"memory": "1Gi"}}))
    assert r["undoes"] == [] and "is not what the last apply set, and the file changes it as well" in str(r["notes"])


def test_what_was_taken_out_comes_back_and_what_was_added_stays() -> None:
    file = _file(livenessProbe={"httpGet": {"port": 80}})
    live = _live(file)
    del _box(live)["livenessProbe"]
    _box(live)["readinessProbe"] = {"httpGet": {"port": 80}}
    live["spec"]["template"]["spec"]["containers"].append({"name": "mesh", "image": "m"})
    r = _plan(live, file)
    says = "livenessProbe was taken out after the last apply, and comes back"
    assert r["undoes"] == [f"Deployment shop/web: spec.template.spec.containers[c].{says}"]


@pytest.mark.parametrize(
    "edit",
    [
        lambda o: _box(o)["ports"][0].update(protocol="TCP"),
        lambda o: _box(o)["resources"]["limits"].update(memory="536870912"),
        lambda o: _box(o).update(terminationMessagePath="/dev/termination-log"),
        lambda o: o["metadata"]["annotations"].update(other="y"),
        lambda o: o["spec"].update(revisionHistoryLimit=10),
    ],
)
def test_what_the_server_writes_or_somebody_adds_is_not_taken_back(edit: Any) -> None:
    file = _file()
    live = _live(file)
    edit(live)
    assert _plan(live, file)["undoes"] == []


def test_no_value_that_could_be_a_secret_is_shown() -> None:
    file = _file()
    live = _live(file)
    _box(live)["env"][0]["value"] = "hunter2"
    live["metadata"]["annotations"]["note"] = "hunter3"
    live["spec"]["template"]["spec"]["containers"][0]["args"] = ["hunter4"]
    r = _plan(live, _file(args=["b"]))
    assert "spec.template.spec.containers[c].env[MODE].value goes back" in str(r["undoes"])
    assert "metadata.annotations.note goes back" in str(r["undoes"])
    assert "hunter" not in json.dumps(r)


def test_the_number_of_pods_is_left_to_the_autoscaler_there_is() -> None:
    file = _file()
    live = _live(file)
    live["spec"]["replicas"] = 5
    assert "spec.replicas goes back from 5 to 3" in str(_plan(live, file)["undoes"])
    scaler = {"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler",
              "metadata": {"name": "web", "namespace": "shop"},
              "spec": {"minReplicas": 2, "maxReplicas": 9,
                       "scaleTargetRef": {"kind": "Deployment", "name": "web"}}}  # fmt: skip
    assert _plan(live, file, others=(scaler,))["undoes"] == []


def test_what_the_file_no_longer_names_is_listed() -> None:
    file = _file(livenessProbe={"httpGet": {"port": 80}})
    r = _plan(_live(file), _file())
    assert "no longer names spec.template.spec.containers[c].livenessProbe, which apply takes out" in str(r["notes"])
    assert r["undoes"] == []


def test_an_object_that_names_no_last_apply() -> None:
    live = _live(_file())
    del live["metadata"]["annotations"][change.LAST]
    r = _plan(live, _file(image="web:2"))
    assert r["verdict"] == "not-determined" and "containers[c].image" in str(r["notDetermined"])
    assert _plan(live, _file())["verdict"] == "allow", "nothing is overwritten"
    # The managers say who made it, and who set what since.
    image = (*MEMORY[:5], "f:image")
    live["metadata"]["managedFields"] = [_by("helm", "2026-12-01T10:00:00Z", "f:spec", "f:selector"),
                                         _by("helm", "2026-12-01T10:00:00Z", *image)]  # fmt: skip
    assert _plan(live, _file(image="web:2"))["verdict"] == "allow"
    assert _plan(live, _file(terminationMessagePolicy="FallbackToLogsOnError"))["verdict"] == "allow"
    live["metadata"]["managedFields"][1] = _by("kubectl-set", "2026-12-20T10:00:00Z", *image)
    assert _plan(live, _file(image="web:2"))["undoes"] == [
        "Deployment shop/web: spec.template.spec.containers[c].image is overwritten, web:1 by web:2 (set by "
        "kubectl-set, last seen 2026-12-20, after helm made it)"
    ]


def test_who_set_a_field_is_read_from_the_cluster_without_its_values() -> None:
    entry = _by("kubectl-edit", "2026-12-20T10:00:00Z", *MEMORY)
    entry["fieldsV1"]["f:metadata"] = {"f:finalizers": {".": {}, 'v:"secret-item"': {}}}
    raw = {"kind": "Deployment", "metadata": {"name": "web", "managedFields": [entry, "odd", {"manager": 7}]}}
    assert "managedFields" not in _redact_obj(raw)["metadata"]
    with keeping_applied():
        assert "managedFields" not in _redact_obj(raw)["metadata"]
    with keeping_applied(managers=True):
        kept = _redact_obj(raw)
    assert "secret-item" not in json.dumps(kept)
    path = ("spec", "template", "spec", "containers", "c", "resources", "limits", "memory")
    assert change.Setters(kept).of(path) == "kubectl-edit, last seen 2026-12-20"
    assert change.Setters(kept).of((*path[:-1], "cpu")) == ""
    for odd in ([{"fieldsV1": [1]}, 3, {"manager": "x"}, {"manager": ["y"], "fieldsV1": {}}], True, {"a": 1}):
        assert change.Setters({"metadata": {"managedFields": odd}}).of(path) == ""


def test_kubectl_is_asked_for_the_managers_only_then(monkeypatch: pytest.MonkeyPatch) -> None:
    from kube_noob.debug import backends

    seen: list[list[str]] = []
    monkeypatch.setattr(backends.shutil, "which", lambda name: f"/bin/{name}")
    backend = backends.KubectlBackend("kubectl", None, 5)
    monkeypatch.setattr(backend, "_run", lambda args: seen.append(args) or "{}")
    backend.get("deployments", namespace="shop")
    with keeping_applied(managers=True):
        backend.get("deployments", namespace="shop")
        backend.get("pods", namespace="shop")
    assert ["--show-managed-fields" in a for a in seen] == [False, True, False]


def _other(kind: str, version: str, spec: Obj, now: Obj, wants: Obj | None = None) -> Obj:
    """The answer for an object of another kind that was applied as ``spec``, is ``now`` and is applied again."""
    made = {"apiVersion": version, "kind": kind, "metadata": {"name": "x", "namespace": "shop"}}
    live = _live({**made, "metadata": {**made["metadata"], "annotations": {"note": "x"}}, "spec": spec})
    live["spec"] = now
    if kind == "HorizontalPodAutoscaler":
        live["apiVersion"] = "autoscaling/v2"
    live["metadata"]["annotations"].pop("note")
    last = json.loads(live["metadata"]["annotations"][change.LAST])
    last["metadata"].pop("annotations")
    live["metadata"]["annotations"][change.LAST] = json.dumps(last)
    return _plan(live, {**made, "spec": wants or spec})


def _pod(**spec: Any) -> Obj:
    return {"replicas": 1, "selector": {"matchLabels": {"a": "b"}},
            "template": {"metadata": {"labels": {"a": "b"}},
                         "spec": {"containers": [{"name": "c", "image": "i"}], **spec}}}  # fmt: skip


def _volume(**source: Any) -> Obj:
    return _pod(volumes=[{"name": "v", **source}])


def _memory(**more: Any) -> list[Obj]:
    return [{"path": "m", "resourceFieldRef": {"resource": "limits.memory", "containerName": "c", **more}}]


def _projected(divisor: str, **more: Any) -> Obj:
    return _volume(projected={"sources": [{"downwardAPI": {"items": _memory(divisor=divisor)}}], **more})


def _policy(**more: Any) -> Obj:
    rules = [{"action": "Ignore", "onPodConditions": [{"type": "DisruptionTarget", **more}]}]
    return {"schedule": "0 1 * * *", "jobTemplate": {"spec": {
        "podFailurePolicy": {"rules": rules},
        "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "c", "image": "i"}]}}}}}  # fmt: skip


def _scaler(*targets: Any, high: int = 9) -> Obj:
    metrics = [{"type": "Pods", "pods": {"metric": {"name": f"m{i}"}, "target": {"type": "AverageValue",
                                                                              "averageValue": t}}}
               for i, t in enumerate(targets)]  # fmt: skip
    return {"scaleTargetRef": {"kind": "Deployment", "name": "none"}, "maxReplicas": high, "metrics": metrics}


@pytest.mark.parametrize(
    ("kind", "version", "file", "server"),
    [
        ("Deployment", "apps/v1", _volume(emptyDir={"sizeLimit": "1024Mi"}), _volume(emptyDir={"sizeLimit": "1Gi"})),
        ("Deployment", "apps/v1", _volume(downwardAPI={"items": _memory()}),
         _volume(downwardAPI={"items": _memory(divisor="0"), "defaultMode": 420})),
        ("Deployment", "apps/v1", _projected("1024Ki"), _projected("1Mi", defaultMode=420)),
        ("Deployment", "apps/v1", _pod(overhead={"cpu": "1000m"}), _pod(overhead={"cpu": "1"})),
        ("CronJob", "batch/v1", _policy(), _policy(status="True")),
        ("HorizontalPodAutoscaler", "autoscaling/v2", _scaler(1000), _scaler("1k")),
        ("Service", "v1", {"ports": [{"port": 80}], "publishNotReadyAddresses": False}, {"ports": [{"port": 80}]}),
    ],
)  # fmt: skip
def test_the_server_writes_the_same_in_another_way(kind: str, version: str, file: Obj, server: Obj) -> None:
    r = _other(kind, version, file, server)
    assert (r["undoes"], r["blocks"]) == ([], []) and "is not what" not in str(r["notes"])


def test_an_autoscaler_of_v1_is_compared_as_the_v2_it_is_read_as() -> None:
    ref = {"scaleTargetRef": {"kind": "Deployment", "name": "none"}, "maxReplicas": 10}
    target = {"type": "Utilization", "averageUtilization": 70}
    metrics = [{"type": "Resource", "resource": {"name": "cpu", "target": target}}]
    file = {**ref, "targetCPUUtilizationPercentage": 70}
    assert _other("HorizontalPodAutoscaler", "autoscaling/v1", file, {**ref, "metrics": metrics})["undoes"] == []
    raised = {**ref, "maxReplicas": 20, "metrics": metrics}
    r = _other("HorizontalPodAutoscaler", "autoscaling/v1", file, raised)
    assert r["undoes"] == ["HorizontalPodAutoscaler shop/x: spec.maxReplicas goes back from 20 to 10"]


@pytest.mark.parametrize(
    ("file", "path"),
    [
        (_pod(automountServiceAccountToken=False), "spec.automountServiceAccountToken"),
        (_volume(emptyDir={}), "spec.volumes[v].emptyDir"),
        (_pod(securityContext={"runAsUser": 0, "runAsNonRoot": True}), "spec.securityContext.runAsUser"),
    ],
)
def test_off_empty_and_nought_can_be_taken_out_too(file: Obj, path: str) -> None:
    now = copy.deepcopy(file)
    *steps, last = path.split(".")[1:]
    at = now["template"]["spec"]
    for step in steps:
        at = at["volumes"][0] if step == "volumes[v]" else at[step]
    del at[last]
    r = _other("Deployment", "apps/v1", file, now)
    assert r["undoes"] == [
        f"Deployment shop/x: spec.template.{path} was taken out after the last apply, and comes back"
    ]


def test_a_label_with_no_value_is_one() -> None:
    file = _file()
    file["metadata"]["labels"] = {"canary": "", "app": "web"}
    live = _live(file)
    del live["metadata"]["labels"]["canary"]
    assert "metadata.labels.canary was taken out" in str(_plan(live, file)["undoes"])


def test_each_item_of_a_list_without_a_key_is_judged_apart() -> None:
    r = _other("HorizontalPodAutoscaler", "autoscaling/v2", _scaler(80, 70), _scaler(40, 70), _scaler(80, 60))
    assert r["undoes"] == [
        "HorizontalPodAutoscaler shop/x: spec.metrics[0].pods.target.averageValue goes back from 40 to 80"
    ]
    taint = lambda *names: _pod(tolerations=[{"key": n, "operator": "Exists"} for n in names])  # noqa: E731
    r = _other("Deployment", "apps/v1", taint("a"), taint("a", "b"))
    assert r["undoes"] == ["Deployment shop/x: spec.template.spec.tolerations goes back"], "what was added goes as well"
    r = _other("Deployment", "apps/v1", taint("a"), taint("b"), taint("c"))
    assert r["undoes"] == [] and "the file changes it as well" in str(r["notes"])


def test_a_field_the_api_does_not_have_was_not_taken_out_by_anybody() -> None:
    r = _other("Deployment", "apps/v1", _pod(nodeSelectors={"a": "b"}), _pod())
    assert r["undoes"] == [] and "the API has no field spec.template.spec.nodeSelectors" in str(r["notes"])


def test_what_changed_while_it_was_applied_is_nobodys_change() -> None:
    file = _file()
    live = _live(file, [_by(change.APPLIES, "2026-12-01T10:00:00Z", *MEMORY[:5], "f:image")])
    _box(live)["image"] = "mirror/web:1"
    r = _plan(live, file)
    assert r["undoes"] == [] and "such as a webhook" in str(r["notes"])


def test_a_field_the_file_adds_and_the_cluster_has_already() -> None:
    live = _live(_file())
    _box(live)["resources"]["limits"]["cpu"] = "2"
    r = _plan(live, _file(resources={"limits": {"memory": "512Mi", "cpu": "500m"}}))
    assert "resources.limits.cpu is not what the last apply set" in str(r["notes"])


def test_a_disruption_budget_goes_back_too() -> None:
    r = _other("PodDisruptionBudget", "policy/v1", {"minAvailable": 2}, {"minAvailable": 0})
    assert r["undoes"] == ["PodDisruptionBudget shop/x: spec.minAvailable goes back from 0 to 2"]


def test_a_word_under_a_known_name_is_shown_only_where_the_api_has_it() -> None:
    source = lambda word: _volume(csi={"driver": "d", "volumeAttributes": {"type": word, "image": word}})  # noqa: E731
    r = _other("Deployment", "apps/v1", source("sig=old"), source("sig=new"))
    assert len(r["undoes"]) == 2 and "sig=" not in json.dumps(r)


@pytest.mark.parametrize(
    "last", ['{"metadata": 7, "spec": {}}', '{"apiVersion": ["apps/v1"], "spec": {}}', "7", "{", "{}"]
)
def test_an_odd_annotation_is_not_known(last: str) -> None:
    live = _live(_file())
    live["metadata"]["annotations"][change.LAST] = last
    assert _plan(live, _file(image="web:2"))["verdict"] == "not-determined"


def test_many_fields_and_managers_do_not_take_long() -> None:
    names = [f"V{i}" for i in range(1000)]
    file = _file(env=[{"name": n, "value": "a"} for n in names])
    fields = {f'k:{{"name":"{n}"}}': {"f:value": {}} for n in names}
    entry = {"f:spec": {"f:template": {"f:spec": {"f:containers": {'k:{"name":"c"}': {"f:env": fields}}}}}}
    live = _live(file, [{"manager": f"m{i}", "time": "2026-12-20T10:00:00Z", "fieldsV1": entry} for i in range(5)])
    for item in _box(live)["env"]:
        item["value"] = "b"
    with bounds.bounded(bounds.LINEAR, honest_seconds=1.0, guards="1,000 variables under five managers"):
        assert len(_plan(live, file)["undoes"]) == 1000


@pytest.mark.parametrize(("says", "now", "row"), [("Always", "Never", True), ("IfNotPresent", "Always", True),
                                                  ("IfNotPresent", None, False)])  # fmt: skip
def test_the_pull_policy_goes_by_the_image(says: str, now: str | None, row: bool) -> None:
    file = _file(imagePullPolicy=says)
    live = _live(file)
    _box(live)["imagePullPolicy"] = now
    assert bool(_plan(live, file)["undoes"]) is row


def test_null_in_a_file_is_what_the_server_puts_there() -> None:
    rolling = {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}}
    file = {**_pod(securityContext=None), "strategy": None}
    assert _other("Deployment", "apps/v1", file, {**_pod(securityContext={}), "strategy": rolling})["undoes"] == []
    r = _other("Deployment", "apps/v1", file, {**_pod(), "strategy": {"type": "Recreate"}})
    assert r["undoes"] == ["Deployment shop/x: spec.strategy goes back"]
    for kind, update in (("StatefulSet", {"partition": 0}), ("DaemonSet", {"maxSurge": 0, "maxUnavailable": 1})):
        now = {**_pod(), "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": update}}
        assert _other(kind, "apps/v1", {**_pod(), "updateStrategy": None}, now)["undoes"] == []


def test_an_autoscaler_of_v1_leaves_alone_what_v1_has_no_field_for() -> None:
    ref = {"scaleTargetRef": {"kind": "Deployment", "name": "none"}, "maxReplicas": 10}
    cpu, memory = ({"type": "Resource", "resource": {"name": n, "target": {"type": "Utilization",
                                                                         "averageUtilization": 50}}}
                   for n in ("cpu", "memory"))  # fmt: skip
    plan = lambda file, metrics: _other("HorizontalPodAutoscaler", "autoscaling/v1", file,  # noqa: E731
                                        {**ref, "metrics": metrics})  # fmt: skip
    assert plan(ref, [cpu])["undoes"] == []
    assert plan({**ref, "targetCPUUtilizationPercentage": 50}, [cpu, memory])["undoes"] == []
    assert "was taken out" in plan({**ref, "targetCPUUtilizationPercentage": 50}, [memory])["undoes"][0]


def test_ports_of_a_policy_have_no_key() -> None:
    dns = [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]
    rule = lambda *ports: {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"ports": list(ports)}]}  # noqa: E731
    r = _other("NetworkPolicy", "networking.k8s.io/v1", rule(*dns), rule(*dns, {"protocol": "TCP", "port": 443}))
    assert r["undoes"] == ["NetworkPolicy shop/x: spec.egress[0].ports goes back"]
    live = _live({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "spec": rule(*dns),
                  "metadata": {"name": "x", "namespace": "shop", "annotations": {"note": "x"}}})  # fmt: skip
    file = {**live, "metadata": {"name": "x", "namespace": "shop"}, "spec": rule({"protocol": "TCP"})}
    del live["metadata"]["annotations"][change.LAST]
    assert "spec.egress[0].ports" in str(_plan(live, file)["notDetermined"])


def test_who_made_an_object_is_known_only_when_nothing_else_is_possible() -> None:
    quota = {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q", "namespace": "shop"},
             "spec": {"hard": {"pods": "10"}}}  # fmt: skip
    live = copy.deepcopy(quota)
    live["spec"]["hard"]["pods"] = "50"
    made = _by("kubectl-create", "2026-12-01T10:00:00Z", "f:spec", "f:hard", "f:cpu")
    edited = _by("kubectl-edit", "2026-12-20T10:00:00Z", "f:spec", "f:hard", "f:pods")
    live["metadata"]["managedFields"] = [made, edited]
    assert "spec.hard.pods" in str(_plan(live, quota)["notDetermined"]), "either of the two may have made it"
    live["metadata"]["creationTimestamp"] = made["time"]
    assert "50 by 10 (set by kubectl-edit" in str(_plan(live, quota)["undoes"])
    # `kubectl scale` has the name of `kubectl apply --server-side`, and a subresource.
    file = _file()
    live = copy.deepcopy(file)
    live["spec"]["replicas"] = 6
    scaled = {**_by("kubectl", "2026-12-20T10:00:00Z", "f:spec", "f:replicas"), "subresource": "scale"}
    live["metadata"]["managedFields"] = [_by("kubectl", "2026-12-01T10:00:00Z", "f:spec", "f:selector"), scaled]
    assert "spec.replicas is overwritten, 6 by 3" in str(_plan(live, file)["undoes"])


def test_a_null_the_server_fills_in_is_nobodys_change() -> None:
    assert _other("Deployment", "apps/v1", {**_pod(), "replicas": None}, _pod())["verdict"] == "allow"
    raised = {**_pod(), "replicas": 4}
    assert _other("Deployment", "apps/v1", {**_pod(), "replicas": None}, raised)["undoes"]
    update = {"type": "RollingUpdate", "rollingUpdate": {"partition": 0, "maxUnavailable": 1}}
    r = _other("StatefulSet", "apps/v1", {**_pod(), "updateStrategy": None}, {**_pod(), "updateStrategy": update})
    assert r["undoes"] == []
    # What the server puts there is not known here, so the managers decide.
    file = {"ports": [{"port": 80}], "sessionAffinityConfig": None}
    now = {"ports": [{"port": 80}], "sessionAffinityConfig": {"clientIP": {"timeoutSeconds": 9}}}
    r = _other("Service", "v1", file, now)
    assert r["undoes"] == [] and "the file leaves spec.sessionAffinityConfig to the server" in str(r["notDetermined"])


@pytest.mark.parametrize(("kind", "field"), [("Deployment", "strategy"), ("StatefulSet", "updateStrategy")])
def test_a_null_type_means_what_it_means_where_it_stands(kind: str, field: str) -> None:
    now = {**_pod(), field: {"type": "RollingUpdate"}}
    assert _other(kind, "apps/v1", {**_pod(), field: {"type": None}}, now)["undoes"] == []
    now[field]["type"] = "OnDelete"
    assert _other(kind, "apps/v1", {**_pod(), field: {"type": None}}, now)["undoes"]


def test_a_null_that_only_the_apply_holds_is_not_a_webhook() -> None:
    file = _file()
    file["spec"]["strategy"] = {"type": None}
    live = _live(file, [_by(change.APPLIES, "2026-12-01T10:00:00Z", "f:spec", "f:strategy", "f:type")])
    live["spec"]["strategy"] = {"type": "RollingUpdate"}
    r = _plan(live, file)
    assert r["verdict"] == "allow" and "webhook" not in str(r["notes"])
