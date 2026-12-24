"""`kube-noob plan`: what an apply takes back of what somebody changed since the last one (G632)."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from kube_noob import change, impact
from kube_noob.debug.cluster import _redact_obj, keeping_applied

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
        "(set by kubectl-edit on 2026-12-20)"
    ]
    assert "takes back what somebody changed since the last apply" in impact.text(r)
    assert _plan(_live(file), file)["undoes"] == []


def test_a_field_the_file_changes_as_well_is_said_and_no_reason_to_stop() -> None:
    live = _live(_file())
    _box(live)["resources"]["limits"]["memory"] = "2Gi"
    r = _plan(live, _file(resources={"limits": {"memory": "1Gi"}}))
    assert r["undoes"] == [] and "was changed after the last apply as well" in str(r["notes"])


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


def test_an_object_that_was_never_applied_or_in_another_version() -> None:
    live = _live(_file())
    del live["metadata"]["annotations"][change.LAST]
    r = _plan(live, _file(image="web:2"))
    assert r["undoes"] == [] and "does not say what was applied last" in str(r["notes"])
    assert "does not say" not in str(_plan(live, _file())["notes"])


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
    assert change.setter(kept, path) == "kubectl-edit on 2026-12-20"
    assert change.setter({"metadata": {"managedFields": [{"fieldsV1": [1]}, 3, {"manager": "x"}]}}, path) == ""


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
