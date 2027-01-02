"""`kube-noob plan 'helm upgrade …'` (G735): held to real releases in scripts/helm_upgrade_kind_test.py."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import impact
from kube_noob.cli import main
from tests.test_plan_impact import Cluster, _o
from tests.test_plan_quota import _app, _box

Obj = dict[str, Any]


def _says(r: Obj, part: str) -> str:
    return "\n".join(r[part])


OURS = {"meta.helm.sh/release-name": "web", "meta.helm.sh/release-namespace": "shop"}


def _chart(o: Obj, **spec: Any) -> Obj:
    """What a template makes of the object: no uid, no namespace, no status."""
    meta = {k: v for k, v in o["metadata"].items() if k in {"name", "labels"}}
    return {
        "apiVersion": o["apiVersion"],
        "kind": o["kind"],
        "metadata": meta,
        "spec": {**copy.deepcopy(o["spec"]), **spec},
    }


def _released(objects: list[Obj], by: Obj | None = None) -> list[Obj]:
    for o in objects:
        if o["kind"] != "Pod":  # a ReplicaSet has every annotation of its Deployment
            o["metadata"]["annotations"] = {**(by or OURS), **o["metadata"].get("annotations", {})}
    return [_o("Namespace", "shop", None), *objects]


def _upgrade(live: list[Obj], new: list[Obj], old: list[Obj], words: str = "", refuse: set[str] | None = None) -> Obj:
    world = Cluster(live, refuse)
    texts = yaml.safe_dump_all(copy.deepcopy(new)), yaml.safe_dump_all(copy.deepcopy(old))
    return impact.study(
        f"helm upgrade web ./chart -n shop {words}", lambda c: (impact.LiveWorld(world), c, None), release=texts
    )[0]


def _web(**spec: Any) -> tuple[list[Obj], list[Obj]]:
    """The cluster with the release in it, and the manifest it came from."""
    objects = _app(3, **spec)
    return objects, [_chart(objects[0]), _chart(objects[-1])]


def test_the_same_chart_changes_nothing() -> None:
    objects, chart = _web()
    r = _upgrade(_released(objects), chart, chart)
    assert r["verdict"] == "allow", r
    assert not r["replaces"] and not r["deletes"]


def test_a_new_image_is_a_rollout() -> None:
    objects, chart = _web()
    new = _chart(objects[0])
    new["spec"]["template"]["spec"]["containers"][0]["image"] = "shop/web:2"
    r = _upgrade(_released(objects), [new, chart[1]], chart)
    assert r["verdict"] == "allow", r
    assert "Deployment shop/web" in _says(r, "replaces")


def test_what_the_chart_no_longer_has_is_deleted() -> None:
    objects, chart = _web()
    r = _upgrade(_released(objects), chart[:1], chart)
    assert r["deletes"] == ["Service shop/web"]
    assert r["verdict"] == "deny"
    r = _upgrade(_released(objects), chart[1:], chart)
    assert r["deletes"] == ["Deployment shop/web"]
    assert "3 running pods" in _says(r, "ends")


def test_what_is_marked_keep_stays() -> None:
    objects, chart = _web()
    objects[-1]["metadata"]["annotations"] = {"helm.sh/resource-policy": "keep"}
    r = _upgrade(_released(objects), chart[:1], chart)
    assert not r["deletes"]
    assert "marked keep" in _says(r, "notes")


def test_a_field_the_chart_drops_goes_and_one_somebody_else_set_stays() -> None:
    """Helm's three-way merge: the old manifest says whose a field is."""
    objects, chart = _web()
    old = copy.deepcopy(chart)
    objects[0]["spec"]["template"]["spec"]["priorityClassName"] = "high"
    assert "Deployment shop/web" not in _says(_upgrade(_released(copy.deepcopy(objects)), chart, old), "replaces")
    old[0]["spec"]["template"]["spec"]["priorityClassName"] = "high"
    assert "Deployment shop/web" in _says(_upgrade(_released(objects), chart, old), "replaces")


def test_what_somebody_scaled_by_hand_is_told_when_the_chart_sets_it_back() -> None:
    objects, chart = _web()
    objects[0]["spec"]["replicas"] = 5
    r = _upgrade(_released(objects), chart, chart)
    assert "replicas" in _says(r, "undoes"), r


@pytest.mark.parametrize("by", [{"meta.helm.sh/release-name": "other"}, {"x": "y"}])
def test_helm_refuses_what_belongs_to_another(by: Obj) -> None:
    objects, chart = _web()
    live = [*_released(objects), *_released([_o("Service", "extra", spec={"selector": {"app": "x"}})], by)[1:]]
    new = [*chart, _chart(live[-1])]
    r = _upgrade(live, new, chart)
    assert "Helm refuses the whole upgrade" in _says(r, "blocks")
    assert not _upgrade(live, new, chart, "--take-ownership")["blocks"]


def _hook(kind: str, when: str) -> Obj:
    return {"apiVersion": "batch/v1" if kind == "Job" else "v1", "kind": kind,
            "metadata": {"name": "migrate", "annotations": {"helm.sh/hook": when}}}  # fmt: skip


def test_a_hook_that_runs_code_is_not_known() -> None:
    objects, chart = _web()
    live = _released(objects)
    for when, asked in (
        ("pre-upgrade", True),
        ("post-install, post-upgrade", True),
        ("test", False),
        ("pre-delete", False),
    ):
        r = _upgrade(live, [*chart, _hook("Job", when)], chart)
        assert (r["verdict"] == "not-determined") is asked, (when, r)
    assert _upgrade(live, [*chart, _hook("Job", "pre-upgrade")], chart, "--no-hooks")["verdict"] == "allow"
    assert _upgrade(live, [*chart, _hook("ConfigMap", "pre-upgrade")], chart)["verdict"] == "allow"


@pytest.mark.parametrize(
    "kind", ["PersistentVolumeClaim", "Deployment", "DaemonSet", "CronJob", "NetworkPolicy", "ClusterRoleBinding"]
)
def test_a_hook_that_is_no_job_is_made_again_and_that_is_not_judged(kind: str) -> None:
    objects, chart = _web()
    r = _upgrade(_released(objects), [*chart, _hook(kind, "Pre-Upgrade")], chart)
    assert r["verdict"] == "not-determined" and kind in r["notDetermined"][0]


def test_a_namespace_that_goes_takes_everything_with_it() -> None:
    objects, chart = _web()
    there = [
        _o("Namespace", "other", None),
        _o("Pod", "a", "other", spec={"nodeName": "n1"}, status={"phase": "Running"}),
    ]
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "other"}}
    r = _upgrade([*_released(objects), *there], chart, [*chart, space])
    assert r["verdict"] == "deny"
    assert "namespace other and everything in it" in _says(r, "deletes") and "1 running pod" in _says(r, "ends")


def test_a_manifest_that_lacks_something_of_the_release_is_noticed() -> None:
    objects, chart = _web()
    r = _upgrade(_released(objects), chart[:1], chart[:1])
    assert r["verdict"] == "not-determined"
    assert "Service shop/web is of this release and is not in --current" in _says(r, "notDetermined")
    objects[-1]["metadata"]["annotations"] = {"helm.sh/resource-policy": "keep"}
    assert _upgrade(_released(objects), chart[:1], chart[:1])["verdict"] == "allow"  # kept from an upgrade before


@pytest.mark.parametrize("word", ["Keep", "KEEP", " keep "])
def test_keep_is_written_as_helm_compares_it(word: str) -> None:
    objects, chart = _web()
    objects[-1]["metadata"]["annotations"] = {"helm.sh/resource-policy": word}
    assert _upgrade(_released(objects), chart[:1], chart)["deletes"] == ["Service shop/web"]


@pytest.mark.parametrize(
    "words",
    ["--set-string tok=s3cr", "--set a=1,password=s3cr", "--set-json 'a={\"x\":\"s3cr\"}'", "--description=s3cr",
     '--set-literal "a=b s3cr"'],
)  # fmt: skip
def test_what_a_chart_is_given_is_not_shown(words: str) -> None:
    objects, chart = _web()
    assert "s3cr" not in _upgrade(_released(objects), chart, chart, words)["command"]


def test_a_kind_that_is_not_modelled_and_goes_is_no_allow() -> None:
    objects, chart = _web()
    more = {"apiVersion": "monitoring.coreos.com/v1", "kind": "ServiceMonitor", "metadata": {"name": "web"}, "spec": {}}
    r = _upgrade(_released(objects), chart, [*chart, more])
    assert r["verdict"] == "not-determined"
    assert "ServiceMonitor shop/web is no longer in the chart" in _says(r, "notDetermined")


def test_what_is_gone_already_and_what_could_not_be_read() -> None:
    objects, chart = _web()
    live = _released(objects)
    gone = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "old"}, "spec": {}}
    assert "gone already" in _says(_upgrade(live, chart, [*chart, gone]), "notes")
    gone["kind"] = "ServiceAccount"
    r = _upgrade(live, chart, [*chart, gone], refuse={"serviceaccounts"})
    assert "could not be read" in _says(r, "notDetermined")


@pytest.mark.parametrize(
    ("words", "why"),
    [("--force", "--force"), ("--post-renderer x", "--post-renderer"), ("extra", "one release and one chart")],
)
def test_what_is_not_modelled_says_so(words: str, why: str) -> None:
    objects, chart = _web()
    r = _upgrade(_released(objects), chart, chart, words)
    assert r["verdict"] == "not-determined"
    assert why in r["notDetermined"][0]


def test_an_empty_or_a_strange_manifest_is_refused() -> None:
    objects, chart = _web()
    live = _released(objects)
    for new, old, why in (
        (chart, [], "the release has now holds no object"),
        ([], chart, "the chart makes holds no object"),
        ([*chart, chart[0]], chart, "twice"),
        ([{"kind": "Service"}], chart, "no Kubernetes object"),
    ):
        r = _upgrade(live, new, old)
        assert r["verdict"] == "not-determined"
        assert why in r["notDetermined"][0]
    other = _released(_web()[0], {"meta.helm.sh/release-name": "api"})
    assert "belongs to release api" in _upgrade(other, chart, chart)["notDetermined"][0]


def test_a_deployment_that_is_renamed_leaves_its_service_dark_until_the_new_one_runs() -> None:
    objects, chart = _web()
    new = _chart(objects[0])
    new["metadata"]["name"] = "web-v2"
    r = _upgrade(_released(objects), [new, chart[1]], chart)
    assert r["deletes"] == ["Deployment shop/web"]
    assert r["verdict"] == "deny"


def test_the_command_wants_both_files_and_says_how_to_make_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    objects, chart = _web()
    for name, docs in (("live", _released(objects)), ("new", chart), ("now", chart)):
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump_all(docs))
    say = [
        "plan",
        "helm upgrade web ./chart -n shop",
        "-f",
        str(tmp_path / "live.yaml"),
        "--complete",
        "--format",
        "text",
    ]
    assert main(say) == 5
    assert "helm get manifest" in capsys.readouterr().out
    both = ["--rendered", str(tmp_path / "new.yaml"), "--current", str(tmp_path / "now.yaml")]
    assert main([*say, *both]) == 0
    assert main([*say, *both[:2]]) == 2


def test_a_second_container_that_goes_is_told() -> None:
    objects, chart = _web(boxes=[_box(), {**_box(), "name": "proxy"}])
    new = _chart(objects[0])
    new["spec"]["template"]["spec"]["containers"].pop()
    r = _upgrade(_released(objects), [new, chart[1]], chart)
    assert "proxy" in str(r), r


def test_helm_4_refuses_a_field_that_somebody_else_set() -> None:
    """Seen on a real cluster: `kubectl scale`, then an upgrade whose chart has another number."""

    def asked(operation: str | None, words: str = "", chart_has: int = 3) -> Obj:
        objects, chart = _web()
        objects[0]["spec"]["replicas"] = 5
        if operation:
            objects[0]["metadata"]["managedFields"] = [
                {"manager": "helm", "operation": operation, "fieldsV1": {"f:spec": {"f:template": {}}}},
                {"manager": "kubectl", "operation": "Update", "subresource": "scale",
                 "fieldsV1": {"f:spec": {"f:replicas": {}}}},
            ]  # fmt: skip
        new = _chart(objects[0], replicas=chart_has)
        return _upgrade(_released(objects), [new, chart[1]], chart, words)

    assert "replicas was set by kubectl, so Helm 4 refuses" in _says(asked("Apply"), "blocks")
    for r in (
        asked("Update"), asked("Apply", "--force-conflicts"), asked("Apply", "--server-side=false"),
        asked("Apply", chart_has=5),
    ):  # fmt: skip
        assert not r["blocks"]
    assert asked("Update", "--server-side=true")["blocks"]
    assert "--show-managed-fields" in _says(asked(None), "notes")
