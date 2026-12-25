"""Pods that use the very thing a hole of their node takes (G666), in `kube-noob posture nodes`."""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob import node_fixes, node_uses, nodes
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
ADDRESS, PATH = "https://git.example.com/a.git", "/var/lib/kubelet/pods/1/volumes/x"


def node(name: str = "n1", kubelet: str = "v1.37.4", runtime: str = "containerd://2.3.4", image: str = "") -> Obj:
    info = {"kubeletVersion": kubelet, "containerRuntimeVersion": runtime, "operatingSystem": "linux",
            "osImage": image or "Debian GNU/Linux 12 (bookworm)"}  # fmt: skip
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}, "status": {"nodeInfo": info}}


def pod(name: str = "web", on: str = "n1", git: Any = None, annotations: Any = None, phase: str = "Running") -> Obj:
    volumes = [{"name": "src", "gitRepo": git}] if git is not None else [{"name": "x", "emptyDir": {}}]
    meta = {"name": name, "namespace": "shop", **({"annotations": annotations} if annotations else {})}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "status": {"phase": phase},
            "spec": {"nodeName": on, "containers": [{"name": "c", "image": "i"}], "volumes": volumes}}  # fmt: skip


def run(*objects: Any, settings: Any = (), accept: Any = ()) -> Obj:
    given = [(name, documents_from_objects([o])) for name, o in settings]
    return nodes.report([("a.yaml", documents_from_objects(list(objects)))], given, accept, today=node_fixes.CHECKED)


def by_id(r: Obj) -> dict[str, Obj]:
    return {f["id"]: f for f in r["findings"]}


def configz(**gates: bool) -> Obj:
    safe = {"authentication": {"anonymous": {"enabled": False}}, "authorization": {"mode": "Webhook"}}
    return {"kubeletconfig": {**safe, "featureGates": gates}}


def test_a_git_volume_on_a_kubelet_with_the_hole_is_named() -> None:
    r = run(node(kubelet="v1.30.1"), pod(git={"repository": ADDRESS}), pod("other"))
    held = by_id(r)["CVE-2024-10220"]
    assert held["usedBy"] == ["shop/web on n1 has a gitRepo volume"]
    assert "in use there: shop/web on n1" in nodes.text(r)
    assert by_id(run(node(kubelet="v1.30.1"), pod()))["CVE-2024-10220"]["usedBy"] == []


def test_a_systemd_annotation_on_crio_with_the_hole_is_named() -> None:
    word = {"org.systemd.property.SuccessAction": "'reboot'"}
    held = by_id(run(node(runtime="cri-o://1.29.1"), pod(annotations=word)))["CVE-2024-3154"]
    assert held["usedBy"] == ["shop/web on n1 has the annotation org.systemd.property.SuccessAction"]
    assert "CVE-2024-3154" not in by_id(run(node(), pod(annotations=word))), "containerd does not have that hole"
    other = by_id(run(node(runtime="cri-o://1.29.1"), pod(annotations={"org.systemd.unit": "x"})))
    assert other["CVE-2024-3154"]["usedBy"] == []


def test_only_the_node_the_pod_runs_on_and_only_while_it_runs() -> None:
    git = {"repository": ADDRESS}
    two = [node("n1", "v1.30.1"), node("n2", "v1.30.1")]
    held = by_id(run(*two, pod(on="n2", git=git), pod("done", git=git, phase="Succeeded"), pod("w", on="", git=git)))
    assert held["CVE-2024-10220"]["nodes"] == ["n1", "n2"]
    assert held["CVE-2024-10220"]["usedBy"] == ["shop/web on n2 has a gitRepo volume"]


def test_a_vendors_build_stays_open_and_names_the_pod() -> None:
    r = run(node(runtime="cri-o://1.29.1-3.rhaos4.16.el9"), pod(annotations={"org.systemd.property.X": "1"}))
    said = next(x["what"] for x in r["notDetermined"] if "CVE-2024-3154" in x["what"])
    assert "In use there: shop/web on n1 has the annotation org.systemd.property.X." in said
    assert "CVE-2024-3154" not in by_id(r)


# -- the hole without a fix -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kubelet", "phase", "want"), [
    ("v1.32.9", "Pending", True), ("v1.32.9", "Running", True), ("v1.33.9", "Running", True),
    ("v1.35.9", "Running", True), ("v1.33.9", "Pending", None), ("v1.36.5", "Running", False),
    ("v1.37.4", "Pending", False),
])  # fmt: skip
def test_where_the_driver_works(kubelet: str, phase: str, want: bool | None) -> None:
    r = run(node(kubelet=kubelet), pod(git={"repository": ADDRESS}, phase=phase))
    open_ = [x for x in r["notDetermined"] if "CVE-2025-1767" in x["what"]]
    told = [x for x in r["notes"] if "does not set up" in x["what"]]
    assert ("CVE-2025-1767" in by_id(r), bool(open_), bool(told)) == (want is True, want is None, want is False)


def test_the_running_kubelets_gate_settles_it() -> None:
    waits = pod(git={"repository": ADDRESS}, phase="Pending")

    def ask(**gates: bool) -> Obj:
        return run(node(kubelet="v1.34.9"), waits, settings=[("n1", configz(**gates))])

    assert "CVE-2025-1767" in by_id(ask(GitRepoVolumeDriver=True))
    assert "CVE-2025-1767" not in by_id(ask()) and not any("1767" in x["what"] for x in ask()["notDetermined"])
    assert any("1767" in x["what"] for x in ask(AllAlpha=True)["notDetermined"])


def test_a_path_of_the_node_is_worse_than_an_address() -> None:
    worse = by_id(run(node(kubelet="v1.32.9"), pod(git={"repository": PATH})))["CVE-2025-1767"]
    assert (worse["severity"], PATH in worse["title"]) == ("high", True)
    assert (
        by_id(run(node(kubelet="v1.32.9"), pod(git={"repository": ADDRESS})))["CVE-2025-1767"]["severity"] == "medium"
    )


def test_accept_is_for_one_pod() -> None:
    both = [node(kubelet="v1.33.9"), pod("a", git={"repository": ADDRESS}), pod("b", git={"repository": ADDRESS})]
    r = run(*both, accept=["CVE-2025-1767=shop/a"])
    assert {f["acceptAs"]: f["accepted"] for f in r["findings"] if f["id"] == "CVE-2025-1767"} == {
        "CVE-2025-1767=shop/a": True,
        "CVE-2025-1767=shop/b": False,
    }


@pytest.mark.parametrize("git", [{}, {"repository": 1}, "x", []])
def test_a_volume_in_another_shape_is_still_one(git: Any) -> None:
    assert "CVE-2025-1767" in by_id(run(node(kubelet="v1.32.9"), pod(git=git)))


@pytest.mark.parametrize("spoiled", [
    {"kind": "Pod", "spec": None}, {"kind": "Pod", "spec": {"nodeName": "n1", "volumes": 1}, "status": 1},
    {"kind": "Pod", "metadata": 1, "spec": {"nodeName": "n1", "volumes": [None, {"gitRepo": None}]}},
    {"kind": "Pod", "spec": {"nodeName": ["n1"]}}, {"kind": "Pod", "status": {"containerStatuses": [1, {"state": 1}]}},
])  # fmt: skip
def test_a_pod_that_cannot_be_read_breaks_nothing(spoiled: Obj) -> None:
    node_uses.read([("x", documents_from_objects([{"apiVersion": "v1", **spoiled}]))])


# -- the order, and what was not seen ---------------------------------------------------------------------------------


def test_a_node_whose_hole_is_in_use_comes_before_one_like_it() -> None:
    git = {"repository": ADDRESS}
    objects = [node("n1", "v1.30.1"), node("n2", "v1.30.1"), pod("x", "n1"), pod("y", "n2", git=git)]
    r = run(*objects)
    assert [(x["node"], x["inUse"]) for x in r["patchFirst"]] == [("n2", True), ("n1", False)]
    assert "its way in is in use" in nodes.text(r)
    keys = [f["acceptAs"] for f in r["findings"] if f["usedBy"] or f["id"] == "CVE-2025-1767"]
    assert not any(x["inUse"] for x in run(*objects, accept=keys)["patchFirst"])


def test_without_a_pod_it_says_so() -> None:
    assert any("was not looked at" in x for x in run(node())["limits"])
    assert not any("was not looked at" in x for x in run(node(), pod())["limits"])
