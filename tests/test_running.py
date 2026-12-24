"""`kube-noob posture images` (G633): what each container runs, beside what was asked for."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import running
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
A, B, C = (f"sha256:{x * 64}" for x in "abc")


def _pod(name: str, image: str, runs: str | None, node: str = "n1", engine: str = "containerd", **more: Any) -> Obj:
    told = [] if runs is None else [{"name": "c", "imageID": runs, "containerID": f"{engine}://1", "image": image}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "shop"},
            "spec": {"nodeName": node, "containers": [{"name": "c", "image": image}]},
            "status": {"phase": "Running", "containerStatuses": told}, **more}  # fmt: skip


def _node(name: str = "n1", arch: str = "amd64") -> Obj:
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
            "status": {"nodeInfo": {"architecture": arch}}}  # fmt: skip


def _ask(*objects: Any, accept: tuple[str, ...] = ()) -> Obj:
    return running.report([("x", documents_from_objects(list(objects)))], accept)


def test_a_digest_that_runs_as_asked_and_a_tag_with_its_pin() -> None:
    r = _ask(_node(), _pod("a", f"quay.io/shop/web:1@{A}", f"quay.io/shop/web@{A}"),
             _pod("b", "nginx", f"docker.io/library/nginx@{B}"))  # fmt: skip
    assert (r["verdict"], r["byDigest"], r["byTag"], running.exit_code(r)) == ("ok", 1, 1, 0)
    assert r["pins"] == [{"asked": "docker.io/library/nginx:latest", "write": f"docker.io/library/nginx@{B}"}]


def test_one_tag_that_is_two_digests() -> None:
    held = [_pod(n, "web:1", f"docker.io/library/web@{d}") for n, d in (("a", A), ("b", A), ("c", B))]
    r = _ask(_node(), *held)
    assert r["verdict"] == "at-risk" and r["pins"] == []
    (found,) = r["findings"]
    assert found["title"] == "docker.io/library/web:1 is 2 digests on amd64 nodes"
    assert f"{A} in 2 pods, {B} in 1 pod" in found["detail"]
    r = _ask(_node(), *held, accept=(found["acceptAs"],))
    assert (r["verdict"], r["findings"][0]["accepted"]) == ("ok", True)
    assert "the tag" in running.text(r) and "not counted" in running.text(r)


@pytest.mark.parametrize(
    ("nodes", "engine", "why"),
    [
        ([], "containerd", "give the Node objects too"),
        ([_node(), _node("n2", "arm64")], "containerd", "different processors"),
        ([_node(), _node("n2")], "cri-o", "does not run containerd"),
    ],
)
def test_two_digests_that_may_be_one_image_are_not_decided(nodes: list[Obj], engine: str, why: str) -> None:
    r = _ask(*nodes, _pod("a", "web:1", f"web@{A}", engine=engine), _pod("b", "web:1", f"web@{B}", "n2", engine))
    assert r["verdict"] == "not-determined" and why in str(r["notDetermined"]) and running.exit_code(r) == 5


def test_an_image_that_no_registry_gave() -> None:
    r = _ask(_node(), _pod("a", "web:dev", A))
    assert [f["id"] for f in r["findings"]] == ["loaded-on-node"] and r["pins"] == []
    assert r["findings"][0]["acceptAs"] == "loaded:docker.io/library/web:dev"


@pytest.mark.parametrize("runs", [f"web@{B}", B])
def test_another_digest_than_the_one_asked_for_may_be_the_same_image(runs: str) -> None:
    r = _ask(_node(), _pod("a", f"web@{A}", runs))
    assert r["verdict"] == "not-determined" and "crictl inspecti" in str(r["notDetermined"]) and r["byDigest"] == 0
    assert _ask(_node(), _pod("a", f"web@{A}", runs), accept=(f"digest:web@{A}",))["verdict"] == "ok"


def test_the_words_of_an_older_docker_are_read() -> None:
    assert _ask(_node(), _pod("a", f"web@{A}", f"docker-pullable://web@{A}", engine="docker"))["byDigest"] == 1


@pytest.mark.parametrize(
    ("pod", "why"),
    [
        (_pod("a", "web", None), "has not started"),
        (_pod("a", "web", ""), "has not started"),
        (_pod("a", "web", "web:1"), "in a way this does not read"),
        ({**_pod("a", "web", A), "status": None}, "export it from the cluster"),
        ({**_pod("a", "web", A), "status": {"containerStatuses": "x"}}, "not a list"),
        ({**_pod("a", "web", A), "spec": {"containers": [7]}}, "without a name or an image"),
        ({**_pod("a", "web", A), "spec": "x"}, "without a readable list"),
        (_node(), "no running pod"),
    ],
)
def test_what_is_not_there_is_no_pass(pod: Obj, why: str) -> None:
    r = _ask(_node(), pod)
    assert r["verdict"] == "not-determined" and why in str(r["notDetermined"])


def test_every_kind_of_container_is_read_and_a_pod_that_is_done_is_not() -> None:
    pod = _pod("a", "web", f"web@{A}")
    for asked, told, name in (("initContainers", "initContainerStatuses", "i"),
                              ("ephemeralContainers", "ephemeralContainerStatuses", "e")):  # fmt: skip
        pod["spec"][asked] = [{"name": name, "image": "tool:1"}]
        pod["status"][told] = [{"name": name, "imageID": B, "containerID": "containerd://2"}]
    r = _ask(_node(), pod)
    assert r["containers"] == 3 and r["findings"][0]["containers"] == ["shop/a[e]", "shop/a[i]"]
    done = _pod("b", "web:dev", B)
    done["status"]["phase"] = "Succeeded"
    r = _ask(_node(), done, _pod("a", "web", f"web@{A}"), _pod("a", "web", f"web@{B}"))
    assert r["pods"] == 1 and "a pod that is done" in str(r["notes"]) and "twice" in str(r["notDetermined"])


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export = tmp_path / "pods.yaml"
    export.write_text("\n---\n".join(json.dumps(o) for o in (_node(), _pod("a", "web:dev", A))), encoding="utf-8")
    assert main(["posture", "images", "-f", str(export)]) == 1
    assert "MEDIUM docker.io/library/web:dev came to the node from no registry" in capsys.readouterr().out
    keep = ["--accept", "loaded:docker.io/library/web:dev"]
    assert main(["posture", "images", "-f", str(export), *keep, "--format", "json"]) == 0
    assert main(["posture", "images", "-f", str(export), "--accept", "loaded:x"]) == 1
