"""`kube-noob posture images` (G633): what each container runs, beside what was asked for."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

import pytest

from kube_noob import running
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects
from tests import bounds

Obj = dict[str, Any]
A, B, C = (f"sha256:{x * 64}" for x in "abc")


def _pod(name: str, image: str, runs: str | None, node: str = "n1", engine: str = "containerd", **more: Any) -> Obj:
    told = [] if runs is None else [{"name": "c", "imageID": runs, "containerID": f"{engine}://1", "image": image}]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "shop"},
            "spec": {"nodeName": node, "containers": [{"name": "c", "image": image}]},
            "status": {"phase": "Running", "containerStatuses": told}, **more}  # fmt: skip


def _node(*images: list[str], name: str = "n1") -> Obj:
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
            "status": {"images": [{"names": n, "sizeBytes": 1} for n in images]}}  # fmt: skip


def _ask(*objects: Any, accept: tuple[str, ...] = ()) -> Obj:
    return running.report([("x", documents_from_objects(list(objects)))], accept)


WEB = "docker.io/library/web"


def test_a_digest_that_runs_as_asked_and_a_tag_with_its_pin() -> None:
    r = _ask(_pod("a", f"quay.io/shop/web:1@{A}", f"quay.io/shop/web@{A}"),
             _pod("b", "nginx", f"docker.io/library/nginx@{B}"))  # fmt: skip
    assert (r["verdict"], r["byDigest"], r["byTag"], running.exit_code(r)) == ("ok", 1, 1, 0)
    assert r["pins"] == [
        {"asked": "docker.io/library/nginx:latest", "write": f"docker.io/library/nginx@{B}", "note": ""}
    ]


def test_a_tag_that_was_moved_between_two_pods() -> None:
    held = [_pod(n, "web:1", f"{WEB}@{d}") for n, d in (("a", A), ("b", A), ("c", B))]
    node = _node([f"{WEB}@{A}"], [f"{WEB}@{B}", f"{WEB}:1"])
    r = _ask(node, *held)
    assert r["verdict"] == "at-risk" and r["pins"] == []
    (found,) = r["findings"]
    assert found["title"] == f"{WEB}:1 stands for 2 digests" and f"{A} in 2 pods, {B} in 1 pod" in found["detail"]
    kept = _ask(node, *held, accept=(found["acceptAs"],))
    assert (kept["verdict"], kept["findings"][0]["accepted"]) == ("ok", True)
    assert "not counted" in running.text(kept)
    # A third digest is another thing than the one that was looked into.
    node = _node([f"{WEB}@{A}"], [f"{WEB}@{B}"], [f"{WEB}@{C}", f"{WEB}:1"])
    more = _ask(node, *held, _pod("d", "web:1", f"{WEB}@{C}"), accept=(found["acceptAs"],))
    assert more["verdict"] == "at-risk" and "exactly as the report prints it" in str(more["notDetermined"])


def test_one_image_under_two_digests_is_one_image() -> None:
    """A node that also pulled it by the digest of a manifest reports whichever of the two comes first."""
    nodes = _node([f"{WEB}@{B}", f"{WEB}:1"]), _node([f"{WEB}@{A}", f"{WEB}@{B}", f"{WEB}:1"], name="n2")
    r = _ask(*nodes, _pod("a", "web:1", f"{WEB}@{B}"), _pod("b", "web:1", f"{WEB}@{A}", "n2"))
    assert r["verdict"] == "ok" and r["pins"] == [{"asked": f"{WEB}:1", "write": f"{WEB}@{B}", "note": ""}]


@pytest.mark.parametrize(
    ("nodes", "engine", "why"),
    [
        ([], "containerd", "Give the Node objects too"),
        ([_node([f"{WEB}@{A}"], [f"{WEB}@{B}", *[f"x{i}:1" for i in range(4)]])], "containerd", "five names"),
        ([_node([f"{WEB}@{A}"], [f"{WEB}@{B}"])], "cri-o", "only settled for nodes that run containerd"),
    ],
)
def test_two_digests_that_may_be_one_image_are_not_decided(nodes: list[Obj], engine: str, why: str) -> None:
    r = _ask(*nodes, *(_pod(n, "web:1", f"{WEB}@{d}", engine=engine) for n, d in (("a", A), ("b", B))))
    assert r["verdict"] == "not-determined" and why in str(r["notDetermined"]) and running.exit_code(r) == 5
    assert r["pins"] == []


@pytest.mark.parametrize(
    ("runs", "names"),
    [
        (f"docker.io/library/import-2026-12-24@{A}", [f"docker.io/library/import-2026-12-24@{A}", f"{WEB}:dev"]),
        (B, [f"{WEB}:dev"]),
        (f"ghcr.io/other/web@{A}", [f"ghcr.io/other/web@{A}", f"{WEB}:dev"]),
    ],
)
def test_an_image_the_kubelet_did_not_pull(runs: str, names: list[str]) -> None:
    r = _ask(_node(names), _pod("a", "web:dev", runs))
    assert [f["id"] for f in r["findings"]] == ["not-pulled"] and r["pins"] == []
    assert r["findings"][0]["acceptAs"].startswith(f"not-pulled:{WEB}:dev#")
    # Without the node's list it may have been removed there since, and with another runtime nothing follows.
    for objects in ([_pod("a", "web:dev", runs)], [_node(), _pod("a", "web:dev", runs)],
                    [_node(names), _pod("a", "docker.io/library/web:dev", runs, engine="cri-o")]):  # fmt: skip
        r = _ask(*objects)
        assert (r["verdict"], r["findings"], r["pins"]) == ("not-determined", [], [])


def test_a_list_that_is_older_than_the_pull_proves_nothing() -> None:
    """The kubelet lists its images up to a minute late, and the status is there at once."""
    late = _node(["ghcr.io/org/web@" + A, "ghcr.io/org/web:1"])
    r = _ask(late, _pod("a", "mirror.example/web:1", f"ghcr.io/org/web@{A}"))
    assert (r["verdict"], r["findings"]) == ("not-determined", [])
    nodes = _node([f"{WEB}@{B}", f"{WEB}:1"]), _node([f"{WEB}@{A}"], name="n2")
    r = _ask(*nodes, _pod("a", "web:1", f"{WEB}@{B}"), _pod("b", "web:1", f"{WEB}@{A}", "n2"))
    assert (r["verdict"], r["findings"]) == ("not-determined", []) and "a minute after" in str(r["notDetermined"])
    # What was accepted while it was open is not accepted as a finding.
    key = r["notDetermined"][0]["acceptAs"]
    held = [_pod(n, "web:1", f"{WEB}@{d}") for n, d in (("a", A), ("b", B))]
    assert _ask(_node([f"{WEB}@{A}"], [f"{WEB}@{B}", f"{WEB}:1"]), *held, accept=(key,))["verdict"] == "at-risk"


def test_a_pin_says_when_it_has_to_be_looked_at() -> None:
    both = _ask(_node([f"{WEB}@{A}", f"{WEB}@{B}", f"{WEB}:1"]), _pod("a", "web:1", f"{WEB}@{A}"))
    assert "one of 2 digests" in both["pins"][0]["note"] and "(one of 2 digests" in running.text(both)
    made_up = _ask(_pod("a", "quay.io/shop/web:1", f"quay.io/shop/web@{A}", engine="cri-o"))
    assert made_up["pins"][0]["note"] == "check that the registry has it"
    quay = "quay.io/shop/web"
    node = _node([f"{quay}@{A}", f"{quay}@{B}", f"{quay}:1"])
    note = _ask(node, _pod("a", f"{quay}:1", f"{quay}@{A}", engine="cri-o"))["pins"][0]["note"]
    assert "registry has it" in note and "one of 2 digests" in note


def test_a_runtime_that_is_not_named_is_no_reason_to_trust_another_name() -> None:
    pod = _pod("a", "web:1", f"ghcr.io/x/y@{A}")
    del pod["status"]["containerStatuses"][0]["containerID"]
    r = _ask(_node([f"ghcr.io/x/y@{A}", f"{WEB}:1"]), pod)
    assert (r["verdict"], r["pins"]) == ("not-determined", [])


def test_a_short_name_on_cri_o_is_what_the_node_made_of_it() -> None:
    r = _ask(_pod("a", "ubi9", f"registry.access.redhat.com/ubi9@{A}", engine="cri-o"))
    assert r["pins"][0]["write"] == f"registry.access.redhat.com/ubi9@{A}"
    r = _ask(_pod("a", "shop/web", f"quay.io/shop/web@{A}", engine="cri-o"))
    assert r["verdict"] == "ok" and r["pins"][0]["write"] == f"quay.io/shop/web@{A}"
    assert "loaded by hand looks like one that was pulled" in str(r["limits"])


@pytest.mark.parametrize("runs", [f"{WEB}@{B}", B])
def test_another_digest_than_the_one_asked_for_may_be_the_same_image(runs: str) -> None:
    r = _ask(_pod("a", f"web@{A}", runs))
    assert r["verdict"] == "not-determined" and "crictl inspecti" in str(r["notDetermined"]) and r["byDigest"] == 0
    key = r["notDetermined"][0]["acceptAs"]
    assert _ask(_pod("a", f"web@{A}", runs), accept=(key,))["verdict"] == "ok"
    assert _ask(_pod("a", f"web@{A}", f"evil.example/x@{C}"), accept=(key,))["verdict"] == "not-determined"


def test_the_node_knows_the_digest_that_was_asked_for() -> None:
    r = _ask(_node([f"{WEB}@{B}", f"{WEB}@{A}"]), _pod("a", f"web@{A}", f"{WEB}@{B}"))
    assert (r["verdict"], r["byDigest"]) == ("ok", 1)


def test_the_words_of_an_older_docker_are_read() -> None:
    assert _ask(_pod("a", f"web@{A}", f"docker-pullable://web@{A}", engine="docker"))["byDigest"] == 1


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
        ({**_pod("a", "web", None), "status": {"phase": [], "containerStatuses": [{"name": ["x"]}]}}, "not started"),
        ({k: v for k, v in _pod("a", "web", A).items() if k != "kind"}, "does not say its kind"),
    ],
)
def test_what_is_not_there_is_no_pass(pod: Obj, why: str) -> None:
    r = running.report([("x", documents_from_objects([_node(), pod]))])
    assert r["verdict"] == "not-determined" and why in str(r["notDetermined"])


def test_every_kind_of_container_is_read_and_a_pod_that_is_done_is_not() -> None:
    pod = _pod("a", "web", f"web@{A}")
    for asked, told, name in (("initContainers", "initContainerStatuses", "i"),
                              ("ephemeralContainers", "ephemeralContainerStatuses", "e")):  # fmt: skip
        pod["spec"][asked] = [{"name": name, "image": "tool:1"}]
        pod["status"][told] = [{"name": name, "imageID": B, "containerID": "containerd://2"}]
    r = _ask(_node(["docker.io/library/tool:1"]), pod)
    assert r["containers"] == 3 and r["findings"][0]["containers"] == ["shop/a[e]", "shop/a[i]"]
    done = _pod("b", "web:dev", B)
    done["status"]["phase"] = "Succeeded"
    r = _ask(_node(), done, _pod("a", "web", f"web@{A}"), _pod("a", "web", f"web@{B}"))
    assert r["pods"] == 1 and "a pod that is done" in str(r["notes"]) and "twice" in str(r["notDetermined"])


@pytest.mark.parametrize("runs", [f"{WEB}@{A}", f"ghcr.io/other/web@{A}"])
def test_many_containers_do_not_take_long(runs: str) -> None:
    pod = _pod("a", "web:1", None)
    names = [f"c{i}" for i in range(5000)]
    pod["spec"]["containers"] = [{"name": n, "image": "web:1"} for n in names]
    told = [{"name": n, "imageID": runs, "containerID": "containerd://1"} for n in names]
    told[0]["imageID"] = f"{WEB}@{B}"
    pod["status"]["containerStatuses"] = told
    files = [("x", documents_from_objects([pod]))]
    with bounds.bounded(bounds.LINEAR, honest_seconds=0.4, guards="5,000 containers of a tag that is not settled"):
        assert running.report(files)["verdict"] == "not-determined"


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    export = tmp_path / "pods.yaml"
    objects = (_node([f"{WEB}:dev"]), _pod("a", "web:dev", A))
    export.write_text("\n---\n".join(json.dumps(o) for o in objects), encoding="utf-8")
    assert main(["posture", "images", "-f", str(export)]) == 1
    out = capsys.readouterr().out
    assert f"MEDIUM {WEB}:dev was not pulled by the kubelet" in out
    keep = shlex.split(out.split("meant to be so? ", 1)[1].split("\n", 1)[0])
    assert main(["posture", "images", "-f", str(export), *keep, "--format", "json"]) == 0
    assert main(["posture", "images", "-f", str(export), "--accept", "not-pulled:x"]) == 1
