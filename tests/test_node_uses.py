"""Pods that use the very thing a hole of their node takes (G666), in `kube-noob posture nodes`."""

from __future__ import annotations

from typing import Any

import pytest

from kube_noob import node_fixes, node_uses, nodes
from kube_noob.yamlio import documents_from_objects, load_documents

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


def configz(**gates: Any) -> Obj:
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
    ("v1.37.4", "Pending", False), ("v1.36.0", "Running", False), ("v1.36.0-alpha.1", "Running", None),
])  # fmt: skip
def test_where_the_driver_works(kubelet: str, phase: str, want: bool | None) -> None:
    r = run(node(kubelet=kubelet), pod(git={"repository": ADDRESS}, phase=phase))
    open_ = [x for x in r["notDetermined"] if "CVE-2025-1767" in x["what"]]
    told = [x for x in r["notes"] if "does not set up" in x["what"]]
    assert ("CVE-2025-1767" in by_id(r), bool(open_), bool(told)) == (want is True, want is None, want is False)


def test_the_running_kubelets_gate_settles_it() -> None:
    waits = pod(git={"repository": ADDRESS}, phase="Pending")

    def ask(**gates: Any) -> Obj:
        return run(node(kubelet="v1.34.9"), waits, settings=[("n1", configz(**gates))])

    assert "CVE-2025-1767" in by_id(ask(GitRepoVolumeDriver=True))
    assert "CVE-2025-1767" not in by_id(ask()) and not any("1767" in x["what"] for x in ask()["notDetermined"])
    assert any("1767" in x["what"] for x in ask(AllAlpha=True)["notDetermined"])
    assert any("1767" in x["what"] for x in ask(GitRepoVolumeDriver="true")["notDetermined"]), "no yes and no no"
    twice = [("n1", configz(GitRepoVolumeDriver=True)), ("n1", configz())]
    assert any("1767" in x["what"] for x in run(node(kubelet="v1.34.9"), waits, settings=twice)["notDetermined"])


@pytest.mark.parametrize(("repository", "severity"), [
    (PATH, "high"), ("../../x", "high"), ("./x", "high"), ("repo.git", "high"), (" /var/x", "high"),
    ("file:///var/x", "high"), ("FILE:///var/x", "high"), ("ext::sh -c id", "high"), ("~/x", "high"),
    ("localhost:/var/x", "high"), ("ssh://git@127.0.0.1/x", "high"), ("https://localhost.example.com/x", "medium"),
    (ADDRESS, "medium"), ("ssh://git@h/x", "medium"), ("git@git.example.com:a/b.git", "medium"),
    ("HTTPS://h/x", "medium"),
])  # fmt: skip
def test_what_is_no_address_of_another_machine_is_worse(repository: str, severity: str) -> None:
    held = by_id(run(node(kubelet="v1.32.9"), pod(git={"repository": repository})))["CVE-2025-1767"]
    assert held["severity"] == severity
    assert ("gives an address" in held["detail"]) == (severity == "medium")


def test_what_is_accepted_is_this_repository_in_this_state() -> None:
    def keys(repository: str, phase: str = "Running", accept: Any = ()) -> tuple[Obj, list[str]]:
        r = run(node(kubelet="v1.34.9"), pod(git={"repository": repository}, phase=phase), accept=accept)
        rows = [*r["findings"], *r["notDetermined"]]
        return r, [x["acceptAs"] for x in rows if "1767" in str(x.get("acceptAs"))]

    address, waits = keys(ADDRESS)[1], keys(PATH, "Pending")[1]
    assert not any(f["accepted"] for f in keys(PATH, accept=[*address, *waits])[0]["findings"])
    assert keys(PATH, accept=keys(PATH)[1])[0]["verdict"] == keys(ADDRESS, accept=address)[0]["verdict"]
    assert all(f["accepted"] for f in keys(PATH, accept=keys(PATH)[1])[0]["findings"] if f["id"] == "CVE-2025-1767")


def test_accept_is_for_one_pod() -> None:
    both = [node(kubelet="v1.33.9"), pod("a", git={"repository": ADDRESS}), pod("b", git={"repository": ADDRESS})]
    first = next(f["acceptAs"] for f in run(*both)["findings"] if "shop/a:" in f["acceptAs"])
    r = run(*both, accept=[first])
    held = {f["title"][:6]: f["accepted"] for f in r["findings"] if f["id"] == "CVE-2025-1767"}
    assert held == {"shop/a": True, "shop/b": False}


def test_the_pods_of_one_owner_are_one_finding() -> None:
    many = [pod(f"web-{n}", git={"repository": ADDRESS}) for n in range(5)]
    for o in many:
        o["metadata"]["ownerReferences"] = [{"kind": "ReplicaSet", "name": "web-1a", "controller": True}]
    r = run(node(kubelet="v1.32.9"), *many)
    held = [f for f in r["findings"] if f["id"] == "CVE-2025-1767"]
    assert len(held) == 1 and len(held[0]["usedBy"]) == 5 and "shop/ReplicaSet/web-1a" in held[0]["title"]


# -- pods that are not judged -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("on", ["n2", "N1", "n1.example.com"])
def test_a_pod_on_a_node_that_is_not_there_is_not_passed_over(on: str) -> None:
    r = run(node(kubelet="v1.35.9"), pod(on=on, git={"repository": PATH}))
    said = [x for x in r["notDetermined"] if "shop/web has a gitRepo volume" in x["what"]]
    assert [x["nodes"] for x in said] == [[on]] and r["verdict"] != "ok"
    assert any("was not looked at" in x for x in r["limits"])
    assert not any("shop/web" in x["what"] for x in run(node(), pod(on=on))["notDetermined"]), "it uses nothing"


def test_a_pod_on_a_node_whose_version_cannot_be_read() -> None:
    r = run(node(kubelet="new"), pod(git={"repository": PATH}))
    assert any("shop/web has a gitRepo volume" in x["what"] for x in r["notDetermined"])


def test_one_name_in_two_files_counts_with_all_that_either_says() -> None:
    git, plain = pod(git={"repository": PATH}), pod(annotations={"org.systemd.property.X": "1"}, phase="Pending")
    for pair in ((git, plain), (plain, git), (git, pod(git={"repository": ADDRESS}))):
        files = [("a", documents_from_objects([node(kubelet="v1.35.9"), pair[0]]))]
        files.append(("b", documents_from_objects([pair[1]])))
        r = nodes.report(files, today=node_fixes.CHECKED)
        assert by_id(r)["CVE-2025-1767"]["severity"] == "high"


@pytest.mark.parametrize("text", [
    "kind: Pod\nspec: {nodeName: n1, volumes: [{name: a, gitRepo: {repository: /x}}], volumes: []}",
    "kind: Pod\nspec: {nodeName: n1, volumes: [{name: a, gitRepo: {repository: /x}, gitRepo: null}]}",
    "kind: Pod\nspec: {nodeName: n1, volumes: [{name: a, gitRepo: {repository: /x}}]}\nspec: {}",
    "kind: Pod\nspec: {nodeName: n1, nodeName: '', volumes: [{name: a, gitRepo: {repository: /x}}]}",
    "kind: Pod\nspec: {nodeName: n1, volumes: [{name: a, gitRepo: {repository: /x}}]}\nkind: ConfigMap",
])  # fmt: skip
@pytest.mark.parametrize("listed", [False, True])
def test_a_key_written_twice_in_a_pod_settles_nothing(text: str, listed: bool) -> None:
    text = f"apiVersion: v1\nmetadata: {{name: web}}\n{text}\n"
    if listed:
        text = "apiVersion: v1\nkind: List\nitems:\n- " + text.strip().replace("\n", "\n  ")
    files = [("a", documents_from_objects([node(kubelet="v1.35.9")])), ("b", load_documents(text))]
    r = nodes.report(files, today=node_fixes.CHECKED)
    assert any("default/web writes a key twice" in x["what"] for x in r["notDetermined"]) and r["verdict"] != "ok"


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
    assert [(x["node"], x["inUse"]) for x in r["patchFirst"]] == [
        ("n2", ["CVE-2024-10220", "CVE-2025-1767"]),
        ("n1", []),
    ]
    assert "in use there: CVE-2024-10220, CVE-2025-1767" in nodes.text(r)
    keys = [f["acceptAs"] for f in r["findings"] if f["usedBy"] or f["id"] == "CVE-2025-1767"]
    assert not any(x["inUse"] for x in run(*objects, accept=keys)["patchFirst"])


def test_a_control_plane_node_stays_before_it() -> None:
    front = node("cp", "v1.30.1")
    front["metadata"]["labels"] = {"node-role.kubernetes.io/control-plane": ""}
    r = run(front, node("n1", "v1.30.1"), pod("x", "cp"), pod(git={"repository": ADDRESS}))
    assert [x["node"] for x in r["patchFirst"]] == ["cp", "n1"]


def test_a_name_with_something_invisible_is_accepted_as_it_is_printed() -> None:
    objects = [node(kubelet="v1.32.9"), pod("x\u202ey", git={"repository": ADDRESS})]
    key = by_id(run(*objects))["CVE-2025-1767"]["acceptAs"]
    assert "\u202e" not in key
    assert by_id(run(*objects, accept=[key]))["CVE-2025-1767"]["accepted"] is True


def test_without_a_pod_it_says_so() -> None:
    assert any("was not looked at" in x for x in run(node())["limits"])
    assert not any("was not looked at" in x for x in run(node(), pod())["limits"])
