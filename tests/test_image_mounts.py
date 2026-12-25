"""`kube-noob build fits` (G668): what a pod's mounts do to its image."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import fits
from kube_noob.build.mounts import contents
from tests.test_image_contents import Entry
from tests.test_image_fits import elf, ids, pod, run, said

Obj = dict[str, Any]
SCRIPT = "#!/bin/sh\nexec web\n"


def held(name: str = "conf", kind: str = "ConfigMap", **data: str) -> Obj:
    return {"apiVersion": "v1", "kind": kind, "metadata": {"name": name}, "data": data}


def with_volumes(command: list[str], *mounts: Obj, volumes: list[Obj], **more: Any) -> Obj:
    spec = {"volumes": volumes, "automountServiceAccountToken": False, **more.pop("spec", {})}
    return pod(command, spec=spec, volumeMounts=list(mounts), **more)


def at(path: str, name: str = "v", **more: Any) -> Obj:
    return {"name": name, "mountPath": path, **more}


EMPTY: Obj = {"name": "v", "emptyDir": {}}
CLAIM: Obj = {"name": "v", "persistentVolumeClaim": {"claimName": "c"}}
CONF: Obj = {"name": "v", "configMap": {"name": "conf"}}


def go(tmp_path: Path, o: Obj, *more: list[Entry], given: tuple[Obj, ...] = ()) -> Obj:
    from tests.test_image_contents import image
    from tests.test_image_fits import BASE

    layout = image(tmp_path / "img", BASE, *more)
    return fits.report(layout, [o, *given], ["registry.example.com/web:1.4"])


def opened(r: Obj) -> list[str]:
    return sorted(u["id"] for c in r["containers"] for u in c["notDetermined"])


def notes(r: Obj) -> str:
    return "\n".join(n for c in r["containers"] for n in c["notes"])


# -- does the container start ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mount", "volume", "found"),
    [
        (at("/etc/app.conf"), CONF, ["mount-kind"]),  # the whole ConfigMap, where the image has a file
        (at("/etc/app.conf", subPath="app.conf"), CONF, []),
        (at("/etc/app.conf", subPath="other.conf"), CONF, ["mount-kind", "mount-part-missing"]),
        (at("/new.conf", subPath="other.conf"), CONF, ["mount-part-missing"]),
        (at("/etc/app.d", subPath="app.conf"), CONF, ["mount-kind"]),  # a file, where the image has a directory
        (at("/etc/app.d"), CONF, []),
        (at("/etc/app.conf/more"), EMPTY, ["mount-blocked"]),
        (at("/etc/app.conf"), EMPTY, ["mount-kind"]),
        (at("/etc/app.conf"), CLAIM, ["mount-kind"]),
        (at("/etc/app.conf"), {"name": "v", "hostPath": {"path": "/x", "type": "Directory"}}, ["mount-kind"]),
        (at("/etc/app.conf"), {"name": "v", "hostPath": {"path": "/x", "type": "File"}}, []),
        (at("/etc/app.d"), {"name": "v", "hostPath": {"path": "/x", "type": "Socket"}}, ["mount-kind"]),
        (at("/"), EMPTY, ["mount-root"]),
        (at("/loop/x"), EMPTY, ["mount-loop"]),
        (at("/top"), EMPTY, ["mount-root"]),
        (at("etc/app.conf"), EMPTY, ["mount-kind"]),  # the kubelet puts a slash before it
    ],
)
def test_a_mount_and_the_image_have_to_go_together(tmp_path: Path, mount: Obj, volume: Obj, found: list[str]) -> None:
    more: list[Entry] = [("etc/app.conf", "a"), ("etc/app.d/x", "b"), ("loop", "-> /loop"), ("top", "-> /")]
    r = go(tmp_path, with_volumes(["web"], mount, volumes=[volume]), more, given=(held(**{"app.conf": "c"}),))
    assert ids(r) == found, said(r)
    assert fits.exit_code(r) == (1 if found else 0)


def test_a_host_path_without_a_type_on_a_file_is_open(tmp_path: Path) -> None:
    host: Obj = {"name": "v", "hostPath": {"path": "/x"}}
    r = go(tmp_path, with_volumes(["web"], at("/etc/app.conf"), volumes=[host]), [("etc/app.conf", "a")])
    assert (opened(r), fits.exit_code(r)) == (["mount-kind"], 5)
    r = go(tmp_path, with_volumes(["web"], at("/etc"), volumes=[host]))
    assert fits.exit_code(r) == 0 and "held to be a directory" in notes(r)


@pytest.mark.parametrize("place", ["proc", "sys", "dev"])
def test_the_nodes_own_mounts_need_a_directory(tmp_path: Path, place: str) -> None:
    r = go(tmp_path, with_volumes(["web"], volumes=[]), [(place, "a file")])
    assert ids(r) == [f"image-{place}"]
    r = go(tmp_path, with_volumes(["web"], volumes=[]), [(place, "-> /srv")])
    assert (ids(r), opened(r)) == (([], ["image-dev"]) if place == "dev" else ([f"image-{place}"], []))
    assert ("CVE-2019-19921" in said(r)) is (place == "proc")


def test_the_node_mounts_files_of_its_own_in_etc(tmp_path: Path) -> None:
    r = go(tmp_path, with_volumes(["web"], volumes=[]), [("etc/hosts/x", "a directory")])
    assert ids(r) == ["mount-kind"]
    r = go(tmp_path, with_volumes(["web"], at("/etc"), volumes=[CONF]), given=(held(a="b"),))
    assert opened(r) == ["mount-in-read-only"] * 3, "hosts, hostname and resolv.conf"
    assert go(tmp_path, with_volumes(["web"], at("/etc"), volumes=[EMPTY]))["verdict"] == "fits"


def test_a_mount_inside_a_read_only_one(tmp_path: Path) -> None:
    cache: Obj = {"name": "cache", "emptyDir": {}}
    o = with_volumes(["web"], at("/conf/cache", "cache"), at("/conf"), volumes=[CONF, cache])
    r = go(tmp_path, o, given=(held(a="b"),))
    assert opened(r) == ["mount-in-read-only"] and "unless" not in said(r)
    assert "unless it has /cache" in said(go(tmp_path, o)), "nobody gave the ConfigMap"
    o = with_volumes(["web"], at("/conf/cache", "cache"), at("/conf"), volumes=[EMPTY, cache])
    assert go(tmp_path, o)["verdict"] == "fits"
    o = with_volumes(["web"], at("/conf/cache", "cache"), at("/conf", readOnly=True), volumes=[EMPTY, cache])
    assert opened(go(tmp_path, o)) == ["mount-in-read-only"]


def test_proc_is_not_for_volumes(tmp_path: Path) -> None:
    more: list[Entry] = [("state", "-> /proc/sys")]
    assert opened(go(tmp_path, with_volumes(["web"], at("/state"), volumes=[EMPTY]), more)) == ["mount-proc"]
    assert opened(go(tmp_path, with_volumes(["web"], at("/proc/x"), volumes=[CLAIM]))) == ["mount-proc"]
    host: Obj = {"name": "v", "hostPath": {"path": "/proc"}}
    assert go(tmp_path, with_volumes(["web"], at("/proc"), volumes=[host]))["verdict"] == "fits"


def test_the_token_is_only_there_when_the_account_wants_one(tmp_path: Path) -> None:
    more: list[Entry] = [("var/run", "a file")]
    o = with_volumes(["web"], volumes=[], spec={"automountServiceAccountToken": True})
    assert ids(go(tmp_path, o, more)) == ["mount-blocked"]
    o = with_volumes(["web"], volumes=[], spec={"automountServiceAccountToken": None})
    assert (ids(go(tmp_path, o, more)), opened(go(tmp_path, o, more))) == ([], ["mount-blocked"])
    assert go(tmp_path, with_volumes(["web"], volumes=[]), more)["verdict"] == "fits"


# -- where it comes to lie ---------------------------------------------------------------------------------------------


def test_a_link_moves_a_mount(tmp_path: Path) -> None:
    more: list[Entry] = [("data", "-> /srv/data"), ("srv/data/a", "1"), ("srv/data/b", "2"), ("conf", "-> etc")]
    r = go(tmp_path, with_volumes(["web"], at("/data"), volumes=[CLAIM]), more)
    assert r["verdict"] == "fits"
    assert "comes to lie at /srv/data" in notes(r) and "hides 2 file(s)" in notes(r)
    r = go(tmp_path, with_volumes(["web"], at("/conf"), volumes=[CLAIM]), more)
    assert ids(r) == ["mount-moved"], "it takes the place of /etc"
    assert go(tmp_path, with_volumes(["web"], at("/bin"), volumes=[CLAIM]))["containers"][0]["findings"] == []


def test_a_link_to_nothing_depends_on_the_runtime(tmp_path: Path) -> None:
    more: list[Entry] = [("data", "-> /nowhere"), ("conf", "-> /nothing")]
    assert opened(go(tmp_path, with_volumes(["web"], at("/data"), volumes=[EMPTY]), more)) == ["mount-loose"]
    one = with_volumes(["web"], at("/conf", subPath="a"), volumes=[CONF])
    assert go(tmp_path, one, more, given=(held(a="b"),))["verdict"] == "fits", "a file is made there by both"
    inside = with_volumes(["web"], at("/conf/a", subPath="a"), volumes=[CONF])
    assert opened(go(tmp_path, inside, more, given=(held(a="b"),))) == ["mount-loose"]


def test_a_mount_hides_another_one_behind_a_link(tmp_path: Path) -> None:
    more: list[Entry] = [("data", "-> /srv/app/data"), ("srv/app/data/a", "1")]
    two: Obj = {"name": "app", "persistentVolumeClaim": {"claimName": "app"}}
    r = go(tmp_path, with_volumes(["web"], at("/srv/app", "app"), at("/data"), volumes=[EMPTY, two]), more)
    assert ids(r) == ["mount-hidden"], "/data has fewer parts and is mounted first, whatever the manifest's order"
    r = go(tmp_path, with_volumes(["web"], at("/srv/app", "app"), at("/srv/app/data"), volumes=[EMPTY, two]), more)
    assert r["verdict"] == "fits"
    r = go(tmp_path, with_volumes(["web"], at("/x", "app"), at("/x/"), volumes=[EMPTY, two]))
    assert ids(r) == ["mount-hidden"], "the API takes both"


def test_a_mount_hides_the_link_that_leads_to_it(tmp_path: Path) -> None:
    more: list[Entry] = [("srv/data", "-> /srv")]
    assert ids(go(tmp_path, with_volumes(["web"], at("/srv/data"), volumes=[EMPTY]), more)) == ["mount-hides-its-link"]


# -- the program and the volumes ---------------------------------------------------------------------------------------


def test_an_empty_volume_over_the_program(tmp_path: Path) -> None:
    app: list[Entry] = [("app/server", elf(), 0o755)]
    r = go(tmp_path, with_volumes(["/app/server"], at("/app"), volumes=[EMPTY]), app)
    assert ids(r) == ["command-hidden"] and "volume v is mounted over it" in said(r)
    r = go(tmp_path, with_volumes(["/app/gone"], at("/app"), volumes=[EMPTY]), app)
    assert ids(r) == ["command-missing"]
    init = [{"name": "copy", "image": "busybox", "volumeMounts": [at("/to")]}]
    r = go(tmp_path, with_volumes(["/app/server"], at("/app"), volumes=[EMPTY], spec={"initContainers": init}), app)
    assert (ids(r), opened(r)) == ([], ["command"]), "somebody else can have filled it"
    r = go(tmp_path, with_volumes(["/app/server"], at("/app"), volumes=[CLAIM]), app)
    assert (ids(r), opened(r)) == ([], ["command"])


def test_a_program_can_write_what_its_probe_runs(tmp_path: Path) -> None:
    probe = {"exec": {"command": ["/work/ready"]}}
    r = go(tmp_path, with_volumes(["web"], at("/work"), volumes=[EMPTY], readinessProbe=probe))
    assert (ids(r), opened(r)) == ([], ["readinessProbe"])


def test_an_empty_volume_over_the_loader(tmp_path: Path) -> None:
    r = go(tmp_path, with_volumes(["/usr/bin/dash"], at("/lib64"), volumes=[EMPTY]))
    assert ids(r) == ["command-hidden"]


@pytest.mark.parametrize(
    ("volume", "found"),
    [
        ({"defaultMode": 0o755}, []),
        ({}, ["command-denied"]),
        ({"defaultMode": 0o444}, ["command-denied"]),
        ({"items": [{"key": "run", "path": "run", "mode": 0o755}]}, []),
        ({"items": [{"key": "run", "path": "other"}], "defaultMode": 0o755}, ["command-missing"]),
    ],
)
def test_a_script_from_a_config_map(tmp_path: Path, volume: Obj, found: list[str]) -> None:
    o = with_volumes(["/scripts/run"], at("/scripts"), volumes=[{"name": "v", "configMap": {"name": "conf", **volume}}])
    r = go(tmp_path, o, given=(held(run=SCRIPT),))
    assert ids(r) == found, said(r)


def test_a_script_from_a_volume_is_read_like_any_other(tmp_path: Path) -> None:
    conf: Obj = {"name": "v", "configMap": {"name": "conf", "defaultMode": 0o755}}
    o = with_volumes(["/scripts/run"], at("/scripts"), volumes=[conf])
    assert ids(go(tmp_path, o, given=(held(run="#!/bin/bash\n"),))) == ["command-needs"]
    assert ids(go(tmp_path, o, given=(held(run="exec web\n"),))) == ["command-no-program"]
    assert ids(go(tmp_path, o, given=(held(run="#!/bin/sh\r\n"),))) == ["command-line-ends"]
    assert opened(go(tmp_path, o)) == ["command"], "the ConfigMap is not in the files"
    named = {"name": "v", "configMap": {"name": "conf", "items": [{"key": "run", "path": "run", "mode": 0o755}]}}
    assert opened(go(tmp_path, with_volumes(["/scripts/run"], at("/scripts"), volumes=[named]))) == ["command"]


def test_the_rights_of_a_volumes_file(tmp_path: Path) -> None:
    conf: Obj = {"name": "v", "configMap": {"name": "conf", "defaultMode": 0o550}}
    for group, found in ((None, ["command-denied"]), (2000, [])):
        inner = {"runAsUser": 1000, "runAsGroup": 1000, **({"fsGroup": group} if group else {})}
        o = with_volumes(["/s/run"], at("/s"), volumes=[conf], spec={"securityContext": inner})
        assert ids(go(tmp_path, o, given=(held(run=SCRIPT),))) == found, "the files are root's, or fsGroup's"


def test_what_a_projected_volume_holds(tmp_path: Path) -> None:
    sources: list[Obj] = [
        {"configMap": {"name": "conf"}},
        {"secret": {"name": "keys", "items": [{"key": "k", "path": "sub/k"}]}},
        {"serviceAccountToken": {"path": "token"}},
        {"downwardAPI": {"items": [{"path": "labels"}]}},
    ]
    volume: Obj = {"name": "v", "projected": {"sources": sources, "defaultMode": 0o755}}
    given = held(run=SCRIPT), held("keys", "Secret", k=base64.b64encode(SCRIPT.encode()).decode())
    for command, found in (("run", []), ("gone", ["command-missing"])):
        o = with_volumes([f"/s/{command}"], at("/s"), volumes=[volume])
        assert ids(go(tmp_path, o, given=given)) == found
    r = go(tmp_path, with_volumes(["/s/sub/k"], at("/s"), volumes=[volume]), given=given)
    assert opened(r) == ["command"] and "was not read" in said(r), "a Secret is not looked into"
    assert opened(go(tmp_path, with_volumes(["/s/token"], at("/s"), volumes=[volume]), given=given)) == ["command"]
    assert opened(go(tmp_path, with_volumes(["/s/gone"], at("/s"), volumes=[volume]))) == ["command"]


def test_a_layer_that_was_not_read_settles_nothing(tmp_path: Path) -> None:
    from tests.test_image_contents import image
    from tests.test_image_fits import BASE

    layout = image(tmp_path / "img", BASE, [("etc/app.conf", "a")])
    manifest = json.loads((layout / "index.json").read_text())["manifests"][0]["digest"].split(":")[1]
    first = json.loads((layout / "blobs/sha256" / manifest).read_text())["layers"][0]["digest"].split(":")[1]
    (layout / "blobs/sha256" / first).write_bytes(b"broken")
    o = with_volumes(["web"], at("/etc/app.conf"), volumes=[EMPTY])
    r = fits.report(layout, [o], ["registry.example.com/web:1.4"])
    assert not ids(r) and "mount-kind" in opened(r) and fits.exit_code(r) == 5


def test_no_secret_is_printed(tmp_path: Path) -> None:
    value = "#!/bin/hunter2-hunter2\n"
    volume: Obj = {"name": "v", "secret": {"secretName": "keys", "defaultMode": 0o755}}
    o = with_volumes(["/s/k"], at("/etc/passwd", subPath="k"), at("/s"), volumes=[volume])
    r = go(tmp_path, o, given=(held("keys", "Secret", k=base64.b64encode(value.encode()).decode()),))
    assert "hunter2" not in fits.text(r) and "hunter2" not in str(r)


def test_what_config_maps_and_secrets_hold() -> None:
    assert contents({"kind": "ConfigMap", "data": {"a": "1", "b": 2}, "binaryData": {"c": "Mg==", "d": "?"}}) == {
        "a": b"1", "b": None, "c": b"2", "d": None,
    }  # fmt: skip
    assert contents({"kind": "Secret", "data": {"a": "MQ=="}, "stringData": {"b": "2"}}) == {"a": None, "b": None}


@pytest.mark.parametrize(
    "spec",
    [
        {"volumes": "x"}, {"volumes": [None, {"name": "v", "configMap": []}]},
        {"volumes": [{"name": "v", "projected": {"sources": [None, {"configMap": 3}]}}]},
        {"volumes": [{"name": "v"}], "initContainers": [3]},
        {"volumes": [{"name": "v", "configMap": {"name": "conf", "items": [{"key": 1, "path": None, "mode": "x"}]}}]},
    ],
)  # fmt: skip
def test_odd_volumes_break_nothing(tmp_path: Path, spec: Obj) -> None:
    mounts = [at("/s", subPath="../.."), at("/t", subPathExpr="$(X)"), {"mountPath": 3}, None, at("//a//./b/../c")]
    r = run(tmp_path, pod(["web"], spec=spec, volumeMounts=mounts))
    assert fits.exit_code(r) in (0, 1, 5) and fits.text(r)
