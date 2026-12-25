"""`kube-noob build fits` (G668): what a pod's mounts do to its image."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import fits, oci
from kube_noob.build.mounts import View, contents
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


def go(tmp_path: Path, o: Obj, *more: list[Entry], given: tuple[Obj, ...] = (), **config: Any) -> Obj:
    from tests.test_image_contents import image
    from tests.test_image_fits import BASE

    layout = image(tmp_path / "img", BASE, *more, **config)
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
    assert go(tmp_path, o, given=(held(a="b"),))["verdict"] == "fits", "the kubelet makes a directory for it"
    assert go(tmp_path, o)["verdict"] == "fits", "and does so whatever the ConfigMap holds"
    part = with_volumes(["web"], at("/conf"), at("/conf/a.conf", subPath="a"), volumes=[CONF])
    r = go(tmp_path, part, given=(held(a="b"),))
    assert ids(r) == ["mount-kind"] and "the kubelet makes a directory" in said(r), "also where a file is wanted"
    claim: Obj = {"name": "v", "persistentVolumeClaim": {"claimName": "c", "readOnly": True}}
    o = with_volumes(["web"], at("/conf/cache", "cache"), at("/conf"), volumes=[claim, cache])
    assert opened(go(tmp_path, o)) == ["mount-in-read-only"] and "unless it has /cache" in said(go(tmp_path, o))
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
    def keys(o: Obj) -> tuple[Obj, bool]:
        held = contents(o, lambda data: data)
        return dict(held.keys), held.whole

    assert keys({"kind": "ConfigMap", "data": {"a": "1", "b": 2}, "binaryData": {"c": "Mg==", "d": "?"}}) == (
        {"a": b"1", "b": None, "c": b"2", "d": None}, True,
    )  # fmt: skip
    assert keys({"kind": "Secret", "data": {"a": "MQ=="}, "stringData": {"b": "2"}}) == ({"a": None, "b": None}, True)
    assert keys({"kind": "ConfigMap"}) == ({}, False), "somebody else fills it, or it is of no use"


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


# -- what an independent review found ----------------------------------------------------------------------------------


def test_an_init_container_can_have_written_the_file(tmp_path: Path) -> None:
    init = [{"name": "render", "image": "busybox", "volumeMounts": [at("/to")]}]
    more: list[Entry] = [("etc/app.conf", "a")]
    o = with_volumes(["/tool"], at("/etc/app.conf", subPath="app.conf"), at("/tool", subPath="tool"), volumes=[EMPTY],
                     spec={"initContainers": init})  # fmt: skip
    r = go(tmp_path, o, more)
    assert (ids(r), fits.exit_code(r)) == ([], 5) and "from an init container" in notes(r)
    alone = with_volumes(["web"], at("/etc/app.conf", subPath="app.conf"), volumes=[EMPTY])
    assert ids(go(tmp_path, alone, more)) == ["mount-kind"], "nobody else has it, so the kubelet makes a directory"


def test_the_volumes_an_image_declares(tmp_path: Path) -> None:
    volumes: Any = {"Volumes": {"/app/bin": {}}}
    app: list[Entry] = [("app/bin/server", elf(), 0o755)]
    assert go(tmp_path, with_volumes(["/app/bin/server"], volumes=[]), app, **volumes)["verdict"] == "fits"
    r = go(tmp_path, with_volumes(["/app/bin/server"], at("/app"), volumes=[EMPTY]), app, **volumes)
    assert (ids(r), opened(r)) == ([], ["command"]), "containerd puts the image's copy there"
    r = go(tmp_path, with_volumes(["web"], at("/app"), volumes=[CLAIM]), app, **volumes)
    assert opened(r) == ["image-volume"] and "is gone with the container" in said(r)
    r = go(tmp_path, with_volumes(["web"], at("/app"), volumes=[EMPTY]), app, **volumes)
    assert r["verdict"] == "fits" and "a VOLUME of the image in volume v" in notes(r), "both are gone with the pod"
    r = go(tmp_path, with_volumes(["web"], at("/app"), volumes=[CONF]), app, given=(held(a="b"),), **volumes)
    assert opened(r) == ["image-volume"] and "is read-only" in said(r)
    r = go(tmp_path, with_volumes(["web"], at("/app/bin"), volumes=[CLAIM]), app, **volumes)
    assert r["verdict"] == "fits", "the pod's own takes its place"
    r = go(tmp_path, with_volumes(["web"], at("/app/bin/data"), volumes=[CLAIM]), app, **volumes)
    assert r["verdict"] == "fits"
    behind: Any = {"Volumes": {"/data": {}}}
    r = go(tmp_path, with_volumes(["web"], at("/srv"), volumes=[CLAIM]), [("data", "-> /srv")], **behind)
    assert opened(r) == ["image-volume"]


def test_only_proc_itself_goes_to_proc(tmp_path: Path) -> None:
    host: Obj = {"name": "v", "hostPath": {"path": "/proc/sys/net"}}
    r = go(tmp_path, with_volumes(["web"], at("/proc/sys/net"), volumes=[host]))
    assert opened(r) == ["mount-proc"]
    assert ids(go(tmp_path, with_volumes(["web"], at("/proc/cpuinfo"), volumes=[EMPTY]))) == ["mount-kind"]


@pytest.mark.parametrize(
    "volume",
    [
        {"persistentVolumeClaim": {"claimName": "c", "readOnly": True}},
        {"csi": {"driver": "secrets-store.csi.k8s.io", "readOnly": True}},
        {"nfs": {"server": "nfs", "path": "/", "readOnly": True}},
    ],
)
def test_a_volume_can_be_read_only_by_itself(tmp_path: Path, volume: Obj) -> None:
    more: Obj = {"name": "more", "emptyDir": {}}
    o = with_volumes(["web"], at("/d"), at("/d/x", "more"), volumes=[{"name": "v", **volume}, more])
    r = go(tmp_path, o)
    assert opened(r) == ["mount-in-read-only"] and "where the node can write to it" in said(r)


def test_the_termination_log_is_a_mount_too(tmp_path: Path) -> None:
    assert ids(go(tmp_path, with_volumes(["web"], volumes=[], terminationMessagePath="/srv"))) == ["mount-kind"]
    o = with_volumes(["web"], at("/conf"), volumes=[CONF], terminationMessagePath="/conf/term")
    assert opened(go(tmp_path, o, given=(held(a="b"),))) == ["mount-in-read-only"]
    dev: Obj = {"name": "v", "hostPath": {"path": "/dev"}}
    assert opened(go(tmp_path, with_volumes(["web"], at("/dev", readOnly=True), volumes=[dev]))) == [
        "mount-in-read-only"
    ]
    assert go(tmp_path, with_volumes(["web"], at("/dev"), volumes=[dev]))["verdict"] == "fits"


def test_a_key_that_is_not_there(tmp_path: Path) -> None:
    items = [{"key": "gone", "path": "a.conf"}]
    file: list[Entry] = [("etc/a.conf", "x")]

    def ask(given: tuple[Obj, ...], **more: Any) -> Obj:
        volume: Obj = {"name": "v", "configMap": {"name": "conf", "items": items, **more}}
        return go(
            tmp_path, with_volumes(["web"], at("/etc/a.conf", subPath="a.conf"), volumes=[volume]), file, given=given
        )

    r = ask((held(a="b"),))
    assert "mount-no-such-key" in ids(r) and fits.exit_code(r) == 1
    assert ids(ask((held(gone="b"),))) == [] and ask((held(gone="b"),))["verdict"] == "fits"
    assert opened(ask((), optional=True)) == ["mount-kind"], "it may not be there, and then it is a directory"
    assert ids(ask((held(a="b"),), optional=True)) == ["mount-kind", "mount-part-missing"]


def test_a_part_that_is_not_in_the_files_is_open_over_a_file(tmp_path: Path) -> None:
    o = with_volumes(["web"], at("/etc/a.conf", subPath="a.conf"), volumes=[CONF])
    r = go(tmp_path, o, [("etc/a.conf", "x")])
    assert opened(r) == ["mount-kind"] and "ConfigMap conf is held to have what is mounted of it" in notes(r)
    assert go(tmp_path, o)["verdict"] == "fits"


@pytest.mark.parametrize("mode", ["0o755", "0755", 755, -1, True, [1]])
def test_a_mode_that_is_no_number_is_open(tmp_path: Path, mode: object) -> None:
    volume: Obj = {"name": "v", "configMap": {"name": "conf", "defaultMode": mode}}
    r = go(tmp_path, with_volumes(["/s/run"], at("/s"), volumes=[volume]), given=(held(run=SCRIPT),))
    assert (ids(r), opened(r)) == ([], ["command", "mount-mode"])


def test_a_file_at_a_link_that_does_not_go_up(tmp_path: Path) -> None:
    given = (held(a="b"),)
    o = with_volumes(["web"], at("/etc/app.conf", subPath="a"), volumes=[CONF])
    assert opened(go(tmp_path, o, [("etc/app.conf", "-> app.conf.default")], given=given)) == ["mount-loose"]
    assert go(tmp_path, o, [("etc/app.conf", "-> ../run/app.conf")], given=given)["verdict"] == "fits"
    o = with_volumes(["web"], at("/opt/x/app.conf", subPath="a"), volumes=[CONF])
    assert opened(go(tmp_path, o, [("opt/x/app.conf", "-> ../app.conf")], given=given)) == ["mount-loose"]


def test_the_links_of_the_kubelet_are_known(tmp_path: Path) -> None:
    conf: Obj = {"name": "v", "configMap": {"name": "conf", "defaultMode": 0o755}}
    given = (held(run=SCRIPT),)
    assert go(tmp_path, with_volumes(["/s/..data/run"], at("/s"), volumes=[conf]), given=given)["verdict"] == "fits"
    o = with_volumes(["web"], at("/etc/passwd", subPath="..data/run"), volumes=[conf])
    assert go(tmp_path, o, given=given)["verdict"] == "fits"


def test_the_nodes_own_directories_are_there(tmp_path: Path) -> None:
    def host(name: str, path: str) -> Obj:
        return {"name": name, "hostPath": {"path": path, "type": "Directory"}}

    o = with_volumes(["web"], at("/sys/fs/bpf"), volumes=[host("v", "/sys/fs/bpf")])
    assert go(tmp_path, o)["verdict"] == "fits"
    o = with_volumes(["web"], at("/sys/fs/bpf"), volumes=[host("v", "/var/bpf")])
    assert opened(go(tmp_path, o)) == ["mount-in-sys"]
    logs = [host("v", "/var/log"), host("pods", "/var/log/pods")]
    o = with_volumes(["web"], at("/logs", readOnly=True), at("/logs/pods", "pods"), volumes=logs)
    assert go(tmp_path, o)["verdict"] == "fits"
    o = with_volumes(["web"], at("/logs", readOnly=True), at("/logs/other", "pods"), volumes=logs)
    assert opened(go(tmp_path, o)) == ["mount-in-read-only"]


def test_what_a_claim_may_hold_is_told(tmp_path: Path) -> None:
    o = with_volumes(["web"], at("/d"), at("/d/x", "more"), volumes=[CLAIM, {"name": "more", "emptyDir": {}}])
    r = go(tmp_path, o)
    assert r["verdict"] == "fits" and "is held to have no file where another volume is mounted in it: /d/x" in notes(r)


def test_a_source_that_is_null_is_no_source(tmp_path: Path) -> None:
    volume: Obj = {"name": "v", "emptyDir": None, "configMap": {"name": "conf", "defaultMode": 0o755}}
    r = go(tmp_path, with_volumes(["/s/run"], at("/s"), volumes=[volume]), given=(held(run=SCRIPT),))
    assert r["verdict"] == "fits"


def test_many_mounts_at_one_place_are_told_once_each(tmp_path: Path) -> None:
    many = 300
    volumes = [{"name": f"v{i}", "emptyDir": {}} for i in range(many)]
    r = go(tmp_path, with_volumes(["web"], *(at("/x", f"v{i}") for i in range(many)), volumes=volumes))
    assert ids(r) == ["mount-hidden"] * (many - 1)


def test_paths_that_take_too_long(tmp_path: Path) -> None:
    r = go(tmp_path, with_volumes(["web"], at("/x" * 5000), volumes=[EMPTY]))
    assert opened(r) == ["mount-path"]
    fs = oci.ImageFiles("m", frozenset(), (), (), dirs={"a"})
    view = View(fs, {"a"}, [], [100])
    with pytest.raises(oci.LayoutError, match="too long"):
        view.walk("a/../" * 100)


@pytest.mark.parametrize("path", ["/etc/x.conf", "/etc/x.conf/y", "/loop", "/", "/proc/x", "/sys/x"])
def test_a_declared_volume_that_cannot_be(tmp_path: Path, path: str) -> None:
    more: list[Entry] = [("etc/x.conf", "a"), ("loop", "-> /loop")]
    declared: Any = {"Volumes": {path: {}}}
    r = go(tmp_path, with_volumes(["web"], volumes=[]), more, **declared)
    assert opened(r) == ["image-volume"] and "does not start the container" in said(r)


@pytest.mark.parametrize(
    ("kind", "more"),
    [
        ("ConfigMap", {"metadata": {"labels": {"config.openshift.io/inject-trusted-cabundle": "true"}}}),
        ("ConfigMap", {"metadata": {"annotations": {"service.beta.openshift.io/inject-cabundle": "true"}}}),
        ("Secret", {"type": "kubernetes.io/service-account-token"}),
        ("Secret", {"metadata": {"annotations": {"cert-manager.io/certificate-name": "web"}}, "data": {"a": "MQ=="}}),
    ],
)
def test_what_a_controller_fills_in_may_have_more_keys(tmp_path: Path, kind: str, more: Obj) -> None:
    meta = {"name": "conf", **more.get("metadata", {})}
    given = ({"apiVersion": "v1", "kind": kind, **more, "metadata": meta},)
    source: Obj = {"name": "conf"} if kind == "ConfigMap" else {"secretName": "conf"}
    field = "configMap" if kind == "ConfigMap" else "secret"
    items = [{"key": "ca.crt", "path": "tls.pem"}]
    volume: Obj = {"name": "v", field: {**source, "items": items}}
    r = go(tmp_path, with_volumes(["web"], at("/ca"), volumes=[volume]), given=given)
    assert r["verdict"] == "fits" and "is held to have a key that the files do not show: ca.crt" in notes(r)
    part = with_volumes(["web"], at("/etc/ca.crt", subPath="ca.crt"), volumes=[{"name": "v", field: source}])
    r = go(tmp_path, part, given=given)
    assert r["verdict"] == "fits" and "is held to have what is mounted of it" in notes(r)
    assert opened(go(tmp_path, part, [("etc/ca.crt", "x")], given=given)) == ["mount-kind"]


def test_two_of_one_name_leave_what_both_say(tmp_path: Path) -> None:
    volume: Obj = {"name": "v", "configMap": {"name": "conf", "items": [{"key": "a.conf", "path": "a.conf"}]}}
    o = with_volumes(["/x/a.conf"], at("/x"), volumes=[volume])
    dev, prod = held(**{"a.conf": "1", "same": "3"}), held(**{"b.conf": "2", "same": "3"})
    first, second = go(tmp_path, o, given=(dev, prod)), go(tmp_path, o, given=(prod, dev))
    assert (ids(first), opened(first)) == ([], ["command"]) and said(first) == said(second)
    assert "ConfigMap conf is held to have a key that the files do not show: a.conf" in notes(first)
    assert ids(go(tmp_path, o, given=(prod, prod))) == ["mount-no-such-key"], "the same one twice"


def test_the_nodes_root_has_what_is_in_it(tmp_path: Path) -> None:
    def host(name: str, path: str) -> Obj:
        return {"name": name, "hostPath": {"path": path, "type": "Directory"}}

    volumes = [host("v", "/"), host("log", "/var/log"), host("sys", "/sys")]
    o = with_volumes(["web"], at("/host", readOnly=True), at("/host/var/log", "log"), at("/host/sys", "sys"),
                     volumes=volumes)  # fmt: skip
    assert go(tmp_path, o)["verdict"] == "fits"
    logs = [host("v", "/var/log"), host("pods", "/var/log/pods")]
    o = with_volumes(["web"], at("/var/log", subPathExpr="$(NODE)", readOnly=True), at("/var/log/pods", "pods"),
                     volumes=logs)  # fmt: skip
    assert opened(go(tmp_path, o)) == ["mount-in-read-only"]


def test_a_volume_is_read_once_for_all_containers(tmp_path: Path) -> None:
    """Thousands of keys, mounted often: this took minutes when each mount made its own copy."""
    big = held(**{f"k{i}": "x" for i in range(5_000)})
    boxes = [
        {"name": f"c{i}", "image": "registry.example.com/web:1.4", "command": ["web"],
         "volumeMounts": [at(f"/m{j}", subPath=f"k{j}") for j in range(20)]}
        for i in range(50)
    ]  # fmt: skip
    o = with_volumes(["web"], volumes=[CONF])
    o["spec"]["containers"] = boxes
    r = go(tmp_path, o, given=(big,))
    assert r["verdict"] == "fits" and len(r["containers"]) == 50


def test_guesses_are_told_once(tmp_path: Path) -> None:
    init = [{"name": "copy", "image": "registry.example.com/web:1.4", "command": ["web"],
             "volumeMounts": [at("/to", subPath="a")]}]  # fmt: skip
    parts = [at(f"/new/{p}", subPath=p) for p in "abcdefg"]
    r = go(tmp_path, with_volumes(["web"], *parts, volumes=[EMPTY], spec={"initContainers": init}))
    said_of = {c["container"].split()[-1]: c["notes"] for c in r["containers"]}
    assert said_of == {
        "copy": [],
        "c": [
            "volume v is held to have what is mounted of it, from an init container: a, b, c, d, e and 2 more",
        ],
    }


def test_a_declared_volume_the_node_has(tmp_path: Path) -> None:
    """`VOLUME /sys/fs/cgroup` is what images with systemd say, and they start."""
    declared: Any = {"Volumes": {"/sys/fs/cgroup": {}}}
    assert go(tmp_path, with_volumes(["web"], volumes=[]), **declared)["verdict"] == "fits"
    declared = {"Volumes": {"/sys/fs/bpf": {}}}
    r = go(tmp_path, with_volumes(["web"], volumes=[]), **declared)
    assert opened(r) == ["image-volume"] and "unless the node has /sys/fs/bpf" in said(r)


def test_an_item_with_a_very_deep_path_is_open(tmp_path: Path) -> None:
    items = [{"key": "run", "path": "a/" * 500 + "x"}]
    volume: Obj = {"name": "v", "configMap": {"name": "conf", "items": items}}
    r = go(tmp_path, with_volumes(["/s/run"], at("/s"), volumes=[volume]), given=(held(run=SCRIPT),))
    assert opened(r) == ["command"]


def test_the_kubelets_directories_take_the_place_of_a_key(tmp_path: Path) -> None:
    """Both seen on real nodes: a volume over a key of a ConfigMap starts, and a file over one does not."""
    given = (held(a="b", run=SCRIPT),)
    more: Obj = {"name": "more", "emptyDir": {}}
    o = with_volumes(["web"], at("/conf"), at("/conf/a", "more"), volumes=[CONF, more])
    assert go(tmp_path, o, given=given)["verdict"] == "fits"
    o = with_volumes(["web"], at("/conf"), at("/conf/a", subPath="run"), volumes=[CONF])
    assert ids(go(tmp_path, o, given=given)) == ["mount-kind"]
    items = [{"key": "run", "path": "d/run", "mode": 0o755}]
    deep: Obj = {"name": "v", "configMap": {"name": "conf", "items": items}}
    for inside, found in (("/conf/e/x", []), ("/conf/d/x", ["command-missing"])):
        o = with_volumes(["/conf/d/run"], at("/conf"), at(inside, "more"), volumes=[deep, more])
        assert ids(go(tmp_path, o, given=given)) == found


def test_what_nobody_knows_inside_a_config_map_is_open(tmp_path: Path) -> None:
    """The kubelet makes a directory for whatever is mounted there, so it says nothing of what that is."""
    secret: Obj = {"name": "s", "secret": {"secretName": "app"}}
    o = with_volumes(["web"], at("/etc/app"), at("/etc/app/secret.yaml", "s", subPath="secret.yaml"),
                     volumes=[CONF, secret])  # fmt: skip
    assert opened(go(tmp_path, o)) == ["mount-kind"]
    host: Obj = {"name": "s", "hostPath": {"path": "/etc/ssl/ca.crt"}}
    o = with_volumes(["web"], at("/etc/app"), at("/etc/app/ca.crt", "s"), volumes=[CONF, host])
    assert opened(go(tmp_path, o)) == ["mount-kind"]


def test_a_key_that_a_directory_replaces_is_told(tmp_path: Path) -> None:
    given = (held(a="b", run=SCRIPT),)
    more: Obj = {"name": "more", "emptyDir": {}}
    o = with_volumes(["web"], at("/conf"), at("/conf/a", "more"), volumes=[CONF, more])
    r = go(tmp_path, o, given=given)
    assert r["verdict"] == "fits" and "the kubelet makes a directory there: a" in notes(r)
    o = with_volumes(["web"], at("/conf"), at("/conf/a", subPath="a"), volumes=[CONF])
    assert ids(go(tmp_path, o, given=given)) == ["mount-part-missing"]
    o = with_volumes(["web"], at("/x", subPath="run/x"), volumes=[CONF])
    r = go(tmp_path, o, given=given)
    assert ids(r) == ["mount-part-missing"] and "is a file: the container never starts" in said(r)


def test_paths_are_compared_as_they_are_written(tmp_path: Path) -> None:
    more: Obj = {"name": "more", "emptyDir": {}}
    given = (held(a="b"),)
    for outer, inner, open_ in (("conf", "/conf/c", True), ("conf", "conf/c", False), ("/conf//", "/conf/./c/", False)):
        o = with_volumes(["web"], at(outer), at(inner, "more"), volumes=[CONF, more])
        assert opened(go(tmp_path, o, given=given)) == ["mount-in-read-only"] * open_


def test_a_volume_at_a_link_is_there_for_what_is_in_it(tmp_path: Path) -> None:
    """An agent with the node's /var/run, in an image where that is a link, and the account's token below it."""
    more: list[Entry] = [("var/run", "-> /run"), ("run/x", "")]
    host: Obj = {"name": "v", "hostPath": {"path": "/var/run"}}
    o = with_volumes(["web"], at("/var/run"), volumes=[host], spec={"automountServiceAccountToken": True})
    assert go(tmp_path, o, more)["verdict"] == "fits"
