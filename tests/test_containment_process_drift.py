"""What ran in each reviewed pod, against its image and its manifest (G515).

Tetragon records every exec in every pod (`process_exec`); kube-noob used to count those and drop them. They are now
a ledger per pod, container and binary, held to what the pod was meant to run: the manifest's command, probes and
hooks, and -- with `--image-layout` -- every file in the image. The rules this file holds:

- **Only the entrypoint ran: nothing changes.** The negative control comes first.
- **Drift takes RC-1 away, and never proves a path**: a binary not in the image, one run from a writable path or from
  memory, a shell in a read-only or shell-less container, a pod that ran another image than the pinned digest.
- **What cannot be compared is listed, never a pass**: a tag-only image, a shell in an ordinary image, a workload
  with no process seen while other pods have some.
- **The image's filesystem is the final one**: whiteouts honoured, links followed; one it could not read whole
  proves no absence.
"""

from __future__ import annotations

import copy
import io
import json
import random
import tarfile
from pathlib import Path
from typing import Any

import pytest

from kube_noob.build import oci
from kube_noob.containment import assess, html, processes, profile, sensors
from tests.containment_as_read import as_read
from tests.test_build import _blob
from tests.test_containment_sideways import ALL, BASE, NS, RESTRICTED, _dep

Doc = dict[str, Any]
POD = "web-5d8f-x7k2q"
WEB = "Deployment/shop/web"
#: A read-only root, and the runtime as the parent of a probe's, a hook's or the entrypoint's exec.
RO: Doc = {"securityContext": {**RESTRICTED, "readOnlyRootFilesystem": True}}
RUNC = "/usr/bin/runc"
#: (name, kind, payload): kind "f" a file (payload: mode), "l" a symlink (payload: target), "d" a directory.
Entry = tuple[str, str, Any]


def _layer(entries: list[Entry]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            info.mtime = 0
            if kind == "l":
                info.type, info.linkname = tarfile.SYMTYPE, payload
                tar.addfile(info)
            elif kind == "d":
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                data = b"\x7fELF"
                info.size, info.mode = len(data), payload
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _layout(root: Path, layers: list[list[Entry]], entrypoint: list[str] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    descs = []
    for entries in layers:
        data = _layer(entries)
        descs.append({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": _blob(root, data)})
    config = {"architecture": "amd64", "os": "linux", "config": {"Entrypoint": entrypoint or ["/app/server"]}}
    cdata = json.dumps(config).encode()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": _blob(root, cdata)},
        "layers": descs,
    }
    mdata = json.dumps(manifest).encode()
    index = {"schemaVersion": 2, "manifests": [{"mediaType": manifest["mediaType"], "digest": _blob(root, mdata)}]}
    (root / "index.json").write_text(json.dumps(index))
    return root


#: An ordinary image: a shell, coreutils and the server, /bin a link to /usr/bin as a merged-/usr distribution has it.
NORMAL: list[Entry] = [
    ("usr/bin/sh", "f", 0o755),
    ("usr/bin/cat", "f", 0o755),
    ("bin", "l", "usr/bin"),
    ("app/server", "f", 0o755),
]
#: A distroless image: the server and nothing to run it with.
DISTROLESS: list[Entry] = [("app/server", "f", 0o755), ("etc/passwd", "f", 0o644)]


def _image(tmp_path: Path, layers: list[list[Entry]] | None = None, name: str = "img") -> oci.ImageFiles:
    (view,) = oci.filesystems(_layout(tmp_path / name, layers or [NORMAL]))
    return view


def _exec(
    binary: str,
    *,
    pod: str = POD,
    container: str = "a",
    image_id: str = "",
    at: str = "2026-12-08T11:00:00Z",
    args: str = "",
    parent: str = "/app/server",
    **process: Any,
) -> Doc:
    return {
        "process_exec": {
            "process": {
                "binary": binary,
                "arguments": args,
                "start_time": at,
                "pod": {
                    "namespace": NS,
                    "name": pod,
                    "container": {"name": container, "image": {"id": image_id, "name": "example.invalid/app:1"}},
                },
                **process,
            },
            "parent": {"binary": parent},
        },
        "node_name": "n1",
        "time": at,
    }


def _docs(
    image: str, container: Doc | None = None, spec: Doc | None = None, more: list[Doc] | None = None
) -> list[Doc]:
    c: Doc = {"image": image, "command": ["/app/server"], **(container or {})}
    return [_dep(container=c, spec=spec), *BASE, *(more or [])]


def _run(events: list[Doc] | None, docs: list[Doc], images: list[oci.ImageFiles] | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events) if events is not None else None
    return as_read(copy.deepcopy(docs), profile.Profile(ALL), input_digest="d" * 64, sensors=read, images=images)


def _web(report: Doc, ref: str = WEB) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == ref]
    return dict(found)


def _ran(report: Doc, ref: str = WEB) -> Doc:
    (found,) = [w for w in report["sensors"]["processes"]["workloads"] if w["workload"] == ref]
    return dict(found)


def _kinds(report: Doc, ref: str = WEB, *, deciding: bool | None = None) -> list[str]:
    return sorted({d["kind"] for d in _ran(report, ref)["drift"] if deciding is None or d["decides"] is deciding})


@pytest.fixture
def img(tmp_path: Path) -> oci.ImageFiles:
    return _image(tmp_path)


def _pinned(img: oci.ImageFiles) -> str:
    return f"example.invalid/app@{img.manifest}"


# ------------------------------------------------------------------------------------------- the negative control


def test_only_the_entrypoint_ran_so_nothing_changes(img: oci.ImageFiles) -> None:
    docs = _docs(_pinned(img))
    before = _run(None, docs)
    after = _run([_exec("/app/server", image_id=_pinned(img), parent="/usr/bin/containerd-shim")], docs, [img])
    assert _web(before)["verdict"] == "contained"
    assert _web(after)["verdict"] == "contained" and after["verdict"] == before["verdict"]
    assert _web(after)["objectives"] == _web(before)["objectives"]
    ran = _ran(after)
    assert ran["drift"] == []
    assert [(b["path"], b["from"], b["count"]) for b in ran["binaries"]] == [("/app/server", "the entrypoint", 1)]
    assert after["sensors"]["processes"]["imageLayouts"][0]["matched"] is True
    assert after["sensors"]["reasons"] == []


def test_a_probe_and_a_file_in_the_image_are_accounted_for(img: oci.ImageFiles) -> None:
    probe = {"livenessProbe": {"exec": {"command": ["cat", "/tmp/healthy"]}}}
    docs = _docs(_pinned(img), container=probe)
    report = _run([_exec("/usr/bin/cat", args="/tmp/healthy", image_id=_pinned(img), parent=RUNC)], docs, [img])
    assert _web(report)["verdict"] == "contained"
    assert [b["from"] for b in _ran(report)["binaries"]] == ["a probe"]
    # The same file run by the application is not the probe's exec, whatever its name.
    other = _run([_exec("/usr/bin/cat", args="/etc/shadow", image_id=_pinned(img))], docs, [img])
    assert [b["from"] for b in _ran(other)["binaries"]] == ["a path in the image (content not compared)"]


# --------------------------------------------------------------------------------------------- drift that decides


def test_a_binary_run_from_tmp_takes_rc1_away(img: oci.ImageFiles) -> None:
    report = _run([_exec("/tmp/xmrig", image_id=_pinned(img))], _docs(_pinned(img)))
    assert _web(report)["verdict"] == "undetermined"
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    assert "writable-path" in _kinds(report, deciding=True)
    assert any("/tmp/xmrig" in s["path"] for s in _web(report)["ledger"]["supply"])


def test_a_binary_run_from_an_emptydir_mount_takes_rc1_away(img: oci.ImageFiles) -> None:
    spec = {"volumes": [{"name": "scratch", "emptyDir": {}}]}
    container = {"volumeMounts": [{"name": "scratch", "mountPath": "/work/"}]}
    report = _run([_exec("/work/payload", image_id=_pinned(img))], _docs(_pinned(img), container, spec))
    assert _kinds(report, deciding=True) == ["writable-path"]
    assert _web(report)["verdict"] == "undetermined"


def test_a_fileless_binary_takes_rc1_away(img: oci.ImageFiles) -> None:
    props = {"binary_properties": {"file": {"inode": {"number": 7, "links": 0}, "path": "memfd:x (deleted)"}}}
    report = _run([_exec("/memfd:x (deleted)", image_id=_pinned(img), **props)], _docs(_pinned(img)))
    assert "fileless" in _kinds(report, deciding=True)


def test_a_binary_the_image_does_not_hold_takes_rc1_away_only_with_the_layout(img: oci.ImageFiles) -> None:
    events = [_exec("/usr/local/bin/kubectl", image_id=_pinned(img))]
    without = _run(events, _docs(_pinned(img)))
    assert _web(without)["verdict"] == "contained"
    assert [b["from"] for b in _ran(without)["binaries"]] == ["not compared"]
    with_layout = _run(events, _docs(_pinned(img)), [img])
    assert _kinds(with_layout, deciding=True) == ["not-in-image"]
    assert _web(with_layout)["verdict"] == "undetermined"
    assert [b["from"] for b in _ran(with_layout)["binaries"]] == ["not in the image"]


def test_a_binary_through_a_link_in_the_image_is_in_it(img: oci.ImageFiles) -> None:
    ro = {"securityContext": {**RESTRICTED, "readOnlyRootFilesystem": True}}
    report = _run([_exec("/bin/cat", image_id=_pinned(img))], _docs(_pinned(img), ro), [img])
    assert _ran(report)["binaries"][0]["from"] == "the image"
    assert _web(report)["verdict"] == "contained"


def test_a_path_in_the_image_of_a_writable_root_is_not_read_as_the_image(img: oci.ImageFiles) -> None:
    """rt21 M6: the file at an image path may have been overwritten when the root is writable."""
    report = _run([_exec("/usr/bin/cat", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert _ran(report)["binaries"][0]["from"] == "a path in the image (content not compared)"
    assert _web(report)["verdict"] == "contained"


def test_a_shell_in_a_distroless_image_takes_rc1_away(tmp_path: Path) -> None:
    image = _image(tmp_path, [DISTROLESS])
    report = _run([_exec("/bin/sh", image_id=_pinned(image))], _docs(_pinned(image)), [image])
    shells = [d for d in _ran(report)["drift"] if d["kind"] == "shell-or-tool"]
    assert shells and shells[0]["decides"] is True and "no shell" in shells[0]["what"]
    assert _web(report)["verdict"] == "undetermined"


def test_a_shell_in_a_read_only_container_takes_rc1_away(img: oci.ImageFiles) -> None:
    ro = {"securityContext": {**_dep()["spec"]["template"]["spec"]["containers"][0]["securityContext"]}}
    ro["securityContext"]["readOnlyRootFilesystem"] = True
    report = _run([_exec("/usr/bin/sh", image_id=_pinned(img))], _docs(_pinned(img), ro), [img])
    assert _kinds(report, deciding=True) == ["shell-or-tool"]
    assert _web(report)["verdict"] == "undetermined"


def test_a_shell_in_an_ordinary_image_is_listed_and_changes_nothing(img: oci.ImageFiles) -> None:
    events = [_exec("/usr/bin/sh", image_id=_pinned(img)), _exec("/usr/bin/curl", image_id=_pinned(img))]
    report = _run(events, _docs(_pinned(img)))
    assert _kinds(report, deciding=False) == ["shell-or-tool"]
    assert _kinds(report, deciding=True) == []
    assert _web(report)["verdict"] == "contained"


def test_a_shell_is_expected_only_as_the_entrypoint_scripts_own_child(img: oci.ImageFiles) -> None:
    """rt21 H2: an entrypoint ending in .sh no longer makes every shell in the container expected."""
    ro = {"command": ["/docker-entrypoint.sh"], "securityContext": {"readOnlyRootFilesystem": True}}
    own = _run([_exec("/usr/bin/sh", image_id=_pinned(img), parent="/docker-entrypoint.sh")], _docs(_pinned(img), ro))
    assert "shell-or-tool" not in _kinds(own)
    rce = _run([_exec("/usr/bin/sh", args="-i", image_id=_pinned(img))], _docs(_pinned(img), ro))
    assert _kinds(rce, deciding=True) == ["shell-or-tool"]


def test_an_interpreter_counts_only_when_handed_code(img: oci.ImageFiles) -> None:
    ro = {"securityContext": {"readOnlyRootFilesystem": True}}
    quiet = _run([_exec("/usr/bin/python3", image_id=_pinned(img), args="manage.py")], _docs(_pinned(img), ro))
    assert "shell-or-tool" not in _kinds(quiet)
    loud = _run([_exec("/usr/bin/python3", image_id=_pinned(img), args="-c import pty")], _docs(_pinned(img), ro))
    assert _kinds(loud, deciding=True) == ["shell-or-tool"]


def test_a_pod_that_ran_another_image_takes_rc1_away(img: oci.ImageFiles) -> None:
    other = "example.invalid/app@sha256:" + "b" * 64
    report = _run([_exec("/app/server", image_id=other)], _docs(_pinned(img)))
    assert _kinds(report, deciding=True) == ["other-image"]
    assert _web(report)["verdict"] == "undetermined"


def test_a_bare_image_id_the_layout_links_to_the_pinned_digest_is_the_same_image(img: oci.ImageFiles) -> None:
    config = next(d for d in img.digests if d not in {img.manifest})
    linked = _run([_exec("/app/server", image_id=config)], _docs(_pinned(img)), [img])
    assert _ran(linked)["drift"] == []
    unlinked = _run([_exec("/app/server", image_id=config)], _docs(_pinned(img)))
    assert _kinds(unlinked) == ["not-compared"] and _kinds(unlinked, deciding=True) == []


def test_an_image_named_by_tag_only_is_listed_not_passed(img: oci.ImageFiles) -> None:
    report = _run([_exec("/app/server", image_id=_pinned(img))], _docs("example.invalid/app:1"))
    drift = _ran(report)["drift"]
    assert [d["kind"] for d in drift] == ["tag-only"] and drift[0]["decides"] is False
    assert "could not be compared" in drift[0]["what"]
    assert _web(report)["verdict"] == "contained"


def test_a_workload_with_no_process_seen_is_listed_not_clean(img: oci.ImageFiles) -> None:
    api = _dep("api", container={"image": _pinned(img)})
    report = _run([_exec("/app/server", image_id=_pinned(img))], _docs(_pinned(img), more=[api]))
    assert report["sensors"]["processes"]["noProcessSeen"] == ["Deployment/shop/api"]
    assert _web(report, "Deployment/shop/api")["verdict"] == "contained"


def test_no_pod_event_at_all_lists_every_workload_as_silent(img: oci.ImageFiles) -> None:
    """rt21 L5: a sensor file with no process_exec for a reviewed pod says so, and lists every workload."""
    host = _exec("/usr/bin/kubelet")
    host["process_exec"]["process"]["pod"] = {}
    for events in ([host], []):
        report = _run(events, _docs(_pinned(img)))
        ran = report["sensors"]["processes"]
        assert ran["noProcessSeen"] == [WEB] and ran["workloads"] == []
        assert ran["note"] == processes.NO_EVENTS
        assert _web(report)["verdict"] == "contained"
    assert _run([host], _docs(_pinned(img)))["sensors"]["processes"]["hostEvents"] == 1


def test_an_unrecorded_path_takes_rc1_away(img: oci.ImageFiles) -> None:
    report = _run([_exec("/app/serv", image_id=_pinned(img), flags="execve truncFilename")], _docs(_pinned(img)))
    assert _kinds(report, deciding=True) == ["unrecorded-path"]


# --------------------------------------------------------------------------------------- the image's filesystem


def test_a_whiteout_removes_a_file_from_the_image(tmp_path: Path) -> None:
    base = [*NORMAL, ("usr/bin/curl", "f", 0o755), ("opt/tools/nc", "f", 0o755)]
    later: list[Entry] = [("usr/bin/.wh.curl", "f", 0o644), ("opt/tools/.wh..wh..opq", "f", 0o644)]
    image = _image(tmp_path, [base, later])
    assert image.complete
    assert not image.has_file("/usr/bin/curl") and not image.has_file("/bin/curl")
    assert not image.has_file("/opt/tools/nc") and image.has_file("/usr/bin/cat")
    report = _run([_exec("/usr/bin/curl", image_id=_pinned(image))], _docs(_pinned(image)), [image])
    assert "not-in-image" in _kinds(report, deciding=True)


def test_a_whiteout_does_not_remove_what_its_own_layer_adds(tmp_path: Path) -> None:
    layer: list[Entry] = [("opt/.wh..wh..opq", "f", 0o644), ("opt/new", "f", 0o755)]
    image = _image(tmp_path, [[("opt/old", "f", 0o755)], layer])
    assert image.has_file("/opt/new") and not image.has_file("/opt/old")


def test_a_layer_that_does_not_match_its_digest_leaves_absence_unproven(tmp_path: Path) -> None:
    root = _layout(tmp_path / "bad", [NORMAL])
    manifest = json.loads(
        (
            root / "blobs" / "sha256" / json.loads((root / "index.json").read_text())["manifests"][0]["digest"][7:]
        ).read_text()
    )
    blob = root / "blobs" / "sha256" / manifest["layers"][0]["digest"][7:]
    blob.write_bytes(_layer([("app/server", "f", 0o755)]))
    (image,) = oci.filesystems(root)
    assert not image.complete and image.not_read
    report = _run([_exec("/usr/local/bin/kubectl", image_id=_pinned(image))], _docs(_pinned(image)), [image])
    assert _kinds(report, deciding=True) == []
    assert _ran(report)["binaries"][0]["from"] == "not compared"


def test_a_link_loop_resolves_to_nothing(tmp_path: Path) -> None:
    image = _image(tmp_path, [[("a", "l", "b"), ("b", "l", "a")]])
    assert image.resolve("/a/x") is None and not image.has_file("/a/x")


# ----------------------------------------------------------------------------------------- caps and determinism


def test_binaries_past_the_cap_are_withheld_and_counted(img: oci.ImageFiles) -> None:
    events = [_exec(f"/app/bin{n:03d}", image_id=_pinned(img)) for n in range(processes.MAX_LISTED + 7)]
    ran = _ran(_run(events, _docs(_pinned(img))))
    assert len(ran["binaries"]) == processes.MAX_LISTED and ran["binariesWithheld"] == 7


def test_records_past_the_ledger_cap_leave_the_report_undetermined(
    img: oci.ImageFiles, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(processes, "MAX_KEYS", 2)
    events = [_exec(p, image_id=_pinned(img)) for p in ("/app/server", "/app/a", "/app/b")]
    report = _run(events, _docs(_pinned(img)))
    assert report["sensors"]["processes"]["reasons"] and report["verdict"] == "undetermined"
    # rt21 M5: what was let go may be the drift, so every reviewed workload's RC-1 is undetermined.
    assert _web(report)["objectives"]["RC-1"] == "undetermined"


def test_the_same_events_in_another_order_give_the_same_report(img: oci.ImageFiles) -> None:
    events = [
        _exec("/app/server", image_id=_pinned(img), at="2026-12-08T11:00:00Z"),
        _exec("/tmp/x", image_id=_pinned(img), at="2026-12-08T11:05:00Z", parent="/usr/bin/sh"),
        _exec("/tmp/x", image_id=_pinned(img), at="2026-12-08T11:01:00Z"),
        _exec("/tmp/x", image_id=_pinned(img), at="2026-12-08T11:03:00Z", pod="web-5d8f-aaaaa"),
        _exec("/usr/bin/sh", image_id=_pinned(img), at="2026-12-08T11:02:00Z"),
    ]
    first = _run(events, _docs(_pinned(img)), [img])
    shuffled = list(events)
    random.Random(7).shuffle(shuffled)
    again = _run(shuffled, _docs(_pinned(img)), [img])
    # The file's own digest follows its bytes; everything read from it does not follow their order.
    assert json.dumps(again["sensors"]["processes"]) == json.dumps(first["sensors"]["processes"])
    assert json.dumps(_web(again)["ledger"]) == json.dumps(_web(first)["ledger"])
    assert again["verdict"] == first["verdict"] == "undetermined"
    tmp = next(b for b in _ran(first)["binaries"] if b["path"] == "/tmp/x")
    assert (tmp["count"], tmp["first"], tmp["last"]) == (3, "2026-12-08T11:01:00Z", "2026-12-08T11:05:00Z")


# ------------------------------------------------------------------------------------------------- renderers


def test_every_renderer_shows_the_drift(
    img: oci.ImageFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import yaml

    from kube_noob.cli import main
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    docs = _docs(_pinned(img))
    events = [_exec("/tmp/x<b>", image_id=_pinned(img))]
    report = _run(events, docs, [img])
    text = "\n".join(assess.render_text(report))
    assert "drift (writable-path, takes RC-1 away)" in text and "image layout" in text
    page = html.render_html(report)
    assert "What ran in each pod" in page and "writable-path" in page
    assert "/tmp/x&lt;b&gt;" in page and "/tmp/x<b>" not in page
    manifests = yaml.safe_dump_all(docs)
    prof = yaml.safe_dump(
        {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    )
    lines = "\n".join(json.dumps(e) for e in events)
    tool = Toolkit(Settings()).containment_assess(ContainmentIn(manifests=manifests, profile=prof, sensor_events=lines))
    # The MCP tool takes no layout (a directory of blobs is not content), so it lists the binary as not compared.
    assert [d["kind"] for d in _ran(tool)["drift"]] == ["writable-path"]
    assert [b["from"] for b in _ran(tool)["binaries"]] == ["not compared"]
    for name, body in (("k8s.yaml", manifests), ("p.yaml", prof), ("tetragon.json", lines)):
        (tmp_path / name).write_text(body)
    argv = ["--format", "json", "posture", "contain", "-f", str(tmp_path / "k8s.yaml")]
    argv += ["--profile", str(tmp_path / "p.yaml"), "--sensor-events", str(tmp_path / "tetragon.json")]
    code = main([*argv, "--image-layout", str(tmp_path / "img")])
    out = json.loads(capsys.readouterr().out)
    assert code == 5 == out["exitCode"]
    assert out["sensors"]["processes"] == report["sensors"]["processes"]


def test_an_image_layout_without_process_events_is_refused(img: oci.ImageFiles, tmp_path: Path) -> None:
    import yaml

    from kube_noob.cli import main

    (tmp_path / "k8s.yaml").write_text(yaml.safe_dump_all(_docs(_pinned(img))))
    code = main(["posture", "contain", "-f", str(tmp_path / "k8s.yaml"), "--image-layout", str(tmp_path / "img")])
    assert code == 2


# ------------------------------------------------------------------------------------- red team rt21 (G515 follow-up)


def _multi(root: Path, platforms: dict[str, list[Entry]], extra: list[Doc] | None = None) -> tuple[Path, str]:
    """A layout holding one multi-platform index: (the layout, the index digest a pod pinned by it reports)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    entries = []
    for plat, files in platforms.items():
        data = _layer(files)
        os_, arch = plat.split("/")
        cdata = json.dumps({"architecture": arch, "os": os_, "config": {"Entrypoint": ["/app/server"]}}).encode()
        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": _blob(root, cdata)},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": _blob(root, data)}],
        }
        digest = _blob(root, json.dumps(manifest).encode())
        entries.append(
            {"mediaType": manifest["mediaType"], "digest": digest, "platform": {"os": os_, "architecture": arch}}
        )
    entries += extra or []
    index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": entries}
    idig = _blob(root, json.dumps(index).encode())
    top = {"schemaVersion": 2, "manifests": [{"mediaType": index["mediaType"], "digest": idig}]}
    (root / "index.json").write_text(json.dumps(top))
    return root, idig


def _node(name: str, arch: str) -> Doc:
    return {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": name},
        "status": {"nodeInfo": {"architecture": arch}},
    }


def test_h1_a_bare_command_word_is_not_matched_by_name_alone(img: oci.ImageFiles) -> None:
    docs = _docs(_pinned(img), {"command": ["server"]})
    dropped = [_exec("/opt/evil/server", image_id=_pinned(img))]
    with_layout = _run(dropped, docs, [img])
    assert _ran(with_layout)["binaries"][0]["from"] == "not in the image"
    assert _kinds(with_layout, deciding=True) == ["not-in-image"]
    without = _run(dropped, docs)
    assert _ran(without)["binaries"][0]["from"] == "not compared"
    on_path = _run([_exec("/usr/local/bin/server", image_id=_pinned(img), parent=RUNC)], docs)
    assert _ran(on_path)["binaries"][0]["from"] == "the entrypoint"
    # Started by the runtime as the entrypoint would be, and still not the file the word names.
    launched = _run([_exec("/opt/evil/server", image_id=_pinned(img), parent=RUNC)], docs)
    assert _ran(launched)["binaries"][0]["from"] == "not compared"


def test_h1_the_image_is_checked_even_for_the_declared_entrypoint(img: oci.ImageFiles) -> None:
    docs = _docs(_pinned(img), {"command": ["/opt/app/server"]})
    report = _run([_exec("/opt/app/server", image_id=_pinned(img), parent=RUNC)], docs, [img])
    assert _kinds(report, deciding=True) == ["not-in-image"]
    assert _ran(report)["binaries"][0]["from"] == "not in the image"


def test_h1_a_probe_word_names_no_dropped_file_and_the_image_is_always_checked(img: oci.ImageFiles) -> None:
    probe = {"livenessProbe": {"exec": {"command": ["sh", "-c", "true"]}}}
    report = _run([_exec("/opt/evil/sh", image_id=_pinned(img))], _docs(_pinned(img), {**RO, **probe}), [img])
    assert _ran(report)["binaries"][0]["from"] == "not in the image"
    assert {"not-in-image", "shell-or-tool"} <= set(_kinds(report, deciding=True))


def test_h2_a_probe_shell_does_not_make_every_shell_expected(img: oci.ImageFiles) -> None:
    probe = {"livenessProbe": {"exec": {"command": ["sh", "-c", "true"]}}}
    docs = _docs(_pinned(img), {**RO, **probe})
    rce = _run([_exec("/bin/sh", args="-i", image_id=_pinned(img), parent="/app/server")], docs, [img])
    assert _kinds(rce, deciding=True) == ["shell-or-tool"]
    matched = _exec("/bin/sh", args="-c true", image_id=_pinned(img), parent=RUNC)
    matched["process_exec"]["process"]["pod"]["container"]["maybe_exec_probe"] = True
    assert _kinds(_run([matched], docs, [img])) == []
    launched = _run([_exec("/bin/sh", args="-c true", image_id=_pinned(img), parent=RUNC)], docs, [img])
    assert _kinds(launched) == []
    exec_in = _run([_exec("/bin/sh", image_id=_pinned(img), parent=RUNC)], docs, [img])
    assert _kinds(exec_in, deciding=True) == ["shell-or-tool"]


def test_m4_a_tool_a_declared_probe_shell_runs_is_declared(img: oci.ImageFiles) -> None:
    probe = {"readinessProbe": {"exec": {"command": ["/bin/sh", "-c", "curl -fs localhost:8080/healthz"]}}}
    docs = _docs(_pinned(img), {**RO, **probe})
    sh = _exec("/bin/sh", args='-c "curl -fs localhost:8080/healthz"', image_id=_pinned(img), parent=RUNC)
    curl = _exec("/usr/bin/curl", args="-fs localhost:8080/healthz", image_id=_pinned(img), parent="/bin/sh")
    assert _kinds(_run([sh, curl], docs)) == []
    stray = _exec("/bin/sh", args="-i", image_id=_pinned(img), parent="/app/server")
    assert "shell-or-tool" in _kinds(_run([sh, stray, curl], docs), deciding=True)


def test_h3_the_platform_is_picked_by_the_node_and_otherwise_every_platform_must_hold_the_path(
    tmp_path: Path,
) -> None:
    root, idig = _multi(
        tmp_path / "multi",
        {"linux/amd64": NORMAL, "linux/arm64": [*DISTROLESS, ("usr/bin/arm-only", "f", 0o755)]},
    )
    views = oci.filesystems(root)
    assert sorted(v.platform for v in views) == ["linux/amd64", "linux/arm64"]
    ref = f"example.invalid/app@{idig}"
    arm = [_node("n1", "arm64")]
    on_arm = _run([_exec("/usr/bin/arm-only", image_id=ref)], _docs(ref, more=arm), views)
    assert _kinds(on_arm, deciding=True) == []
    dropped = _run([_exec("/usr/bin/cat", image_id=ref)], _docs(ref, more=arm), views)
    assert _kinds(dropped, deciding=True) == ["not-in-image"]
    for path in ("/usr/bin/cat", "/usr/bin/arm-only"):
        # No Node in the input: the path must be in every platform the index holds.
        unknown = _run([_exec(path, image_id=ref)], _docs(ref), views)
        assert _kinds(unknown, deciding=True) == ["not-in-image"], path


def test_h3_a_layout_no_reviewed_pod_ran_leaves_the_report_undetermined(img: oci.ImageFiles) -> None:
    other = "example.invalid/app@sha256:" + "c" * 64
    report = _run([_exec("/opt/dropped", image_id=other)], _docs(other), [img])
    reasons = report["sensors"]["processes"]["reasons"]
    assert reasons and "matches no image" in reasons[0]
    assert report["verdict"] == "undetermined"
    assert report["sensors"]["processes"]["imageLayouts"][0]["matched"] is False


def test_h3_attestations_and_unknown_platforms_are_not_images(tmp_path: Path) -> None:
    root, _ = _multi(tmp_path / "att", {"linux/amd64": NORMAL, "unknown/unknown": DISTROLESS})
    assert [v.platform for v in oci.filesystems(root)] == ["linux/amd64"]
    only, _ = _multi(tmp_path / "none", {"unknown/unknown": DISTROLESS})
    with pytest.raises(oci.LayoutError, match="no Linux image"):
        oci.filesystems(only)


@pytest.mark.parametrize("path", ["//tmp/x", "/usr/../tmp/x", "/./tmp/x", "/dev/x", "/run/x"])
def test_m1_a_writable_path_however_spelled(img: oci.ImageFiles, path: str) -> None:
    assert "writable-path" in _kinds(_run([_exec(path, image_id=_pinned(img))], _docs(_pinned(img))), deciding=True)


@pytest.mark.parametrize("path", ["/proc/self/root/tmp/x", "/proc/1/fd/3", "/dev/fd/3", "x", "./x"])
def test_m1_a_path_that_names_no_file_is_unrecorded(img: oci.ImageFiles, path: str) -> None:
    report = _run([_exec(path, image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert "unrecorded-path" in _kinds(report, deciding=True)


def test_m2_a_binary_under_a_volume_is_never_the_images(img: oci.ImageFiles) -> None:
    pvc = {"volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "d"}}]}
    over = {"volumeMounts": [{"name": "v", "mountPath": "/usr/bin"}]}
    report = _run([_exec("/usr/bin/cat", image_id=_pinned(img))], _docs(_pinned(img), over, pvc), [img])
    assert _ran(report)["binaries"][0]["from"] == "a writable volume"
    assert _kinds(report, deciding=True) == ["writable-path"]
    cm = {"volumes": [{"name": "v", "configMap": {"name": "c"}}]}
    mounted = {"volumeMounts": [{"name": "v", "mountPath": "/scripts"}]}
    quiet = _run([_exec("/scripts/run", image_id=_pinned(img))], _docs(_pinned(img), mounted, cm), [img])
    assert _ran(quiet)["binaries"][0]["from"] == "a mounted volume" and _kinds(quiet, deciding=True) == []


@pytest.mark.parametrize(
    ("binary", "args"),
    [
        ("/lib/ld-linux-x86-64.so.2", "/app/server"),
        ("/usr/bin/openssl", "s_client -connect 1.2.3.4:443"),
        ("/usr/bin/python3", "-u -c import os"),
        ("/usr/bin/python3", "-Bc import os"),
        ("/usr/bin/python3", "-"),
        ("/usr/bin/python3", "-m http.server"),
    ],
)
def test_m3_loaders_openssl_and_interpreters_handed_code_are_tools(img: oci.ImageFiles, binary: str, args: str) -> None:
    report = _run([_exec(binary, args=args, image_id=_pinned(img))], _docs(_pinned(img), RO))
    assert "shell-or-tool" in _kinds(report, deciding=True)


def test_m3_an_interpreter_running_a_script_from_a_writable_path(img: oci.ImageFiles) -> None:
    report = _run([_exec("/usr/bin/python3", args="/tmp/x.py", image_id=_pinned(img))], _docs(_pinned(img)))
    assert _kinds(report, deciding=True) == ["writable-path"]
    quiet = _run([_exec("/usr/bin/python3", args="/app/manage.py", image_id=_pinned(img))], _docs(_pinned(img)))
    assert _kinds(quiet) == []


def test_m5_caps_are_per_reviewed_pod_and_do_not_depend_on_the_order(
    img: oci.ImageFiles, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(processes, "MAX_PER_POD", 2)
    noise = []
    for n in range(5):
        e = _exec(f"/usr/bin/b{n}")
        e["process_exec"]["process"]["pod"]["namespace"] = "other"
        noise.append(e)
    events = [*noise, _exec("/app/a", image_id=_pinned(img)), _exec("/app/b", image_id=_pinned(img))]
    report = _run(events, _docs(_pinned(img)))
    assert report["sensors"]["processes"]["dropped"] == 0 and report["verdict"] == "contained"
    monkeypatch.setattr(processes, "MAX_KEYS", 3)
    seen = set()
    for seed in range(5):
        shuffled = [*events, _exec("/tmp/evil", image_id=_pinned(img))]
        random.Random(seed).shuffle(shuffled)
        out = _run(shuffled, _docs(_pinned(img)))
        seen.add(json.dumps(out["sensors"]["processes"], sort_keys=True))
        assert _web(out)["objectives"]["RC-1"] == "undetermined"
    assert len(seen) == 1


def test_m7_a_pod_the_input_does_not_hold_that_ran_a_shell_takes_rc4_away(img: oci.ImageFiles) -> None:
    shell = _run([_exec("/bin/sh", pod="attacker", image_id="x")], _docs(_pinned(img)))
    assert _web(shell)["objectives"]["RC-4"] == "undetermined"
    assert any("attacker" in s["path"] for s in _web(shell)["ledger"]["supply"])
    quiet = _run([_exec("/app/server", pod="attacker", image_id="x")], _docs(_pinned(img)))
    assert _web(quiet)["verdict"] == "contained"


def test_m7_a_debug_container_is_held_to_the_workloads_image(img: oci.ImageFiles) -> None:
    busybox = "docker.io/library/busybox@sha256:" + "a" * 64
    report = _run([_exec("/opt/x", container="debugger-x1", image_id=busybox)], _docs(_pinned(img)), [img])
    assert "not-in-image" in _kinds(report, deciding=True) and "unnamed-container" in _kinds(report, deciding=False)


def test_l1_parents_kept_do_not_depend_on_the_order(img: oci.ImageFiles) -> None:
    events = [_exec("/app/server", image_id=_pinned(img), parent=f"/p{n}") for n in range(processes.MAX_KEPT + 3)]
    seen = set()
    for seed in range(5):
        shuffled = list(events)
        random.Random(seed).shuffle(shuffled)
        b = _ran(_run(shuffled, _docs(_pinned(img))))["binaries"][0]
        seen.add((tuple(b["parents"]), b["moreParents"]))
    assert seen == {(tuple(sorted(f"/p{n}" for n in range(processes.MAX_KEPT + 3))[: processes.MAX_KEPT]), True)}


def test_l2_times_are_compared_as_instants(img: oci.ImageFiles) -> None:
    times = ["2026-12-08T11:00:00.5Z", "2026-12-08T11:00:00Z", "2026-12-08T12:00:00+02:00", "2026-12-08T11:30:00Z"]
    b = _ran(_run([_exec("/app/server", image_id=_pinned(img), at=t) for t in times], _docs(_pinned(img))))
    assert (b["binaries"][0]["first"], b["binaries"][0]["last"]) == ("2026-12-08T12:00:00+02:00", times[3])


def test_l3_what_a_layer_puts_at_a_path_replaces_what_was_there(tmp_path: Path) -> None:
    over_link = _image(
        tmp_path,
        [[("usr/bin/sh", "f", 0o755), ("bin", "l", "usr/bin")], [("bin", "d", None), ("bin/foo", "f", 0o755)]],
        "a",
    )
    assert over_link.has_file("/bin/foo") and "bin" not in over_link.links
    over_dir = _image(tmp_path, [[("opt/t", "d", None), ("opt/t/nc", "f", 0o755)], [("opt/t", "l", "/nowhere")]], "b")
    assert not over_dir.has_file("/opt/t/nc")
    file_over_dir = _image(tmp_path, [[("opt/t", "d", None), ("opt/t/nc", "f", 0o755)], [("opt/t", "f", 0o755)]], "c")
    assert file_over_dir.has_file("/opt/t") and not file_over_dir.has_file("/opt/t/nc")
    climbing = _image(tmp_path, [[("../../etc/evil", "f", 0o755), ("a/../b/z", "f", 0o755)]], "d")
    assert climbing.has_file("/etc/evil") and climbing.has_file("/b/z")


def test_l4_cwd_errors_and_raised_privileges(img: oci.ImageFiles) -> None:
    cwd = _run([_exec("/app/server", image_id=_pinned(img), flags="execve errorCWD")], _docs(_pinned(img)))
    assert _kinds(cwd, deciding=True) == ["unrecorded-path"]
    props = {"binary_properties": {"setuid": 0, "privileges_changed": ["PRIVILEGES_RAISED_EXEC_FILE_SETUID"]}}
    raised = _run([_exec("/usr/bin/su", image_id=_pinned(img), **props)], _docs(_pinned(img)))
    assert _kinds(raised, deciding=True) == ["privilege"]


def test_l6_text_and_page_show_parents_last_and_what_was_not_read(img: oci.ImageFiles) -> None:
    report = _run(
        [_exec("/app/server", image_id=_pinned(img), parent="/usr/bin/odd-parent")], _docs(_pinned(img)), [img]
    )
    text = "\n".join(assess.render_text(report))
    assert "parents '/usr/bin/odd-parent'" in text and ", last 2026-12-08T11:00:00Z" in text
    page = html.render_html(report)
    assert "/usr/bin/odd-parent" in page and ", last <time>2026-12-08T11:00:00Z</time>" in page
    assert "on the node itself" in page and "on the node itself" in text
