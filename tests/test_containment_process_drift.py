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
from tests.test_build import _blob
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
POD = "web-5d8f-x7k2q"
WEB = "Deployment/shop/web"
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
    return oci.filesystem(_layout(tmp_path / name, layers or [NORMAL]))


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
    return assess.assess_documents(
        copy.deepcopy(docs), profile.Profile(ALL), input_digest="d" * 64, sensors=read, images=images
    )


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
    report = _run([_exec("/usr/bin/cat", image_id=_pinned(img))], docs, [img])
    assert _web(report)["verdict"] == "contained"
    assert [b["from"] for b in _ran(report)["binaries"]] == ["a probe"]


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
    report = _run([_exec("/bin/cat", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert _ran(report)["binaries"][0]["from"] == "the image"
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


def test_a_shell_is_expected_when_the_entrypoint_is_a_shell_script(img: oci.ImageFiles) -> None:
    ro = {"command": ["/docker-entrypoint.sh"], "securityContext": {"readOnlyRootFilesystem": True}}
    report = _run([_exec("/usr/bin/sh", image_id=_pinned(img))], _docs(_pinned(img), ro))
    assert "shell-or-tool" not in _kinds(report)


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


def test_no_pod_event_at_all_lists_no_workload_as_silent(img: oci.ImageFiles) -> None:
    host = _exec("/usr/bin/kubelet")
    host["process_exec"]["process"]["pod"] = {}
    report = _run([host], _docs(_pinned(img)))
    ran = report["sensors"]["processes"]
    assert ran["hostEvents"] == 1 and ran["noProcessSeen"] == [] and ran["workloads"] == []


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
    image = oci.filesystem(root)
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
    assert _web(report)["verdict"] == "contained"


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
