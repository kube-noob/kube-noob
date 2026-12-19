"""A process in a container the pod spec does not name decides the workload's RC-1 (Fable FP-2).

A container started beside a reviewed pod through the CRI, or one added after the export, is not the workload the
manifest describes: whatever it ran, the verdict cannot say the workload ran only what it declares. Before this, such
a finding was listed with ``decides`` false and the workload read contained, exit 0.
"""

from __future__ import annotations

from pathlib import Path

from tests.test_containment_process_drift import WEB, _docs, _exec, _image, _kinds, _pinned, _run, _web


def test_a_shell_in_a_container_the_spec_does_not_name_is_not_a_pass(tmp_path: Path) -> None:
    img = _image(tmp_path)
    report = _run([_exec("/app/server", container="shadow", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert "unnamed-container" in _kinds(report, deciding=True)
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    assert report["verdict"] != "contained"


def test_the_reason_names_the_container_and_what_it_ran(tmp_path: Path) -> None:
    img = _image(tmp_path)
    report = _run([_exec("/app/server", container="shadow", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    (row,) = [d for d in _web(report)["ledger"]["supply"] if "unnamed-container" in d["path"]]
    assert "shadow" in row["path"] and "/app/server" in row["path"] and "does not name" in row["path"]


def test_an_ephemeral_container_the_spec_lists_is_named_and_holds_its_own_image(tmp_path: Path) -> None:
    img = _image(tmp_path)
    debug = {"ephemeralContainers": [{"name": "debugger-x1", "image": _pinned(img), "command": ["/app/server"]}]}
    report = _run(
        [_exec("/app/server", container="debugger-x1", image_id=_pinned(img), parent="")],
        _docs(_pinned(img), spec=debug),
        [img],
    )
    assert "unnamed-container" not in _kinds(report)


def test_the_declared_container_alone_still_reads_contained(tmp_path: Path) -> None:
    img = _image(tmp_path)
    report = _run([_exec("/app/server", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert _web(report)["objectives"]["RC-1"] == "contained" and WEB


def test_a_record_that_names_no_container_is_listed_and_decides_nothing(tmp_path: Path) -> None:
    img = _image(tmp_path)
    report = _run([_exec("/app/server", container="", image_id=_pinned(img))], _docs(_pinned(img)), [img])
    assert "unnamed-container" in _kinds(report, deciding=False)
    assert "unnamed-container" not in _kinds(report, deciding=True)
