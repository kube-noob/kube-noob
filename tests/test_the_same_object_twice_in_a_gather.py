"""The same object collected twice with different content is a conflict, not a pick (G288).

A must-gather can hold several gather directories -- the default image and an operator's, or two runs packed into
one archive -- and each may collect the same Node, ClusterOperator or Pod. `_collect` kept the first copy in path
order and dropped every other one without a word. When the copies differ, which one is kept is an accident of the
image's name: a worker collected `Ready=True` by one image and `Ready=False` by another was reported Ready, and
the NotReady state never reached a finding. Two collections taken at different times are both evidence, and
neither says which is current.

So every copy that differs is analysed as well, and its findings are kept (the worst state reaches the report),
the conflict is named under `conflicts` with every path, and the analysis is not complete: `--require-complete`
exits 5. Copies that differ only in what changes on every read -- `resourceVersion`, `managedFields`, a Node's
heartbeat times -- are the same object, and so are byte-identical copies, which is the common case.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.mustgather import analyse, ingest

#: Named so that A sorts before B: the first copy in path order is the one the old reader kept.
A = "mg/a-quay-io-openshift-release-dev-sha256-aaa"
B = "mg/b-quay-io-openshift-cnv-must-gather-sha256-bbb"
NODE = "cluster-scoped-resources/core/nodes/worker-0.yaml"


def _node(ready: str, heartbeat: str = "2026-12-02T18:00:00Z", rv: str = "1") -> str:
    doc: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {
            "name": "worker-0",
            "resourceVersion": rv,
            "labels": {"node-role.kubernetes.io/worker": ""},
            "managedFields": [{"manager": "kubelet", "time": heartbeat}],
        },
        "status": {
            "conditions": [
                {
                    "type": "Ready",
                    "status": ready,
                    "reason": "KubeletReady" if ready == "True" else "KubeletNotReady",
                    "lastHeartbeatTime": heartbeat,
                    "lastTransitionTime": "2024-01-01T00:01:00Z",
                }
            ]
        },
    }
    return json.dumps(doc)


def _tgz(tmp_path: Path, files: dict[str, str], name: str = "t.tgz") -> Path:
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as tf:
        for rel, data in files.items():
            raw = data.encode()
            info = tarfile.TarInfo(rel)
            info.size, info.mode = len(raw), 0o644
            tf.addfile(info, io.BytesIO(raw))
    return path


def _analyse(tmp_path: Path, files: dict[str, str]) -> analyse.Analysis:
    return analyse.analyse(ingest.open_bundle(_tgz(tmp_path, files)))


def _not_ready(a: analyse.Analysis) -> list[analyse.Finding]:
    return [f for f in a.findings if f.analyser == "nodes" and "NotReady" in f.title]


def test_one_copy_is_one_object(tmp_path: Path) -> None:
    a = _analyse(tmp_path, {f"{A}/{NODE}": _node("True")})
    assert a.conflicts == []
    assert "conflictingObjects" not in a.completeness()


def test_a_not_ready_copy_in_a_later_directory_is_not_dropped(tmp_path: Path) -> None:
    a = _analyse(tmp_path, {f"{A}/{NODE}": _node("True"), f"{B}/{NODE}": _node("False", rv="2")})
    assert len(_not_ready(a)) == 1


def test_the_order_of_the_directories_does_not_decide(tmp_path: Path) -> None:
    a = _analyse(tmp_path, {f"{A}/{NODE}": _node("False"), f"{B}/{NODE}": _node("True", rv="2")})
    assert len(_not_ready(a)) == 1


def test_the_conflict_is_named_with_every_path_and_the_analysis_is_not_complete(tmp_path: Path) -> None:
    a = _analyse(tmp_path, {f"{A}/{NODE}": _node("True"), f"{B}/{NODE}": _node("False", rv="2")})
    assert len(a.conflicts) == 1
    row = a.conflicts[0]
    assert row["object"] == "Node/worker-0"
    assert row["paths"] == [f"{A}/{NODE}", f"{B}/{NODE}"]
    c = a.completeness()
    assert c["conflictingObjects"] == 1 and c["complete"] is False
    assert a.as_dict()["conflicts"] == a.conflicts


def test_identical_copies_are_one_object(tmp_path: Path) -> None:
    a = _analyse(tmp_path, {f"{A}/{NODE}": _node("False"), f"{B}/{NODE}": _node("False")})
    assert a.conflicts == [] and len(_not_ready(a)) == 1


def test_copies_that_differ_only_in_what_every_read_changes_are_one_object(tmp_path: Path) -> None:
    a = _analyse(
        tmp_path,
        {
            f"{A}/{NODE}": _node("True", heartbeat="2026-12-02T18:00:00Z", rv="10"),
            f"{B}/{NODE}": _node("True", heartbeat="2026-12-02T18:04:00Z", rv="17"),
        },
    )
    assert a.conflicts == []


def test_a_finding_both_copies_raise_is_reported_once(tmp_path: Path) -> None:
    a = _analyse(
        tmp_path,
        {
            f"{A}/{NODE}": _node("False", heartbeat="2026-12-02T18:00:00Z"),
            f"{B}/{NODE}": _node("False", heartbeat="2026-12-02T18:04:00Z", rv="2"),
        },
    )
    assert len(_not_ready(a)) == 1


def test_a_differing_cluster_version_copy_does_not_overwrite_the_version(tmp_path: Path) -> None:
    """Analysing the other copy must not change what the first copy set for the cluster as a whole."""

    def cv(version: str) -> str:
        return json.dumps(
            {
                "apiVersion": "config.openshift.io/v1",
                "kind": "ClusterVersion",
                "metadata": {"name": "version"},
                "status": {"desired": {"version": version}, "history": [{"state": "Completed", "version": version}]},
            }
        )

    path = "cluster-scoped-resources/config.openshift.io/clusterversions/version.yaml"
    a = _analyse(tmp_path, {f"{A}/{path}": cv("4.20.3"), f"{B}/{path}": cv("4.21.0")})
    assert a.cluster["version"] == "4.20.3"
    assert [r["object"] for r in a.conflicts] == ["ClusterVersion/version"]


def test_the_cli_reports_the_conflict_and_require_complete_exits_5(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _tgz(tmp_path, {f"{A}/{NODE}": _node("True"), f"{B}/{NODE}": _node("False", rv="2")})
    assert main(["--format", "json", "must-gather", "analyze", str(path)]) in (0, 1)
    out = json.loads(capsys.readouterr().out)
    assert [r["object"] for r in out["conflicts"]] == ["Node/worker-0"]
    assert main(["must-gather", "analyze", str(path), "--require-complete", "--fail-on", "critical"]) == 5
    assert "conflict" in capsys.readouterr().err
