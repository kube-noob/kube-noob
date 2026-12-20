"""``kube-noob doctor`` names the code and the known-issues corpus it is running (G587).

An air-gapped buyer compares those two digests to a release asset. The digest is of the files the index actually
uses: a newer local copy replaces the bundled one, an older copy or one with no usable record does not, and neither
is ever read as the bundled corpus.
"""

from __future__ import annotations

import json
from pathlib import Path

from kube_noob.cli import main
from kube_noob.containment.receipt import code_digest
from kube_noob.known_issues import corpus_digest

RECORD = {
    "id": "OCPBUGS-1",
    "kind": "known",
    "minor": "4.22",
    "version": "4.22",
    "text": "A local copy used only by this test.",
    "source": "modules/rn-ocp-release-notes-known-issues.adoc",
}


def _copy(tmp_path: Path, when: str, *, text: str = RECORD["text"]) -> None:
    body = {
        "retrievedAt": when,
        "records": [{**RECORD, "text": text}],
    }
    folder = tmp_path / "known_issues"
    folder.mkdir(parents=True)
    (folder / "local.json").write_text(json.dumps(body), encoding="utf-8")


def test_doctor_names_the_code_and_the_known_issues_corpus(capsys) -> None:
    assert main(["doctor", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    code = report["identity"]["code"]
    issues = report["identity"]["knownIssues"]
    assert code["sha256"] == code_digest()["sha256"] and code["files"] >= 1
    assert issues["source"] == "bundled" and issues["files"] >= 1 and len(issues["sha256"]) == 64
    assert main(["doctor"]) == 0
    text = capsys.readouterr().out
    assert f"code           {code['sha256']}" in text
    assert f"known issues   {issues['sha256']} (bundled," in text


def test_a_newer_local_corpus_is_the_one_named_and_an_older_one_is_not(tmp_path: Path) -> None:
    bundled = corpus_digest(None)
    _copy(tmp_path, "2099-01-01", text="newer than the bundle")
    newer = corpus_digest(tmp_path)
    assert newer["source"] == "data-dir" and newer["sha256"] != bundled["sha256"]
    older = tmp_path / "old"
    _copy(older, "2000-01-01")
    stayed = corpus_digest(older)
    assert stayed["source"] == "bundled" and stayed["sha256"] == bundled["sha256"]
    assert "older" in stayed["note"]
    empty = tmp_path / "empty"
    (empty / "known_issues").mkdir(parents=True)
    (empty / "known_issues" / "nope.json").write_text('{"retrievedAt": "2099-01-01", "records": []}', encoding="utf-8")
    refused = corpus_digest(empty)
    assert refused["source"] == "bundled" and "no usable record" in refused["note"]
