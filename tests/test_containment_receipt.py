"""`posture contain --receipt` and `--verify-receipt` (G517): what was reviewed, held to what is deployed.

The rules this file holds:

- **The negative control passes, with every field stated**: the same manifests, profile and evidence give
  ``matches`` and exit 0, and each comparison says what it compared rather than leaving a key out.
- **Each failure is named**: the manifests' content changed (each workload named, with whether its verdict got
  worse; an object that is not a workload is listed apart), a verdict is worse, an evidence file the receipt binds is
  missing or changed (exit 5), the profile accepts more. Bytes that differ with the same content are a note.
- **A better verdict is not proof**: it is listed, and the exit code is the worse of the two readings.
- **A receipt that is not one is refused** (exit 4) before anything is assessed: a tampered payload, another schema,
  a receipt of another command, a document that is not JSON. One that is not there is exit 2.
- **Deterministic**: the same inputs write the same bytes; there is no clock in the document.
- **Every renderer says it**: text, JSON and the page carry the same status and name the same workload.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob import receipt as rc
from kube_noob.containment import profile
from kube_noob.containment import receipt as contain_receipt
from tests.test_containment_evidence import EXEC_LOG, NOTICE, POLICY, QUIET_LOG
from tests.test_containment_runtime import T0
from tests.test_containment_sideways import BASE, _dep

Doc = dict[str, Any]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc_ = cli.main(argv)
    return rc_, out.getvalue(), err.getvalue()


def _profile(path: Path, accepted: set[str] | frozenset[str] = frozenset(profile.KNOWN_ASSUMPTIONS)) -> Path:
    path.write_text(
        yaml.safe_dump(
            {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(accepted)}}
        )
    )
    return path


class Case:
    """One reviewed workload: its manifests, its profile and a directory of evidence, in ``tmp_path``."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.manifests = tmp_path / "m.yaml"
        self.manifests.write_text(yaml.safe_dump_all([_dep(), *BASE]))
        self.profile = _profile(tmp_path / "p.yaml")
        self.evidence = tmp_path / "evidence"
        self.evidence.mkdir()
        (self.evidence / "audit.log").write_text(QUIET_LOG)
        (self.evidence / "falco.json").write_text(NOTICE)
        (self.evidence / "policy.yaml").write_text(POLICY)
        self.receipt = tmp_path / "receipt.json"

    def argv(self, *extra: str, fmt: str = "json", manifests: Path | None = None) -> list[str]:
        return [
            "--format",
            fmt,
            "posture",
            "contain",
            "-f",
            str(manifests or self.manifests),
            "--profile",
            str(self.profile),
            "--evidence",
            str(self.evidence),
            "--collected-at",
            T0,
            *extra,
        ]

    def write(self, *extra: str, manifests: Path | None = None) -> Doc:
        code, _out, err = _run(self.argv("--receipt", str(self.receipt), *extra, manifests=manifests))
        assert self.receipt.is_file(), err
        assert "containment receipt" in err
        return {"exit": code, "doc": json.loads(self.receipt.read_text())}

    def verify(self, *extra: str, manifests: Path | None = None) -> tuple[int, Doc]:
        code, out, err = _run(self.argv("--verify-receipt", str(self.receipt), *extra, manifests=manifests))
        assert out, err
        return code, json.loads(out)


def test_the_negative_control_an_unchanged_input_matches_with_every_field_stated(tmp_path: Path) -> None:
    case = Case(tmp_path)
    written = case.write()
    assert written["exit"] == 0
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["status"], check["failures"], check["exitCode"]) == (0, "matches", [], 0)
    m = check["manifests"]
    assert m["changed"] is False and m["specDigestNow"] == m["specDigestReceipt"]
    assert m["inputDigestNow"] == m["inputDigestReceipt"] == report["inputDigest"]
    assert (m["workloads"], m["otherObjects"], m["workloadsWithheld"], m["otherObjectsWithheld"]) == ([], [], 0, 0)
    v = check["verdicts"]
    assert (v["bundleWas"], v["bundleNow"], v["bundleWorse"], v["worse"], v["better"]) == (
        "contained",
        "contained",
        False,
        [],
        [],
    )
    assert check["evidence"] == {"bound": 3, "problems": []}
    a = check["assumptions"]
    assert a["widened"] == [] and a["boundaryWidened"] == [] and a["acceptedNow"] == a["receiptAccepted"]
    assert check["notes"] == []
    assert check["receipt"]["payloadDigest"] == written["doc"]["integrity"]["payloadDigest"]


def test_the_receipt_binds_what_the_review_rested_on(tmp_path: Path) -> None:
    case = Case(tmp_path)
    doc = case.write()["doc"]
    payload = doc["payload"]
    assert payload["schema"] == rc.SCHEMA and payload["command"] == "posture contain"
    scope = payload["scope"]
    assert scope["kind"] == contain_receipt.KIND and scope["reviewed"] == "input" and scope["fixed"] is None
    assert scope["manifests"]["workloads"] == ["Deployment/shop/web"]
    assert scope["profile"]["accepted"] == sorted(profile.KNOWN_ASSUMPTIONS)
    assert scope["profile"]["sha256"] == rc.sha256_bytes(case.profile.read_bytes())
    evidence = {i["path"]: i["sha256"] for i in payload["inputs"] if i["role"].startswith("evidence")}
    assert evidence == {
        str(case.evidence / n): rc.sha256_bytes((case.evidence / n).read_bytes())
        for n in ("audit.log", "falco.json", "policy.yaml")
    }
    roles = {i["role"] for i in payload["inputs"]}
    assert {"manifest", "profile"} <= roles
    (w,) = payload["verdict"]["input"]["workloads"]
    assert w["verdict"] == "contained" and set(w["objectives"]) >= {"RC-1", "RC-2", "RC-4"}
    assert payload["settings"]["collectedAt"] == T0
    assert len(scope["reportDigest"]) == 64
    # `kube-noob receipt verify` is asked a different question and says it cannot answer it, never a pass.
    code, out, _ = _run(["--format", "json", "receipt", "verify", str(case.receipt)])
    answer = json.loads(out)
    assert (code, answer["status"]) == (5, "cannot-be-checked")
    assert any("--verify-receipt" in str(c["why"]) for c in answer["cannotCheck"])


def test_a_changed_workload_is_named_with_whether_its_verdict_got_worse(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert code == 1 and check["status"] == "failed"
    assert check["failures"] == ["manifests-changed", "verdict-worse"]
    (moved,) = check["manifests"]["workloads"]
    assert moved["workload"] == "Deployment/shop/web" and moved["change"] == "changed"
    assert (moved["verdictWas"], moved["verdictNow"], moved["worse"]) == ("contained", "not-contained", True)
    assert check["verdicts"]["worse"] == [
        {"workload": "Deployment/shop/web", "was": "contained", "now": "not-contained"}
    ]


def test_a_changed_spec_whose_verdict_held_is_still_a_failure_and_other_objects_are_listed(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    annotated = _dep()
    annotated["metadata"]["annotations"] = {"team": "payments"}
    policy = json.loads(json.dumps(BASE[1]))
    policy["metadata"]["labels"] = {"reviewed": "no"}
    case.manifests.write_text(yaml.safe_dump_all([annotated, BASE[0], policy, *BASE[2:]]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (1, ["manifests-changed"])
    (moved,) = check["manifests"]["workloads"]
    assert moved["change"] == "changed" and moved["worse"] is False
    assert check["manifests"]["otherObjects"] == [{"object": "NetworkPolicy/shop/deny", "change": "changed"}]


def test_bytes_that_differ_with_the_same_content_are_a_note_not_a_failure(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    exported = _dep()
    exported["metadata"] |= {"resourceVersion": "4711", "uid": "u-1", "generation": 3}
    exported["status"] = {"replicas": 1}
    case.manifests.write_text("# re-exported\n" + yaml.safe_dump_all([exported, *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["status"], check["failures"]) == (0, "matches", [])
    assert check["manifests"]["inputDigestNow"] != check["manifests"]["inputDigestReceipt"]
    assert any("only what the API server writes" in n for n in check["notes"])


def test_a_worse_verdict_from_new_evidence_fails_with_the_manifests_unchanged(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    (tmp_path / "exec.log").write_text(EXEC_LOG)
    code, report = case.verify("--audit-log", str(tmp_path / "exec.log"))
    check = report["receiptCheck"]
    assert check["manifests"]["changed"] is False
    assert (code, check["failures"]) == (1, ["verdict-worse"])
    (w,) = check["verdicts"]["worse"]
    assert w["workload"] == "Deployment/shop/web" and w["was"] == "contained"


@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_an_evidence_file_the_receipt_binds_missing_or_changed_cannot_be_checked(tmp_path: Path, damage: str) -> None:
    case = Case(tmp_path)
    case.write()
    sensor = case.evidence / "falco.json"
    if damage == "missing":
        sensor.rename(tmp_path / "moved.json")
    else:
        sensor.write_text(NOTICE + NOTICE)
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["status"], check["failures"]) == (5, "cannot-be-checked", ["evidence-changed"])
    (problem,) = check["evidence"]["problems"]
    assert problem["which"] == str(sensor)
    assert ("not found" if damage == "missing" else "sha256 differs") in problem["why"]


def test_a_profile_that_accepts_more_fails_and_its_better_verdict_is_not_proof(tmp_path: Path) -> None:
    case = Case(tmp_path)
    narrow = frozenset(profile.KNOWN_ASSUMPTIONS) - {"cni-enforces-networkpolicy"}
    _profile(case.profile, narrow)
    written = case.write()
    assert written["doc"]["payload"]["verdict"]["input"]["state"] != "contained"
    _profile(case.profile)
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (1, ["assumptions-widened"])
    assert check["assumptions"]["widened"] == ["cni-enforces-networkpolicy"]
    assert check["verdicts"]["better"] and contain_receipt.BETTER_IS_NOT_PROOF in check["notes"]


def test_a_better_verdict_alone_is_listed_and_the_exit_is_the_worse_reading(tmp_path: Path) -> None:
    case = Case(tmp_path)
    (tmp_path / "exec.log").write_text(EXEC_LOG)
    written = case.write("--audit-log", str(tmp_path / "exec.log"))
    was = written["doc"]["payload"]["verdict"]["input"]["state"]
    assert was != "contained" and written["exit"] != 0
    code, report = case.verify()  # the same evidence directory, without the log that took the verdict away
    check = report["receiptCheck"]
    assert report["verdict"] == "contained" and check["failures"] == []
    assert check["verdicts"]["better"] == [{"workload": "Deployment/shop/web", "was": was, "now": "contained"}]
    assert code == check["exitCode"] == written["exit"] != 0


def _tampered(doc: Doc) -> Doc:
    doc["payload"]["verdict"]["input"]["state"] = "contained"
    doc["payload"]["verdict"]["input"]["workloads"][0]["verdict"] = "contained"
    return doc


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (_tampered, "does not match the payloadDigest"),
        (lambda d: d | {"schema": "kube-noob.receipt/2"}, "is not 'kube-noob.receipt/1'"),
        (lambda d: "not json", "not JSON"),
    ],
)
def test_a_receipt_that_is_not_one_is_refused_before_anything_is_assessed(
    tmp_path: Path, change: Any, says: str
) -> None:
    case = Case(tmp_path)
    (tmp_path / "exec.log").write_text(EXEC_LOG)
    case.write("--audit-log", str(tmp_path / "exec.log"))
    changed = change(json.loads(case.receipt.read_text()))
    case.receipt.write_text(changed if isinstance(changed, str) else json.dumps(changed))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert (code, out) == (4, "") and says in err


def test_a_receipt_of_another_command_is_refused_and_a_missing_one_is_exit_2(tmp_path: Path) -> None:
    case = Case(tmp_path)
    audit = tmp_path / "audit.json"
    code, _, err = _run(["audit", "-f", str(case.manifests), "--receipt", str(audit), "--fail-on", "never"])
    assert audit.is_file(), err
    code, out, err = _run(case.argv("--verify-receipt", str(audit)))
    assert (code, out) == (4, "") and "receipt of `audit`" in err
    code, out, err = _run(case.argv("--verify-receipt", str(tmp_path / "absent.json")))
    assert (code, out) == (2, "")


def test_the_same_inputs_write_the_same_bytes(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    first = case.receipt.read_bytes()
    case.receipt.unlink()
    case.write()
    assert case.receipt.read_bytes() == first
    assert json.loads(first)["envelope"]["takenAt"] is None


def test_a_fixed_receipt_holds_the_fixed_manifests_and_their_counts(tmp_path: Path) -> None:
    case = Case(tmp_path)
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    fixed = tmp_path / "fixed.yaml"
    doc = case.write("--fix", str(fixed))["doc"]
    scope = doc["payload"]["scope"]
    assert scope["reviewed"] == "fixed" and scope["fixed"]["inputDigest"] == rc.sha256_bytes(fixed.read_bytes())
    assert scope["remediation"]["before"] == "not-contained" and scope["remediation"]["changes"] > 0
    assert scope["remediation"]["closed"] > 0
    assert "fixed-manifests" in {i["role"] for i in doc["payload"]["inputs"]}
    code, report = case.verify(manifests=fixed)
    assert report["receiptCheck"]["failures"] == [], report["receiptCheck"]
    assert code == report["receiptCheck"]["exitCode"] == doc["payload"]["verdict"]["fixed"]["exitCode"]
    code, report = case.verify()  # what was reviewed was the fix: the unfixed input is a drift
    assert code == 1 and report["receiptCheck"]["failures"][0] == "manifests-changed"


@pytest.mark.parametrize("where", ["input", "inside", "with-fix"])
def test_a_receipt_is_never_written_over_an_input_or_where_the_next_run_reads(tmp_path: Path, where: str) -> None:
    case = Case(tmp_path)
    if where == "input":
        argv = case.argv("--receipt", str(case.manifests))
    elif where == "inside":
        argv = case.argv("--receipt", str(case.evidence / "receipt.json"))
    else:
        argv = case.argv("--receipt", str(case.receipt), "--verify-receipt", str(case.receipt))
    code, out, _ = _run(argv)
    assert (code, out) == (2, "")
    assert not (case.evidence / "receipt.json").exists()


def test_every_renderer_says_the_check_failed_and_names_the_workload(tmp_path: Path) -> None:
    case = Case(tmp_path)
    case.write()
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    verify = ["--verify-receipt", str(case.receipt)]
    codes = {}
    code_json, report = case.verify()
    codes["json"] = code_json
    assert report["receiptCheck"]["status"] == "failed"
    codes["text"], text, _ = _run(case.argv(*verify, fmt="text"))
    assert "receipt: FAILED (exit 1): manifests-changed, verdict-worse" in text
    assert "workload 'Deployment/shop/web' changed: contained -> not-contained; its verdict is WORSE" in text
    codes["html"], page, _ = _run(case.argv(*verify, fmt="html"))
    placard = page.split("</header>")[0]
    assert "The receipt check FAILED: manifests-changed, verdict-worse. The command exits 1." in placard
    assert "<h2>Receipt</h2>" in page and "Deployment/shop/web</b> changed" in page
    assert set(codes.values()) == {1}


def test_an_unreadable_check_on_the_page_is_never_a_match() -> None:
    from kube_noob.containment import html as contain_html

    words, code = contain_html._receipt_words({"status": "passed"})
    assert "unreadable" in words and "match" in words and code == "?"


def test_a_secrets_values_are_never_hashed_into_a_receipt() -> None:
    def secret(value: str) -> str:
        return yaml.safe_dump(
            {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s", "namespace": "shop"}, "data": {"k": value}}
        )

    assert contain_receipt.objects(secret("aHVudGVyMg==")) == contain_receipt.objects(secret("c3dvcmRmaXNo"))
