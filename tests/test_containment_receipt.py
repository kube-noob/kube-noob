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
from tests.test_containment_evidence import EXEC_LOG, NOTICE, NOTICE_CHANGED, POLICY, QUIET_LOG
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
        self.pod: Doc | None = None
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
    assert (m["statusChanged"], m["statuses"], m["statusesWithheld"]) == (False, [], 0)
    assert m["stateDigestNow"] == m["stateDigestReceipt"]
    v = check["verdicts"]
    assert (v["bundleWas"], v["bundleNow"], v["bundleWorse"], v["worse"], v["better"]) == (
        "contained",
        "contained",
        False,
        [],
        [],
    )
    assert check["evidence"] == {"bound": 3, "read": 3, "problems": [], "notRead": [], "window": []}
    a = check["assumptions"]
    assert a["widened"] == [] and a["boundaryWidened"] == [] and a["acceptedNow"] == a["receiptAccepted"]
    assert a["cniNow"] == a["cniReceipt"]
    assert (report["exitCode"], report["assessmentExitCode"]) == (0, 0)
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
    exported["status"] = {"conditions": [{"type": "Available", "status": "True"}], "observedGeneration": 3}
    case.manifests.write_text("# re-exported\n" + yaml.safe_dump_all([exported, *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["status"], check["failures"]) == (0, "matches", [])
    assert check["manifests"]["inputDigestNow"] != check["manifests"]["inputDigestReceipt"]
    (note,) = check["notes"]
    assert "a status field no reader reads, what the API server writes" in note and "Secret" not in note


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
        sensor.write_text(NOTICE_CHANGED)
    code, report = case.verify()
    check = report["receiptCheck"]
    expected = ["evidence-changed", "evidence-not-read"] if damage == "missing" else ["evidence-changed"]
    assert (code, check["status"], check["failures"]) == (5, "cannot-be-checked", expected)
    problem = check["evidence"]["problems"][0]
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
    """With every evidence flag held to the receipt, a better reading comes only from other readers (a newer
    kube-noob): here the receipt's run read a command in the pod, and the reading it is held to did not."""
    case = Case(tmp_path)
    (tmp_path / "exec.log").write_text(EXEC_LOG)
    written = case.write("--audit-log", str(tmp_path / "exec.log"))
    payload = written["doc"]["payload"]
    was = payload["verdict"]["input"]["state"]
    assert was != "contained" and written["exit"] != 0
    _, clean = _run(case.argv())[:2]
    report = json.loads(clean)
    assert report["verdict"] == "contained"
    bound = [i for i in payload["inputs"] if i["role"].startswith("evidence")]
    check = contain_receipt.check(
        written["doc"],
        report=report,
        given=case.manifests.read_text(),
        accepted=sorted(profile.KNOWN_ASSUMPTIONS),
        boundary=[],
        cni=None,
        profile_sha256=payload["scope"]["profile"]["sha256"],
        read_evidence=bound,
        settings=payload["settings"],
        collection=None,
    )
    assert check["failures"] == [] and check["status"] == "matches"
    assert check["verdicts"]["better"] == [{"workload": "Deployment/shop/web", "was": was, "now": "contained"}]
    assert contain_receipt.BETTER_IS_NOT_PROOF in check["notes"]
    assert check["exitCode"] == written["exit"] != 0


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
    assert (report["exitCode"], report["assessmentExitCode"]) == (1, 1)
    codes["yaml"], out, _ = _run(case.argv(*verify, fmt="yaml"))
    assert yaml.safe_load(out)["exitCode"] == 1
    codes["text"], text, _ = _run(case.argv(*verify, fmt="text"))
    assert text.splitlines()[0] == (
        "receipt: FAILED (exit 1): manifests-changed, verdict-worse; reviewed the manifests given"
    )
    assert "workload 'Deployment/shop/web' changed: contained -> not-contained; its verdict is WORSE" in text
    assert "containment: not-contained (assessment exit 1)" in text
    codes["html"], page, _ = _run(case.argv(*verify, fmt="html"))
    placard = page.split("</header>")[0]
    assert "<h1>Receipt check failed</h1>" in placard and "Exit code 1." in placard
    assert "The receipt check FAILED: manifests-changed, verdict-worse. The command exits 1;" in placard
    assert "<h2>Receipt</h2>" in page and "Deployment/shop/web</b> changed" in page
    assert set(codes.values()) == {1}


def test_a_gate_that_fails_on_a_contained_verdict_says_so_first_in_every_renderer(tmp_path: Path) -> None:
    """rt23 H3: the verdict held, the evidence did not -- JSON, text and the page all lead with exit 5."""
    case = Case(tmp_path)
    case.write()
    (case.evidence / "falco.json").write_text(NOTICE_CHANGED)
    verify = ["--verify-receipt", str(case.receipt)]
    code, report = case.verify()
    assert report["verdict"] == "contained"
    assert (code, report["exitCode"], report["assessmentExitCode"]) == (5, 5, 0)
    code, text, _ = _run(case.argv(*verify, fmt="text"))
    assert code == 5 and text.splitlines()[0].startswith("receipt: CANNOT BE CHECKED (exit 5): evidence-changed")
    assert "containment: contained (assessment exit 0)" in text and "(exit 0)" not in text
    code, page, _ = _run(case.argv(*verify, fmt="html"))
    placard = page.split("</header>")[0]
    assert code == 5 and "<h1>Receipt not checked</h1>" in placard and "Exit code 5." in placard
    assert "<h1>Contained</h1>" not in page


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


# --- rt23 -----------------------------------------------------------------------------------------------------------


def _pod(**status: Any) -> Doc:
    spec = _dep()["spec"]["template"]["spec"]
    body = {
        "phase": "Running",
        "podIP": "10.0.0.5",
        "hostIP": "10.1.0.1",
        "startTime": "2026-12-08T09:00:00Z",
        "containerStatuses": [{"name": "a", "imageID": "registry.example/web@sha256:" + "a" * 64, "restartCount": 0}],
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "web-1", "namespace": "shop", "uid": "u-1", "labels": {"app": "web"}},
        "spec": spec,
        "status": body | status,
    }


@pytest.mark.parametrize(
    ("status", "fails"),
    [
        ({"containerStatuses": [{"name": "a", "imageID": "registry.example/web@sha256:" + "b" * 64}]}, True),
        ({"podIP": "10.0.0.99"}, True),
        ({"phase": "Succeeded"}, True),
        ({"startTime": "2026-12-09T09:00:00Z"}, False),
        (
            {
                "containerStatuses": [
                    {"name": "a", "imageID": "registry.example/web@sha256:" + "a" * 64, "restartCount": 7}
                ]
            },
            False,
        ),
    ],
)
def test_a_status_field_a_reader_reads_is_bound_and_one_none_reads_is_a_note(
    tmp_path: Path, status: Doc, fails: bool
) -> None:
    """rt23 H1: a Pod's image digest or address moved under an unchanged spec is never "unchanged"."""
    case = Case(tmp_path)
    case.manifests.write_text(yaml.safe_dump_all([_dep(), _pod(), *BASE]))
    case.write()
    case.manifests.write_text(yaml.safe_dump_all([_dep(), _pod(**status), *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert check["manifests"]["changed"] is False
    if fails:
        assert code == 1 and "status-changed" in check["failures"]
        assert check["manifests"]["statuses"] == [{"object": "Pod/shop/web-1", "change": "changed"}]
    else:
        assert (check["failures"], check["manifests"]["statusChanged"]) == ([], False)
        assert any("a status field no reader reads" in n for n in check["notes"])


def _argv(case: Case, *extra: str) -> list[str]:
    """Without --evidence: the case's argv names the directory, these name files on their own."""
    return [
        "--format",
        "json",
        "posture",
        "contain",
        "-f",
        str(case.manifests),
        "--profile",
        str(case.profile),
        "--collected-at",
        T0,
        *extra,
    ]


def test_bound_evidence_this_run_did_not_read_is_not_evidence(tmp_path: Path) -> None:
    """rt23 H2 (a): the files are on disk, unchanged -- and this run read another log instead."""
    case = Case(tmp_path)
    case.write()
    (tmp_path / "other.log").write_text(QUIET_LOG)
    # G531: with the policy, so that the other log is as proven as the bound one and the only failure is the one
    # this test is about (without it the log is unproven, and the verdict is worse as well).
    (tmp_path / "policy.yaml").write_text(POLICY)
    other = ["--audit-log", str(tmp_path / "other.log"), "--audit-policy", str(tmp_path / "policy.yaml")]
    code, out, err = _run(_argv(case, *other, "--verify-receipt", str(case.receipt)))
    check = json.loads(out)["receiptCheck"]
    assert (code, check["failures"]) == (5, ["evidence-not-read"]), err
    not_read = {n["which"] for n in check["evidence"]["notRead"]}
    assert {str(case.evidence / n) for n in ("audit.log", "falco.json", "policy.yaml")} <= not_read
    assert any(f"--evidence {case.evidence} was given at review" in n["why"] for n in check["evidence"]["notRead"])


def test_an_ignore_pattern_the_review_did_not_have_fails(tmp_path: Path) -> None:
    """rt23 H2 (b): a new file in the directory, ignored, passed."""
    case = Case(tmp_path)
    case.write()
    (case.evidence / "new.log").write_text(EXEC_LOG)
    code, report = case.verify("--evidence-ignore", "new.log")
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (5, ["evidence-not-read"])
    assert check["evidence"]["notRead"] == [
        {"which": "settings", "why": "--evidence-ignore new.log ignores what the review read"}
    ]


def test_an_evidence_flag_the_review_gave_and_this_run_drops_fails(tmp_path: Path) -> None:
    """rt23 H2 (c): the log that took the verdict away, left off at verification."""
    case = Case(tmp_path)
    (tmp_path / "exec.log").write_text(EXEC_LOG)
    case.write("--audit-log", str(tmp_path / "exec.log"))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (5, ["evidence-not-read"])
    assert check["verdicts"]["better"] and contain_receipt.BETTER_IS_NOT_PROOF in check["notes"]


def test_another_collection_window_fails(tmp_path: Path) -> None:
    """rt23 H2: evidence replayed from another window asks another question."""
    case = Case(tmp_path)
    case.write()
    argv = case.argv("--verify-receipt", str(case.receipt))
    argv[argv.index(T0)] = "2026-12-08T09:59:30Z"
    code, out, _ = _run(argv)
    check = json.loads(out)["receiptCheck"]
    assert (code, check["failures"]) == (5, ["evidence-window-changed"])
    assert check["evidence"]["window"] == [f"--collected-at is '2026-12-08T09:59:30Z' and the receipt's is '{T0}'"]


def test_a_profile_that_names_another_cni_fails_and_one_rewritten_alike_is_a_note(tmp_path: Path) -> None:
    """rt23 M1."""
    case = Case(tmp_path)
    case.write()
    body = yaml.safe_load(case.profile.read_text())
    case.profile.write_text("# reformatted\n" + yaml.safe_dump(body))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (0, [])
    assert check["notes"] == ["the profile's bytes differ from the reviewed profile's and it accepts the same"]
    body["spec"]["cni"] = "flannel"
    case.profile.write_text(yaml.safe_dump(body))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert code == 1 and "profile-changed" in check["failures"]
    assert (check["assumptions"]["cniReceipt"], check["assumptions"]["cniNow"]) == (None, "flannel")


def _secret(data: Doc) -> Doc:
    return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s", "namespace": "shop"}, "data": data}


def test_a_secrets_value_is_not_bound_and_said_so_and_its_keys_are(tmp_path: Path) -> None:
    """rt23 M2: the note named only what the API server writes, while what changed was a Secret's value."""
    case = Case(tmp_path)
    case.manifests.write_text(yaml.safe_dump_all([_dep(), _secret({"k": "aHVudGVyMg=="}), *BASE]))
    case.write()
    assert "aHVudGVyMg" not in case.receipt.read_text()
    case.manifests.write_text(yaml.safe_dump_all([_dep(), _secret({"k": "c3dvcmRmaXNo"}), *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert (code, check["failures"]) == (0, [])
    (note,) = check["notes"]
    assert "or a Secret's values, which a receipt never binds" in note
    case.manifests.write_text(yaml.safe_dump_all([_dep(), _secret({"k": "c3dvcmRmaXNo", "token": "eA=="}), *BASE]))
    code, report = case.verify()
    check = report["receiptCheck"]
    assert code == 1 and check["failures"] == ["manifests-changed"]
    assert check["manifests"]["otherObjects"] == [{"object": "Secret/shop/s", "change": "changed"}]


@pytest.mark.parametrize(
    ("block", "key", "value"),
    [
        ("integrity", "signed", True),
        ("integrity", "statement", "Signed by the platform team."),
        ("envelope", "takenAt", "2026-12-08T10:00:00Z"),
        ("envelope", "runner", "ci"),
    ],
)
def test_a_block_outside_the_digest_that_was_edited_is_refused(
    tmp_path: Path, block: str, key: str, value: Any
) -> None:
    """rt23 M3: the payload digest covers neither, so each is held to the text kube-noob writes."""
    case = Case(tmp_path)
    case.write()
    doc = json.loads(case.receipt.read_text())
    doc[block][key] = value
    case.receipt.write_text(json.dumps(doc))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert (code, out) == (4, "") and key in err


def _forge(doc: Doc, change: Any) -> Doc:
    change(doc["payload"])
    doc["integrity"]["payloadDigest"] = rc.digest_of(doc["payload"])
    return doc


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (lambda p: p.update(schemaVersion=999, inputs=[]), "schemaVersion 999"),
        (lambda p: p["verdict"]["input"].update(workloads=[]), "other workloads"),
        (lambda p: p.update(inputs=[i for i in p["inputs"] if not i["role"].startswith("evidence")]), "binds 0"),
        (lambda p: p.update(inputs=[i for i in p["inputs"] if i["role"] != "manifest"]), "binds no manifest"),
        (
            lambda p: (p["scope"]["manifests"].update(workloads=[]), p["verdict"]["input"].update(workloads=[])),
            "binds no workload",
        ),
    ],
)
def test_a_recomputed_forgery_that_is_not_consistent_with_itself_is_refused(
    tmp_path: Path, change: Any, says: str
) -> None:
    """rt23 M4."""
    case = Case(tmp_path)
    case.write()
    case.receipt.write_text(json.dumps(_forge(json.loads(case.receipt.read_text()), change)))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert (code, out) == (4, "") and says in err


def test_a_pinned_digest_refuses_a_recomputed_receipt_and_is_printed_at_write(tmp_path: Path) -> None:
    """rt23 M4: the digest is a checksum; a digest kept outside the file is what a forger cannot recompute."""
    case = Case(tmp_path)
    _, _, err = _run(case.argv("--receipt", str(case.receipt)))
    digest = json.loads(case.receipt.read_text())["integrity"]["payloadDigest"]
    assert f"payloadDigest {digest}" in err and f"--expect-digest {digest}" in err
    code, out, _ = _run(case.argv("--verify-receipt", str(case.receipt), "--expect-digest", digest))
    assert code == 0 and json.loads(out)["receiptCheck"]["status"] == "matches"

    def tighter(p: Doc) -> None:
        p["verdict"]["input"]["counts"] = {"contained": 1, "note": 0}

    case.receipt.write_text(json.dumps(_forge(json.loads(case.receipt.read_text()), tighter)))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert code == 0  # unpinned, a consistent recomputed receipt is accepted: that is what pinning is for
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt), "--expect-digest", digest))
    assert (code, out) == (4, "") and "--expect-digest" in err
    code, out, _ = _run(case.argv("--verify-receipt", str(case.receipt), "--expect-digest", "ABC"))
    assert (code, out) == (2, "")


def test_an_unquoted_yaml_date_in_a_manifest_is_bound_not_refused(tmp_path: Path) -> None:
    """rt23 M5: `reviewed: 2026-01-01` is a date once parsed, and the digest raised on it (exit 4)."""
    case = Case(tmp_path)
    dated = _dep()
    dated["metadata"]["annotations"] = {"reviewed": "DATE"}
    case.manifests.write_text(yaml.safe_dump_all([dated, *BASE]).replace("DATE", "2026-01-01"))
    assert written_exit(case) == 0
    code, report = case.verify()
    assert (code, report["receiptCheck"]["failures"]) == (0, [])
    case.manifests.write_text(case.manifests.read_text().replace("2026-01-01", "2026-01-02"))
    code, report = case.verify()
    assert (code, report["receiptCheck"]["failures"]) == (1, ["manifests-changed"])


def written_exit(case: Case) -> int:
    return int(case.write()["exit"])


def test_the_same_review_is_the_same_document_in_another_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt23 L1: the payload held each input's absolute path."""
    written = []
    for name in ("one", "two"):
        root = tmp_path / name
        root.mkdir()
        case = Case(root)
        monkeypatch.chdir(root)
        argv = ["--format", "json", "posture", "contain", "-f", "m.yaml", "--profile", "p.yaml"]
        argv += ["--evidence", "evidence", "--collected-at", T0, "--receipt", "receipt.json"]
        code, _, err = _run(argv)
        assert code == 0, err
        written.append(case.receipt.read_bytes())
    assert written[0] == written[1]
    assert "resolvedPath" not in written[0].decode()


def test_an_existing_file_that_is_not_a_receipt_is_never_replaced(tmp_path: Path) -> None:
    """rt23 L2."""
    case = Case(tmp_path)
    notes = tmp_path / "notes.txt"
    notes.write_text("keep me\n")
    code, out, err = _run(case.argv("--receipt", str(notes)))
    assert (code, out) == (2, "") and "is not replaced" in err
    assert notes.read_text() == "keep me\n"
    case.write()
    first = case.receipt.read_bytes()
    case.write()  # a containment receipt is replaced, by the same bytes
    assert case.receipt.read_bytes() == first


def test_evidence_read_as_other_bytes_than_bound_is_changed_though_the_disk_agrees(tmp_path: Path) -> None:
    """rt23 H2: what was READ decides, not what is on disk when the check looks (a file swapped back after the run)."""
    case = Case(tmp_path)
    written = case.write()["doc"]
    payload = written["payload"]
    _, out, _ = _run(case.argv())
    bound = [i for i in payload["inputs"] if i["role"].startswith("evidence")]
    swapped = [dict(i, sha256="0" * 64) if i["path"].endswith("falco.json") else i for i in bound]
    check = contain_receipt.check(
        written,
        report=json.loads(out),
        given=case.manifests.read_text(),
        accepted=sorted(profile.KNOWN_ASSUMPTIONS),
        boundary=[],
        cni=None,
        profile_sha256=payload["scope"]["profile"]["sha256"],
        read_evidence=swapped,
        settings=payload["settings"],
        collection=None,
    )
    assert (check["status"], check["failures"]) == ("cannot-be-checked", ["evidence-changed"])
    (problem,) = check["evidence"]["problems"]
    assert problem["why"].startswith(f"read as {'0' * 64}, the receipt binds ")
