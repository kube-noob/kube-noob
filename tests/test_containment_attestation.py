"""`posture contain --attestation` and `--verify-attestation` (G521): the containment review as an in-toto Statement.

The rules this file holds:

- **The negative control passes**: an attestation verified against the unchanged inputs matches, exit 0, and says
  every reviewed subject was read and that no signature was checked.
- **The statement is in-toto Statement v1** (``_type``, ``subject`` with ``name`` and ``digest.sha256``,
  ``predicateType``, ``predicate``), its subjects are the manifest files' ``sha256sum``, and its predicate is the very
  receipt ``--receipt`` writes in the same run, with ``signed: false``.
- **Deterministic**: the same review writes the same bytes, in this checkout and in another.
- **DSSE**: the envelope's payload is the plain statement's bytes, exactly; it is unsigned, and an envelope that
  carries a signature is accepted with a statement that kube-noob did not check it.
- **Subjects are held to the files**: a reviewed file not read, or a file read that is no subject, fails
  ``manifests-changed`` (exit 1) even when the objects' content held.
- **What is not the statement kube-noob writes is refused** (exit 4): another ``_type`` or ``predicateType``, a
  ``payloadDigest`` that is not its receipt's, an edited receipt, verdict or subject.
- **Refusals**: with SARIF or OSCAL, onto an input or into a directory the run reads, onto the receipt, onto a file
  that is not an attestation, and while verifying.
- **Every renderer leads with the gate's outcome and names the attestation.**
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import receipt as rc
from kube_noob.containment import attestation
from tests.test_containment_receipt import BASE, Case, _dep, _run
from tests.test_containment_runtime import T0

Doc = dict[str, Any]


class Attested(Case):
    def __init__(self, tmp_path: Path) -> None:
        super().__init__(tmp_path)
        self.attestation = tmp_path / "attestation.json"

    def attest(self, *extra: str, manifests: Path | None = None) -> tuple[int, str]:
        code, _out, err = _run(self.argv("--attestation", str(self.attestation), *extra, manifests=manifests))
        assert self.attestation.is_file(), err
        assert "in-toto Statement" in err
        return code, err

    def statement(self) -> Doc:
        doc: Doc = json.loads(self.attestation.read_text())
        return doc

    def check(self, *extra: str, manifests: Path | None = None) -> tuple[int, Doc]:
        code, out, err = _run(self.argv("--verify-attestation", str(self.attestation), *extra, manifests=manifests))
        assert out, err
        return code, json.loads(out)

    def refused(self, *extra: str) -> str:
        code, out, err = _run(self.argv("--verify-attestation", str(self.attestation), *extra))
        assert (code, out) == (4, ""), err
        return err


def test_the_negative_control_an_unchanged_input_matches(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    assert case.attest()[0] == 0
    code, report = case.check()
    check = report["receiptCheck"]
    assert (code, check["status"], check["failures"], check["exitCode"], report["exitCode"]) == (0, "matches", [], 0, 0)
    a = check["attestation"]
    assert a["format"] == "statement" and a["predicateType"] == attestation.PREDICATE_TYPE
    assert a["subjects"] == [
        {"name": str(case.manifests), "sha256": rc.sha256_bytes(case.manifests.read_bytes()), "readThisRun": True}
    ]
    assert (a["missing"], a["extra"], a["subjectsWithheld"], a["extraWithheld"]) == (0, [], 0, 0)
    assert (a["signatures"], a["signaturesChecked"], a["note"]) == (0, False, attestation.NO_SIGNATURE)
    assert check["receipt"]["payloadDigest"] == case.statement()["predicate"]["payloadDigest"]


def test_the_statement_is_an_in_toto_statement_whose_predicate_is_the_receipt(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    case.attest("--receipt", str(case.receipt))  # both at once: two files, one payload
    statement = case.statement()
    assert sorted(statement) == ["_type", "predicate", "predicateType", "subject"]
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicateType"] == "https://kube-noob.com/attestations/containment/v1"
    assert statement["subject"] == [
        {"name": str(case.manifests), "digest": {"sha256": rc.sha256_bytes(case.manifests.read_bytes())}}
    ]
    predicate = statement["predicate"]
    receipt = json.loads(case.receipt.read_text())
    assert predicate["receipt"] == receipt
    assert predicate["payloadDigest"] == receipt["integrity"]["payloadDigest"] == rc.digest_of(receipt["payload"])
    assert (predicate["verdict"], predicate["exitCode"], predicate["reviewed"]) == (
        "contained",
        0,
        "the manifests given",
    )
    assert predicate["signed"] is False and "kube-noob checks the content" in predicate["statement"]
    assert predicate["verifyWith"] == "kube-noob posture contain --verify-attestation"
    # The file starts with the in-toto type, and is what a sha256sum of the subject's bytes names.
    assert case.attestation.read_text().startswith('{\n  "_type": "https://in-toto.io/Statement/v1"')


def test_the_same_review_writes_the_same_bytes_here_and_in_another_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "here").mkdir()
    case = Attested(tmp_path / "here")
    case.attest()
    first = case.attestation.read_bytes()
    case.attest()  # an attestation is replaced, by the same bytes
    assert case.attestation.read_bytes() == first
    written = []
    for name in ("one", "two"):
        root = tmp_path / name
        root.mkdir()
        Attested(root)
        monkeypatch.chdir(root)
        argv = ["--format", "json", "posture", "contain", "-f", "m.yaml", "--profile", "p.yaml"]
        argv += ["--evidence", "evidence", "--collected-at", T0, "--attestation", "a.json"]
        code, _, err = _run(argv)
        assert code == 0, err
        written.append((root / "a.json").read_bytes())
    assert written[0] == written[1]
    assert str(tmp_path) not in written[0].decode()


def test_a_dsse_envelope_carries_the_statements_bytes_unsigned_and_verifies(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    case.attest()
    plain = case.attestation.read_bytes()
    case.attestation.unlink()
    case.attest("--attestation-format", "dsse")
    envelope = case.statement()
    assert envelope["payloadType"] == "application/vnd.in-toto+json" and envelope["signatures"] == []
    assert base64.b64decode(envelope["payload"], validate=True) == plain
    code, report = case.check()
    a = report["receiptCheck"]["attestation"]
    assert (code, a["format"], a["signatures"], a["note"]) == (0, "dsse", 0, attestation.NO_SIGNATURE)


def test_a_signed_envelope_is_accepted_and_says_its_signature_was_not_checked(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    case.attest("--attestation-format", "dsse")
    envelope = case.statement()
    envelope["signatures"] = [{"keyid": "", "sig": base64.b64encode(b"not a real signature").decode()}]
    case.attestation.write_text(json.dumps(envelope))
    code, report = case.check()
    a = report["receiptCheck"]["attestation"]
    assert (code, a["signatures"], a["signaturesChecked"]) == (0, 1, False)
    assert a["note"] == attestation.SIGNATURES_NOT_CHECKED
    verify = ["--verify-attestation", str(case.attestation)]
    code, text, _ = _run(case.argv(*verify, fmt="text"))
    assert code == 0 and f"  signatures: 1, not checked: {attestation.SIGNATURES_NOT_CHECKED}" in text
    code, page, _ = _run(case.argv(*verify, fmt="html"))
    assert code == 0 and "Signatures: 1, not checked: kube-noob does not check signatures" in page


def test_a_file_that_is_not_a_reviewed_subject_fails_though_its_objects_held(tmp_path: Path) -> None:
    """The receipt check reads objects, and a comment is no object: the statement names files, and a file whose
    bytes are not a subject's is not the file it names."""
    case = Attested(tmp_path)
    case.attest()
    case.manifests.write_text("# reviewed again\n" + case.manifests.read_text())
    code, report = case.check()
    check = report["receiptCheck"]
    assert check["manifests"]["changed"] is False  # the receipt check alone would match
    assert (code, check["status"], check["failures"], report["exitCode"]) == (1, "failed", ["manifests-changed"], 1)
    a = check["attestation"]
    assert a["missing"] == 1 and a["subjects"][0]["readThisRun"] is False
    assert a["extra"] == [{"name": str(case.manifests), "sha256": rc.sha256_bytes(case.manifests.read_bytes())}]
    code, text, _ = _run(case.argv("--verify-attestation", str(case.attestation), fmt="text"))
    lines = text.splitlines()
    assert code == 1 and lines[0] == "attestation: FAILED (exit 1): manifests-changed; reviewed the manifests given"
    assert "NOT READ this run" in lines[2] and "NOT A SUBJECT of the attestation" in lines[3]


def test_a_manifest_file_more_than_was_reviewed_is_a_subject_missing(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    case.attest()
    other = tmp_path / "other.yaml"
    other.write_text("# nothing in it\n")
    argv = case.argv("--verify-attestation", str(case.attestation))
    argv[argv.index("-f") : argv.index("-f")] = ["-f", str(other)]
    code, out, err = _run(argv)
    check = json.loads(out)["receiptCheck"]
    assert (code, check["failures"]) == (1, ["manifests-changed"]), err
    assert check["attestation"]["extra"] == [{"name": str(other), "sha256": rc.sha256_bytes(other.read_bytes())}]


def test_a_fixed_review_names_the_fix_and_holds_the_fixed_file(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    fixed = tmp_path / "fixed.yaml"
    case.attest("--fix", str(fixed))
    statement = case.statement()
    assert [s["name"] for s in statement["subject"]] == [str(case.manifests), str(fixed)]
    assert statement["subject"][1]["digest"]["sha256"] == rc.sha256_bytes(fixed.read_bytes())
    assert statement["predicate"]["reviewed"] == "the fixed manifests (--fix)"
    assert (
        statement["predicate"]["verdict"] == statement["predicate"]["receipt"]["payload"]["verdict"]["fixed"]["state"]
    )
    code, report = case.check(manifests=fixed)
    a = report["receiptCheck"]["attestation"]
    assert report["receiptCheck"]["failures"] == [] and (a["missing"], a["extra"]) == (0, [])
    assert [s["name"] for s in a["subjects"]] == [str(fixed)]
    code, report = case.check()  # the unfixed input is not what was reviewed
    assert code == 1 and report["receiptCheck"]["failures"][0] == "manifests-changed"


def _edit(case: Attested, change: Any) -> None:
    doc = case.statement()
    change(doc)
    case.attestation.write_text(json.dumps(doc))


@pytest.mark.parametrize(
    ("change", "said"),
    [
        (lambda d: d.update({"_type": "https://in-toto.io/Statement/v0.1"}), "_type is"),
        (
            lambda d: d.update({"predicateType": "https://slsa.dev/provenance/v1"}),
            "predicateType 'https://slsa.dev/provenance/v1' is not",
        ),
        (lambda d: d["predicate"].update({"payloadDigest": "0" * 64}), "predicate.payloadDigest is"),
        (lambda d: d["predicate"].update({"verdict": "not-contained"}), "(predicate.verdict)"),
        (lambda d: d["predicate"].update({"signed": True}), "(predicate.signed)"),
        (lambda d: d["subject"][0]["digest"].update({"sha256": "0" * 64}), "(subject)"),
        (lambda d: d["subject"].append({"name": "x.yaml", "digest": {"sha256": "0" * 64}}), "(subject)"),
        (
            lambda d: d["predicate"]["receipt"]["payload"]["verdict"]["input"].update({"state": "contained!"}),
            "the payload does not match",
        ),
        (lambda d: d["predicate"].pop("receipt"), "carries no receipt"),
        (lambda d: d.update({"predicate": []}), "carries no receipt"),
    ],
    ids=[
        "wrong-type",
        "foreign-predicate",
        "payload-digest",
        "verdict",
        "signed",
        "subject-digest",
        "subject-added",
        "receipt-payload",
        "no-receipt",
        "predicate-not-object",
    ],
)
def test_a_statement_that_is_not_the_one_kube_noob_writes_is_refused(tmp_path: Path, change: Any, said: str) -> None:
    case = Attested(tmp_path)
    case.attest()
    _edit(case, change)
    assert said in case.refused()


def test_a_recomputed_forgery_is_refused_by_the_pinned_digest(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    _, err = case.attest()
    digest = case.statement()["predicate"]["payloadDigest"]
    assert f"--expect-digest {digest}" in err
    assert case.check("--expect-digest", digest)[0] == 0

    def forge(d: Doc) -> None:
        receipt = d["predicate"]["receipt"]
        receipt["payload"]["scope"]["profile"]["accepted"] = []
        receipt["integrity"]["payloadDigest"] = d["predicate"]["payloadDigest"] = rc.digest_of(receipt["payload"])

    _edit(case, forge)
    assert "--expect-digest" in case.refused("--expect-digest", digest)


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ("not json", "is not JSON"),
        ("[]", "is not a JSON object"),
        ('{"payload": "e30=", "payloadType": "text/plain", "signatures": []}', "payloadType is 'text/plain'"),
        ('{"payload": "%%%", "payloadType": "application/vnd.in-toto+json", "signatures": []}', "not base64"),
        ('{"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": "x"}', "signatures"),
        ('{"payload": "e30=", "payloadType": "application/vnd.in-toto+json", "signatures": []}', "_type is None"),
        ('{"schema": "kube-noob.receipt/1"}', "neither an in-toto Statement"),
    ],
    ids=["not-json", "array", "dsse-type", "dsse-base64", "dsse-signatures", "dsse-empty-statement", "a-receipt"],
)
def test_a_document_that_is_not_an_attestation_is_refused(tmp_path: Path, body: str, said: str) -> None:
    case = Attested(tmp_path)
    case.attestation.write_text(body)
    assert said in case.refused()


def test_an_attestation_that_is_not_there_is_exit_2(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    code, out, _ = _run(case.argv("--verify-attestation", str(tmp_path / "absent.json")))
    assert (code, out) == (2, "")


@pytest.mark.parametrize(
    ("extra", "said"),
    [
        (["--format", "sarif", "--attestation", "ATT"], "an attestation carries a receipt"),
        (["--oscal", "--attestation", "ATT"], "an attestation carries a receipt"),
        (["--format", "sarif", "--verify-attestation", "ATT"], "an attestation carries a receipt"),
        (["--oscal", "--verify-attestation", "ATT"], "an attestation carries a receipt"),
        (["--attestation", "-"], "--attestation takes a path"),
        (["--attestation", "RECEIPT", "--receipt", "RECEIPT"], "name two files"),
        (["--attestation", "MANIFESTS"], "--attestation names a new file"),
        (["--attestation", "INSIDE"], "--attestation names a new file"),
        (["--attestation", "ATT", "--fix", "ATT"], "--attestation names a new file"),
        (["--attestation", "OTHER", "--verify-attestation", "ATT"], "in a run of its own"),
        (["--receipt", "RECEIPT", "--verify-attestation", "ATT"], "in a run of its own"),
        (["--verify-receipt", "RECEIPT", "--verify-attestation", "ATT"], "give one of them"),
        (["--attestation-format", "dsse"], "give --attestation too"),
        (["--expect-digest", "0" * 64], "--expect-digest is the 64"),
        (["--attestation", "NOTES"], "is not replaced"),
    ],
    ids=[
        "sarif",
        "oscal",
        "verify-sarif",
        "verify-oscal",
        "stdout",
        "same-as-receipt",
        "an-input",
        "inside-evidence",
        "the-fix",
        "write-while-verifying",
        "receipt-while-verifying",
        "verify-both",
        "format-alone",
        "digest-alone",
        "not-an-attestation",
    ],
)
def test_each_refusal_is_a_usage_error_that_writes_nothing(tmp_path: Path, extra: list[str], said: str) -> None:
    case = Attested(tmp_path)
    case.attest()
    if "--verify-receipt" in extra:
        case.write()  # a receipt that is one, so only the refusal of both can stop the run
    manifests = case.manifests.read_bytes()
    notes = tmp_path / "notes.txt"
    notes.write_text("keep me\n")
    names = {
        "ATT": str(case.attestation),
        "RECEIPT": str(case.receipt),
        "MANIFESTS": str(case.manifests),
        "INSIDE": str(case.evidence / "a.json"),
        "OTHER": str(tmp_path / "other.json"),
        "NOTES": str(notes),
    }
    before = case.attestation.read_bytes()
    code, out, err = _run(case.argv(*[names.get(x, x) for x in extra]))
    assert (code, out) == (2, "") and said in err, err
    assert case.attestation.read_bytes() == before and notes.read_text() == "keep me\n"
    assert not (case.evidence / "a.json").exists() and not (tmp_path / "other.json").exists()
    assert case.receipt.exists() == ("--verify-receipt" in extra) and case.manifests.read_bytes() == manifests


def test_every_renderer_leads_with_the_attestation_gate(tmp_path: Path) -> None:
    case = Attested(tmp_path)
    case.attest()
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    verify = ["--verify-attestation", str(case.attestation)]
    codes = {}
    codes["json"], report = case.check()
    assert report["receiptCheck"]["failures"] == ["manifests-changed", "verdict-worse"]
    assert (report["exitCode"], report["assessmentExitCode"]) == (1, 1)
    codes["yaml"], out, _ = _run(case.argv(*verify, fmt="yaml"))
    assert yaml.safe_load(out)["receiptCheck"]["attestation"]["missing"] == 1
    codes["text"], text, _ = _run(case.argv(*verify, fmt="text"))
    assert text.splitlines()[0] == (
        "attestation: FAILED (exit 1): manifests-changed, verdict-worse; reviewed the manifests given"
    )
    assert text.splitlines()[1].startswith("  attestation: statement, 1 reviewed subject(s), 1 not read this run")
    codes["html"], page, _ = _run(case.argv(*verify, fmt="html"))
    placard = page.split("</header>")[0]
    assert "<h1>Attestation check failed</h1>" in placard and "Exit code 1." in placard
    assert "The attestation check FAILED: manifests-changed, verdict-worse. The command exits 1;" in placard
    assert "<h2>Attestation</h2>" in page and "<b>not read this run</b>" in page
    assert set(codes.values()) == {1}


def test_a_receipt_check_still_says_receipt_in_every_renderer(tmp_path: Path) -> None:
    """The noun follows the document: a --verify-receipt run is not relabelled by this change."""
    case = Attested(tmp_path)
    case.write()
    code, text, _ = _run(case.argv("--verify-receipt", str(case.receipt), fmt="text"))
    assert code == 0 and text.splitlines()[0].startswith("receipt: matches (exit 0)")
    assert "attestation" not in text.splitlines()[1]
    code, page, _ = _run(case.argv("--verify-receipt", str(case.receipt), fmt="html"))
    assert "<h2>Receipt</h2>" in page and "Attestation" not in page
