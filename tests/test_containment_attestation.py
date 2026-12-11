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


def test_a_fixed_review_names_only_the_fix_and_holds_the_fixed_file(tmp_path: Path) -> None:
    """rt27 H1: in-toto applies a predicate to every subject, so the unfixed input -- not-contained -- under a predicate
    that says contained was a statement a policy matching its digest would admit."""
    case = Attested(tmp_path)
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    fixed = tmp_path / "fixed.yaml"
    case.attest("--fix", str(fixed))
    statement = case.statement()
    predicate = statement["predicate"]
    recorded = predicate["receipt"]["payload"]["verdict"]
    assert statement["subject"] == [{"name": str(fixed), "digest": {"sha256": rc.sha256_bytes(fixed.read_bytes())}}]
    assert predicate["reviewed"] == "the fixed manifests (--fix)"
    assert (predicate["verdict"], predicate["exitCode"]) == (recorded["fixed"]["state"], recorded["fixed"]["exitCode"])
    assert (predicate["verdict"], predicate["exitCode"], predicate["inputExitCode"]) == ("contained", 0, 1)
    assert predicate["reviewedFrom"] == {
        "files": [{"name": str(case.manifests), "sha256": rc.sha256_bytes(case.manifests.read_bytes())}],
        "verdict": "not-contained",
        "notASubject": attestation.REVIEWED_FROM,
    }
    code, report = case.check(manifests=fixed)
    a = report["receiptCheck"]["attestation"]
    assert (code, report["receiptCheck"]["failures"], a["missing"], a["extra"]) == (0, [], 0, [])
    assert [s["name"] for s in a["subjects"]] == [str(fixed)]
    code, report = case.check()  # the unfixed input is not what was reviewed
    assert code == 1 and report["receiptCheck"]["failures"][0] == "manifests-changed"


@pytest.mark.parametrize("fix", [False, True], ids=["plain", "fixed"])
def test_no_subjects_own_verdict_differs_from_the_predicates(tmp_path: Path, fix: bool) -> None:
    """Each subject, assessed on its own with the review's profile and evidence, reads the predicate's verdict and
    exits with its exit code: the predicate is true of every subject it is applied to (rt27 H1)."""
    case = Attested(tmp_path)
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    case.manifests.write_text(yaml.safe_dump_all([privileged, *BASE]))
    case.attest(*(["--fix", str(tmp_path / "fixed.yaml")] if fix else []))
    statement = case.statement()
    assert (statement["predicate"]["reviewedFrom"] is None) is (fix is False)
    for subject in statement["subject"]:
        code, out, err = _run(case.argv(manifests=Path(subject["name"])))
        assert (json.loads(out)["verdict"], code) == (
            statement["predicate"]["verdict"],
            statement["predicate"]["exitCode"],
        ), (subject["name"], err)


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


BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def test_a_sigstore_bundle_holding_the_envelope_is_read_and_its_signature_not_checked(tmp_path: Path) -> None:
    """What `cosign attest-blob --statement` writes: the envelope is read, its verification material not (rt27 M1)."""
    case = Attested(tmp_path)
    case.attest("--attestation-format", "dsse")
    envelope = case.statement()
    envelope["signatures"] = [{"keyid": "", "sig": "c2ln"}]
    bundle = {"mediaType": BUNDLE, "verificationMaterial": {"publicKey": {"hint": "x"}}, "dsseEnvelope": envelope}
    case.attestation.write_text(json.dumps(bundle))
    code, report = case.check()
    a = report["receiptCheck"]["attestation"]
    assert (code, a["format"], a["signatures"], a["signaturesChecked"]) == (0, "sigstore-bundle", 1, False)
    assert a["note"] == attestation.SIGNATURES_NOT_CHECKED


@pytest.mark.parametrize(
    ("bundle", "said"),
    [
        ({"mediaType": BUNDLE, "messageSignature": {"signature": "c2ln"}}, "holds no dsseEnvelope"),
        ({"mediaType": "application/json", "dsseEnvelope": {}}, "is not a Sigstore bundle"),
        ({"mediaType": BUNDLE, "dsseEnvelope": {"payload": "e30="}}, "is not a DSSE envelope"),
    ],
    ids=["message-signature", "other-media-type", "half-an-envelope"],
)
def test_any_other_bundle_shape_is_refused(tmp_path: Path, bundle: Doc, said: str) -> None:
    case = Attested(tmp_path)
    case.attestation.write_text(json.dumps(bundle))
    assert said in case.refused()


def _twice(text: str, key: str, first: str) -> str:
    """``text`` with ``key`` given a first, different value ahead of the one it holds."""
    at = text.index(f'"{key}":')
    return text[:at] + f'"{key}": {first}, ' + text[at:]


@pytest.mark.parametrize("where", ["statement", "envelope", "payload", "bundle", "with-pinned-digest"])
def test_a_key_given_twice_is_refused_wherever_it_is(tmp_path: Path, where: str) -> None:
    """rt27 M2: json.loads keeps the last copy, so a lying first copy read as clean to us and as itself to others."""
    case = Attested(tmp_path)
    case.attest(*(["--attestation-format", "dsse"] if where in {"envelope", "payload", "bundle"} else []))
    digest = rc.digest_of(
        json.loads(case.attestation.read_text()).get("predicate", {}).get("receipt", {}).get("payload")
    )
    raw = case.attestation.read_text()
    if where in {"statement", "with-pinned-digest"}:
        raw = _twice(raw, "verdict", '"not-contained"')
    elif where == "envelope":
        raw = _twice(raw, "payload", json.dumps(base64.b64encode(b'{"_type": "evil"}').decode()))
    else:
        envelope = json.loads(raw)
        body = base64.b64decode(envelope["payload"]).decode()
        envelope["payload"] = base64.b64encode(_twice(body, "verdict", '"not-contained"').encode()).decode()
        raw = json.dumps(envelope if where == "payload" else {"mediaType": BUNDLE, "dsseEnvelope": envelope})
    case.attestation.write_text(raw)
    extra = ["--expect-digest", digest] if where == "with-pinned-digest" else []
    assert "given twice" in case.refused(*extra)


def test_a_receipt_with_a_key_given_twice_is_refused(tmp_path: Path) -> None:
    """The same hole in a G517 receipt, closed at `receipt.load`."""
    case = Attested(tmp_path)
    case.write()
    case.receipt.write_text(_twice(case.receipt.read_text(), "exitCode", "1"))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert (code, out) == (4, "") and "given twice" in err


@pytest.mark.parametrize(
    ("field", "value"),
    [("signed", 0), ("exitCode", False), ("exitCode", 0.0), ("inputExitCode", 0.0)],
    ids=["signed-0", "exit-false", "exit-float", "input-exit-float"],
)
def test_a_value_equal_in_python_and_not_what_kube_noob_writes_is_refused(
    tmp_path: Path, field: str, value: Any
) -> None:
    """rt27 L1: `0 == False == 0.0` in Python; the statement kube-noob writes is compared as its bytes."""
    case = Attested(tmp_path)
    case.attest()
    _edit(case, lambda d: d["predicate"].update({field: value}))
    assert f"(predicate.{field})" in case.refused()


def test_a_receipt_whose_integrity_says_signed_0_is_refused(tmp_path: Path) -> None:
    """rt27 L1 in the G517 receipt's integrity block, which sits outside its digest."""
    case = Attested(tmp_path)
    case.write()
    doc = json.loads(case.receipt.read_text())
    doc["integrity"]["signed"] = 0
    case.receipt.write_text(json.dumps(doc))
    code, out, err = _run(case.argv("--verify-receipt", str(case.receipt)))
    assert (code, out) == (4, "") and "integrity block is not the one kube-noob writes (signed)" in err


@pytest.mark.parametrize(
    "signatures", [[{}], [{"sig": ""}], [{"keyid": "k"}], ["c2ln"]], ids=["empty", "blank", "no-sig", "str"]
)
def test_a_signature_entry_without_a_sig_is_refused_not_counted(tmp_path: Path, signatures: list[Any]) -> None:
    """rt27 L2."""
    case = Attested(tmp_path)
    case.attest("--attestation-format", "dsse")
    _edit(case, lambda d: d.update({"signatures": signatures}))
    assert "each with a non-empty sig" in case.refused()


def test_two_reviewed_files_of_the_same_bytes_are_two_subjects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """rt27 L3: one of them read is not both read."""
    Attested(tmp_path)
    monkeypatch.chdir(tmp_path)
    Path("e1.yaml").write_text("# reviewed\n")
    Path("e2.yaml").write_text("# reviewed\n")
    common = ["--format", "json", "posture", "contain", "--profile", "p.yaml", "--evidence", "evidence"]
    common += ["--collected-at", T0]
    files = ["-f", "m.yaml", "-f", "e1.yaml", "-f", "e2.yaml"]
    code, _, err = _run([*common, *files, "--attestation", "a.json"])
    assert code == 0, err
    assert [s["name"] for s in json.loads(Path("a.json").read_text())["subject"]] == ["m.yaml", "e1.yaml", "e2.yaml"]
    code, out, _ = _run([*common, *files, "--verify-attestation", "a.json"])
    assert (code, json.loads(out)["receiptCheck"]["attestation"]["missing"]) == (0, 0)
    code, out, _ = _run([*common, "-f", "m.yaml", "-f", "e1.yaml", "--verify-attestation", "a.json"])
    check = json.loads(out)["receiptCheck"]
    assert (code, check["failures"], check["attestation"]["missing"]) == (1, ["manifests-changed"], 1)
    assert [s["readThisRun"] for s in check["attestation"]["subjects"]] == [True, True, False]


def test_absolute_paths_are_warned_at_write_and_relative_ones_are_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt27 M3: an absolute path binds this checkout, and a check from another one exits 5 on it."""
    case = Attested(tmp_path)
    _, err = case.attest()
    assert "warning: absolute paths bind this checkout" in err and "Use relative paths" in err
    assert "the same flags and relative paths" in err
    monkeypatch.chdir(tmp_path)
    argv = ["--format", "json", "posture", "contain", "-f", "m.yaml", "--profile", "p.yaml", "--evidence", "evidence"]
    code, _, err = _run([*argv, "--collected-at", T0, "--attestation", "a.json", "--receipt", "r.json"])
    assert code == 0 and "absolute paths" not in err


@pytest.mark.parametrize("flag", ["--attestation", "--receipt"])
def test_a_target_in_a_directory_that_is_not_there_is_refused_before_the_run(tmp_path: Path, flag: str) -> None:
    """rt27 L5: it was refused after the assessment, by a raw error naming a temporary file."""
    case = Attested(tmp_path)
    code, out, err = _run(case.argv(flag, str(tmp_path / "nodir" / "a.json")))
    assert (code, out) == (2, "") and f"the directory {tmp_path / 'nodir'} does not exist" in err
    assert ".receipt-" not in err
