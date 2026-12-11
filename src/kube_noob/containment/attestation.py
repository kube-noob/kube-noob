"""A containment review as an in-toto Statement (G521): `posture contain --attestation` and `--verify-attestation`.

A containment receipt (G517) binds what was reviewed by SHA-256, and its integrity is a checksum anybody who can edit
the file can recompute. A buyer who signs and verifies attestations with the tools they already run -- cosign, the
Sigstore policy-controller, Kyverno, GitHub artifact attestations -- wants the review as a standard document those
tools read. ``--attestation FILE`` writes it: an in-toto Statement v1 whose

- ``subject`` is one entry per manifest file the run read (its name as given and the SHA-256 of its bytes), then the
  ``--fix`` output when there is one, in the order the receipt binds them -- the same digests ``sha256sum`` prints;
- ``predicateType`` is :data:`PREDICATE_TYPE`;
- ``predicate`` is the receipt G517 writes, whole, beside its ``payloadDigest``, which manifests were reviewed, the
  reviewed verdict, the run's exit code, and ``signed: false`` with the sentence that says what that means.

There is no second binding format: everything the predicate says beyond the receipt is derived from the receipt, and
``--verify-attestation`` refuses a statement that is not exactly the one this kube-noob writes for the receipt it
carries. The subjects are therefore covered by the receipt's digest, though they sit outside it.

``--attestation-format dsse`` wraps the statement's bytes in a DSSE envelope (``payloadType``
:data:`DSSE_PAYLOAD_TYPE`, standard base64, ``signatures: []``). kube-noob never holds a key and never signs: the
signature is cosign's, or whatever the buyer runs, and so is checking it. ``--verify-attestation`` accepts a statement
or an envelope, signed or not, and says plainly that it did not check a signature.

Deterministic: the receipt is written without the clock, so the statement's bytes, and the envelope's, are the same
for the same inputs in any checkout.
"""

from __future__ import annotations

import base64
import binascii
from pathlib import Path
from typing import Any

from kube_noob import receipt as rc
from kube_noob.containment import receipt as contain_receipt
from kube_noob.errors import ConfigError
from kube_noob.yamlio import json_document

#: in-toto Statement v1 (https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md).
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
#: The predicate's type, under the domain the project's other identifiers use (``blast_radius``'s ``$id``, the OSCAL
#: property namespace).
PREDICATE_TYPE = "https://kube-noob.com/attestations/containment/v1"
#: What a DSSE envelope carrying an in-toto Statement declares (in-toto attestation spec v1, envelope.md).
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
FORMATS = ("statement", "dsse")
VERIFY_WITH = "kube-noob posture contain --verify-attestation"
UNSIGNED = (
    "This statement is not signed by kube-noob, which holds no key. Its predicate carries a containment receipt bound "
    "by SHA-256: that proves what was reviewed, not who reviewed it. Sign the statement with the tool you run "
    "(cosign, keyless or with a KMS key) and verify that signature with it before `kube-noob posture contain "
    "--verify-attestation`: kube-noob checks the content, the signer's tool checks who signed."
)
SIGNATURES_NOT_CHECKED = (
    "kube-noob does not check signatures: verify them with the tool that made them (cosign) before this check, "
    "which reads the content only"
)
NO_SIGNATURE = "the attestation carries no signature: nothing says who wrote it, only what it binds"
#: Receipt input roles that are subjects, in the order a statement lists them.
SUBJECT_ROLES = ("manifest", "fixed-manifests")


def _refuse(why: str) -> rc.ReceiptError:
    return rc.ReceiptError(f"not a containment attestation this kube-noob reads: {why}")


def subjects(receipt_doc: dict[str, Any], roles: tuple[str, ...] = SUBJECT_ROLES) -> list[dict[str, Any]]:
    """The statement's subjects: each manifest file the receipt binds, by its path as given and the SHA-256 of its
    bytes, in the receipt's order; one entry for a file named twice (the spec asks names to be unique)."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for entry in receipt_doc["payload"].get("inputs") or []:
        if not isinstance(entry, dict) or entry.get("role") not in roles:
            continue
        sha = entry.get("sha256")
        if not isinstance(sha, str):
            raise _refuse(
                f"the manifest '{entry.get('path')}' has no SHA-256 in the receipt, so it cannot be a subject"
            )
        key = (str(entry.get("path")), sha)
        if key not in seen:
            seen.add(key)
            out.append({"name": key[0], "digest": {"sha256": sha}})
    if not out:
        raise _refuse("the receipt binds no manifest file to name as a subject")
    return out


def _reviewed(receipt_doc: dict[str, Any]) -> str:
    return "fixed" if receipt_doc["payload"]["scope"].get("fixed") is not None else "input"


def statement(receipt_doc: dict[str, Any]) -> dict[str, Any]:
    """The in-toto Statement for a containment receipt. Everything in it is read off the receipt."""
    payload = receipt_doc["payload"]
    reviewed = _reviewed(receipt_doc)
    section = payload["verdict"]["fixed" if reviewed == "fixed" else "input"]
    return {
        "_type": STATEMENT_TYPE,
        "subject": subjects(receipt_doc),
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "receipt": receipt_doc,
            "payloadDigest": receipt_doc["integrity"]["payloadDigest"],
            "reviewed": "the fixed manifests (--fix)" if reviewed == "fixed" else "the manifests given",
            "verdict": section["state"],
            "exitCode": payload["verdict"]["exitCode"],
            "signed": False,
            "statement": UNSIGNED,
            "verifyWith": VERIFY_WITH,
        },
    }


def text(receipt_doc: dict[str, Any], form: str = "statement") -> str:
    """The file ``--attestation`` writes. A DSSE envelope's payload is the plain statement's bytes, exactly."""
    if form not in FORMATS:
        raise ConfigError(f"--attestation-format is one of {', '.join(FORMATS)}, not {form}")
    body = json_document(statement(receipt_doc), indent=2, sort_keys=True, default=str) + "\n"
    if form == "statement":
        return body
    envelope = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(body.encode("utf-8")).decode("ascii"),
        "signatures": [],
    }
    return json_document(envelope, indent=2, sort_keys=True) + "\n"


# --- reading -------------------------------------------------------------------------------------------------------


def _json(raw: str, where: str) -> Any:
    from kube_noob import sanitize

    try:
        return sanitize.loads_bounded(raw, sanitize.MAX_JSON_DEPTH_FILE)
    except sanitize.JsonTooDeep as exc:
        raise _refuse(f"{where}: {exc}") from exc
    except ValueError as exc:
        raise _refuse(f"{where} is not JSON ({exc})") from exc


def load(path: Path) -> tuple[Any, dict[str, Any]]:
    """(the statement, how it came): a plain statement, or the statement a DSSE envelope carries.

    An envelope's signatures are counted and never checked; ``signaturesChecked`` says so in every renderer."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"{path}: {exc.strerror or exc}") from exc
    doc = _json(raw, str(path))
    if not isinstance(doc, dict):
        raise _refuse(f"{path} is not a JSON object")
    if "_type" in doc:
        return doc, {"format": "statement", "signatures": 0, "signaturesChecked": False, "note": NO_SIGNATURE}
    if set(doc) != {"payloadType", "payload", "signatures"}:
        raise _refuse(
            f"{path} is neither an in-toto Statement (no _type) nor a DSSE envelope "
            f"(payloadType, payload, signatures); it holds {sorted(str(k) for k in doc)}"
        )
    if doc["payloadType"] != DSSE_PAYLOAD_TYPE:
        raise _refuse(f"the envelope's payloadType is {doc['payloadType']!r}, not {DSSE_PAYLOAD_TYPE!r}")
    if not isinstance(doc["signatures"], list) or [s for s in doc["signatures"] if not isinstance(s, dict)]:
        raise _refuse("the envelope's signatures are not a list of signature objects")
    if not isinstance(doc["payload"], str):
        raise _refuse("the envelope's payload is not a base64 string")
    try:
        body = base64.b64decode(doc["payload"], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise _refuse(f"the envelope's payload is not base64 of UTF-8 text ({exc})") from exc
    signed = len(doc["signatures"])
    return _json(body, "the envelope's payload"), {
        "format": "dsse",
        "signatures": signed,
        "signaturesChecked": False,
        "note": SIGNATURES_NOT_CHECKED if signed else NO_SIGNATURE,
    }


def accept(found: Any, expect_digest: str | None = None) -> dict[str, Any]:
    """The receipt a statement carries, after refusing (exit 4) a statement that is not the one this kube-noob writes
    for it: another ``_type`` or ``predicateType``, a receipt G517 would refuse, a ``payloadDigest`` that is not its
    payload's, or any other field -- a subject, the verdict -- that is not the one read off the receipt."""
    if not isinstance(found, dict):
        raise _refuse("the statement is not a JSON object")
    if found.get("_type") != STATEMENT_TYPE:
        raise _refuse(f"_type is {found.get('_type')!r}, not {STATEMENT_TYPE!r}")
    if found.get("predicateType") != PREDICATE_TYPE:
        raise _refuse(f"predicateType {found.get('predicateType')!r} is not {PREDICATE_TYPE!r}")
    predicate = found.get("predicate")
    if not isinstance(predicate, dict) or not isinstance(predicate.get("receipt"), dict):
        raise _refuse("its predicate carries no receipt")
    held = rc.parse(predicate["receipt"], "predicate.receipt")
    computed = rc.digest_of(held["payload"])
    if predicate.get("payloadDigest") != computed:
        raise _refuse(
            f"predicate.payloadDigest is {predicate.get('payloadDigest')!r} and the receipt's payload digests to "
            f"{computed}"
        )
    contain_receipt.accept(held, expect_digest)
    expected = statement(held)
    if found != expected:
        moved = sorted(k for k in set(found) | set(expected) if k != "predicate" and found.get(k) != expected.get(k))
        moved += sorted(
            f"predicate.{k}"
            for k in set(predicate) | set(expected["predicate"])
            if k != "receipt" and predicate.get(k) != expected["predicate"].get(k)
        )
        raise _refuse(
            f"it is not the statement kube-noob writes for the receipt it carries ({', '.join(moved)}): a field "
            "outside the receipt's digest was changed"
        )
    return held


def hold(
    found: dict[str, Any], *, held: dict[str, Any], came: dict[str, Any], now: list[dict[str, Any]], where: str
) -> dict[str, Any]:
    """The receipt check with the statement's subjects held to the manifest files this run read.

    The reviewed subjects are the ``--fix`` output when the receipt has one, else the manifests given; they are
    matched by digest, as in-toto matches subjects. A reviewed subject this run did not read, or a file it read that
    is no reviewed subject, is ``manifests-changed`` (exit 1), even where the objects' content is the same: a
    statement names files, and these are not the files it names."""
    reviewed = subjects(held, ("fixed-manifests",) if _reviewed(held) == "fixed" else ("manifest",))
    read_now = [(str(i.get("path")), str(i.get("sha256"))) for i in now]
    digests_now = {sha for _, sha in read_now}
    digests_then = {s["digest"]["sha256"] for s in reviewed}
    listed = [
        {"name": s["name"], "sha256": s["digest"]["sha256"], "readThisRun": s["digest"]["sha256"] in digests_now}
        for s in reviewed
    ]
    missing = [s for s in listed if not s["readThisRun"]]
    extra = [{"name": p, "sha256": sha} for p, sha in read_now if sha not in digests_then]
    out = dict(found)
    out["attestation"] = {
        "file": where,
        "format": came["format"],
        "predicateType": PREDICATE_TYPE,
        "subjects": listed[: contain_receipt.LISTED],
        "subjectsWithheld": max(0, len(listed) - contain_receipt.LISTED),
        "missing": len(missing),
        "extra": extra[: contain_receipt.LISTED],
        "extraWithheld": max(0, len(extra) - contain_receipt.LISTED),
        "signatures": came["signatures"],
        "signaturesChecked": False,
        "note": came["note"],
    }
    if (missing or extra) and "manifests-changed" not in out["failures"]:
        out["failures"] = [f for f in contain_receipt.FAILURES if f in {*out["failures"], "manifests-changed"}]
        out["status"], out["exitCode"] = "failed", 1
    return out


def lines(found: dict[str, Any]) -> list[str]:
    """The attestation's own lines in the text view, after the receipt check's headline."""
    from kube_noob.blast_radius import flat

    a = found.get("attestation")
    if not isinstance(a, dict):
        return []
    out = [
        f"  attestation: {a['format']}, {len(a['subjects']) + a['subjectsWithheld']} reviewed subject(s), "
        f"{a['missing']} not read this run, {len(a['extra']) + a['extraWithheld']} read and not a subject"
    ]
    for s in a["subjects"]:
        if not s["readThisRun"]:
            out.append(f"  subject '{flat(s['name'])}' sha256 {str(s['sha256'])[:16]}: NOT READ this run")
    for s in a["extra"]:
        out.append(f"  read '{flat(s['name'])}' sha256 {str(s['sha256'])[:16]}: NOT A SUBJECT of the attestation")
    out.append(f"  signatures: {a['signatures']}, not checked: {flat(a['note'])}")
    return out


__all__ = ["DSSE_PAYLOAD_TYPE", "PREDICATE_TYPE", "STATEMENT_TYPE", "accept", "hold", "load", "statement", "text"]
