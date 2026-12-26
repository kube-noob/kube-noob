"""cosign signatures verified from files, with the standard library alone (G663).

Three kinds of evidence hold the verifier here. The Wycheproof vectors hold the signature schemes
(``tests/data/cosign/wycheproof.json``, a part of the vectors; ``scripts/verify_images_wycheproof.py`` runs all of
them). ``tests/data/cosign/layouts.json`` holds what real cosign binaries wrote with ``cosign save`` for images signed
in a local registry, and damaged copies of it, and ``cases.json`` holds what the same cosign binary said of each
(``scripts/verify_images_lab.py`` made both, and asks about several hundred more). ``public-good/`` is a bundle signed
through the public Fulcio and Rekor, from sigstore-go's examples. What no cosign binary writes -- a damaged annotation,
a certificate Go does not read, a log whose key has retired -- is made by ``scripts/verify_images_maker.py``, and
``scripts/verify_images_parity.py`` holds the same kinds of damage to Kyverno's own command line.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cosign_verify as cv
from kube_noob import sigcrypto, x509

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import verify_images_maker as made

DATA = Path(__file__).parent / "data" / "cosign"
LAYOUTS: dict[str, dict[str, str]] = json.loads((DATA / "layouts.json").read_text())
CASES: list[dict[str, Any]] = json.loads((DATA / "cases.json").read_text())
SHA = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512"}


def trust_file(name: str) -> str:
    return (DATA / "trust" / name).read_text()


def evidence(tmp_path: Path, layout: str, files: dict[str, str] | None = None) -> tuple[cv.ImageEvidence | None, str]:
    """One recorded layout put where a registry would have it, and read back: the image's evidence and digest."""
    root = tmp_path / "evidence"
    target = root / "registry.test" / "repo" / "saved"
    for relative, text in (files or LAYOUTS[layout]).items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    index = json.loads((target / "index.json").read_text())
    digest = next(m["digest"] for m in index["manifests"] if "image" in m["annotations"]["kind"])
    read = cv.Evidence(root)
    assert read.problems == []
    return read.get("registry.test/repo", digest), digest


def options(case: dict[str, Any]) -> cv.Options:
    fields = {
        k: trust_file(v["file"]) if isinstance(v, dict) and "file" in v else v for k, v in case["options"].items()
    }
    made = cv.Options(**fields, now=case["now"])
    if case["trustedRoot"]:
        made.trust = cv.load_trusted_root(trust_file("trusted_root.json"))
    return made


def decide(case: dict[str, Any], tmp_path: Path) -> cv.Outcome:
    found, digest = evidence(tmp_path, case["layout"])
    if case["attestation"] is not None:
        return cv.verify_attestations(found, digest, options(case), case["attestation"])
    return cv.verify_signatures(found, digest, options(case))


def named(label: str) -> dict[str, Any]:
    return next(c for c in CASES if c["case"] == label)


# -- the signature schemes, against Wycheproof ------------------------------------------------------------------------


def _vectors() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    groups = json.loads((DATA / "wycheproof.json").read_text())
    return [(g, t) for g in groups for t in g["tests"]]


def test_every_recorded_wycheproof_vector_gets_the_answer_it_asks_for() -> None:
    compared = 0
    kinds: set[str] = set()
    for group, test in _vectors():
        message, signature = bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"])
        sha = SHA[group.get("sha", "SHA-256")]
        try:
            key = x509.public_key(bytes.fromhex(group["publicKeyDer"]))
        except sigcrypto.BadKey:
            got = False  # a key of small order: no signature holds under a key that is refused
        else:
            if group["type"] == "RsassaPssVerify":
                digest = hashlib.new(sha, message).digest()
                salt, mgf = group["sLen"], SHA[group["mgfSha"]]
                got = sigcrypto.rsa_pss_verify(key.n, key.e, sha, digest, signature, salt, mgf)
            else:
                got = x509.verify(key, message, signature, sha)
        kinds.add(f"{group['file']}")
        if test["result"] == "acceptable":
            continue  # a weak or legacy form a library may take or refuse; the next test says which is which
        compared += 1
        assert got == (test["result"] == "valid"), (group["file"], test["tcId"], test["flags"])
    assert compared > 1000 and len(kinds) == 7, (compared, sorted(kinds))


def test_a_legacy_or_weak_form_is_refused_except_a_key_of_mixed_order() -> None:
    """Wycheproof calls a few vectors acceptable: a library may take them. kube-noob takes the one kind Go takes
    (an Ed25519 key with a part of small order, which is still a key) and refuses the rest."""
    said: dict[str, set[bool]] = {}
    for group, test in _vectors():
        if test["result"] != "acceptable":
            continue
        try:
            key = x509.public_key(bytes.fromhex(group["publicKeyDer"]))
            got = x509.verify(
                key, bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"]), SHA[group.get("sha", "SHA-256")]
            )
        except sigcrypto.BadKey:
            got = False
        said.setdefault(",".join(test["flags"]), set()).add(got)
    assert said.pop("MissingNull", {False}) == {False}  # an RSA DigestInfo without its NULL; the full run has 13
    assert said == {"MixedOrderPublicKey": {True}, "SmallOrderPublicKey": {False}}


def test_the_scheme_agrees_with_another_library_on_keys_and_damage_made_here() -> None:
    """Keys made on the spot, their signatures, and each signature with one bit changed: every answer is the
    `cryptography` package's. Skipped where that package is not installed; kube-noob itself never needs it."""
    pytest.importorskip("cryptography")
    import random

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    rng = random.Random(663)
    made = [ec.generate_private_key(ec.SECP256R1()) for _ in range(6)]
    made += [ec.generate_private_key(ec.SECP384R1()) for _ in range(3)]
    made += [ed25519.Ed25519PrivateKey.generate() for _ in range(6)]
    made.append(rsa.generate_private_key(65537, 2048))
    compared = held = 0
    for private in made:
        public = private.public_key()
        spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        key = x509.public_key(spki)
        for _ in range(12):
            message = rng.randbytes(rng.randrange(0, 200))
            if isinstance(private, ec.EllipticCurvePrivateKey):
                signature = private.sign(message, ec.ECDSA(hashes.SHA256()))
            elif isinstance(private, rsa.RSAPrivateKey):
                signature = private.sign(message, padding.PKCS1v15(), hashes.SHA256())
            else:
                signature = private.sign(message)
            for damaged in (
                signature,
                *(_flip(signature, rng.randrange(len(signature) * 8)) for _ in range(6)),
                signature[:-1],
                signature + b"\x00",
            ):
                try:
                    if isinstance(public, ec.EllipticCurvePublicKey):
                        public.verify(damaged, message, ec.ECDSA(hashes.SHA256()))
                    elif isinstance(public, rsa.RSAPublicKey):
                        public.verify(damaged, message, padding.PKCS1v15(), hashes.SHA256())
                    else:
                        public.verify(damaged, message)
                    theirs = True
                except InvalidSignature:
                    theirs = False
                compared += 1
                held += theirs
                assert x509.verify(key, message, damaged) == theirs, (key.name, damaged.hex())
    assert compared == 16 * 12 * 9 and 16 * 12 <= held < compared // 4


def _flip(data: bytes, bit: int) -> bytes:
    return data[: bit // 8] + bytes([data[bit // 8] ^ (1 << (bit % 8))]) + data[bit // 8 + 1 :]


def test_a_key_that_is_not_a_key_is_refused_before_any_signature_is_looked_at() -> None:
    p256 = "3059301306072a8648ce3d020106082a8648ce3d030107034200"
    off_curve = bytes.fromhex(p256 + "04" + "00" * 31 + "01" + "00" * 31 + "01")
    with pytest.raises(sigcrypto.BadKey, match="not a point"):
        x509.public_key(off_curve)
    with pytest.raises(sigcrypto.BadKey, match="small order"):
        sigcrypto.ed25519_key(bytes([1]) + bytes(31))  # the identity: every signature would hold under it
    with pytest.raises(sigcrypto.BadKey, match="canonical"):
        sigcrypto.ed25519_key(b"\xff" * 32)  # a y that is not below the prime
    with pytest.raises(sigcrypto.BadKey, match="modulus"):
        sigcrypto.rsa_key((1 << 1000) + 1, 65537)
    with pytest.raises(x509.Unsupported, match="curve"):
        x509.public_key(bytes.fromhex("3017301006072a8648ce3d020106052b810400230303000400"))  # P-521


def test_der_is_read_strictly_one_encoding_for_one_value() -> None:
    assert x509.one(bytes.fromhex("020101")).integer() == 1
    for bad, why in (
        ("02820001" + "01", "shortest"),
        ("0280", "indefinite"),
        ("02020001", "shortest"),
        ("0201", "longer"),
        ("02010100", "after the end"),
    ):
        with pytest.raises(x509.DerError, match=why):
            x509.one(bytes.fromhex(bad)).integer()
    # A signature is DER and nothing looser: the same r and s with a zero in front of r do not verify.
    key = x509.public_key(x509.pem_blocks(trust_file("a.pub"))[0][1])
    assert key.curve is sigcrypto.P256
    assert sigcrypto.ecdsa_verify(key.curve, key.x, key.y, b"\x00" * 32, bytes.fromhex("3006020100020100")) is False


# -- the public-good bundle: real Fulcio, real Rekor, real CT log ------------------------------------------------------


def _public_good() -> tuple[cv.Trust, dict[str, Any], list[x509.Certificate]]:
    folder = DATA / "public-good"
    trust = cv.load_trusted_root((folder / "trusted-root-public-good.json").read_bytes())
    bundle = json.loads((folder / "bundle-provenance.json").read_text())
    chain = bundle["verificationMaterial"]["x509CertificateChain"]["certificates"]
    return trust, bundle, [x509.certificate(base64.b64decode(c["rawBytes"])) for c in chain]


def test_a_signature_made_through_the_public_fulcio_and_rekor_verifies_part_by_part() -> None:
    """Not made here: sigstore-js signed this through the public instance in April 2023. The chain to Fulcio's
    root, the CT log's timestamp in the certificate, Rekor's signed timestamp over the entry, the entry being about
    this signature and this certificate, and the signature over the envelope each hold."""
    trust, bundle, chain = _public_good()
    leaf = chain[0]
    entry = bundle["verificationMaterial"]["tlogEntries"][0]
    when = int(entry["integratedTime"])
    built, why = x509.chain(leaf, trust.intermediates, trust.roots, when)
    assert len(built) == 3 and not why
    cv._sct_ok(leaf, built[1], trust.ctlogs)
    assert leaf.names == ["https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main"]
    assert cv.issuer_of(leaf) == "https://token.actions.githubusercontent.com"
    log_id = base64.b64decode(entry["logId"]["keyId"]).hex()
    promise = base64.b64decode(entry["inclusionPromise"]["signedEntryTimestamp"])
    body = entry["canonicalizedBody"]
    assert cv._set_ok(body, when, int(entry["logIndex"]), log_id, promise, trust.rekor[log_id])
    envelope = bundle["dsseEnvelope"]
    payload, signature = base64.b64decode(envelope["payload"]), base64.b64decode(envelope["signatures"][0]["sig"])
    assert x509.verify(leaf.key, cv.pae(envelope["payloadType"], payload), signature)
    logged = cv._entry(base64.b64decode(body))
    assert (logged.kind, logged.algorithm) == ("intoto/0.0.2", "sha256")
    assert base64.b64decode(logged.signature or "") == signature and cv._same_key(logged.key, leaf, None)
    assert logged.payload_hash == hashlib.sha256(payload).hexdigest()


def test_each_part_of_the_public_good_signature_fails_when_it_is_changed() -> None:
    trust, bundle, chain = _public_good()
    leaf = chain[0]
    entry = bundle["verificationMaterial"]["tlogEntries"][0]
    when, index = int(entry["integratedTime"]), int(entry["logIndex"])
    log_id = base64.b64decode(entry["logId"]["keyId"]).hex()
    promise = base64.b64decode(entry["inclusionPromise"]["signedEntryTimestamp"])
    body = entry["canonicalizedBody"]
    key = trust.rekor[log_id]
    assert not cv._set_ok(body, when + 1, index, log_id, promise, key)  # another time
    assert not cv._set_ok(body, when, index + 1, log_id, promise, key)  # another place in the log
    assert not cv._set_ok(body[:-4] + "AAA=", when, index, log_id, promise, key)  # another entry
    assert not cv._set_ok(body, when, index, log_id, promise, leaf.key)  # another key than the log's
    # An hour after the certificate expired there is no chain: Fulcio's certificates live ten minutes.
    assert x509.chain(leaf, trust.intermediates, trust.roots, leaf.not_after + 3600)[0] == []
    assert x509.chain(leaf, [], trust.roots, when)[0] == []  # without the intermediate
    assert x509.chain(leaf, trust.intermediates, [], when)[0] == []  # without a root
    # The CT log's timestamp is over the certificate as issued: for another issuer's key it does not hold.
    with pytest.raises(cv._Stop, match="not signed by its CT log"):
        cv._sct_ok(leaf, chain[2], trust.ctlogs)
    with pytest.raises(cv._Stop, match="not among the trusted"):
        cv._sct_ok(leaf, chain[1], {})
    envelope = bundle["dsseEnvelope"]
    payload, signature = base64.b64decode(envelope["payload"]), base64.b64decode(envelope["signatures"][0]["sig"])
    assert not x509.verify(leaf.key, cv.pae("text/plain", payload), signature)
    assert not x509.verify(leaf.key, cv.pae(envelope["payloadType"], payload + b" "), signature)


def test_a_trusted_root_that_is_half_readable_is_not_read_at_all() -> None:
    text = (DATA / "public-good" / "trusted-root-public-good.json").read_text()
    doc = json.loads(text)
    doc["tlogs"][0]["publicKey"]["rawBytes"] = "AAAA"
    with pytest.raises(cv.Unreadable, match="trusted root"):
        cv.load_trusted_root(json.dumps(doc))
    with pytest.raises(cv.Unreadable, match="mediaType"):
        cv.load_trusted_root('{"tlogs": []}')
    with pytest.raises(cv.Unreadable, match="twice"):
        cv.load_trusted_root(text.replace('"tlogs"', '"tlogs": [], "tlogs"', 1))


# -- cosign's own output and cosign's own verdicts ---------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["case"] for c in CASES])
def test_a_recorded_layout_gets_cosigns_own_verdict(case: dict[str, Any], tmp_path: Path) -> None:
    """Each layout is what a real cosign wrote, or a damaged copy; ``cosign`` in the case is what the same binary
    answered with ``verify --local-image``. kube-noob verifies exactly what cosign verifies. In the five cases
    marked as designed it answers what the record says instead, and never "verified"."""
    got = decide(case, tmp_path)
    assert (got.status, got.reason) == (case["kubeNoob"], case["reason"]), got.detail
    if case["designed"]:
        assert got.status != cv.VERIFIED
    else:
        assert got.verified == (case["cosign"] == "verified"), got.detail


def test_the_record_holds_enough_of_each_answer_to_mean_something() -> None:
    verified = [c for c in CASES if c["cosign"] == "verified"]
    assert len(CASES) > 100 and len(verified) >= 25 and len(CASES) - len(verified) >= 70
    assert {c["kubeNoob"] for c in CASES} == {cv.VERIFIED, cv.FAILED, cv.UNDETERMINED}
    assert sum(bool(c["designed"]) for c in CASES) == 5


@pytest.mark.parametrize(
    ("label", "status", "reason"),
    [
        ("a signature for another digest", cv.FAILED, cv.DIGEST_DIFFERS),
        ("the payload of another image under this signature", cv.FAILED, cv.WRONG_KEY),
        ("a: a key that did not sign", cv.FAILED, cv.WRONG_KEY),
        ("a signature cut short", cv.FAILED, cv.WRONG_KEY),
        ("a signature with a byte after it", cv.FAILED, cv.WRONG_KEY),
        ("no signature at all", cv.FAILED, cv.NO_SIGNATURE),
        ("a certificate for another identity", cv.FAILED, cv.WRONG_IDENTITY),
        ("a certificate of another issuer", cv.FAILED, cv.WRONG_ISSUER),
        ("a certificate of a root that is not trusted", cv.FAILED, cv.CERTIFICATE),
        ("a certificate without an SCT", cv.FAILED, cv.CERTIFICATE),
        ("an SCT signed by a key that is not the CT log's", cv.FAILED, cv.CERTIFICATE),
        ("an expired certificate and no log entry asked for", cv.FAILED, cv.EXPIRED),
        ("a log entry an hour after the certificate expired", cv.FAILED, cv.EXPIRED),
        ("an expired certificate, no log entry stored, one asked for", cv.UNDETERMINED, cv.LOG_ENTRY),
        ("a log entry about another signature", cv.FAILED, cv.LOG_ENTRY),
        ("the log entry of another signature beside the signature", cv.FAILED, cv.LOG_ENTRY),
        ("a log entry signed by another log", cv.FAILED, cv.LOG_ENTRY),
        ("an index whose platform manifest alone is signed", cv.FAILED, cv.NO_SIGNATURE),
        ("the platform's signature put beside the index", cv.FAILED, cv.DIGEST_DIFFERS),
        ("a payload with the digest twice, the right one last", cv.UNDETERMINED, cv.PAYLOAD),
        ("a payload with an extra critical field", cv.UNDETERMINED, cv.PAYLOAD),
        ("a payload whose keys differ in case", cv.UNDETERMINED, cv.PAYLOAD),
        ("an attestation about another image", cv.FAILED, cv.DIGEST_DIFFERS),
        ("an attestation by another key", cv.FAILED, cv.WRONG_KEY),
        ("no attestation at all", cv.FAILED, cv.NO_ATTESTATION),
        ("a bundle signed about another digest", cv.FAILED, cv.DIGEST_DIFFERS),
        ("a bundle about another image", cv.FAILED, cv.WRONG_KEY),  # the other image's bundle is by another key
        ("bundle: an entry about another signature", cv.FAILED, cv.LOG_ENTRY),
        ("bundle: a proof that leads to another root", cv.FAILED, cv.LOG_ENTRY),
        ("bundle: a checkpoint signed by another log", cv.FAILED, cv.LOG_ENTRY),
        ("bundle: another identity", cv.FAILED, cv.WRONG_IDENTITY),
        ("bundle: a promise and no proof", cv.FAILED, cv.EVIDENCE),
    ],
)
def test_an_attack_on_the_verifier_is_named_for_what_it_is(
    label: str, status: str, reason: str, tmp_path: Path
) -> None:
    got = decide(named(label), tmp_path)
    assert (got.status, got.reason) == (status, reason), got.detail


def test_an_expired_certificate_verifies_only_with_a_log_entry_from_its_lifetime(tmp_path: Path) -> None:
    """Fulcio's certificates live ten minutes. Months later the signature still verifies, because the log took
    the entry in while the certificate was valid, and for no other reason."""
    case = named("a certificate with the identity, the issuer, an SCT and a log entry")
    assert decide(case, tmp_path / "a").verified
    assert x509.certificates(trust_file("leaf0.crt"))[0].not_after < case["now"]
    without = copy.deepcopy(case)
    without["options"]["ignore_tlog"] = True
    without["options"].pop("rekor_pubkey")
    got = decide(without, tmp_path / "b")
    assert (got.status, got.reason) == (cv.FAILED, cv.EXPIRED)


def test_the_other_s_of_a_signature_verifies_as_it_does_for_cosign(tmp_path: Path) -> None:
    """Every ECDSA signature (r, s) has a twin (r, n - s). Go's verifier takes both, so cosign and Kyverno do, and
    so does kube-noob: the twin is of the same key over the same payload, and admits nothing its owner did not sign.
    What is refused is a second ENCODING of one signature."""
    assert named("the other s of the same signature")["cosign"] == "verified"
    assert decide(named("the other s of the same signature"), tmp_path).verified


def test_without_the_trust_it_needs_the_answer_is_not_determined_never_verified(tmp_path: Path) -> None:
    case = copy.deepcopy(named("a certificate with the identity, the issuer, an SCT and a log entry"))
    for missing, why in (
        ("roots", "no trusted root"),
        ("rekor_pubkey", "no Rekor key"),
        ("ctlog_pubkey", "no CT log key"),
    ):
        less = copy.deepcopy(case)
        less["options"].pop(missing)
        got = decide(less, tmp_path / missing)
        assert got.status == cv.UNDETERMINED and why in got.detail, got.detail
    keyed = copy.deepcopy(named("a log entry that is the log's own"))
    assert decide(keyed, tmp_path / "with").verified
    keyed["options"].pop("rekor_pubkey")
    assert decide(keyed, tmp_path / "without").status == cv.UNDETERMINED
    reference = copy.deepcopy(named("a: its own key"))
    reference["options"]["key"] = "k8s://kyverno/cosign-key"
    got = decide(reference, tmp_path / "reference")
    assert got.status == cv.UNDETERMINED and "only a cluster reads" in got.detail


def test_two_signatures_one_good_one_not_decidable_is_verified_and_none_good_is_not_determined(tmp_path: Path) -> None:
    files = dict(LAYOUTS["key-ab"])
    case = named("two signatures, one by the key")
    found, digest = evidence(tmp_path / "both", case["layout"], files)
    assert found is not None and found.signatures is not None and len(found.signatures) == 2
    asked = options(case)
    asked.ignore_tlog = False
    asked.rekor_pubkey = trust_file("rekor.pub")
    # Neither signature carries a log entry: Kyverno would ask Rekor about each, so nothing is decided here.
    assert cv.verify_signatures(found, digest, asked).status == cv.UNDETERMINED
    # The signature by the other key is not by this key whatever the log says: that much is decided.
    one_bad = copy.copy(found)
    one_bad.signatures = [s for s in found.signatures if b'"signer":"b"' in s.payload]
    got = cv.verify_signatures(one_bad, digest, asked)
    assert (got.status, got.reason) == (cv.FAILED, cv.WRONG_KEY)


# -- the evidence directory --------------------------------------------------------------------------------------------


def _write(root: Path, layout: str) -> Path:
    target = root / "registry.test" / "repo" / "saved"
    for relative, text in LAYOUTS[layout].items():
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_text(text)
    return target


def test_a_blob_that_is_not_what_its_digest_says_makes_the_layout_unread(tmp_path: Path) -> None:
    target = _write(tmp_path, "key-a")
    payload = next(p for p in (target / "blobs" / "sha256").iterdir() if b"docker-manifest-digest" in p.read_bytes())
    payload.write_bytes(payload.read_bytes().replace(b"cosign", b"COSIGN"))
    read = cv.Evidence(tmp_path)
    assert read.images == {} and "does not have the digest it is stored under" in read.problems[0]


def test_a_layout_is_read_inside_the_directory_given_and_nowhere_else(tmp_path: Path) -> None:
    outside = _write(tmp_path / "outside", "key-a")
    inside = tmp_path / "inside" / "registry.test" / "repo"
    inside.mkdir(parents=True)
    (inside / "saved").symlink_to(outside, target_is_directory=True)
    read = cv.Evidence(tmp_path / "inside")
    assert read.images == {}
    # A blob that is a link out of the directory is not followed either.
    target = _write(tmp_path / "linked", "key-a")
    payload = next(p for p in (target / "blobs" / "sha256").iterdir() if b"docker-manifest-digest" in p.read_bytes())
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_bytes(payload.read_bytes())
    payload.unlink()
    payload.symlink_to(elsewhere)
    read = cv.Evidence(tmp_path / "linked")
    assert read.images == {} and "link" in read.problems[0]


def test_a_layout_outside_registry_and_repository_has_no_repository_and_is_not_guessed(tmp_path: Path) -> None:
    for relative, text in LAYOUTS["key-a"].items():
        (tmp_path / "saved" / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "saved" / relative).write_text(text)
    read = cv.Evidence(tmp_path)
    assert read.images == {} and "repository is not known" in read.problems[0]
    with pytest.raises(cv.Unreadable):
        cv.Evidence(tmp_path / "missing")


def test_the_repository_of_evidence_is_named_as_cosign_names_it() -> None:
    hub = "index.docker.io/library/nginx"
    for written in ("nginx", "library/nginx", "docker.io/nginx", "docker.io/library/nginx", "index.docker.io/nginx"):
        assert cv.canonical_repository(written) == hub
    assert cv.canonical_repository("org/app") == "index.docker.io/org/app"
    assert cv.canonical_repository("localhost/app") == "localhost/app"
    assert cv.canonical_repository("ghcr.io/org/app") == "ghcr.io/org/app"
    assert cv.canonical_repository("host:5000/app") == "host:5000/app"
    for unreadable in ("Org/app", "ghcr.io/Org/app", "a", "ghcr.io/a b", "ghcr.io/"):
        with pytest.raises(ValueError, match="cosign cannot read"):
            cv.canonical_repository(unreadable)


# -- small parts -------------------------------------------------------------------------------------------------------


def test_the_inclusion_proof_of_every_leaf_of_small_trees_leads_to_the_root() -> None:
    """RFC 6962's tree, built the way the RFC writes it (by halving), against the proof walked the other way."""

    def root(leaves: list[bytes]) -> bytes:
        if len(leaves) == 1:
            return hashlib.sha256(b"\x00" + leaves[0]).digest()
        k = 1 << ((len(leaves) - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + root(leaves[:k]) + root(leaves[k:])).digest()

    def path(index: int, leaves: list[bytes]) -> list[bytes]:
        if len(leaves) == 1:
            return []
        k = 1 << ((len(leaves) - 1).bit_length() - 1)
        if index < k:
            return [*path(index, leaves[:k]), root(leaves[k:])]
        return [*path(index - k, leaves[k:]), root(leaves[:k])]

    checked = 0
    for size in range(1, 40):
        leaves = [f"leaf {i} of {size}".encode() for i in range(size)]
        for index in range(size):
            proof = path(index, leaves)
            leaf = hashlib.sha256(b"\x00" + leaves[index]).digest()
            assert cv.inclusion_root(index, size, leaf, proof) == root(leaves)
            assert cv.inclusion_root(index, size, leaf, [*proof, b"\x00" * 32]) is None
            if proof:
                assert cv.inclusion_root(index, size, leaf, proof[:-1]) is None
                assert cv.inclusion_root((index + 1) % size, size, leaf, proof) != root(leaves)
            checked += 1
    assert checked == 780 and cv.inclusion_root(5, 5, b"", []) is None


def test_the_pattern_matcher_is_kyvernos() -> None:
    assert cv.wildcard("*", "") and cv.wildcard("", "") and not cv.wildcard("", "a")
    assert cv.wildcard("ghcr.io/org/*", "ghcr.io/org/app:v1") and not cv.wildcard("ghcr.io/org/*", "ghcr.io/other/app")
    assert cv.wildcard("a?c", "abc") and not cv.wildcard("a?c", "ac") and cv.wildcard("a*b*c", "a--b--c")
    assert cv.wildcard(
        "https://github.com/acme/*", "https://github.com/acme/app/.github/workflows/x.yml@refs/heads/main"
    )


def test_a_simple_signing_payload_is_one_image_or_it_is_not_read() -> None:
    digest = "sha256:" + "a" * 64
    good = json.dumps(
        {
            "critical": {
                "identity": {"docker-reference": "x"},
                "image": {"docker-manifest-digest": digest},
                "type": "cosign container image signature",
            },
            "optional": {"k": "v"},
        }
    )
    assert cv.simple_signing(good.encode()) == (digest, {"k": "v"})
    assert cv.simple_signing(b"{}") == ("", None)
    for odd in (
        good.replace('"critical"', '"Critical"'),
        good.replace('"image": {', '"image": {"x":1,'),
        good.replace('"optional"', '"extra":1,"optional"'),
        good.replace('{"critical"', '{"critical":{},"critical"'),
    ):
        with pytest.raises(cv._Stop) as caught:
            cv.simple_signing(odd.encode())
        assert caught.value.status == cv.UNDETERMINED
    with pytest.raises(cv._Stop) as caught:
        cv.simple_signing(b"[1]")
    assert caught.value.status == cv.FAILED


# -- made-up signatures: what Kyverno 1.19.2 answers was read from its command line, or from sigstore-go's source ------

NOW = 1_790_000_000
A, B, LOG = made.Key("a"), made.Key("b"), made.Key("log")
ROOT = made.certificate("root", made.Key("root"), start=NOW - 900 * made.DAY, end=NOW + 900 * made.DAY, authority=True)
MID = made.certificate(
    "mid", made.Key("mid"), ROOT, start=NOW - 900 * made.DAY, end=NOW + 900 * made.DAY, authority=True
)
WHO, ISSUER = "https://ci.example/build", "https://issuer.example"
WHO_NAME = ((made.URI, WHO.encode()),)
BY_KEY = {"key": A.pem, "ignore_tlog": True}


def leaf(names: Any = WHO_NAME, key: made.Key = A, issuer: made.Cert = MID, **more: Any) -> made.Cert:
    return made.certificate("leaf", key, issuer, NOW - 3600, NOW + 3600, names, **more)


def signed_image(tmp_path: Path, asked: dict[str, Any], *layers: Callable[[str], made.Layer]) -> cv.Outcome:
    """The answer for an image that has these layers in its ``.sig`` manifest."""
    saved = made.Saved(tmp_path / f"made{len(list(tmp_path.iterdir()))}")
    image = saved.image("registry.test/repo", lambda d: [layer(d) for layer in layers])
    read = cv.Evidence(saved.root)
    return cv.verify_signatures(read.get("registry.test/repo", image), image, cv.Options(now=NOW, **asked))


def test_an_annotation_that_is_damaged_ends_the_signature_also_where_the_rule_makes_no_use_of_it(
    tmp_path: Path,
) -> None:
    """cosign copies a signature with all its annotations before it looks at it (``static.Copy``). Each of these was
    verified here and refused by Kyverno, though the signature itself is good."""
    good = {"SignedEntryTimestamp": "AAAA", "Payload": {"body": "x", "integratedTime": 1, "logIndex": 2, "logID": "a"}}
    assert signed_image(tmp_path, BY_KEY, lambda d: made.signature(A, d, bundle=json.dumps(good))).verified
    assert signed_image(tmp_path, BY_KEY, lambda d: made.signature(A, d, bundle="{}", rfc3161timestamp="{}")).verified
    for damage in (
        {"bundle": "{broken"},
        {"bundle": "[]"},
        {"bundle": '{"SignedEntryTimestamp": "%%%"}'},
        {"bundle": '{"payload": {"INTEGRATEDTIME": "1"}}'},  # Go matches a name whatever its case
        {"bundle": '{"Payload": {"logIndex": 1.5}}'},
        {"rfc3161timestamp": "no JSON"},
        {"rfc3161timestamp": '{"SignedRFC3161Timestamp": 5}'},
        {"certificate": "no certificate"},
        {"certificate": leaf().pem + "text after it\n"},
        {"certificate": leaf().pem, "chain": MID.pem + "text after it"},
        {"certificate": leaf().pem, "chain": MID.pem + B.pem},
    ):
        got = signed_image(tmp_path, BY_KEY, lambda d, damage=damage: made.signature(A, d, **damage))  # type: ignore[misc]
        assert got.status == cv.FAILED, (damage, got)
    # A chain is read only where there is a certificate for it, and text before a block is passed over.
    assert signed_image(tmp_path, BY_KEY, lambda d: made.signature(A, d, chain="nothing")).verified
    assert signed_image(tmp_path, BY_KEY, lambda d: made.signature(A, d, certificate="note\n" + leaf().pem)).verified


def test_a_layer_without_the_annotation_for_a_signature_is_no_attestation(tmp_path: Path) -> None:
    """An attestation carries an empty one. Kyverno: signature layer ... is missing the annotation."""
    for notes, status in (({made.SIGNATURE: ""}, cv.VERIFIED), ({}, cv.FAILED)):
        saved = made.Saved(tmp_path / status.replace(" ", "-"))
        image = saved.image(
            "registry.test/repo",
            attestations=lambda d, notes=notes: [(made.envelope(A, made.statement(d, {"a": 1})), notes)],
        )
        found = cv.Evidence(saved.root).get("registry.test/repo", image)
        got = cv.verify_attestations(found, image, cv.Options(now=NOW, **BY_KEY), made.SCAN)
        assert got.status == status, got


def test_an_ecdsa_signature_may_be_two_numbers_side_by_side_but_a_logs_may_not(tmp_path: Path) -> None:
    def raw(d: str) -> made.Layer:
        body = made.payload(d)
        return body, {made.SIGNATURE: made.b64(A.sign(body, raw=True))}

    def flipped(d: str) -> made.Layer:
        body, notes = raw(d)
        damaged = bytearray(base64.b64decode(notes[made.SIGNATURE]))
        damaged[-1] ^= 1
        return body, {made.SIGNATURE: made.b64(bytes(damaged))}

    assert signed_image(tmp_path, BY_KEY, raw).verified
    assert signed_image(tmp_path, BY_KEY, flipped).reason == cv.WRONG_KEY
    key = x509.public_key(LOG.der)
    message = made.compact({"body": "YQ==", "integratedTime": 5, "logIndex": 1, "logID": "ab"})
    assert cv._set_ok("YQ==", 5, 1, "ab", LOG.sign(message), key)
    assert not cv._set_ok("YQ==", 5, 1, "ab", LOG.sign(message, raw=True), key)  # ``ecdsa.VerifyASN1``


def test_a_certificate_with_a_chain_beside_it_verifies_nothing_as_in_kyverno(tmp_path: Path) -> None:
    """Kyverno 1.19.2: failed to load validate certificate chain: certificate does not include required embedded SCT.
    It checks the chain before it reads what the rule says of the CT log."""
    alone = {"cert": leaf().pem, "ignore_tlog": True, "ignore_sct": True}
    assert signed_image(tmp_path, alone, lambda d: made.signature(A, d)).verified
    got = signed_image(tmp_path, {**alone, "cert_chain": MID.pem + ROOT.pem}, lambda d: made.signature(A, d))
    assert (got.status, got.reason) == (cv.FAILED, cv.POLICY) and "certChain" in got.detail


def logged(**more: Any) -> Callable[[str], made.Layer]:
    def layer(d: str) -> made.Layer:
        body, notes = made.signature(A, d)
        return body, {**notes, made.LOG: made.log_entry(LOG, (body, notes), more.pop("by", A.pem), NOW - 60, **more)}

    return layer


def test_a_log_entry_has_every_field_of_its_kind(tmp_path: Path) -> None:
    """Rekor's own reader refuses an entry with a field missing, so cosign has no entry to compare: failed to extract
    signature from bundle. The log signed each of these."""
    asked = {"key": A.pem, "rekor_pubkey": LOG.pem}
    assert signed_image(tmp_path, asked, logged()).verified
    empty = {"signature": {"content": "", "publicKey": {"content": made.b64(A.pem.encode())}}}
    for damage in ({"by": A.pem + "text after it\n"}, {"by": A.pem.replace("PUBLIC KEY", "CERTIFICATE")}, empty):
        got = signed_image(tmp_path, asked, logged(**damage))
        assert (got.status, got.reason) == (cv.FAILED, cv.LOG_ENTRY), (damage, got)


def test_the_signature_in_a_log_entry_has_to_hold_over_the_hash_of_the_entry(tmp_path: Path) -> None:
    """Asked of Kyverno 1.19.2, on a new seed: a key with ``signatureAlgorithm: sha512`` signs over SHA-512, the entry
    names a SHA-256, and Rekor's reader stops there: failed to extract signature from bundle: verifying signature."""

    def layer(d: str) -> made.Layer:
        body = made.payload(d)
        notes = {made.SIGNATURE: made.b64(A.sign(body, "sha512"))}
        return body, {**notes, made.LOG: made.log_entry(LOG, (body, notes), A.pem, NOW - 60)}

    asked = {"key": A.pem, "algorithm": "sha512"}
    assert signed_image(tmp_path, {**asked, "ignore_tlog": True}, layer).verified
    got = signed_image(tmp_path, {**asked, "rekor_pubkey": LOG.pem}, layer)
    assert (got.status, got.reason) == (cv.FAILED, cv.LOG_ENTRY) and "does not hold" in got.detail, got
    assert signed_image(tmp_path, {"key": A.pem, "rekor_pubkey": LOG.pem}, logged()).verified


def test_a_log_entry_with_a_field_in_another_case_is_not_called_unreadable(tmp_path: Path) -> None:
    """Asked of Kyverno 1.19.2, on a new seed: Go reads ``LOGINDEX`` as ``logIndex``, and the image is taken. Here it is
    neither verified nor said not to be."""
    asked = {"key": A.pem, "rekor_pubkey": LOG.pem}
    for name, other in (("logIndex", "LOGINDEX"), ("logID", "LogID"), ("Payload", "payload")):

        def layer(d: str, name: str = name, other: str = other) -> made.Layer:
            body, notes = logged()(d)
            assert f'"{name}"' in notes[made.LOG]
            return body, {**notes, made.LOG: notes[made.LOG].replace(f'"{name}"', f'"{other}"')}

        got = signed_image(tmp_path, asked, layer)
        assert (got.status, got.reason) == (cv.UNDETERMINED, cv.LOG_ENTRY) and "another case" in got.detail, got


KEYLESS = {"roots": ROOT.pem, "subject": WHO, "issuer": ISSUER, "ignore_tlog": True, "ignore_sct": True}


def by(cert: made.Cert) -> Callable[[str], made.Layer]:
    return lambda d: made.signature(cert.key, d, certificate=cert.pem, chain=MID.pem + ROOT.pem)


def test_a_name_sigstore_does_not_read_is_no_name(tmp_path: Path) -> None:
    """Fulcio's own kind of name counts where it is the only one of its kind (``UnmarshalOtherNameSAN``)."""
    asked = {**KEYLESS, "subject": "robot"}
    mine, other = made.other_name("robot"), made.other_name("x", "1.2.3")
    assert signed_image(tmp_path, asked, by(leaf([mine]))).verified
    for names in ([mine, mine], [other, mine], [mine, other], [(0xA1, b"robot")], [(0x01, b"robot")]):
        got = signed_image(tmp_path, asked, by(leaf(names)))
        assert (got.status, got.reason) == (cv.FAILED, cv.WRONG_IDENTITY), (names, got)
    # With another kind of name beside them the certificate still has that one.
    assert signed_image(tmp_path, KEYLESS, by(leaf([(made.URI, WHO.encode()), mine, mine]))).verified


def test_a_regular_expression_that_does_not_compile_is_an_error_also_where_the_subject_matched(tmp_path: Path) -> None:
    assert signed_image(tmp_path, {**KEYLESS, "subject_regexp": "nobody"}, by(leaf())).verified
    got = signed_image(tmp_path, {**KEYLESS, "subject_regexp": "("}, by(leaf()))
    assert got.status == cv.FAILED and "invalid regexp" in got.detail


@pytest.mark.parametrize(
    "more",
    [
        made.extension("2.5.29.35", x509.encode(0x30, b""), True),
        made.extension("2.5.29.14", x509.encode(0x04, b"id"), True),
        made.extension("1.3.6.1.5.5.7.1.1", x509.encode(0x30, b""), True),
        made.extension("2.5.29.14", x509.encode(0x30, b"")),
        made.extension("2.5.29.35", b"\x04\x00"),
        made.extension("1.3.6.1.5.5.7.1.1", x509.encode(0x30, b"\x04\x00")),
        made.extension("2.5.29.31", x509.encode(0x30, b"\x04\x00")),
        made.extension("2.5.29.32", x509.encode(0x30, x509.encode(0x30, made._oid("1.2.3")) * 2)),
        made.extension("2.5.29.19", x509.encode(0x30, b"\x01\x01\x05")),
        made.extension("2.5.29.19", x509.encode(0x30, x509.encode(0x02, b"\x01" + bytes(8)))),
        made.extension("2.5.29.33", x509.encode(0x30, x509.encode(0x30, made._oid("1.2.3")))),
        made.extension("2.5.29.36", b"\x04\x01a"),
        made.extension("2.5.29.36", x509.encode(0x30, b"\x80\x00")),
        made.extension("2.5.29.54", b"\x04\x01a"),
        made.extension("2.5.29.15", b"\x03\x02\x01\x07"),
        made.extension("2.5.29.15", b"\x03\x02\x08\x00"),
        x509.encode(0x30, made._oid("1.2.3") + b"\x01\x01\xff" + b"\x04\x00" * 2),
    ],
    ids=["critical AKI", "critical SKI", "critical AIA", "SKI", "AKI", "AIA", "CRL", "policy twice", "constraints",
         "path length", "policy mappings", "policy constraints", "no number", "inhibit any", "spare bits set",
         "eight spare bits", "two values"],
)  # fmt: skip
def test_a_certificate_go_does_not_parse_is_not_read(more: bytes) -> None:
    """``processExtensions`` of go1.27.5's crypto/x509, for the extensions nothing here has a use for."""
    assert x509.certificate(leaf().der).names == [WHO]
    with pytest.raises(x509.DerError):
        x509.certificate(leaf(more=[more]).der)


def _with_key(spki: bytes) -> bytes:
    key = made.Key("a")
    key.der = spki
    return made.certificate("other", key, ROOT, NOW - 9999, NOW + 9999, authority=True).der


def test_a_certificate_with_a_key_go_does_not_read_ends_the_file_it_stands_in() -> None:
    """crypto/x509 reads the key together with the certificate, so one it cannot read is an error for a whole chain or
    trusted root, also where another certificate of it would do."""
    curve, on_curve = made._oid("1.2.840.10045.2.1"), made._oid("1.2.840.10045.3.1.7")
    point = A.der[-66:]
    assert x509.certificate(_with_key(A.der)).is_ca

    def spki(algorithm: bytes, bits: bytes) -> bytes:
        return x509.encode(0x30, x509.encode(0x30, algorithm) + x509.encode(0x03, bits))

    for bad in (
        spki(curve + on_curve, point[:-1] + bytes([point[-1] ^ 1])),
        spki(curve + made._oid("1.2.3"), point),
        spki(curve, point),
        spki(made._oid("1.3.101.112"), b"\x00" + b"a" * 31),
        spki(made._oid("1.3.101.112") + b"\x05\x00", b"\x00" + b"a" * 32),
        spki(made._oid("1.2.840.113549.1.1.1"), b"\x00" + x509.encode(0x30, b"\x02\x01\x0b\x02\x01\x03")),
    ):
        with pytest.raises((x509.DerError, x509.Unsupported)):
            x509.certificate(_with_key(bad))
        pem = made.pem("CERTIFICATE", ROOT.der) + made.pem("CERTIFICATE", _with_key(bad))
        with pytest.raises((x509.DerError, x509.Unsupported)):
            x509.certificates_only(pem)


def test_name_constraints_on_a_certificate_that_is_not_needed_are_not_passed_over() -> None:
    held = made.extension("2.5.29.30", x509.encode(0x30, x509.encode(0xA0, x509.encode(0x30, b"\x82\x01a"))))
    with pytest.raises(x509.Unsupported, match="name constraints"):
        x509.certificate(leaf(more=[held]).der)


def test_a_time_that_is_no_date_is_not_counted_on() -> None:
    def at(text: bytes) -> int:
        return x509._time(x509.Node(0x18, text, b""))

    assert at(b"20260228235959Z") == 1772323199
    for text in (b"20260230000000Z", b"20260101240000Z", b"20260101006000Z", b"20260101235960Z", b"00000101000000Z"):
        with pytest.raises(x509.DerError):
            at(text)


def test_a_set_in_the_place_of_a_sequence_is_not_read() -> None:
    assert x509.public_key(A.der).kind == "ecdsa"
    for tag in (0x31, 0x33, 0x2E):
        with pytest.raises(x509.DerError):
            x509.public_key(bytes([tag]) + A.der[1:])
        with pytest.raises(x509.DerError):
            x509.certificate(bytes([tag]) + leaf().der[1:])


def test_a_chain_under_policy_constraints_is_not_followed() -> None:
    """Go holds a chain to an authority's requireExplicitPolicy whether or not the extension is critical."""
    strict = made.certificate(
        "mid", made.Key("mid"), ROOT, NOW - 9999, NOW + 9999, authority=True,
        more=[made.extension("2.5.29.36", x509.encode(0x30, b"\x80\x01\x00"))],
    )  # fmt: skip
    chain = [x509.certificate(c.der) for c in (leaf(), strict, ROOT)]
    with pytest.raises(x509.Unsupported, match="policy constraints"):
        x509.chain(chain[0], chain[1:2], chain[2:], NOW)


def test_pss_on_a_certificate_has_one_form() -> None:
    """Go knows an RSA-PSS signature whose salt is as long as its hash, with one hash for both, and no other."""

    def params(hash_oid: str, mask_oid: str, salt: int) -> bytes:
        def named(oid: str) -> bytes:
            return x509.encode(0x30, made._oid(oid) + b"\x05\x00")

        mask = x509.encode(0x30, made._oid("1.2.840.113549.1.1.8") + named(mask_oid))
        return x509.encode(0x30, x509.encode(0xA0, named(hash_oid)) + x509.encode(0xA1, mask)
                           + x509.encode(0xA2, made._number(salt)))  # fmt: skip

    sha256, sha384 = "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2"
    assert x509._pss_hash(params(sha256, sha256, 32)) == "sha256"
    for odd in (params(sha256, sha256, 20), params(sha256, sha384, 32), params("1.3.14.3.2.26", "1.3.14.3.2.26", 20)):
        assert x509._pss_hash(odd) == ""
    assert x509._pss_hash(b"") == ""


def test_pem_is_read_as_go_reads_it() -> None:
    body = base64.b64encode(b"abc").decode()
    good = f"-----BEGIN X-----\n{body}\n-----END X-----\n"
    assert x509.pem_blocks("text before\n" + good + good) == [("X", b"abc")] * 2
    for odd in (
        f"text -----BEGIN X-----\n{body}\n-----END X-----\n",
        f"-----BEGIN X-----\n{body}-----END X-----\n",
        f"-----BEGIN X-----\n{body}\n-----END X-----text\n",
        f"-----BEGIN X-----\n{body}\n-----END Y-----\n",
        "-----BEGIN X-----\n%%%\n-----END X-----\n",
    ):
        assert x509.pem_blocks(odd) == [], odd
    assert x509.pem_decode((good + "after").encode())[1] == b"after"


# -- bundles -----------------------------------------------------------------------------------------------------------


def bundled(
    tmp_path: Path, *attached: Callable[[str], Any], wanted: str | None = None, valid: dict[str, str] | None = None,
    chains: list[list[made.Cert]] | None = None, **asked: Any,
) -> cv.Outcome:  # fmt: skip
    """The answer for an image with these bundles attached, by a keyless attestor unless a key is given."""
    saved = made.Saved(tmp_path / f"made{len(list(tmp_path.iterdir()))}")
    image = saved.image("registry.test/repo", bundles=lambda d: [one(d) for one in attached])
    root = json.dumps(made.trusted_root(LOG, chains or [[MID, ROOT]], valid))
    who = {} if "key" in asked else {"subject": WHO, "issuer": ISSUER}
    o = cv.Options(bundle=True, now=NOW, trust=cv.load_trusted_root(root), **{**who, **asked})
    found = cv.Evidence(saved.root).get("registry.test/repo", image)
    return cv.verify_signatures(found, image, o) if wanted is None else cv.verify_attestations(found, image, o, wanted)


def one_bundle(predicate: Any = None, cert: made.Cert | None = None, **more: Any) -> Callable[[str], dict[str, Any]]:
    return lambda d: made.bundle(A, made.statement(d, predicate or {"a": 1}), LOG, NOW - 60, cert or leaf(), **more)


def changed(**material: Any) -> Callable[[str], dict[str, Any]]:
    def one(d: str) -> dict[str, Any]:
        whole = one_bundle()(d)
        whole["verificationMaterial"].update(material)
        return whole

    return one


def test_a_log_key_past_its_validity_does_not_date_a_bundle(tmp_path: Path) -> None:
    """``VerifySET`` of sigstore-go 1.3.0: rekor log public key not valid at payload integrated time. Whoever holds a
    retired key can still write any date with it."""
    assert bundled(tmp_path, one_bundle()).verified
    assert bundled(
        tmp_path, one_bundle(), valid={"start": "2020-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"}
    ).verified
    for valid in (
        {"start": "2020-01-01T00:00:00Z", "end": "2023-01-01T00:00:00Z"},
        {"start": "2099-01-01T00:00:00Z"},
    ):
        got = bundled(tmp_path, one_bundle(), valid=valid)
        assert (got.status, got.reason) == (cv.FAILED, cv.LOG_ENTRY) and "not valid" in got.detail
        keyed = bundled(
            tmp_path, lambda d: made.bundle(A, made.statement(d, {}), LOG, NOW - 60), valid=valid, key=A.pem
        )
        assert keyed.status == cv.FAILED
    # The last second counts, and the start of a window is rounded up, not down.
    at = (NOW - 60, NOW - 60)
    trust = cv.load_trusted_root(json.dumps(made.trusted_root(LOG, [[MID, ROOT]])))
    trust.log_windows = dict.fromkeys(trust.log_windows, at)
    read = cv._read_bundle(json.dumps(one_bundle()("sha256:" + "0" * 64)).encode())
    assert cv._bundle_log(read, None, trust) == [NOW - 60]
    assert cv._seconds("2026-01-01T00:00:00.5Z", up=True) == (cv._seconds("2026-01-01T00:00:00Z") or 0) + 1


def test_a_trusted_root_sigstore_does_not_load_is_not_loaded(tmp_path: Path) -> None:
    good = made.trusted_root(LOG, [[MID, ROOT]])
    assert cv.load_trusted_root(json.dumps(good)).log_windows
    for path, value in (
        (("tlogs", 0, "publicKey", "validFor"), {}),
        (("tlogs", 0, "publicKey", "validFor"), None),
        (("tlogs", 0, "publicKey", "validFor"), {"end": "2099-01-01T00:00:00Z"}),
        (("tlogs", 0, "publicKey", "keyDetails"), "PKIX_ED25519"),
        (("tlogs", 0, "hashAlgorithm"), "SHA2_512"),
        (("tlogs", 0, "logId"), None),
        (("certificateAuthorities", 0, "certChain"), {}),
        (("mediaType",), "application/vnd.dev.sigstore.trustedroot+json;version=9"),
    ):
        odd = copy.deepcopy(good)
        at: Any = odd
        for step in path[:-1]:
            at = at[step]
        at[path[-1]] = value
        with pytest.raises(cv.Unreadable):
            cv.load_trusted_root(json.dumps(odd))


def test_an_authority_of_a_trusted_root_vouches_with_its_own_certificates_alone(tmp_path: Path) -> None:
    """sigstore-go asks one authority after the other, each with the chain it is listed with."""
    stranger = made.certificate("other", made.Key("other"), None, NOW - 9999, NOW + 9999, authority=True)
    assert bundled(tmp_path, one_bundle(), chains=[[stranger], [MID, ROOT]]).verified
    apart = bundled(tmp_path, one_bundle(), chains=[[MID, stranger], [ROOT]])
    assert (apart.status, apart.reason) == (cv.FAILED, cv.CERTIFICATE)


def test_a_referrer_that_cannot_be_read_is_not_left_out_unsaid(tmp_path: Path) -> None:
    """Every attestation of a type has to meet the conditions of a rule, so one that is there and not read leaves the
    image not determined, and never verified by the others."""

    def with_file(name: str, change: Callable[[bytes], bytes]) -> cv.Outcome:
        saved = made.Saved(tmp_path / name)
        image = saved.image("registry.test/repo", bundles=lambda d: [one_bundle({"a": 1})(d), one_bundle({"a": 2})(d)])
        listed = saved.referrers["repo", image]
        path = next(saved.root.rglob(listed[1]["digest"][7:]))
        raw = change(path.read_bytes())
        path.unlink()
        (path.parent / hashlib.sha256(raw).hexdigest()).write_bytes(raw)
        root = cv.load_trusted_root(json.dumps(made.trusted_root(LOG, [[MID, ROOT]])))
        o = cv.Options(bundle=True, now=NOW, trust=root, subject=WHO, issuer=ISSUER)
        return cv.verify_attestations(cv.Evidence(saved.root).get("registry.test/repo", image), image, o, made.SCAN)

    assert len(with_file("plain", lambda raw: raw).statements) == 2
    assert len(with_file("escaped", lambda raw: raw.replace(b'"subject"', b'"sub\\u006aect"')).statements) == 2
    padded = with_file("long", lambda raw: raw[:-1] + b',"annotations":{"a":"' + b"x" * 1_200_000 + b'"}}')
    assert len(padded.statements) == 2
    for name, change in (
        ("twice", lambda raw: raw[:-1] + b',"annotations":{"a":"1","a":"2"}}'),
        ("case", lambda raw: raw.replace(b'"subject"', b'"Subject"')),
        ("huge", lambda raw: raw[:-1] + b',"annotations":{"a":"' + b"x" * (cv.MAX_BLOB + 1) + b'"}}'),
    ):
        got = with_file(name, change)
        assert (got.status, got.reason) == (cv.UNDETERMINED, cv.EVIDENCE), (name, got.detail)


def test_a_bundle_that_does_not_load_ends_the_image_whatever_the_others_say(tmp_path: Path) -> None:
    """``fetchBundles`` answers an error at the first bundle sigstore-go does not load, and it reads each log entry
    while it loads one, also an entry of a log nobody trusts."""
    good = one_bundle()
    entry = good("sha256:" + "0" * 64)["verificationMaterial"]["tlogEntries"][0]
    odd = {**entry, "canonicalizedBody": made.b64(b"{}"), "logId": {"keyId": made.b64(b"another log")}}
    bare = {**entry, "inclusionProof": {**entry["inclusionProof"], "checkpoint": {}}}
    for bad in (
        changed(tlogEntries=[odd]),
        changed(tlogEntries=[bare]),
        changed(tlogEntries=[{**entry, "logIndex": "1_0"}]),
        changed(publicKey={"hint": "x"}),  # a certificate and a key: one or the other
        lambda d: {**good(d), "messageSignature": {"signature": "AAAA"}},
        lambda d: json.dumps(good(d)).encode() + b" " * cv.MAX_BUNDLE,  # over Kyverno's 10,000,000 bytes
        lambda d: {**good(d), "mediaType": "x"},
    ):
        got = bundled(tmp_path, good, bad)
        assert (got.status, got.reason) == (cv.FAILED, cv.EVIDENCE), got
    # Of these it is not known here whether sigstore-go loads them, so the good one beside them proves nothing.
    for unknown in (
        lambda d: {**good(d), "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2"},
        lambda d: {**good(d), "newField": 1},
        lambda d: json.dumps(good(d)).replace('"mediaType"', '"mediaType": "x", "mediaType"', 1).encode(),
    ):
        assert bundled(tmp_path, good, unknown).status == cv.UNDETERMINED
    # A signature over a message loads, and says nothing about the envelope beside it.
    message = {"messageSignature": {"messageDigest": {}, "signature": "AAAA"}}
    plain = lambda d: {**{k: v for k, v in good(d).items() if k != "dsseEnvelope"}, **message}  # noqa: E731
    assert bundled(tmp_path, good, plain).verified and bundled(tmp_path, plain).status == cv.UNDETERMINED


def test_a_signature_in_a_bundle_that_names_another_key_is_passed_over(tmp_path: Path) -> None:
    """go-securesystemslib compares the name with the ssh fingerprint of the key that is to verify it."""
    mine = cv._ssh_fingerprint(x509.public_key(A.der))
    assert bundled(tmp_path, one_bundle(key_id=mine)).verified
    got = bundled(tmp_path, one_bundle(key_id="SHA256:another"))
    assert (got.status, got.reason) == (cv.FAILED, cv.WRONG_KEY)


def test_a_checkpoint_is_of_rekors_first_version_and_signed_by_the_log_alone(tmp_path: Path) -> None:
    got = bundled(tmp_path, one_bundle(origin="rekor.example"))
    assert (got.status, got.reason) == (cv.UNDETERMINED, cv.LOG_ENTRY)
    got = bundled(tmp_path, one_bundle(witness="\u2014 witness.example AAAAAAAA\n"))
    assert (got.status, got.reason) == (cv.UNDETERMINED, cv.LOG_ENTRY)


def test_a_timestamp_of_an_authority_beside_the_log_entry_is_not_passed_over(tmp_path: Path) -> None:
    """The certificate has to be valid at each time that is given, and this one is not followed."""
    stamped = changed(timestampVerificationData={"rfc3161Timestamps": [{"signedTimestamp": "AAAA"}]})
    got = bundled(tmp_path, stamped)
    assert (got.status, got.reason) == (cv.UNDETERMINED, cv.LOG_ENTRY)


# -- the evidence: links, pipes, and what is not there -----------------------------------------------------------------


def _key_a(root: Path) -> tuple[Path, str]:
    target = _write(root, "key-a")
    index = json.loads((target / "index.json").read_text())
    return target, str(next(m["digest"] for m in index["manifests"] if "image" in m["annotations"]["kind"]))


def test_an_index_that_is_a_link_or_no_file_is_not_followed_and_nothing_waits_on_it(tmp_path: Path) -> None:
    outside, _ = _key_a(tmp_path / "outside")
    ways: list[tuple[str, Callable[[Path], None]]] = [
        ("link", lambda index: index.symlink_to(outside / "index.json")),
        ("device", lambda index: index.symlink_to("/dev/zero")),
        ("directory", lambda index: index.mkdir()),
        ("long", lambda index: index.write_bytes(b'{"a": "' + b"x" * cv.MAX_INDEX + b'"}')),
    ]
    if hasattr(os, "mkfifo"):
        ways.append(("pipe", os.mkfifo))
    for name, replace in ways:
        target, digest = _key_a(tmp_path / name)
        (target / "index.json").unlink()
        replace(target / "index.json")
        read = cv.Evidence(tmp_path / name)
        assert read.images == {} and len(read.problems) == 1, name
        assert "could not be read" in read.missing("registry.test/repo", digest), name


def test_evidence_that_was_not_saved_or_not_read_is_not_a_missing_signature(tmp_path: Path) -> None:
    target, digest = _key_a(tmp_path)
    read = cv.Evidence(tmp_path)
    assert "no evidence was saved" in read.missing("registry.test/other", digest)
    assert "no evidence was saved" in read.missing("registry.test/repo", "sha256:" + "0" * 64)
    assert cv.verify_signatures(None, digest, cv.Options(key=A.pem)).status == cv.UNDETERMINED
    assert cv.verify_attestations(None, digest, cv.Options(key=A.pem), "x").status == cv.UNDETERMINED
    assert cv.verify_signatures(None, digest, cv.Options(bundle=True)).status == cv.UNDETERMINED
    for blob in (target / "blobs" / "sha256").iterdir():
        blob.write_bytes(b"x")
    assert "does not have the digest" in cv.Evidence(tmp_path).missing("registry.test/repo", digest)


def test_an_image_saved_twice_is_read_once_or_not_at_all(tmp_path: Path) -> None:
    """Two copies that say the same are one. Where they differ it is not known which of them is the registry's."""
    saved = made.Saved(tmp_path / "same")
    image = saved.image("registry.test/repo", lambda d: [made.signature(A, d)])
    first = next((tmp_path / "same" / "registry.test" / "repo").iterdir())
    for name, file in (("same", None), ("differs", "index.json")):
        root = tmp_path / name
        copied = root / "registry.test" / "repo" / "again"
        if file:
            for part in first.rglob("*"):
                if part.is_file():
                    to = root / "registry.test" / "repo" / "first" / part.relative_to(first)
                    to.parent.mkdir(parents=True, exist_ok=True)
                    to.write_bytes(part.read_bytes())
        for part in first.rglob("*"):
            if part.is_file():
                to = copied / part.relative_to(first)
                to.parent.mkdir(parents=True, exist_ok=True)
                to.write_bytes(part.read_bytes())
        if file:
            index = json.loads((copied / file).read_text())
            index["manifests"] = index["manifests"][:1]
            (copied / file).write_text(json.dumps(index))
        read = cv.Evidence(root)
        assert (read.get("registry.test/repo", image) is None) == bool(file)
        assert len(read.problems) == bool(file)
