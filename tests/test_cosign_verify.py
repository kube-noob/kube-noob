"""cosign signatures verified from files, with the standard library alone (G663).

Three kinds of evidence hold the verifier here. The Wycheproof vectors hold the signature schemes
(``tests/data/cosign/wycheproof.json``, a part of the vectors; ``scripts/verify_images_wycheproof.py`` runs all of
them). ``tests/data/cosign/layouts.json`` holds what real cosign binaries wrote with ``cosign save`` for images signed
in a local registry, and damaged copies of it, and ``cases.json`` holds what the same cosign binary said of each
(``scripts/verify_images_lab.py`` made both, and asks about several hundred more). ``public-good/`` is a bundle signed
through the public Fulcio and Rekor, from sigstore-go's examples.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cosign_verify as cv
from kube_noob import sigcrypto, x509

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
    kind, recorded, key_pem, algorithm, _ = cv._entry(base64.b64decode(body))
    assert (kind, algorithm) == ("intoto/0.0.2", "sha256")
    assert base64.b64decode(recorded or "") == signature and cv._same_key(key_pem, leaf, None)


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
