#!/usr/bin/env python3
"""Hold `kube_noob.sigcrypto` and `kube_noob.x509` to the Wycheproof test vectors (G663).

Every vector of the ECDSA (P-256 and P-384, DER signatures), Ed25519, RSA PKCS#1 v1.5 and RSA-PSS files whose hash
kube-noob takes is verified, and the answer is held to the vector's: ``valid`` must verify and ``invalid`` must not.
An ``acceptable`` vector is a legacy or weak form that a library may take or refuse; what kube-noob does with each
kind is printed and is not a failure. It fails on a difference, when nothing was compared and when fewer than
``--min`` vectors were.

    python scripts/verify_images_wycheproof.py DIR/testvectors_v1 [--record tests/data/cosign/wycheproof.json]

``DIR`` is a checkout of https://github.com/C2SP/wycheproof. With ``--record`` a part of the vectors is written for
the tests, which need no checkout: every vector of P-256 and Ed25519, and every fifth to eighth of the others.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from kube_noob import sigcrypto, x509

SHA = {"SHA-224": "sha224", "SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512", "SHA-1": "sha1"}
#: A file of the vectors, and every how many of its vectors the tests keep.
RECORDED = {"ecdsa_secp256r1_sha256_test.json": 1, "ecdsa_secp384r1_sha384_test.json": 5,
            "ecdsa_secp384r1_sha256_test.json": 8, "ed25519_test.json": 1, "rsa_signature_2048_sha256_test.json": 6,
            "rsa_pss_2048_sha256_mgf1_32_test.json": 6, "rsa_pss_2048_sha256_mgf1_0_test.json": 8}  # fmt: skip


def files(root: Path) -> list[Path]:
    """The files kube-noob has an answer for: DER signatures, and keys in the form sigstore loads."""
    found = [
        *root.glob("ecdsa_secp256r1_sha256_test.json"), *root.glob("ecdsa_secp256r1_sha512_test.json"),
        *root.glob("ecdsa_secp384r1_sha*_test.json"), *root.glob("ed25519_test.json"),
        *root.glob("rsa_signature_[2348]*_sha[235]*_test.json"), *root.glob("rsa_pss_*_test.json"),
    ]  # fmt: skip
    return sorted(p for p in found if not any(word in p.name for word in ("p1363", "sha3_", "_params_")))


def answer(group: dict[str, Any], test: dict[str, Any]) -> bool | None:
    """What kube-noob says of one vector, or None for a group it has no answer for (a hash it does not take)."""
    sha = SHA.get(group.get("sha", "SHA-256"))
    kind = group["type"]
    if sha is None or (kind == "RsassaPssVerify" and (group["mgf"] != "MGF1" or group["mgfSha"] not in SHA)):
        return None
    if kind == "RsassaPkcs1Verify" and sha == "sha1":
        return None
    try:
        key = x509.public_key(bytes.fromhex(group["publicKeyDer"]))
    except (x509.DerError, x509.Unsupported, sigcrypto.BadKey):
        return False
    message, signature = bytes.fromhex(test["msg"]), bytes.fromhex(test["sig"])
    if kind == "RsassaPssVerify":
        digest = hashlib.new(sha, message).digest()
        mgf = SHA[group["mgfSha"]]
        exact = sigcrypto.rsa_pss_verify(key.n, key.e, sha, digest, signature, group["sLen"], mgf)
        # Whatever the exact salt length takes, the automatic one must take too.
        if exact and not sigcrypto.rsa_pss_verify(key.n, key.e, sha, digest, signature, None, mgf):
            raise SystemExit(f"the automatic salt length refuses what the exact one takes: tcId {test['tcId']}")
        return exact
    return x509.verify(key, message, signature, sha)


def main() -> int:
    root = Path(sys.argv[1])
    minimum = int(sys.argv[sys.argv.index("--min") + 1]) if "--min" in sys.argv else 5000
    record = Path(sys.argv[sys.argv.index("--record") + 1]) if "--record" in sys.argv else None
    total = wrong = skipped = 0
    acceptable: dict[str, int] = {}
    kept: list[dict[str, Any]] = []
    for path in files(root):
        doc = json.loads(path.read_text())
        compared = differ = 0
        for group in doc["testGroups"]:
            every = RECORDED.get(path.name, 0)
            held = {k: group[k] for k in ("type", "sha", "mgf", "mgfSha", "sLen", "publicKeyDer") if k in group}
            held.update(file=path.name, tests=[])
            for number, test in enumerate(group["tests"]):
                got = answer(group, test)
                if got is None:
                    skipped += 1
                    continue
                compared += 1
                if every and number % every == 0:
                    held["tests"].append({k: test[k] for k in ("tcId", "msg", "sig", "result", "flags")})
                if test["result"] == "acceptable":
                    label = f"{'taken' if got else 'refused'}: {','.join(test['flags'])}"
                    acceptable[label] = acceptable.get(label, 0) + 1
                elif got != (test["result"] == "valid"):
                    differ += 1
                    print(f"DIFFERS: {path.name} tcId {test['tcId']}: {test['result']}, kube-noob {got}: "
                          f"{test['comment']}")  # fmt: skip
            if held["tests"]:
                kept.append(held)
        total += compared
        wrong += differ
        if compared:
            print(f"{path.name}: {compared} compared, {differ} differ")
    for label, count in sorted(acceptable.items()):
        print(f"acceptable, {label}: {count}")
    print(
        f"{total} vectors compared, {wrong} differ, {skipped} of a hash that is not taken (SHA-3, SHA-512/256, SHAKE)"
    )
    if record:
        record.write_text(json.dumps(kept, separators=(",", ":")) + "\n")
        print(f"recorded {sum(len(g['tests']) for g in kept)} vectors in {record} ({record.stat().st_size} bytes)")
    return 1 if wrong or total < minimum else 0


if __name__ == "__main__":
    sys.exit(main())
