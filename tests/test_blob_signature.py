"""An Ed25519 signature kube-noob can check offline, and a private key it does not hold (G591).

The pinned key is the public half only. A signature that matches verifies. A changed byte, another key, and a missing
signature file do not, and the missing file is exit 5 rather than a pass.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import kube_noob
from kube_noob import blobsign
from kube_noob.cli import main
from kube_noob.errors import ConfigError

ROOT = Path(__file__).resolve().parents[1]
RELEASE_KEY = Path("/tmp/kube-noob-signing/release-ed25519.pem")


def _key(tmp_path: Path, private: bytes, name: str = "key.pem") -> Path:
    path = tmp_path / name
    path.write_bytes(private)
    path.chmod(0o600)
    return path


def _pub(tmp_path: Path, public: bytes) -> Path:
    path = tmp_path / "key.pub"
    path.write_bytes(public)
    return path


def test_a_signature_from_this_key_verifies(tmp_path: Path, capsys) -> None:
    private, public = blobsign.generate()
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"the bytes that were signed")
    sig = tmp_path / "payload.sig"
    assert main(["blob", "sign", str(blob), "--key", str(_key(tmp_path, private)), "-o", str(sig)]) == 0
    assert "wrote" in capsys.readouterr().out
    assert (
        main(
            [
                "blob",
                "verify",
                str(blob),
                "--signature",
                str(sig),
                "--public-key",
                str(_pub(tmp_path, public)),
            ]
        )
        == 0
    )
    assert "matches this file" in capsys.readouterr().out


def test_a_changed_byte_is_not_a_verification(tmp_path: Path) -> None:
    private, public = blobsign.generate()
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"the bytes that were signed")
    sig = tmp_path / "payload.sig"
    assert main(["blob", "sign", str(blob), "--key", str(_key(tmp_path, private)), "-o", str(sig)]) == 0
    blob.write_bytes(b"the bytes that were signed!")
    assert (
        main(["blob", "verify", str(blob), "--signature", str(sig), "--public-key", str(_pub(tmp_path, public))]) == 1
    )


def test_a_missing_signature_is_not_a_pass(tmp_path: Path) -> None:
    _, public = blobsign.generate()
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"unsigned")
    assert (
        main(
            [
                "blob",
                "verify",
                str(blob),
                "--signature",
                str(tmp_path / "missing.sig"),
                "--public-key",
                str(_pub(tmp_path, public)),
            ]
        )
        == 5
    )


def test_another_key_does_not_verify_against_the_pinned_one(tmp_path: Path) -> None:
    private, _ = blobsign.generate()
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"signed by someone else")
    sig = tmp_path / "payload.sig"
    assert main(["blob", "sign", str(blob), "--key", str(_key(tmp_path, private)), "-o", str(sig)]) == 0
    assert main(["blob", "verify", str(blob), "--signature", str(sig), "--pinned"]) == 1


def test_neither_trust_anchor_nor_both_is_a_usage_error(tmp_path: Path) -> None:
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"x")
    sig = tmp_path / "payload.sig"
    sig.write_text("{}", encoding="utf-8")
    assert main(["blob", "verify", str(blob), "--signature", str(sig)]) == 2
    private, public = blobsign.generate()
    assert main(["blob", "sign", str(blob), "--key", str(_key(tmp_path, private)), "-o", str(sig)]) == 0
    assert (
        main(
            [
                "blob",
                "verify",
                str(blob),
                "--signature",
                str(sig),
                "--pinned",
                "--public-key",
                str(_pub(tmp_path, public)),
            ]
        )
        == 2
    )


def test_a_duplicate_key_in_the_signature_is_refused(tmp_path: Path) -> None:
    private, public = blobsign.generate()
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"once")
    sig = tmp_path / "payload.sig"
    assert main(["blob", "sign", str(blob), "--key", str(_key(tmp_path, private)), "-o", str(sig)]) == 0
    text = sig.read_text(encoding="utf-8")
    sig.write_text(text.replace('"sha256"', '"sha256": "ab", "sha256"', 1), encoding="utf-8")
    assert (
        main(["blob", "verify", str(blob), "--signature", str(sig), "--public-key", str(_pub(tmp_path, public))]) == 4
    )


def test_a_private_key_inside_the_package_is_refused(tmp_path: Path) -> None:
    private, _ = blobsign.generate()
    planted = Path(kube_noob.__file__).resolve().parent / "data" / "not-a-release-key.pem"
    planted.write_bytes(private)
    planted.chmod(0o600)
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"x")
    try:
        try:
            blobsign.sign_blob(blob, planted, tmp_path / "out.sig")
        except ConfigError as exc:
            assert "inside the kube-noob package" in str(exc)
        else:
            raise AssertionError("a private key inside the package was accepted")
    finally:
        planted.unlink(missing_ok=True)


def test_a_group_readable_private_key_is_refused(tmp_path: Path) -> None:
    private, _ = blobsign.generate()
    key = tmp_path / "loose.pem"
    key.write_bytes(private)
    key.chmod(0o644)
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"x")
    try:
        blobsign.sign_blob(blob, key, tmp_path / "out.sig")
    except ConfigError as exc:
        assert "chmod 600" in str(exc)
    else:
        raise AssertionError("a group-readable private key was accepted")


def test_the_package_holds_the_public_key_and_no_private_key() -> None:
    pem = blobsign.pinned_public_pem()
    assert b"PRIVATE" not in pem
    assert blobsign.public_fingerprint(pem) == blobsign.pinned_identity()["sha256"]
    for path in (ROOT / "src").rglob("*"):
        if not path.is_file() or path.suffix not in {".py", ".pub", ".pem", ".md"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert "BEGIN PRIVATE KEY" not in text
        assert "BEGIN OPENSSH PRIVATE KEY" not in text
    assert main(["blob", "key"]) == 0


def test_doctor_names_the_pinned_release_key(capsys) -> None:
    assert main(["doctor", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    release = report["identity"]["releaseKey"]
    assert release["privateKey"] is False
    assert release["sha256"] == blobsign.public_fingerprint(blobsign.pinned_public_pem())
    assert main(["doctor"]) == 0
    assert f"release key    {release['sha256']}" in capsys.readouterr().out


def test_the_generated_release_key_matches_the_pinned_public_key(tmp_path: Path) -> None:
    if not RELEASE_KEY.is_file():
        pytest.skip("the release private key is not on this machine, and it is not in the repository")
    blob = tmp_path / "payload.bin"
    blob.write_bytes(b"signed with the release key")
    sig = tmp_path / "payload.sig"
    assert main(["blob", "sign", str(blob), "--key", str(RELEASE_KEY), "-o", str(sig)]) == 0
    assert main(["blob", "verify", str(blob), "--signature", str(sig), "--pinned"]) == 0
