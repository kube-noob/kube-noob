"""Offline Ed25519 signatures for a file on disk (G591).

kube-noob holds no private key. The package ships one public key, and ``blob verify --pinned`` checks a signature
against that key alone. ``blob sign`` reads a private key the operator passes, and refuses one that lives inside the
package or is readable by anyone but its owner. Nothing here contacts Fulcio, Rekor or any other host.

A missing signature, a document that is not one of these signatures, a file too large to read, or a machine without
the cryptography library is undetermined (exit 5), never a pass. A signature that is one of these and does not match
the file and the named key is a mismatch (exit 1).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import stat
from importlib import resources
from pathlib import Path
from typing import Any

from kube_noob.errors import ConfigError
from kube_noob.sanitize import DuplicateKey, loads_bounded, unique_keys

KIND = "kube-noob.blob-signature/v1"
ALGORITHM = "ed25519"
#: A signature document is a few hundred bytes. Anything larger is not one, and is not read as one.
MAX_SIGNATURE_BYTES = 4096
#: One file, whole, so the digest and the signature are of the same bytes. Larger than a manifest, smaller than a
#: memory bomb: a wheel or a chart fits, and past this the check is undetermined rather than of a prefix.
MAX_BLOB_BYTES = 512 * 1024 * 1024
_PUB_NAME = "release_ed25519.pub"


def _crypto() -> tuple[Any, Any, Any]:
    """(Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature), or a raised ImportError the caller turns into exit 5."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    return Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature


def _serialization() -> tuple[Any, Any, Any, Any]:
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    return Encoding, NoEncryption, PrivateFormat, PublicFormat


def generate() -> tuple[bytes, bytes]:
    """A new unencrypted PKCS8 private key and its SubjectPublicKeyInfo public key, both PEM."""
    private_cls, _, _ = _crypto()
    encoding, no_encryption, private_format, public_format = _serialization()
    key = private_cls.generate()
    private = key.private_bytes(encoding.PEM, private_format.PKCS8, no_encryption())
    public = key.public_key().public_bytes(encoding.PEM, public_format.SubjectPublicKeyInfo)
    return private, public


def _load_public(pem: bytes) -> Any:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    _, public_cls, _ = _crypto()
    if b"PRIVATE" in pem:
        raise ConfigError("that file is a private key; verification takes a public key, and a private key is not one")
    try:
        key = load_pem_public_key(pem)
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"the public key could not be read as a PEM public key ({type(exc).__name__})") from exc
    if not isinstance(key, public_cls):
        raise ConfigError("the public key is not Ed25519")
    return key


def public_fingerprint(pem: bytes) -> str:
    """SHA-256 of the raw 32-byte public key. The PEM framing is not part of it, so a re-wrapped key matches."""
    encoding, _, _, public_format = _serialization()
    raw = _load_public(pem).public_bytes(encoding.Raw, public_format.Raw)
    return hashlib.sha256(raw).hexdigest()


def pinned_public_pem() -> bytes:
    """The public key shipped in the package. A private key in that file is a refusal, not a key."""
    pem = resources.files("kube_noob").joinpath("data", _PUB_NAME).read_bytes()
    if b"PRIVATE" in pem:
        raise ConfigError("the pinned release key contains a private key; kube-noob ships the public half only")
    return pem


def pinned_identity() -> dict[str, Any]:
    """What ``doctor`` and ``blob key`` report. ``privateKey`` is false whenever this returns."""
    try:
        pem = pinned_public_pem()
        digest = public_fingerprint(pem)
    except ImportError:
        return {
            "algorithm": ALGORITHM,
            "sha256": None,
            "privateKey": False,
            "note": "the cryptography library is not installed, so the pinned public key was not read",
        }
    except (ConfigError, OSError, FileNotFoundError) as exc:
        return {"algorithm": ALGORITHM, "sha256": None, "privateKey": False, "note": str(exc)}
    return {"algorithm": ALGORITHM, "sha256": digest, "privateKey": False}


def _packaged(path: Path) -> bool:
    import kube_noob

    root = Path(kube_noob.__file__).resolve().parent
    try:
        path.resolve().relative_to(root)
    except ValueError:
        return False
    return True


def _read_blob(path: Path) -> tuple[bytes | None, str]:
    """(bytes, "") or (None, why this cannot be signed or verified)."""
    if not path.is_file():
        return None, f"no such file: {path}"
    size = path.stat().st_size
    if size > MAX_BLOB_BYTES:
        return None, (
            f"{path} is {size} bytes and a blob signature reads at most {MAX_BLOB_BYTES}, so it was not read "
            "and not verified"
        )
    try:
        return path.read_bytes(), ""
    except OSError as exc:
        return None, f"cannot read {path}: {exc.strerror or exc}"


def _signature_document(data: bytes, raw_sig: bytes) -> dict[str, Any]:
    return {
        "kind": KIND,
        "algorithm": ALGORITHM,
        "sha256": hashlib.sha256(data).hexdigest(),
        "signature": base64.b64encode(raw_sig).decode("ascii"),
    }


def sign_blob(blob: Path, private_key: Path, dest: Path) -> dict[str, Any]:
    """Write a signature for ``blob`` to ``dest``. Refuses a key inside the package or readable by others."""
    if _packaged(private_key):
        raise ConfigError(
            f"{private_key} is inside the kube-noob package. The package ships no private key, and signing with "
            "one that is there would publish it. Point --key at a file outside the package."
        )
    if not private_key.is_file():
        raise ConfigError(f"no such private key: {private_key}")
    mode = private_key.stat().st_mode
    if mode & (stat.S_IRGRP | stat.S_IWGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IWOTH | stat.S_IXOTH):
        raise ConfigError(
            f"{private_key} is readable or writable by group or others (mode {mode & 0o777:o}). "
            "chmod 600 it. Nothing was signed."
        )
    if dest.resolve() == private_key.resolve():
        raise ConfigError("the signature would overwrite the private key. Nothing was signed.")
    try:
        pem = private_key.read_bytes()
    except OSError as exc:
        raise ConfigError(f"cannot read {private_key}: {exc.strerror or exc}") from exc
    if b"PRIVATE" not in pem:
        raise ConfigError(f"{private_key} is not a private key. Nothing was signed.")
    data, why = _read_blob(blob)
    if data is None:
        raise ConfigError(why)
    try:
        private_cls, _, _ = _crypto()
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(pem, password=None)
    except ImportError as exc:
        raise ConfigError(
            "signing needs the cryptography package, which is not installed. Nothing was signed."
        ) from exc
    except (ValueError, TypeError) as exc:
        raise ConfigError(
            f"the private key could not be loaded ({type(exc).__name__}). "
            "kube-noob signs with an unencrypted PKCS8 Ed25519 key. Nothing was signed."
        ) from exc
    if not isinstance(key, private_cls):
        raise ConfigError("the private key is not Ed25519. Nothing was signed.")
    document = _signature_document(data, key.sign(data))
    payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, dest)
    encoding, _, _, public_format = _serialization()
    public = key.public_key().public_bytes(encoding.PEM, public_format.SubjectPublicKeyInfo)
    return {**document, "signatureFile": str(dest), "publicKey": public_fingerprint(public)}


def _undetermined(reason: str, *, sha256: str = "", fingerprint: str = "") -> dict[str, Any]:
    return {
        "code": 5,
        "verdict": "undetermined",
        "reason": reason,
        "sha256": sha256,
        "publicKey": fingerprint,
        "algorithm": ALGORITHM,
    }


def _mismatch(reason: str, *, sha256: str, fingerprint: str) -> dict[str, Any]:
    return {
        "code": 1,
        "verdict": "mismatch",
        "reason": reason,
        "sha256": sha256,
        "publicKey": fingerprint,
        "algorithm": ALGORITHM,
    }


def verify_blob(blob: Path, signature: Path, public_pem: bytes) -> dict[str, Any]:
    """Check ``signature`` against ``blob`` and ``public_pem``. Exit 0, 1 or 5, and never 0 for an absence."""
    try:
        fingerprint = public_fingerprint(public_pem)
    except ImportError:
        return _undetermined("the cryptography library is not installed, so the signature was not checked")
    except ConfigError as exc:
        return _undetermined(str(exc))
    if not signature.is_file():
        return _undetermined(
            f"no signature file {signature}: a missing signature is not a verification", fingerprint=fingerprint
        )
    size = signature.stat().st_size
    if size > MAX_SIGNATURE_BYTES:
        return _undetermined(
            f"{signature} is {size} bytes, larger than a blob signature ({MAX_SIGNATURE_BYTES}), so it was not checked",
            fingerprint=fingerprint,
        )
    try:
        text = signature.read_text(encoding="utf-8")
    except OSError as exc:
        return _undetermined(f"cannot read {signature}: {exc.strerror or exc}", fingerprint=fingerprint)
    except UnicodeError:
        return _undetermined(f"{signature} is not a UTF-8 blob signature", fingerprint=fingerprint)
    try:
        doc = loads_bounded(text, object_pairs_hook=unique_keys)
    except DuplicateKey as exc:
        return {
            "code": 4,
            "verdict": "refused",
            "reason": f"the signature document gives a key twice ({exc})",
            "sha256": "",
            "publicKey": fingerprint,
            "algorithm": ALGORITHM,
        }
    except ValueError:
        return _undetermined(f"{signature} is not a JSON blob signature", fingerprint=fingerprint)
    if not isinstance(doc, dict) or doc.get("kind") != KIND or doc.get("algorithm") != ALGORITHM:
        return _undetermined(
            f"{signature} is not a {KIND} {ALGORITHM} signature, so it was not checked", fingerprint=fingerprint
        )
    claimed = doc.get("sha256")
    encoded = doc.get("signature")
    if not isinstance(claimed, str) or len(claimed) != 64 or any(c not in "0123456789abcdef" for c in claimed):
        return _undetermined(f"{signature} names no SHA-256 of the file", fingerprint=fingerprint)
    if not isinstance(encoded, str):
        return _undetermined(f"{signature} carries no signature bytes", fingerprint=fingerprint)
    try:
        raw_sig = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return _undetermined(f"{signature} signature is not base64", fingerprint=fingerprint)
    data, why = _read_blob(blob)
    if data is None:
        return _undetermined(why, sha256=claimed, fingerprint=fingerprint)
    actual = hashlib.sha256(data).hexdigest()
    if actual != claimed:
        return _mismatch(
            "the signature names a different SHA-256 than this file has", sha256=actual, fingerprint=fingerprint
        )
    if len(raw_sig) != 64:
        return _mismatch("the signature is not a 64-byte Ed25519 signature", sha256=actual, fingerprint=fingerprint)
    try:
        _, _, invalid = _crypto()
        key = _load_public(public_pem)
    except ImportError:
        return _undetermined(
            "the cryptography library is not installed, so the signature was not checked",
            sha256=actual,
            fingerprint=fingerprint,
        )
    except ConfigError as exc:
        return _undetermined(str(exc), sha256=actual, fingerprint=fingerprint)
    try:
        key.verify(raw_sig, data)
    except invalid:
        return _mismatch(
            "the signature does not match this file and this public key", sha256=actual, fingerprint=fingerprint
        )
    return {
        "code": 0,
        "verdict": "verified",
        "reason": "the signature matches this file and this public key",
        "sha256": actual,
        "publicKey": fingerprint,
        "algorithm": ALGORITHM,
    }
