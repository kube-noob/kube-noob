"""cosign signatures and attestations of container images, verified from files (G663).

Kyverno's ``verifyImages`` asks a registry and a transparency log while a pod waits. Here the same questions are
answered from what ``cosign save`` wrote to a directory beforehand, with no registry and no log: which signatures an
image has, whether one of them is by the key or the identity a policy names, whether the log entry stored beside it
is the log's own and is about this signature, and what its attestations say.

Two verifiers are followed, because Kyverno 1.19.2 has two. ``type: Cosign`` (the default) is cosign 3.1.2's
``VerifyImageSignatures`` and ``VerifyImageAttestations`` over the ``sha256-<digest>.sig`` and ``.att`` manifests,
with Kyverno's own checks of identity, issuer and annotations after them (``pkg/image/verifiers/cpol/cosign``).
``type: SigstoreBundle`` is sigstore-go 1.3.0's ``Verify`` over the bundles attached as referrers.

Every answer is one of three. ``verified`` is said only when each check Kyverno makes was made here and held. ``not
verified`` is a check that was made and did not hold, with which one. ``not determined`` is a check that could not be
made from the files: no log entry beside the signature (Kyverno would ask Rekor), no trusted root given, a timestamp
of an RFC 3161 authority, a payload two readers could read two ways. It is never a pass.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import functools
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import re2, sanitize, sigcrypto, x509

VERIFIED, FAILED, UNDETERMINED = "verified", "not verified", "not determined"

#: Why an image is not verified, as the report names it.
NO_SIGNATURE, WRONG_KEY, WRONG_IDENTITY, WRONG_ISSUER = "no signature", "wrong key", "wrong identity", "wrong issuer"
DIGEST_DIFFERS, NO_ATTESTATION, CONDITION_FALSE = "digest differs", "attestation missing", "condition false"
TOO_FEW, LOG_ENTRY, CERTIFICATE, EXPIRED = "not enough attestors", "log entry", "certificate", "certificate expired"
PAYLOAD, ANNOTATION, EVIDENCE, POLICY = "payload", "annotation", "evidence", "policy"
CONDITION_OPEN = "condition not followed"  #: Kyverno has an answer, and what the condition asks is not followed here

SIMPLE_SIGNING = "application/vnd.dev.cosign.simplesigning.v1+json"
IN_TOTO = "application/vnd.in-toto+json"
BUNDLE_PREFIX = "application/vnd.dev.sigstore.bundle"
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
MAX_BLOB = 16 * 1024 * 1024  #: one manifest or payload
MAX_BUNDLE = 10_000_000  #: ``payloadLimit`` of Kyverno's pkg/image/verifiers/limits.go: a bigger bundle is an error
MAX_INDEX = 4 * 1024 * 1024
MAX_LAYERS = 1000
MAX_REFERRERS = 50  #: ``attestationlimit`` in Kyverno's sigstore.go
_HASHES = {"": "sha256", "sha224": "sha224", "sha256": "sha256", "sha384": "sha384", "sha512": "sha512"}
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")


class Unreadable(Exception):
    """Evidence that could not be read as what it should be. The caller answers "not determined"."""


def _b64(text: Any, what: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError(f"{what} is not text")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{what} is not base64") from exc


def _json(data: bytes | str) -> Any:
    """JSON with no key given twice, no NaN, and no key that differs from another only in its letters' case: Go's
    reader takes the last of two keys and matches a key whatever its case, so such a document has two readings."""

    def pairs(found: list[tuple[str, Any]]) -> dict[str, Any]:
        out = sanitize.unique_keys(found)
        if len({k.lower() for k in out}) != len(out):
            raise sanitize.DuplicateKey("two keys that differ only in case")
        return out

    def constant(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    if isinstance(data, bytes):
        data = data.decode("utf-8")  # Go reads no other encoding, and Python's reader would
    return sanitize.loads_bounded(data, object_pairs_hook=pairs, parse_constant=constant)


class _Pairs(list):  # type: ignore[type-arg]
    """An object of a JSON text as the pairs it was written with."""


def _go_struct(text: str, kinds: dict[str, type]) -> None:
    """A ValueError where Go's ``json.Unmarshal`` of the text into a struct with these fields answers an error: a
    value of another type, a field of bytes that is not base64. A name counts whatever its case, and one that is
    given twice is looked at twice."""
    wanted = {k.lower(): v for k, v in kinds.items()}

    def constant(name: str) -> Any:
        raise ValueError(f"{name} is not JSON")

    def check(level: Any) -> None:
        if level is None:
            return
        if not isinstance(level, _Pairs):
            raise ValueError("not an object")
        for name, value in level:
            kind = wanted.get(name.lower())
            if kind is None or value is None:
                continue
            if kind is dict:
                check(value)
            elif kind is bytes:
                _b64(value.replace("\n", "").replace("\r", "") if isinstance(value, str) else value, name)
            elif not isinstance(value, kind) or isinstance(value, bool):
                raise ValueError(f"{name} is of the wrong type")
            elif isinstance(value, int) and not -(1 << 63) <= value < 1 << 63:
                raise ValueError(f"{name} is too large")

    check(sanitize.loads_bounded(text, object_pairs_hook=_Pairs, parse_constant=constant))


def _signed(key: x509.PublicKey, message: bytes, signature: bytes, hash_name: str) -> bool:
    """A signature as sigstore 1.10.9 verifies one (``pkg/signature``): an ECDSA signature may also be the two
    numbers written one after the other (IEEE P1363). A log's timestamps and a certificate are held to DER alone."""
    if key.kind == "ecdsa" and not _der_pair(signature):
        half, odd = divmod(len(signature), 2)
        if odd or not 0 < half <= 66:
            return False
        numbers = [int.from_bytes(part, "big") for part in (signature[:half], signature[half:])]
        signature = x509.encode(0x30, b"".join(
            x509.encode(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big")) for n in numbers))  # fmt: skip
    return x509.verify(key, message, signature, hash_name)


def _der_pair(data: bytes) -> bool:
    """Whether ``asn1.Unmarshal`` finds a SEQUENCE of two INTEGERs at the start of the bytes."""
    try:
        node = x509.first(data)
        for number in node.sequence()[:2]:
            number.integer()
        return len(node.sequence()) >= 2
    except x509.DerError:
        return False


def canonical_json(value: Any) -> bytes:
    """RFC 8785 for what a log entry's timestamp is signed over: texts and whole numbers, keys in order."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# -- what the user trusts ----------------------------------------------------------------------------------------------


@dataclass
class Authority:
    """One certificate authority of a trusted root: its chain from the first certificate to the root, which is the
    last one, and when it may be used, as seconds (end None: no end)."""

    root: x509.Certificate
    intermediates: list[x509.Certificate]
    start: int
    end: int | None


@dataclass
class Trust:
    """A sigstore ``trusted_root.json``: the Fulcio certificates, and the keys of the Rekor and CT logs."""

    roots: list[x509.Certificate] = field(default_factory=list)
    intermediates: list[x509.Certificate] = field(default_factory=list)
    rekor: dict[str, x509.PublicKey] = field(default_factory=dict)  #: by log id, in hex
    ctlogs: dict[str, x509.PublicKey] = field(default_factory=dict)
    authorities: list[Authority] = field(default_factory=list)
    #: When the key of each Rekor log may have signed, as (start, end) seconds. ``type: SigstoreBundle`` holds an
    #: entry's time to it (sigstore-go's ``VerifySET``); ``type: Cosign`` does not (cosign prints a line about it).
    log_windows: dict[str, tuple[int, int | None]] = field(default_factory=dict)


def _seconds(text: Any, up: bool = False) -> int | None:
    """A time as whole seconds. ``up`` rounds a part of a second up, for the start of a window."""
    if not isinstance(text, str):
        return None
    found = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?Z", text)
    if not found:
        raise ValueError(f"a time that is not RFC 3339 in UTC: {text[:40]!r}")
    import calendar

    more = 1 if up and (found.group(7) or "").strip("0") else 0
    return calendar.timegm((*(int(g) for g in found.groups()[:6]), 0, 0, 0)) + more


TRUSTED_ROOT = "application/vnd.dev.sigstore.trustedroot+json;version=0.1"
#: The kinds of key sigstore-go loads for a log, by the ``keyDetails`` of a trusted root.
_LOG_KEYS = {
    "PKIX_ECDSA_P256_SHA_256": "ecdsa", "PKIX_ECDSA_P384_SHA_384": "ecdsa", "PKIX_ECDSA_P521_SHA_512": "ecdsa",
    "PKIX_RSA_PKCS1V15_2048_SHA256": "rsa", "PKIX_RSA_PKCS1V15_3072_SHA256": "rsa",
    "PKIX_RSA_PKCS1V15_4096_SHA256": "rsa", "PKIX_ED25519": "ed25519",
}  # fmt: skip


def load_trusted_root(text: str | bytes) -> Trust:
    """Read a trusted root file as sigstore-go loads one. A part that cannot be read is an error, and so is one it
    does not load (a log key without a time from which it is valid): a root half read trusts the wrong set."""
    try:
        doc = _json(text)
        if not isinstance(doc, dict) or doc.get("mediaType") != TRUSTED_ROOT:
            raise ValueError(f"its mediaType is not {TRUSTED_ROOT}")
        trust = Trust()
        for authority in doc.get("certificateAuthorities") or []:
            valid = authority.get("validFor") or {}
            chain = [
                x509.certificate(_b64(item.get("rawBytes"), "a certificate"))
                for item in (authority.get("certChain") or {}).get("certificates") or []
            ]
            if not chain:
                raise ValueError("a certificate authority without a certificate")
            for cert in chain:
                (trust.roots if cert.self_issued else trust.intermediates).append(cert)
            start, end = _seconds(valid.get("start"), True) or 0, _seconds(valid.get("end"))
            trust.authorities.append(Authority(chain[-1], chain[:-1], start, end))
        for name, into in (("tlogs", trust.rekor), ("ctlogs", trust.ctlogs)):
            for log in doc.get(name) or []:
                held = log.get("publicKey") or {}
                if log.get("hashAlgorithm") != "SHA2_256":
                    raise ValueError(f"a log of {name} whose hashAlgorithm is not SHA2_256")
                key = x509.public_key(_b64(held.get("rawBytes"), "a log key"))
                if _LOG_KEYS.get(str(held.get("keyDetails"))) != key.kind:
                    raise ValueError(f"a log of {name} whose keyDetails do not name the kind of its key")
                log_id = _b64((log.get("logId") or {}).get("keyId"), "a log id").hex()
                valid = held.get("validFor") or {}
                since = _seconds(valid.get("start"), True)
                if since is None:
                    raise ValueError(f"a log key of {name} that does not say from when it is valid")
                into[log_id] = key
                if name == "tlogs":
                    trust.log_windows[log_id] = (since, _seconds(valid.get("end")))
        return trust
    except (ValueError, AttributeError, TypeError, x509.Unsupported) as exc:
        raise Unreadable(f"the trusted root could not be read: {exc}") from exc


# -- evidence: what `cosign save` wrote --------------------------------------------------------------------------------


@dataclass
class Signature:
    """One layer of a ``.sig`` or ``.att`` manifest: the payload, and what cosign put in the annotations."""

    payload: bytes
    b64sig: str | None = ""  #: None: the layer has no annotation for a signature, not even an empty one
    cert: str = ""
    chain: str = ""
    bundle: str = ""
    rfc3161: str = ""


@dataclass
class ImageEvidence:
    repository: str
    digest: str
    source: str
    signatures: list[Signature] | None = None  #: None: no ``.sig`` manifest was saved
    attestations: list[Signature] | None = None
    bundles: list[bytes] = field(default_factory=list)
    referrers: int = 0
    #: Files that may hold one more referrer of the image and could not be read as one, with the reason.
    doubts: list[str] = field(default_factory=list)


_REPOSITORY = re.compile(r"[a-z0-9_./-]{2,255}\Z")
_REGISTRY = re.compile(r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(:[0-9]+)?\Z")


def canonical_repository(text: str) -> str:
    """A repository as go-containerregistry names it (``name.NewRepository``), which is where cosign looks: the
    first part is a registry if it is ``localhost`` or has a dot or a colon, Docker Hub is ``index.docker.io``, and
    its one-word images are under ``library/``. A name cosign cannot read is a ValueError."""
    first, slash, rest = text.partition("/")
    if not slash or not ("." in first or ":" in first or first == "localhost"):
        first, rest = "index.docker.io", text
    if not _REPOSITORY.match(rest) or not _REGISTRY.match(first):
        raise ValueError("a repository name cosign cannot read")
    if first == "docker.io":
        first = "index.docker.io"
    if first == "index.docker.io" and "/" not in rest:
        rest = f"library/{rest}"
    return f"{first}/{rest}"


class Evidence:
    """A directory that stands in for the registry: ``DIR/<registry>/<repository>/<any name>/`` is an OCI image
    layout written by ``cosign save``. Nothing outside the directory is read, and no link out of it is followed."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.images: dict[tuple[str, str], ImageEvidence] = {}
        self.problems: list[str] = []
        #: What could not be read, by repository and digest; the digest is empty where it is not known either.
        self._unread: dict[tuple[str, str], str] = {}
        try:
            self._top = root.resolve(strict=True)
        except OSError as exc:
            raise Unreadable(f"the evidence directory cannot be read: {type(exc).__name__}") from exc
        if not self._top.is_dir():
            raise Unreadable("the evidence is not a directory")
        for marker in sorted(self._top.rglob("oci-layout")):
            layout = marker.parent
            if "blobs" in layout.relative_to(self._top).parts:
                continue
            shown = str(layout.relative_to(self._top))
            about = ("", "")
            try:
                repository = self._repository(layout)
                about = (repository, "")
                kinds = self._index(layout)
                about = (repository, str(kinds["image"][0]))
                self._layout(layout, shown, repository, kinds)
            except (Unreadable, ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError) as exc:
                why = str(exc) if isinstance(exc, (Unreadable, ValueError)) else "unreadable"
                self.problems.append(f"{shown}: {why}")
                self._unread.setdefault(about, f"{shown}: {why}")
                self.images.pop(about, None)

    def get(self, repository: str, digest: str) -> ImageEvidence | None:
        """The evidence of one image. A repository cosign cannot read is a ValueError."""
        return self.images.get((canonical_repository(repository), digest))

    def missing(self, repository: str, digest: str) -> str:
        """Why there is no evidence of an image: it was not saved, or what was saved could not be read. Kyverno
        would have asked the registry, so neither says that the image has no signature."""
        name = canonical_repository(repository)
        why = self._unread.get((name, digest)) or self._unread.get((name, ""))
        if why:
            return f"the evidence saved for the image could not be read ({why})"
        return f"no evidence was saved for the image: nothing under {name}/ holds {digest[:19]}"

    def _read(self, path: Path, limit: int, what: str) -> bytes:
        """A regular file inside the directory. A link, a pipe, a device or a file past the limit is not read, and
        nothing waits on one."""
        if path.is_symlink() or not path.resolve().is_relative_to(self._top):
            raise Unreadable(f"{what} that is a link")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise Unreadable(f"{what} that cannot be opened ({type(exc).__name__})") from exc
        try:
            held = os.fstat(fd)
            if not stat.S_ISREG(held.st_mode):
                raise Unreadable(f"{what} that is not a file")
            if held.st_size > limit:
                raise Unreadable(f"{what} over {limit} bytes")
            data = b""
            while len(data) <= limit and (more := os.read(fd, min(1 << 20, limit + 1 - len(data)))):
                data += more
        finally:
            os.close(fd)
        if len(data) > limit:
            raise Unreadable(f"{what} over {limit} bytes")
        return data

    def _blob(self, layout: Path, digest: Any) -> bytes:
        if not isinstance(digest, str) or not _DIGEST.match(digest):
            raise Unreadable("a digest that is not sha256")
        data = self._read(layout / "blobs" / "sha256" / digest[7:], MAX_BLOB, "a blob")
        if hashlib.sha256(data).hexdigest() != digest[7:]:
            raise Unreadable(f"the blob {digest[:19]} does not have the digest it is stored under")
        return data

    def _layers(self, layout: Path, digest: Any) -> list[Signature]:
        manifest = _json(self._blob(layout, digest))
        layers = manifest.get("layers") or []
        if len(layers) > MAX_LAYERS:
            raise Unreadable(f"more than {MAX_LAYERS} signatures on one image")
        out = []
        for layer in layers:
            notes = layer.get("annotations") or {}
            if not isinstance(notes, dict) or not all(isinstance(v, str) for v in notes.values()):
                raise Unreadable("a signature manifest whose annotations are not texts")
            out.append(
                Signature(
                    self._blob(layout, layer.get("digest")),
                    notes.get("dev.cosignproject.cosign/signature"),
                    notes.get("dev.sigstore.cosign/certificate", ""),
                    notes.get("dev.sigstore.cosign/chain", ""),
                    notes.get("dev.sigstore.cosign/bundle", ""),
                    notes.get("dev.sigstore.cosign/rfc3161timestamp", ""),
                )
            )
        return out

    def _repository(self, layout: Path) -> str:
        if layout.is_symlink() or not layout.resolve().is_relative_to(self._top):
            raise Unreadable("a layout that is a link out of the evidence directory")
        relative = layout.relative_to(self._top).parts[:-1]
        if len(relative) < 2:
            raise Unreadable("a layout that is not under <registry>/<repository>/, so its repository is not known")
        return canonical_repository("/".join(relative))

    def _index(self, layout: Path) -> dict[str, list[Any]]:
        """The digests ``index.json`` lists, by the kind cosign writes beside each."""
        index = _json(self._read(layout / "index.json", MAX_INDEX, "an index.json"))
        kinds: dict[str, list[Any]] = {}
        for entry in index.get("manifests") or []:
            kind = str((entry.get("annotations") or {}).get("kind") or "")
            kinds.setdefault(kind.rpartition("/")[2], []).append(entry.get("digest"))
        kinds["image"] = kinds.get("image", []) + kinds.get("imageIndex", [])
        if len(kinds["image"]) != 1:
            raise Unreadable(f"{len(kinds['image'])} images in one layout, where cosign save writes one")
        return kinds

    def _layout(self, layout: Path, shown: str, repository: str, kinds: dict[str, list[Any]]) -> None:
        digest = kinds["image"][0]
        self._blob(layout, digest)  # the manifest itself is there, under its own digest
        found = ImageEvidence(repository, digest, shown)
        for kind, name in (("sigs", "signatures"), ("atts", "attestations")):
            if len(kinds.get(kind, [])) > 1:
                raise Unreadable(f"two {kind} manifests for one image")
            if kinds.get(kind):
                setattr(found, name, self._layers(layout, kinds[kind][0]))
        self._referrers(layout, found)
        key = (repository, digest)
        if key in self._unread:
            raise Unreadable(f"the image is saved twice, and what was saved first could not be read "
                             f"({self._unread[key]})")  # fmt: skip
        if key in self.images:
            before = self.images[key]
            if (before.signatures, before.attestations, before.bundles, before.doubts) != (
                found.signatures, found.attestations, found.bundles, found.doubts,
            ):  # fmt: skip
                raise Unreadable(f"the image is saved twice (also in {before.source}), with other signatures")
        self.images[key] = found

    def _referrers(self, layout: Path, found: ImageEvidence) -> None:
        """Every manifest among the blobs whose subject is the image, which is what a registry lists as its
        referrers. A blob that may be one and cannot be read as one is a doubt, not something left out: every
        attestation of a type has to meet a rule's conditions, and the one not read may be the one that does not."""
        blobs = layout / "blobs" / "sha256"
        for path in sorted(blobs.iterdir()) if blobs.is_dir() else []:
            try:
                raw = self._json_blob(path)
                if raw is None:
                    continue
                manifest = _json(raw)
            except (Unreadable, ValueError) as exc:
                found.doubts.append(f"the file {path.name[:19]} may be one more attestation of the image, and it "
                                    f"could not be read: {exc}")  # fmt: skip
                continue
            if not isinstance(manifest, dict):
                continue
            if "subject" not in manifest and "subject" in {k.lower() for k in manifest}:
                found.doubts.append(f"the manifest {path.name[:19]} spells its subject in another case")
                continue
            subject = manifest.get("subject")
            if not isinstance(subject, dict) or subject.get("digest") != found.digest:
                continue
            if hashlib.sha256(raw).hexdigest() != path.name:
                raise Unreadable("a referrer manifest that does not have the digest it is stored under")
            found.referrers += 1
            kind = manifest.get("artifactType") or (manifest.get("config") or {}).get("mediaType") or ""
            if str(kind).startswith(BUNDLE_PREFIX):
                layers = manifest.get("layers") or []
                if not layers:
                    raise Unreadable("a bundle manifest without a layer")
                found.bundles.append(self._blob(layout, layers[0].get("digest")))

    def _json_blob(self, path: Path) -> bytes | None:
        """The bytes of a blob that is a JSON object, or None for any other: a layer of the image can be of any
        size, and only the start of it is read."""
        if path.is_symlink() or not path.is_file():
            raise Unreadable("it is not a file")
        with contextlib.suppress(OSError), path.open("rb") as f:
            if not f.read(4096).lstrip(b" \t\r\n").startswith(b"{"):
                return None
        return self._read(path, MAX_BLOB, "a blob")


# -- what one attestor of a rule asks for ------------------------------------------------------------------------------


@dataclass
class Options:
    """What Kyverno hands its verifier for one attestor (``verifiers.Options``), with the trust the user gave."""

    key: str = ""
    cert: str = ""
    cert_chain: str = ""
    roots: str = ""
    subject: str = ""
    subject_regexp: str = ""
    issuer: str = ""
    issuer_regexp: str = ""
    extensions: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    ignore_tlog: bool = False
    rekor_pubkey: str = ""
    ignore_sct: bool = False
    ctlog_pubkey: str = ""
    algorithm: str = ""
    bundle: bool = False  #: ``type: SigstoreBundle``
    trust: Trust | None = None
    now: int = 0


@dataclass
class Outcome:
    status: str
    reason: str = ""
    detail: str = ""
    statements: list[dict[str, Any]] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.status == VERIFIED


class _Stop(Exception):
    """One signature that does not verify (``status`` FAILED) or cannot be decided (UNDETERMINED)."""

    loads = False  #: of a bundle: sigstore-go would load it, so that it is no error of the other ones

    def __init__(self, status: str, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.status, self.reason, self.detail = status, reason, detail


def _fail(reason: str, detail: str) -> _Stop:
    return _Stop(FAILED, reason, detail)


def _unknown(reason: str, detail: str) -> _Stop:
    return _Stop(UNDETERMINED, reason, detail)


@dataclass
class _Ready:
    """`Options` with its keys and certificates read."""

    hash_name: str
    key: x509.PublicKey | None = None
    roots: list[x509.Certificate] | None = None
    rekor: dict[str, x509.PublicKey] | None = None
    ctlogs: dict[str, x509.PublicKey] | None = None


def _pem_key(text: str, what: str) -> x509.PublicKey:
    """The first PEM block of a text as a public key, as sigstore's ``UnmarshalPEMToPublicKey`` reads it."""
    try:
        block, _ = x509.pem_decode(text.encode("utf-8"))
        if block is not None and block[0] == "RSA PUBLIC KEY":
            raise _unknown(POLICY, f"{what} is in the PKCS#1 form, which is not followed")
        if block is None or block[0] != "PUBLIC KEY":
            raise _fail(POLICY, f"{what} is not a PEM public key")
        return x509.public_key(block[2])
    except x509.Unsupported as exc:
        raise _unknown(POLICY, f"{what}: {exc}") from exc
    except (x509.DerError, sigcrypto.BadKey) as exc:
        raise _fail(POLICY, f"{what} could not be read: {exc}") from exc


def _certs(text: str, what: str, pool: bool = False) -> list[x509.Certificate]:
    """The certificates of a text. A ``pool`` of roots is read as Go reads one, passing over what is no certificate;
    any other text holds certificates and nothing else, as sigstore reads it."""
    try:
        return x509.certificates(text) if pool else x509.certificates_only(text)
    except x509.Unsupported as exc:
        raise _unknown(CERTIFICATE, f"{what}: {exc}") from exc
    except (x509.DerError, sigcrypto.BadKey) as exc:
        raise _fail(CERTIFICATE, f"{what} could not be read: {exc}") from exc


def _log_keys(pem: str, trusted: dict[str, x509.PublicKey] | None, what: str) -> dict[str, x509.PublicKey] | None:
    if pem:
        key = _pem_key(pem, f"the {what} key of the policy")
        return {key.fingerprint: key}
    return trusted


def _ready(o: Options) -> _Ready:
    """``buildCosignOptions``: a key, a certificate, a chain of roots, or Fulcio's roots, in that order."""
    if o.algorithm not in _HASHES:
        raise _fail(POLICY, f"invalid signature algorithm provided {o.algorithm}")
    ready = _Ready(_HASHES[o.algorithm])
    trust = o.trust
    if o.key:
        if not o.key.strip().startswith("-----BEGIN PUBLIC KEY-----"):
            raise _unknown(POLICY, "a key that is a reference (a secret, a KMS, a file), which only a cluster reads")
        ready.key = _pem_key(o.key, "the public key of the policy")
    elif o.cert:
        if o.cert_chain:
            # ``buildCosignOptions`` has cosign check the certificate against the chain before it sets IgnoreSCT and
            # the CT log's keys: a timestamp is asked for whatever the rule says, and one that is there is held to
            # no key at all. No certificate passes.
            raise _fail(POLICY, "the attestor gives both cert and certChain, and Kyverno 1.19 verifies nothing with "
                                "that: it asks for the certificate's SCT before it reads ctlog, and then has no key "
                                "to check one with")  # fmt: skip
        text = o.cert
        with contextlib.suppress(binascii.Error, ValueError):
            text = base64.b64decode(o.cert.replace("\n", "").replace("\r", ""), validate=True).decode("ascii")
        found = _certs(text, "the certificate of the policy")
        if not found:
            raise _fail(POLICY, "the certificate of the policy holds no certificate")
        ready.key = _usable_key(found[0])
    elif o.cert_chain or o.roots:
        ready.roots = _certs(o.cert_chain or o.roots, "the roots of the policy", pool=True)
        if not ready.roots:
            raise _fail(POLICY, "the roots of the policy hold no certificate")
    elif trust is None:
        raise _unknown(CERTIFICATE, "no trusted root was given, so Fulcio's certificates are not known "
                                    "(--trusted-root)")  # fmt: skip
    else:
        ready.roots = list(trust.roots)
    if not o.ignore_tlog:
        ready.rekor = _log_keys(o.rekor_pubkey, trust.rekor if trust else None, "Rekor")
    if not o.ignore_sct:
        ready.ctlogs = _log_keys(o.ctlog_pubkey, trust.ctlogs if trust else None, "CT log")
    return ready


def _usable_key(cert: x509.Certificate) -> x509.PublicKey:
    try:
        return cert.key
    except x509.Unsupported as exc:
        raise _unknown(CERTIFICATE, str(exc)) from exc
    except (x509.DerError, sigcrypto.BadKey) as exc:
        raise _fail(CERTIFICATE, f"the certificate's key could not be read: {exc}") from exc


# -- certificates ------------------------------------------------------------------------------------------------------


def _sct_ok(leaf: x509.Certificate, issuer: x509.Certificate, logs: dict[str, x509.PublicKey]) -> None:
    """``VerifyEmbeddedSCT``: every timestamp the certificate carries is a CT log's own, over the certificate as it
    was before the timestamps were put in (RFC 6962 3.2, 3.3)."""
    listed = x509.one(leaf.extensions[x509.SCT_LIST][1])
    data = listed.body
    if listed.tag != 0x04 or len(data) < 2 or int.from_bytes(data[:2], "big") != len(data) - 2:
        raise _fail(CERTIFICATE, "the certificate's SCT list is not one")
    fields = x509.one(leaf.tbs).children()
    kept = []
    for part in fields:
        if part.tag == 0xA3:
            inner = [e for e in x509.one(part.body).children() if e.children()[0].oid() != x509.SCT_LIST]
            part_raw = x509.encode(0xA3, x509.encode(0x30, b"".join(e.raw for e in inner)))
            kept.append(part_raw)
        else:
            kept.append(part.raw)
    precert = x509.encode(0x30, b"".join(kept))
    key_hash = hashlib.sha256(issuer.key_der).digest()
    at, count = 2, 0
    while at < len(data):
        size = int.from_bytes(data[at : at + 2], "big")
        sct = data[at + 2 : at + 2 + size]
        at += 2 + size
        if len(sct) < 47 or sct[0] != 0:
            raise _fail(CERTIFICATE, "an SCT of the certificate is not version 1")
        log_id, stamp = sct[1:33], sct[33:41]
        ext_len = int.from_bytes(sct[41:43], "big")
        rest = sct[43 + ext_len :]
        if len(rest) < 4 or int.from_bytes(rest[2:4], "big") != len(rest) - 4:
            raise _fail(CERTIFICATE, "an SCT of the certificate is cut short")
        key = logs.get(log_id.hex())
        if key is None:
            raise _fail(CERTIFICATE, "an SCT of the certificate is from a CT log that is not among the trusted ones")
        algorithm = {4: "sha256", 5: "sha384", 6: "sha512"}.get(rest[0])
        if algorithm is None or {1: "rsa", 3: "ecdsa"}.get(rest[1]) != key.kind:
            raise _fail(CERTIFICATE, "an SCT of the certificate is signed in a way its log's key does not sign")
        signed = (b"\x00\x00" + stamp + b"\x00\x01" + key_hash + len(precert).to_bytes(3, "big") + precert
                  + sct[41 : 43 + ext_len])  # fmt: skip
        if not x509.verify(key, signed, rest[4:], algorithm):
            raise _fail(CERTIFICATE, "an SCT of the certificate is not signed by its CT log")
        count += 1
    if not count:
        raise _fail(CERTIFICATE, "the certificate's SCT list is empty")


def _trusted_cert(
    leaf: x509.Certificate, intermediates: list[x509.Certificate], roots: list[x509.Certificate], ignore_sct: bool,
    ctlogs: dict[str, x509.PublicKey] | None,
) -> list[x509.Certificate]:  # fmt: skip
    """``ValidateAndUnpackCertWithIntermediates``: a chain to a root at the moment the certificate begins to be
    valid, for code signing, and then the certificate's embedded SCT."""
    try:
        chain, why = x509.chain(leaf, intermediates, roots, leaf.not_before)
    except x509.Unsupported as exc:
        raise _unknown(CERTIFICATE, str(exc)) from exc
    if not chain:
        raise _fail(CERTIFICATE, f"the signing certificate does not chain to a trusted root: {why}")
    if ignore_sct:
        return chain
    if x509.SCT_LIST not in leaf.extensions:
        raise _fail(CERTIFICATE, "certificate does not include required embedded SCT")
    if ctlogs is None:
        raise _unknown(CERTIFICATE, "no CT log key is known, so the certificate's SCT cannot be checked "
                                    "(--trusted-root, or ctlog.pubkey in the policy)")  # fmt: skip
    if len(chain) < 2:
        raise _fail(CERTIFICATE, "certificate chain must contain at least a certificate and its issuer")
    try:
        _sct_ok(leaf, chain[1], ctlogs)
    except (x509.DerError, IndexError) as exc:
        raise _fail(CERTIFICATE, "the certificate's SCT list could not be read") from exc
    return chain


def _expiry(cert: x509.Certificate, issuing: list[x509.Certificate], at: int, what: str) -> None:
    """``CheckExpiry``."""
    for c, name in [(cert, "the signing certificate"), *((i, "an issuing certificate") for i in issuing)]:
        if c.not_after < at:
            raise _fail(EXPIRED, f"{name} expired before {what}")
        if c.not_before > at:
            raise _fail(EXPIRED, f"{name} was issued after {what}")


OIDC_ISSUER, OIDC_ISSUER_V2 = "1.3.6.1.4.1.57264.1.1", "1.3.6.1.4.1.57264.1.8"
_EXTENSIONS = {
    "oidcIssuer": OIDC_ISSUER, "githubWorkflowTrigger": "1.3.6.1.4.1.57264.1.2",
    "githubWorkflowSha": "1.3.6.1.4.1.57264.1.3", "githubWorkflowName": "1.3.6.1.4.1.57264.1.4",
    "githubWorkflowRepository": "1.3.6.1.4.1.57264.1.5", "githubWorkflowRef": "1.3.6.1.4.1.57264.1.6",
}  # fmt: skip


def wildcard(pattern: str, text: str) -> bool:
    """Kyverno's ``ext/wildcard.Match``: ``*`` is any run of characters and ``?`` is one."""
    if pattern == "":
        return text == ""
    p = s = 0
    star, resume = -1, 0
    while s < len(text):
        if p < len(pattern) and pattern[p] == "*":
            star, resume = p, s
            p += 1
        elif p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[s]):
            p += 1
            s += 1
        elif star != -1:
            p = star + 1
            resume += 1
            s = resume
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _regexp(pattern: str, text: str, what: str) -> bool:
    """Go's ``regexp.MatchString``: the pattern anywhere in the text."""
    try:
        return re2.find(pattern, text) is not None
    except re2.Re2Unsupported as exc:
        raise _unknown(POLICY, f"the regular expression for the {what} is not followed: {exc}") from exc
    except re2.Re2Error as exc:
        raise _fail(POLICY, f"invalid regexp for {what}") from exc


def issuer_of(cert: x509.Certificate) -> str:
    """The OIDC issuer as cosign's ``CertExtensions.GetIssuer`` reads it: extension 1.3.6.1.4.1.57264.1.1 as it
    is. A certificate that also has 1.3.6.1.4.1.57264.1.8 with another issuer in it has two answers and gets none."""
    first = cert.raw_extension(OIDC_ISSUER) or ""
    try:
        second = cert.der_text_extension(OIDC_ISSUER_V2)
    except x509.DerError as exc:
        raise _unknown(CERTIFICATE, "the certificate's issuer extension (1.8) could not be read") from exc
    if first and second is not None and second != first:
        raise _unknown(CERTIFICATE, "the certificate names two OIDC issuers (extensions 1.1 and 1.8 differ)")
    return first


def _identity(cert: x509.Certificate | None, o: Options) -> None:
    """``matchCertificateData`` and ``matchExtensions``."""
    if cert is None:
        raise _fail(WRONG_IDENTITY, "certificate not found")
    if o.subject or o.subject_regexp:
        names = cert.names
        if not names:
            raise _fail(WRONG_IDENTITY, "subject mismatch: certificate contains no subject alternative name")
        matched = bool(o.subject) and any(wildcard(o.subject, n) for n in names)
        if o.subject_regexp:  # an expression that does not compile is an error also where the subject matched
            matched = any(_regexp(o.subject_regexp, n, "subject") for n in names) or matched
        if not matched:
            raise _fail(WRONG_IDENTITY, f"subject mismatch: expected {o.subject or o.subject_regexp}, "
                                        f"received {', '.join(names)}")  # fmt: skip
    if o.issuer or o.issuer_regexp:
        said = issuer_of(cert)
        if o.issuer and not wildcard(o.issuer, said):
            raise _fail(WRONG_ISSUER, f"issuer mismatch: expected {o.issuer}, received {said}")
        if o.issuer_regexp and not _regexp(o.issuer_regexp, said, "issuer"):
            raise _fail(WRONG_ISSUER, f"issuer mismatch: expected {o.issuer_regexp}, received {said}")
    for name, wanted in o.extensions.items():
        oid = _EXTENSIONS.get(name, name if name in _EXTENSIONS.values() else "")
        if not oid:
            raise _fail(WRONG_IDENTITY, f"invalid certificate extension {name}")
        got = issuer_of(cert) if oid == OIDC_ISSUER else cert.raw_extension(oid) or ""
        if not wildcard(wanted, got):
            raise _fail(WRONG_IDENTITY, f"extension mismatch: expected {wanted} for key {name}, received {got}")


# -- payloads ----------------------------------------------------------------------------------------------------------


def _exact_keys(level: Any, known: tuple[str, ...]) -> None:
    """Go's older JSON reader takes ``Critical`` for ``critical`` and its newer one does not, so a payload that
    spells a field that way is about one image to one build of cosign and about none to another."""
    for key in level if isinstance(level, dict) else ():
        if key not in known and key.lower() in known:
            raise _unknown(PAYLOAD, f"the signed payload spells the field {key.lower()!r} in another case, which "
                                    "one JSON reader takes for the field and another does not")  # fmt: skip


def simple_signing(payload: bytes) -> tuple[str, dict[str, Any] | None]:
    """The digest a cosign signature is about, and its optional annotations: ``critical.image
    .docker-manifest-digest`` of the simple signing document. The repository it names
    (``critical.identity.docker-reference``) is not checked against anything, as cosign and Kyverno do not."""
    try:
        doc = _json(payload)
    except sanitize.DuplicateKey as exc:
        raise _unknown(PAYLOAD, f"the signed payload gives a key twice ({exc}): one JSON reader takes the last "
                                "of the two and another refuses the payload") from exc  # fmt: skip
    except ValueError as exc:
        raise _fail(PAYLOAD, "the signed payload is not JSON") from exc
    if not isinstance(doc, dict):
        raise _fail(PAYLOAD, "the signed payload is not a simple signing document")
    for level, known in ((doc, ("critical", "optional")), (doc.get("critical"), ("image", "identity", "type"))):
        _exact_keys(level, known)
    critical = doc.get("critical")
    if not isinstance(critical, dict):
        return "", None
    _exact_keys(critical.get("image"), ("docker-manifest-digest",))
    image, identity = critical.get("image"), critical.get("identity")
    odd = (
        set(doc) - {"critical", "optional"}
        or set(critical) - {"image", "identity", "type"}
        or (isinstance(image, dict) and set(image) - {"docker-manifest-digest"})
        or (isinstance(identity, dict) and set(identity) - {"docker-reference"})
    )
    if odd:
        raise _unknown(PAYLOAD, "the signed payload has a field this reader does not know beside the critical "
                                f"ones ({sorted(odd)[0]!r}): cosign ignores it, the format refuses it")  # fmt: skip
    digest = image.get("docker-manifest-digest") if isinstance(image, dict) else ""
    optional = doc.get("optional")
    if not isinstance(digest, str) or (optional is not None and not isinstance(optional, dict)):
        raise _fail(PAYLOAD, "the signed payload is not a simple signing document")
    return digest, optional


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE's pre-authentication encoding: what the signature of an envelope is over."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %b %d %b" % (len(kind), kind, len(payload), payload)


@dataclass
class _Envelope:
    payload_type: str
    payload: bytes
    signatures: list[bytes]
    key_ids: list[str]


def _envelope(doc: Any, read: Callable[[Any, str], bytes] = _b64) -> _Envelope:
    if not isinstance(doc, dict) or set(doc) - {"payloadType", "payload", "signatures"}:
        raise _unknown(PAYLOAD, "an envelope of a shape that is not followed")
    sigs = doc.get("signatures")
    if not isinstance(sigs, list) or not all(isinstance(s, dict) and set(s) <= {"keyid", "sig"} for s in sigs):
        raise _unknown(PAYLOAD, "an envelope of a shape that is not followed")
    try:
        return _Envelope(
            str(doc.get("payloadType") or ""),
            read(doc.get("payload"), "the payload"),
            [read(s.get("sig"), "a signature") for s in sigs],
            [str(s.get("keyid") or "") for s in sigs],
        )
    except ValueError as exc:
        raise _fail(PAYLOAD, f"the envelope could not be read: {exc}") from exc


_SUBJECT_KEYS = {"name", "uri", "digest", "content", "downloadLocation", "mediaType", "annotations"}


def statement(raw: bytes) -> dict[str, Any]:
    """An in-toto statement of the plain shape, as the map Kyverno gives its conditions: ``_type``,
    ``predicateType``, ``subject`` (name and digest), ``predicate``, and ``type`` beside them."""
    try:
        doc = _json(raw)
    except ValueError as exc:
        raise _fail(PAYLOAD, f"the attestation's statement is not JSON it can be read as ({exc})") from exc
    if not isinstance(doc, dict) or set(doc) - {"_type", "predicateType", "subject", "predicate"}:
        raise _unknown(PAYLOAD, "a statement with a field that is not followed")
    subjects = doc.get("subject") or []
    predicate = doc.get("predicate")
    plain = (
        isinstance(subjects, list)
        and all(
            isinstance(s, dict)
            and not set(s) - _SUBJECT_KEYS
            and isinstance(s.get("name", ""), str)
            and isinstance(s.get("digest") or {}, dict)
            and all(isinstance(v, str) for v in (s.get("digest") or {}).values())
            for s in subjects
        )
        and isinstance(doc.get("_type", ""), str)
        and isinstance(doc.get("predicateType", ""), str)
        and (predicate is None or isinstance(predicate, dict))
    )
    if not plain:
        raise _unknown(PAYLOAD, "a statement of a shape that is not followed")
    kind = doc.get("predicateType", "")
    return {
        "_type": doc.get("_type", ""),
        "predicateType": kind,
        "subject": [{"name": s.get("name", ""), "digest": dict(s.get("digest") or {})} for s in subjects],
        "predicate": predicate,
        "type": kind,
    }


def _about(found: dict[str, Any], digest: str) -> bool:
    return any(s["digest"].get("sha256") == digest[7:] for s in found["subject"])


# -- the transparency log ----------------------------------------------------------------------------------------------


@dataclass
class _LogEntry:
    """A Rekor entry of the first version: its kind, the signature it records (base64, None for the kind that records
    none), the key or certificate it records (PEM), the hash it is about, and that of a DSSE payload."""

    kind: str
    signature: str | None
    key: bytes
    algorithm: str
    value: str
    payload_hash: str = ""


_ENTRY_HASHES = {"sha256": 64, "sha384": 96, "sha512": 128}


def _entry(body: bytes) -> _LogEntry:
    """An entry as Rekor's own types read one (``UnmarshalEntry``), which demand every field of the kind: a kind, a
    signature and a key that are there and not empty, and a hash that is one."""
    try:
        doc = _json(body)
        kind, spec = f"{doc['kind']}/{doc['apiVersion']}", doc["spec"]
        payload_hash: dict[str, Any] = {}
        more: Any = None
        if kind in {"hashedrekord/0.0.1", "rekord/0.0.1"}:
            sig, key, about = spec["signature"]["content"], spec["signature"]["publicKey"]["content"], spec["data"]
            if kind.startswith("rekord/") and spec["signature"]["format"] != "x509":
                raise ValueError("a signature that is not X.509")
        elif kind == "intoto/0.0.1":
            sig, key, about = None, spec["publicKey"], spec["content"]
            more = about.get("envelope")
        elif kind == "intoto/0.0.2":
            envelope = spec["content"]["envelope"]
            one, more = envelope["signatures"], envelope.get("payload")
            if len(one) > 1:
                raise _fail(LOG_ENTRY, "multiple signatures on DSSE envelopes are not currently supported")
            if not envelope["payloadType"]:
                raise ValueError("no payload type")
            # Rekor stores this one's signature and key base64 a second time.
            sig = _b64(one[0]["sig"], "the entry's signature").decode("ascii")
            key, about, payload_hash = one[0]["publicKey"], spec["content"], spec["content"]["payloadHash"]
        elif kind == "dsse/0.0.1":
            one, more = spec["signatures"], spec.get("proposedContent")
            if len(one) > 1:
                raise _fail(LOG_ENTRY, "multiple signatures on DSSE envelopes are not currently supported")
            sig, key, about = one[0]["signature"], one[0]["verifier"], {"hash": spec["envelopeHash"]}
            payload_hash = spec["payloadHash"]
        else:
            raise _unknown(LOG_ENTRY, f"a log entry of the kind {kind[:40]}, which is not followed")
        if more:  # what a client sends and no log gives back: Rekor's reader then checks the envelope itself
            raise _unknown(LOG_ENTRY, "a log entry with the whole envelope in it, which no log hands out")
        if sig is not None and not _b64(sig, "the entry's signature"):
            raise ValueError("an entry without a signature")
        pem = _b64(key, "the entry's key")
        for said in (about["hash"], *([payload_hash] if payload_hash else [])):
            size = _ENTRY_HASHES[said["algorithm"]]
            if not re.fullmatch(rf"[a-f0-9]{{{size}}}", said["value"]):
                raise ValueError("a hash that is not one")
        return _LogEntry(kind, sig, pem, about["hash"]["algorithm"], about["hash"]["value"],
                         str(payload_hash.get("value") or ""))  # fmt: skip
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise _fail(LOG_ENTRY, "the log entry stored with the signature could not be read") from exc


def _same_key(pem: bytes, cert: x509.Certificate | None, key: x509.PublicKey | None) -> bool:
    """Whether a PEM text is this certificate or this key, with nothing after it (``comparePublicKey``)."""
    block, rest = x509.pem_decode(pem)
    if block is None or rest:
        return False
    if cert is not None:
        return block[0] == "CERTIFICATE" and block[2] == cert.der
    return key is not None and block[0] == "PUBLIC KEY" and block[2] == key.der


def _set_ok(body_b64: str, time: int, index: int, log_id: str, signed: bytes, key: x509.PublicKey) -> bool:
    message = canonical_json({"body": body_b64, "integratedTime": time, "logIndex": index, "logID": log_id})
    return key.kind == "ecdsa" and x509.verify(key, message, signed, "sha256")


def _spelled(level: Any, *names: str) -> list[Any]:
    """The values of these fields. Go takes a field whatever the case of its name: one in another case is there for
    Kyverno, and which of two it takes is a matter of their order, so neither is followed."""
    for key in level:
        if key not in names and key.lower() in {n.lower() for n in names}:
            raise _unknown(LOG_ENTRY, f"the log entry stored with the signature spells the field {key[:40]!r} in "
                                      "another case, which Kyverno reads and other readers do not")  # fmt: skip
    return [level[name] for name in names]


def _legacy_log(sig: Signature, cert: x509.Certificate | None, ready: _Ready) -> int:
    """``VerifyBundle``: the entry beside the signature is about this signature, this key and this payload, and its
    timestamp is signed by a Rekor key the policy or the trusted root names. The time the log took it in."""
    if not sig.bundle:
        raise _unknown(LOG_ENTRY, "no transparency log entry is stored with the signature; Kyverno would ask the "
                                  "Rekor log for one, and nothing here does")  # fmt: skip
    if ready.rekor is None:
        raise _unknown(LOG_ENTRY, "no Rekor key is known, so the log entry cannot be checked (--trusted-root, or "
                                  "rekor.pubkey in the policy)")  # fmt: skip
    try:
        doc = _json(sig.bundle)
        timestamp, entry = _spelled(doc, "SignedEntryTimestamp", "Payload")
        signed = _b64(timestamp, "the signed entry timestamp")
        body_b64, time, index, log_id = _spelled(entry, "body", "integratedTime", "logIndex", "logID")
        if not (isinstance(body_b64, str) and isinstance(log_id, str)) or type(time) is not int:
            raise ValueError("a field of the wrong type")
        if type(index) is not int:
            raise ValueError("a field of the wrong type")
        body = _b64(body_b64, "the entry")
    except sanitize.DuplicateKey as exc:
        raise _unknown(LOG_ENTRY, f"the log entry stored with the signature gives a key twice ({exc})") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise _fail(LOG_ENTRY, "the log entry stored with the signature could not be read") from exc
    logged = _entry(body)
    if sig.b64sig:
        if logged.signature is None:
            raise _fail(LOG_ENTRY, "the log entry is of a kind that records no signature")
        if logged.signature != sig.b64sig:
            raise _fail(LOG_ENTRY, "signature in bundle does not match signature being verified")
    if cert is not None and ready.key is not None and cert.key_der != ready.key.der:
        raise _fail(LOG_ENTRY, "both public key and certificate were provided but did not match")
    if not _same_key(logged.key, cert, ready.key):
        raise _fail(LOG_ENTRY, "the log entry is about another key or certificate than the one that signed")
    if logged.algorithm != "sha256" or logged.value != hashlib.sha256(sig.payload).hexdigest():
        raise _fail(LOG_ENTRY, "the log entry is about another payload than the one that is signed")
    signer = ready.key or (_usable_key(cert) if cert is not None else None)
    if logged.kind.startswith("hashedrekord/") and signer is not None:
        # Rekor's reader verifies such an entry's own signature, over the hash the entry names, before anything is
        # compared. It takes an Ed25519 one for Ed25519ph. One over another hash than the entry's (a key with
        # ``signatureAlgorithm: sha512``) does not hold there either.
        if signer.kind == "ed25519":
            raise _fail(LOG_ENTRY, "a hashedrekord entry for an Ed25519 signature, which Rekor's own reader refuses")
        own = _b64(logged.signature or "", "the entry's signature")
        if not _signed(signer, sig.payload, own, logged.algorithm):
            raise _fail(LOG_ENTRY, "the signature in the log entry does not hold over the hash the entry names, and "
                                   "Rekor's own reader refuses such an entry")  # fmt: skip
    key = ready.rekor.get(log_id)
    if key is None:
        raise _fail(LOG_ENTRY, "rekor log public key not found for payload: the entry is of a log that is not "
                               "among the trusted ones")  # fmt: skip
    if key.kind != "ecdsa":
        raise _fail(LOG_ENTRY, "the Rekor key is not ECDSA, which is all cosign takes for a stored log entry")
    if not _set_ok(body_b64, time, index, log_id, signed, key):
        raise _fail(LOG_ENTRY, "unable to verify SET: the log's signature over the entry does not hold")
    return time


# -- one signature of the `.sig` or `.att` manifest --------------------------------------------------------------------


_REKOR_BUNDLE: dict[str, type] = {"SignedEntryTimestamp": bytes, "Payload": dict,
                                                     "integratedTime": int, "logIndex": int, "logID": str}  # fmt: skip
_RFC3161: dict[str, type] = {"SignedRFC3161Timestamp": bytes}


def _verify_one(sig: Signature, digest: str, o: Options, ready: _Ready, attestation: bool) -> x509.Certificate | None:
    """cosign's ``verifyInternal`` for one signature or attestation. Returns the signature's certificate, if it has
    one; raises `_Stop` where it does not verify. What can be decided is decided before what cannot, so that a
    signature by another key is "not verified" whether or not a log entry is stored beside it."""
    waiting: _Stop | None = None
    # ``static.Copy`` reads every annotation first, those a rule makes no use of too, and an error ends it there.
    if sig.b64sig is None:
        raise _fail(PAYLOAD, 'the signature layer is missing the "dev.cosignproject.cosign/signature" annotation')
    for what, text, kinds in (
        ("log entry", sig.bundle, _REKOR_BUNDLE), ("RFC 3161 timestamp", sig.rfc3161, _RFC3161),
    ):  # fmt: skip
        try:
            if text:
                _go_struct(text, kinds)
        except ValueError as exc:
            raise _fail(LOG_ENTRY, f"the {what} stored with the signature could not be read ({exc})") from exc
    cert: x509.Certificate | None = None
    chain: list[x509.Certificate] = []
    if sig.cert:
        found = _certs(sig.cert, "the certificate stored with the signature")
        cert = found[0] if found else None
        chain = _certs(sig.chain, "the chain stored with the signature") if sig.chain and cert else []
    if sig.rfc3161 and ready.key is None:
        waiting = _unknown(CERTIFICATE, "the signature carries an RFC 3161 timestamp, which is not followed")
    issuing: list[x509.Certificate] = []
    verifier, hash_name = ready.key, ready.hash_name
    if verifier is None:
        if cert is None:
            raise _fail(WRONG_KEY, "no certificate found on signature")
        try:
            built = _trusted_cert(cert, chain[:-1] if len(chain) > 1 else [], ready.roots or [], o.ignore_sct,
                                  ready.ctlogs)  # fmt: skip
            issuing = built[1:]
        except _Stop as stop:
            if stop.status == FAILED:
                raise
            waiting = waiting or stop
        verifier, hash_name = _usable_key(cert), "sha256"
    try:
        if attestation:
            env = _envelope(_json(sig.payload))
            if env.payload_type != IN_TOTO:
                raise _fail(PAYLOAD, f"invalid payloadType {env.payload_type[:60]} on envelope")
            message = pae(env.payload_type, env.payload)
            if not any(_signed(verifier, message, s, hash_name) for s in env.signatures):
                raise _fail(WRONG_KEY, "the attestation's signature is not by this key")
            if not _about(statement(env.payload), digest):
                raise _fail(DIGEST_DIFFERS, "no matching subject digest found: the attestation is about another "
                                            "image")  # fmt: skip
        else:
            try:
                raw = _b64(sig.b64sig.replace("\n", "").replace("\r", ""), "the signature")
            except ValueError as exc:
                raise _fail(WRONG_KEY, str(exc)) from exc
            if not _signed(verifier, sig.payload, raw, hash_name):
                raise _fail(WRONG_KEY, "the signature is not by this key")
            claimed, _ = simple_signing(sig.payload)
            if claimed != digest:
                raise _fail(DIGEST_DIFFERS, f"invalid or missing digest in claim: the signature is about "
                                            f"{claimed[:80] or 'no image'}")  # fmt: skip
    except sanitize.DuplicateKey as exc:
        raise _unknown(PAYLOAD, f"the attestation gives a key twice ({exc})") from exc
    except _Stop as stop:
        if stop.status == FAILED:
            raise
        waiting = waiting or stop
    except ValueError as exc:
        raise _fail(PAYLOAD, "the attestation is not a DSSE envelope") from exc
    log_time: int | None = None
    if not o.ignore_tlog:
        try:
            log_time = _legacy_log(sig, cert, ready)
        except _Stop as stop:
            if stop.status == FAILED:
                raise
            waiting = waiting or stop
    if cert is not None and waiting is None:
        if log_time is not None:
            _expiry(cert, issuing, log_time, "the time of the log entry")
        else:
            _expiry(cert, issuing, o.now, "the time of this check, and no log entry gives another time")
    if waiting is not None:
        raise waiting
    return cert


def _summary(stops: list[_Stop], none: str, what: str) -> Outcome:
    """What to say of an image none of whose signatures verified: the reason of the one that got furthest."""
    if not stops:
        return Outcome(FAILED, none, f"no {what} is stored for the image")
    unknown = [s for s in stops if s.status == UNDETERMINED]
    if unknown:
        return Outcome(UNDETERMINED, unknown[0].reason, unknown[0].detail)
    order = [EXPIRED, LOG_ENTRY, DIGEST_DIFFERS, WRONG_ISSUER, WRONG_IDENTITY, ANNOTATION, CERTIFICATE, PAYLOAD,
             POLICY, WRONG_KEY]  # fmt: skip
    best = min(stops, key=lambda s: order.index(s.reason) if s.reason in order else len(order))
    return Outcome(FAILED, best.reason, best.detail)


def _each(
    found: list[Signature], digest: str, o: Options, attestation: bool
) -> tuple[list[tuple[Signature, x509.Certificate | None]], list[_Stop]]:
    try:
        ready = _ready(o)
    except _Stop as stop:
        return [], [stop]
    passed, stops = [], []
    for sig in found:
        try:
            passed.append((sig, _verify_one(sig, digest, o, ready, attestation)))
        except _Stop as stop:
            stops.append(stop)
        except (x509.DerError, sigcrypto.BadKey) as exc:
            stops.append(_fail(PAYLOAD, str(exc)))
        except x509.Unsupported as exc:
            stops.append(_unknown(PAYLOAD, str(exc)))
    return passed, stops


def _first(checks: Iterable[Callable[[], None]]) -> tuple[bool, list[_Stop]]:
    """Whether one of the checks holds, and why each of the others does not."""
    stops: list[_Stop] = []
    for check in checks:
        try:
            check()
            return True, stops
        except _Stop as stop:
            stops.append(stop)
    return False, stops


def _annotations_ok(optionals: list[dict[str, Any] | None], wanted: dict[str, str]) -> None:
    """``checkAnnotations``: one payload carries every annotation the policy asks for."""
    if wanted and not any(all((opt or {}).get(k) == v for k, v in wanted.items()) for opt in optionals):
        raise _fail(ANNOTATION, "no signature matched the required annotations")


def verify_signatures(evidence: ImageEvidence | None, digest: str, o: Options) -> Outcome:
    """Kyverno's ``VerifySignature`` for one attestor and one image."""
    if o.bundle:
        return _verify_bundles(evidence, digest, o, None)
    if evidence is None:
        return Outcome(UNDETERMINED, EVIDENCE, "no evidence was saved for the image")
    if not evidence.signatures:
        return Outcome(FAILED, NO_SIGNATURE, "no signature is stored for the image")
    passed, stops = _each(evidence.signatures, digest, o, False)
    if not passed:
        return _summary(stops, NO_SIGNATURE, "signature")
    # A signature that could not be decided might be the one that carries the identity or the annotation.
    unknown = [s for s in stops if s.status == UNDETERMINED]
    try:
        if o.subject or o.subject_regexp or o.issuer or o.issuer_regexp or o.extensions:
            held, why = _first(functools.partial(_identity, cert, o) for _, cert in passed)
            if not held:
                return _summary([*unknown, *why], WRONG_IDENTITY, "signature")
        _annotations_ok([simple_signing(sig.payload)[1] for sig, _ in passed], o.annotations)
    except _Stop as stop:
        if unknown:
            return Outcome(UNDETERMINED, unknown[0].reason, unknown[0].detail)
        return Outcome(stop.status, stop.reason, stop.detail)
    return Outcome(VERIFIED)


def verify_attestations(evidence: ImageEvidence | None, digest: str, o: Options, wanted: str) -> Outcome:
    """Kyverno's ``FetchAttestations`` for one attestor and one image: the statements of every attestation that
    verifies, after each of the wanted type was held to the identity the attestor names."""
    if o.bundle:
        return _verify_bundles(evidence, digest, o, wanted)
    if evidence is None:
        return Outcome(UNDETERMINED, EVIDENCE, "no evidence was saved for the image")
    if evidence.attestations is None:
        return Outcome(FAILED, NO_ATTESTATION, "no attestation is stored for the image")
    passed, stops = _each(evidence.attestations, digest, o, True)
    if not passed:
        return _summary(stops, NO_ATTESTATION, "attestation")
    statements = []
    try:
        for sig, cert in passed:
            found = statement(_envelope(_json(sig.payload)).payload)
            if found["_type"] == "cosign.sigstore.dev/attestation/v1":
                raise _unknown(PAYLOAD, "a statement of cosign's own first type, which Kyverno unpacks in a way that "
                                        "is not followed")  # fmt: skip
            statements.append(found)
            if (
                wanted
                and found["type"] == wanted
                and (o.subject or o.subject_regexp or o.issuer or o.issuer_regexp or o.extensions)
            ):
                _identity(cert, o)
        _annotations_ok([None for _ in passed], o.annotations)
    except _Stop as stop:
        return Outcome(stop.status, stop.reason, stop.detail)
    # An attestation that could not be decided might be one more statement of the wanted type, which Kyverno
    # would hold to the conditions too.
    unknown = [s for s in stops if s.status == UNDETERMINED]
    if unknown:
        return Outcome(UNDETERMINED, unknown[0].reason, unknown[0].detail)
    return Outcome(VERIFIED, statements=statements)


# -- bundles -----------------------------------------------------------------------------------------------------------


def _hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def inclusion_root(index: int, size: int, leaf: bytes, proof: list[bytes]) -> bytes | None:
    """The root an RFC 6962 inclusion proof leads to, or None for a proof of the wrong length."""
    if not 0 <= index < size:
        return None
    inner = (index ^ (size - 1)).bit_length()
    border = bin(index >> inner).count("1")
    if len(proof) != inner + border:
        return None
    node = leaf
    for i, sibling in enumerate(proof[:inner]):
        node = _hash_children(sibling, node) if (index >> i) & 1 else _hash_children(node, sibling)
    for sibling in proof[inner:]:
        node = _hash_children(sibling, node)
    return node


_NOTE_LINE = re.compile(r"\u2014 (\S+) (\S+)\Z")


def _checkpoint(envelope: str, key: x509.PublicKey) -> tuple[int, bytes]:
    """A signed note of a log of Rekor's first version: its tree size and root hash. Every signature on it has to be
    the log's own, under the first bytes of the hash of its key."""
    if envelope.count("\n") < 3 or not re.search(r" - [0-9]+\Z", envelope.partition("\n")[0]):
        raise _unknown(LOG_ENTRY, "a log's checkpoint that is not of Rekor's first version, which is not followed")
    body, sep, lines = envelope.rpartition("\n\n")
    parts = body.split("\n")
    if not sep or len(parts) < 3 or not lines.endswith("\n") or not re.fullmatch("[0-9]+", parts[1]):
        raise _fail(LOG_ENTRY, "the log's checkpoint is not a signed note")
    message = (body + "\n").encode("utf-8")
    held = []
    try:
        root = _b64(parts[2], "the checkpoint's root")
        for line in lines[:-1].split("\n"):
            found = _NOTE_LINE.match(line)
            raw = _b64(found.group(2), "a checkpoint signature") if found else b""
            if len(raw) < 5:
                raise ValueError("a line that is no signature")
            held.append(raw[:4].hex() == key.fingerprint[:8] and _signed(key, message, raw[4:], "sha256"))
    except ValueError as exc:
        raise _fail(LOG_ENTRY, "the log's checkpoint is not a signed note") from exc
    if not any(held):
        raise _fail(LOG_ENTRY, "the log's checkpoint is not signed by the log")
    if not all(held):
        raise _unknown(LOG_ENTRY, "the log's checkpoint also carries signatures that are not the log's, which is not "
                                  "followed")  # fmt: skip
    return int(parts[1]), root


@dataclass
class _Bundle:
    cert: x509.Certificate | None
    envelope: _Envelope
    entries: list[_BundleEntry]
    timestamps: int


@dataclass
class _BundleEntry:
    log_id: str
    index: int
    time: int
    body: bytes
    promise: bytes
    proof: dict[str, Any] | None
    logged: _LogEntry


_BUNDLE_KEYS = {
    "": {"mediaType", "verificationMaterial", "dsseEnvelope", "messageSignature"},
    "verificationMaterial": {"certificate", "publicKey", "x509CertificateChain", "tlogEntries",
                             "timestampVerificationData"},
    "entry": {"logIndex", "logId", "kindVersion", "integratedTime", "inclusionPromise", "inclusionProof",
              "canonicalizedBody"},
    "proof": {"logIndex", "rootHash", "treeSize", "hashes", "checkpoint"},
}  # fmt: skip


def _proto_bytes(value: Any, what: str) -> bytes:
    """A field of bytes as protojson reads one: base64 with either alphabet, padded or not."""
    if not isinstance(value, str):
        raise ValueError(f"{what} is not text")
    text = value.translate({0x2D: "+", 0x5F: "/"}) if set(value) & {"-", "_"} else value
    return _b64(text + "=" * (-len(text) % 4), what)


def _proto_int(value: Any, what: str) -> int:
    """A field that is an int64: a number or the text of one, and 0 where it is not given."""
    if value is None:
        return 0
    whole = type(value) is int or (isinstance(value, str) and re.fullmatch(r"-?(0|[1-9][0-9]*)", value))
    if not whole or not -(1 << 63) <= int(value) < 1 << 63:
        raise ValueError(f"{what} is not a whole number")
    return int(value)


def _proto_one(level: dict[str, Any], names: tuple[str, ...]) -> str:
    """Which field of a ``oneof`` is given. Two of them are an error."""
    given = [n for n in names if level.get(n) is not None]
    if len(given) > 1:
        raise ValueError(f"both {given[0]} and {given[1]}")
    return given[0] if given else ""


def _bundle_entry(entry: dict[str, Any]) -> _BundleEntry:
    """``ParseTransparencyLogEntry``: what sigstore-go reads of each log entry when it loads the bundle, so that one
    it cannot read is an error of the bundle whether or not the log is a trusted one."""
    version = entry.get("kindVersion")
    index = _proto_int(entry.get("logIndex"), "the entry's place")
    if not isinstance(version, dict) or index < 0:
        raise ValueError("a log entry without its kind or its place")
    log_id = _proto_bytes((entry.get("logId") or {}).get("keyId"), "a log id").hex()
    body = _proto_bytes(entry.get("canonicalizedBody"), "an entry")
    promise = (entry.get("inclusionPromise") or {}).get("signedEntryTimestamp")
    proof = entry.get("inclusionProof")
    if proof is not None and not (proof.get("checkpoint") or {}).get("envelope"):
        raise ValueError("inclusion proof missing required checkpoint")
    with contextlib.suppress(ValueError, AttributeError):
        if (_json(body) or {}).get("apiVersion") == "0.0.2" and "hashedRekordV002" in str(body[:4096]):
            raise _unknown(LOG_ENTRY, "a log entry of Rekor's second version, which is not followed")
    return _BundleEntry(
        log_id, index, _proto_int(entry.get("integratedTime"), "the entry's time"), body,
        b"" if promise is None else _proto_bytes(promise, "a SET"), proof, _entry(body),
    )  # fmt: skip


def _read_bundle(raw: bytes) -> _Bundle:
    """A bundle as sigstore-go loads one (``Bundle.UnmarshalJSON`` and ``validate``). One that it would not load
    is "not verified" for the whole image; one with a field or a version this reader does not follow is "not
    determined"."""
    if len(raw) > MAX_BUNDLE:
        raise _fail(EVIDENCE, f"a bundle of {len(raw)} bytes, over the {MAX_BUNDLE} Kyverno reads unless it is started "
                              "with a higher --imageVerifyPayloadLimit")  # fmt: skip
    if raw.startswith((b"\x1f\x8b", b"\x28\xb5\x2f\xfd")):
        raise _unknown(EVIDENCE, "a bundle that is stored compressed, which is not followed")
    try:
        doc = _json(raw)
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        media = str(doc.get("mediaType", ""))
        if "media_type" not in doc and not re.match(
            re.escape(BUNDLE_PREFIX) + r"(\+json;version=0\.[123]\Z|\.v)", media
        ):
            raise ValueError(f"the media type {media[:60]!r}")
        if media != BUNDLE_V03:
            raise _unknown(EVIDENCE, f"a bundle of the media type {media[:60]!r}; {BUNDLE_V03} is followed")
        material = doc.get("verificationMaterial")
        if not isinstance(material, dict):
            raise ValueError("no verification material")
        entries = material.get("tlogEntries") or []
        if not isinstance(entries, list) or len(entries) > 32:
            raise ValueError("too many log entries")
        odd = set(doc) - _BUNDLE_KEYS[""] or set(material) - _BUNDLE_KEYS["verificationMaterial"]
        for entry in entries:
            proof = entry.get("inclusionProof") or {}
            odd = odd or set(entry) - _BUNDLE_KEYS["entry"] or set(proof) - _BUNDLE_KEYS["proof"]
        if odd:
            raise _unknown(EVIDENCE, f"a bundle with a field that is not followed ({sorted(odd)[0]!r})")
        content = _proto_one(doc, ("dsseEnvelope", "messageSignature"))
        signer = _proto_one(material, ("certificate", "publicKey", "x509CertificateChain"))
        if signer == "x509CertificateChain":
            raise ValueError("verification material cannot be X.509 certificate chain (for bundle v0.3)")
        read = [_bundle_entry(entry) for entry in entries]
        if read and not any(e.proof is not None for e in read):
            raise ValueError("inclusion proof missing in bundle")
        if not signer:
            raise ValueError("verification material must be a public key or a certificate")
        cert = None
        if signer == "certificate":
            cert = x509.certificate(_proto_bytes(material["certificate"].get("rawBytes"), "the certificate"))
        if not content:
            raise ValueError("bundle content must be either a message signature or dsse envelope")
        if content == "messageSignature":
            stop = _unknown(EVIDENCE, "a bundle that is a signature over a message, not an envelope: cosign signs "
                                      "an image with an envelope")  # fmt: skip
            stop.loads = True
            raise stop
        stamps = (material.get("timestampVerificationData") or {}).get("rfc3161Timestamps") or []
        return _Bundle(cert, _envelope(doc["dsseEnvelope"], _proto_bytes), read, len(stamps))
    except sanitize.DuplicateKey as exc:
        raise _unknown(EVIDENCE, f"a bundle that gives a key twice ({exc})") from exc
    except x509.Unsupported as exc:
        raise _unknown(CERTIFICATE, str(exc)) from exc
    except (ValueError, AttributeError, TypeError, KeyError, x509.DerError) as exc:
        raise _fail(EVIDENCE, f"a bundle that could not be read ({exc})") from exc


def _bundle_log(b: _Bundle, key: x509.PublicKey | None, trust: Trust) -> list[int]:
    """sigstore-go's ``VerifyTlogEntry`` for Rekor's first version: the times of the entries that hold, one for each
    log."""
    seen: set[tuple[str, int]] = set()
    for entry in b.entries:
        if (entry.log_id, entry.index) in seen:
            raise _fail(LOG_ENTRY, "duplicate tlog entries found")
        seen.add((entry.log_id, entry.index))
    if len(b.envelope.signatures) != 1:
        raise _fail(PAYLOAD, "an envelope must have exactly one signature")
    verified: set[str] = set()
    times: dict[str, int] = {}
    late = ""
    for entry in b.entries:
        if entry.logged.kind not in {"hashedrekord/0.0.1", "dsse/0.0.1", "intoto/0.0.2"}:
            raise _fail(LOG_ENTRY, f"unsupported entry type: {entry.logged.kind}")
        log_key = trust.rekor.get(entry.log_id)
        if log_key is None:
            continue
        if not entry.promise and entry.proof is None:
            raise _fail(LOG_ENTRY, "entry must contain an inclusion proof and/or promise")
        if entry.promise:
            # ``VerifySET``: the log's key had to be valid at the time the log gives, and the log's signature holds.
            since, until = trust.log_windows.get(entry.log_id, (None, None))
            if since is None or since > entry.time or (until is not None and until < entry.time):
                late = "rekor log public key not valid at payload integrated time"
                continue
            if not _set_ok(base64.b64encode(entry.body).decode(), entry.time, entry.index, entry.log_id, entry.promise,
                           log_key):  # fmt: skip
                continue
        if entry.proof is not None:
            try:
                root = _proto_bytes(entry.proof.get("rootHash"), "a root hash")
                hashes = [_proto_bytes(h, "a proof hash") for h in entry.proof.get("hashes") or []]
                at, size = (_proto_int(entry.proof.get(n), "a place") for n in ("logIndex", "treeSize"))
            except (ValueError, TypeError) as exc:
                raise _fail(LOG_ENTRY, "the inclusion proof of the bundle could not be read") from exc
            if inclusion_root(at, size, hashlib.sha256(b"\x00" + entry.body).digest(), hashes) != root:
                raise _fail(LOG_ENTRY, "the inclusion proof does not lead to the root it names")
            noted_size, noted_root = _checkpoint(str(entry.proof["checkpoint"]["envelope"]), log_key)
            if noted_root != root or noted_size != size:
                raise _fail(LOG_ENTRY, "the log's checkpoint is of another tree than the inclusion proof")
        if entry.logged.signature is None or _b64(entry.logged.signature, "a signature") != b.envelope.signatures[0]:
            raise _fail(LOG_ENTRY, "transparency log signature does not match")
        if not _same_key(entry.logged.key, b.cert, key):
            raise _fail(LOG_ENTRY, "transparency log certificate does not match")
        if not entry.logged.payload_hash:
            raise _fail(LOG_ENTRY, "transparency log rekor v1 entry is not a dsse_v001 or intoto_v002 entry")
        if entry.logged.payload_hash != hashlib.sha256(b.envelope.payload).hexdigest():
            raise _fail(LOG_ENTRY, "transparency log entry payload hash does not match envelope payload hash")
        if entry.time and b.cert is not None and not b.cert.not_before <= entry.time <= b.cert.not_after:
            raise _fail(EXPIRED, "integrated time outside certificate validity")
        verified.add(entry.log_id)
        if entry.promise:
            times.setdefault(entry.log_id, entry.time)
    if not verified:
        raise _fail(LOG_ENTRY, late or "not enough verified log entries from transparency log: 0 < 1")
    return list(times.values())


def _ssh_fingerprint(key: x509.PublicKey) -> str:
    """``SHA256KeyID``: the name go-securesystemslib gives a key, which an envelope's signature may ask for."""

    def text(data: bytes) -> bytes:
        return len(data).to_bytes(4, "big") + data

    def number(n: int) -> bytes:
        return text(n.to_bytes(n.bit_length() // 8 + 1, "big"))

    if key.kind == "ecdsa" and key.curve is not None:
        curve = b"nistp256" if key.curve is sigcrypto.P256 else b"nistp384"
        point = b"\x04" + key.x.to_bytes(key.curve.size, "big") + key.y.to_bytes(key.curve.size, "big")
        wire = text(b"ecdsa-sha2-" + curve) + text(curve) + text(point)
    elif key.kind == "ed25519":
        wire = text(b"ssh-ed25519") + text(key.raw)
    else:
        wire = text(b"ssh-rsa") + number(key.e) + number(key.n)
    return "SHA256:" + base64.b64encode(hashlib.sha256(wire).digest()).decode().rstrip("=")


def _verify_bundle(b: _Bundle, digest: str, o: Options) -> tuple[dict[str, Any], x509.Certificate | None]:
    """sigstore-go's ``Verify`` for one bundle with the options Kyverno builds (``buildVerifyOptions``,
    ``buildPolicy``): the statement it carries, once it is about this image and signed as the attestor asks."""
    trust = o.trust
    key: x509.PublicKey | None = None
    if o.key:
        if "PUBLIC KEY" not in o.key or o.algorithm not in _HASHES:
            raise _unknown(POLICY, "a key that is a reference (a secret, a KMS, a file), which only a cluster reads")
        key = _pem_key(o.key, "the public key of the policy")
    needs_root = not (key is not None and o.ignore_tlog and o.ignore_sct)
    if needs_root and trust is None:
        raise _unknown(CERTIFICATE, "no trusted root was given (--trusted-root)")
    if not o.ignore_tlog and o.ignore_sct:
        raise _fail(POLICY, "Kyverno builds a bundle verifier with a log and no source of time for this attestor "
                            "(rekor checked, ctlog.ignoreSCT true), and sigstore-go refuses to build it")  # fmt: skip
    if b.timestamps > 32:
        raise _fail(EVIDENCE, f"too many signed timestamps: {b.timestamps} > 32")
    waiting: _Stop | None = None
    times: list[int] = []
    if not o.ignore_tlog:
        times = _bundle_log(b, key, trust or Trust())
    if not o.ignore_sct and times and b.timestamps and b.cert is not None:
        waiting = _unknown(LOG_ENTRY, "the bundle also carries a timestamp of an RFC 3161 authority, to which the "
                                      "certificate is held as well, and which is not followed")  # fmt: skip
    if not o.ignore_sct and not times:
        if b.timestamps:
            raise _unknown(LOG_ENTRY, "the bundle's only timestamp is of an RFC 3161 authority, which is not "
                                      "followed")  # fmt: skip
        raise _fail(LOG_ENTRY, "threshold not met for verified signed & log entry integrated timestamps: 0 < 1")
    if o.ignore_tlog and o.ignore_sct and key is None:
        times = [o.now]
    if b.cert is not None:
        if key is not None:
            raise _fail(WRONG_KEY, "expected key signature, not certificate")
        if not _bundle_san(b.cert):
            raise _fail(CERTIFICATE, "no Subject Alternative Name found")
        _bundle_issuer(b.cert)
        for at in times:
            why = "no authority of the trusted root may be used at that time"
            for authority in trust.authorities if trust else []:
                if authority.start > at or (authority.end is not None and authority.end < at):
                    continue
                try:
                    chain, why = x509.chain(b.cert, authority.intermediates, [authority.root], at)
                except x509.Unsupported as exc:
                    raise _unknown(CERTIFICATE, str(exc)) from exc
                if chain:
                    break
            else:
                raise _fail(CERTIFICATE, f"the signing certificate does not chain to a trusted root at the time of "
                                         f"its log entry: {why}")  # fmt: skip
        verifier = _usable_key(b.cert)
        if not (verifier.kind == "ed25519" or (verifier.curve is sigcrypto.P256)):
            raise _unknown(CERTIFICATE, f"a bundle signed with a certificate for {verifier.name}; P-256 and "
                                        "Ed25519 are followed")  # fmt: skip
        hash_name = "sha256"
    elif key is None:
        raise _fail(WRONG_KEY, "the bundle is signed with a key, and the attestor names none")
    else:
        verifier, hash_name = key, _HASHES[o.algorithm]
    if len(b.envelope.signatures) != 1:
        raise _fail(PAYLOAD, "an envelope must have exactly one signature")
    if b.envelope.key_ids[0] and b.envelope.key_ids[0] != _ssh_fingerprint(verifier):
        raise _fail(WRONG_KEY, "the bundle's signature names another key than the one that signed")
    if not _signed(verifier, pae(b.envelope.payload_type, b.envelope.payload), b.envelope.signatures[0],
                   hash_name):  # fmt: skip
        raise _fail(WRONG_KEY, "the bundle's signature is not by this key")
    if b.envelope.payload_type != IN_TOTO:
        raise _fail(PAYLOAD, "the bundle's envelope is not an in-toto statement")
    found = statement(b.envelope.payload)
    if len(found["subject"]) > 1024 or any(len(s["digest"]) > 32 for s in found["subject"]):
        raise _fail(PAYLOAD, "too many subjects, or too many digests of one, for sigstore-go")
    for subject in found["subject"]:
        for value in subject["digest"].values():
            if not re.fullmatch(r"([0-9a-fA-F]{2})*", value):
                raise _fail(PAYLOAD, "could not verify artifact: unable to decode subject digest")
    if not any(s["digest"].get("sha256", "").lower() == digest[7:] for s in found["subject"]):
        raise _fail(DIGEST_DIFFERS, "provided artifact digest does not match any digest in statement: the bundle "
                                    "is about another image")  # fmt: skip
    if key is None:
        cert = b.cert
        if cert is None:
            raise _fail(WRONG_KEY, "the bundle is signed with a key, and the attestor names none")
        san = _bundle_san(cert)
        issuer = _bundle_issuer(cert)
        if o.subject and san != o.subject:
            raise _fail(WRONG_IDENTITY, f"subject mismatch: expected {o.subject}, received {san}")
        if o.subject_regexp and not _regexp(o.subject_regexp, san, "subject"):
            raise _fail(WRONG_IDENTITY, f"subject mismatch: expected {o.subject_regexp}, received {san}")
        if o.issuer and issuer != o.issuer:
            raise _fail(WRONG_ISSUER, f"issuer mismatch: expected {o.issuer}, received {issuer}")
        if o.issuer_regexp and not _regexp(o.issuer_regexp, issuer, "issuer"):
            raise _fail(WRONG_ISSUER, f"issuer mismatch: expected {o.issuer_regexp}, received {issuer}")
    if waiting is not None:
        raise waiting
    return found, b.cert


def _bundle_san(cert: x509.Certificate) -> str:
    """sigstore-go's ``SummarizeCertificate``: the first URI, else the first e-mail address, else Fulcio's other
    name."""
    return (cert.uris or cert.mails or [""])[0] or cert.other_name


def _bundle_issuer(cert: x509.Certificate) -> str:
    first = cert.raw_extension(OIDC_ISSUER)
    try:
        second = cert.der_text_extension(OIDC_ISSUER_V2)
        for number in range(9, 23):  # sigstore-go reads all of them, and ends in an error at one it cannot read
            cert.der_text_extension(f"{x509.FULCIO}{number}")
    except x509.DerError as exc:
        raise _fail(CERTIFICATE, "an extension of the certificate could not be read") from exc
    if first is not None and second is not None and first != second:
        raise _unknown(CERTIFICATE, "the certificate names two OIDC issuers (extensions 1.1 and 1.8 differ)")
    return second if second is not None else first or ""


def _verify_bundles(evidence: ImageEvidence | None, digest: str, o: Options, wanted: str | None) -> Outcome:
    """Kyverno's ``verifyBundleAndFetchAttestations``: every bundle attached to the image (of the wanted predicate
    type, for an attestation), and those of them that verify."""
    none = NO_ATTESTATION if wanted is not None else NO_SIGNATURE
    if evidence is None:
        return Outcome(UNDETERMINED, EVIDENCE, "no evidence was saved for the image")
    if evidence.referrers > MAX_REFERRERS:
        return Outcome(FAILED, EVIDENCE, f"too many referrers found, max limit is {MAX_REFERRERS}")
    if not o.key and not ((o.issuer or o.issuer_regexp) and (o.subject or o.subject_regexp)):
        return Outcome(UNDETERMINED, POLICY, "a keyless attestor for bundles without both a subject and an issuer: "
                                             "Kyverno then checks no identity, which is not followed")  # fmt: skip
    if o.key and (o.issuer or o.issuer_regexp or o.subject or o.subject_regexp):
        return Outcome(FAILED, POLICY, "static key and certificate identity are mutually exclusive")
    if evidence.doubts:
        return Outcome(UNDETERMINED, EVIDENCE, evidence.doubts[0])
    statements: list[dict[str, Any]] = []
    stops: list[_Stop] = []
    loaded: list[_Bundle] = []
    open_: _Stop | None = None
    for raw in evidence.bundles:
        try:
            loaded.append(_read_bundle(raw))
        except _Stop as stop:
            if stop.status == FAILED:
                # ``fetchBundles`` answers an error for the image when one attached bundle does not load.
                return Outcome(FAILED, EVIDENCE, f"Kyverno stops at a bundle it cannot load: {stop.detail}")
            if not stop.loads:
                open_ = open_ or stop
            stops.append(stop)
    if open_ is not None:
        # It may be one that Kyverno does not load, which ends the image whatever the other bundles say.
        return Outcome(UNDETERMINED, open_.reason, open_.detail)
    for one in loaded:
        try:
            if wanted and (one.envelope.payload_type != IN_TOTO or statement(one.envelope.payload)["type"] != wanted):
                continue
            statements.append(_verify_bundle(one, digest, o)[0])
        except _Stop as stop:
            stops.append(stop)
        except (x509.DerError, sigcrypto.BadKey) as exc:
            stops.append(_fail(PAYLOAD, str(exc)))
        except x509.Unsupported as exc:
            stops.append(_unknown(PAYLOAD, str(exc)))
    unknown = [s for s in stops if s.status == UNDETERMINED]
    if wanted is not None and unknown:
        # A bundle that could not be decided might be one more statement the conditions are held to.
        return Outcome(UNDETERMINED, unknown[0].reason, unknown[0].detail)
    if not statements:
        return _summary(stops, none, "bundle")
    return Outcome(VERIFIED, statements=statements)
