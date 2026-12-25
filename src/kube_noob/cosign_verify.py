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
import hashlib
import json
import re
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

SIMPLE_SIGNING = "application/vnd.dev.cosign.simplesigning.v1+json"
IN_TOTO = "application/vnd.in-toto+json"
BUNDLE_PREFIX = "application/vnd.dev.sigstore.bundle"
BUNDLE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
MAX_BLOB = 16 * 1024 * 1024  #: one manifest, payload or bundle; Kyverno's own limit on a payload is 10 MiB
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

    return sanitize.loads_bounded(data, object_pairs_hook=pairs, parse_constant=constant)


def canonical_json(value: Any) -> bytes:
    """RFC 8785 for what a log entry's timestamp is signed over: texts and whole numbers, keys in order."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# -- what the user trusts ----------------------------------------------------------------------------------------------


@dataclass
class Trust:
    """A sigstore ``trusted_root.json``: the Fulcio certificates, and the keys of the Rekor and CT logs."""

    roots: list[x509.Certificate] = field(default_factory=list)
    intermediates: list[x509.Certificate] = field(default_factory=list)
    rekor: dict[str, x509.PublicKey] = field(default_factory=dict)  #: by log id, in hex
    ctlogs: dict[str, x509.PublicKey] = field(default_factory=dict)
    #: When each certificate may be used, as (start, end) seconds; end None is no end. By certificate bytes.
    windows: dict[bytes, tuple[int, int | None]] = field(default_factory=dict)


def _seconds(text: Any) -> int | None:
    if not isinstance(text, str):
        return None
    found = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?Z", text)
    if not found:
        raise ValueError(f"a time that is not RFC 3339 in UTC: {text[:40]!r}")
    import calendar

    return calendar.timegm((*(int(g) for g in found.groups()), 0, 0, 0))


def load_trusted_root(text: str | bytes) -> Trust:
    """Read a trusted root file. A part that cannot be read is an error: a root half read trusts the wrong set."""
    try:
        doc = _json(text)
        if not isinstance(doc, dict) or not str(doc.get("mediaType", "")).startswith(
            "application/vnd.dev.sigstore.trustedroot"
        ):
            raise ValueError("its mediaType is not a sigstore trusted root")
        trust = Trust()
        for authority in doc.get("certificateAuthorities") or []:
            valid = authority.get("validFor") or {}
            window = (_seconds(valid.get("start")) or 0, _seconds(valid.get("end")))
            for item in (authority.get("certChain") or {}).get("certificates") or []:
                cert = x509.certificate(_b64(item.get("rawBytes"), "a certificate"))
                (trust.roots if cert.self_issued else trust.intermediates).append(cert)
                trust.windows[cert.der] = window
        for name, into in (("tlogs", trust.rekor), ("ctlogs", trust.ctlogs)):
            for log in doc.get(name) or []:
                key = x509.public_key(_b64((log.get("publicKey") or {}).get("rawBytes"), "a log key"))
                said = (log.get("logId") or {}).get("keyId")
                into[_b64(said, "a log id").hex() if said else key.fingerprint] = key
        return trust
    except (ValueError, AttributeError, TypeError, x509.Unsupported) as exc:
        raise Unreadable(f"the trusted root could not be read: {exc}") from exc


# -- evidence: what `cosign save` wrote --------------------------------------------------------------------------------


@dataclass
class Signature:
    """One layer of a ``.sig`` or ``.att`` manifest: the payload, and what cosign put in the annotations."""

    payload: bytes
    b64sig: str = ""
    cert: str = ""
    chain: str = ""
    bundle: str = ""
    rfc3161: bool = False


@dataclass
class ImageEvidence:
    repository: str
    digest: str
    source: str
    signatures: list[Signature] | None = None  #: None: no ``.sig`` manifest was saved
    attestations: list[Signature] | None = None
    bundles: list[bytes] = field(default_factory=list)
    referrers: int = 0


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
            try:
                self._layout(layout, shown)
            except (Unreadable, ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
                self.problems.append(f"{shown}: {exc if isinstance(exc, (Unreadable, ValueError)) else 'unreadable'}")

    def get(self, repository: str, digest: str) -> ImageEvidence | None:
        """The evidence of one image. A repository cosign cannot read is a ValueError."""
        return self.images.get((canonical_repository(repository), digest))

    def _blob(self, layout: Path, digest: Any) -> bytes:
        if not isinstance(digest, str) or not _DIGEST.match(digest):
            raise Unreadable("a digest that is not sha256")
        path = layout / "blobs" / "sha256" / digest[7:]
        if path.is_symlink() or not path.resolve().is_relative_to(self._top):
            raise Unreadable("a blob that is a link")
        if path.stat().st_size > MAX_BLOB:
            raise Unreadable(f"a blob over {MAX_BLOB} bytes")
        data = path.read_bytes()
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
            out.append(
                Signature(
                    self._blob(layout, layer.get("digest")),
                    str(notes.get("dev.cosignproject.cosign/signature") or ""),
                    str(notes.get("dev.sigstore.cosign/certificate") or ""),
                    str(notes.get("dev.sigstore.cosign/chain") or ""),
                    str(notes.get("dev.sigstore.cosign/bundle") or ""),
                    bool(notes.get("dev.sigstore.cosign/rfc3161timestamp")),
                )
            )
        return out

    def _layout(self, layout: Path, shown: str) -> None:
        if layout.is_symlink() or not layout.resolve().is_relative_to(self._top):
            raise Unreadable("a layout that is a link out of the evidence directory")
        relative = layout.relative_to(self._top).parts[:-1]
        if len(relative) < 2:
            raise Unreadable("a layout that is not under <registry>/<repository>/, so its repository is not known")
        index = _json((layout / "index.json").read_bytes())
        kinds: dict[str, list[str]] = {}
        for entry in index.get("manifests") or []:
            kind = str((entry.get("annotations") or {}).get("kind") or "")
            kinds.setdefault(kind.rpartition("/")[2], []).append(entry.get("digest"))
        images = kinds.get("image", []) + kinds.get("imageIndex", [])
        if len(images) != 1:
            raise Unreadable(f"{len(images)} images in one layout, where cosign save writes one")
        digest = images[0]
        self._blob(layout, digest)  # the manifest itself is there, under its own digest
        repository = canonical_repository("/".join(relative))
        found = ImageEvidence(repository, digest, shown)
        for kind, name in (("sigs", "signatures"), ("atts", "attestations")):
            if len(kinds.get(kind, [])) > 1:
                raise Unreadable(f"two {kind} manifests for one image")
            if kinds.get(kind):
                setattr(found, name, self._layers(layout, kinds[kind][0]))
        blobs = layout / "blobs" / "sha256"
        for path in sorted(blobs.iterdir()) if blobs.is_dir() else []:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
                continue
            raw = path.read_bytes()
            if not raw.startswith(b"{") or b'"subject"' not in raw:
                continue
            try:
                manifest = _json(raw)
            except ValueError:
                continue
            if not isinstance(manifest, dict) or (manifest.get("subject") or {}).get("digest") != digest:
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
        key = (repository, digest)
        if key in self.images:
            raise Unreadable(f"the image is saved twice (also in {self.images[key].source})")
        self.images[key] = found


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
        blocks = x509.pem_blocks(text)
        if not blocks or blocks[0][0] != "PUBLIC KEY":
            raise _fail(POLICY, f"{what} is not a PEM public key")
        return x509.public_key(blocks[0][1])
    except x509.Unsupported as exc:
        raise _unknown(POLICY, f"{what}: {exc}") from exc
    except (x509.DerError, sigcrypto.BadKey) as exc:
        raise _fail(POLICY, f"{what} could not be read: {exc}") from exc


def _certs(text: str, what: str) -> list[x509.Certificate]:
    try:
        return x509.certificates(text)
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
        text = o.cert
        with contextlib.suppress(binascii.Error, ValueError):
            text = base64.b64decode(o.cert, validate=True).decode("ascii")
        found = _certs(text, "the certificate of the policy")
        if not found:
            raise _fail(POLICY, "the certificate of the policy holds no certificate")
        leaf = found[0]
        if o.cert_chain:
            chain = _certs(o.cert_chain, "the certificate chain of the policy")
            if len(chain) > 11:
                raise _fail(POLICY, "the certificate chain of the policy is longer than Kyverno takes")
            if not chain:
                raise _fail(POLICY, "the certificate chain of the policy holds no certificate")
            ct = _log_keys(o.ctlog_pubkey, trust.ctlogs if trust else None, "CT log")
            _trusted_cert(leaf, chain[:-1], chain[-1:], o.ignore_sct, ct)
        ready.key = _usable_key(leaf)
    elif o.cert_chain or o.roots:
        ready.roots = _certs(o.cert_chain or o.roots, "the roots of the policy")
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
        if not matched and o.subject_regexp:
            matched = any(_regexp(o.subject_regexp, n, "subject") for n in names)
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


def _envelope(doc: Any) -> _Envelope:
    if not isinstance(doc, dict) or set(doc) - {"payloadType", "payload", "signatures"}:
        raise _unknown(PAYLOAD, "an envelope of a shape that is not followed")
    sigs = doc.get("signatures")
    if not isinstance(sigs, list) or not all(isinstance(s, dict) and set(s) <= {"keyid", "sig"} for s in sigs):
        raise _unknown(PAYLOAD, "an envelope of a shape that is not followed")
    try:
        return _Envelope(str(doc.get("payloadType") or ""), _b64(doc.get("payload"), "the payload"),
                         [_b64(s.get("sig"), "a signature") for s in sigs])  # fmt: skip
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


def _entry(body: bytes) -> tuple[str, str | None, bytes, str, str]:
    """A Rekor entry's kind, the signature it records (base64, or None where cosign reads none), the key or
    certificate it records (PEM bytes), and the hash it is about: algorithm and value."""
    try:
        doc = _json(body)
        kind, spec = f"{doc['kind']}/{doc['apiVersion']}", doc["spec"]
        if kind in {"hashedrekord/0.0.1", "rekord/0.0.1"}:
            sig, key, about = spec["signature"]["content"], spec["signature"]["publicKey"]["content"], spec["data"]
        elif kind == "intoto/0.0.1":
            sig, key, about = None, spec["publicKey"], spec["content"]
        elif kind == "intoto/0.0.2":
            one = spec["content"]["envelope"]["signatures"]
            if len(one) != 1:
                raise _fail(LOG_ENTRY, "multiple signatures on DSSE envelopes are not currently supported")
            # Rekor stores this one's signature and key base64 a second time.
            sig = _b64(one[0]["sig"], "the entry's signature").decode("ascii")
            key, about = one[0]["publicKey"], spec["content"]
        elif kind == "dsse/0.0.1":
            one = spec["signatures"]
            if len(one) != 1:
                raise _fail(LOG_ENTRY, "multiple signatures on DSSE envelopes are not currently supported")
            sig, key, about = one[0]["signature"], one[0]["verifier"], {"hash": spec["envelopeHash"]}
        else:
            raise _unknown(LOG_ENTRY, f"a log entry of the kind {kind[:40]}, which is not followed")
        hashed = about["hash"]
        return kind, sig, _b64(key, "the entry's key"), str(hashed["algorithm"]), str(hashed["value"])
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise _fail(LOG_ENTRY, "the log entry stored with the signature could not be read") from exc


def _same_key(pem: bytes, cert: x509.Certificate | None, key: x509.PublicKey | None) -> bool:
    try:
        blocks = x509.pem_blocks(pem)
    except x509.DerError:
        return False
    if len(blocks) != 1:
        return False
    return blocks[0][1] == (cert.der if cert is not None else key.der if key is not None else b"")


def _set_ok(body_b64: str, time: int, index: int, log_id: str, signed: bytes, key: x509.PublicKey) -> bool:
    message = canonical_json({"body": body_b64, "integratedTime": time, "logIndex": index, "logID": log_id})
    return x509.verify(key, message, signed, "sha256")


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
        signed = _b64(doc["SignedEntryTimestamp"], "the signed entry timestamp")
        entry = doc["Payload"]
        body_b64, time, index, log_id = entry["body"], entry["integratedTime"], entry["logIndex"], entry["logID"]
        if not (isinstance(body_b64, str) and isinstance(log_id, str)) or type(time) is not int:
            raise ValueError("a field of the wrong type")
        if type(index) is not int:
            raise ValueError("a field of the wrong type")
        body = _b64(body_b64, "the entry")
    except sanitize.DuplicateKey as exc:
        raise _unknown(LOG_ENTRY, f"the log entry stored with the signature gives a key twice ({exc})") from exc
    except (ValueError, KeyError, TypeError) as exc:
        raise _fail(LOG_ENTRY, "the log entry stored with the signature could not be read") from exc
    _, recorded, key_pem, algorithm, value = _entry(body)
    if sig.b64sig:
        if recorded is None:
            raise _fail(LOG_ENTRY, "the log entry is of a kind that records no signature")
        if recorded and recorded != sig.b64sig:
            raise _fail(LOG_ENTRY, "signature in bundle does not match signature being verified")
    if cert is not None and ready.key is not None and cert.key_der != ready.key.der:
        raise _fail(LOG_ENTRY, "both public key and certificate were provided but did not match")
    if not _same_key(key_pem, cert, ready.key):
        raise _fail(LOG_ENTRY, "the log entry is about another key or certificate than the one that signed")
    if algorithm != "sha256" or value != hashlib.sha256(sig.payload).hexdigest():
        raise _fail(LOG_ENTRY, "the log entry is about another payload than the one that is signed")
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


def _verify_one(sig: Signature, digest: str, o: Options, ready: _Ready, attestation: bool) -> x509.Certificate | None:
    """cosign's ``verifyInternal`` for one signature or attestation. Returns the signature's certificate, if it has
    one; raises `_Stop` where it does not verify. What can be decided is decided before what cannot, so that a
    signature by another key is "not verified" whether or not a log entry is stored beside it."""
    waiting: _Stop | None = None
    cert: x509.Certificate | None = None
    if sig.cert:
        found = _certs(sig.cert, "the certificate stored with the signature")
        if not found:
            raise _fail(CERTIFICATE, "the certificate stored with the signature holds no certificate")
        cert = found[0]
    if sig.rfc3161 and ready.key is None:
        waiting = _unknown(CERTIFICATE, "the signature carries an RFC 3161 timestamp, which is not followed")
    issuing: list[x509.Certificate] = []
    verifier, hash_name = ready.key, ready.hash_name
    if verifier is None:
        if cert is None:
            raise _fail(WRONG_KEY, "no certificate found on signature")
        chain = _certs(sig.chain, "the chain stored with the signature") if sig.chain else []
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
            if not any(x509.verify(verifier, message, s, hash_name) for s in env.signatures):
                raise _fail(WRONG_KEY, "the attestation's signature is not by this key")
            if not _about(statement(env.payload), digest):
                raise _fail(DIGEST_DIFFERS, "no matching subject digest found: the attestation is about another "
                                            "image")  # fmt: skip
        else:
            try:
                raw = _b64(sig.b64sig, "the signature")
            except ValueError as exc:
                raise _fail(WRONG_KEY, str(exc)) from exc
            if not x509.verify(verifier, sig.payload, raw, hash_name):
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
    if evidence is None or not evidence.signatures:
        return Outcome(FAILED, NO_SIGNATURE, "no signature is stored for the image")
    passed, stops = _each(evidence.signatures, digest, o, False)
    if not passed:
        return _summary(stops, NO_SIGNATURE, "signature")
    # A signature that could not be decided might be the one that carries the identity or the annotation.
    unknown = [s for s in stops if s.status == UNDETERMINED]
    try:
        if o.subject or o.subject_regexp or o.issuer or o.issuer_regexp or o.extensions:
            held, why = _first((lambda c=cert: _identity(c, o)) for _, cert in passed)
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
    if evidence is None or evidence.attestations is None:
        return Outcome(FAILED, NO_ATTESTATION, "no attestation is stored for the image")
    passed, stops = _each(evidence.attestations, digest, o, True)
    if not passed:
        return _summary(stops, NO_ATTESTATION, "attestation")
    statements = []
    try:
        for sig, cert in passed:
            found = statement(_envelope(_json(sig.payload)).payload)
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


def _checkpoint(envelope: str, key: x509.PublicKey) -> tuple[int, bytes]:
    """A signed note of a log: its tree size and root hash, once one signature line is the log's own."""
    body, sep, lines = envelope.partition("\n\n")
    parts = body.split("\n")
    if not sep or len(parts) < 3:
        raise _fail(LOG_ENTRY, "the log's checkpoint is not a signed note")
    message = (body + "\n").encode("utf-8")
    for line in lines.split("\n"):
        found = re.fullmatch(r"\u2014 (\S+) (\S+)", line)
        if not found:
            continue
        try:
            raw = _b64(found.group(2), "a checkpoint signature")
        except ValueError:
            continue
        if len(raw) > 4 and x509.verify(key, message, raw[4:], "sha256"):
            try:
                return int(parts[1]), _b64(parts[2], "the checkpoint's root")
            except ValueError as exc:
                raise _fail(LOG_ENTRY, "the log's checkpoint is not a signed note") from exc
    raise _fail(LOG_ENTRY, "the log's checkpoint is not signed by the log")


@dataclass
class _Bundle:
    cert: x509.Certificate | None
    envelope: _Envelope
    entries: list[dict[str, Any]]
    timestamps: bool


_BUNDLE_KEYS = {
    "": {"mediaType", "verificationMaterial", "dsseEnvelope", "messageSignature"},
    "verificationMaterial": {"certificate", "publicKey", "x509CertificateChain", "tlogEntries",
                             "timestampVerificationData"},
    "entry": {"logIndex", "logId", "kindVersion", "integratedTime", "inclusionPromise", "inclusionProof",
              "canonicalizedBody"},
    "proof": {"logIndex", "rootHash", "treeSize", "hashes", "checkpoint"},
}  # fmt: skip


def _read_bundle(raw: bytes) -> _Bundle:
    """A bundle as sigstore-go loads one (``Bundle.UnmarshalJSON`` and ``validate``). One that it would not load
    is "not verified" for the whole image; one with a field or a version this reader does not follow is "not
    determined"."""
    try:
        doc = _json(raw)
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        media = str(doc.get("mediaType", ""))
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
        if "x509CertificateChain" in material:
            raise ValueError("verification material cannot be X.509 certificate chain (for bundle v0.3)")
        if entries and not all(entry.get("inclusionProof") for entry in entries):
            raise ValueError("inclusion proof missing in bundle")
        cert = None
        if "certificate" in material:
            cert = x509.certificate(_b64(material["certificate"].get("rawBytes"), "the certificate"))
        elif "publicKey" not in material:
            raise ValueError("verification material must be a public key or a certificate")
        if "dsseEnvelope" not in doc:
            if "messageSignature" not in doc:
                raise ValueError("bundle content must be either a message signature or dsse envelope")
            raise _unknown(EVIDENCE, "a bundle that is a signature over a message, not an envelope: cosign signs "
                                     "an image with an envelope")  # fmt: skip
        stamps = (material.get("timestampVerificationData") or {}).get("rfc3161Timestamps") or []
        return _Bundle(cert, _envelope(doc["dsseEnvelope"]), entries, bool(stamps))
    except sanitize.DuplicateKey as exc:
        raise _unknown(EVIDENCE, f"a bundle that gives a key twice ({exc})") from exc
    except x509.Unsupported as exc:
        raise _unknown(CERTIFICATE, str(exc)) from exc
    except (ValueError, AttributeError, TypeError, KeyError, x509.DerError) as exc:
        raise _fail(EVIDENCE, f"a bundle that could not be read ({exc})") from exc


def _bundle_log(b: _Bundle, key: x509.PublicKey | None, logs: dict[str, x509.PublicKey], want_time: bool) -> list[int]:
    """sigstore-go's ``VerifyTlogEntry`` for Rekor's first version: the times of the entries that hold."""
    if len(b.envelope.signatures) != 1:
        raise _fail(PAYLOAD, "an envelope must have exactly one signature")
    seen: set[tuple[str, Any]] = set()
    verified: set[str] = set()
    times: list[int] = []
    for entry in b.entries:
        try:
            log_id = _b64(entry["logId"]["keyId"], "a log id").hex()
            body = _b64(entry["canonicalizedBody"], "an entry")
            index, time = int(entry["logIndex"]), int(entry.get("integratedTime") or 0)
            version = entry["kindVersion"]
            promise = (entry.get("inclusionPromise") or {}).get("signedEntryTimestamp")
            proof = entry.get("inclusionProof")
        except (ValueError, KeyError, TypeError) as exc:
            raise _fail(LOG_ENTRY, "a log entry of the bundle could not be read") from exc
        if (log_id, index) in seen:
            raise _fail(LOG_ENTRY, "duplicate tlog entries found")
        seen.add((log_id, index))
        log_key = logs.get(log_id)
        if log_key is None:
            continue
        if not promise and not proof:
            raise _fail(LOG_ENTRY, "entry must contain an inclusion proof and/or promise")
        if version.get("version") == "0.0.2" and version.get("kind") in {"hashedrekord", "dsse"}:
            raise _unknown(LOG_ENTRY, "a log entry of Rekor's second version, which is not followed")
        if promise:
            try:
                held = _set_ok(base64.b64encode(body).decode(), time, index, log_id, _b64(promise, "a SET"), log_key)
            except ValueError:
                held = False
            if not held:
                continue
        if proof:
            try:
                checkpoint = (proof.get("checkpoint") or {}).get("envelope")
                if not checkpoint:
                    raise _unknown(LOG_ENTRY, "an inclusion proof without a checkpoint, which is not followed")
                root = _b64(proof["rootHash"], "a root hash")
                hashes = [_b64(h, "a proof hash") for h in proof.get("hashes") or []]
                at, size = int(proof["logIndex"]), int(proof["treeSize"])
            except (ValueError, KeyError, TypeError) as exc:
                raise _fail(LOG_ENTRY, "the inclusion proof of the bundle could not be read") from exc
            if inclusion_root(at, size, hashlib.sha256(b"\x00" + body).digest(), hashes) != root:
                raise _fail(LOG_ENTRY, "the inclusion proof does not lead to the root it names")
            noted_size, noted_root = _checkpoint(str(checkpoint), log_key)
            if noted_root != root or noted_size != size:
                raise _fail(LOG_ENTRY, "the log's checkpoint is of another tree than the inclusion proof")
        kind, recorded, key_pem, _, _ = _entry(body)
        try:
            if recorded is None or _b64(recorded, "the entry's signature") != b.envelope.signatures[0]:
                raise _fail(LOG_ENTRY, "transparency log signature does not match")
            doc = _json(body)["spec"]
            payload_hash = (doc if kind == "dsse/0.0.1" else doc["content"])["payloadHash"]["value"]
        except (ValueError, KeyError, TypeError) as exc:
            raise _fail(LOG_ENTRY, "transparency log rekor v1 entry is not a dsse_v001 or intoto_v002 entry") from exc
        if not _same_key(key_pem, b.cert, key):
            raise _fail(LOG_ENTRY, "transparency log certificate does not match")
        if payload_hash != hashlib.sha256(b.envelope.payload).hexdigest():
            raise _fail(LOG_ENTRY, "transparency log entry payload hash does not match envelope payload hash")
        if time and b.cert is not None and not b.cert.not_before <= time <= b.cert.not_after:
            raise _fail(EXPIRED, "integrated time outside certificate validity")
        verified.add(log_id)
        if want_time and promise and time:
            times.append(time)
    if not verified:
        raise _fail(LOG_ENTRY, "not enough verified log entries from transparency log: 0 < 1")
    return times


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
    times: list[int] = []
    if not o.ignore_tlog:
        times = _bundle_log(b, key, trust.rekor if trust else {}, True)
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
        if not b.cert.names:
            raise _fail(CERTIFICATE, "no Subject Alternative Name found")
        for at in times:
            usable = [
                c for c in [*(trust.roots if trust else []), *(trust.intermediates if trust else [])]
                if (trust.windows.get(c.der, (0, None))[0] <= at  # type: ignore[union-attr]
                    and (trust.windows.get(c.der, (0, None))[1] is None  # type: ignore[union-attr]
                         or at <= trust.windows[c.der][1]))  # type: ignore[union-attr,operator]
            ]  # fmt: skip
            try:
                chain, why = x509.chain(b.cert, [c for c in usable if not c.self_issued],
                                        [c for c in usable if c.self_issued], at)  # fmt: skip
            except x509.Unsupported as exc:
                raise _unknown(CERTIFICATE, str(exc)) from exc
            if not chain:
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
    if not x509.verify(verifier, pae(b.envelope.payload_type, b.envelope.payload), b.envelope.signatures[0],
                       hash_name):  # fmt: skip
        raise _fail(WRONG_KEY, "the bundle's signature is not by this key")
    if b.envelope.payload_type != IN_TOTO:
        raise _fail(PAYLOAD, "the bundle's envelope is not an in-toto statement")
    found = statement(b.envelope.payload)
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
    return found, b.cert


def _bundle_san(cert: x509.Certificate) -> str:
    """sigstore-go's ``SummarizeCertificate``: the first URI, else the first e-mail address, else Fulcio's other
    name."""
    found = cert.extensions.get(x509.SAN)
    if found is None:
        return ""
    uris, mails, others = [], [], []
    for name in x509.one(found[1]).children():
        kind = name.tag & 0x1F
        if kind == 6:
            uris.append(name.body.decode("ascii", "replace"))
        elif kind == 1:
            mails.append(name.body.decode("ascii", "replace"))
        elif kind == 0:
            others.append(cert.names[-1] if cert.names else "")
    return (uris or mails or others or [""])[0]


def _bundle_issuer(cert: x509.Certificate) -> str:
    first = cert.raw_extension(OIDC_ISSUER)
    try:
        second = cert.der_text_extension(OIDC_ISSUER_V2)
    except x509.DerError as exc:
        raise _fail(CERTIFICATE, "the certificate's issuer extension could not be read") from exc
    if first is not None and second is not None and first != second:
        raise _unknown(CERTIFICATE, "the certificate names two OIDC issuers (extensions 1.1 and 1.8 differ)")
    return second if second is not None else first or ""


def _verify_bundles(evidence: ImageEvidence | None, digest: str, o: Options, wanted: str | None) -> Outcome:
    """Kyverno's ``verifyBundleAndFetchAttestations``: every bundle attached to the image (of the wanted predicate
    type, for an attestation), and those of them that verify."""
    none = NO_ATTESTATION if wanted is not None else NO_SIGNATURE
    if evidence is None:
        return Outcome(FAILED, none, "no bundle is stored for the image")
    if evidence.referrers > MAX_REFERRERS:
        return Outcome(FAILED, EVIDENCE, f"too many referrers found, max limit is {MAX_REFERRERS}")
    if not o.key and not ((o.issuer or o.issuer_regexp) and (o.subject or o.subject_regexp)):
        return Outcome(UNDETERMINED, POLICY, "a keyless attestor for bundles without both a subject and an issuer: "
                                             "Kyverno then checks no identity, which is not followed")  # fmt: skip
    if o.key and (o.issuer or o.issuer_regexp or o.subject or o.subject_regexp):
        return Outcome(FAILED, POLICY, "static key and certificate identity are mutually exclusive")
    statements: list[dict[str, Any]] = []
    stops: list[_Stop] = []
    loaded: list[_Bundle] = []
    for raw in evidence.bundles:
        try:
            loaded.append(_read_bundle(raw))
        except _Stop as stop:
            if stop.status == FAILED:
                # ``fetchBundles`` answers an error for the image when one attached bundle does not load.
                return Outcome(FAILED, EVIDENCE, f"Kyverno stops at a bundle it cannot load: {stop.detail}")
            stops.append(stop)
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
