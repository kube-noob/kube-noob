"""Signed images made up for a test, with the standard library alone (G663).

`scripts/verify_images_parity.py` and the tests of `kube_noob.kyverno_images` need images signed in ways no cosign
binary signs them: by two keys at once, with a predicate of our choice, under a certificate with a damaged extension,
in a log whose key has retired. This makes the keys, the certificates, the log entries and the files `cosign save`
would have written. The keys are derived from a text, so a run can be repeated, and sign nothing outside a test.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import sigcrypto
from kube_noob.x509 import encode

SIGNATURE = "dev.cosignproject.cosign/signature"
CERTIFICATE, CHAIN = "dev.sigstore.cosign/certificate", "dev.sigstore.cosign/chain"
LOG, TIMESTAMP = "dev.sigstore.cosign/bundle", "dev.sigstore.cosign/rfc3161timestamp"
IN_TOTO = "application/vnd.in-toto+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"
SCAN = "https://example.com/scan/v1"
MAIL, URI, DNS, IP, OTHER = 0x81, 0x86, 0x82, 0x87, 0xA0
DAY = 86400


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def compact(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def pem(label: str, der: bytes) -> str:
    text = b64(der)
    lines = "\n".join(text[i : i + 64] for i in range(0, len(text), 64))
    return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----\n"


# -- keys --------------------------------------------------------------------------------------------------------------


def _oid(text: str) -> bytes:
    first, second, *rest = (int(n) for n in text.split("."))
    out = b""
    for n in (first * 40 + second, *rest):
        part = bytes([n & 0x7F])
        while n := n >> 7:
            part = bytes([0x80 | (n & 0x7F)]) + part
        out += part
    return encode(0x06, out)


def _number(n: int) -> bytes:
    return encode(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big"))


class Key:
    """An ECDSA key on P-256 or P-384, derived from a text."""

    def __init__(self, seed: str, curve: sigcrypto.Curve = sigcrypto.P256) -> None:
        self.curve = curve
        self.d = int.from_bytes(hashlib.sha512(seed.encode()).digest(), "big") % (curve.n - 1) + 1
        x, y = self._times(self.d)
        name = "1.2.840.10045.3.1.7" if curve is sigcrypto.P256 else "1.3.132.0.34"
        point = b"\x00\x04" + x.to_bytes(curve.size, "big") + y.to_bytes(curve.size, "big")
        self.der = encode(0x30, encode(0x30, _oid("1.2.840.10045.2.1") + _oid(name)) + encode(0x03, point))
        self.pem = pem("PUBLIC KEY", self.der)

    def _times(self, k: int) -> tuple[int, int]:
        c = self.curve
        x, y, z = sigcrypto._two_scalars(c, k, (c.gx, c.gy, 1), 0, (1, 1, 0))
        inverse = pow(z, -1, c.p)
        return x * inverse * inverse % c.p, y * inverse**3 % c.p

    def sign(self, message: bytes, hash_name: str = "sha256", raw: bool = False) -> bytes:
        """A signature as DER, or with ``raw`` the two numbers one after the other. The nonce comes from the key
        and the message (not as RFC 6979 has it: this signs for tests)."""
        n = self.curve.n
        hashed = hashlib.new(hash_name, message).digest()
        e = int.from_bytes(hashed, "big") >> max(0, len(hashed) * 8 - n.bit_length())
        k = int.from_bytes(hashlib.sha512(self.d.to_bytes(66, "big") + hashed).digest(), "big") % (n - 1) + 1
        r = self._times(k)[0] % n
        s = pow(k, -1, n) * (e + r * self.d) % n
        if raw:
            return r.to_bytes(self.curve.size, "big") + s.to_bytes(self.curve.size, "big")
        return encode(0x30, _number(r) + _number(s))


# -- certificates ------------------------------------------------------------------------------------------------------


def _name(text: str) -> bytes:
    return encode(0x30, encode(0x31, encode(0x30, _oid("2.5.4.3") + encode(0x0C, text.encode()))) if text else b"")


def _moment(seconds: int) -> bytes:
    return encode(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime(seconds)).encode())


def extension(oid: str, value: bytes, critical: bool = False) -> bytes:
    return encode(0x30, _oid(oid) + (b"\x01\x01\xff" if critical else b"") + encode(0x04, value))


def other_name(text: str, oid: str = "1.3.6.1.4.1.57264.1.7") -> tuple[int, bytes]:
    return OTHER, _oid(oid) + encode(0xA0, encode(0x0C, text.encode()))


@dataclass
class Cert:
    der: bytes
    key: Key
    name: str

    @property
    def pem(self) -> str:
        return pem("CERTIFICATE", self.der)


def certificate(
    name: str,
    key: Key,
    issuer: Cert | None = None,
    start: int = 0,
    end: int = 0,
    names: Iterable[tuple[int, bytes]] = (),
    more: Iterable[bytes] = (),
    authority: bool = False,
    issuer_text: str = "https://issuer.example",
) -> Cert:
    """A certificate signed by its issuer, or by itself. One that is no authority is for code signing, and says who
    vouched for its identity as Fulcio's do (extension 1.3.6.1.4.1.57264.1.1)."""
    signer, signed_by = (issuer.key, issuer.name) if issuer else (key, name)
    algorithm = encode(0x30, _oid("1.2.840.10045.4.3.2"))
    listed = []
    if authority:
        listed += [extension("2.5.29.19", encode(0x30, b"\x01\x01\xff"), True)]
    else:
        listed += [
            extension("2.5.29.37", encode(0x30, _oid("1.3.6.1.5.5.7.3.3"))),
            extension("1.3.6.1.4.1.57264.1.1", issuer_text.encode()),
        ]
    if names := list(names):
        listed.append(extension("2.5.29.17", encode(0x30, b"".join(encode(t, v) for t, v in names))))
    serial = int.from_bytes(hashlib.sha256(name.encode() + key.der + bytes(str(start), "ascii")).digest()[:8], "big")
    now = int(time.time())
    tbs = encode(
        0x30,
        encode(0xA0, b"\x02\x01\x02")
        + _number(serial)
        + algorithm
        + _name(signed_by)
        + encode(0x30, _moment(start or now - 400 * DAY) + _moment(end or now + 400 * DAY))
        + _name(name)
        + key.der
        + encode(0xA3, encode(0x30, b"".join([*listed, *more]))),
    )
    der = encode(0x30, tbs + algorithm + encode(0x03, b"\x00" + signer.sign(tbs)))
    return Cert(der, key, name)


# -- what is signed ----------------------------------------------------------------------------------------------------


def payload(image: str, notes: dict[str, Any] | None = None) -> bytes:
    """The simple signing document cosign signs for an image."""
    critical = {
        "identity": {"docker-reference": ""},
        "image": {"docker-manifest-digest": image},
        "type": "cosign container image signature",
    }
    return json.dumps({"critical": critical, "optional": notes}, separators=(",", ":")).encode()


def statement(image: str, predicate: Any, kind: str = SCAN, **more: Any) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": kind,
        "subject": [{"name": "app", "digest": {"sha256": image[7:]}}],
        "predicate": predicate,
        **more,
    }


def pae(kind: str, body: bytes) -> bytes:
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind.encode(), len(body), body)


def envelope(key: Key, said: dict[str, Any] | bytes, key_id: str = "") -> bytes:
    """A DSSE envelope of a statement, signed."""
    body = said if isinstance(said, bytes) else json.dumps(said).encode()
    signature = {"keyid": key_id, "sig": b64(key.sign(pae(IN_TOTO, body)))}
    return json.dumps({"payloadType": IN_TOTO, "payload": b64(body), "signatures": [signature]}).encode()


Layer = tuple[bytes, dict[str, str]]


def signature(key: Key, image: str, notes: dict[str, Any] | None = None, **more: str) -> Layer:
    """One layer of a ``.sig`` manifest. ``more`` holds annotations by the last part of their names."""
    body = payload(image, notes)
    return body, {SIGNATURE: b64(key.sign(body)), **{f"dev.sigstore.cosign/{k}": v for k, v in more.items()}}


def attestation(key: Key, said: dict[str, Any]) -> Layer:
    """One layer of an ``.att`` manifest."""
    return envelope(key, said), {SIGNATURE: ""}


# -- the log -----------------------------------------------------------------------------------------------------------


def _stamped(log: Key, body: bytes, at: int, index: int) -> tuple[str, bytes]:
    log_id = hashlib.sha256(log.der).hexdigest()
    entry = {"body": b64(body), "integratedTime": at, "logID": log_id, "logIndex": index}
    return log_id, log.sign(compact(entry))


def log_entry(log: Key, signed: Layer, by: str, at: int, index: int = 7, **spec: Any) -> str:
    """What cosign keeps of the log beside a signature: a ``hashedrekord`` entry and the log's signature on it.
    ``by`` is the PEM of the key or the certificate that signed."""
    body, notes = signed
    entry = {
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": digest(body)[7:]}},
            "signature": {"content": notes[SIGNATURE], "publicKey": {"content": b64(by.encode())}},
            **spec,
        },
    }
    log_id, stamp = _stamped(log, compact(entry), at, index)
    kept = {"body": b64(compact(entry)), "integratedTime": at, "logID": log_id, "logIndex": index}
    return json.dumps({"SignedEntryTimestamp": b64(stamp), "Payload": kept})


def checkpoint(log: Key, size: int, root: bytes, origin: str = "rekor.example - 1", more: str = "") -> str:
    """A log's signed note on a tree."""
    body = f"{origin}\n{size}\n{b64(root)}\n"
    mark = hashlib.sha256(log.der).digest()[:4]
    return f"{body}\n\u2014 rekor.example {b64(mark + log.sign(body.encode()))}\n{more}"


def bundle(
    key: Key,
    said: dict[str, Any],
    log: Key,
    at: int,
    cert: Cert | None = None,
    key_id: str = "",
    origin: str = "rekor.example - 1",
    witness: str = "",
) -> dict[str, Any]:
    """A sigstore bundle of version 0.3 around an envelope, with a ``dsse`` entry of the log, the log's promise and
    a proof that the entry is in a tree of one."""
    env = json.loads(envelope(key, said, key_id))
    raw = base64.b64decode(env["payload"])
    by = cert.pem if cert else key.pem
    entry = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "envelopeHash": {"algorithm": "sha256", "value": digest(json.dumps(env).encode())[7:]},
            "payloadHash": {"algorithm": "sha256", "value": digest(raw)[7:]},
            "signatures": [{"signature": env["signatures"][0]["sig"], "verifier": b64(by.encode())}],
        },
    }
    body = compact(entry)
    log_id, stamp = _stamped(log, body, at, 0)
    leaf = hashlib.sha256(b"\x00" + body).digest()
    logged = {
        "logIndex": "0",
        "logId": {"keyId": b64(bytes.fromhex(log_id))},
        "kindVersion": {"kind": "dsse", "version": "0.0.1"},
        "integratedTime": str(at),
        "inclusionPromise": {"signedEntryTimestamp": b64(stamp)},
        "inclusionProof": {
            "logIndex": "0",
            "rootHash": b64(leaf),
            "treeSize": "1",
            "hashes": [],
            "checkpoint": {"envelope": checkpoint(log, 1, leaf, origin, witness)},
        },
        "canonicalizedBody": b64(body),
    }
    signer = {"certificate": {"rawBytes": b64(cert.der)}} if cert else {"publicKey": {"hint": "key"}}
    return {
        "mediaType": BUNDLE,
        "verificationMaterial": {**signer, "tlogEntries": [logged], "timestampVerificationData": {}},
        "dsseEnvelope": env,
    }


def trusted_root(log: Key, chains: list[list[Cert]], valid: dict[str, str] | None = None) -> dict[str, Any]:
    """A ``trusted_root.json`` with one log and an authority for each chain (the root last)."""
    held = {
        "rawBytes": b64(log.der),
        "keyDetails": "PKIX_ECDSA_P256_SHA_256",
        "validFor": {"start": "2020-01-01T00:00:00Z"} if valid is None else valid,
    }
    return {
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "tlogs": [
            {
                "baseUrl": "https://rekor.example",
                "hashAlgorithm": "SHA2_256",
                "publicKey": held,
                "logId": {"keyId": b64(hashlib.sha256(log.der).digest())},
            }
        ],
        "certificateAuthorities": [
            {
                "uri": "https://fulcio.example",
                "certChain": {"certificates": [{"rawBytes": b64(c.der)} for c in chain]},
                "validFor": {"start": "2020-01-01T00:00:00Z"},
            }
            for chain in chains
        ],
        "ctlogs": [],
    }


# -- the files ---------------------------------------------------------------------------------------------------------


@dataclass
class Saved:
    """A directory of evidence as `cosign save` leaves it, and the same bytes by the names a registry knows them by."""

    root: Path
    blobs: dict[str, bytes] = field(default_factory=dict)
    manifests: dict[tuple[str, str], bytes] = field(default_factory=dict)  #: by repository path, and tag or digest
    referrers: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    count: int = 0

    def _file(self, layout: Path, data: bytes) -> str:
        name = digest(data)
        path = layout / "blobs" / "sha256" / name[7:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.blobs[name] = data
        return name

    def image(
        self,
        repository: str,
        signatures: Any = None,
        attestations: Any = None,
        bundles: Any = None,
        tag: str = "v1",
        referrer: dict[str, Any] | None = None,
    ) -> str:
        """Save an image that did not exist before and what is signed about it; its digest. Each of the three is a
        function of the digest that answers the layers of a manifest, or the bundles attached to the image."""
        self.count += 1
        config = compact({"architecture": "amd64", "os": "linux", "config": {}, "comment": f"image {self.count}"})
        layout = self.root / repository / f"saved{self.count}"
        path = repository.partition("/")[2]

        def described(data: bytes, media: str, **more: Any) -> dict[str, Any]:
            return {"mediaType": media, "size": len(data), "digest": self._file(layout, data), **more}

        def manifest(layers: list[dict[str, Any]], **more: Any) -> bytes:
            about = described(config, "application/vnd.oci.image.config.v1+json")
            return compact(
                {"schemaVersion": 2, "mediaType": MANIFEST, "config": about, "layers": layers, **more}
            )  # fmt: skip

        raw = manifest([])
        image = self._file(layout, raw)
        self.manifests[path, tag] = self.manifests[path, image] = raw
        listed = [described(raw, MANIFEST, annotations={"kind": "dev.cosignproject.cosign/image"})]
        for what, kind, suffix in ((signatures, "sigs", "sig"), (attestations, "atts", "att")):
            if what is None:
                continue
            layers = [described(body, "application/octet-stream", annotations=notes) for body, notes in what(image)]
            made = manifest(layers)
            listed.append(described(made, MANIFEST, annotations={"kind": f"dev.cosignproject.cosign/{kind}"}))
            self.manifests[path, f"{image.replace(':', '-')}.{suffix}"] = made
            self.manifests[path, digest(made)] = made
        for one in bundles(image) if bundles else []:
            data = one if isinstance(one, bytes) else json.dumps(one).encode()
            subject = {"mediaType": MANIFEST, "size": len(raw), "digest": image}
            made = manifest([described(data, BUNDLE)], artifactType=BUNDLE, subject=subject, **(referrer or {}))
            self.referrers.setdefault((path, image), []).append(described(made, MANIFEST, artifactType=BUNDLE))
            self.manifests[path, digest(made)] = made
        (layout / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
        (layout / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": listed}))
        return image

    def clear(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)
