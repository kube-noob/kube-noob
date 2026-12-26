#!/usr/bin/env python3
"""Hold `kube_noob.cosign_verify` to cosign's own output and cosign's own verdicts (G663).

This starts a small OCI registry on 127.0.0.1, has real cosign binaries sign and attest tiny images in it and
``cosign save`` them, and then asks two parties about every saved layout, and about hundreds of damaged copies of
it: the same cosign binary with ``verify --local-image`` (which reads the same files and no network), and
kube-noob. It fails on a difference, when nothing was compared, and when fewer cases were decided than ``--min``.

The registry is this script's own child and is stopped by its process id. The keys are made here for the run;
with ``--record DIR`` the layouts, the public halves and each party's verdict are written out for the tests, and no
private key is.

    python scripts/verify_images_lab.py --cosign2 PATH --cosign3 PATH --work DIR [--record tests/data/cosign]

It needs the `cryptography` package (to make test certificates, keys and log entries; kube-noob itself verifies
without it) and the two binaries: cosign 2.x writes the ``.sig`` and ``.att`` manifests, cosign 3.x the bundles.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import random
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from kube_noob import cosign_verify as cv
from kube_noob import sigcrypto

HERE = Path(__file__).resolve()
ISSUER = "https://token.actions.githubusercontent.com"
SUBJECT = "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main"
MAIL = "builder@acme.example"
T0 = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=datetime.UTC)
NOW = int(datetime.datetime(2026, 12, 1, tzinfo=datetime.UTC).timestamp())


def run(argv: list[str], env: dict[str, str] | None = None, check: bool = False) -> subprocess.CompletedProcess[str]:
    full = {
        **os.environ,
        "COSIGN_PASSWORD": "",
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        **(env or {}),
    }
    done = subprocess.run(argv, env=full, capture_output=True, text=True, timeout=120, check=False)
    if check and done.returncode:
        raise SystemExit(f"FAILED: {' '.join(argv)}\n{done.stdout[-2000:]}\n{done.stderr[-2000:]}")
    return done


# -- the registry ------------------------------------------------------------------------------------------------------


def apart(path: str, word: str) -> tuple[str, str] | None:
    """The repository and what follows it, of an address ``/v2/REPOSITORY/WORD/REST``."""
    repository, found, rest = path.removeprefix("/v2/").rpartition(f"/{word}/")
    return (repository, rest) if path.startswith("/v2/") and found and repository else None


def serve(port: int) -> None:
    """A registry that keeps blobs and manifests in memory. Enough of the OCI distribution API for cosign."""
    import threading
    import uuid
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    blobs: dict[str, bytes] = {}
    manifests: dict[tuple[str, str], tuple[str, bytes]] = {}
    uploads: dict[str, bytearray] = {}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args: Any) -> None:
            pass

        def answer(
            self, code: int, body: bytes = b"", headers: dict[str, str] | None = None, head: bool = False
        ) -> None:
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v.replace("\r", "").replace("\n", ""))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def body(self) -> bytes:
            size = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(size) if size else b""

        def query(self) -> dict[str, str]:
            pairs = [x.split("=", 1) for x in self.path.partition("?")[2].split("&") if "=" in x]
            return {k: v.replace("%3A", ":") for k, v in pairs}

        def get(self, head: bool) -> None:
            path = self.path.split("?")[0]
            if path in ("/v2/", "/v2"):
                return self.answer(200, b"{}", head=head)
            found = apart(path, "blobs")
            if found and found[1].startswith("sha256:"):
                blob = blobs.get(found[1])
                if blob is None:
                    return self.answer(404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}', head=head)
                return self.answer(200, blob, {"Docker-Content-Digest": found[1]}, head)
            found = apart(path, "manifests")
            if found and found[1]:
                got = manifests.get((found[0], found[1]))
                if got is None:
                    missing = b'{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}'
                    return self.answer(404, missing, {"Content-Type": "application/json"}, head)
                digest = "sha256:" + hashlib.sha256(got[1]).hexdigest()
                return self.answer(200, got[1], {"Content-Type": got[0], "Docker-Content-Digest": digest}, head)
            found = apart(path, "referrers")
            if found and found[1].startswith("sha256:"):
                out = []
                for (repo, ref), (ctype, raw) in list(manifests.items()):
                    doc = json.loads(raw)
                    if (
                        repo == found[0]
                        and ref.startswith("sha256:")
                        and (doc.get("subject") or {}).get("digest") == found[1]
                    ):
                        kind = doc.get("artifactType") or (doc.get("config") or {}).get("mediaType")
                        out.append(
                            {
                                "mediaType": ctype,
                                "digest": ref,
                                "size": len(raw),
                                "artifactType": kind,
                                "annotations": doc.get("annotations") or {},
                            }
                        )
                index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": out}
                return self.answer(200, json.dumps(index).encode(), {"Content-Type": index["mediaType"]}, head)
            return self.answer(404, b"{}", head=head)

        def do_GET(self) -> None:
            self.get(False)

        def do_HEAD(self) -> None:
            self.get(True)

        def do_POST(self) -> None:
            found = apart(self.path.split("?")[0], "blobs/uploads")
            if not found or found[1]:
                return self.answer(404)
            data, q = self.body(), self.query()
            if "digest" in q:
                blobs[q["digest"]] = data
                return self.answer(201, headers={"Location": f"/v2/{found[0]}/blobs/{q['digest']}"})
            if q.get("mount") in blobs:
                return self.answer(201, headers={"Location": f"/v2/{found[0]}/blobs/{q['mount']}"})
            name = uuid.uuid4().hex
            uploads[name] = bytearray(data)
            return self.answer(202, headers={"Location": f"/v2/{found[0]}/blobs/uploads/{name}", "Range": "0-0"})

        def do_PATCH(self) -> None:
            found = apart(self.path.split("?")[0], "blobs/uploads")
            if not found or found[1] not in uploads:
                return self.answer(404)
            uploads[found[1]] += self.body()
            end = max(len(uploads[found[1]]) - 1, 0)
            where = f"/v2/{found[0]}/blobs/uploads/{found[1]}"
            return self.answer(202, headers={"Location": where, "Range": f"0-{end}"})

        def do_PUT(self) -> None:
            path = self.path.split("?")[0]
            found = apart(path, "blobs/uploads")
            if found and found[1]:
                data = bytes(uploads.pop(found[1], bytearray()) + self.body())
                digest = self.query().get("digest", "")
                if digest != "sha256:" + hashlib.sha256(data).hexdigest():
                    return self.answer(400, b'{"errors":[{"code":"DIGEST_INVALID"}]}')
                blobs[digest] = data
                return self.answer(201, headers={"Location": f"/v2/{found[0]}/blobs/{digest}"})
            found = apart(path, "manifests")
            if found and found[1]:
                raw = self.body()
                digest = "sha256:" + hashlib.sha256(raw).hexdigest()
                ctype = self.headers.get("Content-Type") or "application/vnd.oci.image.manifest.v1+json"
                with lock:
                    manifests[(found[0], digest)] = (ctype, raw)
                    if not found[1].startswith("sha256:"):
                        manifests[(found[0], found[1])] = (ctype, raw)
                headers = {"Location": f"/v2/{found[0]}/manifests/{digest}", "Docker-Content-Digest": digest}
                subject = json.loads(raw).get("subject")
                if subject:
                    headers["OCI-Subject"] = subject["digest"]
                return self.answer(201, headers=headers)
            return self.answer(404)

    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


class Registry:
    def __init__(self) -> None:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.host = f"127.0.0.1:{self.port}"
        self.process = subprocess.Popen([sys.executable, str(HERE), "--serve", str(self.port)])
        for _ in range(100):
            try:
                self.open("GET", "/v2/")
                return
            except OSError:
                time.sleep(0.05)
        raise SystemExit("the registry did not start")

    def open(self, method: str, path: str, data: bytes | None = None, ctype: str = "") -> bytes:
        request = urllib.request.Request(f"http://{self.host}{path}", data=data, method=method)
        if ctype:
            request.add_header("Content-Type", ctype)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(request, timeout=10) as response:
            return bytes(response.read())

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=10)

    def push(self, repo: str, tag: str, seed: str, arch: str = "amd64") -> str:
        config = json.dumps(
            {
                "architecture": arch,
                "os": "linux",
                "config": {},
                "seed": seed,
                "rootfs": {"type": "layers", "diff_ids": []},
            }
        ).encode()
        digest = "sha256:" + hashlib.sha256(config).hexdigest()
        self.open("POST", f"/v2/{repo}/blobs/uploads/?digest={digest}", config)
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "digest": digest,
                    "size": len(config),
                },
                "layers": [],
            }
        ).encode()
        self.open("PUT", f"/v2/{repo}/manifests/{tag}", manifest, "application/vnd.oci.image.manifest.v1+json")
        return "sha256:" + hashlib.sha256(manifest).hexdigest()

    def push_index(self, repo: str, tag: str, seed: str) -> tuple[str, str]:
        entries = []
        for arch in ("amd64", "arm64"):
            digest = self.push(repo, f"{tag}-{arch}", seed, arch)
            entries.append(
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": digest,
                    "size": 260,
                    "platform": {"architecture": arch, "os": "linux"},
                }
            )
        index = json.dumps(
            {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": entries}
        ).encode()
        self.open("PUT", f"/v2/{repo}/manifests/{tag}", index, "application/vnd.oci.image.index.v1+json")
        return "sha256:" + hashlib.sha256(index).hexdigest(), entries[0]["digest"]


# -- keys, certificates and log entries --------------------------------------------------------------------------------


def pem_private(key: Any) -> bytes:
    return bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def pem_public(key: Any) -> bytes:
    return bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def der_public(key: Any) -> bytes:
    return bytes(
        key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def sign(key: Any, message: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return bytes(key.sign(message, ec.ECDSA(hashes.SHA256())))
    if isinstance(key, rsa.RSAPrivateKey):
        from cryptography.hazmat.primitives.asymmetric import padding

        return bytes(key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
    return bytes(key.sign(message))


def name(cn: str) -> cx509.Name:
    return cx509.Name(
        [cx509.NameAttribute(NameOID.ORGANIZATION_NAME, "kube-noob test"), cx509.NameAttribute(NameOID.COMMON_NAME, cn)]
    )


def der_utf8(text: str) -> bytes:
    raw = text.encode()
    return bytes([0x0C, len(raw)]) + raw


def make_ca(cn: str, key: Any, issuer: tuple[Any, cx509.Certificate] | None, path_len: int | None) -> cx509.Certificate:
    builder = (
        cx509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(issuer[1].subject if issuer else name(cn))
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(T0 - datetime.timedelta(days=30))
        .not_valid_after(T0 + datetime.timedelta(days=3650))
        .add_extension(cx509.BasicConstraints(ca=True, path_length=path_len), critical=True)
        .add_extension(cx509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    )
    if issuer:
        builder = builder.add_extension(cx509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    return builder.sign(issuer[0] if issuer else key, hashes.SHA256())


def make_leaf(
    key: Any,
    issuer_key: Any,
    issuer: cx509.Certificate,
    san: cx509.GeneralName,
    oidc: str,
    before: datetime.datetime,
    minutes: int,
    ct_key: Any | None,
    eku: bool = True,
    both_issuers: bool = True,
) -> cx509.Certificate:
    """A certificate as Fulcio issues one: no subject, a critical SAN, the OIDC issuer in two extensions, and the
    timestamp of a CT log over the certificate as it was before the timestamp went in."""
    builder = (
        cx509.CertificateBuilder()
        .subject_name(cx509.Name([]))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(cx509.random_serial_number())
        .not_valid_before(before)
        .not_valid_after(before + datetime.timedelta(minutes=minutes))
        .add_extension(cx509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(cx509.SubjectAlternativeName([san]), critical=True)
        .add_extension(
            cx509.UnrecognizedExtension(cx509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1"), oidc.encode()), critical=False
        )
    )
    if both_issuers:
        builder = builder.add_extension(
            cx509.UnrecognizedExtension(cx509.ObjectIdentifier("1.3.6.1.4.1.57264.1.8"), der_utf8(oidc)),
            critical=False,
        )
    if eku:
        builder = builder.add_extension(cx509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    if ct_key is None:
        return builder.sign(issuer_key, hashes.SHA256())
    before_sct = builder.sign(issuer_key, hashes.SHA256()).tbs_certificate_bytes
    stamp = int(before.timestamp() * 1000).to_bytes(8, "big")
    key_hash = hashlib.sha256(
        issuer.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    ).digest()
    signed = (
        b"\x00\x00" + stamp + b"\x00\x01" + key_hash + len(before_sct).to_bytes(3, "big") + before_sct + b"\x00\x00"
    )
    signature = sign(ct_key, signed)
    sct = (
        b"\x00"
        + hashlib.sha256(der_public(ct_key)).digest()
        + stamp
        + b"\x00\x00"
        + b"\x04\x03"
        + len(signature).to_bytes(2, "big")
        + signature
    )
    listed = len(sct).to_bytes(2, "big") + sct
    listed = len(listed).to_bytes(2, "big") + listed
    octets = bytes([0x04, 0x81, len(listed)]) + listed if len(listed) > 127 else bytes([0x04, len(listed)]) + listed
    builder = builder.add_extension(
        cx509.UnrecognizedExtension(cx509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"), octets), critical=False
    )
    return builder.sign(issuer_key, hashes.SHA256())


def cert_pem(cert: cx509.Certificate) -> bytes:
    return bytes(cert.public_bytes(serialization.Encoding.PEM))


def log_entry(kind: str, payload: bytes, b64sig: str, signer_pem: bytes) -> bytes:
    """The body of a Rekor entry as Rekor's first version writes it for a signature or an attestation."""
    digest = {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()}
    key = base64.b64encode(signer_pem).decode()
    if kind == "hashedrekord":
        spec: dict[str, Any] = {
            "data": {"hash": digest},
            "signature": {"content": b64sig, "publicKey": {"content": key}},
        }
    elif kind == "intoto":
        spec = {"content": {"hash": digest}, "publicKey": key}
    else:
        env = json.loads(payload)
        inner = base64.b64decode(env["payload"])
        spec = {
            "envelopeHash": digest,
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(inner).hexdigest()},
            "signatures": [{"signature": env["signatures"][0]["sig"], "verifier": key}],
        }
    return cv.canonical_json({"apiVersion": "0.0.1", "kind": kind, "spec": spec})


def rekor_bundle(log_key: Any, body: bytes, when: int, index: int) -> str:
    """What cosign stores beside a signature: the entry, and the log's signed timestamp over it."""
    entry = {
        "body": base64.b64encode(body).decode(),
        "integratedTime": when,
        "logIndex": index,
        "logID": hashlib.sha256(der_public(log_key)).hexdigest(),
    }
    signed = sign(log_key, cv.canonical_json(entry))
    return json.dumps({"SignedEntryTimestamp": base64.b64encode(signed).decode(), "Payload": entry})


# -- layouts -----------------------------------------------------------------------------------------------------------

Layer = dict[str, Any]  #: ``payload`` (bytes), ``annotations`` (dict), ``mediaType``


def put_blob(layout: Path, data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    (layout / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (layout / "blobs" / "sha256" / digest).write_bytes(data)
    return f"sha256:{digest}"


def layers_of(layout: Path, kind: str) -> list[Layer]:
    index = json.loads((layout / "index.json").read_text())
    for entry in index["manifests"]:
        if (entry.get("annotations") or {}).get("kind", "").endswith("/" + kind):
            manifest = json.loads((layout / "blobs" / "sha256" / entry["digest"][7:]).read_bytes())
            return [
                {
                    "payload": (layout / "blobs" / "sha256" / layer["digest"][7:]).read_bytes(),
                    "annotations": dict(layer.get("annotations") or {}),
                    "mediaType": layer["mediaType"],
                }
                for layer in manifest["layers"]
            ]
    return []


def write_layers(layout: Path, kind: str, layers: list[Layer] | None) -> None:
    """Replace the ``sigs`` or ``atts`` manifest of a saved layout, as cosign would have written these layers."""
    index = json.loads((layout / "index.json").read_text())
    index["manifests"] = [
        m for m in index["manifests"] if not (m.get("annotations") or {}).get("kind", "").endswith("/" + kind)
    ]
    if layers is not None:
        described = []
        for layer in layers:
            digest = put_blob(layout, layer["payload"])
            described.append(
                {
                    "mediaType": layer["mediaType"],
                    "size": len(layer["payload"]),
                    "digest": digest,
                    "annotations": layer["annotations"],
                }
            )
        config = json.dumps(
            {
                "architecture": "",
                "created": "0001-01-01T00:00:00Z",
                "history": [{}] * len(described),
                "os": "",
                "rootfs": {"type": "layers", "diff_ids": [d["digest"] for d in described]},
                "config": {},
            }
        ).encode()
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {
                    "mediaType": "application/vnd.oci.image.config.v1+json",
                    "size": len(config),
                    "digest": put_blob(layout, config),
                },
                "layers": described,
            }
        ).encode()
        index["manifests"].append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": len(manifest),
                "digest": put_blob(layout, manifest),
                "annotations": {"kind": f"dev.cosignproject.cosign/{kind}"},
            }
        )
    (layout / "index.json").write_text(json.dumps(index))


def image_digest(layout: Path) -> str:
    index = json.loads((layout / "index.json").read_text())
    return next(
        str(m["digest"])
        for m in index["manifests"]
        if (m.get("annotations") or {}).get("kind", "").rpartition("/")[2] in {"image", "imageIndex"}
    )


# -- the comparison ----------------------------------------------------------------------------------------------------


class Lab:
    def __init__(self, args: argparse.Namespace) -> None:
        self.c2, self.c3, self.work = args.cosign2, args.cosign3, Path(args.work).resolve()
        if self.work.exists():
            shutil.rmtree(self.work)
        (self.work / "keys").mkdir(parents=True)
        self.layouts = self.work / "layouts"
        self.layouts.mkdir()
        self.record = Path(args.record).resolve() if args.record else None
        self.cases: list[dict[str, Any]] = []
        self.differences: list[str] = []
        self.designed = 0
        self.random = random.Random(663)  # noqa: S311
        self.keys: dict[str, Any] = {}
        self.files: dict[str, Path] = {}
        self.recorded_options: dict[str, tuple[cv.Options, str | None]] = {}
        self.fuzz = args.fuzz

    def file(self, name: str, data: bytes) -> Path:
        path = self.work / "keys" / name
        path.write_bytes(data)
        self.files[name] = path
        return path

    def make_keys(self) -> None:
        made: dict[str, Any] = {
            "a": ec.generate_private_key(ec.SECP256R1()),
            "b": ec.generate_private_key(ec.SECP256R1()),
            "p384": ec.generate_private_key(ec.SECP384R1()),
            "ed": ed25519.Ed25519PrivateKey.generate(),
            "rsa": rsa.generate_private_key(65537, 2048),
            "rekor": ec.generate_private_key(ec.SECP256R1()),
            "rekor2": ec.generate_private_key(ec.SECP256R1()),
            "ct": ec.generate_private_key(ec.SECP256R1()),
            "root": ec.generate_private_key(ec.SECP384R1()),
            "mid": ec.generate_private_key(ec.SECP384R1()),
            "rogue": ec.generate_private_key(ec.SECP384R1()),
            **{f"leaf{i}": ec.generate_private_key(ec.SECP256R1()) for i in range(8)},
        }
        self.keys = made
        for label, key in made.items():
            self.file(f"{label}.pub", pem_public(key))
            if label in {"a", "b", "p384", "ed", "rsa"} or label.startswith("leaf"):
                private = self.work / "keys" / f"{label}.pem"
                private.write_bytes(pem_private(key))
                run(
                    [
                        self.c2,
                        "import-key-pair",
                        "--key",
                        str(private),
                        "--output-key-prefix",
                        str(self.work / "keys" / f"cosign-{label}"),
                    ],
                    check=True,
                )
        root = make_ca("test root", made["root"], None, None)
        mid = make_ca("test intermediate", made["mid"], (made["root"], root), 0)
        rogue = make_ca("rogue root", made["rogue"], None, None)
        self.certs = {"root": root, "mid": mid, "rogue": rogue}
        uri = cx509.UniformResourceIdentifier(SUBJECT)
        leaves = {
            "leaf0": make_leaf(made["leaf0"], made["mid"], mid, uri, ISSUER, T0, 10, made["ct"]),
            "leaf1": make_leaf(
                made["leaf1"], made["mid"], mid, cx509.RFC822Name(MAIL), "https://accounts.example", T0, 10, made["ct"]
            ),
            "leaf2": make_leaf(made["leaf2"], made["mid"], mid, uri, ISSUER, T0, 10, None),
            "leaf3": make_leaf(made["leaf3"], made["rogue"], rogue, uri, ISSUER, T0, 10, made["ct"]),
            "leaf4": make_leaf(made["leaf4"], made["mid"], mid, uri, ISSUER, T0, 60 * 24 * 365 * 5, made["ct"]),
            "leaf5": make_leaf(made["leaf5"], made["mid"], mid, uri, ISSUER, T0, 10, made["ct"], eku=False),
            "leaf6": make_leaf(made["leaf6"], made["root"], root, uri, ISSUER, T0, 10, made["ct"]),
            "leaf7": make_leaf(made["leaf7"], made["mid"], mid, uri, ISSUER, T0, 10, made["rekor"]),
        }
        self.certs.update(leaves)
        for label, cert in self.certs.items():
            self.file(f"{label}.crt", cert_pem(cert))
        self.file("chain.crt", cert_pem(mid) + cert_pem(root))
        self.file("roots-and-mid.crt", cert_pem(root) + cert_pem(mid))
        out = self.work / "keys" / "trusted_root.json"
        run(
            [
                self.c3,
                "trusted-root",
                "create",
                "--no-default-fulcio",
                "--no-default-rekor",
                "--no-default-ctfe",
                "--no-default-tsa",
                "--fulcio",
                f"url=https://fulcio.test,certificate-chain={self.files['chain.crt']}",
                "--rekor",
                f"url=https://rekor.test,public-key={self.files['rekor.pub']},start-time=2026-01-01T00:00:00Z",
                "--ctfe",
                f"url=https://ctfe.test,public-key={self.files['ct.pub']},start-time=2026-01-01T00:00:00Z",
                "--out",
                str(out),
            ],
            check=True,
        )
        self.files["trusted_root.json"] = out

    # -- making evidence with cosign -----------------------------------------------------------------------------

    def save(self, cosign: str, image: str, label: str) -> Path:
        out = self.layouts / label
        run([cosign, "save", "--dir", str(out), image], check=True)
        return out

    def copy(self, source: Path, label: str) -> Path:
        out = self.layouts / label
        shutil.copytree(source, out)
        return out

    def with_layers(
        self, source: Path, label: str, kind: str, change: Callable[[list[Layer]], list[Layer] | None]
    ) -> Path:
        out = self.copy(source, label)
        write_layers(out, kind, change([dict(layer) for layer in layers_of(out, kind)]))
        return out

    # -- asking both parties -------------------------------------------------------------------------------------

    def cosign_says(self, layout: Path, flags: list[str], env: dict[str, str], attestation: bool, cosign: str) -> bool:
        command = "verify-attestation" if attestation else "verify"
        # With one of these set, cosign 2 reads its trust from the files named and does not ask the TUF mirror.
        env = {"SIGSTORE_REKOR_PUBLIC_KEY": str(self.files["rekor.pub"]), **env}
        done = run([cosign, command, "--local-image", *flags, str(layout)], env)
        if "tuf" in done.stderr.lower() and "forbidden" in done.stderr.lower():
            raise SystemExit(f"cosign went to the network, so its answer is not about the files: {done.stderr[-600:]}")
        return done.returncode == 0

    def kube_noob_says(self, layout: Path, options: cv.Options, attestation: str | None) -> cv.Outcome:
        root = self.work / "one" / "registry.test" / "repo"
        if root.parent.parent.exists():
            shutil.rmtree(root.parent.parent)
        root.mkdir(parents=True)
        shutil.copytree(layout, root / "x")
        evidence = cv.Evidence(self.work / "one")
        digest = image_digest(layout)
        found = evidence.get("registry.test/repo", digest)
        if evidence.problems:
            return cv.Outcome(cv.UNDETERMINED, cv.EVIDENCE, evidence.problems[0])
        if attestation is not None:
            return cv.verify_attestations(found, digest, options, attestation)
        return cv.verify_signatures(found, digest, options)

    def case(
        self,
        label: str,
        layout: Path,
        options: cv.Options,
        flags: list[str],
        env: dict[str, str] | None = None,
        attestation: str | None = None,
        designed: str = "",
        cosign: str = "",
        kyverno: str = "",
    ) -> None:
        """One question to both. ``designed`` names a payload two JSON readers read two ways: whatever this build
        of cosign says of it, kube-noob must answer "not determined". ``kyverno`` names a case where Kyverno does not
        do what the cosign command does, and kube-noob follows Kyverno: it must not verify."""
        options.now = options.now or NOW
        theirs = self.cosign_says(layout, flags, env or {}, attestation is not None, cosign or self.c2)
        mine = self.kube_noob_says(layout, options, attestation)
        row = {
            "case": label,
            "layout": layout.name,
            "cosign": "verified" if theirs else "not verified",
            "kubeNoob": mine.status,
            "reason": mine.reason,
            "designed": designed or kyverno,
        }
        self.cases.append(row)
        self.recorded_options[label] = (options, attestation)
        if designed or kyverno:
            self.designed += 1
            wanted = cv.UNDETERMINED if designed else cv.FAILED
            if mine.status != wanted or (kyverno and not theirs):
                self.differences.append(
                    f"{label}: a designed difference that is not one: cosign {row['cosign']}, "
                    f"kube-noob {mine.status} ({mine.detail})"
                )
        elif theirs != mine.verified:
            self.differences.append(
                f"{label}: cosign {row['cosign']}, kube-noob {mine.status} ({mine.reason}: {mine.detail})"
            )


def key_flags(lab: Lab, label: str, tlog: bool = False) -> tuple[list[str], dict[str, str]]:
    flags = ["--key", str(lab.files[f"{label}.pub"])]
    if tlog:
        return [*flags, "--offline=true"], {"SIGSTORE_REKOR_PUBLIC_KEY": str(lab.files["rekor.pub"])}
    return [*flags, "--insecure-ignore-tlog=true"], {}


def key_options(lab: Lab, label: str, tlog: bool = False, **more: Any) -> cv.Options:
    options = cv.Options(key=lab.files[f"{label}.pub"].read_text(), ignore_tlog=not tlog, **more)
    if tlog:
        options.rekor_pubkey = lab.files["rekor.pub"].read_text()
    return options


def flip(data: bytes, at: int, bit: int = 0) -> bytes:
    at %= len(data)
    return data[:at] + bytes([data[at] ^ (1 << bit)]) + data[at + 1 :]


def high_s(signature: bytes) -> bytes:
    """The other signature every ECDSA signature has: ``n - s``. Go's verifier takes both, and so does cosign."""
    r, s = utils.decode_dss_signature(signature)
    return bytes(utils.encode_dss_signature(r, sigcrypto.P256.n - s))


def keyed_cases(lab: Lab, reg: Registry) -> None:
    """Signatures and attestations by a key in the policy."""
    images = {
        label: f"{reg.host}/lab/{label}@{reg.push(f'lab/{label}', 'v1', label)}"
        for label in ("a", "b", "ab", "p384", "ed", "rsa", "none", "att", "other")
    }
    for label in ("a", "b", "p384", "ed", "rsa"):
        run(
            [
                lab.c2,
                "sign",
                "--key",
                f"{lab.work}/keys/cosign-{label}.key",
                "--tlog-upload=false",
                "--yes",
                images[label],
            ],
            check=True,
        )
    for label in ("a", "b"):
        run(
            [
                lab.c2,
                "sign",
                "--key",
                f"{lab.work}/keys/cosign-{label}.key",
                "--tlog-upload=false",
                "--yes",
                "-a",
                f"signer={label}",
                images["ab"],
            ],
            check=True,
        )
    run(
        [lab.c2, "sign", "--key", f"{lab.work}/keys/cosign-a.key", "--tlog-upload=false", "--yes", images["other"]],
        check=True,
    )
    saved = {label: lab.save(lab.c2, image, f"key-{label}") for label, image in images.items() if label != "att"}
    for label in ("a", "p384", "ed", "rsa"):
        flags, env = key_flags(lab, label)
        lab.case(f"{label}: its own key", saved[label], key_options(lab, label), flags, env)
        other = "b" if label == "a" else "a"
        flags, env = key_flags(lab, other)
        lab.case(f"{label}: a key that did not sign", saved[label], key_options(lab, other), flags, env)
    flags, env = key_flags(lab, "a")
    lab.case("two signatures, one by the key", saved["ab"], key_options(lab, "a"), flags, env)
    lab.case("no signature at all", saved["none"], key_options(lab, "a"), flags, env)
    lab.case(
        "annotation asked and carried",
        saved["ab"],
        key_options(lab, "a", annotations={"signer": "a"}),
        [*flags, "-a", "signer=a"],
        env,
    )
    lab.case(
        "annotation asked and not carried",
        saved["a"],
        key_options(lab, "a", annotations={"signer": "a"}),
        [*flags, "-a", "signer=a"],
        env,
    )
    lab.case(
        "a key with a log entry asked for and none stored",
        saved["a"],
        key_options(lab, "a", tlog=True),
        *key_flags(lab, "a", tlog=True),
    )

    good = layers_of(saved["a"], "sigs")[0]
    foreign = layers_of(saved["other"], "sigs")[0]
    raw = base64.b64decode(good["annotations"]["dev.cosignproject.cosign/signature"])

    def with_signature(layer: Layer, signature: bytes) -> Layer:
        return {
            **layer,
            "annotations": {
                **layer["annotations"],
                "dev.cosignproject.cosign/signature": base64.b64encode(signature).decode(),
            },
        }

    def signed(payload: bytes) -> Layer:
        return with_signature({**good, "payload": payload}, sign(lab.keys["a"], payload))

    digest = image_digest(saved["a"])
    simple = json.loads(good["payload"])
    twice = (
        good["payload"].decode().replace('"image":{', '"image":{"docker-manifest-digest":"sha256:' + "0" * 64 + '",')
    )
    twice_top = (
        '{"critical":{"image":{"docker-manifest-digest":"sha256:' + "0" * 64 + '"}},' + good["payload"].decode()[1:]
    )
    extra = json.dumps({**simple, "critical": {**simple["critical"], "unknown": "x"}}).encode()
    upper = good["payload"].decode().replace('"critical"', '"Critical"').encode()
    changes: dict[str, tuple[Callable[[list[Layer]], list[Layer] | None], str]] = {
        "a signature for another digest": (lambda _: [foreign], ""),
        "the payload of another image under this signature": (lambda _: [{**good, "payload": foreign["payload"]}], ""),
        "a signature cut short": (lambda _: [with_signature(good, raw[:-1])], ""),
        "a signature with a byte after it": (lambda _: [with_signature(good, raw + b"\x00")], ""),
        "the other s of the same signature": (lambda _: [with_signature(good, high_s(raw))], ""),
        "a signature that is not base64": (
            lambda _: [{**good, "annotations": {"dev.cosignproject.cosign/signature": "!!!"}}],
            "",
        ),
        "an empty signature": (lambda _: [with_signature(good, b"")], ""),
        "a bad signature before a good one": (lambda _: [with_signature(good, flip(raw, 9)), good], ""),
        "a payload with an annotation nobody asked for": (
            lambda _: [signed(json.dumps({**simple, "optional": {"x": "y"}}).encode())],
            "",
        ),
        "a payload that is not JSON": (lambda _: [signed(b"not json")], ""),
        "a payload without a digest": (lambda _: [signed(b'{"critical":{"image":{}}}')], ""),
        "a payload whose digest is a number": (
            lambda _: [signed(b'{"critical":{"image":{"docker-manifest-digest":7}}}')],
            "",
        ),
        "a payload with the digest twice, the right one last": (
            lambda _: [signed(twice.encode())],
            "the payload gives a key twice",
        ),
        "a payload with critical twice, the right one last": (
            lambda _: [signed(twice_top.encode())],
            "the payload gives a key twice",
        ),
        "a payload with an extra critical field": (lambda _: [signed(extra)], "a critical field that is not known"),
        "a payload whose keys differ in case": (lambda _: [signed(upper)], "a key that differs only in case"),
        "no layer in the signature manifest": (lambda _: [], ""),
        "no signature manifest": (lambda _: None, ""),
    }
    for label, (change, designed) in changes.items():
        made = lab.with_layers(saved["a"], "m-" + label.replace(" ", "-")[:40], "sigs", change)
        lab.case(label, made, key_options(lab, "a"), flags, env, designed=designed)
    del digest

    # A stored log entry, made as Rekor makes one and signed by a log key of the lab's own.
    pub = lab.files["a.pub"].read_bytes()
    b64sig = good["annotations"]["dev.cosignproject.cosign/signature"]
    body = log_entry("hashedrekord", good["payload"], b64sig, pub)
    when = int(T0.timestamp())

    def logged(bundle: str, layer: Layer = good) -> Callable[[list[Layer]], list[Layer]]:
        return lambda _: [{**layer, "annotations": {**layer["annotations"], "dev.sigstore.cosign/bundle": bundle}}]

    entries = {
        "a log entry that is the log's own": rekor_bundle(lab.keys["rekor"], body, when, 5),
        "a log entry signed by another log": rekor_bundle(lab.keys["rekor2"], body, when, 5),
        "a log entry about another signature": rekor_bundle(
            lab.keys["rekor"],
            log_entry(
                "hashedrekord", good["payload"], base64.b64encode(sign(lab.keys["a"], good["payload"])).decode(), pub
            ),
            when,
            5,
        ),
        "a log entry about another payload": rekor_bundle(
            lab.keys["rekor"], log_entry("hashedrekord", foreign["payload"], b64sig, pub), when, 5
        ),
        "a log entry about another key": rekor_bundle(
            lab.keys["rekor"],
            log_entry("hashedrekord", good["payload"], b64sig, lab.files["b.pub"].read_bytes()),
            when,
            5,
        ),
        "a log entry that is not JSON": "{",
    }
    own = json.loads(entries["a log entry that is the log's own"])
    entries["a log entry whose time was changed"] = json.dumps(
        {**own, "Payload": {**own["Payload"], "integratedTime": when + 1}}
    )
    entries["a log entry whose index was changed"] = json.dumps({**own, "Payload": {**own["Payload"], "logIndex": 6}})
    entries["a log entry with its timestamp cut short"] = json.dumps(
        {**own, "SignedEntryTimestamp": own["SignedEntryTimestamp"][:-8]}
    )
    flags, env = key_flags(lab, "a", tlog=True)
    for label, bundle in entries.items():
        made = lab.with_layers(saved["a"], "log-" + label.replace(" ", "-")[:40], "sigs", logged(bundle))
        lab.case(label, made, key_options(lab, "a", tlog=True), flags, env)
    made = lab.with_layers(
        saved["a"],
        "log-wrong-signature",
        "sigs",
        logged(entries["a log entry that is the log's own"], with_signature(good, flip(raw, 12))),
    )
    lab.case(
        "a good log entry beside a signature that is not the key's", made, key_options(lab, "a", tlog=True), flags, env
    )
    lab.logged = lab.layouts / ("log-" + "a log entry that is the log's own".replace(" ", "-")[:40])

    # Random damage: one bit of the signature, of the payload or of the log entry, a few hundred times.
    for i in range(lab.fuzz):
        what = lab.random.choice(["signature", "payload", "body", "set"])
        at, bit = lab.random.randrange(4096), lab.random.randrange(8)
        bundle = json.loads(entries["a log entry that is the log's own"])
        layer = dict(good)
        if what == "signature":
            layer = with_signature(good, flip(raw, at, bit))
        elif what == "payload":
            layer["payload"] = flip(good["payload"], at, bit)
        elif what == "body":
            bundle["Payload"]["body"] = base64.b64encode(flip(body, at, bit)).decode()
        else:
            stamp = base64.b64decode(bundle["SignedEntryTimestamp"])
            bundle["SignedEntryTimestamp"] = base64.b64encode(flip(stamp, at, bit)).decode()
        made = lab.with_layers(saved["a"], f"fuzz-{i}", "sigs", logged(json.dumps(bundle), layer))
        lab.case(f"one bit of the {what} changed ({i})", made, key_options(lab, "a", tlog=True), flags, env)
        shutil.rmtree(made)

    # Attestations.
    predicate = lab.work / "predicate.json"
    predicate.write_text(
        json.dumps(
            {
                "builder": {"id": "https://builder.example/v1"},
                "buildType": "test",
                "metadata": {"scanFinishedOn": "2026-11-30T00:00:00Z"},
            }
        )
    )
    for image in (images["att"], images["other"]):
        run(
            [
                lab.c2,
                "attest",
                "--key",
                f"{lab.work}/keys/cosign-a.key",
                "--tlog-upload=false",
                "--yes",
                "--type",
                "slsaprovenance02",
                "--predicate",
                str(predicate),
                image,
            ],
            check=True,
        )
    run(
        [
            lab.c2,
            "attest",
            "--key",
            f"{lab.work}/keys/cosign-a.key",
            "--tlog-upload=false",
            "--yes",
            "--type",
            "https://example.test/custom",
            "--predicate",
            str(predicate),
            images["att"],
        ],
        check=True,
    )
    att = lab.save(lab.c2, images["att"], "att")
    att_other = lab.save(lab.c2, images["other"], "att-other")
    slsa = "https://slsa.dev/provenance/v0.2"
    flags, env = key_flags(lab, "a")
    wrong, wrong_env = key_flags(lab, "b")
    kinds = ["--type", "slsaprovenance02"]
    lab.case("an attestation by the key", att, key_options(lab, "a"), [*flags, *kinds], env, attestation=slsa)
    lab.case("an attestation by another key", att, key_options(lab, "b"), [*wrong, *kinds], wrong_env, attestation=slsa)
    lab.case("no attestation at all", saved["a"], key_options(lab, "a"), [*flags, *kinds], env, attestation=slsa)
    there = layers_of(att, "atts")
    elsewhere = layers_of(att_other, "atts")
    envelope = json.loads(there[0]["payload"])
    inner = base64.b64decode(envelope["payload"])

    def enveloped(statement: bytes, kind: str = "application/vnd.in-toto+json") -> Layer:
        signature = sign(lab.keys["a"], cv.pae(kind, statement))
        doc = {
            "payloadType": kind,
            "payload": base64.b64encode(statement).decode(),
            "signatures": [{"keyid": "", "sig": base64.b64encode(signature).decode()}],
        }
        return {**there[0], "payload": json.dumps(doc).encode()}

    again = inner.decode().replace('"subject":[', '"subject":[],"subject":[', 1).encode()
    att_changes: dict[str, Callable[[list[Layer]], list[Layer] | None]] = {
        "an attestation about another image": lambda _: elsewhere,
        "an attestation whose statement was changed": lambda _: [
            {
                **there[0],
                "payload": json.dumps(
                    {
                        **envelope,
                        "payload": base64.b64encode(inner.replace(b"builder.example", b"attacker.example")).decode(),
                    }
                ).encode(),
            }
        ],
        "an attestation whose payload type was changed": lambda _: [
            {**there[0], "payload": json.dumps({**envelope, "payloadType": "text/plain"}).encode()}
        ],
        "an attestation signed for another payload type": lambda _: [enveloped(inner, "text/plain")],
        "an attestation that is not an envelope": lambda _: [{**there[0], "payload": b"[]"}],
        "an attestation with no signature in it": lambda _: [
            {**there[0], "payload": json.dumps({**envelope, "signatures": []}).encode()}
        ],
        "an attestation with its subject twice": lambda _: [enveloped(again)],
        "an attestation whose statement is not JSON": lambda _: [enveloped(b"{")],
        "no attestation manifest": lambda _: None,
    }
    for label, change in att_changes.items():
        made = lab.with_layers(att, "a-" + label.replace(" ", "-")[:40], "atts", change)
        lab.case(label, made, key_options(lab, "a"), [*flags, *kinds], env, attestation=slsa)
    lab.saved = {**saved, "att": att}


def certificate_cases(lab: Lab, reg: Registry) -> None:
    """Signatures by a certificate: the chain, the identity, the issuer, the SCT, the log entry and the time."""
    root_env = {
        "SIGSTORE_ROOT_FILE": str(lab.files["roots-and-mid.crt"]),
        "SIGSTORE_REKOR_PUBLIC_KEY": str(lab.files["rekor.pub"]),
        "SIGSTORE_CT_LOG_PUBLIC_KEY_FILE": str(lab.files["ct.pub"]),
    }
    roots = lab.files["root.crt"].read_text()
    rekor, ct = lab.files["rekor.pub"].read_text(), lab.files["ct.pub"].read_text()
    layouts: dict[str, Path] = {}
    when = int(T0.timestamp()) + 60
    for label in ("leaf0", "leaf1", "leaf2", "leaf3", "leaf4", "leaf5", "leaf6", "leaf7"):
        image = f"{reg.host}/lab/{label}@{reg.push(f'lab/{label}', 'v1', label)}"
        chain = "root.crt" if label in {"leaf3", "leaf6"} else "chain.crt"
        if label == "leaf3":
            chain = "rogue.crt"
        run(
            [
                lab.c2,
                "sign",
                "--key",
                f"{lab.work}/keys/cosign-{label}.key",
                "--certificate",
                str(lab.files[f"{label}.crt"]),
                "--certificate-chain",
                str(lab.files[chain]),
                "--tlog-upload=false",
                "--yes",
                image,
            ],
            env=root_env,
            check=True,
        )
        saved = lab.save(lab.c2, image, f"cert-{label}")
        layer = layers_of(saved, "sigs")[0]
        body = log_entry(
            "hashedrekord",
            layer["payload"],
            layer["annotations"]["dev.cosignproject.cosign/signature"],
            lab.files[f"{label}.crt"].read_bytes(),
        )
        for name_, stamp in (("", when), ("-late", when + 3600), ("-early", when - 3600)):
            bundle = rekor_bundle(lab.keys["rekor"], body, stamp, 9)
            layouts[label + name_] = lab.with_layers(
                saved,
                f"cert-{label}-logged{name_}",
                "sigs",
                lambda found, b=bundle: [
                    {**found[0], "annotations": {**found[0]["annotations"], "dev.sigstore.cosign/bundle": b}}
                ],
            )
        layouts[label + "-bare"] = saved

    def ask(
        label: str,
        layout: str,
        subject: str = SUBJECT,
        issuer: str = ISSUER,
        sct: bool = True,
        tlog: bool = True,
        now: int = NOW,
        env: dict[str, str] | None = None,
        roots_pem: str = roots,
        kyverno: str = "",
    ) -> None:
        flags = ["--certificate-identity", subject, "--certificate-oidc-issuer", issuer]
        flags += [] if sct else ["--insecure-ignore-sct=true"]
        flags += ["--offline=true"] if tlog else ["--insecure-ignore-tlog=true"]
        options = cv.Options(
            roots=roots_pem,
            subject=subject,
            issuer=issuer,
            ignore_sct=not sct,
            ignore_tlog=not tlog,
            rekor_pubkey=rekor if tlog else "",
            ctlog_pubkey=ct if sct else "",
            now=now,
        )
        lab.case(label, layouts[layout], options, flags, env or root_env, kyverno=kyverno)

    ask("a certificate with the identity, the issuer, an SCT and a log entry", "leaf0")
    ask("the same without the SCT checked", "leaf0", sct=False)
    ask("a certificate for another identity", "leaf0", subject="https://github.com/acme/other")
    ask("a certificate of another issuer", "leaf0", issuer="https://accounts.example")
    ask("an e-mail identity and its issuer", "leaf1", subject=MAIL, issuer="https://accounts.example")
    ask("an e-mail identity asked of a certificate with a URI", "leaf0", subject=MAIL)
    ask("a certificate without an SCT", "leaf2")
    ask("a certificate without an SCT, where none is asked for", "leaf2", sct=False)
    ask("a certificate of a root that is not trusted", "leaf3")
    ask("a certificate without the code signing usage", "leaf5", sct=False)
    ask("a certificate issued by the root itself", "leaf6")
    ask("an SCT signed by a key that is not the CT log's", "leaf7")
    ask("a log entry an hour after the certificate expired", "leaf0-late")
    ask("a log entry an hour before the certificate began", "leaf0-early")
    ask("an expired certificate and no log entry asked for", "leaf0", tlog=False)
    ask("an expired certificate, no log entry stored, one asked for", "leaf0-bare")
    ask("a certificate that is still valid and no log entry asked for", "leaf4-bare", tlog=False)
    # What the trusted root file says, read by kube-noob, against the same keys given to cosign one by one.
    trust = cv.load_trusted_root(lab.files["trusted_root.json"].read_bytes())
    for label, layout in (
        ("the trusted root file: a good certificate", "leaf0"),
        ("the trusted root file: an untrusted root", "leaf3"),
        ("the trusted root file: a late log entry", "leaf0-late"),
    ):
        options = cv.Options(subject=SUBJECT, issuer=ISSUER, trust=trust)
        lab.case(
            label,
            layouts[layout],
            options,
            ["--certificate-identity", SUBJECT, "--certificate-oidc-issuer", ISSUER, "--offline=true"],
            root_env,
        )

    good = layers_of(layouts["leaf0"], "sigs")[0]
    other = layers_of(layouts["leaf1"], "sigs")[0]
    notes = good["annotations"]
    swaps: dict[str, dict[str, str]] = {
        "the certificate of another signer beside the signature": {
            "dev.sigstore.cosign/certificate": other["annotations"]["dev.sigstore.cosign/certificate"]
        },
        "the log entry of another signature beside the signature": {
            "dev.sigstore.cosign/bundle": other["annotations"]["dev.sigstore.cosign/bundle"]
        },
        "no certificate beside the signature": {"dev.sigstore.cosign/certificate": ""},
        "no chain beside the signature": {"dev.sigstore.cosign/chain": ""},
        "a certificate that is not one": {
            "dev.sigstore.cosign/certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        },
    }
    for label, swap in swaps.items():
        merged = {k: v for k, v in {**notes, **swap}.items() if v}
        layouts[label] = lab.with_layers(
            layouts["leaf0"],
            "c-" + label.replace(" ", "-")[:40],
            "sigs",
            lambda _, m=merged: [{**good, "annotations": m}],
        )
        # The cosign command reads intermediate certificates from its root file. Kyverno gives cosign roots alone
        # (pkg/image/verifiers/cpol/cosign/cosign.go), so there the chain stored with the signature is the only
        # source of them, and without it the certificate reaches no root.
        ask(label, label, kyverno="Kyverno has no intermediates of its own" if label.startswith("no chain") else "")
    cert_der = lab.certs["leaf0"].public_bytes(serialization.Encoding.DER)
    for i in range(lab.fuzz // 4):
        damaged = flip(cert_der, lab.random.randrange(len(cert_der)), lab.random.randrange(8))
        pem = (b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(damaged) + b"-----END CERTIFICATE-----\n").decode()
        merged = {**notes, "dev.sigstore.cosign/certificate": pem}
        layouts["fuzz"] = lab.with_layers(
            layouts["leaf0"], f"cfuzz-{i}", "sigs", lambda _, m=merged: [{**good, "annotations": m}]
        )
        ask(f"one bit of the certificate changed ({i})", "fuzz")
        shutil.rmtree(layouts["fuzz"])
    lab.cert_layouts = layouts


def index_cases(lab: Lab, reg: Registry) -> None:
    """An image index and one of its platform manifests are two images: a signature of one is not of the other."""
    index, platform = reg.push_index("lab/multi", "v1", "multi")
    run(
        [
            lab.c2,
            "sign",
            "--key",
            f"{lab.work}/keys/cosign-a.key",
            "--tlog-upload=false",
            "--yes",
            f"{reg.host}/lab/multi@{platform}",
        ],
        check=True,
    )
    whole = lab.save(lab.c2, f"{reg.host}/lab/multi@{index}", "index")
    one = lab.save(lab.c2, f"{reg.host}/lab/multi@{platform}", "index-platform")
    flags, env = key_flags(lab, "a")
    lab.case("an index whose platform manifest alone is signed", whole, key_options(lab, "a"), flags, env)
    lab.case("the platform manifest that is signed", one, key_options(lab, "a"), flags, env)
    moved = lab.with_layers(whole, "index-with-platform-signature", "sigs", lambda _: layers_of(one, "sigs"))
    lab.case("the platform's signature put beside the index", moved, key_options(lab, "a"), flags, env)


def bundle_cases(lab: Lab, reg: Registry) -> None:
    """What cosign 3 writes: a sigstore bundle attached to the image, with a key and no log."""
    config = lab.work / "signing-config.json"
    config.write_text(
        json.dumps(
            {
                "mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json",
                "caUrls": [],
                "oidcUrls": [],
                "rekorTlogUrls": [],
                "rekorTlogConfig": {"selector": "ANY"},
                "tsaUrls": [],
                "tsaConfig": {"selector": "ANY"},
            }
        )
    )
    predicate = lab.work / "predicate.json"
    images = {
        label: f"{reg.host}/lab/b-{label}@{reg.push(f'lab/b-{label}', 'v1', 'b' + label)}"
        for label in ("a", "b", "none", "att")
    }
    for label in ("a", "b"):
        run(
            [
                lab.c3,
                "sign",
                "--key",
                f"{lab.work}/keys/cosign-{label}.key",
                "--signing-config",
                str(config),
                "--yes",
                images[label],
            ],
            check=True,
        )
    run(
        [
            lab.c3,
            "attest",
            "--key",
            f"{lab.work}/keys/cosign-a.key",
            "--signing-config",
            str(config),
            "--yes",
            "--type",
            "slsaprovenance02",
            "--predicate",
            str(predicate),
            images["att"],
        ],
        check=True,
    )
    saved = {label: lab.save(lab.c3, image, f"bundle-{label}") for label, image in images.items()}
    thresholds = [
        "--rekor-threshold=0",
        "--timestamp-threshold=0",
        "--trusted-root",
        str(lab.files["trusted_root.json"]),
    ]

    def options(label: str) -> cv.Options:
        return cv.Options(key=lab.files[f"{label}.pub"].read_text(), ignore_tlog=True, ignore_sct=True, bundle=True)

    def flags(label: str) -> list[str]:
        return ["--key", str(lab.files[f"{label}.pub"]), *thresholds]

    lab.case("a bundle by the key", saved["a"], options("a"), flags("a"), cosign=lab.c3)
    lab.case("a bundle by another key", saved["a"], options("b"), flags("b"), cosign=lab.c3)
    lab.case("no bundle at all", saved["none"], options("a"), flags("a"), cosign=lab.c3)
    slsa = "https://slsa.dev/provenance/v0.2"
    lab.case(
        "an attestation bundle by the key",
        saved["att"],
        options("a"),
        [*flags("a"), "--type", "slsaprovenance02"],
        attestation=slsa,
        cosign=lab.c3,
    )
    lab.case(
        "an attestation bundle by another key",
        saved["att"],
        options("b"),
        [*flags("b"), "--type", "slsaprovenance02"],
        attestation=slsa,
        cosign=lab.c3,
    )

    def rewritten(source: Path, label: str, change: Callable[[dict[str, Any]], dict[str, Any]]) -> Path:
        """A copy of a layout whose one bundle is changed, with the referrer manifest that names it."""
        out = lab.copy(source, label)
        blobs = out / "blobs" / "sha256"
        for path in sorted(blobs.iterdir()):
            raw = path.read_bytes()
            if b'"subject"' not in raw or not raw.startswith(b"{"):
                continue
            manifest = json.loads(raw)
            layer = manifest["layers"][0]
            bundle = change(json.loads((blobs / layer["digest"][7:]).read_bytes()))
            data = json.dumps(bundle).encode()
            layer["digest"], layer["size"] = put_blob(out, data), len(data)
            path.unlink()
            put_blob(out, json.dumps(manifest).encode())
        return out

    other = json.loads(
        next(p for p in (saved["b"] / "blobs" / "sha256").iterdir() if b"dsseEnvelope" in p.read_bytes()).read_bytes()
    )

    def payload_of(bundle: dict[str, Any], change: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        inner = change(json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"])))
        return {
            **bundle,
            "dsseEnvelope": {
                **bundle["dsseEnvelope"],
                "payload": base64.b64encode(json.dumps(inner).encode()).decode(),
            },
        }

    def resigned(bundle: dict[str, Any], change: Callable[[dict[str, Any]], dict[str, Any]]) -> dict[str, Any]:
        made = payload_of(bundle, change)
        body = base64.b64decode(made["dsseEnvelope"]["payload"])
        signature = sign(lab.keys["a"], cv.pae(made["dsseEnvelope"]["payloadType"], body))
        made["dsseEnvelope"]["signatures"] = [{"sig": base64.b64encode(signature).decode()}]
        return made

    zero = {"digest": {"sha256": "0" * 64}}
    changes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
        "a bundle about another image": lambda _: other,
        "a bundle whose statement was changed": lambda b: payload_of(b, lambda s: {**s, "predicateType": "x"}),
        "a bundle signed about another digest": lambda b: resigned(b, lambda s: {**s, "subject": [zero]}),
        "a bundle signed about this digest and another": lambda b: resigned(
            b, lambda s: {**s, "subject": [zero, *s["subject"]]}
        ),
        "a bundle with two signatures": lambda b: {
            **b,
            "dsseEnvelope": {**b["dsseEnvelope"], "signatures": b["dsseEnvelope"]["signatures"] * 2},
        },
        "a bundle with no signature": lambda b: {**b, "dsseEnvelope": {**b["dsseEnvelope"], "signatures": []}},
        "a bundle of another payload type": lambda b: {
            **b,
            "dsseEnvelope": {**b["dsseEnvelope"], "payloadType": "text/plain"},
        },
    }
    for label, change in changes.items():
        made = rewritten(saved["a"], "b-" + label.replace(" ", "-")[:40], change)
        lab.case(label, made, options("a"), flags("a"), cosign=lab.c3)
    source = json.loads(
        next(p for p in (saved["a"] / "blobs" / "sha256").iterdir() if b"dsseEnvelope" in p.read_bytes()).read_bytes()
    )
    signature = base64.b64decode(source["dsseEnvelope"]["signatures"][0]["sig"])
    body = base64.b64decode(source["dsseEnvelope"]["payload"])
    for i in range(lab.fuzz // 4):
        at, bit = lab.random.randrange(4096), lab.random.randrange(8)
        damaged_signature, damaged_body = flip(signature, at, bit), flip(body, at, bit)

        def change(
            b: dict[str, Any], odd: bool = bool(i % 2), sig: bytes = damaged_signature, payload: bytes = damaged_body
        ) -> dict[str, Any]:
            envelope = dict(b["dsseEnvelope"])
            if odd:
                envelope["signatures"] = [{"sig": base64.b64encode(sig).decode()}]
            else:
                envelope["payload"] = base64.b64encode(payload).decode()
            return {**b, "dsseEnvelope": envelope}

        made = rewritten(saved["a"], f"bfuzz-{i}", change)
        lab.case(f"one bit of the bundle changed ({i})", made, options("a"), flags("a"), cosign=lab.c3)
        shutil.rmtree(made)
    lab.bundles = saved


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 2.1, as it is written there: by splitting at the largest power of two below the size."""
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + merkle_root(leaves[:k]) + merkle_root(leaves[k:])).digest()


def merkle_path(index: int, leaves: list[bytes]) -> list[bytes]:
    """RFC 6962 2.1.1: the audit path of one leaf."""
    if len(leaves) == 1:
        return []
    k = 1 << ((len(leaves) - 1).bit_length() - 1)
    if index < k:
        return [*merkle_path(index, leaves[:k]), merkle_root(leaves[k:])]
    return [*merkle_path(index - k, leaves[k:]), merkle_root(leaves[:k])]


def certificate_bundle_cases(lab: Lab, reg: Registry) -> None:
    """A bundle signed with a certificate and entered in a log, made here as cosign 3 and Rekor make one, and held
    to cosign 3's verdict: the entry's signed timestamp, its inclusion proof and checkpoint, the certificate at the
    time of the entry, the identity."""
    repo = "lab/b-cert"
    digest = reg.push(repo, "v1", "bcert")
    config = lab.work / "signing-config.json"
    run(
        [
            lab.c3,
            "sign",
            "--key",
            f"{lab.work}/keys/cosign-a.key",
            "--signing-config",
            str(config),
            "--yes",
            f"{reg.host}/{repo}@{digest}",
        ],
        check=True,
    )
    base = lab.save(lab.c3, f"{reg.host}/{repo}@{digest}", "bundle-cert-base")
    statement = json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"digest": {"sha256": digest[7:]}}],
            "predicateType": "https://sigstore.dev/cosign/sign/v1",
            "predicate": {},
        }
    ).encode()
    kind = "application/vnd.in-toto+json"
    when = int(T0.timestamp()) + 120
    log_id = hashlib.sha256(der_public(lab.keys["rekor"])).digest()

    def bundle(
        leaf: str = "leaf0",
        log: str = "rekor",
        note_key: str = "rekor",
        time_: int = when,
        proof: bool = True,
        promise: bool = True,
        entry_signature: bytes | None = None,
        entry_leaf: str = "",
        index: int = 3,
        size: int = 6,
        payload: bytes = statement,
        root_change: bool = False,
    ) -> dict[str, Any]:
        signature = sign(lab.keys[leaf], cv.pae(kind, payload))
        envelope = {
            "payload": base64.b64encode(payload).decode(),
            "payloadType": kind,
            "signatures": [{"sig": base64.b64encode(signature).decode()}],
        }
        recorded = base64.b64encode(entry_signature or signature).decode()
        spec = {
            "envelopeHash": {"algorithm": "sha256", "value": hashlib.sha256(json.dumps(envelope).encode()).hexdigest()},
            "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()},
            "signatures": [
                {
                    "signature": recorded,
                    "verifier": base64.b64encode(lab.files[f"{entry_leaf or leaf}.crt"].read_bytes()).decode(),
                }
            ],
        }
        body = cv.canonical_json({"apiVersion": "0.0.1", "kind": "dsse", "spec": spec})
        leaves = [f"other entry {i}".encode() for i in range(size)]
        leaves[index] = body
        root = merkle_root(leaves)
        if root_change:
            root = flip(root, 3)
        text = f"rekor.test - 1\n{size}\n{base64.b64encode(root).decode()}\n"
        hint = hashlib.sha256(der_public(lab.keys[note_key])).digest()[:4]
        note = (
            text
            + "\n\u2014 rekor.test "
            + base64.b64encode(hint + sign(lab.keys[note_key], text.encode())).decode()
            + "\n"
        )
        entry: dict[str, Any] = {
            "logIndex": "77",
            "logId": {"keyId": base64.b64encode(log_id).decode()},
            "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "integratedTime": str(time_),
            "canonicalizedBody": base64.b64encode(body).decode(),
        }
        if promise:
            signed = sign(
                lab.keys[log],
                cv.canonical_json(
                    {"body": entry["canonicalizedBody"], "integratedTime": time_, "logIndex": 77, "logID": log_id.hex()}
                ),
            )
            entry["inclusionPromise"] = {"signedEntryTimestamp": base64.b64encode(signed).decode()}
        if proof:
            entry["inclusionProof"] = {
                "logIndex": str(index),
                "rootHash": base64.b64encode(root).decode(),
                "treeSize": str(size),
                "hashes": [base64.b64encode(h).decode() for h in merkle_path(index, leaves)],
                "checkpoint": {"envelope": note},
            }
        der = lab.certs[leaf].public_bytes(serialization.Encoding.DER)
        return {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": base64.b64encode(der).decode()},
                "tlogEntries": [entry],
            },
            "dsseEnvelope": envelope,
        }

    def layout(label: str, made: dict[str, Any]) -> Path:
        out = lab.copy(base, "bc-" + label.replace(" ", "-")[:44])
        blobs = out / "blobs" / "sha256"
        for path in sorted(blobs.iterdir()):
            raw = path.read_bytes()
            if raw.startswith(b"{") and b'"subject"' in raw:
                manifest = json.loads(raw)
                data = json.dumps(made).encode()
                manifest["layers"][0].update(digest=put_blob(out, data), size=len(data))
                path.unlink()
                put_blob(out, json.dumps(manifest).encode())
        return out

    trusted = ["--trusted-root", str(lab.files["trusted_root.json"]), "--insecure-ignore-sct=true"]
    trust = cv.load_trusted_root(lab.files["trusted_root.json"].read_bytes())

    def ask(label: str, made: dict[str, Any], subject: str = SUBJECT, issuer: str = ISSUER) -> None:
        options = cv.Options(subject=subject, issuer=issuer, bundle=True, trust=trust)
        flags = ["--certificate-identity", subject, "--certificate-oidc-issuer", issuer, *trusted]
        lab.case("bundle: " + label, layout(label, made), options, flags, cosign=lab.c3)

    ask("a certificate, a log entry with its proof and its promise", bundle())
    ask("the first leaf of a tree of one", bundle(index=0, size=1))
    ask("the last leaf of a tree of seven", bundle(index=6, size=7))
    ask("a promise and no proof", bundle(proof=False))
    ask("a proof and no promise", bundle(promise=False))
    ask("neither proof nor promise", bundle(proof=False, promise=False))
    ask("another identity", bundle(), subject="https://github.com/acme/other")
    ask("another issuer", bundle(), issuer="https://accounts.example")
    ask("an e-mail identity", bundle(leaf="leaf1"), subject=MAIL, issuer="https://accounts.example")
    ask("a promise signed by another log", bundle(log="rekor2"))
    ask("a checkpoint signed by another log", bundle(note_key="rekor2"))
    ask("a proof that leads to another root", bundle(root_change=True))
    ask("an entry about another signature", bundle(entry_signature=sign(lab.keys["leaf0"], b"x")))
    ask("an entry about another certificate", bundle(entry_leaf="leaf1"))
    ask("an entry an hour after the certificate expired", bundle(time_=when + 3600))
    ask("an entry before the certificate began", bundle(time_=when - 3600))
    ask("a certificate of a root that is not trusted", bundle(leaf="leaf3"))
    ask("a certificate issued by the root itself", bundle(leaf="leaf6"))
    ask("a statement about another image", bundle(payload=statement.replace(digest[7:].encode(), b"0" * 64)))
    good = bundle()
    without = {**good, "verificationMaterial": {**good["verificationMaterial"], "tlogEntries": []}}
    ask("no log entry", without)
    twice = {
        **good,
        "verificationMaterial": {
            **good["verificationMaterial"],
            "tlogEntries": good["verificationMaterial"]["tlogEntries"] * 2,
        },
    }
    ask("the same log entry twice", twice)
    for i in range(lab.fuzz // 8):
        made = bundle()
        entry = made["verificationMaterial"]["tlogEntries"][0]
        what = ("canonicalizedBody", "set", "root", "hash", "note")[i % 5]
        at, bit = lab.random.randrange(4096), lab.random.randrange(8)
        if what == "canonicalizedBody":
            entry[what] = base64.b64encode(flip(base64.b64decode(entry[what]), at, bit)).decode()
        elif what == "set":
            promise = entry["inclusionPromise"]
            promise["signedEntryTimestamp"] = base64.b64encode(
                flip(base64.b64decode(promise["signedEntryTimestamp"]), at, bit)
            ).decode()
        elif what == "root":
            entry["inclusionProof"]["rootHash"] = base64.b64encode(
                flip(base64.b64decode(entry["inclusionProof"]["rootHash"]), at, bit)
            ).decode()
        elif what == "hash":
            hashes = entry["inclusionProof"]["hashes"]
            hashes[at % len(hashes)] = base64.b64encode(
                flip(base64.b64decode(hashes[at % len(hashes)]), at, bit)
            ).decode()
        else:
            note = entry["inclusionProof"]["checkpoint"]["envelope"]
            cut = at % len(note)
            entry["inclusionProof"]["checkpoint"]["envelope"] = note[:cut] + chr(ord(note[cut]) ^ 1) + note[cut + 1 :]
        label = f"one bit of the log entry's {what} changed ({i})"
        made_layout = layout(f"fuzz-{i}", made)
        options = cv.Options(subject=SUBJECT, issuer=ISSUER, bundle=True, trust=trust)
        lab.case(
            "bundle: " + label,
            made_layout,
            options,
            ["--certificate-identity", SUBJECT, "--certificate-oidc-issuer", ISSUER, *trusted],
            cosign=lab.c3,
        )
        shutil.rmtree(made_layout)


def record(lab: Lab, out: Path) -> None:
    """The layouts the tests read, the public keys and certificates, and what each party said of each case."""
    for part in ("layouts.json", "cases.json", "trust"):
        if (out / part).is_dir():
            shutil.rmtree(out / part)
        elif (out / part).exists():
            (out / part).unlink()
    (out / "trust").mkdir(parents=True)
    gone = ("fuzz-", "cfuzz-", "bfuzz-", "bc-fuzz-")
    keep = sorted({c["layout"] for c in lab.cases if not c["layout"].startswith(gone)})
    # One file for all layouts: each is what cosign save wrote (or a damaged copy), file by file, as text.
    packed = {
        label: {
            str(path.relative_to(lab.layouts / label)): path.read_text()
            for path in sorted((lab.layouts / label).rglob("*"))
            if path.is_file()
        }
        for label in keep
    }
    (out / "layouts.json").write_text(json.dumps(packed, separators=(",", ":"), sort_keys=True) + "\n")
    for label, path in lab.files.items():
        if label.endswith((".pub", ".crt", ".json")) and not label.startswith("cosign-"):
            shutil.copy(path, out / "trust" / label)
    cases = []
    for c in lab.cases:
        if c["layout"] not in keep:
            continue
        options, attestation = lab.recorded_options[c["case"]]
        fields = {k: v for k, v in vars(options).items() if v and k not in {"trust", "now"}}
        for label, path in lab.files.items():
            for k, v in list(fields.items()):
                if isinstance(v, str) and len(v) > 80 and v == path.read_text():
                    fields[k] = {"file": label}
        cases.append(
            {
                **c,
                "options": fields,
                "now": options.now,
                "trustedRoot": options.trust is not None,
                "attestation": attestation,
            }
        )
    (out / "cases.json").write_text(json.dumps(cases, indent=1) + "\n")
    print(f"recorded {len(cases)} cases over {len(keep)} layouts under {out}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--serve", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--cosign2", help="a cosign 2.x binary")
    parser.add_argument("--cosign3", help="a cosign 3.x binary")
    parser.add_argument("--work", help="a directory this run may delete and fill")
    parser.add_argument("--record", help="write the layouts and the verdicts for the tests here")
    parser.add_argument("--fuzz", type=int, default=400, help="how many randomly damaged copies to ask about")
    parser.add_argument("--min", type=int, default=300, help="fail when fewer cases than this were decided")
    args = parser.parse_args()
    if args.serve:
        serve(args.serve)
        return 0
    if not (args.cosign2 and args.cosign3 and args.work):
        parser.error("--cosign2, --cosign3 and --work are needed")
    lab = Lab(args)
    reg = Registry()
    try:
        for binary in (lab.c2, lab.c3):
            version = run([binary, "version"]).stdout + run([binary, "version"]).stderr
            print("cosign:", next((line for line in version.splitlines() if "GitVersion" in line), "?").strip())
        lab.make_keys()
        keyed_cases(lab, reg)
        certificate_cases(lab, reg)
        index_cases(lab, reg)
        bundle_cases(lab, reg)
        certificate_bundle_cases(lab, reg)
    finally:
        reg.stop()
    if lab.record:
        record(lab, lab.record)
    verified = sum(c["cosign"] == "verified" for c in lab.cases)
    undetermined = sum(c["kubeNoob"] == cv.UNDETERMINED for c in lab.cases)
    print(
        f"{len(lab.cases)} cases asked of cosign and of kube-noob: cosign verified {verified} and refused "
        f"{len(lab.cases) - verified}. Of the {len(lab.cases) - lab.designed} where both must agree, kube-noob "
        f"differs on {len(lab.differences)}; it answered 'not determined' on {undetermined} in all. {lab.designed} "
        "cases are different by design (a payload two JSON readers read two ways, and one case where Kyverno does "
        "not do what the cosign command does)"
    )
    for line in lab.differences:
        print("DIFFERS:", line)
    if lab.differences:
        return 1
    if len(lab.cases) < args.min or verified < 10 or len(lab.cases) - verified < 10:
        print(f"too little was compared: {len(lab.cases)} cases, {verified} verified (--min {args.min})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
