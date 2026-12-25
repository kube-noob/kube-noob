"""PEM, DER, public keys and X.509 certificates, read with the standard library alone (G663).

Enough of RFC 5280 to do what cosign does with a signing certificate: read it, read its public key, find a chain
from it to a root the user trusts, and read the names and the Fulcio extensions it carries. What is read is DER and
nothing looser: a length that is not the shortest, an indefinite length or bytes after the end are an error, so one
certificate has one reading here.

What this does not follow is refused by name (`Unsupported`), never guessed: name constraints on a CA, a critical
extension it does not know, a curve or a signature algorithm outside the list. A caller turns that into "not
determined".
"""

from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import re
from dataclasses import dataclass, field

from kube_noob import sigcrypto

__all__ = ["Certificate", "DerError", "PublicKey", "Unsupported", "certificate", "chain", "pem_blocks",
           "public_key", "verify"]  # fmt: skip


class DerError(ValueError):
    """Bytes that are not the DER of what they should be."""


class Unsupported(Exception):
    """Something real that this module does not follow."""


# -- DER ---------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Node:
    tag: int
    body: bytes
    raw: bytes  #: the whole element, tag and length included

    def children(self) -> list[Node]:
        if not self.tag & 0x20:
            raise DerError("a primitive element where a constructed one is expected")
        return nodes(self.body)

    def integer(self) -> int:
        if self.tag != 0x02 or not self.body:
            raise DerError("an INTEGER is expected")
        if len(self.body) > 1 and (
            (self.body[0] == 0 and not self.body[1] & 0x80) or (self.body[0] == 0xFF and self.body[1] & 0x80)
        ):
            raise DerError("an INTEGER that is not in its shortest form")
        return int.from_bytes(self.body, "big", signed=True)

    def oid(self) -> str:
        if self.tag != 0x06 or not self.body or self.body[-1] & 0x80:
            raise DerError("an OBJECT IDENTIFIER is expected")
        parts: list[int] = []
        value = 0
        start = True
        for byte in self.body:
            if start and byte == 0x80:
                raise DerError("an OBJECT IDENTIFIER that is not in its shortest form")
            value = (value << 7) | (byte & 0x7F)
            start = False
            if not byte & 0x80:
                parts.append(value)
                value, start = 0, True
        first = min(parts[0] // 40, 2)
        return ".".join(str(n) for n in [first, parts[0] - 40 * first, *parts[1:]])

    def bits(self) -> bytes:
        if self.tag != 0x03 or not self.body or self.body[0] != 0:
            raise DerError("a BIT STRING of whole bytes is expected")
        return self.body[1:]

    def text(self) -> str:
        if self.tag not in {0x0C, 0x13, 0x16, 0x14, 0x1E}:
            raise DerError("a string is expected")
        try:
            return self.body.decode("utf-16-be" if self.tag == 0x1E else "utf-8" if self.tag == 0x0C else "ascii")
        except UnicodeDecodeError as exc:
            raise DerError("a string that is not in its own encoding") from exc


def _element(data: bytes, at: int) -> tuple[Node, int]:
    if at + 2 > len(data):
        raise DerError("the bytes end inside an element")
    tag = data[at]
    if tag & 0x1F == 0x1F:
        raise DerError("a tag number above 30, which no certificate uses")
    first = data[at + 1]
    start = at + 2
    if first < 0x80:
        size = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or start + count > len(data):
            raise DerError("an indefinite or oversized length")
        size = int.from_bytes(data[start : start + count], "big")
        if size < 0x80 or data[start] == 0:
            raise DerError("a length that is not in its shortest form")
        start += count
    if start + size > len(data):
        raise DerError("an element longer than the bytes that hold it")
    return Node(tag, data[start : start + size], data[at : start + size]), start + size


def nodes(data: bytes) -> list[Node]:
    out: list[Node] = []
    at = 0
    while at < len(data):
        node, at = _element(data, at)
        out.append(node)
    return out


def one(data: bytes) -> Node:
    """The one element these bytes are, with nothing after it."""
    node, end = _element(data, 0)
    if end != len(data):
        raise DerError("bytes after the end of the element")
    return node


def encode(tag: int, body: bytes) -> bytes:
    size = len(body)
    if size < 0x80:
        return bytes([tag, size]) + body
    width = (size.bit_length() + 7) // 8
    return bytes([tag, 0x80 | width]) + size.to_bytes(width, "big") + body


# -- PEM ---------------------------------------------------------------------------------------------------------------

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----\r?\n(.*?)-----END \1-----", re.S)


def pem_blocks(text: str | bytes) -> list[tuple[str, bytes]]:
    """Every PEM block of a text: its label and its bytes. A block whose base64 is not base64 is an error."""
    if isinstance(text, bytes):
        text = text.decode("ascii", "replace")
    out: list[tuple[str, bytes]] = []
    for found in _PEM.finditer(text):
        body = found.group(2)
        if ":" in body:
            raise DerError("a PEM block with headers, which no key or certificate here has")
        try:
            out.append((found.group(1), base64.b64decode("".join(body.split()), validate=True)))
        except (binascii.Error, ValueError) as exc:
            raise DerError("a PEM block whose base64 does not decode") from exc
    return out


# -- public keys -------------------------------------------------------------------------------------------------------

_EC, _ED25519, _RSA, _RSA_PSS = "1.2.840.10045.2.1", "1.3.101.112", "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"
_CURVES = {"1.2.840.10045.3.1.7": sigcrypto.P256, "1.3.132.0.34": sigcrypto.P384}
_HASHES = {"2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
           "2.16.840.1.101.3.4.2.3": "sha512", "1.3.14.3.2.26": "sha1"}  # fmt: skip


@dataclass(frozen=True)
class PublicKey:
    kind: str  #: ``ecdsa``, ``ed25519`` or ``rsa``
    der: bytes  #: the SubjectPublicKeyInfo
    curve: sigcrypto.Curve | None = None
    x: int = 0
    y: int = 0
    raw: bytes = b""
    n: int = 0
    e: int = 0

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @property
    def name(self) -> str:
        if self.kind == "ecdsa" and self.curve:
            return f"ECDSA {self.curve.name}"
        return "Ed25519" if self.kind == "ed25519" else f"RSA {self.n.bit_length()}"


def public_key(spki: bytes) -> PublicKey:
    """A SubjectPublicKeyInfo, with the key in it checked to be one."""
    try:
        algorithm, bits = one(spki).children()
        parts = algorithm.children()
        oid = parts[0].oid()
        material = bits.bits()
        if oid == _EC:
            if len(parts) != 2:
                raise DerError("an EC key without its curve")
            curve = _CURVES.get(parts[1].oid())
            if curve is None:
                raise Unsupported(f"an EC key on the curve {parts[1].oid()}: P-256 and P-384 are followed")
            if len(material) != 1 + 2 * curve.size or material[0] != 4:
                raise Unsupported("an EC public key that is not an uncompressed point")
            x = int.from_bytes(material[1 : 1 + curve.size], "big")
            y = int.from_bytes(material[1 + curve.size :], "big")
            if not curve.on_curve(x, y):
                raise sigcrypto.BadKey(f"the public key is not a point of {curve.name}")
            return PublicKey("ecdsa", spki, curve, x, y)
        if oid == _ED25519:
            if len(parts) != 1:
                raise DerError("an Ed25519 key with parameters")
            return PublicKey("ed25519", spki, raw=sigcrypto.ed25519_key(material))
        if oid == _RSA:
            if len(parts) != 2 or parts[1].raw != b"\x05\x00":
                raise DerError("an RSA key whose parameters are not NULL")
            n, e = (v.integer() for v in one(material).children())
            return PublicKey("rsa", spki, n=sigcrypto.rsa_key(n, e)[0], e=e)
        raise Unsupported(f"a public key of the algorithm {oid}: ECDSA, Ed25519 and RSA are followed")
    except (IndexError, ValueError) as exc:
        if isinstance(exc, (sigcrypto.BadKey, DerError)):
            raise
        raise DerError("a public key that is not a SubjectPublicKeyInfo") from exc


def verify(key: PublicKey, message: bytes, signature: bytes, hash_name: str = "sha256", pss: bool = False) -> bool:
    """A signature over a message, by the scheme sigstore loads for a key of this kind: ECDSA over the hash of the
    message, RSA PKCS#1 v1.5 over it (PSS where asked), and plain Ed25519, which hashes for itself."""
    if key.kind == "ed25519":
        return sigcrypto.ed25519_verify(key.raw, message, signature)
    digest = hashlib.new(hash_name, message).digest()
    if key.kind == "ecdsa" and key.curve is not None:
        return sigcrypto.ecdsa_verify(key.curve, key.x, key.y, digest, signature)
    if pss:
        return sigcrypto.rsa_pss_verify(key.n, key.e, hash_name, digest, signature)
    return sigcrypto.rsa_pkcs1_verify(key.n, key.e, hash_name, digest, signature)


# -- certificates ------------------------------------------------------------------------------------------------------

_SIGNATURES = {
    "1.2.840.10045.4.3.2": ("ecdsa", "sha256"), "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
    "1.2.840.10045.4.3.4": ("ecdsa", "sha512"), "1.2.840.113549.1.1.11": ("rsa", "sha256"),
    "1.2.840.113549.1.1.12": ("rsa", "sha384"), "1.2.840.113549.1.1.13": ("rsa", "sha512"),
    _ED25519: ("ed25519", ""), _RSA_PSS: ("rsa-pss", ""),
}  # fmt: skip
SAN, BASIC, KEY_USAGE, EKU, NAME_CONSTRAINTS = "2.5.29.17", "2.5.29.19", "2.5.29.15", "2.5.29.37", "2.5.29.30"
SCT_LIST, POISON = "1.3.6.1.4.1.11129.2.4.2", "1.3.6.1.4.1.11129.2.4.3"
CODE_SIGNING, ANY_EKU = "1.3.6.1.5.5.7.3.3", "2.5.29.37.0"
FULCIO = "1.3.6.1.4.1.57264.1."
OTHER_NAME = "1.3.6.1.4.1.57264.1.7"
#: Extensions that may be critical and are read here, or say nothing a chain depends on.
_KNOWN = {SAN, BASIC, KEY_USAGE, EKU, "2.5.29.14", "2.5.29.35", "2.5.29.31", "2.5.29.32", "1.3.6.1.5.5.7.1.1"}


@dataclass
class Certificate:
    der: bytes
    tbs: bytes
    serial: int
    signature_oid: str
    signature_params: bytes
    signature: bytes
    issuer: bytes
    subject: bytes
    not_before: int
    not_after: int
    key_der: bytes
    extensions: dict[str, tuple[bool, bytes]] = field(default_factory=dict)
    is_ca: bool = False
    path_len: int | None = None
    key_usage: int | None = None  #: the bits as an integer, the first bit the highest; None without the extension
    ekus: list[str] | None = None
    names: list[str] = field(default_factory=list)  #: in the order sigstore lists them

    @property
    def key(self) -> PublicKey:
        return public_key(self.key_der)

    @property
    def self_issued(self) -> bool:
        return self.issuer == self.subject

    def raw_extension(self, oid: str) -> str | None:
        """The value of an extension as text, as cosign reads the first Fulcio extensions (the bytes themselves)."""
        found = self.extensions.get(oid)
        return None if found is None else found[1].decode("utf-8", "replace")

    def der_text_extension(self, oid: str) -> str | None:
        """The value of an extension that is a DER UTF8String (the Fulcio extensions from 1.8 on)."""
        found = self.extensions.get(oid)
        if found is None:
            return None
        return one(found[1]).text()


def _time(node: Node) -> int:
    text = node.body.decode("ascii", "replace")
    if node.tag == 0x17 and re.fullmatch(r"\d{12}Z", text):
        year = int(text[:2])
        text = ("20" if year < 50 else "19") + text
    elif not (node.tag == 0x18 and re.fullmatch(r"\d{14}Z", text)):
        raise DerError("a time that is not UTCTime or GeneralizedTime to the second, in UTC")
    try:
        return calendar.timegm((int(text[:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]),
                                int(text[12:14]), 0, 0, 0))  # fmt: skip
    except (ValueError, OverflowError) as exc:
        raise DerError("a time that is not a date") from exc


def _names(value: bytes) -> list[str]:
    """Subject alternative names in the order of sigstore's ``GetSubjectAlternateNames``: DNS names, e-mail
    addresses, IP addresses, URIs, then Fulcio's other name."""
    dns, mail, ips, uris, other = [], [], [], [], []
    for name in one(value).children():
        kind = name.tag & 0x1F
        if kind == 2:
            dns.append(name.body.decode("ascii"))
        elif kind == 1:
            mail.append(name.body.decode("ascii"))
        elif kind == 6:
            uris.append(name.body.decode("ascii"))
        elif kind == 7:
            if len(name.body) == 4:
                ips.append(".".join(str(b) for b in name.body))
            else:
                raise Unsupported("a subject alternative name that is an IPv6 address")
        elif kind == 0:
            oid, wrapped = name.children()
            if oid.oid() == OTHER_NAME:
                other.append(one(wrapped.body).text())
    return dns + mail + ips + uris + other[:1]


def certificate(der: bytes) -> Certificate:
    try:
        tbs, algorithm, signature = one(der).children()
        fields = tbs.children()
        if fields[0].tag != 0xA0 or one(fields[0].body).integer() != 2:
            raise Unsupported("a certificate that is not X.509 version 3")
        serial, inner, issuer, validity, subject, spki = fields[1:7]
        if inner.raw != algorithm.raw:
            raise DerError("a certificate whose two signature algorithms differ")
        alg = algorithm.children()
        before, after = validity.children()
        cert = Certificate(
            der, tbs.raw, serial.integer(), alg[0].oid(), alg[1].raw if len(alg) > 1 else b"", signature.bits(),
            issuer.raw, subject.raw, _time(before), _time(after), spki.raw,
        )  # fmt: skip
        for extra in fields[7:]:
            if extra.tag != 0xA3:
                continue
            for ext in one(extra.body).children():
                parts = ext.children()
                oid = parts[0].oid()
                critical = len(parts) == 3 and parts[1].raw == b"\x01\x01\xff"
                if len(parts) == 3 and not critical:
                    raise DerError("an extension whose critical flag is not DER TRUE")
                if oid in cert.extensions:
                    raise DerError(f"the extension {oid} twice in one certificate")
                if parts[-1].tag != 0x04:
                    raise DerError("an extension whose value is not an OCTET STRING")
                cert.extensions[oid] = (critical, parts[-1].body)
        if BASIC in cert.extensions:
            basic = one(cert.extensions[BASIC][1]).children()
            cert.is_ca = bool(basic) and basic[0].raw == b"\x01\x01\xff"
            if basic and basic[-1].tag == 0x02:
                cert.path_len = basic[-1].integer()
        if KEY_USAGE in cert.extensions:
            usage = one(cert.extensions[KEY_USAGE][1])
            if usage.tag != 0x03 or not usage.body:
                raise DerError("a key usage that is not a BIT STRING")
            cert.key_usage = int.from_bytes(usage.body[1:3].ljust(2, b"\x00"), "big")
        if EKU in cert.extensions:
            cert.ekus = [n.oid() for n in one(cert.extensions[EKU][1]).children()]
        if SAN in cert.extensions:
            cert.names = _names(cert.extensions[SAN][1])
        return cert
    except (IndexError, ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, DerError):
            raise
        raise DerError("bytes that are not an X.509 certificate") from exc


def certificates(pem: str | bytes) -> list[Certificate]:
    return [certificate(body) for label, body in pem_blocks(pem) if label == "CERTIFICATE"]


def _pss_params(raw: bytes) -> tuple[str, str, int]:
    hash_name, mgf, salt = "sha1", "sha1", 20
    for part in one(raw).children() if raw else []:
        inner = one(part.body)
        if part.tag == 0xA0:
            hash_name = _HASHES.get(inner.children()[0].oid(), "")
        elif part.tag == 0xA1:
            mgf = _HASHES.get(inner.children()[1].children()[0].oid(), "")
        elif part.tag == 0xA2:
            salt = inner.integer()
        elif part.tag != 0xA3 or inner.integer() != 1:
            raise Unsupported("RSA-PSS parameters that are not the usual ones")
    if hash_name in {"", "sha1"} or not mgf:
        raise Unsupported("an RSA-PSS signature with SHA-1 or a hash that is not followed")
    return hash_name, mgf, salt


def signed_by(cert: Certificate, issuer_key: PublicKey) -> bool:
    """Whether the certificate's signature is the issuer's, over the certificate's own bytes."""
    kind, hash_name = _SIGNATURES.get(cert.signature_oid, ("", ""))
    if not kind:
        raise Unsupported(f"a certificate signed with the algorithm {cert.signature_oid}")
    if kind == "rsa-pss":
        if issuer_key.kind != "rsa":
            return False
        hash_name, mgf, salt = _pss_params(cert.signature_params)
        digest = hashlib.new(hash_name, cert.tbs).digest()
        return sigcrypto.rsa_pss_verify(issuer_key.n, issuer_key.e, hash_name, digest, cert.signature, salt, mgf)
    if kind != issuer_key.kind:
        return False
    return verify(issuer_key, cert.tbs, cert.signature, hash_name or "sha256")


MAX_CHAIN = 10
_CERT_SIGN = 1 << 10  # keyCertSign is bit 5, of sixteen with the first the highest


def _usable(cert: Certificate, leaf: bool, at: int, usage: str) -> str:
    """Why this certificate cannot stand in a chain at this time for this use, or nothing."""
    if not cert.not_before <= at <= cert.not_after:
        return "it is not valid at the time the chain is checked for"
    for oid, (critical, _) in cert.extensions.items():
        if oid == NAME_CONSTRAINTS:
            raise Unsupported("name constraints on a certificate authority")
        if critical and oid not in _KNOWN and not (leaf and oid == SAN):
            return f"it has a critical extension that is not known ({oid})"
    if cert.ekus is not None and usage not in cert.ekus and ANY_EKU not in cert.ekus:
        return "its extended key usage does not allow code signing"
    if not leaf:
        if not cert.is_ca:
            return "it is not a certificate authority"
        if cert.key_usage is not None and not cert.key_usage & _CERT_SIGN:
            return "its key usage does not allow signing certificates"
    return ""


def chain(
    leaf: Certificate, intermediates: list[Certificate], roots: list[Certificate], at: int,
    usage: str = CODE_SIGNING,
) -> tuple[list[Certificate], str]:  # fmt: skip
    """A chain from the leaf to one of the roots at one moment, as Go's ``Certificate.Verify`` finds it for one
    key usage: each certificate signed by the next, each valid at that moment, each authority allowed to sign
    certificates and to have this many below it. The chain, or an empty one and why there is none."""
    problem = _usable(leaf, True, at, usage)
    if problem:
        return [], f"the certificate cannot be used: {problem}"
    why = ["no certificate of the trusted roots issued it"]

    def climb(cert: Certificate, below: list[Certificate]) -> list[Certificate]:
        if len(below) > MAX_CHAIN:
            return []
        for pool, is_root in ((roots, True), (intermediates, False)):
            for up in pool:
                if up.subject != cert.issuer or any(up.der == b.der for b in below):
                    continue
                problem = _usable(up, False, at, usage)
                # A CA may have this many CAs below it: those of the chain so far, without the leaf.
                if not problem and up.path_len is not None and len(below) - 1 > up.path_len:
                    problem = "it allows fewer authorities below it than the chain has"
                if not problem:
                    try:
                        if not signed_by(cert, up.key):
                            problem = "its key did not sign the certificate below it"
                    except (sigcrypto.BadKey, DerError) as exc:
                        problem = str(exc)
                if problem:
                    why.append(f"a candidate issuer was set aside: {problem}")
                    continue
                if is_root:
                    return [*below, up]
                found = climb(up, [*below, up])
                if found:
                    return found
        return []

    if any(leaf.der == r.der for r in roots):
        return [leaf], ""
    found = climb(leaf, [leaf])
    return (found, "") if found else ([], why[-1])
