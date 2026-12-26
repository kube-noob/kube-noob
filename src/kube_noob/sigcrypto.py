"""Signature verification in the standard library alone (G663): ECDSA over P-256 and P-384, Ed25519, and RSA with
PKCS#1 v1.5 or PSS padding.

kube-noob verifies signatures that others made; it never signs with these, and it holds no private key. Nothing
here runs in constant time, and nothing has to: every input is public. What does matter for a verifier is here:
a point that is not on its curve, a number out of its range, a signature that is not the one canonical encoding of
itself, and a key of small order are each refused, so that no two encodings of a signature verify and no key
verifies a message its owner never signed.

Each function answers ``True`` for a signature that holds and ``False`` for one that does not, and raises
`BadKey` for a public key that is not one. Held to the Wycheproof vectors by ``tests/test_cosign_verify.py``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

__all__ = [
    "P256",
    "P384",
    "BadKey",
    "Curve",
    "ecdsa_verify",
    "ed25519_key",
    "ed25519_verify",
    "rsa_key",
    "rsa_pkcs1_verify",
    "rsa_pss_verify",
]  # fmt: skip


class BadKey(ValueError):
    """A public key that is not a key: a point off its curve, a modulus too small, a number out of range."""


# -- ECDSA -------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    b: int
    n: int
    gx: int
    gy: int

    @property
    def size(self) -> int:
        """The bytes of one coordinate."""
        return (self.p.bit_length() + 7) // 8

    def on_curve(self, x: int, y: int) -> bool:
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        return (y * y - (x * x * x - 3 * x + self.b)) % self.p == 0


P256 = Curve(
    "P-256",
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P384 = Curve(
    "P-384",
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)

_Jac = tuple[int, int, int]  #: a point in Jacobian coordinates; z == 0 is the point at infinity


def _double(c: Curve, pt: _Jac) -> _Jac:
    x, y, z = pt
    if not z or not y:
        return (1, 1, 0)
    p = c.p
    zz = z * z % p
    m = 3 * (x - zz) * (x + zz) % p  # a == -3
    yy = y * y % p
    s = 4 * x * yy % p
    x3 = (m * m - 2 * s) % p
    return (x3, (m * (s - x3) - 8 * yy * yy) % p, 2 * y * z % p)


def _add(c: Curve, a: _Jac, b: _Jac) -> _Jac:
    if not a[2]:
        return b
    if not b[2]:
        return a
    p = c.p
    x1, y1, z1 = a
    x2, y2, z2 = b
    z1z1, z2z2 = z1 * z1 % p, z2 * z2 % p
    u1, u2 = x1 * z2z2 % p, x2 * z1z1 % p
    s1, s2 = y1 * z2 * z2z2 % p, y2 * z1 * z1z1 % p
    if u1 == u2:
        return _double(c, a) if s1 == s2 else (1, 1, 0)
    h, r = (u2 - u1) % p, (s2 - s1) % p
    hh = h * h % p
    hhh = h * hh % p
    v = u1 * hh % p
    x3 = (r * r - hhh - 2 * v) % p
    return (x3, (r * (v - x3) - s1 * hhh) % p, h * z1 * z2 % p)


def _two_scalars(c: Curve, u1: int, g: _Jac, u2: int, q: _Jac) -> _Jac:
    """``u1*g + u2*q``, by one walk over the bits of both (Shamir's trick)."""
    both = _add(c, g, q)
    acc: _Jac = (1, 1, 0)
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        acc = _double(c, acc)
        one, two = (u1 >> i) & 1, (u2 >> i) & 1
        if one and two:
            acc = _add(c, acc, both)
        elif one:
            acc = _add(c, acc, g)
        elif two:
            acc = _add(c, acc, q)
    return acc


def _der_signature(sig: bytes) -> tuple[int, int] | None:
    """``SEQUENCE { INTEGER r, INTEGER s }`` in DER and nothing else: one encoding for one signature."""

    def integer(at: int) -> tuple[int, int] | None:
        if at + 2 > len(sig) or sig[at] != 0x02:
            return None
        size = sig[at + 1]
        body = sig[at + 2 : at + 2 + size]
        if size == 0 or size > 0x7F or len(body) != size or body[0] & 0x80:
            return None  # no long-form length is needed for any number of these curves; a negative number is none
        if size > 1 and body[0] == 0 and not body[1] & 0x80:
            return None  # a zero in front that the number does not need
        return int.from_bytes(body, "big"), at + 2 + size

    if len(sig) < 8 or sig[0] != 0x30:
        return None
    start = 2
    if sig[1] == 0x81:  # a P-384 or P-521 signature can be longer than 127 bytes
        if len(sig) < 3 or sig[2] < 0x80:
            return None
        size, start = sig[2], 3
    elif sig[1] < 0x80:
        size = sig[1]
    else:
        return None
    if start + size != len(sig):
        return None
    first = integer(start)
    if first is None:
        return None
    second = integer(first[1])
    if second is None or second[1] != len(sig):
        return None
    return first[0], second[0]


def ecdsa_verify(curve: Curve, x: int, y: int, digest: bytes, signature: bytes) -> bool:
    """A DER signature over a message digest, as FIPS 186-4 6.4 and SEC 1 4.1.4 verify it. The digest may be of any
    length: the leftmost bits of it that fit the order are used (cosign verifies a P-384 key with SHA-256)."""
    if not curve.on_curve(x, y):
        raise BadKey(f"the public key is not a point of {curve.name}")
    parsed = _der_signature(signature)
    if parsed is None:
        return False
    r, s = parsed
    n = curve.n
    if not (1 <= r < n and 1 <= s < n):
        return False
    e = int.from_bytes(digest, "big")
    extra = len(digest) * 8 - n.bit_length()
    if extra > 0:
        e >>= extra
    w = pow(s, -1, n)
    px, py, pz = _two_scalars(curve, e * w % n, (curve.gx, curve.gy, 1), r * w % n, (x, y, 1))
    del py
    if not pz:
        return False
    zinv = pow(pz, -1, curve.p)
    return px * zinv * zinv % curve.p % n == r


# -- Ed25519 (RFC 8032) ------------------------------------------------------------------------------------------------

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _Q) % _Q
_SQRT_M1 = pow(2, (_Q - 1) // 4, _Q)
_Ext = tuple[int, int, int, int]
_BY = 4 * pow(5, -1, _Q) % _Q


def _recover_x(y: int, sign: int) -> int | None:
    x2 = (y * y - 1) * pow(_D * y * y + 1, -1, _Q) % _Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q:
        x = x * _SQRT_M1 % _Q
    if (x * x - x2) % _Q:
        return None
    return _Q - x if (x & 1) != sign else x


_BX = _recover_x(_BY, 0) or 0
_B: _Ext = (_BX, _BY, 1, _BX * _BY % _Q)


def _ed_add(a: _Ext, b: _Ext) -> _Ext:
    ta, tb = (a[1] - a[0]) * (b[1] - b[0]) % _Q, (a[1] + a[0]) * (b[1] + b[0]) % _Q
    tc, td = 2 * a[3] * b[3] * _D % _Q, 2 * a[2] * b[2] % _Q
    e, f, g, h = tb - ta, td - tc, td + tc, tb + ta
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ed_mul(k: int, pt: _Ext) -> _Ext:
    acc: _Ext = (0, 1, 1, 0)
    while k:
        if k & 1:
            acc = _ed_add(acc, pt)
        pt = _ed_add(pt, pt)
        k >>= 1
    return acc


def _ed_decode(raw: bytes) -> _Ext | None:
    """A point from its 32 bytes, in the one encoding RFC 8032 gives it: a ``y`` not below the prime is none."""
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= _Q:
        return None
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _Q)


def _ed_encode(pt: _Ext) -> bytes:
    zinv = pow(pt[2], -1, _Q)
    x, y = pt[0] * zinv % _Q, pt[1] * zinv % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_key(raw: bytes) -> bytes:
    """The 32 bytes of a public key, checked: a canonical point of the curve, and not one of the eight of small
    order, under which a signature holds for every message."""
    point = _ed_decode(raw)
    if point is None:
        raise BadKey("the Ed25519 public key is not a canonical point of the curve")
    eight = _ed_mul(8, point)
    if eight[0] == 0 and (eight[1] - eight[2]) % _Q == 0:
        raise BadKey("the Ed25519 public key is a point of small order")
    return bytes(raw)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """RFC 8032 5.1.7 without the cofactor, with ``S`` below the order and ``R`` compared as bytes, so that one
    signature has one encoding (what Go's crypto/ed25519 accepts, and nothing more)."""
    ed25519_key(public)
    a = _ed_decode(public)
    if a is None or len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    minus_a: _Ext = (-a[0] % _Q, a[1], a[2], -a[3] % _Q)
    return _ed_encode(_ed_add(_ed_mul(s, _B), _ed_mul(k, minus_a))) == signature[:32]


# -- RSA ---------------------------------------------------------------------------------------------------------------

#: DigestInfo in DER, in front of the digest (RFC 8017 9.2, note 1).
_DIGEST_INFO = {
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}
MIN_RSA_BITS, MAX_RSA_BITS = 1024, 16384


def rsa_key(n: int, e: int) -> tuple[int, int]:
    """A modulus and an exponent that can be a key: Go refuses a modulus under 1024 bits and an even exponent."""
    if not MIN_RSA_BITS <= n.bit_length() <= MAX_RSA_BITS or not n & 1:
        raise BadKey(f"an RSA modulus of {n.bit_length()} bits, where {MIN_RSA_BITS} to {MAX_RSA_BITS} are taken")
    if e < 3 or not e & 1 or e >= 1 << 31:
        raise BadKey("an RSA exponent that is even, below 3 or past 31 bits")
    return n, e


def _rsa_open(n: int, e: int, signature: bytes) -> bytes | None:
    k = (n.bit_length() + 7) // 8
    if len(signature) != k:
        return None
    s = int.from_bytes(signature, "big")
    if s >= n:
        return None
    return pow(s, e, n).to_bytes(k, "big")


def rsa_pkcs1_verify(n: int, e: int, hash_name: str, digest: bytes, signature: bytes) -> bool:
    """RSASSA-PKCS1-v1_5: the padding is built again and compared whole, so nothing after the digest and no
    shortened padding passes (the forgeries of Bleichenbacher's 2006 attack)."""
    rsa_key(n, e)
    prefix = _DIGEST_INFO.get(hash_name)
    opened = _rsa_open(n, e, signature)
    if prefix is None or opened is None or len(digest) != hashlib.new(hash_name).digest_size:
        return False
    tail = prefix + digest
    if len(opened) < len(tail) + 11:
        return False
    return opened == b"\x00\x01" + b"\xff" * (len(opened) - len(tail) - 3) + b"\x00" + tail


def _mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def rsa_pss_verify(
    n: int, e: int, hash_name: str, digest: bytes, signature: bytes, salt_length: int | None = None,
    mgf_hash: str | None = None,
) -> bool:  # fmt: skip
    """RSASSA-PSS (RFC 8017 9.1.2). ``salt_length`` None takes any length the signature holds, as Go's
    ``PSSSaltLengthAuto`` does; a number takes that length alone."""
    rsa_key(n, e)
    mgf_hash = mgf_hash or hash_name
    if hash_name not in _DIGEST_INFO and hash_name != "sha1":
        return False
    h_len = hashlib.new(hash_name).digest_size
    opened = _rsa_open(n, e, signature)
    if opened is None or len(digest) != h_len:
        return False
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    if len(opened) > em_len:  # a modulus of 8k+1 bits: the first byte is outside the message and must be zero
        if opened[0]:
            return False
        opened = opened[1:]
    if em_len < h_len + 2 or opened[-1] != 0xBC:
        return False
    masked, h = opened[: em_len - h_len - 1], opened[em_len - h_len - 1 : -1]
    unused = 8 * em_len - em_bits
    if masked[0] >> (8 - unused) if unused else 0:
        return False
    db = bytearray(a ^ b for a, b in zip(masked, _mgf1(h, len(masked), mgf_hash), strict=True))
    if unused:
        db[0] &= 0xFF >> unused
    if salt_length is None:
        pad = 0
        while pad < len(db) and db[pad] == 0:
            pad += 1
        if pad == len(db) or db[pad] != 1:
            return False
        salt = bytes(db[pad + 1 :])
    else:
        pad = len(db) - salt_length - 1
        if pad < 0 or any(db[:pad]) or db[pad] != 1:
            return False
        salt = bytes(db[pad + 1 :])
    return hashlib.new(hash_name, b"\x00" * 8 + digest + salt).digest() == h
