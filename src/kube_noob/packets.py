"""``kube-noob posture packets``: what a packet capture shows of a cluster, and what it cannot (G705).

It reads a capture that somebody took (pcap or pcapng) and, when they are given, the cluster's objects. Nothing is
captured, sent, decrypted or kept here. What makes it worth more than a protocol viewer is that it holds the packets to
what the cluster says of itself: a connection that its NetworkPolicies deny and that was made all the same is a fact
that neither the policies nor the capture shows alone.

What it is careful of:

- a password, a token or a query is never printed, nor its length, nor a sum of it: a sum of a short password is as
  good as the password. Of a Kubernetes token the account in it is named, which is no secret.
- an address is a pod's only while that pod had it. A pod that started after the packet, or two with one address, and
  the packet is nobody's.
- a connection to a Service has the Service's address on it, and the policy is about the pod behind it. That is said
  to be undecided and not guessed.
- what is timed or counted (regular intervals, long DNS names) is a number to look at. It is no finding, because health
  checks and telemetry look the same.
- TLS 1.3 hides the certificate, a mesh hides who speaks, and encrypted DNS hides the question. Each is said where it
  was met, as far as it can be told: DNS inside HTTPS looks like any other HTTPS.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import math
import re
import struct
from collections import Counter, OrderedDict, defaultdict
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import pairwise
from typing import Any, BinaryIO

from kube_noob import limits, x509
from kube_noob.containment import runtime
from kube_noob.debug import netpol
from kube_noob.sanitize import loads_bounded, many, one_line

Obj = dict[str, Any]
Ends = tuple[str, int, str, int]
MAX_BYTES = 4 * 1024 * 1024 * 1024
_PACKET = 256 * 1024  # no packet that a kernel hands out is larger
_FLOWS = 200_000
_SHORT_LIVED = 32_768  # Linux gives the ports from here on to who asks
_HEAD = 32 * 1024  # of each direction: a handshake or the head of a request is in it
_LEVELS = {"critical": 0, "high": 1, "medium": 2, "look": 3}
_METADATA = {"169.254.169.254", "fd00:ec2::254", "169.254.170.2", "169.254.170.23", "fd00:ec2::23", "100.100.100.200"}
_CREDENTIALS = re.compile(
    r"/latest/meta-data/iam/security-credentials/[^/?]+|/v[12]/credentials|/instance/service-accounts/[^/]+/(token|identity)"
    r"|/metadata/identity/oauth2/token|/opc/v[12]/identity|/ram/security-credentials/[^/?]+"
)
_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ", b"CONNECT ")
_NEXT_HEAD = re.compile(rb"\r\n(?=" + b"|".join(_METHODS) + rb")")
#: What of a path is a word, a version, a day or a small number. Anything else may be a token, and is not shown.
_WORD = re.compile(r"[A-Za-z][A-Za-z._-]{0,23}(?:-?\d{1,3})?|\d{4}-\d\d-\d\d|\d{1,3}")
_TLS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_MESH = {15006, 15008, 4143}  # Istio's proxies, its ztunnel, and Linkerd's proxy
_SCAN = 20  # different doors that did not open, from one address
_TUNNEL = (60, 40)  # different names under one parent, and how long they are on average

LIMITS = [
    "It is what one capture held, from one place and for one time. What is not in it was not seen, and that is no "
    "proof that it did not happen.",
    "Encrypted traffic is not opened. Who sent it, where to, how much and the first words of a handshake are all it "
    "shows.",
    "Whether a policy was changed after the packets were taken is only seen from the day it was made.",
]


class NotCapture(ValueError):
    """The file is not a capture that this reads."""


# -- the file ----------------------------------------------------------------------------------------------------------


@dataclass
class Capture:
    where: str
    packets: int = 0
    first: float = 0.0
    last: float = 0.0
    #: Packets of which only the beginning was kept
    cut: int = 0
    #: What the capture itself says it lost; None when the format has no place for it
    dropped: int | None = None
    unread: Counter[str] = field(default_factory=Counter)
    broken: str = ""


def _take(f: BinaryIO, n: int) -> bytes:
    out = f.read(n)
    if len(out) != n:
        raise EOFError
    return out


def frames(f: BinaryIO, cap: Capture) -> Iterator[tuple[float, int, bytes]]:
    """Time, link type and bytes of each packet. A file that ends in the middle is read as far as it goes, and said."""
    magic = f.read(4)
    kinds = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e6),
        b"\xa1\xb2\xc3\xd4": (">", 1e6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e9),
        b"\xa1\xb2\x3c\x4d": (">", 1e9),
    }
    try:
        if magic in kinds:
            yield from _pcap(f, cap, *kinds[magic])
        elif magic == b"\x0a\x0d\x0d\x0a":
            yield from _pcapng(f, cap)
        else:
            raise NotCapture(f"{cap.where}: not a pcap or pcapng file. tcpdump -w writes one")
    except EOFError:
        cap.broken = "the file ends in the middle of a packet"
    except struct.error:
        cap.broken = "the file has a block that cannot be read, and nothing after it was"


def _pcap(f: BinaryIO, cap: Capture, order: str, unit: float) -> Iterator[tuple[float, int, bytes]]:
    link = struct.unpack(f"{order}HHiIII", _take(f, 20))[5] & 0xFFFF
    head = struct.Struct(f"{order}IIII")
    while True:
        raw = f.read(16)
        if not raw:
            return
        if len(raw) != 16:
            raise EOFError
        sec, part, held, full = head.unpack(raw)
        if held > _PACKET:
            cap.broken = "the file has a packet that is larger than any can be, and nothing after it was read"
            return
        data = _take(f, held)
        cap.cut += full > held
        yield sec + part / unit, link, data


def _pcapng(f: BinaryIO, cap: Capture) -> Iterator[tuple[float, int, bytes]]:
    order, links = "<", list[tuple[int, float]]()
    dropped: dict[int, int] = {}
    section, raw = 0, b"\x0a\x0d\x0d\x0a"
    while raw:
        if len(raw) != 4:
            raise EOFError
        size = _take(f, 4)
        if raw == b"\x0a\x0d\x0d\x0a":
            mark = _take(f, 4)
            if mark not in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
                raise NotCapture(f"{cap.where}: not a pcapng file")
            order, links, section = ("<" if mark[0] == 0x4D else ">"), [], section + 1
            total = struct.unpack(f"{order}I", size)[0]
            if not 28 <= total <= 1 << 20:
                raise struct.error
            _take(f, total - 12)
            raw = f.read(4)
            continue
        kind, total = struct.unpack(f"{order}I", raw)[0], struct.unpack(f"{order}I", size)[0]
        if total < 12 or total % 4 or total > _PACKET + 4096:
            raise struct.error
        body = _take(f, total - 8)[:-4]
        if kind == 1:
            unit = 1e6
            for code, value in _options(body[8:], order):
                if code == 9 and value:
                    unit = float(2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0])
            links.append((struct.unpack(f"{order}H", body[:2])[0], unit))
        elif kind == 6:
            at, high, low, held, full = struct.unpack(f"{order}IIIII", body[:20])
            if at >= len(links) or held > len(body) - 20:
                raise struct.error
            cap.cut += full > held
            yield ((high << 32) | low) / links[at][1], links[at][0], body[20 : 20 + held]
        elif kind == 5:
            at = struct.unpack(f"{order}I", body[:4])[0]
            for code, value in _options(body[12:], order):
                if code in (5, 7) and len(value) == 8:  # isb_ifdrop, isb_osdrop
                    key = (section << 20) | (at << 4) | code
                    dropped[key] = max(dropped.get(key, 0), struct.unpack(f"{order}Q", value)[0])
                    cap.dropped = sum(dropped.values())
        elif kind == 3:
            cap.unread["packets without a time"] += 1
        raw = f.read(4)


def _options(data: bytes, order: str) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at + 4 <= len(data):
        code, n = struct.unpack(f"{order}HH", data[at : at + 4])
        if code == 0:
            return
        yield code, data[at + 4 : at + 4 + n]
        at += 4 + n + (-n % 4)


# -- the layers --------------------------------------------------------------------------------------------------------


@dataclass
class Packet:
    at: float
    src: str
    dst: str
    proto: str
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    data: bytes = b""
    size: int = 0
    link: bool = False  # came over the loopback of the place it was taken at
    carrier: Packet | None = None  # the packet of a tunnel that it was in


_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16


def decode(
    at: float, link: int, raw: bytes, cap: Capture, arp: Callable[[str, str], None], deep: int = 0
) -> Packet | None:
    """The innermost packet, or None for one that is no TCP or UDP over IP. What cannot be read is counted."""
    try:
        if link == 1:
            kind, data = struct.unpack(">H", raw[12:14])[0], raw[14:]
        elif link == 113:
            kind, data = struct.unpack(">H", raw[14:16])[0], raw[16:]
        elif link == 276:
            kind, data = struct.unpack(">H", raw[:2])[0], raw[20:]
        elif link in (12, 14, 101, 228, 229):
            kind, data = (0x86DD if raw[0] >> 4 == 6 else 0x0800), raw
        elif link in (0, 108):
            kind, data = (0x86DD if raw[4] >> 4 == 6 else 0x0800), raw[4:]
        else:
            cap.unread[f"packets of link type {link}"] += 1
            return None
        while kind in (0x8100, 0x88A8, 0x9100):
            kind, data = struct.unpack(">H", data[2:4])[0], data[4:]
        if kind == 0x0806:
            if data[:8] in (b"\x00\x01\x08\x00\x06\x04\x00\x02", b"\x00\x01\x08\x00\x06\x04\x00\x01"):
                arp(str(ipaddress.IPv4Address(data[14:18])), data[8:14].hex(":"))
            return None
        if kind == 0x0800:
            return _v4(at, data, cap, arp, deep)
        if kind == 0x86DD:
            return _v6(at, data, cap, arp, deep)
    except (IndexError, struct.error, ValueError):
        cap.unread["packets that are cut or damaged in their headers"] += 1
    return None


def _v4(at: float, d: bytes, cap: Capture, arp: Callable[[str, str], None], deep: int) -> Packet | None:
    head, total, part, proto = (d[0] & 15) * 4, struct.unpack(">H", d[2:4])[0], struct.unpack(">H", d[6:8])[0], d[9]
    if d[0] >> 4 != 4 or head < 20:
        raise ValueError
    if part & 0x3FFF:
        cap.unread["pieces of packets that were sent in pieces"] += 1
        return None
    src, dst = str(ipaddress.IPv4Address(d[12:16])), str(ipaddress.IPv4Address(d[16:20]))
    # A length of 0 is what a card writes that cuts large packets itself.
    end = total if total >= head else len(d)
    return _l4(at, src, dst, proto, d[head:end], end - head, cap, arp, deep)


def _v6(at: float, d: bytes, cap: Capture, arp: Callable[[str, str], None], deep: int) -> Packet | None:
    if d[0] >> 4 != 6:
        raise ValueError
    total, proto = struct.unpack(">H", d[4:6])[0], d[6]
    src, dst = str(ipaddress.IPv6Address(d[8:24])), str(ipaddress.IPv6Address(d[24:40]))
    rest = d[40 : 40 + total] if total else d[40:]
    size = total or len(rest)
    while proto in (0, 43, 60):
        n = (rest[1] + 1) * 8
        proto, rest, size = rest[0], rest[n:], size - n
    if proto == 44:
        cap.unread["pieces of packets that were sent in pieces"] += 1
        return None
    return _l4(at, src, dst, proto, rest, size, cap, arp, deep)


def _l4(
    at: float,
    src: str,
    dst: str,
    proto: int,
    d: bytes,
    size: int,
    cap: Capture,
    arp: Callable[[str, str], None],
    deep: int,
) -> Packet | None:
    if proto == 6:
        sport, dport, seq, _, off, flags = struct.unpack(">HHIIBB", d[:14])
        head = (off >> 4) * 4
        if head < 20:
            raise ValueError
        return Packet(at, src, dst, "TCP", sport, dport, flags, seq, d[head:], max(size - head, 0))
    if proto == 17:
        sport, dport = struct.unpack(">HH", d[:4])
        inner = d[8:]
        outer = Packet(at, src, dst, "UDP", sport, dport, data=inner, size=max(size - 8, 0))
        if deep < 2 and dport in (4789, 8472) and len(inner) > 22 and inner[0] & 8 and not any(inner[1:4]):
            return _inside(decode(at, 1, inner[8:], cap, arp, deep + 1), outer)
        if deep < 2 and dport == 6081 and len(inner) > 22 and inner[0] >> 6 == 0 and inner[2:4] == b"\x65\x58":
            return _inside(decode(at, 1, inner[8 + (inner[0] & 63) * 4 :], cap, arp, deep + 1), outer)
        return outer
    if proto == 4 and deep < 2:
        return _inside(_v4(at, d, cap, arp, deep + 1), Packet(at, src, dst, "IPIP", size=size))
    if proto == 41 and deep < 2:
        return _inside(_v6(at, d, cap, arp, deep + 1), Packet(at, src, dst, "IPIP", size=size))
    if proto in (50, 51):
        cap.unread["packets inside IPsec"] += 1
    return None


def _inside(p: Packet | None, outer: Packet) -> Packet | None:
    last = p
    while last is not None and last.carrier is not None:
        last = last.carrier
    if last is not None:
        last.carrier = outer
    return p


# -- connections -------------------------------------------------------------------------------------------------------


@dataclass
class _Way:
    """One direction: the beginning of what was sent, put into order."""

    size: int = 0
    base: int | None = None
    top: int = 0
    parts: dict[int, bytes] = field(default_factory=dict)
    held: int = 0
    sure: bool = False  # the packet that opened it was seen

    def add(self, p: Packet) -> None:
        at_, tcp = p.seq, p.proto == "TCP"
        if tcp and p.flags & _SYN:
            # The number of the first byte is known, so a gap in front of what comes next is seen as one.
            at_ = (p.seq + 1) & 0xFFFFFFFF
            if self.base is None:
                self.base = self.top = at_
        if tcp and self.base is not None and p.size and not self.sure:
            # What was sent earlier came later: the beginning is where it begins and not what was seen first.
            back = (self.base - at_) & 0xFFFFFFFF
            if 0 < back < _HEAD:
                self.parts = {k + back: v for k, v in self.parts.items()}
                self.base, self.size = at_, self.size + back
        if tcp and p.flags & _SYN:
            self.sure = True
        if not tcp:
            self.size += p.size
        elif p.size:
            # By the numbers and not by adding up: a packet that was sent twice, or seen on two cards, counts once.
            if self.base is None:
                self.base = self.top = at_
            more = (at_ + p.size - self.top) & 0xFFFFFFFF
            if more < 0x80000000:
                self.size, self.top = self.size + more, (at_ + p.size) & 0xFFFFFFFF
        if not p.data or self.held >= _HEAD * 2:
            return
        if self.base is None:
            self.base = at_
        at = (at_ - self.base) & 0xFFFFFFFF
        if at > 0x80000000 or at >= _HEAD or (at in self.parts and len(self.parts[at]) >= len(p.data)):
            return
        self.parts[at] = p.data
        self.held += len(p.data)

    def text(self) -> bytes:
        """From the first byte to the first gap."""
        out = b""
        for at in sorted(self.parts):
            if at > len(out):
                break
            out += self.parts[at][len(out) - at :] if at + len(self.parts[at]) > len(out) else b""
        return out


@dataclass
class Flow:
    client: str
    cport: int
    server: str
    sport: int
    proto: str
    first: float
    last: float
    asked: bool = False  # the first packet of it was seen, so who began it is known
    answered: bool = False
    refused: bool = False
    up: _Way = field(default_factory=_Way)
    down: _Way = field(default_factory=_Way)

    @property
    def open(self) -> bool:
        return self.asked and self.answered and not (self.refused and not self.down.size and not self.up.size)


class Table:
    def __init__(self) -> None:
        self.flows: OrderedDict[tuple[str, Ends], Flow] = OrderedDict()
        self.done: list[Flow] = []
        self.over = 0

    def add(self, p: Packet) -> Flow | None:
        there, back = (p.proto, (p.src, p.sport, p.dst, p.dport)), (p.proto, (p.dst, p.dport, p.src, p.sport))
        syn = p.proto == "TCP" and p.flags & (_SYN | _ACK | _RST) == _SYN
        f = self.flows.get(there)
        if f is not None and syn and (f.up.size or f.refused or p.at - f.last > 120):
            # The same ports again: another connection.
            self.done.append(self.flows.pop(there))
            f = None
        if f is not None:
            way, forth = f.up, True
        elif (f := self.flows.get(back)) is not None:
            way, forth = f.down, False
        else:
            if len(self.flows) + len(self.done) >= _FLOWS:
                self.over += 1
                return None
            # Without its first packet, the side with the lower port is taken for the server and that is not relied on.
            turned = not syn and (
                (p.flags & (_SYN | _ACK) == _SYN | _ACK or p.sport < p.dport)
                if p.proto == "TCP"
                else p.sport < _SHORT_LIVED <= p.dport
            )
            key = back if turned else there
            f = Flow(*key[1], p.proto, p.at, p.at, asked=syn or (p.proto == "UDP" and not turned))
            self.flows[key] = f
            way, forth = (f.down, False) if turned else (f.up, True)
        f.last = max(f.last, p.at)
        if p.proto == "TCP":
            # Whoever says that he has received something was spoken to: one lost packet does not undo a connection.
            f.answered |= bool(p.flags & _ACK) and not p.flags & _RST
            f.refused |= not forth and bool(p.flags & _RST)
        else:
            f.answered |= not forth
        way.add(p)
        return f

    def all(self) -> list[Flow]:
        return sorted([*self.done, *self.flows.values()], key=lambda f: (f.first, f.client, f.cport, f.server, f.sport))


# -- what is inside ----------------------------------------------------------------------------------------------------


def _name(data: bytes, at: int) -> tuple[str, int]:
    out, end, jumps = list[str](), 0, 0
    while True:
        n = data[at]
        if n == 0:
            return ".".join(out).lower(), end or at + 1
        if n >= 0xC0:
            end, at, jumps = end or at + 2, struct.unpack(">H", data[at : at + 2])[0] & 0x3FFF, jumps + 1
            if jumps > 20:
                raise ValueError
            continue
        if n > 63 or len(out) > 127:
            raise ValueError
        out.append(data[at + 1 : at + 1 + n].decode("ascii", "backslashreplace"))
        at += n + 1


@dataclass
class Question:
    number: int
    name: str
    kind: int
    answer: bool
    code: int
    addresses: list[str]


def dns(data: bytes) -> Question | None:
    try:
        number, flags, asked, answers = struct.unpack(">HHHH", data[:8])
        if asked != 1 or flags & 0x7800:
            return None
        name, at = _name(data, 12)
        kind = struct.unpack(">H", data[at : at + 2])[0]
        at += 4
        found: list[str] = []
        if flags & 0x8000:
            for _ in range(min(answers, 100)):
                _, at = _name(data, at)
                what, _, _, n = struct.unpack(">HHIH", data[at : at + 10])
                value, at = data[at + 10 : at + 10 + n], at + 10 + n
                if what in (1, 28) and len(value) == (4 if what == 1 else 16):
                    found.append(str(ipaddress.ip_address(value)))
        return Question(number, name, kind, bool(flags & 0x8000), flags & 15, found)
    except (IndexError, struct.error, ValueError):
        return None


@dataclass
class Hello:
    sni: str = ""
    alpn: list[str] = field(default_factory=list)
    version: int = 0
    ja4: str = ""
    ech: bool = False


def _records(data: bytes) -> tuple[bytes, bool]:
    """The handshake messages at the beginning of a TLS stream, and whether they end where the clear part ends."""
    out, at = b"", 0
    while at + 5 <= len(data):
        kind, n = data[at], struct.unpack(">H", data[at + 3 : at + 5])[0]
        if kind != 22 or data[at + 1] != 3:
            return out, True
        out += data[at + 5 : at + 5 + n]
        if at + 5 + n > len(data):
            return out, False
        at += 5 + n
    return out, False


def _messages(data: bytes) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at + 4 <= len(data):
        n = int.from_bytes(data[at + 1 : at + 4], "big")
        if at + 4 + n > len(data):
            return
        yield data[at], data[at + 4 : at + 4 + n]
        at += 4 + n


def _extensions(b: bytes) -> list[tuple[int, bytes]]:
    out, at = list[tuple[int, bytes]](), 2
    while at + 4 <= len(b):
        kind, n = struct.unpack(">HH", b[at : at + 4])
        out.append((kind, b[at + 4 : at + 4 + n]))
        at += 4 + n
    return out


def _grease(n: int) -> bool:
    return n & 0x0F0F == 0x0A0A and n >> 8 == n & 0xFF


def client_hello(b: bytes) -> Hello | None:
    """What a client says first. JA4 as FoxIO describes it for TLS over TCP, which is the part under a BSD licence. It
    names a TLS library and no program, so it is given to compare and never decides anything."""
    try:
        version = struct.unpack(">H", b[:2])[0]
        at = 35 + b[34]
        n = struct.unpack(">H", b[at : at + 2])[0]
        ciphers = [x for (x,) in struct.iter_unpack(">H", b[at + 2 : at + 2 + n]) if not _grease(x)]
        at += 2 + n
        at += 1 + b[at]
        held = [(k, v) for k, v in _extensions(b[at:]) if not _grease(k)]
        out, signs = Hello(version=version), list[int]()
        for kind, value in held:
            if kind == 0 and len(value) > 5 and value[2] == 0:
                out.sni = value[5 : 5 + struct.unpack(">H", value[3:5])[0]].decode("ascii", "backslashreplace").lower()
            elif kind == 16:
                i = 2
                while i < len(value):
                    out.alpn.append(value[i + 1 : i + 1 + value[i]].decode("ascii", "backslashreplace"))
                    i += 1 + value[i]
            elif kind == 43 and value:
                out.version = max(
                    (x for (x,) in struct.iter_unpack(">H", value[1 : 1 + value[0]]) if not _grease(x)), default=version
                )
            elif kind == 13:
                signs = [x for (x,) in struct.iter_unpack(">H", value[2:]) if not _grease(x)]
            elif kind == 0xFE0D:
                out.ech = True
        short = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(out.version, "00")
        first = out.alpn[0] if out.alpn else ""
        ends = (
            (first[0] + first[-1]) if first and first.isascii() and first[0].isalnum() and first[-1].isalnum() else "00"
        )
        a = f"t{short}{'d' if any(k == 0 for k, _ in held) else 'i'}{min(len(ciphers), 99):02}"
        a += f"{min(len(held), 99):02}{ends}"
        c = ",".join(sorted(f"{k:04x}" for k, _ in held if k not in (0, 16)))
        if signs:
            c += "_" + ",".join(f"{x:04x}" for x in signs)
        out.ja4 = f"{a}_{_twelve(','.join(sorted(f'{x:04x}' for x in ciphers)))}_{_twelve(c)}"
        return out
    except (IndexError, struct.error):
        return None


def _twelve(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12] if text else "0" * 12


def server_hello(b: bytes) -> int:
    try:
        version, at = struct.unpack(">H", b[:2])[0], 38 + b[34]
        for kind, value in _extensions(b[at:]):
            if kind == 43 and len(value) == 2:
                return int(struct.unpack(">H", value)[0])
        return int(version)
    except (IndexError, struct.error):
        return 0


def _way(path: str) -> str:
    """A path to show: without who asks, without what is asked for, and without what may be a secret."""
    rest = re.split(r"[?#;]", path, maxsplit=1)[0]
    if m := re.match(r"(?i)[a-z][a-z0-9+.-]*://([^/]*)", rest):
        rest = _host(m[1]) + rest[m.end() :]
        host, slash, rest = rest.partition("/")
    else:
        host = slash = ""
    return (host + slash + "/".join(x if not x or _WORD.fullmatch(x) else "(not shown)" for x in rest.split("/")))[:160]


def _host(name: str) -> str:
    """The name of a host without a user, a password or a port. Nothing when it is no such name."""
    name = name.rpartition("@")[2]
    if m := re.fullmatch(r"(\[[0-9a-fA-F:.]{2,45}\]|[A-Za-z0-9._-]{1,253})(?::\d{0,5})?", name):
        return m[1]
    return ""


def _account(token: str) -> str:
    """Whose token it is, when it is one of Kubernetes. The token itself goes nowhere."""
    try:
        body = loads_bounded(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
        who = body.get("sub", "") if isinstance(body, dict) else ""
    except (IndexError, ValueError, binascii.Error, RecursionError):
        return ""
    return who if isinstance(who, str) and who.startswith("system:serviceaccount:") else ""


def _requests(data: bytes) -> Iterator[tuple[str, str, dict[str, str]]]:
    """Each head of a request in the beginning of a stream. A body is stepped over only as far as the next one."""
    at = 0
    while at < len(data):
        if not data.startswith(_METHODS, at):
            later = _NEXT_HEAD.search(data, at)
            if later is None:
                return
            at = later.start() + 2
            continue
        end = data.find(b"\r\n\r\n", at)
        lines = data[at : end if end >= 0 else len(data)].decode("latin-1").split("\r\n")
        words = lines[0].split(" ")
        if len(words) == 3 and words[2].startswith("HTTP/"):
            heads = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
            yield words[0], words[1], heads
        if end < 0:
            return
        at = end + 4


# -- the cluster -------------------------------------------------------------------------------------------------------


@dataclass
class Pod:
    ref: str
    namespace: str
    kind: str
    start: float
    end: float
    host: bool


class Cluster:
    """Whose address it is, from the objects, at the time of the packet."""

    def __init__(self, objects: Iterable[Obj], cni: str | None) -> None:
        held = [o for o in objects if isinstance(o, dict)]
        self.pods: dict[str, list[Pod]] = defaultdict(list)
        self.services: dict[str, str] = {}
        self.nodes: dict[str, str] = {}
        self.made: dict[str, float] = {}
        self.any = bool(held)
        for o in held:
            meta, kind = _dict(o.get("metadata")), o.get("kind")
            ref = f"{meta.get('namespace') or 'default'}/{meta.get('name')}"
            if kind == "Pod":
                spec, status = _dict(o.get("spec")), _dict(o.get("status"))
                ends = [
                    _when(_dict(_dict(c).get("state")).get("terminated"), "finishedAt")
                    for c in status.get("containerStatuses") or []
                ]
                gone = (
                    max((e for e in ends if e), default=0.0) if status.get("phase") in ("Succeeded", "Failed") else 0.0
                )
                pod = Pod(
                    ref, ref.partition("/")[0], "Pod", _when(status, "startTime") or _when(meta, "creationTimestamp"),
                    gone or math.inf, spec.get("hostNetwork") is True,
                )  # fmt: skip
                for ip in {status.get("podIP"), *(_dict(x).get("ip") for x in status.get("podIPs") or [])}:
                    if isinstance(ip, str) and ip:
                        self.pods[_plain(ip)].append(pod)
            elif kind == "Service":
                spec = _dict(o.get("spec"))
                for ip in {spec.get("clusterIP"), *(spec.get("clusterIPs") or [])}:
                    if isinstance(ip, str) and ip not in ("", "None"):
                        self.services[_plain(ip)] = ref
            elif kind == "Node":
                for x in _dict(o.get("status")).get("addresses") or []:
                    ip = _dict(x).get("address")
                    if isinstance(ip, str) and _dict(x).get("type") in ("InternalIP", "ExternalIP"):
                        self.nodes[_plain(ip)] = str(meta.get("name"))
            elif kind == "NetworkPolicy":
                self.made[ref] = _when(meta, "creationTimestamp")
        self.policies = any(o.get("kind") in ("NetworkPolicy", *netpol.OTHER_POLICY_KINDS) for o in held)
        self.inv = netpol.Inventory(held, cni=cni) if self.policies else None
        self.newest = max(self.made.values(), default=0.0)
        self.cache: dict[tuple[str, str, int, str], tuple[str, str]] = {}

    def pod(self, ip: str, at: float) -> Pod | None:
        there = [p for p in self.pods.get(ip, []) if not p.host and p.start and p.start - 1 <= at <= p.end + 1]
        return there[0] if len(there) == 1 else None

    def carries(self, p: Packet) -> bool:
        """Whether a tunnel is one of the cluster's own. A pod can write any packet it likes into one that it sends."""
        if any(not q.host for ip in (p.src, p.dst) for q in self.pods.get(ip, [])):
            return False
        return all(ip in self.nodes or _own(ip) for ip in (p.src, p.dst))

    def who(self, ip: str, at: float) -> str:
        if pod := self.pod(ip, at):
            return f"pod {pod.ref}"
        if ip in self.services:
            return f"service {self.services[ip]}"
        if ip in self.nodes:
            return f"node {self.nodes[ip]}"
        return f"{ip} (more than one pod had it)" if len(self.pods.get(ip, [])) > 1 else ip

    def judged(self, f: Flow) -> tuple[str, str]:
        """denied, allowed or unknown, and why, for a connection that was made."""
        a, b = self.pod(f.client, f.first), self.pod(f.server, f.first)
        if self.inv is None or not (a or b):
            return "", ""
        if f.server in self.services:
            return "unknown", "went to a Service, and which pod answered is not in these packets"
        for ip, pod in ((f.client, a), (f.server, b)):
            if pod is None and (ip in self.nodes or ip in self.pods or _own(ip)):
                return "unknown", "has an end that is a node, or that no object names"
        if self.newest > f.first:
            return "unknown", "is older than a NetworkPolicy in the input"
        key = (a.ref if a else f.client, b.ref if b else f.server, f.sport, f.proto)
        if key not in self.cache:
            ends = [
                f"{p.namespace}/pod/{p.ref.partition('/')[2]}" if p else ip for p, ip in ((a, f.client), (b, f.server))
            ]
            try:
                told = netpol.check_reachability(self.inv, ends[0], ends[1], f.sport, f.proto, suggest=False)
                word = str(told.get("verdict", "")).lower()
                self.cache[key] = (
                    word if word in ("allowed", "denied") else "unknown",
                    one_line(str(told.get("summary", "")))[:400] or "could not be decided from these policies",
                )
            except ValueError as exc:
                self.cache[key] = "unknown", one_line(str(exc))[:200]
        return self.cache[key]


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _when(o: Any, key: str) -> float:
    at = runtime._time(str(_dict(o).get(key) or ""))
    return at.timestamp() if at else 0.0


def _plain(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return ip


def _own(ip: str) -> bool:
    """An address that is not of the internet, so that it may well be somebody in here."""
    return not ipaddress.ip_address(ip).is_global


def _z(at: float) -> str:
    try:
        return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, ValueError, OSError):
        return "?"


# -- the answer --------------------------------------------------------------------------------------------------------


@dataclass
class _Found:
    level: str
    title: str
    text: str
    do: str
    who: str
    to: str
    first: float
    times: int = 1
    last: float = 0.0


class Reader:
    def __init__(self, cluster: Cluster) -> None:
        self.cluster = cluster
        self.found: OrderedDict[tuple[str, str, str], _Found] = OrderedDict()
        self.gaps: Counter[str] = Counter()
        self.notes: Counter[str] = Counter()
        self.names: dict[tuple[str, str], str] = {}  # who asked, address -> name
        self.questions: dict[tuple[str, int, int, str], list[str]] = {}
        self.under: dict[tuple[str, str], set[str]] = defaultdict(set)
        self.macs: dict[str, set[str]] = defaultdict(set)
        self.outside: dict[tuple[str, str, int], Obj] = {}
        self.policy: Counter[str] = Counter()
        self.asked: dict[str, Counter[str]] = defaultdict(Counter)  # who was asked -> how it was judged
        self.when: dict[str, float] = {}  # who asked for a name -> when first

    def tell(self, level: str, title: str, text: str, do: str, f: Flow) -> None:
        who, to = self.cluster.who(f.client, f.first), f"{self.cluster.who(f.server, f.first)}:{f.sport}"
        one = self.found.get((title, who, to))
        if one is None:
            self.found[title, who, to] = _Found(level, title, text, do, who, to, f.first, last=f.last)
        else:
            one.times, one.last = one.times + 1, max(one.last, f.last)

    # one packet

    def packet(self, p: Packet) -> bool:
        """What is only in single packets: DNS. Whether it was one."""
        if p.proto != "UDP" or 53 not in (p.sport, p.dport):
            return False
        q = dns(p.data)
        if q is None:
            self.gaps["DNS packets that could not be read"] += 1
            return True
        if not q.answer:
            self.when.setdefault(p.src, p.at)
            parent = ".".join(q.name.split(".")[-2:])
            if not q.name.endswith((".cluster.local", ".arpa", ".internal", ".local")) and q.name.count(".") > 1:
                held = self.under[p.src, parent]
                if len(held) < 5_000:
                    held.add(q.name)
            return True
        for ip in q.addresses:
            if len(self.names) < 200_000:
                self.names[p.dst, ip] = q.name
        key = (p.dst, p.dport, q.number, q.name + f"/{q.kind}")
        told = sorted(q.addresses)
        before = self.questions.setdefault(key, told) if len(self.questions) < 200_000 else told
        if told and before and told != before:
            f = Flow(p.dst, p.dport, p.src, 53, "UDP", p.at, p.at)
            self.tell(
                "look", "one DNS question got two different answers",
                f"{one_line(q.name)[:120]} was answered twice, with different addresses, to one question",
                "a second answer that comes first is how DNS is forged; two resolvers that both answer look the same",
                f,
            )  # fmt: skip
        return True

    # one connection

    def flow(self, f: Flow) -> None:
        local = ipaddress.ip_address(f.server).is_loopback
        if f.open:
            word, why = self.cluster.judged(f)
            if word:
                self.policy[word] += 1
                self.asked[self.cluster.who(f.server, f.first)][word] += 1
            if word == "denied":
                self.tell(
                    "critical", "a connection that the NetworkPolicies deny was made", why,
                    "find out whether the network plugin enforces NetworkPolicies on that node, and whether the policy "
                    "was changed since", f,
                )  # fmt: skip
            elif word == "unknown":
                self.notes[f"times a connection was not held to the policies: it {why}"] += 1
        elif not f.asked:
            self.notes["connections began before the capture, so who began them is not known"] += 1
            self._older(f)
        up, down = f.up.text(), f.down.text()
        if f.proto == "UDP":
            if f.sport == 443 and f.up.size:
                self.notes["QUIC connections were not looked into"] += 1
            self._out(f, "")
            return
        if len(up) < min(f.up.size, 512):
            self.gaps["connections whose beginning has a gap, so what they carried is not known"] += 1
        name = self._tls(f, up, down) if up[:1] == b"\x16" and up[1:2] == b"\x03" else self._clear(f, up, down, local)
        self._out(f, name)

    def _older(self, f: Flow) -> None:
        """Who began it is not known, so it is held to the policies from both ends."""
        if f.refused and not (f.up.size and f.down.size):
            return
        turned = Flow(f.server, f.sport, f.client, f.cport, f.proto, f.first, f.last)
        (a, why), (b, _) = self.cluster.judged(f), self.cluster.judged(turned)
        if a == b == "denied":
            self.policy["denied"] += 1
            self.asked[self.cluster.who(f.server, f.first)]["denied"] += 1
            self.tell(
                "medium", "a connection that is older than the capture is allowed by the NetworkPolicies in neither "
                "direction", why,
                "if it is also older than the policy, some network plugins leave it open: end it, and see whether it "
                "comes back", f,
            )  # fmt: skip
        elif "denied" in (a, b) or "unknown" in (a, b):
            self.policy["unknown"] += 1
            self.notes["times a connection was not held to the policies: it began before the capture"] += 1

    def _out(self, f: Flow, name: str) -> None:
        if not f.asked or not (f.answered or f.up.size) or _own(f.server) or f.server in self.cluster.services:
            return
        one = self.outside.setdefault(
            (self.cluster.who(f.client, f.first), f.server, f.sport),
            {"names": set(), "sent": 0, "received": 0, "times": []},
        )
        one["names"] |= {n for n in (name, self.names.get((f.client, f.server), "")) if n}
        one["sent"] += f.up.size
        one["received"] += f.down.size
        if len(one["times"]) < 10_000:
            one["times"].append(f.first)

    def _tls(self, f: Flow, up: bytes, down: bytes) -> str:
        first = next((b for k, b in _messages(_records(up)[0]) if k == 1), None)
        hello = client_hello(first) if first is not None else None
        if hello is None:
            self.gaps["TLS handshakes that are not whole in the capture"] += 1
            return ""
        if hello.ech:
            self.notes[
                "TLS clients sent the ECH extension, most of them as a dummy: the name may not be where they went"
            ] += 1
        if f.sport == 853:
            self.notes["times DNS went over TLS, so what was asked is not known"] += 1
        if f.sport in _MESH or any(x.startswith("istio") for x in hello.alpn) or hello.sni.startswith("outbound_"):
            self.notes["times a mesh carried it: who spoke inside and what was said is not known"] += 1
        if down[:1] == b"\x15" or not down:
            return hello.sni
        clear, whole = _records(down)
        chosen, seen = 0, False
        for kind, body in _messages(clear):
            if kind == 2:
                chosen = server_hello(body)
            elif kind == 11 and chosen and chosen < 0x0304:
                seen = True
                self._certificate(f, body, hello)
        if chosen and chosen < 0x0303:
            self.tell(
                "medium", f"{_TLS.get(chosen, 'an old SSL')} was agreed on",
                "both ends took a version that RFC 8996 took back in 2021" if chosen > 0x0300 else "SSL 3.0 is broken",
                "set TLS 1.2 as the lowest version at the server", f,
            )  # fmt: skip
        elif chosen == 0x0304:
            self.notes["times TLS 1.3 hid the certificate, so it was not looked at"] += 1
        elif chosen and not seen and not whole:
            self.gaps["TLS handshakes whose certificate is not whole in the capture"] += 1
        return hello.sni

    def _certificate(self, f: Flow, body: bytes, hello: Hello) -> None:
        try:
            n = int.from_bytes(body[3:6], "big")
            cert = x509.certificate(body[6 : 6 + n])
        except (x509.DerError, x509.Unsupported, IndexError, ValueError):
            self.notes["certificates are of a kind that is not read here"] += 1
            return
        if not cert.not_before <= f.first <= cert.not_after:
            day = _z(cert.not_after if f.first > cert.not_after else cert.not_before)
            self.tell(
                "medium", "a certificate was used outside its time",
                f"it {'ended' if f.first > cert.not_after else 'begins'} at {day}, and the client went on"
                if f.up.size > 600 else f"it {'ended' if f.first > cert.not_after else 'begins'} at {day}",
                "renew it, and see whether the client checks certificates at all", f,
            )  # fmt: skip

    def _clear(self, f: Flow, up: bytes, down: bytes, local: bool) -> str:
        host = ""
        for method, path, heads in _requests(up):
            host = host or _host(heads.get("host", ""))
            if not local and re.match(r"(?i)[a-z][a-z0-9+.-]*://[^/?#@]*:[^/?#@]+@", path):
                self.tell(
                    "high", "a password was sent in clear", f"in the address of {method} {_way(path)}",
                    "whoever is on the way has it: change it, and speak TLS there", f,
                )  # fmt: skip
            self._metadata(f, method, path, down)
            kind, _, value = heads.get("authorization", "").partition(" ")
            if value and kind.lower() in ("bearer", "basic", "token") and not local:
                who = _account(value)
                what = "service account token" if who else "password" if kind.lower() == "basic" else "token"
                where = one_line(_way(path))[:120]
                self.tell(
                    "high", f"a {what} was sent in clear",
                    f"in the Authorization header of {method} {where}" + (f"; it is of {one_line(who)}" if who else ""),
                    "whoever is on the way has it: replace it, and speak TLS there", f,
                )  # fmt: skip
        head = up[:4096]
        if (
            b'"mining.subscribe"' in head
            or b'"mining.authorize"' in head
            or (b'"method":"login"' in head.replace(b" ", b"") and b'"pass"' in head and b'"agent"' in head)
        ):
            self.tell(
                "critical", "a miner speaks to its pool", "the first line is Stratum, which only miners speak",
                "treat the pod as taken: kube-noob respond", f,
            )  # fmt: skip
        if not local:
            self._stores(f, up, down)
        return host

    def _metadata(self, f: Flow, method: str, path: str, down: bytes) -> None:
        if f.server not in _METADATA:
            return
        clean = one_line(_way(path))[:160]
        if _CREDENTIALS.search(path) and re.match(rb"HTTP/1\.[01] 200", down):
            self.tell(
                "high", "the cloud gave its credentials to who asked the metadata service",
                f"{method} {clean} was answered with 200; what was in the answer is not shown",
                "if this pod has no need of the node's cloud role, close 169.254.169.254 to it and give the role to a "
                "service account instead", f,
            )  # fmt: skip
        else:
            self.tell(
                "look",
                "the metadata service of the cloud was asked",
                f"{method} {clean}",
                "see whether this pod needs to",
                f,
            )

    def _stores(self, f: Flow, up: bytes, down: bytes) -> None:
        held = "whoever is on the way has it: change it, and require TLS at the server"
        clear = "require TLS at the server and at the client"
        if len(up) >= 8 and up[4:8] == b"\x00\x03\x00\x00" and 8 < int.from_bytes(up[:4], "big") < 10_000:
            # PostgreSQL, straight away without asking for TLS
            asks = down.startswith(b"R\x00\x00\x00\x08\x00\x00\x00\x03")
            if asks and b"p" in up[int.from_bytes(up[:4], "big") :][:1]:
                self.tell(
                    "high",
                    "a database password was sent in clear",
                    "PostgreSQL asked for the password itself, and got it",
                    held,
                    f,
                )
            else:
                self.tell("medium", "a database is spoken to in clear", "PostgreSQL, without TLS", clear, f)
        elif re.match(rb"\*\d+\r\n\$\d+\r\n", up):
            if re.match(rb"\*\d+\r\n\$4\r\n(?i:auth)\r\n", up) or re.search(rb"\r\n\$4\r\n(?i:auth)\r\n", up[:2048]):
                self.tell("high", "a database password was sent in clear", "Redis, with AUTH", held, f)
            else:
                self.tell("medium", "a database is spoken to in clear", "Redis, without TLS", clear, f)
        elif (
            len(down) > 10
            and down[3:5] == b"\x00\x0a"
            and re.match(rb"[\x20-\x7e]{3,60}\x00", down[5:70])
            and len(up) >= 8
            and up[3] == 1
        ):
            if not int.from_bytes(up[4:6], "little") & 0x0800:
                self.tell("medium", "a database is spoken to in clear", "MySQL, without TLS", clear, f)
        elif (
            len(up) > 16
            and int.from_bytes(up[12:16], "little") in (2013, 2004)
            and 16 < int.from_bytes(up[:4], "little") < 48_000_000
        ):
            self.tell("medium", "a database is spoken to in clear", "MongoDB, without TLS", clear, f)
        elif re.match(rb"(?i:user) [^\r\n]{1,200}\r\n(?s:.{0,200}?)(?i:pass) [^\r\n]+\r\n", up):
            self.tell("high", "a password was sent in clear", "FTP or POP3, with USER and PASS", held, f)
        elif re.search(rb"(?i:^|\r\n)auth (plain|login)", up[:2048]) and not re.search(
            rb"(?i:starttls)\r\n", up[:2048]
        ):
            self.tell("high", "a password was sent in clear", "SMTP, with AUTH", held, f)

    # all of them

    def end(self, flows: Sequence[Flow]) -> None:
        shut: dict[str, set[tuple[str, int]]] = defaultdict(set)
        first: dict[str, Flow] = {}
        for f in flows:
            if (
                f.proto == "TCP"
                and f.asked
                and (not f.answered or (f.refused and not f.down.size))
                and not ipaddress.ip_address(f.server).is_loopback
            ):
                shut[f.client].add((f.server, f.sport))
                first.setdefault(f.client, f)
        for client, doors in shut.items():
            if len(doors) >= _SCAN:
                f = first[client]
                one = Flow(client, 0, f.server, 0, "TCP", f.first, f.last)
                key = ("one address tried many doors that did not open", self.cluster.who(client, f.first), "")
                hosts, ports = {h for h, _ in doors}, {p for _, p in doors}
                many_ = f"{many(len(hosts), 'address', 'addresses')}, {many(len(ports), 'port')}"
                self.found[key] = _Found(
                    "medium",
                    key[0],
                    f"{len(doors)} different ones: {many_}",
                    "a scan looks like this, and so does a client whose servers are all gone",
                    key[1],
                    "",
                    one.first,
                    last=one.last,
                )
        for (client, parent), names in self.under.items():
            long = sum(len(n) - len(parent) for n in names) / max(len(names), 1)
            if len(names) >= _TUNNEL[0] and long >= _TUNNEL[1]:
                who = self.cluster.who(client, self.when.get(client, 0.0))
                key = ("many long names were asked for under one domain", who, parent)
                shown = one_line(parent)[:80]
                self.found[key] = _Found(
                    "look",
                    key[0],
                    f"{len(names)} different ones under {shown}, {long:.0f} characters long on average",
                    "data can leave through DNS in this way; antivirus and telemetry do the same for good reasons",
                    who,
                    shown,
                    0.0,
                )
        for ip, macs in self.macs.items():
            if len(macs) > 1:
                key = ("two network cards say that they have one address", ip, "")
                self.found[key] = _Found(
                    "look", key[0], f"{ip} is at {', '.join(sorted(macs)[:4])}",
                    "ARP spoofing looks like this, and so does an address that moves between two machines", ip, "", 0.0,
                )  # fmt: skip


def _even(times: list[float]) -> str:
    """How regular the beginnings are, as a number and with no word for it."""
    if len(times) < 8:
        return ""
    gaps = [b - a for a, b in pairwise(times) if b - a > 0.05]
    if len(gaps) < 7:
        return ""
    middle = sorted(gaps)[len(gaps) // 2]
    off = sorted(abs(g - middle) for g in gaps)[len(gaps) // 2]
    return f"every {middle:.0f} s, give or take {off:.1f}" if middle >= 1 and off <= middle * 0.1 else ""


def report(
    files: Iterable[tuple[str, BinaryIO]],
    objects: Iterable[Obj] = (),
    *,
    cni: str | None = None,
    accept: Sequence[str] = (),
) -> Obj:
    cluster = Cluster(objects, cni)
    reader, captures, flows = Reader(cluster), list[Capture](), list[Flow]()
    fingers: Counter[tuple[str, str]] = Counter()
    for where, f in files:
        cap, table = Capture(where), Table()
        captures.append(cap)
        for at, link, raw in frames(f, cap):
            if not cap.packets % 4096:
                limits.check_time("reading the packets", evidence=True)
            cap.packets += 1
            cap.first, cap.last = min(cap.first or at, at), max(cap.last, at)
            p = decode(at, link, raw, cap, lambda ip, mac: reader.macs[ip].add(mac))
            way = []
            while p is not None and p.carrier is not None:
                way.append(p)
                p = p.carrier
            for inner in reversed(way):
                # From the outside in, and no further than the first tunnel that is not the cluster's.
                if p is None or not cluster.carries(p):
                    reader.gaps["packets of tunnels that are not between nodes were not looked into"] += 1
                    break
                p = inner
            if p is not None and p.proto != "IPIP" and (reader.packet(p) or True):
                table.add(p)
        if table.over:
            reader.gaps[f"packets were left out, because there are more than {_FLOWS} connections"] += table.over
        flows += table.all()
    for one in flows:
        limits.check_time("reading the connections", evidence=True)
        reader.flow(one)
        up = one.up.text()
        if up[:2] == b"\x16\x03" and (
            h := next((client_hello(b) for k, b in _messages(_records(up)[0]) if k == 1), None)
        ):
            fingers[cluster.who(one.client, one.first), h.ja4] += 1
    reader.end(flows)
    gaps = [f"{n} {what}" for what, n in sorted(reader.gaps.items())]
    for cap in captures:
        if not cap.packets:
            gaps.append(f"{cap.where} has no packet in it")
        if cap.broken:
            gaps.append(f"{cap.where}: {cap.broken}")
        if cap.dropped:
            gaps.append(f"{cap.where}: the capture says that it lost {many(cap.dropped, 'packet')}")
        if cap.cut:
            gaps.append(
                f"{cap.where}: of {many(cap.cut, 'packet')} only the beginning was kept (tcpdump -s 0 keeps all)"
            )
        gaps += [f"{cap.where}: {n} {what}" for what, n in sorted(cap.unread.items())]
    notes = [f"{n} {what}" for what, n in sorted(reader.notes.items())]
    if any(cap.dropped is None for cap in captures):
        notes.append("whether packets were lost while it was taken is not in the file: tcpdump says it when it ends")
    if not cluster.any:
        notes.append("no objects were given (-f), so addresses have no names and no policy was asked")
    elif cluster.inv is None:
        notes.append("no NetworkPolicy is among the objects, so nothing was held to one")
    rows, used = [], set()
    for x in sorted(reader.found.values(), key=lambda x: (_LEVELS[x.level], x.first, x.who, x.to, x.title)):
        ident = hashlib.sha256(f"{x.title}|{x.who}|{x.to}".encode()).hexdigest()[:10]
        used.add(ident)
        rows.append(
            {
                "id": ident, "level": x.level, "what": x.title, "from": x.who, "to": x.to, "why": x.text, "do": x.do,
                "first": _z(x.first) if x.first else "", "times": x.times, "accepted": ident in accept,
            }
        )  # fmt: skip
    outside = [
        {
            "from": who, "to": f"{ip}:{port}", "names": sorted(one_line(n)[:200] for n in o["names"]),
            "connections": len(o["times"]),
            "sent": o["sent"], "received": o["received"], "regular": _even(sorted(o["times"])),
        }
        for (who, ip, port), o in reader.outside.items()
    ]  # fmt: skip
    return {
        "schema": "kube-noob/packets v1",
        "command": "posture packets",
        "captures": [
            {
                "file": c.where,
                "packets": c.packets,
                "from": _z(c.first),
                "to": _z(c.last),
                "lost": c.dropped,
                "cut": c.cut,
            }
            for c in captures
        ],
        "connections": len(flows),
        "heldToPolicies": dict(sorted(reader.policy.items())),
        "asked": {who: dict(sorted(n.items())) for who, n in sorted(reader.asked.items())},
        "findings": rows,
        "outside": sorted(outside, key=lambda o: (-o["sent"], o["from"], o["to"])),
        "tlsClients": [{"from": w, "ja4": j, "connections": n} for (w, j), n in sorted(fingers.items())],
        "notDetermined": gaps,
        "notes": notes,
        "unused": sorted(set(accept) - used),
        "limits": LIMITS,
    }


def exit_code(r: Obj) -> int:
    if any(x["level"] != "look" and not x["accepted"] for x in r["findings"]):
        return 1
    return 5 if r["notDetermined"] or r["unused"] else 0


def _bytes(n: int) -> str:
    return f"{n} B" if n < 1024 else f"{n / 1024:.0f} KiB" if n < 1 << 20 else f"{n / (1 << 20):.1f} MiB"


def text(r: Obj, most: int = 15) -> str:
    bad = [x for x in r["findings"] if x["level"] != "look" and not x["accepted"]]
    look = [x for x in r["findings"] if x["level"] == "look" and not x["accepted"]]
    out = [
        f"{many(len(bad), 'thing')} to act on in {many(r['connections'], 'connection')}"
        if bad
        else f"Nothing to act on was seen in {many(r['connections'], 'connection')}. That is about these packets only.",
    ]
    for c in r["captures"]:
        out.append(f"  {c['file']}: {many(c['packets'], 'packet')}, {c['from']} to {c['to']}")
    for x in [*bad, *look]:
        out += [
            "",
            f"{x['level'].upper():8} {x['what']}  [{x['id']}]",
            f"         {x['from']}" + (f" -> {x['to']}" if x["to"] else ""),
        ]
        out.append(f"         {x['why']}" + (f" ({x['times']} times)" if x["times"] > 1 else ""))
        out.append(f"         Do: {x['do']}")
    if any(x["accepted"] for x in r["findings"]):
        out += ["", "Accepted: " + ", ".join(x["id"] for x in r["findings"] if x["accepted"])]
    if r["heldToPolicies"]:
        out += ["", "Held to the NetworkPolicies: " + ", ".join(f"{n} {w}" for w, n in r["heldToPolicies"].items())]
    if r["outside"]:
        out += ["", "What left for the internet, most first:"]
        for o in r["outside"][:most]:
            name = f" ({', '.join(o['names'][:3])})" if o["names"] else " (no name was seen for it)"
            out.append(
                f"  {o['from']} -> {o['to']}{name}: {_bytes(o['sent'])} out, {_bytes(o['received'])} in, "
                f"{many(o['connections'], 'connection')}" + (f", {o['regular']}" if o["regular"] else "")
            )
        if len(r["outside"]) > most:
            out.append(f"  and {len(r['outside']) - most} more, all in --format json")
    for title, key in (("Not determined:", "notDetermined"), ("Said to be complete:", "notes")):
        if r[key]:
            out += ["", title, *(f"  - {x}" for x in r[key])]
    if r["unused"]:
        out += ["", "--accept names what is not here: " + ", ".join(r["unused"])]
    return "\n".join([*out, "", *(f"Limit: {x}" for x in r["limits"])])
