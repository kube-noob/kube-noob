"""What NetworkPolicies allow by address, as sets, so that before and after can be compared (G628).

A policy change is asked about pods one pair at a time, because there are only so many. Addresses are not like that: a
range that lost its last bit, a port range that ends earlier or an exception that grew closes something no sample shows.
So the rules of both sides become sets of addresses for each stretch of ports, and what is in the one and not in the
other is what closed.
"""

from __future__ import annotations

import bisect
import functools
import ipaddress
import itertools
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

Obj = dict[str, Any]
Span = tuple[int, int]  # addresses as numbers, both ends in it

PROTOCOLS = ("TCP", "UDP", "SCTP")
_ALL = {4: [(0, 2**32 - 1)], 6: [(0, 2**128 - 1)]}
_PORTS = (1, 65535)


@dataclass(frozen=True)
class Stretch:
    """The addresses of one family that go with some ports of one protocol."""

    family: int
    protocol: str
    first: int
    last: int
    spans: tuple[Span, ...]

    def holds(self, address: str, port: int) -> bool:
        ip = ipaddress.ip_address(address)
        return (
            ip.version == self.family
            and self.first <= port <= self.last
            and any(a <= int(ip) <= b for a, b in self.spans)
        )

    @property
    def everywhere(self) -> bool:
        return list(self.spans) == _ALL[self.family]

    @property
    def where(self) -> str:
        """The addresses in words, by what they are or by the little that is not among them."""
        if self.everywhere:
            return "any address" if self.family == 4 else "any IPv6 address"
        few = self.cidrs(3)
        other = tuple(_minus(_ALL[self.family], [*self.spans]))
        rest = Stretch(self.family, self.protocol, self.first, self.last, other).cidrs(3)
        if few[-1] == "..." and rest[-1] != "...":
            return f"any {'IPv6 ' if self.family == 6 else ''}address but {', '.join(rest)}"
        return ", ".join(few)

    def cidrs(self, most: int) -> list[str]:
        make: Any = ipaddress.IPv4Address if self.family == 4 else ipaddress.IPv6Address
        out: list[str] = []
        for a, b in self.spans:
            for net in ipaddress.summarize_address_range(make(a), make(b)):
                if len(out) == most:
                    return [*out, "..."]
                out.append(str(net))
        return out


def network(text: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A range as the API server reads it: it still takes 010.1.0.0/16 from a policy that was made with it."""
    return _network(str(text))


@functools.lru_cache(maxsize=20_000)
def _network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    if "/" not in cidr:
        raise ValueError("a range needs a prefix length")
    if ":" not in cidr:
        address, _, length = cidr.partition("/")
        cidr = re.sub(r"(?<!\d)0+(?=\d)", "", address) + "/" + length
    return ipaddress.ip_network(cidr, strict=False)


def _merge(spans: Iterable[Span]) -> list[Span]:
    out: list[Span] = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def _minus(one: list[Span], other: list[Span]) -> list[Span]:
    """What is in one and not in the other; both are merged."""
    out: list[Span] = []
    j = 0
    for a, b in one:
        while j < len(other) and other[j][1] < a:
            j += 1
        k, at = j, a
        while k < len(other) and other[k][0] <= b:
            if other[k][0] > at:
                out.append((at, other[k][0] - 1))
            at = other[k][1] + 1
            k += 1
        if at <= b:
            out.append((at, b))
    return out


@dataclass
class Rule:
    """The addresses one rule lets through, and on which ports."""

    where: dict[int, list[Span]]
    ports: list[tuple[str, int, int]]

    def names(self, port: int, protocol: str) -> bool:
        return any(p == protocol and a <= port <= b for p, a, b in self.ports)

    def holds(self, address: str) -> bool:
        ip = ipaddress.ip_address(address)
        spans = self.where[ip.version]
        at = bisect.bisect_right(spans, int(ip), key=lambda s: s[0])
        return at > 0 and int(ip) <= spans[at - 1][1]


EVERYTHING = [Rule(_ALL, [(p, *_PORTS) for p in PROTOCOLS])]


def rules(policies: Iterable[Obj], way: str, named: dict[tuple[str, str], int]) -> list[Rule]:
    """The rules of the policies that speak of addresses. ``named`` holds the ports of the pod they select, for Ingress;
    a named port means nothing for an address."""
    out = []
    for p in policies:
        for rule in (p.get("spec") or {}).get(way.lower()) or []:
            peers = rule.get("to" if way == "Egress" else "from") or []
            where: dict[int, list[Span]] = {4: [], 6: []}
            if not peers:
                where = _ALL
            for block in (x["ipBlock"] for x in peers if isinstance(x.get("ipBlock"), dict)):
                net = network(block.get("cidr"))
                span = [(int(net.network_address), int(net.broadcast_address))]
                less = [network(x) for x in block.get("except") or []]
                cut = _merge((int(x.network_address), int(x.broadcast_address)) for x in less)
                where[net.version] += _minus(span, cut)
            where = {f: _merge(s) for f, s in where.items()}
            if where[4] or where[6]:
                out.append(Rule(where, ports(rule.get("ports"), named if way == "Ingress" else {})))
    return out


def ports(given: Any, named: dict[tuple[str, str], int]) -> list[tuple[str, int, int]]:
    if not given:
        return [(p, *_PORTS) for p in PROTOCOLS]
    out = []
    for p in given:
        protocol, port = str(p.get("protocol") or "TCP").upper(), p.get("port")
        if port is None:
            out.append((protocol, *_PORTS))
            continue
        first = named.get((str(port), protocol)) if isinstance(port, str) and not port.isdigit() else int(port)
        if first is not None:
            out.append((protocol, first, int(p.get("endPort") or first)))
    return out


def lost(before: list[Rule], after: list[Rule]) -> list[Stretch]:
    """What the rules before let through and those after do not."""
    out: list[Stretch] = []
    for family in (4, 6):
        for protocol in PROTOCOLS:
            sides = [
                [(a, b, r.where[family]) for r in side for x, a, b in r.ports if x == protocol and r.where[family]]
                for side in (before, after)
            ]
            cuts = sorted({c for side in sides for a, b, _ in side for c in (a, b + 1)})
            for first, then in itertools.pairwise(cuts):
                was, now = (_merge(s for a, b, held in side if a <= first <= b for s in held) for side in sides)
                gone = tuple(_minus(was, now))
                if not gone:
                    continue
                if out and (out[-1].family, out[-1].protocol, out[-1].last + 1, out[-1].spans) == (
                    family, protocol, first, gone,
                ):  # fmt: skip
                    out[-1] = Stretch(family, protocol, out[-1].first, then - 1, gone)
                else:
                    out.append(Stretch(family, protocol, first, then - 1, gone))
    return out


def words(stretches: list[Stretch], most: int = 3) -> str:
    """Addresses and ports in one phrase: any address on TCP 1-442, 10.1.0.0/16 on every port."""
    by: dict[tuple[int, tuple[Span, ...]], dict[str, list[Span]]] = {}
    for s in stretches:
        by.setdefault((s.family, s.spans), {}).setdefault(s.protocol, []).append((s.first, s.last))
    parts: list[str] = []
    for (family, spans), held in by.items():
        where = Stretch(family, "TCP", 1, 1, spans).where
        alike = {tuple(v) for v in held.values()}
        if len(alike) == 1 and set(held) == set(PROTOCOLS):
            only = next(iter(alike))
            ports = "every port" if only == (_PORTS,) else f"port {_numbers([*only])}"
        else:
            ports = ", ".join(f"{p} {_numbers(v)}" if v != [_PORTS] else f"every {p} port" for p, v in held.items())
        parts.append(f"{where} on {ports}")
    if "any address" in {p.partition(" on ")[0] for p in parts}:
        said = {p.partition(" on ")[2] for p in parts if p.startswith("any address on ")}
        parts = [p for p in parts if not (p.startswith("any IPv6 address on ") and p.partition(" on ")[2] in said)]
    more = len(parts) - most
    return "; ".join(parts[:most]) + (f"; and {more} more" if more > 0 else "")


def _numbers(ports: list[Span]) -> str:
    said = [str(a) if a == b else f"{a}-{b}" for a, b in ports[:4]]
    return ", ".join(said) + (" and more" if len(ports) > 4 else "")
