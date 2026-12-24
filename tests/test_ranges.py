"""What NetworkPolicies allow by address, as sets (G628)."""

from __future__ import annotations

import ipaddress
import random
from typing import Any

import pytest

from kube_noob import ranges

Obj = dict[str, Any]


def test_the_sets_are_what_asking_each_address_says() -> None:
    rnd = random.Random(7)

    def side() -> list[Obj]:
        out = []
        for _ in range(rnd.randint(0, 3)):
            rule: Obj = {}
            if rnd.random() < 0.9:
                rule["to"] = [{"ipBlock": {"cidr": f"10.0.0.{rnd.randrange(0, 32)}/{rnd.randint(27, 32)}",
                                           "except": [f"10.0.0.{rnd.randrange(0, 32)}/{rnd.randint(29, 32)}"]}}
                              for _ in range(rnd.randint(1, 3))]  # fmt: skip
            if rnd.random() < 0.8:
                at = rnd.randint(1, 9)
                rule["ports"] = [
                    {"port": at, "endPort": at + rnd.randint(0, 4), "protocol": rnd.choice(["TCP", "UDP"])}
                ]
            out.append({"spec": {"egress": [rule]}})
        return out

    def lets(policies: list[Obj], ip: Any, port: int, protocol: str) -> bool:
        for rule in (r for p in policies for r in p["spec"]["egress"]):
            blocks = [x["ipBlock"] for x in rule.get("to", [])]
            here = not blocks or any(ip in ranges.network(b["cidr"]) and ip not in ranges.network(b["except"][0])
                                     for b in blocks)  # fmt: skip
            if here and (not rule.get("ports") or any(
                p["protocol"] == protocol and p["port"] <= port <= p["endPort"] for p in rule["ports"]
            )):  # fmt: skip
                return True
        return False

    for _ in range(150):
        before, after = side(), side()
        found = ranges.lost(*(ranges.rules(s, "Egress", {}) for s in (before, after)))
        for ip in map(ipaddress.ip_address, [*(f"10.0.0.{i}" for i in range(34)), "192.0.2.1"]):
            for port in (*range(1, 15), 65535):
                for protocol in ("TCP", "UDP", "SCTP"):
                    want = lets(before, ip, port, protocol) and not lets(after, ip, port, protocol)
                    assert any(s.protocol == protocol and s.holds(str(ip), port) for s in found) is want


def test_ranges_are_read_as_the_api_server_reads_them() -> None:
    assert str(ranges.network("010.001.0.0/16")) == "10.1.0.0/16" and str(ranges.network("0.0.0.0/0")) == "0.0.0.0/0"
    assert str(ranges.network("fd00::1/64")) == "fd00::/64"
    for bad in ("10.0.0.1", "x/8", "10.0.0.0/33", None):
        with pytest.raises(ValueError, match=r"."):
            ranges.network(bad)


def test_the_words() -> None:
    def rule(cidr: str, **more: Any) -> Obj:
        return {"spec": {"egress": [{"to": [{"ipBlock": {"cidr": cidr, **more}}]}]}}

    def lost(before: list[Obj] | None, after: list[Obj]) -> str:
        one = ranges.EVERYTHING if before is None else ranges.rules(before, "Egress", {})
        return ranges.words(ranges.lost(one, ranges.rules(after, "Egress", {})))

    assert lost(None, []) == "any address on every port"
    assert lost(None, [rule("192.168.0.0/16")]).startswith("any address but 192.168.0.0/16 on every port; any IPv6")
    assert (
        lost([rule("10.0.0.0/8")], [rule("10.0.0.0/8", **{"except": ["10.9.0.0/16"]})]) == "10.9.0.0/16 on every port"
    )
    assert lost([rule("10.0.0.0/8")], [rule("10.0.0.0/8")]) == ""
