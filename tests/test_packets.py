# ruff: noqa: E501 -- packets, manifests and what a node prints are clearer on one line
"""`posture packets` (G705): what a capture shows, what it cannot, and what must never be printed."""

from __future__ import annotations

import base64
import io
import json
import struct
import time
from typing import Any

import pytest

from kube_noob import packets as P
from kube_noob.cli import main
from tests import bounds

WEB, DB, META = "10.0.0.2", "10.0.0.3", "169.254.169.254"
T0 = 1_798_740_000.0  # 2026-12-31T18:00:00Z


def ip4(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def ether(src: str, dst: str, proto: int, body: bytes) -> bytes:
    head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0, ip4(src), ip4(dst))
    return b"\2" * 12 + b"\x08\x00" + head + body


class Wire:
    def __init__(self) -> None:
        self.rows: list[tuple[float, bytes]] = []
        self.at, self.port = T0, 40000

    def put(self, raw: bytes) -> None:
        self.at += 0.001
        self.rows.append((self.at, raw))

    def tcp(self, src: str, dst: str, port: int, up: bytes = b"", down: bytes = b"", *, opens: bool = True) -> None:
        self.port += 1
        me = self.port

        def seg(a: str, b: str, sp: int, dp: int, seq: int, flags: int, data: bytes = b"") -> None:
            self.put(ether(a, b, 6, struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 0x50, flags, 1000, 0, 0) + data))

        seg(src, dst, me, port, 100, 2)
        if not opens:
            seg(dst, src, port, me, 0, 0x14)
            return
        seg(dst, src, port, me, 900, 0x12)
        seg(src, dst, me, port, 101, 0x10)
        for i in range(0, len(up), 1000):
            seg(src, dst, me, port, 101 + i, 0x18, up[i : i + 1000])
        for i in range(0, len(down), 1000):
            seg(dst, src, port, me, 901 + i, 0x18, down[i : i + 1000])

    def udp(self, src: str, dst: str, sp: int, dp: int, data: bytes) -> None:
        self.put(ether(src, dst, 17, struct.pack(">HHHH", sp, dp, 8 + len(data), 0) + data))

    def pcap(self, snap: int = 1 << 18) -> bytes:
        out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, 1)
        for at, raw in self.rows:
            out += struct.pack("<IIII", int(at), int(at % 1 * 1e6), min(len(raw), snap), len(raw)) + raw[:snap]
        return out


def pod(name: str, ip: str, app: str, start: str = "2026-01-01T00:00:00Z", **spec: Any) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "shop", "labels": {"app": app}},
        "spec": {"containers": [{"name": "c", "image": "i"}], **spec},
        "status": {"phase": "Running", "podIP": ip, "startTime": start},
    }


POLICY = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "db", "namespace": "shop", "creationTimestamp": "2026-01-01T00:00:00Z"},
    "spec": {
        "podSelector": {"matchLabels": {"app": "db"}},
        "policyTypes": ["Ingress"],
        "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "web"}}}], "ports": [{"port": 5432}]}],
    },
}
CLUSTER = [
    {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}},
    pod("web-0", WEB, "web"),
    pod("db-0", DB, "db"),
    POLICY,
]


def ask(w: Wire | bytes, objects: list[dict[str, Any]] | None = None, **more: Any) -> dict[str, Any]:
    raw = w if isinstance(w, bytes) else w.pcap()
    return P.report([("x.pcap", io.BytesIO(raw))], CLUSTER if objects is None else objects, **more)


def whats(r: dict[str, Any]) -> list[str]:
    return [x["what"] for x in r["findings"]]


def hello(sni: str, *, ech: bool = False) -> bytes:
    def ext(kind: int, body: bytes) -> bytes:
        return struct.pack(">HH", kind, len(body)) + body

    name = sni.encode()
    held = ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name) + ext(16, b"\0\x03\x02h2")
    held += ext(43, b"\x02\x03\x04") + ext(13, b"\0\x04\x04\x03\x08\x04") + (ext(0xFE0D, b"\0") if ech else b"")
    body = b"\x03\x03" + b"r" * 32 + b"\0" + b"\0\x04\x13\x01\x13\x02" + b"\x01\0" + struct.pack(">H", len(held)) + held
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(shake)) + shake


def server(version: int) -> bytes:
    held = struct.pack(">HHH", 43, 2, version) if version == 0x0304 else b""
    said = 0x0303 if version == 0x0304 else version
    body = struct.pack(">H", said) + b"s" * 32 + b"\0" + b"\x13\x01\0" + struct.pack(">H", len(held)) + held
    shake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(shake)) + shake


def test_a_connection_that_the_policies_deny_and_that_was_made_is_the_first_thing_said() -> None:
    w = Wire()
    w.tcp(WEB, DB, 6379, b"x", b"y")
    w.tcp(WEB, DB, 5432, b"x", b"y")
    r = ask(w)
    assert r["findings"][0]["what"] == "a connection that the NetworkPolicies deny was made"
    assert r["findings"][0]["to"] == "pod shop/db-0:6379" and r["heldToPolicies"] == {"allowed": 1, "denied": 1}
    assert P.exit_code(r) == 1


def test_a_denied_connection_that_did_not_open_is_the_policy_at_work() -> None:
    w = Wire()
    w.tcp(WEB, DB, 6379, opens=False)
    r = ask(w)
    assert not r["findings"] and not r["heldToPolicies"] and P.exit_code(r) == 0


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ([pod("db-0", DB, "db", "2026-12-31T23:00:00Z")], "no object names"),  # it had the address only later
        ([pod("db-0", DB, "db"), pod("db-9", DB, "db")], "no object names"),  # two had it
        ([pod("db-0", DB, "db", hostNetwork=True)], "no object names"),
    ],
)
def test_an_address_is_a_pods_only_when_it_is_sure(change: list[dict[str, Any]], why: str) -> None:
    w = Wire()
    w.tcp(WEB, DB, 6379, b"x", b"y")
    r = ask(w, [CLUSTER[0], CLUSTER[1], POLICY, *change])
    assert "denied" not in r["heldToPolicies"] and any(why in n for n in r["notes"])


def test_a_policy_that_is_newer_than_the_packets_decides_nothing() -> None:
    w = Wire()
    w.tcp(WEB, DB, 6379, b"x", b"y")
    new = {**POLICY, "metadata": {**POLICY["metadata"], "creationTimestamp": "2027-01-01T00:00:00Z"}}  # type: ignore[dict-item]
    assert ask(w, [*CLUSTER[:3], new])["heldToPolicies"] == {"unknown": 1}


def test_a_service_address_is_not_guessed_through() -> None:
    w = Wire()
    w.tcp(WEB, "10.96.0.5", 6379, b"x", b"y")
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "db", "namespace": "shop"}, "spec": {"clusterIP": "10.96.0.5"}}  # fmt: skip
    r = ask(w, [*CLUSTER, svc])
    assert r["heldToPolicies"] == {"unknown": 1} and any("went to a Service" in n for n in r["notes"])


def test_secrets_are_found_and_never_printed() -> None:
    body = base64.urlsafe_b64encode(json.dumps({"sub": "system:serviceaccount:shop:web"}).encode()).decode().rstrip("=")
    w = Wire()
    w.tcp(
        WEB,
        DB,
        8080,
        f"GET /a?key=QUERYSECRET HTTP/1.1\r\nHost: db\r\nAuthorization: Bearer aaa.{body}.SIGNATURE\r\n\r\n".encode(),
    )
    w.tcp(WEB, DB, 8080, b"GET / HTTP/1.1\r\nAuthorization: Basic Ym9iOmh1bnRlcjI=\r\n\r\n")
    w.tcp(WEB, DB, 6379, b"*2\r\n$4\r\nAUTH\r\n$7\r\nhunter2\r\n", b"+OK\r\n")
    start = struct.pack(">II", 16, 0x00030000) + b"user\0me\0"
    w.tcp(WEB, DB, 5432, start + b"p\0\0\0\x0chunter2\0", b"R\0\0\0\x08\0\0\0\x03")
    w.tcp(
        WEB,
        META,
        80,
        b"GET /latest/meta-data/iam/security-credentials/node HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\nTOPSECRET",
    )
    r = ask(w, CLUSTER[:3])
    assert {
        "a service account token was sent in clear", "a password was sent in clear", "a database password was sent in clear",
        "the cloud gave its credentials to who asked the metadata service",
    } <= set(whats(r))  # fmt: skip
    assert "system:serviceaccount:shop:web" in json.dumps(r)
    for text in (json.dumps(r), P.text(r)):
        assert not any(s in text for s in ("QUERYSECRET", "SIGNATURE", "hunter2", "Ym9i", "TOPSECRET", body))


def test_metadata_that_was_refused_is_no_finding() -> None:
    w = Wire()
    w.tcp(
        WEB,
        META,
        80,
        b"GET /latest/meta-data/iam/security-credentials/node HTTP/1.1\r\n\r\n",
        b"HTTP/1.1 401 No\r\n\r\n",
    )
    r = ask(w)
    assert [x["level"] for x in r["findings"]] == ["look"] and P.exit_code(r) == 0


def test_old_tls_a_hidden_certificate_a_mesh_and_ech() -> None:
    w = Wire()
    w.tcp(WEB, DB, 5432, hello("db.shop.svc"), server(0x0302))
    w.tcp(WEB, DB, 5432, hello("db.shop.svc", ech=True), server(0x0304))
    w.tcp(WEB, DB, 5432, hello("outbound_.5432_._.db.shop.svc.cluster.local"), server(0x0304))
    r = ask(w)
    assert whats(r) == ["TLS 1.1 was agreed on"]
    notes = " ".join(r["notes"])
    assert "2 times TLS 1.3 hid" in notes and "ECH" in notes and "a mesh carried it" in notes
    assert r["tlsClients"][0]["ja4"].startswith("t13d020")


def test_ja4_is_what_its_authors_say() -> None:
    # The two sums in FoxIO's own description of JA4, for a Chrome.
    assert P._twelve("002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9") == "8daaf6152771"
    signs = "0403,0804,0401,0503,0805,0501,0806,0601"
    kinds = "0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"
    assert P._twelve(f"{kinds}_{signs}") == "e5627efa2ab1"


def question(name: str, answer: str = "") -> bytes:
    asked = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0\0\1\0\1"
    head = struct.pack(">HHHHHH", 7, 0x8180 if answer else 0x100, 1, bool(answer), 0, 0)
    return head + asked + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + ip4(answer) if answer else b"")


def test_names_come_with_what_left_the_cluster_and_long_ones_are_only_a_number() -> None:
    w = Wire()
    w.udp(WEB, "10.96.0.10", 5000, 53, question("api.example.com"))
    w.udp("10.96.0.10", WEB, 53, 5000, question("api.example.com", "8.8.4.4"))
    w.tcp(WEB, "8.8.4.4", 443, hello("api.example.com"), server(0x0304))
    for i in range(70):
        w.udp(WEB, "10.96.0.10", 5001 + i, 53, question(f"{i:048x}.t.evil.example"))
    r = ask(w)
    assert r["outside"][0]["names"] == ["api.example.com"] and r["outside"][0]["to"] == "8.8.4.4:443"
    assert [(x["what"], x["level"]) for x in r["findings"]] == [
        ("many long names were asked for under one domain", "look")
    ]
    assert P.exit_code(r) == 0


def test_a_scan_and_a_miner() -> None:
    w = Wire()
    for p in range(1000, 1025):
        w.tcp(WEB, DB, p, opens=False)
    w.tcp(WEB, "8.8.4.4", 3333, b'{"id":1,"method":"mining.subscribe","params":[]}\n')
    assert whats(ask(w)) == ["a miner speaks to its pool", "one address tried many doors that did not open"]


def test_what_was_cut_lost_or_not_whole_is_never_a_quiet_answer() -> None:
    w = Wire()
    w.tcp(WEB, DB, 5432, b"GET / HTTP/1.1\r\n" + b"a" * 900, b"y")
    assert P.exit_code(ask(w)) == 0
    assert P.exit_code(ask(w.pcap(snap=80))) == 5
    assert P.exit_code(ask(w.pcap()[:-20])) == 5
    assert P.exit_code(ask(Wire())) == 5
    other = bytearray(w.pcap())
    other[20] = 200  # a link type nobody here reads
    r = ask(bytes(other))
    assert P.exit_code(r) == 5 and "link type 200" in " ".join(r["notDetermined"])
    with pytest.raises(P.NotCapture):
        ask(b"not a capture at all")


def test_a_packet_that_was_sent_twice_counts_once() -> None:
    w = Wire()
    w.tcp(WEB, "8.8.4.4", 80, b"a" * 500)
    w.rows += [(at + 1, raw) for at, raw in w.rows[-1:]]
    assert ask(w)["outside"][0]["sent"] == 500


def test_the_command_reads_stdin_and_an_accepted_one_is_not_counted(
    tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    w = Wire()
    w.tcp(WEB, DB, 6379, b"*1\r\n$4\r\nPING\r\n", b"+PONG\r\n")
    f = tmp_path / "x.pcap"
    f.write_bytes(w.pcap())
    assert main(["posture", "packets", str(f), "--format", "json"]) == 1
    ident = json.loads(capsys.readouterr().out)["findings"][0]["id"]
    assert main(["posture", "packets", str(f), "--accept", ident]) == 0
    assert main(["posture", "packets", str(f), "--accept", "nothing"]) == 1
    (tmp_path / "bad").write_text("hello")
    assert main(["posture", "packets", str(tmp_path / "bad")]) == 2


def raw(src: str, dst: str, sp: int, dp: int, seq: int, flags: int, data: bytes = b"") -> bytes:
    return ether(src, dst, 6, struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 0x50, flags, 1000, 0, 0) + data)


@pytest.mark.parametrize(
    "rest",
    [
        [(DB, WEB, 6379, 40001, 901, 0x18, b"world")],  # the answer to the first packet was lost
        [(WEB, DB, 40001, 6379, 101, 0x18, b"hello")],  # only one way was captured
        [(WEB, DB, 40001, 6379, 101, 0x10, b"")],
    ],
)
def test_one_lost_packet_does_not_hide_a_denied_connection(rest: list[Any]) -> None:
    w = Wire()
    w.put(raw(WEB, DB, 40001, 6379, 100, 2))
    for x in rest:
        w.put(raw(*x))
    assert "a connection that the NetworkPolicies deny was made" in whats(ask(w))


def test_the_beginning_is_found_when_it_comes_second_and_missed_aloud_when_it_does_not_come() -> None:
    head = b"GET /x HTTP/1.1\r\nHost: a\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
    for opened in (True, False):
        w = Wire()
        if opened:
            w.put(raw(WEB, DB, 40001, 5432, 100, 2))
            w.put(raw(DB, WEB, 5432, 40001, 900, 0x12))
        w.put(raw(WEB, DB, 40001, 5432, 111, 0x18, head[10:]))
        w.put(raw(WEB, DB, 40001, 5432, 101, 0x18, head[:10]))
        assert "a password was sent in clear" in whats(ask(w)), opened
    w = Wire()
    w.put(raw(WEB, DB, 40001, 5432, 100, 2))
    w.put(raw(DB, WEB, 5432, 40001, 900, 0x12))
    w.put(raw(WEB, DB, 40001, 5432, 111, 0x18, head[10:]))
    r = ask(w)
    assert any("beginning has a gap" in x for x in r["notDetermined"]) and P.exit_code(r) == 5


def test_a_secret_in_a_path_or_an_address_is_not_printed() -> None:
    w = Wire()
    auth = b"\r\nAuthorization: Bearer abc\r\n\r\n"
    w.tcp(WEB, "8.8.8.8", 80, b"POST /bot7712345678:AAH-SECRETTOKEN/sendMessage HTTP/1.1\r\nHost: api.example" + auth)
    w.tcp(
        WEB,
        "8.8.4.4",
        80,
        b"GET http://admin:hunter2@internal.example/x HTTP/1.1\r\nHost: admin:hunter2@internal.example" + auth,
    )
    w.tcp(WEB, DB, 5432, b"GET /api/v1/namespaces/shop/secrets/db-0 HTTP/1.1\r\nHost: k" + auth)
    r = ask(w)
    told = json.dumps(r) + P.text(r)
    assert not any(x in told for x in ("SECRETTOKEN", "7712345678", "hunter2", "admin"))
    assert "POST /(not shown)/sendMessage" in told and "/api/v1/namespaces/shop/secrets/db-0" in told
    assert "a password was sent in clear" in whats(r) and "internal.example" in told


def vxlan(inner: bytes) -> bytes:
    return b"\x08\0\0\0\0\0\x01\0" + inner


def test_a_pod_cannot_put_words_into_the_mouth_of_another_with_a_tunnel_of_its_own() -> None:
    inner = [raw(DB, WEB, 40001, 22, 100, 2), raw(WEB, DB, 22, 40001, 900, 0x12)]
    shut = json.loads(
        json.dumps(POLICY).replace('"app": "db"', '"app": "web"').replace('"name": "db"', '"name": "web"')
    )
    for src, dst in ((WEB, "1.2.3.4"), (WEB, "10.0.0.9"), ("192.168.1.1", "1.2.3.4")):
        w = Wire()
        for x in inner:
            w.udp(src, dst, 50000, 4789, vxlan(x))
        r = ask(w, [*CLUSTER, shut])
        assert not r["findings"] and any("tunnels" in x for x in r["notDetermined"]) and P.exit_code(r) == 5
    w = Wire()
    for x in inner:
        w.udp("192.168.1.1", "192.168.1.2", 50000, 4789, vxlan(x))
    assert "a connection that the NetworkPolicies deny was made" in whats(ask(w, [*CLUSTER, shut]))


def test_an_answer_that_comes_first_is_not_taken_for_a_question() -> None:
    allow = json.loads(json.dumps(POLICY))
    allow["spec"]["ingress"][0]["ports"] = [{"port": 8125, "protocol": "UDP"}]
    shut = json.loads(
        json.dumps(POLICY).replace('"app": "db"', '"app": "web"').replace('"name": "db"', '"name": "web"')
    )
    objects = [*CLUSTER[:3], allow, shut]
    w = Wire()
    w.udp(DB, WEB, 8125, 40555, b"answer")
    w.udp(WEB, DB, 40555, 8125, b"again")
    r = ask(w, objects)
    assert not r["findings"] and any("began before the capture" in x for x in r["notes"])
    # The same ports, and no direction in which it would be allowed.
    w = Wire()
    w.udp(DB, WEB, 9999, 40555, b"answer")
    assert "allowed by the NetworkPolicies in neither direction" in whats(ask(w, objects))[0]


def test_many_false_beginnings_do_not_take_minutes() -> None:
    data = b"\r\nGET x" * 200_000
    took = time.perf_counter()
    assert not list(P._requests(data[:80_000]))
    took = time.perf_counter() - took
    with bounds.bounded(bounds.LINEAR, honest_seconds=max(took * 20, 0.05), guards="each looks only for the next head"):
        assert not list(P._requests(data))


def test_a_token_that_is_nested_without_end_is_no_token() -> None:
    body = base64.urlsafe_b64encode(b'{"sub":' + b"[" * 100_000).decode()
    assert P._account(f"a.{body}.b") == ""
