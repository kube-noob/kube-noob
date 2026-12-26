"""`posture tokens` (G677): the way of each token from its maker to its users, by the numbers in the audit log.

The events are shaped like those of a real API server (scripts/token_kind_test.py printed them on 1.33 and 1.37)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, tokens
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
KEY = "authentication.kubernetes.io/"
NODES = {"n1": "172.18.0.2", "n2": "172.18.0.4"}


def pod(name: str, node: str, ip: str, account: str = "web", made: str = "2026-12-01T00:00:00Z", **spec: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": name, "namespace": "shop", "uid": f"uid-{name}", "creationTimestamp": made},
        "spec": {"nodeName": node, "serviceAccountName": account, "containers": [{"name": "c", "image": "i"}], **spec},
        "status": {"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}]}}  # fmt: skip


def cluster() -> list[Obj]:
    nodes = [{"apiVersion": "v1", "kind": "Node", "metadata": {"name": n}, "status": {
        "addresses": [{"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": n}]}}
        for n, ip in NODES.items()]  # fmt: skip
    accounts = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": "shop"}}
                for n in ("web", "reader", "maker")]  # fmt: skip
    rbac = "rbac.authorization.k8s.io"
    role = {"apiVersion": f"{rbac}/v1", "kind": "Role", "metadata": {"name": "r", "namespace": "shop"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]}  # fmt: skip
    gives = {"apiVersion": f"{rbac}/v1", "kind": "RoleBinding", "metadata": {"name": "r", "namespace": "shop"},
             "roleRef": {"apiGroup": rbac, "kind": "Role", "name": "r"},
             "subjects": [{"kind": "ServiceAccount", "name": "reader", "namespace": "shop"}]}  # fmt: skip
    return [*nodes, *accounts, role, gives, pod("web", "n2", "10.244.2.2"), pod("other", "n1", "10.244.1.3")]


def event(who: str, ip: str, at: int = 0, stage: str = "ResponseComplete", **more: Any) -> str:
    when = f"2026-12-01T10:{at // 60:02d}:{at % 60:02d}.000000Z"
    body = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": f"{who}{ip}{at}{sorted(more)}",
            "stage": stage, "verb": "list", "user": {"username": who}, "sourceIPs": [ip], "userAgent": "curl/8.9.0",
            "objectRef": {"resource": "pods", "namespace": "shop"}, "requestURI": "/api/v1/namespaces/shop/pods",
            "requestReceivedTimestamp": when, "stageTimestamp": when, "responseStatus": {"code": 200},
            **more}  # fmt: skip
    return json.dumps(body)


def used(
    number: str, ip: str, name: str = "web", node: str = "n2", at: int = 0, account: str = "web", **kw: Any
) -> str:
    extra = {f"{KEY}credential-id": [f"JTI={number}"]}
    if name:
        extra |= {f"{KEY}pod-name": [name], f"{KEY}pod-uid": [f"uid-{name}"], f"{KEY}node-name": [node]}
    who = f"system:serviceaccount:shop:{account}"
    return event(who, ip, at, user={"username": who, "extra": extra}, **kw)


def made(number: str, who: str, ip: str, account: str = "web", at: int = 0) -> str:
    return event(who, ip, at, verb="create", objectRef={
        "resource": "serviceaccounts", "subresource": "token", "namespace": "shop", "name": account},
        annotations={f"{KEY}issued-credential-id": f"JTI={number}"})  # fmt: skip


HOME = [made("1", "system:node:n2", NODES["n2"]), used("1", "10.244.2.2", at=1), used("1", NODES["n2"], at=2)]


def ask(lines: list[str], objects: list[Obj] | None = None, **more: Any) -> Obj:
    items = {"apiVersion": "v1", "kind": "List", "items": cluster() if objects is None else objects}
    return tokens.report(
        [("e.json", load_documents(json.dumps(items)))], tokens.read_log(lines), **{"every": True, **more}
    )


def ids(r: Obj) -> list[str]:
    return [f["id"] for f in r["findings"]]


def test_a_token_that_stays_where_its_pod_is() -> None:
    r = ask(HOME)
    assert r["verdict"] == "ok" and tokens.exit_code(r) == 0 and not r["findings"]
    assert r["tokens"] == {"used": 1, "made": 1}


@pytest.mark.parametrize(("ip", "whose"), [
    ("203.0.113.9", "no Pod and no node of the files"), ("10.244.1.3", "Pod shop/other"), (NODES["n1"], "node n1"),
])  # fmt: skip
def test_a_token_that_somebody_took(ip: str, whose: str) -> None:
    r = ask([*HOME, used("1", ip, at=9)])
    assert ids(r) == ["used-elsewhere"] and r["verdict"] == "at-risk" and tokens.exit_code(r) == 1
    f = r["findings"][0]
    assert f["severity"] == "high" and f"{ip} ({whose})" in f["title"] and "curl/8.9.0" in f["detail"]
    again = ask([*HOME, used("1", ip, at=9)], accepted=[f["acceptAs"]])
    assert again["verdict"] == "ok" and again["findings"][0]["accepted"]
    assert (
        ask([*HOME, used("1", ip, at=9), used("1", "198.51.100.1")], accepted=[f["acceptAs"]])["verdict"] == "at-risk"
    )


def test_the_first_stage_of_a_request_is_not_another_one() -> None:
    r = ask([*HOME, used("1", "203.0.113.9", stage="RequestReceived"), used("1", "203.0.113.9", at=3)])
    assert "1 from 203.0.113.9" in r["findings"][0]["detail"]


def test_an_address_that_a_later_pod_got() -> None:
    world = [*cluster(), pod("late", "n1", "10.244.1.9", made="2026-12-02T00:00:00Z")]
    gone = [used("7", "10.244.1.9", "gone", "n1")]
    assert ask(gone, world)["verdict"] == "ok"  # one address, and it can have been the Pod's own
    r = ask([*gone, used("7", "10.244.1.8", "gone", "n1", at=5)], world)
    assert r["verdict"] == "not-determined" and "was used from 2 addresses" in r["notDetermined"][0]["what"]
    r = ask([*gone, used("7", "10.244.1.3", "gone", "n1", at=5)], world)
    assert ids(r) == ["used-elsewhere"] and "Pod shop/other" in r["findings"][0]["title"]


def test_another_pod_with_the_same_name() -> None:
    world = cluster()
    world[-2]["metadata"]["uid"] = "a-new-one"
    assert ask([used("1", "10.244.2.7")], world)["verdict"] == "ok"


def test_most_tokens_from_one_address_are_a_way_and_few_are_a_thief() -> None:
    world = [*cluster(), *(pod(f"p{i}", f"n{i % 2 + 1}", f"10.244.9.{i}") for i in range(8))]
    way = [used(f"p{i}", "192.0.2.1", f"p{i}", f"n{i % 2 + 1}") for i in range(8)]
    r = ask(way, world)
    assert not r["findings"] and r["verdict"] == "not-determined" and "way=192.0.2.1" in str(r["notDetermined"])
    home = [used(f"p{i}", f"10.244.9.{i}", f"p{i}", f"n{i % 2 + 1}") for i in range(8)]
    r = ask([*home, *way[:4]], world)  # half of them, from two nodes
    assert ids(r) == ["used-elsewhere"] * 4


def test_who_made_a_token_that_no_pod_holds() -> None:
    lines = [made("5", "kubernetes-admin", "172.18.0.1", "reader"), used("5", "172.18.0.1", "", account="reader", at=4)]
    r = ask([*HOME, *lines])
    f = r["findings"][0]
    assert (
        ids(r) == ["made-by-hand"]
        and f["severity"] == "medium"
        and "kubernetes-admin made 1 token(s) of shop/reader that no Pod holds" in f["title"]
    )
    assert "Used: 1 from 172.18.0.1" in f["detail"] and "Role/shop/r" in f["detail"]
    r = ask([*HOME, lines[0]])
    assert "No request with it is in the log" in r["findings"][0]["detail"]
    r = ask([*HOME, lines[1]])
    assert r["verdict"] == "not-determined" and "does not hold who made it" in r["notDetermined"][0]["what"]


def test_a_token_that_somebody_else_made_for_a_pod() -> None:
    f = ask([made("1", "eve", "10.244.1.3"), *HOME[1:]])["findings"][0]
    assert f["id"] == "made-by-hand" and "of shop/web for Pod shop/web, which its kubelet does" in f["title"]


def test_the_credential_of_a_node_from_elsewhere() -> None:
    r = ask([*HOME, made("9", "system:node:n2", "203.0.113.9")])
    assert ids(r) == ["kubelet-elsewhere"] and "node n2" in r["findings"][0]["title"]
    r = ask([*HOME, made("9", "system:node:n2", NODES["n1"])])
    assert "The address is that of node n1" in r["findings"][0]["detail"]
    assert ask([*HOME, made("9", "system:node:n2", "127.0.0.1")])["verdict"] == "ok"


def test_a_token_of_the_old_kind() -> None:
    old = "authentication.k8s.io/legacy-token"
    line = event("system:serviceaccount:shop:reader", "172.18.0.1", annotations={
        old: "system:serviceaccount:shop:reader", f"{old}-manual-secret": "old"})  # fmt: skip
    f = ask([*HOME, line])["findings"][0]
    assert f["id"] == "old-token" and "Secret shop/old" in f["title"] and f["objects"][1] == "Secret shop/old of reader"


def test_what_cannot_be_told() -> None:
    assert "every one" in str(ask(HOME, every=False)["notDetermined"])
    bare = event("system:serviceaccount:shop:web", "10.244.2.2")
    r = ask([bare])
    assert r["verdict"] == "not-determined" and "none says which token it was" in r["notDetermined"][0]["what"]
    r = ask([*HOME, bare])
    assert "1 requests of accounts do not say" in str(r["notDetermined"])
    assert "no Pod and Node is in the files" in str(ask(HOME, cluster()[2:7])["notDetermined"])
    assert "could not be read" in str(ask([*HOME, "nonsense"])["notDetermined"])
    assert "nothing here is accepted as x" in str(ask(HOME, accepted=["x"])["notDetermined"])


def test_the_whole_way_of_one_token(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": cluster()}))
    (tmp_path / "a.log").write_text("\n".join([*HOME, used("1", "203.0.113.9", at=9)]))
    call = ["posture", "tokens", "-f", str(tmp_path / "e.json"), "--audit-log", str(tmp_path / "a.log")]
    assert cli.main([*call, "--every-api-server", "--token", "JTI=1"]) == 1
    said = capsys.readouterr().out
    assert "token JTI=1: account shop/web, Pod shop/web" in said
    assert "made by system:node:n2 at 2026-12-01 10:00:00Z from 172.18.0.4" in said
    assert said.count("  used: ") == 3
    cli.main([*call, "--token", "JTI=2"])
    assert "no request with the token JTI=2 is in the log" in capsys.readouterr().out


@pytest.mark.parametrize("change", [
    {"user": 5}, {"user": {"username": "system:serviceaccount:shop:web", "extra": [1]}}, {"sourceIPs": "x"},
    {"annotations": [1]}, {"userAgent": {"a": 1}}, {"objectRef": 7},
    {"user": {"username": "system:serviceaccount:shop:web", "extra": {f"{KEY}credential-id": [{"a": 1}]}}},
])  # fmt: skip
def test_strange_events_are_no_crash(change: Obj) -> None:
    ask([*HOME, json.dumps({**json.loads(HOME[1]), **change})])
