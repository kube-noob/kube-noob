"""`posture tokens` (G677): the way of each token from its maker to its users, by the numbers in the audit log.

The events are shaped like those of a real API server (scripts/token_kind_test.py printed them on 1.33 and 1.37)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, tokens
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
KEY = "authentication.kubernetes.io/"
RBAC = "rbac.authorization.k8s.io"
#: When the nodes of the export last said that they are there
BEAT = "2026-12-01T10:30:00Z"
NODES = {"n1": "172.18.0.2", "n2": "172.18.0.4"}


def number(name: str) -> str:
    h = hashlib.sha256(name.encode()).hexdigest()
    return f"JTI={h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def pod(name: str, node: str, ip: str, account: str = "web", made: str = "2026-12-01T00:00:00Z", **spec: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": name, "namespace": "shop", "uid": f"uid-{name}", "creationTimestamp": made},
        "spec": {"nodeName": node, "serviceAccountName": account, "containers": [{"name": "c", "image": "i"}], **spec},
        "status": {"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}]}}  # fmt: skip


def cluster() -> list[Obj]:
    nodes = [{"apiVersion": "v1", "kind": "Node", "metadata": {"name": n}, "status": {
        "addresses": [{"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": n}],
        "conditions": [{"type": "Ready", "lastHeartbeatTime": BEAT}]}}
        for n, ip in NODES.items()]  # fmt: skip
    accounts = [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": n, "namespace": "shop"}}
                for n in ("web", "reader", "maker")]  # fmt: skip
    rbac = RBAC
    role = {"apiVersion": f"{rbac}/v1", "kind": "Role", "metadata": {"name": "r", "namespace": "shop"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]}  # fmt: skip
    gives = {"apiVersion": f"{rbac}/v1", "kind": "RoleBinding", "metadata": {"name": "r", "namespace": "shop"},
             "roleRef": {"apiGroup": rbac, "kind": "Role", "name": "r"},
             "subjects": [{"kind": "ServiceAccount", "name": "reader", "namespace": "shop"}]}  # fmt: skip
    return [*nodes, *accounts, role, gives, pod("web", "n2", "10.244.2.2"), pod("other", "n1", "10.244.1.3")]


def event(who: str, ip: str, at: int = 0, stage: str = "ResponseComplete", **more: Any) -> str:
    when = f"2026-12-01T10:{at // 60:02d}:{at % 60:02d}.000000Z"
    body = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": f"{who}{ip}{at}{json.dumps(more)}",
            "stage": stage, "verb": "list", "user": {"username": who}, "sourceIPs": [ip], "userAgent": "curl/8.9.0",
            "objectRef": {"resource": "pods", "namespace": "shop"}, "requestURI": "/api/v1/namespaces/shop/pods",
            "requestReceivedTimestamp": when, "stageTimestamp": when, "responseStatus": {"code": 200},
            **more}  # fmt: skip
    return json.dumps(body)


def used(
    name_: str,
    ip: str,
    name: str = "web",
    node: str = "n2",
    at: int = 0,
    account: str = "web",
    ns: str = "shop",
    **kw: Any,
) -> str:
    extra = {f"{KEY}credential-id": [number(name_)]}
    if name:
        extra |= {f"{KEY}pod-name": [name], f"{KEY}pod-uid": [f"uid-{name}"], f"{KEY}node-name": [node]}
    who = f"system:serviceaccount:{ns}:{account}"
    return event(who, ip, at, user={"username": who, "extra": extra}, **kw)


def made(name: str, who: str, ip: str, account: str = "web", at: int = 0, ns: str = "shop") -> str:
    return event(who, ip, at, verb="create", objectRef={
        "resource": "serviceaccounts", "subresource": "token", "namespace": ns, "name": account},
        annotations={f"{KEY}issued-credential-id": number(name)})  # fmt: skip


HOME = [made("1", "system:node:n2", NODES["n2"]), used("1", "10.244.2.2", at=1), used("1", NODES["n2"], at=2)]


def ask(lines: list[str], objects: list[Obj] | None = None, **more: Any) -> Obj:
    items = {"apiVersion": "v1", "kind": "List", "items": cluster() if objects is None else objects}
    return tokens.report(
        [("e.json", load_documents(json.dumps(items)))], tokens.read_log(lines), **{"every": True, **more}
    )


def change(line: str, **more: Any) -> str:
    return json.dumps({**json.loads(line), **more})


def node(name: str, ip: str, **more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name, **more}, "status": {
        "addresses": [{"type": "InternalIP", "address": ip}] if ip else [],
        "conditions": [{"type": "Ready", "lastHeartbeatTime": BEAT}]}}  # fmt: skip


def open_(r: Obj) -> str:
    assert r["verdict"] == "not-determined" and tokens.exit_code(r) == 5 and not r["findings"], r
    return " | ".join(x["what"] for x in r["notDetermined"])


def without(*names: str) -> list[Obj]:
    return [o for o in cluster() if not (o["kind"] == "Pod" and o["metadata"]["name"] in names)]


def ids(r: Obj) -> list[str]:
    return [f["id"] for f in r["findings"]]


def test_a_token_that_stays_where_its_pod_is() -> None:
    r = ask(HOME)
    assert r["verdict"] == "ok" and tokens.exit_code(r) == 0 and not r["findings"]
    assert r["tokens"] == {"used": 1, "made": 1}


@pytest.mark.parametrize(("ip", "whose"), [
    ("203.0.113.9", "nobody in the files"), ("10.244.1.3", "Pod shop/other"), (NODES["n1"], "node n1"),
])  # fmt: skip
def test_a_token_that_somebody_took(ip: str, whose: str) -> None:
    r = ask([*HOME, used("1", ip, at=9)])
    assert ids(r) == ["used-elsewhere"] and r["verdict"] == "at-risk" and tokens.exit_code(r) == 1
    f = r["findings"][0]
    assert f["severity"] == "high" and f"{ip} ({whose})" in f["title"] and "curl/8.9.0" in f["detail"]
    assert f["addresses"] == [ip]
    again = ask([*HOME, used("1", ip, at=9)], accepted=[f["acceptAs"]])
    assert again["verdict"] == "ok" and again["findings"][0]["accepted"]
    more = [*HOME, used("1", ip, at=9), used("1", "198.51.100.1")]
    assert ask(more, accepted=[f["acceptAs"]])["verdict"] == "at-risk"


def test_a_token_that_only_the_thief_used() -> None:
    kubelet = event("system:node:n2", NODES["n2"], 3)
    assert ids(ask([made("1", "system:node:n2", NODES["n2"]), used("1", "203.0.113.9")])) == ["used-elsewhere"]
    assert ids(ask([HOME[0], kubelet, used("1", "203.0.113.9")])) == ["used-elsewhere"]
    # Where nothing of that node is seen at its own address, something may stand between.
    said = open_(ask([made("2", "system:node:n1", NODES["n1"]), used("1", "203.0.113.9")]))
    assert "no Pod of its node is ever seen at its own address" in said and "203.0.113.9" in said


def test_every_token_of_a_pod_is_one_finding() -> None:
    r = ask([*HOME, *(used(f"t{i}", f"203.0.113.{i}", at=i) for i in range(9))])
    f = r["findings"][0]
    assert ids(r) == ["used-elsewhere"] and len(f["addresses"]) == 9
    assert "and 6 more" in f["title"] and "and 5 more addresses" in f["detail"]


def test_what_was_asked_is_told_with_the_worst_first() -> None:
    lots = [used("1", "203.0.113.9", at=i, objectRef={"resource": f"aa{i}"}) for i in range(12)]
    bad = [used("1", "203.0.113.9", at=20, verb="get", objectRef={"resource": "secrets"}),
           used("1", "203.0.113.9", at=21, verb="create", objectRef={"resource": "pods"}),
           used("1", "203.0.113.9", at=22, verb="delete", objectRef={"resource": "nodes"},
                responseStatus={"code": 403})]  # fmt: skip
    detail = ask([*HOME, *lots, *bad])["findings"][0]["detail"]
    assert ": get secrets, create pods, list aa0" in detail and "and 7 more" in detail and "(refused)" not in detail
    odd = [used("1", "203.0.113.9", at=i, objectRef={"resource": f"x{i}"}) for i in range(210)]
    detail = ask([*HOME, *odd, bad[0]])["findings"][0]["detail"]
    assert ": get secrets, " in detail and "and 10 requests of more kinds than are kept" in detail
    assert "delete nodes (refused)" in ask([*HOME, *bad])["findings"][0]["detail"]


def test_one_request_is_counted_once() -> None:
    one = used("1", "203.0.113.9", at=3)
    first = change(one, stage="RequestReceived")
    for lines in ([first, one], [one, first], [one, one], [change(one, stage="ResponseStarted"), one]):
        assert "1 from 203.0.113.9" in ask([*HOME, *lines])["findings"][0]["detail"]


def test_a_request_without_an_answer_is_one() -> None:
    r = ask([*HOME, used("1", "203.0.113.9", at=3, stage="RequestReceived")])
    assert ids(r) == ["used-elsewhere"]
    asked = change(made("9", "eve", "203.0.113.9"), stage="RequestReceived", annotations={})
    assert "1 tokens were made and their number is not in the log: eve for shop/web" in open_(ask([*HOME, asked]))


def test_a_time_that_cannot_be_read() -> None:
    r = ask([*HOME, change(used("1", "203.0.113.9", at=3), stageTimestamp="x")])
    assert ids(r) == ["used-elsewhere"] and "2026-12-01 10:00:03Z" in r["findings"][0]["detail"]
    r = ask([*HOME, change(used("1", "203.0.113.9", at=3), stageTimestamp="x", requestReceivedTimestamp="y")])
    assert ids(r) == ["used-elsewhere"] and "an unknown time" in r["findings"][0]["detail"]


# ------------------------------------------------------------------------------------- whose an address was, and when


def test_a_pod_that_is_not_in_the_files() -> None:
    said = open_(ask([*HOME, used("7", "203.0.113.9", "gone", "n1")]))
    assert "the token of shop/gone was used from 203.0.113.9: the Pod is not in the files" in said
    assert ask([*HOME, used("7", NODES["n1"], "gone", "n1")])["verdict"] == "ok"  # its token names its node
    r = ask([*HOME, used("7", "10.244.1.3", "gone", "n1", at=5)])
    assert ids(r) == ["used-elsewhere"] and "Pod shop/other" in r["findings"][0]["title"]
    r = ask([*HOME, used("o", "10.244.1.3", "other", "n1"), used("7", NODES["n2"], "gone", "n1")])
    assert ids(r) == ["used-elsewhere"] and f"{NODES['n2']} (node n2)" in r["findings"][0]["title"]
    open_(ask([*HOME, used("7", NODES["n2"], "gone", "n1"), used("8", NODES["n2"], "gone-too", "n1")]))
    many = ask([*HOME, *(used(f"g{i}", f"10.244.7.{i}", f"gone{i}", "n1") for i in range(6))])
    assert len(many["notDetermined"]) == 1 and "and 3 more" in many["notDetermined"][0]["what"]
    key = many["notDetermined"][0]["acceptAs"]
    more = [*HOME, *(used(f"g{i}", f"10.244.7.{i}", f"gone{i}", "n1") for i in range(7))]
    assert ask(more, accepted=[key])["verdict"] == "not-determined"


def test_another_pod_with_the_same_name() -> None:
    world = cluster()
    world[-2]["metadata"]["uid"] = "a-new-one"
    assert "the Pod is not in the files" in open_(ask([HOME[0], used("1", "10.244.2.7")], world))


def ranged(objects: list[Obj]) -> list[Obj]:
    for o in objects:
        if o["kind"] == "Node":
            o["spec"] = {"podCIDRs": [f"10.244.{o['metadata']['name'][1:]}.0/24"]}
    return objects


def test_the_range_of_a_node_tells_where_a_pod_that_is_gone_was() -> None:
    world = ranged(cluster())
    assert ask([*HOME, used("7", "10.244.1.77", "gone", "n1")], world)["verdict"] == "ok"
    r = ask([*HOME, used("7", "10.244.2.77", "gone", "n1")], world)
    assert ids(r) == ["used-elsewhere"] and "10.244.2.77 (a Pod of node n2)" in r["findings"][0]["title"]
    open_(ask([*HOME, used("7", "203.0.113.9", "gone", "n1")], world))
    # A network that gives out addresses of its own leaves the ranges unused.
    other = [*world, pod("calico", "n1", "10.244.2.99")]
    open_(ask([*HOME, used("7", "10.244.1.77", "gone", "n1")], other))


def test_a_neighbour_of_a_pod_that_is_gone() -> None:
    lines = [*HOME, *(used("7", f"10.244.1.{i}", "gone", "n1", at=i) for i in (77, 78))]
    said = open_(ask(lines, ranged(cluster())))
    assert "10.244.1.77 (a Pod of node n1), 10.244.1.78 (a Pod of node n1): a Pod has one address" in said


def test_a_range_accuses_no_pod_of_its_own_node() -> None:
    world = ranged(cluster())
    ready = {"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": "2026-12-01T10:00:05Z"}
    world[-2]["status"].update(podIP="10.244.2.9", podIPs=[{"ip": "10.244.2.9"}], conditions=[ready])
    assert "in the range of its node, and no Pod" in open_(ask([*HOME[:2], used("1", "10.244.2.9", at=30)], world))
    world[-2]["status"] = {"phase": "Failed", "reason": "Evicted"}
    open_(ask(HOME[:2], [*world, pod("x", "n2", "10.244.2.5")]))
    late = [*ranged([*cluster(), node("n3", "172.18.0.9", creationTimestamp="2026-12-03T00:00:00Z")]),
            pod("new", "n3", "10.244.3.2", made="2026-12-03T00:00:00Z")]  # fmt: skip
    said = open_(ask([*HOME, used("7", "10.244.3.4", "gone", "n1")], late))
    assert "10.244.3.4: the Pod is not in the files" in said


def test_an_address_that_somebody_got_later() -> None:
    late = pod("late", "n1", "10.244.1.9", made="2026-12-01T09:59:00Z")
    late["status"]["startTime"] = "2026-12-01T10:05:00Z"
    gone = [*HOME, used("7", "10.244.1.9", "gone", "n1")]
    assert "10.244.1.9: the Pod is not" in open_(ask(gone, [*cluster(), late]))
    late["status"]["startTime"] = "2026-12-01T09:59:00Z"
    assert "Pod shop/late" in ask(gone, [*cluster(), late])["findings"][0]["title"]
    # A watch is written when it ends, and was asked before: the time that counts is when it came.
    watch = change(used("7", "10.244.1.9", "gone", "n1", verb="watch"), requestReceivedTimestamp="2026-12-01T09:40:00Z")
    open_(ask([*HOME, watch], [*cluster(), late]))
    new = node("n3", "172.18.0.9", creationTimestamp="2026-12-03T00:00:00Z")
    assert "172.18.0.9: the Pod" in open_(ask([*HOME, used("7", "172.18.0.9", "gone", "n1")], [*cluster(), new]))


def test_a_pod_that_got_another_address() -> None:
    world = cluster()
    ready = {"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": "2026-12-01T10:00:05Z"}
    world[-2]["status"].update(podIP="10.244.2.9", podIPs=[{"ip": "10.244.2.9"}], conditions=[ready])
    lines = [HOME[0], HOME[1], used("1", "10.244.2.9", at=30)]
    assert "got the address it has now later" in open_(ask(lines, world))
    assert ids(ask([*lines, used("1", "10.244.2.2", at=40)], world)) == ["used-elsewhere"]
    world[-2]["status"]["conditions"][0]["status"] = "False"  # and then it is not since when it has it
    assert ids(ask(lines, world)) == ["used-elsewhere"]
    world[-2]["status"]["conditions"] = [{**ready, "status": "True", "lastTransitionTime": "2026-12-01T10:05:00Z"}]
    assert "the Pod got this address later than that" in open_(ask([HOME[0], used("1", "10.244.2.9", at=30)], world))
    del world[-2]["status"]["conditions"]
    world[-2]["status"]["containerStatuses"] = [{"state": {"running": {"startedAt": "2026-12-01T10:00:05Z"}}}]
    open_(ask(lines, world))


@pytest.mark.parametrize("status", [{}, {"phase": "Failed", "reason": "Evicted"}])
def test_a_pod_without_an_address(status: Obj) -> None:
    world = cluster()
    world[-2]["status"] = status
    assert "the files have no address of the Pod" in open_(ask(HOME[:2], world))


def test_a_pod_that_has_ended() -> None:
    world = cluster()
    world[-2]["status"].update(phase="Succeeded", containerStatuses=[
        {"state": {"terminated": {"finishedAt": "2026-12-01T10:01:00Z"}}}])  # fmt: skip
    assert ask(HOME, world)["verdict"] == "ok"
    assert ask([*HOME, used("1", "10.244.2.2", at=110)], world)["verdict"] == "ok"  # clocks differ
    r = ask([*HOME, used("1", "10.244.2.2", at=200)], world)
    assert ids(r) == ["used-elsewhere"] and "after the Pod had ended" in r["findings"][0]["title"]
    r = ask([*HOME, used("1", NODES["n2"], at=200)], world)
    assert ids(r) == ["used-elsewhere"] and "(node n2, after the Pod had ended)" in r["findings"][0]["title"]
    late = {"state": {"terminated": {"finishedAt": "2026-12-01T10:04:00Z"}}}
    world[-2]["status"]["initContainerStatuses"] = [late]  # a sidecar, which goes last
    assert ask([*HOME, used("1", "10.244.2.2", at=200)], world)["verdict"] == "ok"
    del world[-2]["status"]["initContainerStatuses"]
    more = world[-2]["status"]["containerStatuses"]
    more.append({"state": {"running": {}}})  # one of them says nothing of its end
    assert ask([*HOME, used("1", "10.244.2.2", at=200)], world)["verdict"] == "ok"
    more.pop()
    # Its address is somebody else's after that, and was its own before.
    after = [*world, pod("thief", "n1", "10.244.2.2", made="2026-12-01T10:02:00Z")]
    assert ask(HOME, after)["verdict"] == "ok"
    r = ask([*HOME, used("1", "10.244.2.2", at=300)], after)
    assert "Pod shop/thief" in r["findings"][0]["title"]
    # Without the time of its end, the address goes to whoever has it.
    world[-2]["status"] = {"phase": "Failed", "podIP": "10.244.2.2"}
    after = [*world, pod("thief", "n1", "10.244.2.2", made="2026-12-01T09:00:00Z")]
    assert "Pod shop/thief" in ask(HOME, after)["findings"][0]["title"]
    assert ask(HOME, world)["verdict"] == "ok"
    world[-2]["status"] = {"phase": "Succeeded", "podIP": "10.244.2.2", "containerStatuses": [
        {"state": {"terminated": {"finishedAt": "9999-12-31T23:59:30Z"}}}]}  # fmt: skip
    assert ask(HOME, world)["verdict"] == "ok"


def test_every_address_of_a_pod_and_of_a_node_counts() -> None:
    world = cluster()
    world[-2]["status"]["podIPs"].append({"ip": "fd00::2"})
    world[1]["status"]["addresses"].append({"type": "ExternalIP", "address": "198.51.100.2"})
    lines = [*HOME, used("1", "FD00:0::2", at=3), used("1", "198.51.100.2", at=4)]
    assert ask(lines, world)["verdict"] == "ok"
    assert ids(ask(lines)) == ["used-elsewhere"]


def test_a_pod_on_the_host_network_is_its_node() -> None:
    world = [pod("agent", "n1", NODES["n1"], hostNetwork=True), *cluster()]
    r = ask([*HOME, used("1", NODES["n1"], at=5)], world)
    assert f"{NODES['n1']} (node n1)" in r["findings"][0]["title"]
    # It says nothing of how the Pods of the node that have addresses of their own are seen.
    lines = [*HOME, used("a", NODES["n1"], "agent", "n1"), used("o", "192.0.2.1", "other", "n1")]
    assert "no Pod of its node is ever seen" in open_(ask(lines, world))


def test_a_machine_that_took_the_name_of_another() -> None:
    lines = [*HOME, used("7", NODES["n1"], "gone", "n1")]
    world = cluster()
    world[0]["metadata"].update(uid="new", creationTimestamp="2026-12-03T00:00:00Z")
    assert f"was used from {NODES['n1']}: the Pod is not in the files" in open_(ask(lines, world))
    del world[0]["metadata"]["creationTimestamp"]
    body = json.loads(lines[-1])["user"]
    body["extra"][f"{KEY}node-uid"] = ["old"]
    said = open_(ask([*HOME, change(lines[-1], user=body)], world))
    assert "the Pod is not in the files" in said
    body["extra"][f"{KEY}node-uid"] = ["new"]
    assert ask([*HOME, change(lines[-1], user=body)], world)["verdict"] == "ok"


def test_an_address_that_says_nothing() -> None:
    assert "the log has no address for it" in open_(ask([*HOME, change(used("1", "x", at=5), sourceIPs=[])]))
    said = open_(ask([*KUBELETS, *(change(of(i), sourceIPs=[]) for i in range(12))], big()))
    assert "the log has no address for it" in said and "stands before" not in said
    assert "the API server's own machine" in open_(ask([*HOME, used("1", "127.0.0.1", at=5)]))
    assert "no address of the node" in open_(ask([*HOME, made("9", "system:node:n2", "127.0.0.1")]))
    world = cluster()
    world[1]["metadata"]["labels"] = {"node-role.kubernetes.io/master": ""}
    lines = [*HOME, used("1", "127.0.0.1", at=5), made("9", "system:node:n2", "::1")]
    assert ask(lines, world)["verdict"] == "ok"


# -------------------------------------------------------------------------------------- what stands before the server


def big(n: int = 12) -> list[Obj]:
    return [*cluster()[2:7], *(node(f"w{i}", f"10.0.0.{i + 10}") for i in range(6)),
            *(pod(f"p{i}", f"w{i % 6}", f"10.244.{i % 6}.{i + 2}") for i in range(n))]  # fmt: skip


def of(i: int, ip: str = "", at: int = 20) -> str:
    return used(f"p{i}", ip or f"10.244.{i % 6}.{i + 2}", f"p{i}", f"w{i % 6}", at=i + at)


OWN = [of(i) for i in range(12)]
KUBELETS = [made(f"p{i}", f"system:node:w{i % 6}", f"10.0.0.{i % 6 + 10}") for i in range(12)]


def test_a_way_that_all_take() -> None:
    assert ask([*OWN, *KUBELETS], big())["verdict"] == "ok"
    r = ask([*KUBELETS, *(of(i, "192.0.2.1") for i in range(12))], big())
    assert "the tokens of 12 Pods, most of all that were used, come from 192.0.2.1" in open_(r)
    assert "accepting it says that you trust whoever comes by it" in open_(r)
    # Three ways, one for each zone, and one node alone: nobody is ever seen at home.
    assert "no Pod of its node is ever seen" in open_(ask([of(i, f"198.51.100.{i % 3}") for i in range(12)], big()))
    alone = [*cluster()[2:7], node("w0", "10.0.0.10"), *(pod(f"p{i}", "w0", f"10.244.0.{i}") for i in range(6))]
    open_(ask([used(f"p{i}", "192.0.2.1", f"p{i}", "w0") for i in range(6)], alone))
    # And through another node
    assert "come from 10.0.0.10 (node w0)" in open_(ask([*KUBELETS, *(of(i, "10.0.0.10") for i in range(12))], big()))


def test_two_pods_that_only_somebody_else_used() -> None:
    lines = [*HOME, used("a", "192.0.2.1", "a", "n1"), used("b", "192.0.2.1", "b", "n1"),
             event("system:node:n1", NODES["n1"])]  # fmt: skip
    world = [*cluster(), pod("a", "n1", "10.244.1.7"), pod("b", "n1", "10.244.1.8")]
    assert "no Pod of its node is ever seen" in open_(ask(lines, world))  # one would be a thief, two may be a way
    assert ids(ask([*lines, used("o", "10.244.1.3", "other", "n1")], world)) == ["used-elsewhere"] * 2


def test_whoever_took_the_tokens_of_quiet_pods() -> None:
    seen = [*KUBELETS, *(of(i) for i in range(5))]
    r = ask([*seen, *(of(i, "203.0.113.9", 60) for i in range(6, 12))], big())
    assert ids(r) == ["used-elsewhere"] * 5 and "shop/p11" in str(r["notDetermined"])  # nothing else runs beside p11
    assert "way=" not in str(r["notDetermined"])
    r = ask([*seen[:-5], *(of(i) for i in range(1, 5)), *(of(i, "10.244.0.2", 60) for i in range(6, 12))], big())
    assert ids(r) == ["used-elsewhere"] * 6 and "Pod shop/p0" in r["findings"][0]["title"]
    assert not r["notDetermined"]


def test_the_way_of_all_kubelets_changes() -> None:
    kubelets = [event(f"system:node:w{i}", f"10.0.0.{10 + i}", 1) for i in range(6)]
    for ip in ("192.0.2.10", "10.0.0.11"):  # the end point becomes public, and a shared address moves to another node
        r = ask([*OWN, *KUBELETS[:1], *kubelets, *(event(f"system:node:w{i}", ip, 600) for i in range(6))], big())
        assert f"nodes were used from {ip}, most of all that were seen" in open_(r)
    # An address that the control-plane nodes share goes from one to the next and back, and two are enough.
    for n in (3, 6):
        world = big()
        for o in world[5:8]:
            o["metadata"]["labels"] = {"node-role.kubernetes.io/control-plane": ""}
        world = [o for o in world if o["kind"] != "Node" or int(o["metadata"]["name"][1:]) < n]
        moves = [event(f"system:node:w{i}", f"10.0.0.{10 + at}", 300 * k + 30 * j)
                 for k, at in enumerate((0, 1, 2, 0)) for j in range(9) for i in range(n)]  # fmt: skip
        own = [of(i) for i in range(n)]
        said = open_(ask([*own, *KUBELETS[:1], *moves], world))
        assert f"the credentials of {n - 1} nodes were used from 10.0.0.11, an address of the control plane" in said
        assert "come from" not in said and "node=" not in said
    # One node's credential on a control-plane node is no way that all take.
    world = big()
    world[5]["metadata"]["labels"] = {"node-role.kubernetes.io/control-plane": ""}
    lines = [
        *OWN,
        *KUBELETS[:1],
        *kubelets,
        event("system:node:w4", "10.0.0.10", 5),
        event("system:node:w4", "10.0.0.14", 9),
    ]
    assert "node w4 was used from 10.0.0.10 (node w0)" in ask(lines, world)["findings"][0]["title"]
    # Kubelets that go on at home are no part of a crowd.
    thief = [event(f"system:node:w{i}", "203.0.113.9", 600) for i in range(6)]
    on = [event(f"system:node:w{i}", f"10.0.0.{10 + i}", 900) for i in range(6)]
    assert ids(ask([*OWN, *KUBELETS[:1], *kubelets, *thief, *on], big())) == ["kubelet-elsewhere"] * 6
    r = ask([*OWN, *KUBELETS[:1], *kubelets, *thief, on[0]], big())
    assert ids(r) == ["kubelet-elsewhere"] and "node w0" in r["findings"][0]["title"]


def test_a_crowd_is_no_alibi() -> None:
    r = ask([*KUBELETS, *(of(i, "203.0.113.9") for i in (0, 1))], big())
    assert ids(r) == [] and "way=" not in str(r["notDetermined"])  # two are no crowd
    r = ask([*(of(i) for i in (3, 4, 5, 9, 10)), *(of(i, "203.0.113.9") for i in range(3))], big())
    assert "way=" not in str(r["notDetermined"])  # and three of eight are not most
    r = ask([*OWN, *(event(f"system:node:w{i}", "10.244.0.2", 5) for i in range(6))], big())
    assert ids(r) == ["kubelet-elsewhere"] * 6  # whoever is in a Pod is no way for the nodes
    r = ask([*KUBELETS, *(of(i, "203.0.113.9") for i in (0, 6, 12))], big(13))
    assert "way=" not in str(r["notDetermined"])  # and three of one node are none
    r = ask([*OWN, *(of(i, "203.0.113.9", 60) for i in range(9))], big())
    assert ids(r) == ["used-elsewhere"] * 9  # each of them is seen at home too
    r = ask([*OWN[3:], *(of(i, "203.0.113.9") for i in range(3))], big())
    assert ids(r) == ["used-elsewhere"] * 3  # three of twelve, never at home, and others of their nodes are


def test_kubelets_behind_something() -> None:
    for ip in ("192.0.2.10", "10.0.0.10"):  # a load balancer, and one that runs on a node
        lines = [*OWN, *(made(f"p{i}", f"system:node:w{i % 6}", ip) for i in range(12))]
        said = open_(ask(lines, big()))
        assert f"nodes were used from {ip}, most of all that were seen, where none of them was seen at its own" in said
    lines = [*OWN, *KUBELETS[2:6], *(made(f"p{i}", f"system:node:w{i}", "192.0.2.10") for i in (0, 1))]
    assert "the credential of node w0, w1 was used from 192.0.2.10: the node was not seen" in open_(ask(lines, big()))


def test_what_was_passed_on() -> None:
    world = cluster()
    world[0]["metadata"]["labels"] = {"node-role.kubernetes.io/control-plane": ""}
    line = change(used("1", "x", at=5), sourceIPs=["10.244.2.2", NODES["n1"]])
    assert "the control plane passed it on and says that it came from the Pod" in open_(ask([*HOME, line], world))
    # Anybody can write such a header, so it does not help whoever asks from elsewhere.
    line = change(used("1", "x", at=5), sourceIPs=["10.244.2.2", "203.0.113.9"])
    r = ask([*HOME, line], world)
    assert ids(r) == ["used-elsewhere"] and "passed on from 10.244.2.2 as it says" in r["findings"][0]["detail"]
    line = change(used("1", "x", at=5), sourceIPs=["203.0.113.9", NODES["n2"]])
    assert "its node passed it on, and names another address" in open_(ask([*HOME, line]))
    for line in (used("7", "x", "gone", "n1"), used("a", "x", "agent", "n1"), event("system:node:n1", "x", 9)):
        r = ask([*HOME, change(line, sourceIPs=["203.0.113.9", NODES["n1"]])],
                [*world, pod("agent", "n1", NODES["n1"], hostNetwork=True)])  # fmt: skip
        assert "node passed it on, and names another address" in open_(r)
    line = change(made("9", "system:node:n2", "x"), sourceIPs=[NODES["n2"], NODES["n1"]])
    assert "says that it came from the node" in open_(ask([*HOME, line], world))
    line = change(made("9", "system:node:n2", "x"), sourceIPs=[NODES["n2"], "203.0.113.9"])
    assert ids(ask([*HOME, line], world)) == ["kubelet-elsewhere"]


def test_a_second_address_of_a_node_that_the_files_lack() -> None:
    lines = [*OWN[1:], *KUBELETS[1:6], of(0, "10.9.0.10"), made("p0", "system:node:w0", "10.9.0.10")]
    assert "its node's own credential comes from there" in open_(ask(lines, big()))


# ------------------------------------------------------------------------------------------------- who makes tokens


def test_who_made_a_token_that_no_pod_holds() -> None:
    lines = [made("5", "kubernetes-admin", "172.18.0.1", "reader"), used("5", "172.18.0.1", "", account="reader", at=4)]
    r = ask([*HOME, *lines])
    f = r["findings"][0]
    assert ids(r) == ["made-by-hand"] and f["severity"] == "medium"
    assert "kubernetes-admin made 1 token(s) of shop/reader that no Pod holds" in f["title"]
    assert "Used: 1 from 172.18.0.1" in f["detail"] and "Role/shop/r" in f["detail"]
    assert ask([*HOME, *lines], accepted=[f["acceptAs"]])["verdict"] == "ok"
    for more in (made("6", "kubernetes-admin", "203.0.113.9", "reader"),
                 used("5", "203.0.113.9", "", account="reader", at=9)):  # fmt: skip
        r = ask([*HOME, *lines, more], accepted=[f["acceptAs"]])
        assert r["verdict"] == "at-risk" and "203.0.113.9" in r["findings"][0]["detail"]
    assert "No request with it is in the log" in ask([*HOME, lines[0]])["findings"][0]["detail"]
    assert ask([*HOME, change(lines[0], responseStatus={"code": 403}, annotations={})])["verdict"] == "ok"


def test_a_token_from_before_the_log() -> None:
    lines = [*HOME, used("5", "172.18.0.1", "", account="reader")]
    r = ask(lines)
    assert "the log does not hold who made them" in open_(r)
    key = r["notDetermined"][0]["acceptAs"]
    assert "172.18.0.1" in key and ask(lines, accepted=[key])["verdict"] == "ok"
    open_(ask([*lines, used("6", "203.0.113.9", "", account="reader")], accepted=[key]))


def test_a_token_that_somebody_else_made_for_a_pod() -> None:
    f = ask([made("1", "eve", "10.244.1.3"), *HOME[1:]])["findings"][0]
    assert f["id"] == "made-by-hand" and "of shop/web for Pod shop/web, which its kubelet does" in f["title"]


def test_a_kubelet_that_makes_a_token_for_no_pod() -> None:
    r = ask([*HOME, made("9", "system:node:n2", NODES["n2"]), used("9", "203.0.113.9", "")])
    assert ids(r) == ["strange-token"] and "bound to no Pod" in r["findings"][0]["title"]


def controllers(at: str, used_at: str = "") -> list[str]:
    out = []
    for i, c in enumerate(("deployment-controller", "namespace-controller")):
        out.append(made(f"k{i}", "system:kube-controller-manager", at, c, ns="kube-system"))
        out.append(used(f"k{i}", used_at or at, "", account=c, ns="kube-system"))
    return out


def test_the_controller_manager_makes_tokens_for_its_controllers() -> None:
    world = cluster()
    world[0]["metadata"]["labels"] = {"node-role.kubernetes.io/control-plane": ""}
    world += [{"apiVersion": f"{RBAC}/v1", "kind": "ClusterRoleBinding", "metadata": {"name": f"system:controller:{c}"},
               "roleRef": {"apiGroup": RBAC, "kind": "ClusterRole", "name": f"system:controller:{c}"},
               "subjects": [{"kind": "ServiceAccount", "name": c, "namespace": "kube-system"}]}
              for c in ("deployment-controller", "namespace-controller")]  # fmt: skip
    ours = controllers(NODES["n1"])
    assert ask([*HOME, *ours], world)["verdict"] == "ok"
    assert ask([*HOME, *ours[1::2]], world)["verdict"] == "ok"  # made before the log begins
    r = ask([*HOME, *controllers(NODES["n1"], "203.0.113.9")], world)
    assert ids(r) == ["strange-token"] * 2 and "used elsewhere" in r["findings"][0]["title"]
    world.append({**world[-1], "metadata": {"name": "ours"}, "roleRef": {
        "apiGroup": RBAC, "kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [
            {"kind": "ServiceAccount", "name": "break-glass", "namespace": "kube-system"}]})  # fmt: skip
    kept = used("9", NODES["n1"], "", account="break-glass", ns="kube-system")  # an account that is no controller's
    assert "of kube-system/break-glass, were used from" in open_(ask([*HOME, kept], world))
    r = ask([*HOME, *controllers(NODES["n2"])], world)  # its credential on a worker
    assert ids(r) == ["made-by-hand"] * 2
    r = ask([*HOME, *controllers("192.0.2.50")])  # a control plane that somebody else runs
    assert "made or used tokens of 2 controllers from 192.0.2.50" in open_(r)
    said = open_(ask([*HOME, *controllers("192.0.2.50", "192.0.2.51")]))
    assert "from 192.0.2.50" in said and "from 192.0.2.51" in said
    assert ids(ask([*HOME, *controllers("192.0.2.50", "10.244.1.3")])) == ["strange-token"] * 2
    openshift = made("9", "system:kube-controller-manager", NODES["n1"], "x", ns="openshift-infra")
    assert ask([*HOME, openshift], world)["verdict"] == "ok"
    other = made("9", "system:kube-controller-manager", NODES["n1"], "web")
    assert ids(ask([*HOME, other], world)) == ["made-by-hand"]
    for ip in (NODES["n1"], "127.0.0.1"):  # another control-plane node, or the machine itself
        assert ask([*HOME, *controllers("::1", ip)], world)["verdict"] == "ok"
    world.append({**world[-2], "metadata": {"name": "x"}, "subjects": [
        {"kind": "ServiceAccount", "name": "reader", "namespace": "shop"}]})  # fmt: skip
    assert world[-1]["roleRef"]["name"].startswith("system:controller:")
    open_(ask([*HOME, used("5", NODES["n1"], "", account="reader")], world))  # no controller, whatever it holds


def test_the_credential_of_a_node_from_elsewhere() -> None:
    r = ask([*HOME, *(made(f"m{i}", "system:node:n2", "203.0.113.9", at=i) for i in range(30))])
    f = r["findings"][0]
    assert ids(r) == ["kubelet-elsewhere"] and "node n2 was used from 203.0.113.9" in f["title"]
    assert "30 from 203.0.113.9" in f["detail"] and f["severity"] == "high"
    lines = [*HOME, made("m0", "system:node:n2", "203.0.113.9")]
    assert ask(lines, accepted=[f["acceptAs"]])["verdict"] == "ok"
    assert ask([*lines, made("m1", "system:node:n2", "203.0.113.8")], accepted=[f["acceptAs"]])["verdict"] == "at-risk"
    r = ask([*HOME, event("system:node:n2", NODES["n1"], 5, objectRef={"resource": "secrets"}, verb="get")])
    assert f"{NODES['n1']} (node n1)" in r["findings"][0]["title"] and "get secrets" in r["findings"][0]["detail"]
    r = ask([event("system:node:n2", "10.244.1.3")])  # a Pod with it, and the kubelet is never seen
    assert ids(r) == ["kubelet-elsewhere"]
    assert "do not say what address the node had" in open_(ask([*HOME, made("9", "system:node:n7", "203.0.113.9")]))
    world = cluster()
    world[1]["status"] = {}
    open_(ask([made("9", "system:node:n2", "203.0.113.9")], world))
    # A node that starts again can get another address: what came before it is seen there is not judged.
    open_(ask([event("system:node:n2", "172.18.0.77"), event("system:node:n2", NODES["n2"], 60), *HOME[1:2]]))


def test_a_token_of_the_old_kind() -> None:
    old = "authentication.k8s.io/legacy-token"
    for kind in ("manual", "autogenerated"):
        line = event("system:serviceaccount:shop:reader", "172.18.0.1", annotations={
            old: "system:serviceaccount:shop:reader", f"{old}-{kind}-secret": "old"})  # fmt: skip
        r = ask([*HOME, line])
        f = r["findings"][0]
        assert f["id"] == "old-token" and f["severity"] == "medium" and "Secret shop/old" in f["title"]
        assert f["objects"][1] == "Secret shop/old of reader"
        assert ask([*HOME, line], accepted=[f["acceptAs"]])["verdict"] == "ok"
        more = change(line, sourceIPs=["203.0.113.9"], auditID="other")
        assert ask([*HOME, line, more], accepted=[f["acceptAs"]])["verdict"] == "at-risk"


# ------------------------------------------------------------------------------------------------- what is left out


def test_what_is_accepted_is_all_shown() -> None:
    many = [*HOME, *(used(f"g{i}", f"10.9.0.{i}", f"g{i}", "n1") for i in range(40))]
    many.append(used("z", "203.0.113.9", "victim", "n1", verb="delete", objectRef={"resource": "secrets"}))
    r = ask(many)
    held = {x["addresses"][0]: x for x in r["notDetermined"]}
    # An address that is nowhere in the cluster is said alone, with what it asked for.
    assert "shop/victim was used from 203.0.113.9: the Pod is not" in held["203.0.113.9"]["what"]
    assert held["203.0.113.9"]["what"].endswith(". Asked for: delete secrets")
    assert len(held["10.9.0.0"]["addresses"]) == len(held["10.9.0.0"]["names"]) == 40
    assert "all of it, 40 addresses and 40 names, is in --format json" in tokens.text(r)
    r = ask([*HOME, *(event(f"system:serviceaccount:shop:a{i}", f"10.8.0.{i}") for i in range(9))])
    assert len(r["notDetermined"][0]["addresses"]) == 9
    ways = [*KUBELETS, *(of(i, "192.0.2.1") for i in range(12))]
    assert len(ask(ways, big())["notDetermined"][0]["names"]) == 12


@pytest.mark.parametrize(("lines", "more"), [
    ([used("7", "10.9.0.1", "gone", "n1")], used("7", "10.9.0.2", "gone", "n1")),
    ([used("7", "10.9.0.1", "gone", "n1")], used("8", "10.9.0.1", "other-one", "n1")),
    ([used("7", "203.0.113.9", "gone", "n1")], used("8", "203.0.113.9", "other-one", "n1")),
    ([event("system:node:n7", "10.9.0.1")], event("system:node:n8", "10.9.0.1")),
    ([change(made("9", "eve", "10.9.0.1"), annotations={})], change(made("9", "eve", "10.9.0.2"), annotations={})),
])  # fmt: skip
def test_what_is_accepted_covers_nothing_more(lines: list[str], more: str) -> None:
    keys = [x["acceptAs"] for x in ask([*HOME, *lines])["notDetermined"]]
    assert ask([*HOME, *lines], accepted=keys)["verdict"] == "ok"
    open_(ask([*HOME, *lines, more], accepted=keys))


def test_the_way_of_pods_is_not_that_of_nodes() -> None:
    pods, nodes = ([*(of(i, "192.0.2.1") for i in range(12))],
                   [made(f"p{i}", f"system:node:w{i % 6}", "192.0.2.1") for i in range(12)])  # fmt: skip
    keys = [x["acceptAs"] for x in ask([*KUBELETS, *pods], big())["notDetermined"]]
    assert keys == ["way=pods:192.0.2.1"] and ask([*KUBELETS, *pods], big(), accepted=keys)["verdict"] == "ok"
    assert "the credentials of 6 nodes" in open_(ask([*nodes, *pods], big(), accepted=keys))


def test_many_addresses_are_few_things() -> None:
    world = [*cluster(), pod("six", "n1", "2600:1f13::1")]
    lines = [*HOME, *(used(f"g{i}", f"2600:1f13::{i + 9:x}", f"gone{i}", "n1") for i in range(50))]
    assert "(account shop/web)" in open_(ask(lines, world))  # the same network as a Pod's
    assert "(account" not in open_(ask(lines))
    assert len(ask(lines, world)["notDetermined"]) == len(ask(lines)["notDetermined"]) == 1
    lines = [*HOME, *(used("g", f"203.0.113.{i}", "gone", "n1", at=i) for i in range(50))]
    r = ask(lines)
    assert len(r["notDetermined"]) == 1 and len(r["notDetermined"][0]["addresses"]) == 50
    lines = [*HOME, used("g", "100.64.0.9", "gone", "n1"), used("h", "10.9.0.1", "gone", "n1")]
    assert len(ask(lines)["notDetermined"]) == 1


def test_an_address_that_goes_from_one_pod_to_the_next() -> None:
    world = cluster()
    ready = {"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": "2026-12-01T10:00:03Z"}
    world[-2]["status"]["conditions"] = [ready]  # the condition is written a little after the Pod's first request
    job = pod("job", "n2", "10.244.2.2")
    job["status"].update(phase="Succeeded", containerStatuses=[
        {"state": {"terminated": {"finishedAt": "2026-12-01T09:59:50Z"}}}])  # fmt: skip
    assert ask(HOME[:2], [job, *world])["verdict"] == "ok"
    # The minute between two clocks accuses nobody: neither who had the address before nor who got it after.
    late = pod("late", "n1", "10.244.1.9", made="2026-12-01T10:00:30Z")
    job["status"].update(podIP="10.244.1.9", podIPs=[{"ip": "10.244.1.9"}])
    assert "the Pod is not in the files" in open_(
        ask([*HOME, used("7", "10.244.1.9", "gone", "n1")], [*world, job, late])
    )


def test_a_pod_whose_uid_the_files_lack() -> None:
    world = cluster()
    del world[-2]["metadata"]["uid"]
    assert ask(HOME, world)["verdict"] == "ok"


def test_strange_tokens_are_accepted_by_their_addresses() -> None:
    lines = [*HOME, made("9", "system:node:n2", NODES["n2"]), used("9", "203.0.113.9", "")]
    keys = [ask(lines)["findings"][0]["acceptAs"]]
    assert ask(lines, accepted=keys)["verdict"] == "ok"
    assert ask([*lines, used("9", "203.0.113.8", "")], accepted=keys)["verdict"] == "at-risk"


def test_two_exports_of_one_cluster() -> None:
    def two(a: list[Obj], b: list[Obj]) -> Obj:
        files = [(n, load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": x})))
                 for n, x in (("a.json", a), ("b.json", b))]  # fmt: skip
        return tokens.report(files, tokens.read_log(HOME), every=True)

    old = cluster()
    assert two(old, cluster())["verdict"] == "ok"
    # Nodes say when a file was taken, and Pods alone do not.
    for split in (2, -1):  # by kind, and the Pods of one namespace in two files
        r = two(old[:split], old[split:])
        said = "the newest time in b.json is 2026-12-01 00:00:00Z: whose an address was after that is not known"
        assert said in open_(r) and len(r["notDetermined"]) == 1
    web = {k: v for k, v in old[-2].items() if k != "status"}
    web["metadata"] = {**web["metadata"]}
    del web["metadata"]["creationTimestamp"]
    assert "b.json does not say when it was taken" in open_(two(old[:-2], [web]))
    assert two(old, [*old[:2], pod("more", "n1", "10.244.1.9")])["verdict"] == "ok"  # by application, nodes in both
    assert ids(two(old, old[-2:-1])) == []  # all of them, and one alone
    manifest = {k: v for k, v in old[-2].items() if k != "status"}
    manifest["metadata"] = {"name": "web", "namespace": "shop"}
    assert ids(two(old, [manifest])) == []
    moved, ended, later = cluster(), cluster(), cluster()
    moved[-2]["status"].update(podIP="10.244.2.9", podIPs=[{"ip": "10.244.2.9"}])
    ended[-2]["status"]["phase"] = "Succeeded"
    later[1]["status"]["conditions"] = [{"type": "Ready", "lastHeartbeatTime": "2026-12-01T10:46:00Z"}]
    for new, why in ((moved, "Pod shop/web at different"), (ended, "Pod shop/web at different"), (later, "node n2 at"),
                     ([*without("other"), pod("late", "n1", "10.244.1.9")], "some Pods of namespace")):  # fmt: skip
        for a, b in ((old, new), (new, old)):
            with pytest.raises(ConfigError, match=why):
                two(a, b)
    with pytest.raises(ConfigError, match=r"e\.json and e\.json hold Pod shop/web"):
        ask(HOME, [*old, moved[-2]])


def test_a_log_that_goes_on_after_the_export() -> None:
    late = [event("system:node:n1", NODES["n1"], 60 * m) for m in range(3, 60, 5)]
    assert ask([*HOME, *late[:8]])["verdict"] == "ok"  # until 10:38, and the export is of 10:30
    r = ask([*HOME, *late])
    assert "the log goes on until 2026-12-01 10:58:00Z, and the newest time in e.json is 2026-12-01 10:30:00Z" in open_(
        r
    )
    assert ask([*HOME, *late], accepted=[r["notDetermined"][0]["acceptAs"]])["verdict"] == "ok"
    # Whoever has the address of a Pod of the export by then is not that Pod, and the Pod may have another one.
    said = open_(ask([*HOME, *late, used("7", "10.244.2.2", "gone", "n1", at=3500)]))
    assert "shop/gone (account shop/web) was used from 10.244.2.2: the Pod is not in the files" in said
    said = open_(ask([*HOME, *late, used("1", "10.244.2.7", at=3500)]))
    assert "the export is older than that, and the Pod may have got another address" in said
    said = open_(ask([*HOME, *late, event("system:node:n2", "172.18.0.77", 3500)]))
    assert "the export is older than that, and the node may have" in said
    # What was seen before that is judged as ever, and so is another node.
    r = ask([*HOME, *late, used("1", "203.0.113.9", at=9), used("1", "203.0.113.9", at=3500)])
    assert ids(r) == ["used-elsewhere"]
    assert ids(ask([*HOME, *late, used("1", NODES["n1"], at=3500)])) == ["used-elsewhere"]
    world = cluster()
    for o in world:
        o["metadata"].pop("creationTimestamp", None)
        o.get("status", {}).pop("conditions", None)
    assert "does not say when it was taken" in open_(ask(HOME, world))


def test_a_clock_that_is_far_ahead_is_not_believed() -> None:
    world = cluster()
    world[0]["status"]["conditions"][0] = {"type": "Ready", "lastHeartbeatTime": "2027-05-01T10:00:00Z"}
    later = change(used("7", "10.244.2.2", "gone", "n1"), requestReceivedTimestamp="2026-12-01T10:55:00.000000Z")
    assert "the newest time in e.json is 2026-12-01 10:30:00Z" in open_(ask([*HOME, later], world))


def test_the_range_of_a_node_ends_with_the_export() -> None:
    later = change(used("7", "10.244.2.7", "gone", "n1"), requestReceivedTimestamp="2026-12-01T10:55:00.000000Z")
    assert "10.244.2.7: the Pod is not in the files" in open_(ask([*HOME, later], ranged(cluster())))


def test_what_cannot_be_told() -> None:
    assert "every one" in open_(ask(HOME, every=False))
    bare = event("system:serviceaccount:shop:web", "10.244.2.2")
    assert "none says which token it was" in open_(ask([bare]))
    r = ask([*HOME, bare])
    assert "1 requests of accounts do not say which token it was: shop/web from 10.244.2.2" in open_(r)
    key = r["notDetermined"][0]["acceptAs"]
    other = event("system:serviceaccount:shop:maker", "203.0.113.9", verb="delete")
    open_(ask([*HOME, other], accepted=[key]))
    assert "no Pod and Node is in the files" in open_(ask(HOME, cluster()[2:7]))
    assert "1 lines of the audit log could not be read" in open_(ask([*HOME, "nonsense"]))
    assert "nothing here is accepted as x" in open_(ask(HOME, accepted=["x"]))
    assert "no request with one is in the log" in open_(ask(HOME[:1]))
    assert "holds no token being made" in open_(ask(HOME[1:]))
    page = json.dumps({"events": [{"message": x} for x in HOME], "nextToken": "x"})
    assert "one page of a longer answer" in open_(ask([page]))
    assert "holds no read by an account" in open_(ask([change(x, verb="create") for x in HOME]))


def test_a_log_that_leaves_reads_out() -> None:
    lines = [json.dumps({"category": "kube-audit-admin", "properties": {"log": x}}) for x in HOME]
    assert "leaves out every get and list" in open_(ask(lines))


def test_a_hole_in_the_log() -> None:
    late = change(used("1", "10.244.2.2", at=5), requestReceivedTimestamp="2026-12-05T10:00:00.000000Z")
    world = cluster()
    for i in (0, 1):
        world[i]["status"]["conditions"] = [{"type": "Ready", "lastHeartbeatTime": "2026-12-05T10:01:00Z"}]
    r = ask([*HOME, late], world)
    assert "the log holds nothing between 2026-12-01 10:00:02Z and 2026-12-05 10:00:00Z" in open_(r)
    assert ask([*HOME, late], world, accepted=[r["notDetermined"][0]["acceptAs"]])["verdict"] == "ok"


def test_the_whole_way_of_one_token(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": cluster()}))
    (tmp_path / "a.log").write_text("\n".join([*HOME, used("1", "203.0.113.9", at=9)]))
    call = ["posture", "tokens", "-f", str(tmp_path / "e.json"), "--audit-log", str(tmp_path / "a.log")]
    assert cli.main([*call, "--every-api-server", "--token", number("1")]) == 1
    said = capsys.readouterr().out
    assert f"token {number('1')}: account shop/web, Pod shop/web" in said
    assert "made by system:node:n2 at 2026-12-01 10:00:00Z from 172.18.0.4" in said
    assert said.count("  used: ") == 3
    cli.main([*call, "--token", number("2")])
    assert f"the token {number('2')} is not in the log" in capsys.readouterr().out


def test_a_token_is_never_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    whole = ".".join(("eyJ" + "a" * 20, "b" * 20, "c" * 20))
    r = ask([*HOME, used("1", "203.0.113.9", at=9, userAgent=f"x {whole}")])
    assert whole not in json.dumps(r) and "eyJ" not in json.dumps(r)
    r = ask([*HOME, used("1", "203.0.113.9", at=9, userAgent=f"{'x ' * 45}{whole}")])  # it is cut after that
    assert "eyJ" not in json.dumps(r)
    for wrong in (whole, "JTI=1", "x"):
        with pytest.raises(ConfigError):
            tokens.number(wrong)
    (tmp_path / "a.log").write_text("")
    assert cli.main(["posture", "tokens", "-f", "e", "--audit-log", str(tmp_path / "a.log"), "--token", whole]) == 2
    assert "eyJ" not in "".join(capsys.readouterr())


@pytest.mark.parametrize("change_", [
    {"user": 5}, {"user": {"username": "system:serviceaccount:shop:web", "extra": [1]}}, {"sourceIPs": "x"},
    {"annotations": [1]}, {"userAgent": {"a": 1}}, {"objectRef": 7}, {"sourceIPs": [{}, 5]}, {"auditID": 5},
    {"user": {"username": "system:serviceaccount:shop:web", "extra": {f"{KEY}credential-id": [{"a": 1}]}}},
])  # fmt: skip
def test_strange_events_are_no_crash(change_: Obj) -> None:
    ask([*HOME, change(HOME[1], **change_)])


@pytest.mark.parametrize("strange", [
    {"status": 5}, {"status": {"podIPs": [5], "conditions": [5], "containerStatuses": [5, {"state": 5}]}},
    {"spec": {"podCIDRs": ["x", 5]}, "kind": "Node"}, {"metadata": {"name": "web", "namespace": "shop", "labels": 5}},
    {"status": {"phase": "Failed", "containerStatuses": [{"state": {"terminated": {"finishedAt": 5}}}]}},
])  # fmt: skip
def test_strange_objects_are_no_crash(strange: Obj) -> None:
    ask(HOME, [*cluster()[:-2], {**cluster()[-2], **strange}])
