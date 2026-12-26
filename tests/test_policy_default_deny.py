"""`policy default-deny` (G674): close one namespace after the other, keep what is needed, leave open what is not known.

What must hold: a connection that was seen, or that a manifest declares, passes when every step is applied; what was not
watched is left open and said; and what nobody asked for is closed, asked of the evaluator behind `policy reach`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, isolate
from kube_noob.containment import observed
from kube_noob.debug import netpol
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.sanitize import safe_load_all_bounded
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
START, END = "2026-12-01T00:00:00Z", "2026-12-08T00:00:00Z"
BEFORE, MID, AFTER = "2026-11-30T23:59:00Z", "2026-12-04T12:00:00Z", "2026-12-08T00:01:00Z"
OLD = "2026-11-01T00:00:00Z"


def ns(name: str) -> Obj:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}


def node(name: str = "n1", made: str = OLD) -> Obj:
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name, "creationTimestamp": made}}


def app(name: str, space: str = "shop", kind: str = "Deployment", port: int = 8080, **spec: Any) -> list[Obj]:
    """A workload and the Pod that runs of it."""
    labels = {"app": name}
    inside = {"containers": [{"name": "c", "image": "i:1", "ports": [{"containerPort": port}]}], **spec}
    made = {"namespace": space, "creationTimestamp": OLD}
    top = {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, **made}, "spec": {
        "replicas": 1, "selector": {"matchLabels": labels}, "template": {
            "metadata": {"labels": labels}, "spec": inside}}}  # fmt: skip
    owner = {"apiVersion": "apps/v1", "kind": kind, "name": name, "controller": True}
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": f"{name}-0", "labels": labels, "ownerReferences": [owner], **made},
        "spec": {"nodeName": "n1", **inside}, "status": {"phase": "Running", "podIP": "10.0.0.5"}}  # fmt: skip
    return [top, pod]


def service(name: str, space: str = "shop", port: int = 80, target: Any = 8080, **spec: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": space},
            "spec": {"selector": {"app": name}, "ports": [{"port": port, "targetPort": target}], **spec}}  # fmt: skip


def end(name: str, space: str = "shop") -> Obj:
    return {"namespace": space, "pod_name": f"{name}-0", "labels": [f"k8s:app={name}"]}


WORLD: Obj = {"labels": ["reserved:world"]}
HOST: Obj = {"labels": ["reserved:host"]}
API: Obj = {"labels": ["reserved:kube-apiserver", "reserved:remote-node"]}


def flow(src: Obj, dst: Obj, port: int, way: str = "both", at: str = MID, **more: Any) -> list[str]:
    out = []
    proto, where, ips = more.pop("proto", "TCP"), more.pop("node", "n1"), more.pop("ips", ("10.0.0.5", "10.0.0.9"))
    for w in ("EGRESS", "INGRESS") if way == "both" else (way.upper(),):
        body = {"time": at, "verdict": "FORWARDED", "IP": {"source": ips[0], "destination": ips[1]},
                "l4": {proto: {"source_port": 40000, "destination_port": port}}, "source": src, "destination": dst,
                "traffic_direction": w, "is_reply": False, **more}  # fmt: skip
        out.append(json.dumps({"flow": body, "node_name": where, "time": at}))
    return out


def watched(*lines: list[str], where: str = "n1") -> list[str]:
    """The flows, with what a node that is watched for the whole window shows of something else."""
    others = [(end("a", "x"), end("b", "y"), 1111), (end("c", "z"), end("d", "w"), 2222)]
    around = [x for at in (BEFORE, AFTER) for s, d, p in others for x in flow(s, d, p, at=at, node=where)]
    return [*around, *(x for some in lines for x in some)]


def ask(objects: list[Obj], lines: list[str], **more: Any) -> tuple[Obj, dict[str, str]]:
    log = observed.read("flows.json", [x.encode() for x in lines])
    read = load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
    return isolate.report([("e.json", read)], [log], (START, END), **{"unfiltered": True, **more})


def policies(files: dict[str, str]) -> list[Obj]:
    return [d for body in files.values() for d in safe_load_all_bounded(body) if d]


def passes(objects: list[Obj], files: dict[str, str], src: str, dst: str, port: int, proto: str = "TCP") -> str:
    held = netpol.Inventory([*objects, *policies(files)])
    return str(netpol.check_reachability(held, src, dst, port, proto, suggest=False)["verdict"])


def shop() -> list[Obj]:
    return [node(), ns("shop"), ns("web"), *app("front", "web"), *app("orders"), *app("db", port=5432), *app("idle")]


SEEN = [flow(end("front", "web"), end("orders"), 8080), flow(end("orders"), end("db"), 5432)]


def test_what_was_seen_passes_and_the_rest_is_closed() -> None:
    r, files = ask(shop(), watched(*SEEN))
    assert r["verdict"] == "ready" and isolate.exit_code(r) == 0
    assert [s["namespace"] for s in r["steps"]] == ["web", "shop"]  # the one that others ask comes last
    assert passes(shop(), files, "web/front", "shop/orders", 8080) == "allowed"
    assert passes(shop(), files, "shop/orders", "shop/db", 5432) == "allowed"
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"
    assert passes(shop(), files, "shop/idle", "shop/orders", 8080) == "denied"
    assert passes(shop(), files, "shop/orders", "web/front", 8080) == "denied"
    assert all(p["spec"]["policyTypes"] == ["Ingress"] for p in policies(files))


def test_the_outgoing_side_is_closed_only_where_it_is_asked_for() -> None:
    dns = flow(end("orders"), end("coredns", "kube-system"), 53, proto="UDP")
    out = flow(end("orders"), WORLD, 443, "egress", ips=("10.0.0.5", "203.0.113.9"))
    api = flow(end("db"), API, 6443, "egress")
    world = [*shop(), ns("kube-system"), *app("coredns", "kube-system", port=53)]
    r, files = ask(world, watched(*SEEN, dns, out, api), egress=True)
    assert r["verdict"] == "ready" and "kube-system hold" in " ".join(r["notes"])
    held = {(p["metadata"]["name"], p["spec"]["policyTypes"][0]): p["spec"] for p in policies(files)}
    orders = held["kube-noob-keep-egress-deployment-orders", "Egress"]["egress"]
    assert {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}], "ports": [{"protocol": "TCP", "port": 443}]} in orders
    for proto in ("TCP", "UDP"):
        assert passes(world, files, "shop/orders", "kube-system/coredns", 53, proto) == "allowed"
    # No selector names the API server, so its port is kept for everybody, and that is said.
    db = held["kube-noob-keep-egress-deployment-db", "Egress"]["egress"]
    assert [r for r in db if "to" not in r and {"protocol": "TCP", "port": 6443} in r["ports"]]
    assert any("6443" in x and "for everybody" in x for s in r["steps"] for x in s["keptWider"])
    assert passes(world, files, "shop/orders", "web/front", 8080) == "denied"


def test_what_a_manifest_declares_is_kept_though_nobody_was_seen() -> None:
    hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration", "metadata": {
        "name": "guard"}, "webhooks": [{"name": "g", "clientConfig": {"service": {
            "namespace": "shop", "name": "orders", "port": 80}}}]}  # fmt: skip
    asks = {"env": [{"name": "DB_URL", "value": "postgres://db.shop.svc:5432/x"}]}
    late = app("report", "web")
    for o in late:
        spec = o["spec"].get("template", o)["spec"]
        spec["containers"][0] |= asks
    world = [*shop(), service("orders"), service("db", port=5432, target=5432), hook, *late]
    r, files = ask(world, watched())
    held = {p["metadata"]["name"]: p["spec"]["ingress"] for p in policies(files) if "ingress" in p["spec"]}
    assert held["kube-noob-keep-ingress-deployment-orders"] == [{"ports": [{"protocol": "TCP", "port": 8080}]}]
    assert passes(world, files, "web/report", "shop/db", 5432) == "allowed"
    assert passes(world, files, "web/front", "shop/db", 5432) == "denied"
    kept = " ".join(r["steps"][-1]["keptUnseen"])
    assert "webhook guard" in kept and "names Service shop/db in variable DB_URL" in kept


@pytest.mark.parametrize(("kind", "api", "spec"), [
    ("Ingress", "networking.k8s.io/v1", {"rules": [{"http": {"paths": [
        {"path": "/", "backend": {"service": {"name": "orders", "port": {"number": 80}}}}]}}]}),
    ("Ingress", "networking.k8s.io/v1", {"defaultBackend": {"service": {"name": "orders", "port": {"number": 80}}}}),
    ("Route", "route.openshift.io/v1", {"to": {"kind": "Service", "name": "orders"}}),
    ("HTTPRoute", "gateway.networking.k8s.io/v1", {"rules": [{"backendRefs": [{"name": "orders", "port": 80}]}]}),
])  # fmt: skip
def test_a_route_keeps_the_port_behind_it(kind: str, api: str, spec: Obj) -> None:
    route = {"apiVersion": api, "kind": kind, "metadata": {"name": "r", "namespace": "shop"}, "spec": spec}
    r, files = ask([*shop(), service("orders"), route], watched())
    assert any(f"{kind} shop/r" in x for x in r["steps"][-1]["keptUnseen"])
    assert passes(shop(), files, "web/front", "shop/orders", 8080) == "allowed"
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


def test_a_service_for_outsiders_and_a_port_nobody_can_tell() -> None:
    r, _ = ask([*shop(), service("orders", type="LoadBalancer")], watched())
    assert "LoadBalancer Service orders" in " ".join(r["steps"][-1]["keptUnseen"])
    assert r["steps"][-1]["namespace"] == "shop"
    r, files = ask([*shop(), service("orders", type="NodePort", target="http")], watched())
    assert r["verdict"] == "not-determined" and "names a port that its Pods do not name" in str(r["steps"])
    assert passes(shop(), files, "web/front", "shop/orders", 9999) == "allowed"


@pytest.mark.parametrize("lines", [
    watched(*SEEN)[4:],  # nothing before the window
    [*watched(*SEEN), "no json"],
    [*watched(*SEEN), json.dumps({"lost_events": {"num_events_lost": "3"}, "node_name": "n1", "time": MID})],
    flow(end("orders"), end("db"), 5432, at=BEFORE) + flow(end("orders"), end("db"), 5432, at=AFTER),  # a filter
    [],
])  # fmt: skip
def test_what_was_not_watched_is_left_open(lines: list[str]) -> None:
    r, files = ask(shop(), lines)
    assert r["verdict"] == "not-determined" and isolate.exit_code(r) == 5
    assert all(not s["closes"] and s["leftOpen"] for s in r["steps"])
    for src, dst, port in (("web/front", "shop/db", 5432), ("shop/idle", "web/front", 8080)):
        assert passes(shop(), files, src, dst, port) == "allowed"
    # What starts there later is closed all the same.
    new = [*shop(), *app("new")]
    assert passes(new, files, "web/front", "shop/new", 8080) == "denied"


def test_the_word_on_the_filter_is_asked_for() -> None:
    r, _ = ask(shop(), watched(*SEEN), unfiltered=False)
    assert r["verdict"] == "not-determined" and "--flows-unfiltered" in str(r["notDetermined"])


def test_a_second_node_that_nobody_watched() -> None:
    world = [*shop(), node("n2")]
    r, _ = ask(world, watched(*SEEN))
    # Each Pod that a record is about was on n1, which was watched; of the idle one nobody can say.
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["open=ingress:Deployment/shop/idle"]
    gone = flow(end("orders"), {"namespace": "shop", "pod_name": "db-1", "labels": []}, 5432)
    r, _ = ask(world, watched(*SEEN, gone))
    assert "open=ingress:Deployment/shop/db" in str(r["notDetermined"])
    assert ask(shop(), watched(*SEEN, gone))[0]["verdict"] == "ready"  # every node was watched, wherever it was
    r, _ = ask([*shop(), node("n2", MID)], [*watched(*SEEN), *watched(where="n2")[4:]])  # it came later
    assert r["verdict"] == "ready"


def test_what_did_not_run_is_said_and_can_be_accepted() -> None:
    inside = {"containers": [{"name": "c", "image": "i:1"}], "restartPolicy": "Never"}
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "yearly", "namespace": "web"}, "spec": {
        "schedule": "0 0 1 1 *", "jobTemplate": {"spec": {"template": {
            "metadata": {"labels": {"app": "yearly"}}, "spec": inside}}}}}  # fmt: skip
    r, _ = ask([*shop(), job], watched(*SEEN))
    assert r["verdict"] == "not-determined"
    keys = [x["acceptAs"] for x in r["notDetermined"]]
    assert "quiet=CronJob/web/yearly" in keys and "open=ingress:CronJob/web/yearly" in keys
    again, _ = ask([*shop(), job], watched(*SEEN), accepted=keys)
    assert again["verdict"] == "ready" and len(again["acceptedUndetermined"]) == len(keys)
    job["spec"]["suspend"] = True
    assert "quiet=" not in str(ask([*shop(), job], watched(*SEEN))[0]["notDetermined"])


def test_a_young_workload_is_left_open() -> None:
    world = shop()
    for o in world:
        if o["metadata"]["name"] in ("db", "db-0"):
            o["metadata"]["creationTimestamp"] = MID
    r, files = ask(world, watched(*SEEN))
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["open=ingress:Deployment/shop/db"]
    assert passes(world, files, "web/front", "shop/db", 5432) == "allowed"


def test_what_a_policy_holds_today_is_left_as_it_is() -> None:
    today = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {
        "name": "db", "namespace": "shop"}, "spec": {"podSelector": {"matchLabels": {"app": "db"}}, "ingress": [
            {"from": [{"podSelector": {"matchLabels": {"app": "orders"}}}]}]}}  # fmt: skip
    r, files = ask([*shop(), today], watched(*SEEN))
    assert "db" not in str([p["metadata"]["name"] for p in policies(files)])
    deny = {**today, "metadata": {"name": "all", "namespace": "shop"}, "spec": {"podSelector": {}}}
    r, _ = ask([*shop(), deny], watched(*SEEN))
    assert [s["namespace"] for s in r["steps"]] == ["web"] and "held by a default-deny already" in str(r["notes"])
    r, files = ask([ns("shop"), node(), *app("db"), deny], watched())
    assert r["verdict"] == "nothing-to-do" and not files


def test_a_namespace_that_has_to_wait() -> None:
    bare = {"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": "bare", "namespace": "web", "creationTimestamp": OLD}, "spec": {
            "nodeName": "n1", "containers": [{"name": "c", "image": "i:1"}]},
            "status": {"phase": "Running"}}  # fmt: skip
    r, _ = ask([*shop(), bare], watched(*SEEN))
    assert [s["namespace"] for s in r["steps"]] == ["shop"] and "waits=web" in str(r["notDetermined"])
    calico = {"apiVersion": "projectcalico.org/v3", "kind": "GlobalNetworkPolicy", "metadata": {"name": "g"}}
    r, files = ask([*shop(), calico], watched(*SEEN))
    assert r["verdict"] == "not-determined" and not files
    r, _ = ask([o for o in shop() if o["metadata"]["name"] != "web"], watched(*SEEN))
    assert [s["namespace"] for s in r["steps"]] == ["shop"]


def test_what_no_policy_can_name() -> None:
    ping = flow(end("front", "web"), end("idle"), 0, proto="ICMPv4")
    r, _ = ask(shop(), watched(*SEEN, ping))
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["open=ingress:Deployment/shop/idle"]
    probe = flow(HOST, end("idle"), 8080, "ingress")
    assert ask(shop(), watched(*SEEN, probe))[0]["verdict"] == "ready"
    dropped = flow(end("front", "web"), end("db"), 5432, verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    _, files = ask(shop(), watched(*SEEN, dropped))
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


def test_a_pod_that_is_gone_keeps_its_namespace_and_a_stateful_set_itself() -> None:
    gone = flow({"namespace": "web", "pod_name": "batch-28391-abcde", "labels": []}, end("db"), 5432)
    r, files = ask(shop(), watched(*SEEN, gone))
    assert r["verdict"] == "ready" and "its namespace is kept" in str(r["steps"][-1]["keptWider"])
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "allowed"
    world = [node(), ns("shop"), *app("pg", kind="StatefulSet", port=5432)]
    _, files = ask(world, watched())
    assert passes(world, files, "shop/pg", "shop/pg", 7000) == "allowed"


def test_the_files_are_asked_before_they_are_written(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(isolate, "_seen", lambda *_: None)
    with pytest.raises(KubeNoobError, match="would cut ingress"):
        ask(shop(), watched(*SEEN))


def test_the_command_writes_the_steps_and_never_over_old_ones(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": shop()}))
    (tmp_path / "f.json").write_text("\n".join(watched(*SEEN)))
    out = tmp_path / "steps"
    call = ["policy", "default-deny", "-f", str(tmp_path / "e.json"), "--flows", str(tmp_path / "f.json"),
            "--flows-unfiltered", "--window-start", START, "--window-end", END, "-o", str(out)]  # fmt: skip
    assert cli.main(call) == 0
    said = capsys.readouterr().out
    assert "step 1: web" in said and f"kubectl apply -f {out}/01-web.yaml" in said
    assert sorted(p.name for p in out.iterdir()) == ["01-web.yaml", "02-shop.yaml"]
    assert cli.main(call) == 2 and "not empty" in capsys.readouterr().err
    assert cli.main([*call[:-2], "-n", "nowhere"]) == 2


def test_a_strange_input_does_not_crash() -> None:
    world = shop()
    world[3]["spec"]["template"]["spec"]["containers"][0]["env"] = 5
    with pytest.raises(ConfigError):
        ask([*world, service("orders")], watched(*SEEN))
    with pytest.raises(ConfigError, match="start is not before"):
        log = observed.read("f", [])
        isolate.report([], [log], (END, START))
