"""`policy default-deny` (G674): close one namespace after the other, keep what is needed, leave open what is not known.

What must hold: a connection that was seen, or that a manifest declares, passes when every step is applied; what was not
watched is left open and said; and what nobody asked for is closed, asked of the evaluator behind `policy reach`."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, isolate
from kube_noob.containment import observed
from kube_noob.debug import netpol
from kube_noob.errors import ConfigError
from kube_noob.sanitize import safe_load_all_bounded
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
START, END = "2026-12-01T00:00:00Z", "2026-12-01T01:00:00Z"
BEFORE, MID, AFTER = "2026-11-30T23:58:00Z", "2026-12-01T00:30:00Z", "2026-12-01T01:02:00Z"
TIMES = [BEFORE, *(f"2026-12-01T00:{m:02d}:00Z" for m in range(3, 60, 5)), AFTER]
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
    """A connection as Cilium 1.19 writes it on one node: the way there is egress and the way back ingress, whichever
    end the node holds (read off a cluster by scripts/default_deny_kind_test.py)."""
    proto, where, ips = more.pop("proto", "TCP"), more.pop("node", "n1"), more.pop("ips", ("10.0.0.5", "10.0.0.9"))
    back = more.pop("back", port)
    there = {"IP": {"source": ips[0], "destination": ips[1]}, "source": src, "destination": dst, "is_reply": False,
             "l4": {proto: {"source_port": 40000, "destination_port": port}}, "traffic_direction": "EGRESS",
    }  # fmt: skip
    answer = {"IP": {"source": ips[1], "destination": ips[0]}, "source": dst, "destination": src, "is_reply": True,
              "l4": {proto: {"source_port": back, "destination_port": 40000}}, "traffic_direction": "INGRESS",
    }  # fmt: skip
    held = {"both": [there, answer], "there": [there], "back": [answer]}[way]
    return [json.dumps({"flow": {"time": at, "verdict": "FORWARDED", **f, **more}, "node_name": where, "time": at})
            for f in held]  # fmt: skip


def watched(*lines: list[str], where: str = "n1", times: list[str] = TIMES) -> list[str]:
    """The flows, with what a node that is watched for the whole window shows all the time: probes and lookups."""
    dns = [{"labels": [], "namespace": "kube-system", "pod_name": f"coredns-{i}"} for i in (0, 1)]
    around = [x for at in times for f in (
        flow(HOST, dns[0], 8080, at=at, node=where, ips=("10.0.0.1", "10.0.0.2")),
        flow(end("a", "x"), dns[1], 53, at=at, node=where, proto="UDP"),
        flow(HOST, end("a", "x"), 9090, at=at, node=where, ips=("10.0.0.1", "10.0.0.3"))) for x in f]  # fmt: skip
    return [*around, *(x for some in lines for x in some)]


def ask(objects: list[Obj], lines: list[str], **more: Any) -> tuple[Obj, dict[str, str]]:
    log = observed.read("flows.json", [x.encode() for x in lines])
    read = load_documents(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}))
    return isolate.report([("e.json", read)], [log], (START, END), **{"unfiltered": True, "complete": True, **more})


def policies(files: dict[str, str]) -> list[Obj]:
    return [d for n, body in files.items() if "/" not in n for d in safe_load_all_bounded(body) if d]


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
    out = flow(end("orders"), WORLD, 443, ips=("10.0.0.5", "203.0.113.9"))
    api = flow(end("db"), API, 6443)
    world = [*shop(), ns("kube-system"), *app("coredns", "kube-system", port=53)]
    r, files = ask(world, watched(*SEEN, dns, out, api), egress=True)
    assert r["verdict"] == "ready" and "kube-system: these hold" in " ".join(r["notes"])
    held = {(p["metadata"]["name"], p["spec"]["policyTypes"][0]): p["spec"] for p in policies(files)}
    orders = held["kube-noob-egress-deployment-orders", "Egress"]["egress"]
    for cidr in ("0.0.0.0/0", "::/0"):
        assert {"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"protocol": "TCP", "port": 443}]} in orders
    for proto in ("TCP", "UDP"):
        assert passes(world, files, "shop/orders", "kube-system/coredns", 53, proto) == "allowed"
    # No selector names the API server, so its port is kept for everybody, and that is said.
    db = held["kube-noob-egress-deployment-db", "Egress"]["egress"]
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
    assert held["kube-noob-ingress-deployment-orders"] == [{"ports": [{"protocol": "TCP", "port": 8080}]}]
    assert passes(world, files, "web/report", "shop/db", 5432) == "allowed"
    assert passes(world, files, "web/front", "shop/db", 5432) == "denied"
    kept = " ".join(r["steps"][-1]["keptDeclared"])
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
    assert any(f"{kind} shop/r" in x for x in r["steps"][-1]["keptDeclared"])
    assert passes(shop(), files, "web/front", "shop/orders", 8080) == "allowed"
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


def test_a_service_for_outsiders_and_a_port_nobody_can_tell() -> None:
    r, _ = ask([*shop(), service("orders", type="LoadBalancer")], watched())
    assert "LoadBalancer Service orders" in " ".join(r["steps"][-1]["keptDeclared"])
    assert r["steps"][-1]["namespace"] == "shop"
    r, files = ask([*shop(), service("orders", type="NodePort", target="http")], watched())
    assert r["verdict"] == "not-determined" and "names a port that its Pods do not name" in str(r["steps"])
    assert passes(shop(), files, "web/front", "shop/orders", 9999) == "allowed"


@pytest.mark.parametrize("lines", [
    watched(*SEEN, times=TIMES[1:]),  # nothing before the window
    watched(*SEEN, times=[*TIMES[:3], *TIMES[7:]]),  # a hole of 25 minutes
    [x for x in watched(*SEEN) if '"INGRESS"' not in x],  # one direction only
    [*watched(*SEEN), *watched(where="east/n1")],  # two clusters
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
    assert r["verdict"] == "ready"  # each Pod was on n1 all the time, which was watched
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
    assert [s["namespace"] for s in r["steps"]] == ["web"] and "default-deny for ingress already" in str(r["notes"])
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
    probe = flow(HOST, end("idle"), 8080)
    assert ask(shop(), watched(*SEEN, probe))[0]["verdict"] == "ready"
    dropped = flow(end("front", "web"), end("db"), 5432, verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    _, files = ask(shop(), watched(*SEEN, dropped))
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


def test_a_pod_that_is_gone_keeps_its_namespace_and_a_stateful_set_itself() -> None:
    gone = flow({"namespace": "web", "pod_name": "batch-28391-abcde", "labels": []}, end("db"), 5432)
    r, files = ask(shop(), watched(*SEEN, gone))
    assert "its namespace is kept" in str(r["steps"][-1]["keptWider"])
    # What starts like it later would have no policy, and that is asked.
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["gone=web"]
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "allowed"
    world = [node(), ns("shop"), *app("pg", kind="StatefulSet", port=5432)]
    _, files = ask(world, watched())
    assert passes(world, files, "shop/pg", "shop/pg", 7000) == "allowed"


def test_the_files_are_asked_before_they_are_written(monkeypatch: pytest.MonkeyPatch) -> None:
    real = isolate._seen

    def forgetful(world: Any, w: Any, way: str) -> None:
        if w.ref != "Deployment/shop/db":
            real(world, w, way)

    monkeypatch.setattr(isolate, "_seen", forgetful)
    r, files = ask(shop(), watched(*SEEN))
    assert "would cut ingress" in str(r["notDetermined"]) and "mistake in kube-noob" in str(r["notDetermined"])
    assert [s["namespace"] for s in r["steps"]] == ["web"] and set(files) == {"01-web.yaml", "undo/01-web.yaml"}


def test_the_command_writes_the_steps_and_never_over_old_ones(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "e.json").write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": shop()}))
    (tmp_path / "f.json").write_text("\n".join(watched(*SEEN)))
    out = tmp_path / "steps"
    call = ["policy", "default-deny", "-f", str(tmp_path / "e.json"), "--flows", str(tmp_path / "f.json"),
            "--flows-unfiltered", "--complete",
            "--window-start", START, "--window-end", END, "-o", str(out)]  # fmt: skip
    assert cli.main(call) == 0
    said = capsys.readouterr().out
    assert "step 1: web" in said and f"kubectl apply -f {out}/01-web.yaml" in said
    assert sorted(p.name for p in out.iterdir()) == ["01-web.yaml", "02-shop.yaml", "undo"]
    assert sorted(p.name for p in (out / "undo").iterdir()) == ["01-web.yaml", "02-shop.yaml"]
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


# -- what a review found: outages that were called ready ---------------------------------------------------------------


@pytest.mark.parametrize(("way", "back"), [("there", 5432), ("back", 5432), ("back", 80)])
def test_a_connection_that_one_kind_of_record_shows_is_kept_at_both_ends(way: str, back: int) -> None:
    """Two Pods of one node, or a record that got lost: an answer names the port of the Service where one was asked."""
    world = [*shop(), service("db", port=80, target=5432), ns("kube-system"), *app("coredns", "kube-system")]
    r, files = ask(world, watched(flow(end("orders"), end("db"), 5432, way, back=back)), egress=True)
    assert r["verdict"] == "ready"
    assert passes(world, files, "shop/orders", "shop/db", 5432) == "allowed"
    assert passes(world, files, "shop/idle", "shop/db", 5432) == "denied"


def owned(name: str, owner: tuple[str, str, str], labels: dict[str, str], space: str = "shop") -> Obj:
    pod = app(name, space)[1]
    pod["metadata"] |= {"name": name, "labels": labels, "ownerReferences": [
        {"apiVersion": owner[0], "kind": owner[1], "name": owner[2], "controller": True}]}  # fmt: skip
    return pod


def test_the_pods_of_an_operator_are_selected_by_what_the_next_one_has_too() -> None:
    pg = ("postgresql.cnpg.io/v1", "Cluster", "pg")
    one, two, three = (owned(f"pg-{i}", pg, {"cnpg.io/cluster": "pg", "cnpg.io/instanceName": f"pg-{i}", "role": role})
                       for i, role in ((1, "primary"), (2, "replica"), (3, "replica")))  # fmt: skip
    asks = flow(end("orders"), {"namespace": "shop", "pod_name": "pg-1", "labels": []}, 5432)
    for held in ([one, two], [one]):
        r, files = ask([*shop(), *held], watched(*SEEN, asks))
        assert "ingress of Cluster/shop/pg" in str(r["steps"][-1]["closes"])
        later = [*shop(), one, two, three]
        assert passes(later, files, "shop/orders", "shop/pod/pg-3", 5432) == "allowed"
        assert passes(later, files, "shop/idle", "shop/pod/pg-3", 5432) == "denied"
    only = owned("x-1", ("a.b/v1", "Thing", "x"), {"pod-template-hash": "1"})
    assert "waits=shop" in str(ask([*shop(), only], watched(*SEEN))[0]["notDetermined"])


def test_a_new_release_of_a_rollout_is_selected_too() -> None:
    def release(tag: str) -> list[Obj]:
        labels = {"app": "pay", "rollouts-pod-template-hash": tag}
        sets, pod = app(f"pay-{tag}", kind="ReplicaSet")
        sets["spec"] |= {"selector": {"matchLabels": labels}}
        sets["spec"]["template"]["metadata"]["labels"] = labels
        sets["metadata"]["ownerReferences"] = [
            {"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout", "name": "pay", "controller": True}
        ]
        pod["metadata"]["labels"] = labels
        return [sets, pod]

    asks = flow(end("orders"), {"namespace": "shop", "pod_name": "pay-1-0", "labels": []}, 8080)
    _, files = ask([*shop(), *release("1")], watched(*SEEN, asks))
    assert passes([*shop(), *release("2")], files, "shop/orders", "shop/pay-2", 8080) == "allowed"


def test_what_the_window_does_not_show_of_a_pod() -> None:
    def closed(world: list[Obj], lines: list[str]) -> str:
        return " ".join(x for s in ask(world, lines)[0]["steps"] for x in s["closes"])

    world = shop()
    for made in (MID, AFTER, "2026-12-01T09:00:00Z"):  # its only Pod is younger than the window
        world[8]["metadata"]["creationTimestamp"] = made
        assert world[8]["metadata"]["name"] == "db-0" and "Deployment/shop/db" not in closed(world, watched(*SEEN[:1]))
    old = {"namespace": "shop", "pod_name": "db-9", "labels": []}
    early, later = (flow(end("orders"), old, 5432, at=at) for at in (TIMES[1], TIMES[-2]))
    assert "Deployment/shop/db" in closed(world, watched(*SEEN, early, later))  # an older one was there
    assert "Deployment/shop/db" not in closed(world, watched(*SEEN[:1], early))  # for a moment only
    late = [*shop(), node("n2", "2026-12-01T00:20:00Z")]
    assert closed(late, [*watched(), *watched(where="n2", times=TIMES[6:])])
    r, _ = ask(late, [*watched(early), *watched(where="n2", times=TIMES[11:])])
    assert "open=ingress:Deployment/shop/db" in str(r["notDetermined"])
    lost = json.dumps({"lost_events": {"num_events_lost": "3"}, "node_name": "n9", "time": MID})
    r, _ = ask(shop(), [*watched(early), lost])
    assert "open=ingress:Deployment/shop/db" in str(r["notDetermined"])


def test_a_cron_job_that_ran_before_the_window_only() -> None:
    inside = {"containers": [{"name": "c", "image": "i:1"}], "restartPolicy": "Never"}
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "nightly", "namespace": "shop"}, "spec": {
        "schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": {
            "metadata": {"labels": {"app": "nightly"}}, "spec": inside}}}}}  # fmt: skip
    ran = {"namespace": "shop", "pod_name": "nightly-29410560-abcde", "labels": []}
    for at, key in ((BEFORE, True), (MID, False)):
        r, _ = ask([*shop(), job], watched(*SEEN, flow(ran, end("db"), 5432, at=at)))
        assert ("quiet=CronJob/shop/nightly" in str(r["notDetermined"])) is key


def test_the_labels_of_the_pods_that_run_decide() -> None:
    world = shop()
    world[8]["metadata"]["labels"] = {"app": "db", "quarantine": "true"}
    shut = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {
        "name": "q", "namespace": "shop"}, "spec": {
            "podSelector": {"matchLabels": {"quarantine": "true"}}}}  # fmt: skip
    r, files = ask([*world, shut], watched(*SEEN))
    assert "waits=shop" in str(r["notDetermined"]) and "02-shop.yaml" not in files
    front = service("pg", port=5432, target=5432, type="LoadBalancer", selector={"role": "primary"})
    world[8]["metadata"]["labels"] = {"app": "db", "role": "primary"}
    _, files = ask([*world, front], watched(*SEEN))
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "allowed"


def one_by_one(objects: list[Obj], docs: list[Obj], pairs: list[tuple[str, str, int]]) -> None:
    for n in range(len(docs) + 1):
        for src, dst, port in pairs:
            held = netpol.Inventory([*objects, *docs[:n]])
            said = netpol.check_reachability(held, src, dst, port, "TCP", suggest=False)["verdict"]
            assert said == "allowed", (n, src, dst)


def test_nothing_is_cut_while_a_file_is_applied_or_undone() -> None:
    admin = app("dbadmin")
    for labels in (admin[0]["spec"]["selector"]["matchLabels"], admin[0]["spec"]["template"]["metadata"]["labels"],
                   admin[1]["metadata"]["labels"]):  # fmt: skip
        labels |= {"app": "db", "role": "admin"}  # the Deployment db selects its Pods as well
    world = [*shop(), *admin]
    lines = watched(*SEEN, flow(end("front", "web"), end("dbadmin"), 8080))
    _, files = ask(world, lines, egress=True)
    pairs = [("web/front", "shop/orders", 8080), ("shop/orders", "shop/db", 5432), ("web/front", "shop/dbadmin", 8080)]
    done: list[Obj] = []
    for name in ("01-web.yaml", "02-shop.yaml"):
        docs = [d for d in safe_load_all_bounded(files[name]) if d]
        one_by_one([*world, *done], docs, pairs)
        undo = [d for d in safe_load_all_bounded(files[f"undo/{name}"]) if d]
        assert undo == docs[::-1]
        for n in range(len(undo) + 1):
            one_by_one([*world, *done, *undo[n:]], [], pairs)
        done += docs
    world[-1]["metadata"]["labels"] = world[8]["metadata"]["labels"] = {"app": "db", "role": "admin"}
    r, _ = ask(world, lines)
    assert "select each other's Pods" in str(r["notDetermined"])


@pytest.mark.parametrize(("value", "extra"), [
    ("tcp://db.shop:5432", {}), ("db.shop.svc.cluster.local", {}), ("db-0.db.shop.svc:5432", {}),
    ("http://10.96.0.7:80/x", {"clusterIP": "10.96.0.7"}), ("a=b,db.shop", {}),
])  # fmt: skip
@pytest.mark.parametrize("where", ["env", "args", "init"])
def test_a_service_that_a_workload_names_is_kept(value: str, extra: Obj, where: str) -> None:
    late = app("report", "web")
    for o in late:
        spec = o["spec"].get("template", o)["spec"]
        if where == "init":
            spec["initContainers"] = [{"name": "wait", "image": "i:1", "command": ["nc", value]}]
        else:
            spec["containers"][0][where] = [value] if where == "args" else [{"name": "PGHOST", "value": value}]
    world = [*shop(), service("db", port=80, target=5432, **extra), *late]
    _, files = ask(world, watched(), egress=True)
    assert passes(world, files, "web/report", "shop/db", 5432) == "allowed"
    assert passes(world, files, "web/front", "shop/db", 5432) == "denied"


@pytest.mark.parametrize(("value", "says"), [
    ("db", True), ("postgres://u:p@db/x", True), ("db:5432", True), ("http://db", True), ("web-db", False),
    ("--db", False), ("/var/db/x", False), ("dbx", False),
])  # fmt: skip
def test_the_short_name_of_a_service_in_its_own_namespace(value: str, says: bool) -> None:
    assert isolate._says(value, "db", "shop", True, "") is says
    assert not isolate._says(value, "db", "shop", False, "")


def test_a_headless_service_leads_to_whatever_port_is_named() -> None:
    late = app("report", "web")
    late[1]["spec"]["containers"][0]["env"] = [{"name": "K", "value": "db-0.db.shop.svc:9092"}]
    world = [*shop(), service("db", port=80, target=5432, clusterIP="None"), *late]
    _, files = ask(world, watched())
    assert passes(world, files, "web/report", "shop/db", 9092) == "allowed"


def test_a_declaration_that_leads_nowhere_is_said() -> None:
    hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration", "metadata": {
        "name": "m"}, "webhooks": [{"name": "g", "clientConfig": {
            "url": "https://guard.shop.svc:8443/x"}}]}  # fmt: skip
    crd = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "c"},
           "spec": {"conversion": {"webhook": {"clientConfig": {"service": {
               "name": "conv", "namespace": "shop"}}}}}}  # fmt: skip
    r, _ = ask([*shop(), hook, crd], watched(*SEEN))
    assert {x["acceptAs"] for x in r["notDetermined"]} == {"front=shop/guard", "front=shop/conv"}
    by_hand = service("orders", type="LoadBalancer")
    del by_hand["spec"]["selector"]
    part = {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {
        "name": "o-1", "namespace": "shop", "labels": {"kubernetes.io/service-name": "orders"}},
        "endpoints": [{"addresses": ["10.0.0.7"], "targetRef": {"kind": "Pod", "name": "orders-0"}}],
        "ports": [{"port": 8080}]}  # fmt: skip
    _, files = ask([*shop(), by_hand, part], watched(*SEEN))
    assert passes(shop(), files, "web/front", "shop/orders", 8080) == "allowed"
    assert passes(shop(), files, "shop/idle", "shop/orders", 8080) == "allowed"


def test_a_host_port_and_a_caller_on_the_own_node() -> None:
    world = shop()
    box = world[6]["spec"]["containers"][0]
    assert world[6]["metadata"]["name"] == "orders-0"
    box["readinessProbe"] = {"httpGet": {"port": 8080}}
    probe, scrape = (flow(HOST, end("orders"), port) for port in (8080, 9187))
    _, files = ask(world, watched(probe))
    assert passes(world, files, "web/front", "shop/orders", 8080) == "denied"
    r, files = ask(world, watched(scrape))
    assert "9187" in str(r["steps"][-1]["keptWider"])
    assert passes(world, files, "web/front", "shop/orders", 9187) == "allowed"
    box["ports"][0]["hostPort"] = 80
    r, files = ask(world, watched())
    assert "its hostPort" in str(r["steps"][-1]["keptDeclared"])


def test_an_allow_all_is_no_default_deny_and_an_earlier_run_is_written_anew() -> None:
    every = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {
        "name": "all", "namespace": "shop"}, "spec": {"podSelector": {}, "ingress": [{}]}}  # fmt: skip
    r, _ = ask([*shop(), every], watched(*SEEN))
    assert "waits=shop" in str(r["notDetermined"])
    _, first = ask(shop(), watched(*SEEN)[8:])
    assert "open" in first["02-shop.yaml"]
    r, second = ask([*shop(), *policies(first)], watched(*SEEN))
    assert r["verdict"] == "ready" and "of an earlier run" in str(r["notes"])
    names = [[p["metadata"]["name"] for p in policies(x)] for x in (first, second)]
    assert names[0] == names[1]  # so that an apply replaces each


def test_what_the_files_do_not_hold_is_asked() -> None:
    r, _ = ask(shop(), watched(*SEEN), complete=False)
    assert "They hold no Service" in str(r["notDetermined"]) and r["verdict"] == "not-determined"


def test_an_address_outside_that_a_manifest_names() -> None:
    world = shop()
    world[5]["spec"]["template"]["spec"]["containers"][0]["env"] = [
        {"name": "SMTP", "value": "smtp://mail.example.com:587"}, {"name": "S3", "value": "https://s3.example.com/x"},
        {"name": "HERE", "value": "http://db.shop:81"}]  # fmt: skip
    assert world[5]["metadata"]["name"] == "orders"
    _, files = ask(world, watched(), egress=True)
    rules = next(p for p in policies(files) if p["metadata"]["name"] == "kube-noob-egress-deployment-orders")
    assert {p["port"] for r in rules["spec"]["egress"] if "to" in r for p in r["ports"]} == {587, 443}


def test_the_time_does_not_grow_with_workloads_times_records(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real = observed._anchors

    def count(*a: Any) -> list[str]:
        nonlocal calls
        calls += 1
        return real(*a)

    monkeypatch.setattr(observed, "_anchors", count)
    ask([*shop(), node("n2"), *(o for i in range(20) for o in app(f"w{i}"))], watched(*SEEN))
    assert calls <= 2


@pytest.mark.parametrize("change", [
    {"kind": [5]}, {"metadata": {"name": "x", "namespace": "shop", "ownerReferences": 1.5}},
    {"spec": {"ports": [{"port": 80, "targetPort": "\u00b2"}], "selector": {"app": "db"}, "type": "NodePort"}},
])  # fmt: skip
def test_a_field_of_another_type_is_no_crash(change: Obj) -> None:
    with contextlib.suppress(ConfigError):
        ask([*shop(), {**service("x"), **change}], watched(*SEEN))


# -- a second review ---------------------------------------------------------------------------------------------------


def test_a_second_run_keeps_what_the_first_one_kept() -> None:
    _, files = ask(shop(), watched(*SEEN))
    held = policies(files)
    db = next(p for p in held if p["metadata"]["name"] == "kube-noob-ingress-deployment-db")
    db["spec"]["ingress"].append({"from": [{"podSelector": {"matchLabels": {"app": "idle"}}}]})  # by hand
    r, again = ask([*shop(), *held], watched(SEEN[0]))
    assert r["verdict"] == "ready"
    for src in ("shop/orders", "shop/idle"):
        assert passes(shop(), again, src, "shop/db", 5432) == "allowed"
    assert passes(shop(), again, "web/front", "shop/db", 5432) == "denied"
    r, again = ask([*shop(), *held], watched()[:9])  # nobody watched: what is closed is not opened for that
    assert passes(shop(), again, "web/front", "shop/db", 5432) == "denied"
    drop = flow(end("front", "web"), end("db"), 5432, "there", verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    r, _ = ask([*shop(), *held], watched(*SEEN, drop))
    assert "dropped=shop" in str(r["notDetermined"]) and "web/front-0 to shop/db-0 TCP 5432" in str(r["notDetermined"])
    assert ask(shop(), watched(*SEEN, drop))[0]["verdict"] == "ready"


def test_the_undo_of_a_second_run_leaves_the_first_one() -> None:
    world = [*shop(), ns("kube-system"), *app("coredns", "kube-system")]
    _, first = ask(world, watched(*SEEN))
    r, second = ask([*world, *policies(first)], watched(*SEEN), egress=True)
    undo = [d for n, x in second.items() if n.startswith("undo/0") for d in safe_load_all_bounded(x) if d]
    before = [d for n, x in second.items() if n.startswith("undo/before-") for d in safe_load_all_bounded(x) if d]
    assert {p["spec"]["policyTypes"][0] for p in undo} == {"Egress"}
    assert sorted(p["metadata"]["name"] for p in before) == sorted(p["metadata"]["name"] for p in policies(first))
    assert "kubectl apply -f steps/undo/before-01-web.yaml && kubectl delete" in isolate.text(r, "steps")
    _, third = ask([*world, *policies(second)], watched(*SEEN))
    assert not [p for p in policies(third) if p["spec"]["policyTypes"] != ["Ingress"]]


def test_the_controllers_of_one_operator_are_workloads_of_their_own() -> None:
    host, pod = app("a-host", hostNetwork=True), app("b-pod")
    pg = app("pg", kind="StatefulSet", port=5432)
    for top in (host[0], pod[0], pg[0]):
        top["metadata"]["ownerReferences"] = [
            {"apiVersion": "a.b/v1", "kind": "Storage", "name": "s", "controller": True}
        ]
    world = [*shop(), *host, *pod, *pg, service("b-pod", type="LoadBalancer")]
    r, files = ask(world, watched(*SEEN))
    assert r["verdict"] == "ready"
    assert passes(world, files, "web/front", "shop/b-pod", 8080) == "allowed"
    assert passes(world, files, "shop/pg", "shop/pg", 7000) == "allowed"
    mixed = [owned(f"m-{i}", ("a.b/v1", "Mix", "m"), {"m": "1"}) for i in (1, 2)]
    mixed[0]["spec"]["hostNetwork"] = True
    assert "on the host's network and some are not" in str(ask([*shop(), *mixed], watched())[0]["notDetermined"])


def test_labels_that_name_a_release_select_nothing() -> None:
    old, new = ({"app": "pay", "app.kubernetes.io/version": v, "helm.sh/chart": f"pay-{v}"} for v in ("1.2", "1.3"))
    owner = ("argoproj.io/v1alpha1", "Rollout", "pay")
    asks = flow(end("orders"), {"namespace": "shop", "pod_name": "pay-1", "labels": []}, 8080)
    r, files = ask([*shop(), owned("pay-1", owner, old)], watched(*SEEN, asks))
    assert passes([*shop(), owned("pay-2", owner, new)], files, "shop/orders", "shop/pod/pay-2", 8080) == "allowed"
    assert [x["acceptAs"] for x in r["notDetermined"]] == ["labels=Rollout/shop/pay"]
    there = {"apiVersion": owner[0], "kind": owner[1], "metadata": {"name": "pay", "namespace": "shop"},
             "spec": {"selector": {"matchLabels": {"app": "pay"}}}}  # fmt: skip
    r, files = ask([*shop(), owned("pay-1", owner, old), there], watched(*SEEN, asks))
    assert r["verdict"] == "ready"
    policy = next(p for p in policies(files) if p["metadata"]["name"] == "kube-noob-ingress-rollout-pay")
    assert policy["spec"]["podSelector"] == {"matchLabels": {"app": "pay"}}


def test_an_answer_from_another_port_of_the_same_pods() -> None:
    _, files = ask(shop(), watched(*SEEN, flow(end("orders"), end("db"), 9187, "back")))
    assert passes(shop(), files, "shop/orders", "shop/db", 9187) == "allowed"


def test_a_record_before_the_window_is_none_of_it() -> None:
    world = shop()
    world[8]["metadata"]["creationTimestamp"] = AFTER
    r, _ = ask(world, watched(SEEN[0], flow(end("orders"), end("db"), 5432, at=BEFORE)))
    assert "open=ingress:Deployment/shop/db" in str(r["notDetermined"])


def test_what_another_policy_leaves_open_is_not_called_closed() -> None:
    admin = app("dbadmin")
    for labels in (admin[0]["spec"]["selector"]["matchLabels"], admin[0]["spec"]["template"]["metadata"]["labels"],
                   admin[1]["metadata"]["labels"]):  # fmt: skip
        labels |= {"app": "db", "role": "admin"}
    world = [*shop(), *admin]
    world[8]["metadata"]["creationTimestamp"] = AFTER
    r, _ = ask(world, watched(SEEN[0]))
    assert "ingress of Deployment/shop/dbadmin" not in r["steps"][-1]["closes"]
    assert "open=ingress:Deployment/shop/dbadmin" in str(r["notDetermined"])


@pytest.mark.parametrize(("env", "port"), [
    ({"DB_HOST": "db.example.com", "DB_PORT": "5433"}, 5433), ({"PEER": "203.0.113.7:5434"}, 5434),
    ({"DB_HOST": "db.example.com"}, None), ({"URL": "http://far:5435/x"}, 5435),
])  # fmt: skip
def test_an_address_outside_in_every_spelling(env: dict[str, str], port: int | None) -> None:
    world = [*shop(), service("far", type="ExternalName", externalName="db.example.com", ports=[], selector=None)]
    world[5]["spec"]["template"]["spec"]["containers"][0]["env"] = [{"name": k, "value": v} for k, v in env.items()]
    r, files = ask(world, watched(), egress=True)
    rules = next(p for p in policies(files) if p["metadata"]["name"] == "kube-noob-egress-deployment-orders")
    held = {p["port"] for x in rules["spec"]["egress"] if "to" in x for p in x["ports"]}
    assert held == ({port} if port else set())
    assert ("outside=Deployment/shop/orders" in str(r["notDetermined"])) is (port is None)


def test_many_answers_do_not_take_long(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0
    real = isolate._ports

    def count(*a: Any) -> Any:
        nonlocal calls
        calls += 1
        return real(*a)

    monkeypatch.setattr(isolate, "_ports", count)
    many = [
        x
        for i in range(300)
        for x in flow(WORLD, end("orders"), 80, "back", ips=(f"203.0.113.{i % 250}", f"9.9.{i}.1"))
    ]
    ask([*shop(), service("orders")], watched(many))
    assert calls < 20


# -- a third review ----------------------------------------------------------------------------------------------------


def test_a_policy_that_somebody_narrowed_by_hand_is_kept() -> None:
    _, files = ask(shop(), watched()[:9])
    held = policies(files)
    db = next(p for p in held if p["metadata"]["name"] == "kube-noob-ingress-deployment-db")
    assert db["spec"]["ingress"] == [{}] and db["metadata"]["annotations"][isolate.MARK] == "open"
    db["spec"]["ingress"] = [{"from": [{"podSelector": {"matchLabels": {"app": "idle"}}}]}]
    for lines in (watched(SEEN[0]), watched()[:9]):
        _, again = ask([*shop(), *held], lines)
        assert passes(shop(), again, "shop/idle", "shop/db", 5432) == "allowed"
        assert passes(shop(), again, "web/front", "shop/db", 5432) == "denied"


def test_what_came_after_the_default_deny_is_not_opened() -> None:
    _, files = ask(shop(), watched(*SEEN))
    new = app("new")
    for o in new:
        o["metadata"]["creationTimestamp"] = AFTER
    r, again = ask([*shop(), *new, *policies(files)], watched(*SEEN))
    assert passes([*shop(), *new], again, "web/front", "shop/new", 8080) == "denied"
    said = next(x for x in r["notDetermined"] if x["acceptAs"] == "closed=ingress:Deployment/shop/new")
    assert "it stays closed" in said["what"]
    r, _ = ask([*shop(), *policies(files)], watched(*SEEN), unfiltered=False)
    assert r["verdict"] == "not-determined" and "closed=ingress:Deployment/shop/db" in str(r["notDetermined"])


@pytest.mark.parametrize("plain", [False, True])
def test_a_selector_that_is_about_something_else(plain: bool) -> None:
    owner = ("a.b/v1", "Farm", "f")
    farm: Obj = {"apiVersion": owner[0], "kind": owner[1], "metadata": {"name": "f", "namespace": "shop"},
            "spec": {"selector": {"matchLabels": {"disk": "ssd"}}}}  # fmt: skip
    if plain:
        farm["spec"] = {"selector": {"disk": "ssd"}}
    world = [*shop(), farm, owned("f-1", owner, {"app": "farm"}), service("farm", type="LoadBalancer")]
    r, files = ask(world, watched(*SEEN))
    assert "labels=Farm/shop/f" in str(r["notDetermined"])
    assert passes(world, files, "web/front", "shop/pod/f-1", 8080) == "allowed"


def test_a_cron_job_is_told_from_its_neighbour_by_its_role() -> None:
    inside = {"containers": [{"name": "c", "image": "i:1"}], "restartPolicy": "Never"}
    labels = {"app": "db", "role": "cron", "helm.sh/chart": "db-1.2"}
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "nightly", "namespace": "shop"}, "spec": {
        "schedule": "0 0 * * *", "jobTemplate": {"spec": {"template": {
            "metadata": {"labels": labels}, "spec": inside}}}}}  # fmt: skip
    _, files = ask([*shop(), job], watched(*SEEN))
    policy = next(p for p in policies(files) if p["metadata"]["name"] == "kube-noob-ingress-cronjob-nightly")
    assert policy["spec"]["podSelector"] == {"matchLabels": {"app": "db", "role": "cron"}}
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


@pytest.mark.parametrize(("kind", "spec"), [
    ("IngressRoute", {"routes": [{"match": "Host(`a`)", "services": [{"name": "orders", "port": 80}]}]}),
    ("HTTPProxy", {"routes": [{"services": [{"name": "orders", "port": 80}]}]}),
    ("VirtualService", {"http": [{"route": [{"destination": {"host": "orders.shop.svc.cluster.local"}}]}]}),
    ("VirtualService", {"http": [{"route": [], "mirror": {"host": "orders"}}]}),
    ("TraefikService", {"mirroring": {"name": "orders", "port": 80, "mirrors": []}}),
])  # fmt: skip
def test_the_routes_of_other_projects(kind: str, spec: Obj) -> None:
    route = {"apiVersion": "x/v1", "kind": kind, "metadata": {"name": "r", "namespace": "shop"}, "spec": spec}
    _, files = ask([*shop(), service("orders"), route], watched())
    assert passes(shop(), files, "web/front", "shop/orders", 8080) == "allowed"
    assert passes(shop(), files, "web/front", "shop/db", 5432) == "denied"


@pytest.mark.parametrize("before", [[BEFORE], [BEFORE, TIMES[1]]])
def test_the_next_pod_of_a_stateful_set_has_the_name_of_the_last(before: list[str]) -> None:
    world = [*shop(), *app("pg", kind="StatefulSet", port=5432)]
    world[-1]["metadata"]["creationTimestamp"] = "2026-12-01T01:01:00Z"
    seen = [flow(end("orders"), end("pg"), 5432, at=at) for at in (*before, AFTER)]
    r, _ = ask(world, watched(*SEEN, *seen))
    assert "open=ingress:StatefulSet/shop/pg" in str(r["notDetermined"])
    kept = [flow(end("orders"), end("pg"), 5432, at=at) for at in TIMES]
    assert "ingress of StatefulSet/shop/pg" in str(ask(world, watched(*SEEN, *kept))[0]["steps"][-1]["closes"])


def test_a_rule_beside_the_one_that_lets_everybody_in() -> None:
    _, files = ask(shop(), watched()[:9])
    held = policies(files)
    db = next(p for p in held if p["metadata"]["name"] == "kube-noob-ingress-deployment-db")
    db["spec"]["ingress"].append({"from": [{"podSelector": {"matchLabels": {"app": "idle"}}}]})
    for between in (False, True):
        if between:  # a run that still cannot tell does not lose it either
            held = policies(ask([*shop(), *held], watched()[:9])[1])
        r, again = ask([*shop(), *held], watched(*SEEN))
        assert r["verdict"] == "ready"
        assert passes(shop(), again, "shop/idle", "shop/db", 5432) == "allowed"
        assert passes(shop(), again, "web/front", "shop/db", 5432) == "denied"


def test_what_an_open_policy_selects_too_is_not_closed_today() -> None:
    _, files = ask(shop(), watched()[:9])
    canary = app("canary")
    for labels in (canary[0]["spec"]["selector"]["matchLabels"], canary[0]["spec"]["template"]["metadata"]["labels"],
                   canary[1]["metadata"]["labels"]):  # fmt: skip
        labels |= {"app": "db", "track": "canary"}
    canary[1]["metadata"]["creationTimestamp"] = AFTER
    r, _ = ask([*shop(), *canary, *policies(files)], watched(*SEEN))
    assert "open=ingress:Deployment/shop/canary" in str(r["notDetermined"])


@pytest.mark.parametrize(("value", "ports", "closed"), [
    ("db.shop.svc:5432", [], True), ("db.shop.svc", [{"port": 5432}], True), ("db.shop.svc", [], False),
])  # fmt: skip
@pytest.mark.parametrize("on_host", ["caller", "server"])
def test_a_headless_service_and_a_host_network(value: str, ports: list[Obj], closed: bool, on_host: str) -> None:
    agent, db = app("agent", "web", hostNetwork=on_host == "caller"), app("db2", hostNetwork=on_host == "server")
    for o in agent:
        o["spec"].get("template", o)["spec"]["containers"][0]["env"] = [
            {"name": "DB", "value": value.replace("db", "db2")}
        ]
    head = service("db2", clusterIP="None", ports=ports)
    world = [*shop(), *agent, *db, head]
    r, files = ask(world, watched(*SEEN), egress=True)
    side = "ingress of Deployment/shop/db2" if on_host == "caller" else "egress of Deployment/web/agent"
    assert (side in str([s["closes"] for s in r["steps"]])) is closed
    assert (f"open={side.replace(' of ', ':')}" in str(r["notDetermined"])) is not closed
    policy = next(
        p
        for p in policies(files)
        if p["metadata"]["name"].endswith(("ingress-deployment-db2", "egress-deployment-agent"))
    )
    assert ({} in policy["spec"][policy["spec"]["policyTypes"][0].lower()]) is not closed
