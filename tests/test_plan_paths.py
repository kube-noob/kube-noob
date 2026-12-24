"""`kube-noob plan`: which connections a changed NetworkPolicy cuts or opens (G628)."""

from __future__ import annotations

import ipaddress
import json
import random
from typing import Any

import pytest

from kube_noob import impact, paths, ranges
from tests import bounds

Obj = dict[str, Any]


def _pod(ns: str, app: str, *ports: int, env: Obj | None = None, labels: Obj | None = None, **spec: Any) -> Obj:
    box = {"name": "c", "image": spec.pop("image", "app:1"), "ports": [{"containerPort": p} for p in ports],
           "env": [{"name": k, "value": v} for k, v in (env or {}).items()]}  # fmt: skip
    if ns == "kube-system":
        box["ports"] = [{"containerPort": p, "protocol": "UDP"} for p in ports]
    owner = [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": app, "controller": True, "uid": f"{ns}-{app}"}]
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"{app}-0", "namespace": ns, "labels": labels or {"app": app}, "ownerReferences": owner},
        "spec": {"containers": [box], **spec},
        "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
    }  # fmt: skip


def _service(ns: str, name: str, port: int, target: int | str | None = None) -> Obj:
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": ns},
            "spec": {"selector": {"app": name}, "ports": [{"port": port, "targetPort": target or port}]}}  # fmt: skip


def _policy(name: str, app: str | None = None, ns: str = "shop", **spec: Any) -> Obj:
    who = {"matchLabels": {"app": app}} if app else {}
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": name, "namespace": ns},
            "spec": {"podSelector": who, **spec}}  # fmt: skip


def _from(*apps: str, port: int | None = None) -> Obj:
    rule: Obj = {"from": [{"podSelector": {"matchLabels": {"app": a}}} for a in apps]}
    return {**rule, "ports": [{"port": port}]} if port else rule


def _to(*apps: str) -> Obj:
    return {"to": [{"podSelector": {"matchLabels": {"app": a}}} for a in apps]}


DNS_RULE: Obj = {"to": [{"namespaceSelector": {}}], "ports": [{"port": 53, "protocol": "UDP"}]}
COREDNS = _pod("kube-system", "coredns", 53, labels={"k8s-app": "kube-dns"})
SHOP = [
    *({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n, "labels": {"kubernetes.io/metadata.name": n}}}
      for n in ("shop", "kube-system", "mon")),
    COREDNS, _pod("shop", "db", 5432), _pod("shop", "web", 80, env={"DB_HOST": "db"}), _pod("shop", "job"),
    _pod("mon", "prom"), _service("shop", "db", 5432), _service("shop", "web", 80),
]  # fmt: skip


def _plan(command: str, objects: list[Obj], *files: Obj, complete: bool = True) -> Obj:
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}), complete=complete)
    text = "\n---\n".join(json.dumps(f) for f in files)
    return impact.plan(command, lambda _: (world, None, "shop"), lambda _: [text])


def _apply(objects: list[Obj], *files: Obj) -> Obj:
    return _plan("kubectl apply -f p.yaml", objects, *files)


def test_a_rule_that_forgets_the_client_that_names_the_service() -> None:
    r = _apply(SHOP, _policy("db", "db", ingress=[_from("job")]))
    assert r["verdict"] == "deny"
    assert r["breaks"] == [
        "StatefulSet shop/web may no longer reach Service shop/db:5432, which its variable DB_HOST names"
    ]
    assert any("StatefulSet mon/prom" in x and "Service shop/db:5432" in x for x in r["notDetermined"])
    assert any("outside the pod network" in x and "shop/db:5432" in x for x in r["notDetermined"])


def test_nobody_is_left_that_may_reach_a_service() -> None:
    r = _apply(SHOP, _policy("closed", "db", policyTypes=["Ingress"]))
    assert r["breaks"] == ["nobody may reach Service shop/db:5432 any more"] and r["verdict"] == "deny"


def test_an_egress_policy_that_forgets_dns() -> None:
    r = _apply(SHOP, _policy("out", "web", policyTypes=["Egress"], egress=[_to("db")]))
    assert any("StatefulSet shop/web may no longer reach the cluster's DNS" in x for x in r["breaks"])
    assert not any("shop/db" in x for x in r["breaks"])
    fine = _apply(SHOP, _policy("out", "web", policyTypes=["Egress"], egress=[_to("db"), DNS_RULE]))
    assert not fine["breaks"] and fine["verdict"] == "not-determined"
    assert any("any address on every port" in x and "API server" in x for x in fine["notDetermined"])


def test_a_dns_cache_on_the_node_may_still_answer() -> None:
    cache = _pod("kube-system", "cache", labels={"k8s-app": "node-local-dns"}, hostNetwork=True)
    r = _apply([*SHOP, cache], _policy("out", "web", policyTypes=["Egress"], egress=[_to("db")]))
    assert not r["breaks"] and any("cache on its node" in x for x in r["notDetermined"])
    own = [_pod("shop", "web", 80, dnsPolicy="None") if o["metadata"]["name"] == "web-0" else o for o in SHOP]
    assert not _apply(own, _policy("out", "web", policyTypes=["Egress"], egress=[_to("db")]))["breaks"]


def test_deleting_the_policy_that_allows_and_the_only_one_there_is() -> None:
    deny, allow = _policy("deny", policyTypes=["Ingress"]), _policy("db", "db", ingress=[_from("web")])
    r = _plan("kubectl delete networkpolicy db", [*SHOP, deny, allow])
    assert r["breaks"] == ["nobody may reach Service shop/db:5432 any more"] and not r["opens"]
    r = _plan("kubectl delete netpol/db", [*SHOP, allow])
    assert r["verdict"] == "deny" and not r["breaks"]
    assert "no NetworkPolicy holds StatefulSet shop/db for Ingress any more: anybody may connect to it" in r["opens"]


def test_a_rule_more_opens_what_it_says_and_cuts_nothing() -> None:
    old = _policy("db", "db", ingress=[_from("web")])
    r = _apply([*SHOP, old], _policy("db", "db", ingress=[_from("web", "job")]))
    assert (r["verdict"], r["breaks"], r["opens"]) == ("allow", [], [])
    assert "StatefulSet shop/job may reach Service shop/db:5432, and could not before" in r["notes"]
    same = _apply([*SHOP, old], old)
    assert same["verdict"] == "allow" and any("already is" in n for n in same["notes"])


def test_an_address_a_rule_named_is_asked_about() -> None:
    def out(cidr: str) -> Obj:
        rule = {"to": [{"ipBlock": {"cidr": cidr}}], "ports": [{"port": 5432}]}
        return _policy("out", "web", policyTypes=["Egress"], egress=[DNS_RULE, rule])

    r = _apply([*SHOP, out("10.1.0.0/16")], out("10.2.0.0/16"))
    assert r["notDetermined"] == ["StatefulSet shop/web may no longer reach 10.1.0.0/16 on TCP 5432; whether it does "
                                  "is not known"]  # fmt: skip


def test_rules_that_the_policy_types_leave_out_do_nothing() -> None:
    old = _policy("db", "db", policyTypes=["Ingress"], ingress=[_from("web")])
    r = _apply([*SHOP, old], _policy("db", "db", policyTypes=["Ingress"], ingress=[_from("web")], egress=[_to("web")]))
    assert any("egress rules and its policyTypes leave Egress out" in n for n in r["notes"]) and r["verdict"] == "allow"


def test_a_pod_that_names_no_port_is_not_known_and_no_allow() -> None:
    r = _apply(SHOP, _policy("job", "job", policyTypes=["Ingress"]))
    assert r["verdict"] == "not-determined"
    assert r["notDetermined"] == ["StatefulSet shop/job names no port and no Service leads to one, so which "
                                  "connections to it stop is not known"]  # fmt: skip


def test_the_way_through_an_ingress_controller() -> None:
    front = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "web", "namespace": "shop"},
             "spec": {"rules": [{"host": "x.example", "http": {"paths": [
                 {"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}
             ]}}]}}  # fmt: skip
    controller = _pod("mon", "edge", image="registry.k8s.io/ingress-nginx/controller:v1.14.0")
    r = _apply([*SHOP, front, controller], _policy("web", "web", ingress=[_from("job")]))
    assert r["breaks"] == ["StatefulSet mon/edge may no longer reach Service shop/web:80, which Ingress shop/web sends "
                           "traffic to through such a controller"]  # fmt: skip


def test_a_policy_that_is_refused_and_one_that_selects_nothing() -> None:
    bad = _policy("bad", "db", ingress=[{"from": [{"ipBlock": {"cidr": "nonsense"}}]}])
    r = _apply(SHOP, bad)
    assert r["verdict"] == "deny" and "refuses NetworkPolicy shop/bad" in r["blocks"][0]
    r = _apply(SHOP, _policy("none", "ghost", ingress=[]))
    assert r["verdict"] == "allow" and "selects no pod that runs now" in str(r["notes"])


@pytest.mark.parametrize("ip", ["10.244.0.7", None])
def test_an_ip_block_that_holds_pods_is_read_both_ways(ip: str | None) -> None:
    def at(o: Obj) -> Obj:
        held = {**o.get("status", {}), "podIP": ip} if ip else o.get("status", {})
        return {**o, "status": held} if o["kind"] == "Pod" else o

    here = [at(o) for o in SHOP]
    wide = _policy("out", "web", policyTypes=["Egress"], egress=[{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}])
    r = _apply(here, wide)
    assert not r["breaks"] and any("lets an ipBlock match pods" in x for x in r["notDetermined"])
    shut = _policy("out", "web", policyTypes=["Egress"], egress=[])
    r = _apply([*here, wide], shut)
    assert r["verdict"] == "not-determined" and any("lets an ipBlock match pods" in x for x in r["notDetermined"])
    other = _policy("web", "web", ingress=[_from("job")])
    assert "ipBlock" not in str(_apply([*here, wide], other)["notDetermined"]), "the same by either reading"
    far = _policy("out", "web", policyTypes=["Egress"], egress=[{"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}]}])
    assert bool(_apply(here, far)["breaks"]) is bool(ip)


def test_the_next_run_of_a_cron_job_counts() -> None:
    box = {"name": "c", "image": "x", "args": ["--db=postgres://u@db.shop.svc:5432/x"]}
    pod = {"metadata": {"labels": {"app": "night"}}, "spec": {"containers": [box]}}
    night = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "night", "namespace": "shop"},
             "spec": {"schedule": "0 1 * * *", "jobTemplate": {"spec": {"template": pod}}}}  # fmt: skip
    r = _apply([*SHOP, night], _policy("db", "db", ingress=[_from("web")]))
    assert r["breaks"] == ["CronJob shop/night may no longer reach Service shop/db:5432, which its args names"]


def test_a_policy_that_cannot_be_judged_is_no_allow() -> None:
    broken = _policy("odd", "db", ingress=[{"from": [{"podSelector": {"matchExpressions": [{"key": "a"}]}}]}])
    r = _apply([*SHOP, broken], _policy("db", "db", ingress=[_from("web")]))
    assert r["verdict"] != "allow" and "could not be judged" in str(r["notDetermined"])
    part = _plan("kubectl apply -f p", SHOP, _policy("none", "ghost", ingress=[]), complete=False)
    assert part["verdict"] == "not-determined"


# -- found by the review: each was an allow, or a break that does not happen --------------------------------------


def _out(*rules: Obj, name: str = "out", app: str = "web") -> Obj:
    return _policy(name, app, policyTypes=["Egress"], egress=[DNS_RULE, *rules])


def _block(cidr: str, *less: str, **ports: Any) -> Obj:
    rule: Obj = {"to": [{"ipBlock": {"cidr": cidr, **({"except": list(less)} if less else {})}}]}
    return {**rule, "ports": [{"port": ports["port"], **({"endPort": ports["end"]} if "end" in ports else {})}]} if (
        ports) else rule  # fmt: skip


@pytest.mark.parametrize(
    ("before", "after", "gone"),
    [
        (None, _out(_to("db"), {"ports": [{"port": 443}]}), "any address on TCP 1-442, 444-65535"),
        (_out(_block("0.0.0.0/0", port=8000, end=9000)), _out(_block("0.0.0.0/0", port=8000, end=8500)),
         "any address on TCP 8501-9000"),
        (_out(_block("10.0.0.0/8", "10.1.0.0/16")), _out(_block("10.2.0.0/16")), "10.0.0.0/16, 10.3.0.0/16"),
        (_out(_block("10.0.0.0/8")), _out(_block("10.0.0.0/8", "10.9.0.0/16")), "10.9.0.0/16 on every port"),
        (None, _out(_block("0.0.0.0/0")), "any IPv6 address on every port"),
    ],
)  # fmt: skip
def test_no_part_of_a_range_closes_unseen(before: Obj | None, after: Obj, gone: str) -> None:
    r = _apply([*SHOP, *([before] if before else [])], after)
    assert r["verdict"] == "not-determined" and any(gone in x for x in r["notDetermined"]), r["notDetermined"]


def test_a_range_that_is_let_in_no_longer() -> None:
    def policy(cidr: str) -> Obj:
        return _policy("db", "db", ingress=[_from("web"), {"from": [{"ipBlock": {"cidr": cidr}}]}])

    r = _apply([*SHOP, policy("10.0.0.0/12")], policy("10.0.0.0/13"))
    assert r["verdict"] == "not-determined"
    assert any("addresses in 10.8.0.0/13 may no longer reach Service shop/db:5432" in x for x in r["notDetermined"])
    r = _apply([*SHOP, policy("10.0.0.0/13")], policy("10.0.0.0/12"))
    assert r["verdict"] == "allow" and "addresses in 10.8.0.0/13 may reach Service shop/db:5432" in str(r["notes"])


def test_pods_of_one_workload_that_talk_to_each_other() -> None:
    peer = _pod("shop", "db", 5432)
    peer["metadata"]["name"] = "db-1"
    old, new = _policy("db", "db", ingress=[_from("web", "db")]), _policy("db", "db", ingress=[_from("web")])
    r = _apply([*SHOP, peer, old], new)
    assert r["verdict"] == "not-determined" and "StatefulSet shop/db may no longer" in str(r["notDetermined"])
    alone = _apply([*SHOP, old], new)
    assert alone["verdict"] == "allow" and "may reach itself" in str(alone["notes"])
    only = _apply([*SHOP, peer], _policy("db", "db", ingress=[_from("db")]))
    assert not any("nobody" in x for x in only["breaks"]), "they still reach each other"
    lan = _apply(SHOP, _policy("db", "db", ingress=[{"from": [{"ipBlock": {"cidr": "192.168.0.0/16"}}]}]))
    assert not any("nobody" in x for x in lan["breaks"]), "a range still may"


def test_dns_servers_on_the_host_network_and_with_more_than_one_port() -> None:
    on_host = [o for o in SHOP if o is not COREDNS]
    host = _pod("kube-system", "coredns", 53, labels={"k8s-app": "kube-dns"}, hostNetwork=True)
    new = _policy("out", "web", policyTypes=["Egress"], egress=[_to("db"), {"ports": [{"port": 443}]}])
    for there, why in (([host], "on the host network"), ([], "no DNS server")):
        r = _apply([*on_host, *there], new)
        assert r["verdict"] == "not-determined" and why in str(r["notDetermined"])
        rules = [_to("db"), {"ports": [{"port": 443}]}]
        old = _policy("out", "web", policyTypes=["Egress"], egress=[*rules, DNS_RULE])
        r = _apply([*on_host, *there, old], new)
        assert r["verdict"] == "not-determined" and why in str(r["notDetermined"]), "only the rule for names is gone"
    gke = _pod("kube-system", "coredns", 53, 10053, labels={"k8s-app": "kube-dns", "app": "kube-dns"})
    front = _service("kube-system", "kube-dns", 53)
    front["spec"]["ports"][0]["protocol"] = "UDP"
    r = _apply([*on_host, gke, front], _out(_to("db")))
    assert not r["breaks"], "a second port of the server is no part of a lookup"


def test_what_is_applied_with_the_policy_and_decides_too() -> None:
    policy = _policy("db", "db", ingress=[{"from": [{"namespaceSelector": {"matchLabels": {"team": "obs"}}}]}])
    mon = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "mon", "labels": {"team": "obs"}}}
    here = [o for o in SHOP if not (o["kind"] == "Namespace" and o["metadata"]["name"] == "mon")]
    moved = {**mon, "metadata": {"name": "mon", "labels": {"team": "x"}}}
    r = _apply([*here, mon, policy], moved)
    assert r["verdict"] == "not-determined" and "gets other labels" in str(r["notDetermined"])
    assert _apply([*here, mon, policy], mon)["verdict"] == "allow"
    front = _service("shop", "db", 5432)
    front["spec"]["ports"][0]["targetPort"] = 5433
    r = _apply([*SHOP, policy], _policy("db", "db", ingress=[_from("web")]), front)
    assert "this changes a Service as well" in str(r["notDetermined"])


def test_cron_jobs_and_namespaces_that_were_not_read() -> None:
    old, new = (
        _policy("db", "db", ingress=[_from("web", "job")]),
        _policy("db", "db", ingress=[_from("web", "job", "x")]),
    )
    assert _apply([*SHOP, old], new)["verdict"] == "allow"
    r = _plan("kubectl apply -f p", [*SHOP, old], new, complete=False)
    assert r["verdict"] == "not-determined" and "cronjobs could not be read" in str(r["notDetermined"])
    other = _policy("db", "db", ingress=[{"from": [{"namespaceSelector": {"matchLabels": {"a": "b"}}}]}])
    gone = [o for o in SHOP if not (o["kind"] == "Namespace" and o["metadata"]["name"] == "mon")]
    r = _apply([*gone, old], other)
    assert "StatefulSet mon/prom may reach" in str(r["notDetermined"]), "its labels are not known"


def test_the_named_port_of_a_sidecar_and_pods_that_differ_in_ports() -> None:
    side = {"name": "m", "image": "x", "restartPolicy": "Always", "ports": [{"name": "metrics", "containerPort": 9090}]}
    api = _pod("shop", "api", 80, initContainers=[side])
    r = _apply([*SHOP, api, _service("shop", "api", 9090, "metrics")],
               _policy("api", "api", ingress=[{"ports": [{"port": "metrics"}]}]))  # fmt: skip
    assert not any(":9090" in x for x in r["breaks"])
    old, new = _pod("shop", "api", 8080), _pod("shop", "api", 9000)
    for pod in (old, new):
        pod["spec"]["containers"][0]["ports"][0]["name"] = "http"
    new["metadata"]["name"] = "api-1"
    r = _apply([*SHOP, old, new, _service("shop", "api", 80, "http")],
               _policy("api", "api", ingress=[{"ports": [{"port": 8080}]}]))  # fmt: skip
    assert r["verdict"] != "allow"


def test_a_range_the_api_server_let_in_long_ago() -> None:
    old = _policy("db", "db", ingress=[_from("web"), {"from": [{"ipBlock": {"cidr": "010.1.0.0/16"}}]}])
    new = _policy("db", "db", ingress=[*old["spec"]["ingress"], _from("job")])
    r = _apply([*SHOP, old], new)
    assert (r["verdict"], r["blocks"]) == ("allow", [])
    r = _plan("kubectl delete netpol db", [*SHOP, old])
    assert r["verdict"] == "deny" and r["opens"]


def test_the_directions_a_policy_was_made_with_stay() -> None:
    old = _policy("out", "web", egress=[DNS_RULE])
    r = _apply([*SHOP, old], _policy("out", "web"))
    assert not any("Egress any more" in x for x in r["opens"])


@pytest.mark.parametrize(
    "spoil",
    [
        lambda o: o[4]["spec"].update(containers=5), lambda o: o[4]["spec"]["containers"][0].update(env=5),
        lambda o: o[4]["status"].update(podIPs=5),
        lambda o: o[4].update(spec="x"),
        lambda o: o[8]["spec"].update(ports=5), lambda o: o[8]["spec"].update(selector=5),
        lambda o: o[9]["spec"].update(podSelector={"matchLabels": "x"}), lambda o: o[9]["spec"].update(ingress=[5]),
        lambda o: o[9]["spec"].update(ingress=[{"from": [5]}]),
        lambda o: o[9]["spec"].update(ingress=[{"from": [{"ipBlock": {"cidr": "10.0.0.0/8", "except": 5}}]}]),
        lambda o: o[9]["spec"].update(egress=[{"ports": [{"port": 1, "endPort": "x"}]}], policyTypes=["Egress"]),
    ],
)  # fmt: skip
def test_an_odd_object_is_never_an_allow_or_a_crash(spoil: Any) -> None:
    objects = json.loads(json.dumps([*SHOP[:7], SHOP[7], SHOP[8], _policy("old", "db", ingress=[_from("job")])]))
    spoil(objects)
    assert _apply(objects, _policy("db", "db", ingress=[_from("web")]))["verdict"] != "allow"


@pytest.mark.parametrize("field", [{"args": 5}, {"command": "x"}, {"env": [{"value": 3}]}])
def test_an_odd_client_is_never_an_allow_or_a_crash(field: Obj) -> None:
    objects = json.loads(json.dumps(SHOP))
    objects[5]["spec"]["containers"][0].update(field)
    assert _apply(objects, _policy("db", "db", ingress=[_from("job")]))["verdict"] != "allow"


def test_many_ranges_and_ports_take_no_time() -> None:
    blocks = [{"ipBlock": {"cidr": f"{i // 250 + 11}.{i % 250}.0.0/17"}} for i in range(1000)]
    rule = {"to": blocks, "ports": [{"port": 1000 + i} for i in range(20)]}
    pods = [_pod("shop", f"w{i}") for i in range(60)]
    old = _policy("out", policyTypes=["Egress"], egress=[DNS_RULE, rule])
    new = _policy("out", policyTypes=["Egress"], egress=[DNS_RULE, {**rule, "to": blocks[1:]}])
    with bounds.bounded(bounds.LINEAR, honest_seconds=3.0, guards="1,000 ranges with 20 ports for 60 workloads"):
        r = _apply([*SHOP, *pods, old], new)
    assert "11.0.0.0/17 on TCP 1000" in str(r["notDetermined"])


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


@pytest.mark.parametrize(
    ("name", "value", "used"),
    [
        ("DB_HOST", "db", True), ("DATABASE_URL", "postgres://u:p@db:5432/x", True), ("X", "http://db/", True),
        ("X", "db.shop.svc.cluster.local", True), ("X", "db:5432", True), ("X", "http://db", True),
        ("DB_NAME", "db", False), ("X", "mydb:5432", False), ("X", "db.other:5432", False), ("X", "/var/db:1", False),
        ("X", "db-replica:5432", False), ("X", "db.shopping", False), ("X", "https://db.shop.example.com", False),
        ("OTEL_SERVICE_NAME", "db", False), ("HOSTNAME", "db", False), ("X", "sqlite://db/file", False),
        ("X", "db.shop.svc:5432", True), ("X", "db.shop.svc.corp.local.", True), ("MONGO_SERVER", "db", True),
    ],
)  # fmt: skip
def test_what_counts_as_naming_a_service(name: str, value: str, used: bool) -> None:
    spec = {"containers": [{"env": [{"name": name, "value": value}]}]}
    assert (paths._mentions(spec, "db", "shop", True) is not None) is used


def test_a_large_cluster_is_judged_in_time_and_a_larger_one_is_not_guessed(monkeypatch: pytest.MonkeyPatch) -> None:
    many = [_pod("mon", f"c{i}") for i in range(400)]
    with bounds.bounded(bounds.LINEAR, honest_seconds=1.0, guards="400 workloads against one Service"):
        r = _apply([*SHOP, *many], _policy("db", "db", ingress=[_from("web")]))
    assert "and 398 more" in str(r["notDetermined"])
    monkeypatch.setattr(paths, "MAX_PAIRS", 100)
    r = _apply([*SHOP, *many], _policy("db", "db", ingress=[_from("web")]))
    assert r["verdict"] == "not-determined" and "more than the 100" in str(r["notDetermined"])
