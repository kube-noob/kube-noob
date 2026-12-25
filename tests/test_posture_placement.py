"""`kube-noob posture placement` (G656): where pods may land, and whether what should keep them apart does."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import placement
from kube_noob.cli import main
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
CP = {"node-role.kubernetes.io/control-plane": ""}
CP_TAINT = {"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}
ANY = [{"operator": "Exists"}]


def node(name: str, labels: Obj | None = None, taints: Any = (), addresses: Any = (), handlers: Any = None) -> Obj:
    status: Obj = {"addresses": [{"type": t, "address": a} for t, a in addresses]}
    if handlers is not None:
        status["runtimeHandlers"] = [{"name": h} for h in handlers]
    meta = {"name": name, "labels": {"kubernetes.io/hostname": name, **(labels or {})}}
    return {"apiVersion": "v1", "kind": "Node", "metadata": meta, "spec": {"taints": list(taints)}, "status": status}


NODES = [node("cp", CP, [CP_TAINT]), node("w1"), node("w2")]


def deploy(name: str = "web", kind: str = "Deployment", ns: str = "shop", **spec: Any) -> Obj:
    body = {"containers": [{"name": "c", "image": "i"}], **spec}
    held = {"selector": {"matchLabels": {"a": name}}, "template": {"metadata": {"labels": {"a": name}}, "spec": body}}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": ns}, "spec": held}


def pod(
    name: str, at: str, owner: tuple[str, str] | None = None, ns: str = "shop", notes: Any = None, **spec: Any
) -> Obj:
    meta: Obj = {"name": name, "namespace": ns, "annotations": notes or {}}
    if owner:
        api = "v1" if owner[0] == "Node" else "apps/v1"
        meta["ownerReferences"] = [{"apiVersion": api, "kind": owner[0], "name": owner[1], "controller": True}]
    body = {"nodeName": at, "containers": [{"name": "c", "image": "i"}], **spec}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": body, "status": {"phase": "Running"}}


def static(name: str, at: str, ns: str = "kube-system", source: str = "file") -> Obj:
    notes = {"kubernetes.io/config.mirror": "x", "kubernetes.io/config.source": source}
    return pod(f"{name}-{at}", at, ("Node", at), ns, notes)


def runtime_class(name: str, handler: str, **more: Any) -> Obj:
    return {
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": name},
        "handler": handler,
        **more,
    }


OTHER = pod("p", "w1")


def ask(*objects: Obj, nodes: Any = NODES, accept: Any = (), **given: Any) -> Obj:
    text = "\n---\n".join(json.dumps(o) for o in (*nodes, *objects, OTHER))
    named = {k: (k, v) for k, v in given.items()}
    return placement.report(placement.Sources([("f", load_documents(text))], **named), accept)


def keys(r: Obj) -> list[str]:
    return [f["acceptAs"].partition("@")[0] for f in r["findings"] if not f["accepted"]]


def open_(r: Obj) -> list[str]:
    return [u["acceptAs"].partition("@")[0] for u in r["notDetermined"] if not u["accepted"]]


# -- the control plane -------------------------------------------------------------------------------------------------


def test_an_ordinary_cluster_is_ok() -> None:
    r = ask(deploy())
    assert (r["verdict"], placement.exit_code(r)) == ("ok", 0), r


@pytest.mark.parametrize(
    ("spec", "found"),
    [
        ({"tolerations": ANY}, True),
        ({"tolerations": [{"key": CP_TAINT["key"], "operator": "Exists", "effect": "NoSchedule"}]}, True),
        ({"tolerations": [CP_TAINT]}, True),
        ({"tolerations": [{**CP_TAINT, "value": "x"}]}, False),
        ({"tolerations": [{"operator": "Exists", "effect": "NoExecute"}]}, False),
        ({"tolerations": ANY, "nodeSelector": {"pool": "a"}}, False),
        ({"tolerations": ANY, "nodeSelector": CP}, True),
        ({"nodeSelector": CP}, False),
        ({"nodeName": "cp"}, True),  # the scheduler is not asked, and NoSchedule does not count
        ({"nodeName": "w1"}, False),
    ],
)
def test_what_may_run_on_a_control_plane_node(spec: Obj, found: bool) -> None:
    r = ask(deploy(**spec))
    assert keys(r) == ["control-plane:Deployment/shop/web"] * found, r
    if found:
        assert ask(deploy(**spec), accept=[r["findings"][0]["acceptAs"]])["verdict"] == "ok"


def test_who_is_there_and_who_belongs_there() -> None:
    assert "None of its pods is there now" in str(ask(deploy(tolerations=ANY))["findings"])
    held = [deploy(tolerations=ANY), pod("web-1", "cp", ("Deployment", "web"))]
    assert "It runs on cp now" in str(ask(*held)["findings"])
    assert ask(deploy(tolerations=ANY))["findings"][0]["severity"] == "medium"
    assert ask(deploy(kind="DaemonSet", tolerations=ANY))["findings"][0]["severity"] == "low"
    for ns in ("kube-system", "openshift-dns"):
        r = ask(deploy(ns=ns, tolerations=ANY))
        assert r["verdict"] == "ok" and "1 workloads of the system's own" in str(r["notes"])
    assert keys(ask(pod("x-1", "w1", ("ReplicaSet", "x"), tolerations=ANY))) == ["control-plane:ReplicaSet/shop/x"]
    assert keys(ask(pod("alone", "w1", tolerations=ANY))) == []  # it stays where it is
    idle = deploy(tolerations=ANY)
    idle["spec"]["replicas"] = 0  # an autoscaler may bring it back
    assert keys(ask(idle)) == ["control-plane:Deployment/shop/web"]
    idle |= {"kind": "ReplicaSet"}
    idle["metadata"]["ownerReferences"] = [{"kind": "Deployment", "name": "web", "controller": True}]
    assert ask(idle, deploy())["verdict"] == "ok"  # an earlier version of it


@pytest.mark.parametrize(
    ("owner", "labels", "ref"),
    [
        (("ReplicaSet", "web-7dc84"), {"pod-template-hash": "7dc84"}, "Deployment/shop/web"),
        (("ReplicaSet", "web-7dc84"), {"rollouts-pod-template-hash": "7dc84"}, "Rollout/shop/web"),
        (("ReplicaSet", "web-7dc84"), {}, "ReplicaSet/shop/web-7dc84"),
        (("Job", "web-29384756"), {}, "CronJob/shop/web"),
        (("Job", "web"), {}, "Job/shop/web"),
        (("Job", "web-20250101"), {}, "Job/shop/web-20250101"),
        (
            ("ReplicationController", "web-3"),
            {"openshift.io/deployment-config.name": "web"},
            "DeploymentConfig/shop/web",
        ),
    ],
)
def test_a_pod_whose_owner_is_not_in_the_export(owner: tuple[str, str], labels: Obj, ref: str) -> None:
    p = pod("web-7dc84-x", "cp", owner, tolerations=ANY)
    p["metadata"]["labels"] = labels
    r = ask(p, *([deploy(tolerations=ANY)] if ref.startswith("Deployment/") else []))
    assert keys(r) == [f"control-plane:{ref}"] and "It runs on cp now" in str(r["findings"])


def test_how_a_control_plane_node_is_known() -> None:
    old = {"node-role.kubernetes.io/controlplane": "true"}
    etcd = {"key": "node-role.kubernetes.io/etcd", "effect": "NoExecute"}
    for n in (
        node("cp", old, [etcd]),
        node("cp", {}, [CP_TAINT]),
        node("cp", {"node-role.kubernetes.io/etcd": ""}, [etcd]),
    ):
        assert keys(ask(deploy(tolerations=ANY), nodes=[n, node("w1")])) == ["control-plane:Deployment/shop/web"]
    unmarked = [node("cp", {}, [{"key": "x", "effect": "NoSchedule"}]), node("w1"), node("w2")]
    r = ask(deploy(tolerations=ANY), static("kube-apiserver", "cp"), static("etcd", "cp"), nodes=unmarked)
    assert keys(r) == ["control-plane:Deployment/shop/web"]
    assert keys(ask(static("etcd", "w1"), static("kube-apiserver", "w1"))) == [
        "static:kube-system/etcd",
        "static:kube-system/kube-apiserver",
    ]  # a name does not make a worker one of them


def test_control_plane_nodes_without_a_taint() -> None:
    r = ask(deploy(), nodes=[node("cp", CP), node("w1")])
    assert keys(r) == ["control-plane:open"]
    passing = [{"key": "node.kubernetes.io/not-ready", "effect": "NoSchedule"}]
    assert keys(ask(nodes=[node("cp", CP, passing), node("w1")])) == ["control-plane:open"]
    assert ask(deploy(), nodes=[node("w1"), node("w2")])["verdict"] == "ok"  # managed
    r = ask(deploy(), nodes=[node("cp", CP)])
    assert r["verdict"] == "ok" and "every node is a control-plane node" in str(r["notes"])


# -- isolation that rests on a label -----------------------------------------------------------------------------------

TAINT = {"key": "team", "value": "pay", "effect": "NoSchedule"}
TOLERATES = [{"key": "team", "operator": "Equal", "value": "pay", "effect": "NoSchedule"}]


@pytest.mark.parametrize(
    ("label", "may"),
    [
        ("team", True), ("example.com/team", True), ("kubernetes.io/hostname", True), ("node.kubernetes.io/x", True),
        ("a.node.kubernetes.io/x", True), ("kubelet.kubernetes.io/x", True), ("topology.kubernetes.io/zone", True),
        ("node-restriction.kubernetes.io/team", False), ("a.node-restriction.kubernetes.io/team", False),
        ("node-role.kubernetes.io/infra", False), ("kubernetes.io/team", False), ("x.k8s.io/y", False),
        ("notkubernetes.io/y", True), ("node.openshift.io/os_id", True),
    ],
)  # fmt: skip
def test_which_labels_a_node_may_set(label: str, may: bool) -> None:
    assert placement.forgeable(label) is may


def affinity(*terms: Any) -> Obj:
    held = {"nodeSelectorTerms": list(terms)}
    return {"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": held}}}


def has(key: str, *values: str) -> Obj:
    return {"matchExpressions": [{"key": key, "operator": "In", "values": list(values)}]}


@pytest.mark.parametrize(
    ("key", "found"), [("team", True), ("node-restriction.kubernetes.io/team", False)],
)  # fmt: skip
@pytest.mark.parametrize("how", ["selector", "affinity"])
def test_a_node_that_can_have_the_pods_sent_to_it(key: str, found: bool, how: str) -> None:
    nodes = [*NODES, node("pay", {key: "pay"}, [TAINT])]
    chosen: Obj = {"nodeSelector": {key: "pay"}} if how == "selector" else affinity(has(key, "pay"))
    r = ask(deploy(tolerations=TOLERATES, **chosen), nodes=nodes)
    assert keys(r) == ["label:Deployment/shop/web"] * found, r
    if found:
        assert "Whoever holds one of w1, w2" in r["findings"][0]["detail"]


def test_what_a_label_does_not_decide() -> None:
    nodes = [*NODES, node("pay", {"team": "pay", "node-restriction.kubernetes.io/team": "pay"}, [TAINT])]
    chosen = {"team": "pay"}
    both = {**chosen, "node-restriction.kubernetes.io/team": "pay"}
    assert ask(deploy(tolerations=TOLERATES, nodeSelector=both), nodes=nodes)["verdict"] == "ok"
    r = ask(deploy(nodeSelector={"disk": "ssd"}), nodes=[*NODES, node("s", {"disk": "ssd"})])
    assert r["verdict"] == "ok" and "1 workloads choose their nodes by a label" in str(r["notes"])
    device = [{"name": "c", "image": "i", "resources": {"limits": {"nvidia.com/gpu": 1}}}]
    assert ask(deploy(tolerations=TOLERATES, nodeSelector=chosen, containers=device), nodes=nodes)["verdict"] == "ok"
    one_way = affinity(has("node-restriction.kubernetes.io/team", "pay"), has("team", "pay"))
    assert keys(ask(deploy(tolerations=TOLERATES, **one_way), nodes=nodes)) == ["label:Deployment/shop/web"]
    broad = ask(deploy(tolerations=ANY[:], nodeSelector=chosen), nodes=nodes)
    assert "label:Deployment/shop/web" in keys(broad)
    gone = ask(deploy(tolerations=TOLERATES, nodeSelector=chosen))  # its nodes are scaled to none
    assert keys(gone) == ["label:Deployment/shop/web"] and "not in the files now" in str(gone["findings"])
    named = affinity({"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["pay"]}]})
    assert ask(deploy(tolerations=TOLERATES, **named), nodes=nodes)["verdict"] == "ok"
    closed = [node("w1", taints=[{"key": "x", "effect": "NoSchedule"}]), node("pay", {"team": "pay"}, [TAINT])]
    assert ask(deploy(tolerations=TOLERATES, nodeSelector=chosen), nodes=closed)["verdict"] == "ok"


@pytest.mark.parametrize(
    ("label", "taint"),
    [
        ("nvidia.com/gpu.deploy.driver", "nvidia.com/gpu"), ("kubernetes.io/os", "os"), ("kubernetes.io/arch", "team"),
        ("kubernetes.azure.com/scalesetpriority", "kubernetes.azure.com/scalesetpriority"), ("pool", "example.com/gpu"),
        ("pool", "spot"), ("pool", "cloud.google.com/gke-spot"), ("pool", "karpenter.sh/capacity-type"),
        ("sandbox.gke.io/runtime", "sandbox.gke.io/runtime"),
    ],
)  # fmt: skip
def test_a_label_that_says_what_a_node_is(label: str, taint: str) -> None:
    held = {"key": taint, "value": "x", "effect": "NoSchedule"}
    nodes = [*NODES, node("special", {label: "x"}, [held])]
    asks = deploy(tolerations=[{"key": taint, "operator": "Exists"}], nodeSelector={label: "x"})
    r = ask(asks, nodes=nodes)
    assert r["verdict"] == "ok" and "choose their nodes by a label" in str(r["notes"])


@pytest.mark.parametrize(
    "taint", ["node-role.kubernetes.io/pay", "pay.k8s.io/dedicated", "cloud.google.com/tenant",
              "eks.amazonaws.com/team",
              "nvidia.com/tenant", "tenant_spot", "node-restriction.kubernetes.io/team"],
)  # fmt: skip
def test_a_taint_of_a_team_in_somebody_elses_domain(taint: str) -> None:
    nodes = [*NODES, node("pay", {"pool": "pay"}, [{"key": taint, "effect": "NoSchedule"}])]
    asks = deploy(tolerations=[{"key": taint, "operator": "Exists"}], nodeSelector={"pool": "pay"})
    assert keys(ask(asks, nodes=nodes)) == ["label:Deployment/shop/web"]


def test_a_label_that_no_node_has() -> None:
    addon = deploy(tolerations=[{"key": "CriticalAddonsOnly", "operator": "Exists"}], nodeSelector={"disk": "ssd"})
    assert ask(addon)["verdict"] == "ok"
    never = affinity(has("team"))
    assert ask(deploy(tolerations=TOLERATES, **never))["verdict"] == "ok"  # one of no values cannot be met


# -- runtime classes ---------------------------------------------------------------------------------------------------


def dump(**handlers: Any) -> str:
    rows = ['[plugins."io.containerd.cri.v1.runtime".containerd]', 'default_runtime_name = "runc"']
    for name, held in handlers.items():
        rows.append(f'[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.{name}]')
        rows += [f"{k} = {json.dumps(v)}" for k, v in held.items() if k != "BinaryName"]
        if "BinaryName" in held:
            rows.append(f'[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.{name}.options]')
            rows.append(f"BinaryName = {json.dumps(held['BinaryName'])}")
    return "\n".join(rows)


RUNC = {"runtime_type": "io.containerd.runc.v2"}


def test_a_sandbox_in_name_only() -> None:
    asks = deploy(runtimeClassName="gvisor")
    assert keys(ask(asks, runtime_class("gvisor", "runc"))) == ["class:gvisor:ordinary"]
    named = runtime_class("gvisor", "runsc")
    assert open_(ask(asks, named)) == ["class:gvisor:starts"]
    assert keys(ask(asks, named, containerd=dump(runc=RUNC, runsc=RUNC))) == ["class:gvisor:ordinary"]
    crun = {**RUNC, "BinaryName": "/usr/local/bin/crun"}
    assert keys(ask(asks, named, containerd=dump(runsc=crun))) == ["class:gvisor:ordinary"]
    for real in ({"runtime_type": "io.containerd.runsc.v1"}, {**RUNC, "BinaryName": "/usr/bin/runsc"},
                 {**RUNC, "runtime_path": "/opt/kata/containerd-shim-kata-v2"}):  # fmt: skip
        r = ask(asks, named, containerd=dump(runsc=real))
        assert r["verdict"] == "ok" and "starts" in str(r["notes"]), r
    for plain in ({**RUNC, "BinaryName": "/usr/local/sbin/runc.amd64"}, {**RUNC, "BinaryName": "/usr/bin/RUNC"},
                  {"runtime_type": "/usr/bin/containerd-shim-runc-v2"},
                  {**RUNC, "BinaryName": "/usr/bin/nvidia-container-runtime"}):  # fmt: skip
        assert keys(ask(asks, named, containerd=dump(runsc=plain))) == ["class:gvisor:ordinary"], plain
    other = {**RUNC, "BinaryName": "/opt/mine"}
    assert open_(ask(asks, named, containerd=dump(runsc=other))) == ["class:gvisor:starts"]
    settled = ask(asks, named)["notDetermined"][0]["acceptAs"]
    assert ask(asks, named, accept=[settled])["verdict"] == "ok"
    assert open_(ask(asks, runtime_class("gvisor", "mine"), accept=[settled])) == ["class:gvisor:starts"]
    assert "which no pod asks for, is no sandbox" in str(ask(runtime_class("gvisor", "runc"))["notes"])
    assert keys(ask(asks, named, containerd=dump(runc=RUNC))) == ["class:gvisor:unknown-handler"]
    assert "runtime" in open_(ask(asks, named, containerd="x = 1"))[0]
    fast = ask(deploy(runtimeClassName="fast"), runtime_class("fast", "runc"))
    assert fast["verdict"] == "ok" and "an ordinary container" in str(fast["notes"])
    assert ask(deploy(), named)["verdict"] == "ok"  # nobody uses it


def test_the_same_from_crio() -> None:
    asks, kata = deploy(runtimeClassName="kata"), runtime_class("kata", "kata")

    def of(held: str) -> Obj:
        return ask(asks, kata, crio=f"[crio.runtime.runtimes.kata]\n{held}\n[crio.runtime.runtimes.crun]\n")

    assert of('runtime_type = "vm"\nruntime_path = "/usr/bin/containerd-shim-kata-v2"')["verdict"] == "ok"
    assert keys(of('runtime_path = "/usr/bin/runc"')) == ["class:kata:ordinary"]


def test_a_class_or_a_handler_that_is_not_there() -> None:
    asks = deploy(runtimeClassName="kata")
    assert open_(ask(asks)) == ["class:kata"]
    assert keys(ask(asks, runtime_class("other", "x"))) == ["class:kata:missing"]
    nodes = [node("w1", {"kata": "y"}, handlers=["", "runc", "kata"]), node("w2", handlers=["", "runc"]), node("w3")]
    shim = {"runtime_type": "io.containerd.kata.v2"}
    r = ask(asks, runtime_class("kata", "kata"), nodes=nodes, containerd=dump(kata=shim))
    assert keys(r) == ["class:kata:handler"] and r["findings"][0]["detail"].startswith("w2 has")
    kept = runtime_class("kata", "kata", scheduling={"nodeSelector": {"kata": "y"}})
    assert ask(asks, kept, nodes=nodes, containerd=dump(kata=shim))["verdict"] == "ok"


# -- pods from a file on a node ----------------------------------------------------------------------------------------


def test_static_pods() -> None:
    usual = [static(n, "cp") for n in ("kube-apiserver", "etcd")] + [static("kube-proxy", n) for n in ("w1", "w2")]
    r = ask(*usual)
    assert r["verdict"] == "ok" and "kube-system/etcd" in str(r["notes"])
    assert keys(ask(*usual, static("miner", "w2", "default"))) == ["static:default/miner"]
    assert keys(ask(static("miner", "cp"))) == ["static:kube-system/miner"]  # one control-plane node, no usual name
    assert keys(ask(static("kube-proxy", "w2"))) == ["static:kube-system/kube-proxy"]
    everywhere = [static("agent", n) for n in ("w1", "w2")]
    assert ask(*everywhere)["verdict"] == "ok"
    assert keys(ask(static("agent", "gone"))) == ["static:kube-system/agent"]
    assert (
        keys(ask(*(static("agent", n, source="http") for n in ("w1", "w2")))) == ["static:http:kube-system/agent"] * 2
    )
    over = static("miner", "w1", "default") | {"status": {"phase": "Failed"}}
    assert keys(ask(over)) == ["static:default/miner"]
    for name, ns in (("etcd-miner", "kube-system"), ("etcd", "default")):
        assert keys(ask(static(name, "cp", ns))) == [f"static:{ns}/{name}"]
    for name in ("kube-rbac-proxy-crio", "apiserver-watcher"):
        assert ask(static(name, "cp", "openshift-machine-config-operator"))["verdict"] == "ok"
    windows = node("win", {"kubernetes.io/os": "windows"})
    virtual = node("virtual", {"type": "virtual-kubelet"})
    assert ask(*everywhere, nodes=[*NODES, windows, virtual])["verdict"] == "ok"
    etcds = [node(f"e{n}", {"node-role.kubernetes.io/etcd": ""}, [CP_TAINT]) for n in range(3)]
    split = [static("etcd", f"e{n}") for n in range(3)]
    assert ask(*split, static("kube-apiserver", "cp"), nodes=[*NODES, *etcds])["verdict"] == "ok"
    claims = pod("x", "w1", notes={"kubernetes.io/config.mirror": "y"})
    assert keys(ask(claims)) == ["static:claimed:shop/x"]


# -- public addresses --------------------------------------------------------------------------------------------------

PUBLIC = [node("w1", addresses=[("InternalIP", "10.0.0.1"), ("ExternalIP", "8.8.8.8")]), node("w2")]


def service(kind: str, port: int | None = 30080) -> Obj:
    ports = [{"port": 80, **({"nodePort": port} if port else {})}]
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s", "namespace": "shop"},
            "spec": {"type": kind, "ports": ports}}  # fmt: skip


def test_what_listens_at_a_public_address() -> None:
    host = [{"name": "c", "image": "i", "ports": [{"containerPort": 9100, "hostPort": 9100}]}]
    r = ask(pod("e", "w1", containers=host), nodes=PUBLIC)
    assert keys(r) == ["public:Pod/shop/e"] and "9100/TCP" in r["findings"][0]["title"]
    assert ask(pod("e", "w2", containers=host), nodes=PUBLIC)["verdict"] == "ok"
    assert ask(pod("e", "w1", ns="kube-system", containers=host), nodes=PUBLIC)["verdict"] == "ok"
    local = [{"name": "c", "image": "i", "ports": [{"containerPort": 1, "hostPort": 1, "hostIP": "127.0.0.1"}]}]
    assert ask(pod("e", "w1", containers=local), nodes=PUBLIC)["verdict"] == "ok"
    own = [{"name": "c", "image": "i", "ports": [{"containerPort": 53, "protocol": "UDP"}]}]
    assert keys(ask(pod("e", "w1", containers=own, hostNetwork=True), nodes=PUBLIC)) == ["public:Pod/shop/e"]
    assert ask(pod("e", "w1", containers=own), nodes=PUBLIC)["verdict"] == "ok"
    assert "naming no port: Pod/shop/e" in str(ask(pod("e", "w1", hostNetwork=True), nodes=PUBLIC)["notes"])
    assert keys(ask(service("NodePort"), nodes=PUBLIC)) == ["public:Service/shop/s"]
    assert "1 Services of the type LoadBalancer" in str(ask(service("LoadBalancer"), nodes=PUBLIC)["notes"])
    assert ask(service("NodePort"))["verdict"] == "ok"
    six = [node("w1", addresses=[("InternalIP", "2600::1")]), node("w2", addresses=[("InternalIP", "8.8.4.4")])]
    r = ask(nodes=six)
    assert "1 of 2 nodes have a public address: w2" in str(r["notes"])


# -- what is not there or cannot be read -------------------------------------------------------------------------------


def test_what_is_missing_leaves_it_open() -> None:
    assert open_(placement.report(placement.Sources([("f", load_documents(json.dumps(OTHER)))]))) == ["no-Node"]
    only = "\n---\n".join(json.dumps(o) for o in NODES)
    assert open_(placement.report(placement.Sources([("f", load_documents(only))]))) == ["no-Pod"]
    asks = "\n---\n".join(json.dumps(o) for o in (*NODES, deploy()))
    assert open_(placement.report(placement.Sources([("f", load_documents(asks))]))) == ["no-live-Pod"]


@pytest.mark.parametrize(
    "spec",
    [{"tolerations": 5}, {"tolerations": [5]}, {"nodeSelector": 5}, affinity(5), {"tolerations": [{"operator": "Gt"}]},
     affinity({"matchExpressions": [{"key": "a", "operator": "Maybe"}]}), {"tolerations": [{"operator": ["Exists"]}]},
     affinity({"matchExpressions": [{"key": "a", "operator": ["In"]}]}),
     affinity({"matchExpressions": [{"key": "n", "operator": "Gt", "values": [None]}]})],
)  # fmt: skip
def test_a_pod_that_cannot_be_read_is_open(spec: Obj) -> None:
    r = ask(deploy(**spec), nodes=[node("cp", CP, [CP_TAINT]), node("w1", {"n": "5"})])
    assert r["verdict"] == "not-determined" and "unread:Deployment/shop/web" in open_(r), r


def test_a_large_cluster_does_not_take_minutes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = [f"n{n}" for n in range(400)]
    many = [pod(f"p{n}", names[n % 400], ("ReplicaSet", f"r{n % 50}"), nodeSelector={"a": "b"}) for n in range(2000)]
    calls = 0
    wants = placement.room._wants_node

    def counted(*a: Any) -> bool:
        nonlocal calls
        calls += 1
        return wants(*a)

    monkeypatch.setattr(placement.room, "_wants_node", counted)
    at = tmp_path / "all.json"
    at.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [NODES[0], *map(node, names), *many]}))
    assert main(["posture", "placement", "-f", str(at)]) == 0
    assert calls <= 50 * 401  # pods of one workload that ask for the same are held to the nodes once


def test_nothing_odd_crashes_it() -> None:
    odd = [
        node("w1", taints=[{"key": "a", "effect": ["NoSchedule"]}]), node("w1", taints=[5]),
        node("w1", taints=[]) | {"spec": {"taints": 5}}, node("w1") | {"status": {"addresses": 5}},
        node("w1") | {"status": 5}, node("w1") | {"metadata": {"name": "w1", "labels": 5}},
        node("w1") | {"status": {"addresses": [{"type": "ExternalIP", "address": 5}], "runtimeHandlers": 5}},
    ]  # fmt: skip
    for n in odd:
        placement.text(ask(deploy(runtimeClassName="k"), service("NodePort"), nodes=[n, NODES[0]]))
    others = [
        pod("x", "w1", hostNetwork=True) | {"spec": {"nodeName": ["w1"], "hostNetwork": True, "containers": []}},
        pod("x", "w1") | {"spec": 5}, service("NodePort") | {"spec": 5}, runtime_class("k", "k") | {"scheduling": 5},
        service("NodePort") | {"spec": {"type": "NodePort", "ports": 5}}, runtime_class("k", "k") | {"handler": 5},
    ]  # fmt: skip
    for o in others:
        placement.text(ask(deploy(runtimeClassName="k"), o, nodes=PUBLIC))


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    at = tmp_path / "export.yaml"
    at.write_text("\n---\n".join(json.dumps(o) for o in (*NODES, deploy(tolerations=ANY), OTHER)))
    assert main(["posture", "placement", "-f", str(at)]) == 1
    assert "Deployment/shop/web may run on control-plane nodes" in capsys.readouterr().out
    accept = ["--accept", "control-plane:Deployment/shop/web"]
    assert main(["--format", "json", "posture", "placement", "-f", str(at), *accept]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "ok"
    assert main(["posture", "placement", "-f", str(at), *accept, "--containerd", str(tmp_path)]) == 2
