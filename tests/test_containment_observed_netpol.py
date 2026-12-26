"""`posture netpol` (G529): what the NetworkPolicies allow against what a flow source observed, and a least-privilege
NetworkPolicy proposed as a file.

The negative controls come first: a policy that already matches the observed traffic proposes no change, and a window
nobody witnessed proposes nothing and never says "never seen". Then each guard, at the place it is called from."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import export, observed
from kube_noob.errors import ConfigError, KubeNoobError

ROOT = Path(__file__).resolve().parent.parent
SARIF_SCHEMA = json.loads(
    (ROOT / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)
START, END = "2026-12-01T00:00:00Z", "2026-12-08T00:00:00Z"
BEFORE, MID, AFTER = "2026-11-30T23:59:00.123456789Z", "2026-12-04T12:00:00Z", "2026-12-08T00:01:00Z"


def ns(name: str) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}


def dep(name: str, namespace: str = "shop", labels: dict[str, str] | None = None, **spec: Any) -> dict[str, Any]:
    labels = labels or {"app": name}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {"containers": [{"name": "c", "image": "i:1"}], **spec},
            },
        },
    }


def pod(
    owner: str,
    namespace: str = "shop",
    labels: dict[str, str] | None = None,
    node: str = "n1",
    created: str = "2026-11-01T00:00:00Z",
    ip: str = "10.0.0.5",
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": f"{owner}-7d4b9c6f5-x2x1z",
            "namespace": namespace,
            "labels": labels or {"app": owner},
            "creationTimestamp": created,
            "ownerReferences": [
                {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": f"{owner}-7d4b9c6f5", "controller": True}
            ],
        },
        "spec": {"nodeName": node, "containers": [{"name": "c", "image": "i:1"}]},
        "status": {"phase": "Running", "podIP": ip},
    }


def policy(name: str, app: str, *, egress: Any = None, ingress: Any = None, namespace: str = "shop") -> dict[str, Any]:
    spec: dict[str, Any] = {"podSelector": {"matchLabels": {"app": app}}, "policyTypes": []}
    for key, rules in (("Ingress", ingress), ("Egress", egress)):
        if rules is not None:
            spec["policyTypes"].append(key)
            spec[key.lower()] = rules
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def end(owner: str = "", namespace: str = "shop", *, world: bool = False, reserved: str = "") -> dict[str, Any]:
    if world:
        return {"identity": 2, "labels": ["reserved:world"]}
    if reserved:
        return {"identity": 1, "labels": [f"reserved:{reserved}"]}
    return {"namespace": namespace, "pod_name": f"{owner}-7d4b9c6f5-x2x1z", "labels": [f"k8s:app={owner}"]}


def flow(
    src: dict[str, Any],
    dst: dict[str, Any],
    port: int,
    direction: str,
    at: str = MID,
    *,
    verdict: str = "FORWARDED",
    proto: str = "TCP",
    node: str = "n1",
    dst_ip: str = "10.0.0.9",
    src_ip: str = "10.0.0.5",
    **more: Any,
) -> str:
    body = {
        "flow": {
            "time": at,
            "verdict": verdict,
            "IP": {"source": src_ip, "destination": dst_ip},
            "l4": {proto: {"source_port": 40000, "destination_port": port}},
            "source": src,
            "destination": dst,
            "traffic_direction": direction.upper(),
            "is_reply": False,
            **more,
        },
        "node_name": node,
        "time": at,
    }
    return json.dumps(body)


DNS_PEER = {
    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
}
API_8080 = {"to": [{"podSelector": {"matchLabels": {"app": "api"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}
DNS_RULE = {"to": [DNS_PEER], "ports": [{"protocol": "UDP", "port": 53}]}
FROM_WEB = {"from": [{"podSelector": {"matchLabels": {"app": "web"}}}], "ports": [{"protocol": "TCP", "port": 8080}]}


def cluster(*policies: dict[str, Any], extra: tuple[dict[str, Any], ...] = ()) -> list[dict[str, Any]]:
    return [
        ns("shop"),
        ns("kube-system"),
        dep("web"),
        dep("api"),
        dep("coredns", "kube-system", {"k8s-app": "kube-dns"}),
        pod("web"),
        pod("api", ip="10.0.0.9"),
        *policies,
        *extra,
    ]


EXACT = (
    policy("web", "web", egress=[API_8080, DNS_RULE], ingress=[]),
    policy("api", "api", egress=[], ingress=[FROM_WEB]),
)
WEB, API, DNS = (
    end("web"),
    end("api"),
    {"namespace": "kube-system", "pod_name": "coredns-7d4b9c6f5-x2x1z", "labels": ["k8s:k8s-app=kube-dns"]},
)


METRICS = {"namespace": "kube-system", "pod_name": "metrics-5c9f8d7b6-q8w7e", "labels": ["k8s:app=metrics"]}


def background() -> list[str]:
    """The rest of node n1's traffic, which an unfiltered export holds: another namespace's pods talking to each
    other on another port. Without it every record shares a source pod, as a filtered export's would (rt35 H2)."""
    return [flow(DNS, METRICS, 9153, d, src_ip="10.0.1.2", dst_ip="10.0.1.3") for d in ("egress", "ingress")]


def bracket() -> list[str]:
    """The records that witness node n1 in both directions at both ends of the window, and both pods."""
    out = background()
    for at in (BEFORE, AFTER):
        out.append(flow(WEB, API, 8080, "egress", at))
        out.append(flow(WEB, API, 8080, "ingress", at))
    return out


def traffic() -> list[str]:
    return [*bracket(), flow(WEB, DNS, 53, "egress", proto="UDP", dst_ip="10.0.1.2")]


WIDE = policy(
    "web",
    "web",
    egress=[
        {"to": [{"podSelector": {}}], "ports": [{"protocol": "TCP", "port": 8000, "endPort": 8100}]},
        {
            "to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}],
            "ports": [{"protocol": "TCP", "port": 443}],
        },
        {"to": [{"podSelector": {"matchLabels": {"app": "db"}}}], "ports": [{"protocol": "TCP", "port": 5432}]},
        {"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
    ],
)
WORLD = flow(WEB, end(world=True), 443, "egress", dst_ip="203.0.113.7")
WIDE_TRAFFIC = [*traffic(), WORLD]
SHOP = ("shop",)


def logs(lines: list[str], path: str = "flows.json") -> list[observed.FlowLog]:
    return [observed.read(path, [(line + "\n").encode() for line in lines])]


def compiled(docs: list[dict[str, Any]], lines: list[str], *, window: Any = (START, END), **kw: Any) -> dict[str, Any]:
    kw.setdefault("unfiltered", True)
    return observed.compile_documents(docs, logs(lines), window=window, namespaces=kw.pop("namespaces", SHOP), **kw)


def of(doc: dict[str, Any], name: str) -> dict[str, Any]:
    (w,) = [w for w in doc["workloads"] if w["workload"] == f"Deployment/shop/{name}"]
    return w


def wide(lines: list[str] | None = None, docs: list[dict[str, Any]] | None = None, **kw: Any) -> dict[str, Any]:
    return compiled(docs or cluster(WIDE, EXACT[1]), WIDE_TRAFFIC if lines is None else lines, **kw)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


def run(
    tmp_path: Path, docs: list[dict[str, Any]], lines: list[str], *argv: str, window: bool = True, asserted: bool = True
) -> tuple[int, str, str]:
    manifests, flows = tmp_path / "cluster.yaml", tmp_path / "flows.json"
    manifests.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    flows.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    args = ["posture", "netpol", "-f", str(manifests), "--flows", str(flows), "-n", "shop", *argv]
    if asserted:
        args.append("--flows-unfiltered")
    if window:
        args += ["--window-start", START, "--window-end", END]
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(args)
    return rc, out.getvalue(), err.getvalue()


# ------------------------------------------------------------------------------------------- negative controls


def test_a_policy_that_matches_the_observed_traffic_proposes_no_change(tmp_path: Path) -> None:
    doc = compiled(cluster(*EXACT), traffic())
    assert [w["proposal"]["state"] for w in doc["workloads"]] == ["no-change", "no-change"]
    assert all(w["witnessed"] for w in doc["workloads"]) and doc["exitCode"] == 0
    assert doc["summary"]["proposed"] == 0 and doc["summary"]["allowedNeverSeen"] == 0
    for w in doc["workloads"]:
        for d in w["directions"].values():
            assert not d["allowedNeverSeen"] and not d["observedUnexplained"] and not d["observedDenied"]
            assert not any(row.get("alsoAllows") for row in d["allowedAndUsed"])
    with pytest.raises(KubeNoobError, match="no policy was proposed"):
        observed.render_policies(doc)
    target = tmp_path / "proposed.yaml"
    rc, out, _ = run(tmp_path, cluster(*EXACT), traffic(), "--write-policy", str(target))
    assert rc == 0 and not target.exists(), "an empty file must not read as a policy in place"
    assert "no policy was proposed, and no file was written" in out
    assert export.sarif_observed(doc)["runs"][0]["results"] == []


def test_an_unwitnessed_window_proposes_nothing_and_never_says_never_seen(tmp_path: Path) -> None:
    """The same wide policy that gets a proposal over a witnessed window, with no window stated."""
    assert of(wide(), "web")["proposal"]["state"] == "proposed", "the control: witnessed, this is tightened"
    doc = wide(window=None)
    web = of(doc, "web")
    assert not web["witnessed"] and web["proposal"]["state"] == "not-proposed"
    assert doc["summary"]["proposed"] == 0 and doc["summary"]["allowedNeverSeen"] == 0 and doc["exitCode"] == 5
    for d in web["directions"].values():
        assert "allowedNeverSeen" not in d and d["notObservedUnwitnessed"]
    target = tmp_path / "proposed.yaml"
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), WIDE_TRAFFIC, "--write-policy", str(target), window=False)
    assert rc == 5 and not target.exists()
    assert "allowed, never seen" not in out and observed.UNWITNESSED in out and "window: not stated" in out


# ------------------------------------------------------------------------------------------------ the comparison


def test_the_four_classes_are_reported_per_direction() -> None:
    denied = flow(WEB, API, 9999, "egress", verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    unexplained = flow(WEB, API, 7000, "egress")
    web = of(wide([*WIDE_TRAFFIC, denied, unexplained]), "web")
    egress = web["directions"]["egress"]
    assert [r["path"] for r in egress["allowedAndUsed"]] == [
        "to pods all in shop, TCP 8000-8100",
        "to ipBlock 0.0.0.0/0 except 10.0.0.0/8, TCP 443",
        "to any peer, UDP 53",
    ]
    assert [r["path"] for r in egress["allowedNeverSeen"]] == [
        "to pods app=db in shop, TCP 5432",
        "to any peer, TCP 53",
    ]
    assert egress["allowedNeverSeen"][1]["kept"].startswith("DNS")
    assert [d.partition(" (")[0] for d in egress["observedDenied"]] == ["Deployment/shop/api, TCP 9999"]
    assert [(u["connection"], u["why"]) for u in egress["observedUnexplained"]] == [
        ("Deployment/shop/api, TCP 7000", "forwarded, and no NetworkPolicy in the input allows it")
    ]
    ingress = web["directions"]["ingress"]
    assert not ingress["isolated"] and ingress["allowedNeverSeen"][0]["path"].startswith("every ingress connection")


def test_an_unexplained_connection_blocks_the_proposal_and_the_exit_code() -> None:
    doc = wide([*WIDE_TRAFFIC, flow(WEB, API, 7000, "egress")])
    web = of(doc, "web")
    assert web["witnessed"] and web["proposal"]["state"] == "not-proposed" and doc["exitCode"] == 5
    assert "observed and not explained" in web["proposal"]["reasons"][0]


def test_a_policy_drop_of_what_the_input_allows_is_unexplained_not_denied() -> None:
    drop = flow(WEB, API, 8080, "egress", verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    egress = of(wide([*WIDE_TRAFFIC, drop]), "web")["directions"]["egress"]
    assert not egress["observedDenied"]
    assert "a policy that is not in the input decides" in egress["observedUnexplained"][0]["why"]


@pytest.mark.parametrize(
    ("line", "why"),
    [
        (flow(WEB, end("ghost"), 8080, "egress"), "no NetworkPolicy selector names that peer"),
        (flow(WEB, end(reserved="remote-node"), 8080, "egress", dst_ip="192.168.1.9"), "policy-cidr-match-mode"),
        (flow(WEB, API, 8080, "egress", proto="ICMPv4"), "a NetworkPolicy port cannot name it"),
        (flow(WEB, API, 8080, "egress", verdict="AUDIT"), "a verdict this does not read (AUDIT)"),
        (flow(WEB, API, 8080, "sideways"), "cannot be placed in a direction"),
    ],
    ids=["a pod the input does not hold", "a node", "icmp", "an unknown verdict", "no direction"],
)
def test_what_no_selector_can_name_is_unexplained(line: str, why: str) -> None:
    egress = of(wide([*WIDE_TRAFFIC, line]), "web")["directions"]["egress"]
    assert why in " ".join(u["why"] for u in egress["observedUnexplained"]), egress["observedUnexplained"]
    assert of(wide([*WIDE_TRAFFIC, line]), "web")["proposal"]["state"] == "not-proposed"


def test_traffic_from_the_pods_own_node_and_a_dataplane_drop_are_counted_and_decide_nothing() -> None:
    probe = flow(end(reserved="host"), WEB, 8080, "ingress", src_ip="192.168.1.5", dst_ip="10.0.0.5")
    full = flow(WEB, API, 8080, "egress", verdict="DROPPED", drop_reason_desc="CT_MAP_INSERTION_FAILED")
    web = of(wide([*WIDE_TRAFFIC, probe, full]), "web")
    assert web["directions"]["ingress"]["fromOwnNode"] == 1
    assert web["directions"]["egress"]["droppedOtherwise"] == {"CT_MAP_INSERTION_FAILED": 1}
    assert web["proposal"]["state"] == "proposed" and web["proposal"]["policy"]["spec"]["ingress"] == []


def test_a_reply_is_the_other_ends_connection() -> None:
    reply = flow(WEB, API, 40000, "egress", is_reply=True)
    assert not of(wide([*WIDE_TRAFFIC, reply]), "web")["directions"]["egress"]["observedUnexplained"]


# --------------------------------------------------------------------------------------------------- the proposal


def test_the_proposal_keeps_exactly_what_was_observed_and_the_dns_the_policy_allows() -> None:
    proposal = of(wide(), "web")["proposal"]
    policy_ = proposal["policy"]
    assert policy_["metadata"]["name"] == "kube-noob-observed-deployment-web" and proposal["replaces"] == [
        "NetworkPolicy/shop/web"
    ]
    assert policy_["spec"] == {
        "podSelector": {"matchLabels": {"app": "web"}},
        "policyTypes": ["Ingress", "Egress"],
        "ingress": [],
        "egress": [
            {"to": [{"ipBlock": {"cidr": "203.0.113.7/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
            # The resolver seen on UDP 53 is kept on TCP 53 too, which the policy allows today (rt35 M2).
            {"to": [DNS_PEER], "ports": [{"protocol": "TCP", "port": 53}, {"protocol": "UDP", "port": 53}]},
            {"to": [{"podSelector": {"matchLabels": {"app": "api"}}}], "ports": [{"protocol": "TCP", "port": 8080}]},
            {"ports": [{"protocol": "TCP", "port": 53}]},
        ],
    }
    assert proposal["dnsKeptUnseen"] == [
        "Deployment/kube-system/coredns, TCP 53: allowed today and kept beside UDP 53",
        "NetworkPolicy/shop/web spec.egress[3] ports[1]: any peer, TCP 53",
    ]
    assert any("app=db" in c for c in proposal["wouldCut"])
    notes = policy_["metadata"]["annotations"]
    assert notes["kube-noob.io/window"] == f"{START} to {END}" and "dry-run=server" in notes["kube-noob.io/dry-run"]


def test_the_file_states_the_window_the_evidence_and_what_breaks_and_parses_back(tmp_path: Path) -> None:
    doc = wide()
    text = observed.render_policies(doc)
    header = text.partition("---\n")[0]
    assert "NOTHING HERE HAS BEEN APPLIED" in header and f"Window: {START} to {END}" in header
    assert f"sha256:{doc['evidence'][0]['sha256']}" in header and "flows.json" in header
    assert "What breaks if the window missed rare traffic" in header and "kubectl apply --dry-run=server" in header
    assert "to pods app=db in shop, TCP 5432" in text and "replaces: NetworkPolicy/shop/web" in text
    (parsed,) = [d for d in yaml.safe_load_all(text) if d is not None]
    assert parsed == of(doc, "web")["proposal"]["policy"]
    # Every string quoted, keys and values alike: no YAML 1.1 loader types one as a bool or a number.
    body = text.partition("---\n")[2]
    assert '"policyTypes":' in body and '- "Ingress"' in body and '"port": 443' in body
    target = tmp_path / "out" / "proposed.yaml"
    target.parent.mkdir()
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), WIDE_TRAFFIC, "--write-policy", str(target))
    assert rc == 0 and f"proposals written to {target}" in out
    written = target.read_text(encoding="utf-8")
    assert [d["kind"] for d in yaml.safe_load_all(written) if d is not None] == ["NetworkPolicy"]
    import hashlib

    assert hashlib.sha256((tmp_path / "flows.json").read_bytes()).hexdigest() in written


def test_the_parse_back_guard_refuses_a_file_that_holds_anything_else() -> None:
    doc = wide()
    expected = [p["proposal"]["policy"] for p in observed.proposals(doc)]
    text = observed.render_policies(doc)
    with pytest.raises(KubeNoobError, match="does not hold exactly"):
        observed.holds_only_the_policies(text + "---\nkind: ClusterRoleBinding\n", expected)
    with pytest.raises(KubeNoobError, match="not quoted"):
        observed.holds_only_the_policies(yaml.safe_dump(expected[0], sort_keys=False), expected)
    # A second document that is itself a well-formed proposal is still not one that was proposed.
    with pytest.raises(KubeNoobError, match="2 document\\(s\\) where 1 NetworkPolicy"):
        observed.holds_only_the_policies(text + "---\n" + text.partition("---\n")[2], expected)


def test_a_line_break_in_an_evidence_path_cannot_start_a_document_in_the_file() -> None:
    """The header quotes the flow file's path, which the caller chose: U+2028 ends a line in YAML."""
    doc = observed.compile_documents(
        cluster(WIDE, EXACT[1]),
        logs(WIDE_TRAFFIC, "flows\u2028---\u2028kind: Evil\u2028x.json"),
        window=(START, END),
        namespaces=SHOP,
        unfiltered=True,
    )
    text = observed.render_policies(doc)
    assert [d["kind"] for d in yaml.safe_load_all(text) if d is not None] == ["NetworkPolicy"]


def test_a_proposal_wider_than_one_address_fails_its_own_validation() -> None:
    policy_ = of(wide(), "web")["proposal"]["policy"]
    assert observed.validate_policy(policy_) == []
    policy_["spec"]["egress"][0]["to"][0]["ipBlock"]["cidr"] = "203.0.113.0/24"
    assert observed.validate_policy(policy_) == ["spec.egress[0] has an ipBlock wider than one address"]
    policy_["spec"]["egress"][2]["to"][0]["podSelector"] = {}
    assert "spec.egress[2] selects every pod of a namespace" in observed.validate_policy(policy_)


def test_a_peer_whose_selector_cannot_be_written_gets_no_proposal() -> None:
    """A peer with no selector of its own (a bare Pod with no labels) cannot be named: the connection cannot be kept,
    so nothing is proposed rather than a policy that drops it."""
    bare = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "tool", "namespace": "shop", "creationTimestamp": "2026-11-01T00:00:00Z"},
        "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "i:1"}]},
        "status": {"phase": "Running"},
    }
    tool = {"namespace": "shop", "pod_name": "tool", "labels": []}
    lines = [*WIDE_TRAFFIC, flow(WEB, tool, 8001, "egress"), flow(WEB, tool, 8001, "ingress")]
    web = of(wide(lines, cluster(WIDE, EXACT[1], extra=(bare,))), "web")
    assert web["proposal"]["state"] == "not-proposed"
    assert "a connection that was observed cannot be kept" in web["proposal"]["reasons"][0]


# ---------------------------------------------------------------------------------------------------- the witness


def _unwitnessed(doc: dict[str, Any]) -> str:
    web = of(doc, "web")
    assert not web["witnessed"] and web["proposal"]["state"] == "not-proposed", web["unwitnessed"]
    assert "allowedNeverSeen" not in web["directions"]["egress"]
    return " | ".join(web["unwitnessed"])


def test_a_line_nobody_read_leaves_every_window_unwitnessed() -> None:
    gke = json.dumps({"connection": {"direction": "egress"}, "disposition": "allow", "src": {}, "dest": {}})
    for line in ("not json", '{"node_status": {}}', gke):
        assert "could not be read as Hubble records" in _unwitnessed(wide([*WIDE_TRAFFIC, line]))


def _lost(at: str, node: str = "n1", count: Any = 5, **span: str) -> str:
    return json.dumps(
        {
            "lost_events": {"source": "HUBBLE_RING_BUFFER", "num_events_lost": count, **span},
            "node_name": node,
            "time": at,
        }
    )


def test_a_loss_record_in_the_window_leaves_the_node_unwitnessed() -> None:
    lost = _lost
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, lost(MID)]))
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, lost(MID, node="")]))
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, lost("when?")]))
    # Wholly before the window, on another node, or a record of zero events lost: nothing the window needs.
    for line in (lost(BEFORE), lost(MID, node="n2"), lost(MID, count=0)):
        assert of(wide([*WIDE_TRAFFIC, line]), "web")["witnessed"], line


def test_an_aggregated_loss_is_placed_by_its_first_and_last_event_not_by_when_it_was_written() -> None:
    """rt35 H4. Hubble writes one LostEvent for many, after the fact: `first` and `last` are when the events were
    lost. One written after the window whose span is inside it lost the window's events."""
    inside = _lost(AFTER, count="50000", first="2026-12-02T00:00:00Z", last="2026-12-06T00:00:00Z")
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, inside]))
    # This asserted the opposite before rt35: a record written after the window that does not say when the loss
    # began was read as a loss after the window. It reaches back to wherever it began, so it is not clear of it.
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, _lost(AFTER)]))
    assert "dropped events in the window" in _unwitnessed(wide([*WIDE_TRAFFIC, _lost(AFTER, first="when?")]))
    after = _lost("2026-12-09T00:00:00Z", first="2026-12-08T00:00:01Z", last="2026-12-08T12:00:00Z")
    assert of(wide([*WIDE_TRAFFIC, after]), "web")["witnessed"], "a loss that began after the window ended"
    before = _lost(MID, first="2026-11-01T00:00:00Z", last="2026-11-02T00:00:00Z")
    assert "dropped events" in _unwitnessed(wide([*WIDE_TRAFFIC, before])), "its own time is inside the window"


def test_a_node_whose_records_do_not_bracket_the_window_is_unwitnessed() -> None:
    late = [line for line in WIDE_TRAFFIC if json.loads(line)["time"] != BEFORE]
    assert "no forwarded egress record at or before the window's start" in _unwitnessed(wide(late))
    early = [line for line in WIDE_TRAFFIC if json.loads(line)["time"] != AFTER]
    assert "no forwarded ingress record at or after the window's end" in _unwitnessed(wide(early))
    one_way = [line for line in WIDE_TRAFFIC if json.loads(line)["flow"]["traffic_direction"] == "EGRESS"]
    assert "no forwarded ingress record at or before the window's start" in _unwitnessed(wide(one_way))
    elsewhere = [line.replace('"node_name": "n1"', '"node_name": "n9"') for line in WIDE_TRAFFIC]
    assert "node n1: no forwarded egress record" in _unwitnessed(wide(elsewhere))
    named_by_cluster = [line.replace('"node_name": "n1"', '"node_name": "prod/n1"') for line in WIDE_TRAFFIC]
    assert of(wide(named_by_cluster), "web")["witnessed"], "Hubble names a node as cluster/node"


def test_a_pod_the_source_never_shows_is_unwitnessed() -> None:
    """Every record about another pod: the node is covered at both ends, and nothing says the source watches web."""
    other = [flow(API, WEB, 1, d, at) for at in (BEFORE, AFTER) for d in ("egress", "ingress")]
    other = [line.replace("web-7d4b9c6f5-x2x1z", "someone-else") for line in other]
    assert "shows no forwarded record of pod shop/web-7d4b9c6f5-x2x1z" in _unwitnessed(wide(other))


def test_where_the_pods_ran_must_be_known_for_the_whole_window() -> None:
    def docs(**change: Any) -> list[dict[str, Any]]:
        out = cluster(WIDE, EXACT[1])
        (web,) = [d for d in out if d["kind"] == "Pod" and d["metadata"]["name"].startswith("web-")]
        for key, value in change.items():
            if key == "created":
                web["metadata"].pop("creationTimestamp") if value is None else web["metadata"].update(
                    creationTimestamp=value
                )
            elif key == "node":
                web["spec"].pop("nodeName")
            elif key == "drop":
                out.remove(web)
            elif key == "replicas":
                next(d for d in out if d["kind"] == "Deployment" and d["metadata"]["name"] == "web")["spec"][
                    "replicas"
                ] = value
        return out

    assert "was created after the window started" in _unwitnessed(wide(docs=docs(created=MID)))
    assert "does not say when it was created" in _unwitnessed(wide(docs=docs(created=None)))
    assert "names no node for its pods" in _unwitnessed(wide(docs=docs(node=True)))
    assert "names no node for its pods" in _unwitnessed(wide(docs=docs(drop=True)))
    assert "exports 1 of the 3 pod(s)" in _unwitnessed(wide(docs=docs(replicas=3)))


def test_a_window_is_a_start_before_an_end_with_a_zone() -> None:
    for window in ((END, START), (START, START), ("2026-12-01", END)):
        with pytest.raises(ConfigError):
            wide(window=window)


# -------------------------------------------------------------------------------------------------- the refusals

ANP = {
    "apiVersion": "policy.networking.k8s.io/v1alpha1",
    "kind": "AdminNetworkPolicy",
    "metadata": {"name": "deny"},
    "spec": {
        "priority": 10,
        "subject": {"namespaces": {}},
        "egress": [{"name": "d", "action": "Deny", "to": [{"namespaces": {}}]}],
    },
}


def _refused(tmp_path: Path, docs: list[dict[str, Any]], *argv: str, lines: list[str] | None = None) -> str:
    target = tmp_path / "proposed.yaml"
    rc, out, err = run(tmp_path, docs, lines or WIDE_TRAFFIC, "--write-policy", str(target), *argv)
    assert rc == 2 and out == "" and not target.exists(), (rc, out, err)
    assert "posture netpol refused" in err and "nothing was written" in err
    return err


def test_an_admin_network_policy_without_a_cni_refuses_the_run(tmp_path: Path) -> None:
    docs = cluster(WIDE, EXACT[1], extra=(ANP,))
    assert "AdminNetworkPolicy in the input and no --cni" in _refused(tmp_path, docs)
    assert "is not documented either way" in _refused(tmp_path, docs, "--cni", "flannel")
    assert "decides before NetworkPolicy" in _refused(tmp_path, docs, "--cni", "ovn-kubernetes")
    # A CNI documented as ignoring the tier: the NetworkPolicy tier is what decides, and it is compared.
    rc, _, _ = run(tmp_path, docs, WIDE_TRAFFIC, "--cni", "calico:3.32")
    assert rc == 0


@pytest.mark.parametrize(
    ("extra", "why"),
    [
        (
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {"name": "c", "namespace": "shop"},
                "spec": {},
            },
            "CiliumNetworkPolicy in namespace shop",
        ),
        (
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumClusterwideNetworkPolicy",
                "metadata": {"name": "c"},
                "spec": {},
            },
            "CiliumClusterwideNetworkPolicy in the input",
        ),
        (
            {
                "apiVersion": "k8s.ovn.org/v1",
                "kind": "EgressFirewall",
                "metadata": {"name": "default", "namespace": "shop"},
                "spec": {},
            },
            "EgressFirewall in namespace shop",
        ),
        (
            {
                "apiVersion": "projectcalico.org/v3",
                "kind": "NetworkPolicy",
                "metadata": {"name": "cal", "namespace": "shop"},
                "spec": {"selector": "all()"},
            },
            "NetworkPolicy cal cannot be read",
        ),
        (
            policy("odd", "web", egress=[{"to": [{"podSelector": {}, "ipBlock": {"cidr": "10.0.0.0/8"}}]}]),
            "NetworkPolicy odd cannot be read",
        ),
        (policy("sctp", "web", egress=[{"ports": [{"protocol": "ICMP", "port": 1}]}]), "names a protocol"),
        (
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "hash", "namespace": "shop"},
                "spec": {"podSelector": {"matchLabels": {"pod-template-hash": "7d4b9c6f5"}}},
            },
            "a controller adds pod-template-hash",
        ),
    ],
    ids=[
        "cilium",
        "cilium clusterwide",
        "egress firewall",
        "calico",
        "a peer of two kinds",
        "a protocol",
        "a controller's label",
    ],
)
def test_a_policy_that_cannot_be_evaluated_refuses_the_run(tmp_path: Path, extra: dict[str, Any], why: str) -> None:
    assert why in _refused(tmp_path, cluster(WIDE, EXACT[1], extra=(extra,)))


def test_a_namespace_that_is_not_in_the_input_refuses_the_run(tmp_path: Path) -> None:
    docs = [d for d in cluster(WIDE, EXACT[1]) if not (d["kind"] == "Namespace" and d["metadata"]["name"] == "shop")]
    assert "Namespace shop is not in the input" in _refused(tmp_path, docs)
    # A peer's namespace, where a rule selects namespaces by a label only the Namespace object carries.
    by_label = policy("web", "web", egress=[{"to": [{"namespaceSelector": {"matchLabels": {"team": "dns"}}}]}])
    docs = [
        d
        for d in cluster(by_label, EXACT[1])
        if not (d["kind"] == "Namespace" and d["metadata"]["name"] == "kube-system")
    ]
    assert "selects namespaces by label, and Namespace kube-system is not in the input" in _refused(tmp_path, docs)


def test_a_cilium_policy_in_another_namespace_refuses_nothing_here(tmp_path: Path) -> None:
    other = {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {"name": "c", "namespace": "kube-system"},
        "spec": {},
    }
    rc, _, _ = run(tmp_path, cluster(WIDE, EXACT[1], extra=(other,)), WIDE_TRAFFIC)
    assert rc == 0


def test_a_host_network_workload_gets_no_proposal_and_refuses_nothing() -> None:
    docs = cluster(WIDE, EXACT[1])
    next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "web")["spec"]["template"]["spec"][
        "hostNetwork"
    ] = True
    web = of(wide(docs=docs), "web")
    assert web["proposal"] == {
        "state": "not-proposed",
        "reasons": ["its pods use the host network, which NetworkPolicy does not govern"],
    }


def test_a_selector_shared_with_another_workload_gets_no_proposal() -> None:
    docs = cluster(WIDE, EXACT[1], extra=(dep("web2", labels={"app": "web"}),))
    web = of(wide(docs=docs), "web")
    assert web["proposal"]["state"] == "not-proposed" and "also selects the pods of" in web["proposal"]["reasons"][0]


# ---------------------------------------------------------------------------------------------- command and views


def test_usage_errors_exit_2_before_anything_is_read(tmp_path: Path) -> None:
    rc, _, err = run(tmp_path, cluster(*EXACT), traffic(), "--window-start", START, window=False)
    assert rc == 2 and "give --window-start and --window-end together" in err
    rc, _, err = run(tmp_path, cluster(*EXACT), traffic(), "--write-policy", str(tmp_path / "cluster.yaml"))
    assert rc == 2 and "one of the inputs" in err and "NetworkPolicy" in (tmp_path / "cluster.yaml").read_text()
    rc, _, err = run(tmp_path, cluster(*EXACT), traffic(), "--write-policy", str(tmp_path / "flows.json"))
    assert rc == 2 and "one of the inputs" in err
    rc, _, err = run(tmp_path, cluster(*EXACT), traffic(), "--cni", "a:b:c")
    assert rc == 2
    rc, _, err = run(tmp_path, cluster(*EXACT), traffic(), "--format", "html")
    assert rc == 2 and "--format html is for" in err


def test_json_and_yaml_are_the_same_report_and_say_where_the_file_went(tmp_path: Path) -> None:
    target = tmp_path / "proposed.yaml"
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), WIDE_TRAFFIC, "--format", "json", "--write-policy", str(target))
    doc = json.loads(out)
    assert rc == 0 and doc["schema"] == observed.SCHEMA and doc["written"] == str(target) and doc["applied"] is False
    assert doc["summary"] == {
        "reviewed": 2,
        "witnessed": 2,
        "unwitnessed": 0,
        "withUnexplained": 0,
        "proposed": 1,
        "noChange": 1,
        "allowedNeverSeen": 3,
    }
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), WIDE_TRAFFIC, "--format", "yaml", "--write-policy", str(target))
    assert rc == 0 and yaml.safe_load(out) == doc


def test_the_text_view_names_every_class(tmp_path: Path) -> None:
    denied = flow(WEB, API, 9999, "egress", verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), [*WIDE_TRAFFIC, denied, flow(WEB, API, 7000, "egress")])
    assert rc == 5
    for words in (
        "allowed and used: to ipBlock 0.0.0.0/0 except 10.0.0.0/8, TCP 443",
        "allowed, never seen: to pods app=db in shop, TCP 5432",
        "observed and denied: Deployment/shop/api, TCP 9999",
        "observed and unexplained: Deployment/shop/api, TCP 7000",
        "window witnessed on node(s) n1",
        "proposal: not-proposed",
    ):
        assert words in out, words


def _sarif(tmp_path: Path, lines: list[str], window: bool = True) -> tuple[int, dict[str, Any]]:
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), lines, "--format", "sarif", window=window)
    doc = json.loads(out)
    jsonschema.validate(doc, SARIF_SCHEMA)
    return rc, doc


def test_sarif_never_seen_is_a_note_on_a_run_that_exits_0(tmp_path: Path) -> None:
    rc, doc = _sarif(tmp_path, WIDE_TRAFFIC)
    results = doc["runs"][0]["results"]
    assert rc == 0 and doc["runs"][0]["invocations"][0]["exitCode"] == 0
    assert {(r["ruleId"], r["level"], r["kind"]) for r in results} == {(export.NEVER_SEEN_RULE, "note", "fail")}
    assert [r["properties"]["direction"] for r in results] == ["egress", "ingress"]
    assert all(r["properties"]["classification"] == export.LEAST_PRIVILEGE for r in results)
    assert "to pods app=db in shop, TCP 5432" in results[0]["message"]["text"]


def test_sarif_an_unwitnessed_window_is_an_error_and_no_never_seen_result(tmp_path: Path) -> None:
    rc, doc = _sarif(tmp_path, WIDE_TRAFFIC, window=False)
    results = doc["runs"][0]["results"]
    assert rc == 5 and {r["ruleId"] for r in results} == {export.UNWITNESSED_RULE}
    assert all(
        (r["level"], r["kind"], r["properties"]["classification"]) == ("error", "fail", export.EVIDENCE_GAP)
        for r in results
    )
    assert all(r["message"]["text"].startswith("Undetermined: ") for r in results)


def test_sarif_an_unexplained_connection_is_an_error(tmp_path: Path) -> None:
    rc, doc = _sarif(tmp_path, [*WIDE_TRAFFIC, flow(WEB, API, 7000, "egress")])
    bad = [r for r in doc["runs"][0]["results"] if r["ruleId"] == export.UNEXPLAINED_RULE]
    assert rc == 5 and len(bad) == 2  # neither the way out of the one nor the way into the other is allowed
    assert {(b["level"], b["properties"]["classification"]) for b in bad} == {("error", export.EVIDENCE_GAP)}


def answer(server: dict[str, Any], client: dict[str, Any], port: int, at: str = MID) -> str:
    l4 = {"TCP": {"source_port": port, "destination_port": 40000}}
    ips = {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.5"}
    return flow(server, client, 40000, "ingress", at, is_reply=True, l4=l4, **ips)


def test_a_connection_is_asked_at_both_ends_of_it() -> None:
    """The records of a real cluster (Cilium 1.19, G675): the way there is EGRESS at the node of the server as well, and
    INGRESS is the way back. Read by the direction alone nobody was ever seen asking, and what comes in was closed."""

    def real(at: str) -> list[str]:
        way_there = flow(WEB, API, 8080, "egress", at)
        way_back = answer(API, WEB, 8080, at)
        return [way_there, way_there, way_back, way_back]  # one of each from the node of either end

    lines = [*background(), *(x for at in (BEFORE, MID, AFTER) for x in real(at))]
    doc = compiled(cluster(), lines)
    ingress = of(doc, "api")["proposal"]["policy"]["spec"]["ingress"]
    assert [r["ports"] for r in ingress] == [[{"protocol": "TCP", "port": 8080}]]
    assert ingress[0]["from"][0]["podSelector"] == {"matchLabels": {"app": "web"}}
    assert of(doc, "web")["proposal"]["policy"]["spec"]["ingress"] == []
    assert not of(doc, "api")["directions"]["ingress"]["observedUnexplained"]


@pytest.mark.parametrize("line", [
    answer(API, WEB, 9187),
    flow(WEB, API, 9187, "egress", verdict="REDIRECTED"),
    flow(WEB, API, 9187, "egress", verdict="AUDIT"),
    flow(WEB, API, 9187, "egress", verdict="DROPPED", drop_reason_desc="CT_MAP_INSERTION_FAILED"),
])  # fmt: skip
def test_what_was_not_plainly_forwarded_is_not_lost_at_the_server(line: str) -> None:
    """Every record of the way there names the client's direction, so the server's side has to be asked as well."""
    row = of(compiled(cluster(), [*bracket(), line]), "api")
    inward = row["directions"]["ingress"]
    if "CT_MAP" in line:
        assert inward["droppedOtherwise"] == {"CT_MAP_INSERTION_FAILED": 1}
        assert "a reason that is no policy's" in str(row["proposal"]["reasons"])
    else:
        assert "9187" in str(inward["observedUnexplained"])
    assert row["proposal"]["state"] == "not-proposed"


def test_an_answer_that_names_the_port_of_the_service() -> None:
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "api", "namespace": "shop"},
           "spec": {"selector": {"app": "api"}, "ports": [{"port": 80, "targetPort": 8080}]}}  # fmt: skip
    back = json.loads(answer(API, WEB, 80))
    back["flow"]["IP"]["source"] = "10.96.0.7"  # whatever address it gives, it is the pod
    for docs, blocked in ((cluster(), True), ([*cluster(), svc], False)):
        row = of(compiled(docs, [*bracket(), json.dumps(back)]), "api")
        assert bool(row["directions"]["ingress"]["observedUnexplained"]) is blocked
    for ports in (5, [5], [{"port": 80, "targetPort": [1]}]):
        assert compiled([*cluster(), {**svc, "spec": {**svc["spec"], "ports": ports}}], [*bracket(), json.dumps(back)])


def test_a_drop_stays_with_the_end_whose_policy_made_it() -> None:
    dropped = flow(WEB, API, 9999, "egress", verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    doc = wide([*WIDE_TRAFFIC, dropped])
    assert "9999" not in str(of(doc, "api")["directions"]["ingress"]) and "9999" in str(of(doc, "web")["directions"])


def test_nanosecond_times_and_a_byte_order_mark_are_read() -> None:
    assert observed.when("2026-11-30T23:59:00.123456789Z") is not None and observed.when("yesterday") is None
    log = observed.read("f", [("\ufeff" + WIDE_TRAFFIC[0] + "\n").encode(), b"\n", b"   \n"])
    assert (log.lines, log.unread, len(log.records)) == (1, 0, 1)


def test_the_guard_is_what_stops_a_document_the_header_would_start(monkeypatch: pytest.MonkeyPatch) -> None:
    """With a comment writer that does not split lines, only the parse-back at the end of `render_policies` stands
    between a hostile path and a second document in the file."""
    from kube_noob.containment import tripwires

    doc = observed.compile_documents(
        cluster(WIDE, EXACT[1]),
        logs(WIDE_TRAFFIC, "x\u2028---\u2028kind: Evil\u2028y: z"),
        window=(START, END),
        namespaces=SHOP,
        unfiltered=True,
    )
    monkeypatch.setattr(tripwires, "_safe", lambda text: text)
    monkeypatch.setattr(tripwires, "_comment", lambda text: "".join(f"# {line}\n" for line in text.split("\n")))
    with pytest.raises(KubeNoobError, match="refused"):
        observed.render_policies(doc)


def test_where_no_policy_isolates_a_direction_an_address_is_kept_and_a_node_is_not_explained() -> None:
    """Ingress to web is open (no policy selects it). A client outside the cluster is kept as its /32; a remote node
    is an entity no selector names, and `everything is allowed` does not explain it into a proposal."""
    client = flow(end(world=True), WEB, 8443, "ingress", src_ip="198.51.100.4", dst_ip="10.0.0.5")
    web = of(wide([*WIDE_TRAFFIC, client]), "web")
    assert web["proposal"]["policy"]["spec"]["ingress"] == [
        {"from": [{"ipBlock": {"cidr": "198.51.100.4/32"}}], "ports": [{"protocol": "TCP", "port": 8443}]}
    ]
    node = flow(end(reserved="remote-node"), WEB, 8443, "ingress", src_ip="192.168.1.9", dst_ip="10.0.0.5")
    web = of(wide([*WIDE_TRAFFIC, client, node]), "web")
    assert web["proposal"]["state"] == "not-proposed"
    assert "reserved:remote-node" in web["directions"]["ingress"]["observedUnexplained"][0]["connection"]


# ---------------------------------------------------------------------------------------------------- rt35


def _with(lines: list[str], **change: Any) -> list[str]:
    out = []
    for line in lines:
        body = json.loads(line)
        body["flow"].update(change)
        out.append(json.dumps(body))
    return out


def test_an_export_of_dropped_records_only_witnesses_nothing() -> None:
    """rt35 H1. `hubble observe --verdict DROPPED` brackets the window, names every pod, and shows no connection
    that was allowed: every rule read never seen, and deny-all was proposed."""
    drops = _with(WIDE_TRAFFIC, verdict="DROPPED", drop_reason_desc="POLICY_DENIED")
    said = _unwitnessed(wide(drops))
    assert "no forwarded egress record at or before the window's start" in said
    assert "shows no forwarded record of pod shop/web-7d4b9c6f5-x2x1z" in said
    # The node is bracketed by other pods' forwarded records, and web itself shows only drops.
    mine = [json.loads(x)["flow"]["source"].get("pod_name", "").startswith("web-") for x in WIDE_TRAFFIC]
    mixed = [_with([x], verdict="DROPPED")[0] if web else x for x, web in zip(WIDE_TRAFFIC, mine, strict=True)]
    mixed += [flow(API, DNS, 53, d, at, proto="UDP") for at in (BEFORE, AFTER) for d in ("egress", "ingress")]
    assert "shows no forwarded record of pod shop/web-7d4b9c6f5-x2x1z" in _unwitnessed(wide(mixed))


def test_an_export_filtered_to_one_namespace_pod_or_port_witnesses_nothing() -> None:
    """rt35 H2. `hubble observe --namespace kube-system` holds web's DNS and nothing else of web's: web to api read
    never seen and was cut. Every record of a filtered export shares what it was filtered on."""
    dns: list[str] = []
    for at in (BEFORE, AFTER):  # the filtered export still brackets the window, in both directions
        dns.append(flow(WEB, DNS, 53, "egress", at, proto="UDP", dst_ip="10.0.1.2"))
        dns.append(flow(DNS, WEB, 4000, "ingress", at, src_ip="10.0.1.2", dst_ip="10.0.0.5"))
    by_namespace = [x for x in [*WIDE_TRAFFIC, *dns] if "kube-system" in x]
    assert "every record from it has namespace kube-system at one end" in _unwitnessed(wide(by_namespace))
    by_pod = [x for x in WIDE_TRAFFIC if json.loads(x)["flow"]["source"].get("pod_name", "").startswith("web-")]
    assert "every record from it has one source pod (shop/web-7d4b9c6f5-x2x1z)" in _unwitnessed(wide(by_pod))
    by_port = [*_with(background(), l4={"TCP": {"destination_port": 8080}}), *WIDE_TRAFFIC[2:6]]
    assert "every record from it has one destination port (8080)" in _unwitnessed(wide(by_port))
    assert of(wide(), "web")["witnessed"], "the control: the same node, unfiltered"


def test_what_every_record_shares_is_read_as_a_filter_except_the_workloads_own() -> None:
    def rec(src: tuple[str, str], dst: tuple[str, str], port: int) -> observed.Record:
        return observed.Record(
            "FORWARDED", "", "egress", False, observed.End(*src), observed.End(*dst), "TCP", port, "", None, "n1"
        )

    shop = [rec(("shop", "web"), ("shop", "api"), 80), rec(("shop", "api"), ("kube-system", "dns"), 53)]
    shop.append(rec(("kube-system", "dns"), ("shop", "web"), 99))
    assert observed._anchors(shop, {"shop"}, {("shop", "web")}) == []
    assert observed._anchors(shop, {"other"}, set()) == ["namespace shop at one end"]
    web_only = [rec(("shop", "web"), ("kube-system", "dns"), 53), rec(("edge", "proxy"), ("shop", "web"), 99)]
    assert observed._anchors(web_only, {"shop"}, {("shop", "web")}) == []
    assert observed._anchors(web_only, {"shop"}, {("shop", "api")}) == ["pod shop/web at one end"]
    assert observed._anchors([], {"shop"}, set()) == []


def test_a_pod_of_the_workload_that_the_input_does_not_hold_leaves_it_unwitnessed() -> None:
    """rt35 H3. A replica the autoscaler removed before the export: its flows are the workload's, its node is
    nobody's to bracket."""
    ghost = {"namespace": "shop", "pod_name": "web-7d4b9c6f5-gone9", "labels": ["k8s:app=web"]}
    said = _unwitnessed(wide([*WIDE_TRAFFIC, flow(ghost, API, 8080, "egress", node="n7", src_ip="10.0.9.9")]))
    assert "the flows name 1 pod(s) of it that the input does not hold (shop/web-7d4b9c6f5-gone9)" in said


def test_a_running_pod_with_no_node_leaves_the_workload_unwitnessed() -> None:
    """rt35 L2. Beside a sibling that names its node, a pod that names none was not held against anything."""
    docs = cluster(WIDE, EXACT[1])
    sibling = pod("web")
    sibling["metadata"]["name"] = "web-7d4b9c6f5-nonod"
    del sibling["spec"]["nodeName"]
    docs.append(sibling)
    next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "web")["spec"]["replicas"] = 2
    assert "pod shop/web-7d4b9c6f5-nonod names no node" in _unwitnessed(wide(docs=docs))


NODE_LOCAL = policy(
    "web",
    "web",
    egress=[
        WIDE["spec"]["egress"][0],
        {"to": [{"ipBlock": {"cidr": "169.254.20.10/32"}}], "ports": [{"protocol": "UDP", "port": 53}]},
    ],
)


def test_a_connection_to_the_node_is_undecided_and_never_a_crash(tmp_path: Path) -> None:
    """rt35 M1. NodeLocal DNSCache is `reserved:host` at 169.254.20.10, allowed by an ipBlock. Cilium matches an
    ipBlock against a node only under policy-cidr-match-mode, so whether that rule is what allowed it is not known:
    unexplained, no proposal -- where it used to be kept and then crash on a peer with no name (exit 4)."""
    cache = flow(WEB, end(reserved="host"), 53, "egress", proto="UDP", dst_ip="169.254.20.10")
    web = of(wide([*WIDE_TRAFFIC, cache], cluster(NODE_LOCAL, EXACT[1])), "web")
    assert web["proposal"]["state"] == "not-proposed"
    assert "policy-cidr-match-mode" in web["directions"]["egress"]["observedUnexplained"][0]["why"]
    rc, out, err = run(tmp_path, cluster(NODE_LOCAL, EXACT[1]), [*WIDE_TRAFFIC, cache])
    assert rc == 5 and "169.254.20.10 (reserved:host), UDP 53" in out, err
    assert observed._peer_selector(None, "shop", observed.Peer("entity", ip="1.2.3.4", why="x"))[0] is None  # type: ignore[arg-type]


def test_a_managed_api_server_is_never_pinned_to_one_address() -> None:
    """rt35 L3. `reserved:kube-apiserver` beside `reserved:world` is a control plane outside the cluster: an ipBlock
    explains the connection, and one observed /32 of it is not a rule to write."""
    api_server = {"identity": 7, "labels": ["reserved:kube-apiserver", "reserved:world"]}
    web = of(wide([*WIDE_TRAFFIC, flow(WEB, api_server, 443, "egress", dst_ip="198.51.100.20")]), "web")
    assert not web["directions"]["egress"]["observedUnexplained"], "the 0.0.0.0/0 rule allows it"
    assert web["proposal"]["state"] == "not-proposed"
    assert "control plane outside the cluster" in web["proposal"]["reasons"][0]
    assert "pinned to the exact address observed" in observed.HEADER and "never pinned" in observed.HEADER


def _dns_cluster(rule_ports: list[dict[str, Any]], *more: dict[str, Any], peer: Any = None) -> list[dict[str, Any]]:
    web = policy("web", "web", egress=[API_8080, {"to": [peer or DNS_PEER], "ports": rule_ports}, *more], ingress=[])
    docs = cluster(web, EXACT[1])
    coredns = next(d for d in docs if d["metadata"]["name"] == "coredns")
    coredns["spec"]["template"]["spec"]["containers"][0]["ports"] = [
        {"name": "dns", "containerPort": 53, "protocol": "UDP"},
        {"name": "dns-tcp", "containerPort": 53, "protocol": "TCP"},
        {"name": "metrics", "containerPort": 9153, "protocol": "TCP"},
    ]
    return docs


DB_RULE = {"to": [{"podSelector": {"matchLabels": {"app": "db"}}}], "ports": [{"protocol": "TCP", "port": 5432}]}


def test_dns_by_a_named_port_is_kept_as_dns() -> None:
    """rt35 M2. `port: dns-tcp` is CoreDNS's own name for TCP 53; it was read as any other unseen port and cut."""
    named = [
        {"protocol": "UDP", "port": "dns"},
        {"protocol": "TCP", "port": "dns-tcp"},
        {"protocol": "TCP", "port": "metrics"},
    ]
    web = of(compiled(_dns_cluster(named, DB_RULE), traffic()), "web")
    never = {r["path"].rpartition(", ")[2]: r.get("kept") for r in web["directions"]["egress"]["allowedNeverSeen"]}
    assert never["TCP dns-tcp"] and never["TCP metrics"] is None and never["TCP 5432"] is None
    (resolver,) = [r for r in web["proposal"]["policy"]["spec"]["egress"] if r["to"] == [DNS_PEER]]
    assert resolver["ports"] == [{"protocol": "TCP", "port": 53}, {"protocol": "UDP", "port": 53}]
    # A resolver the input does not hold: nothing declares the name, so it is kept by name, as the policy wrote it.
    elsewhere = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "dns"}}}
    web = of(
        compiled(_dns_cluster([{"protocol": "TCP", "port": "dns-tcp"}], DNS_RULE, DB_RULE, peer=elsewhere), traffic()),
        "web",
    )
    assert {"to": [elsewhere], "ports": [{"protocol": "TCP", "port": "dns-tcp"}]} in web["proposal"]["policy"]["spec"][
        "egress"
    ]
    assert observed.validate_policy(web["proposal"]["policy"]) == []


def test_a_resolver_seen_on_udp_is_kept_on_tcp_only_where_the_policies_allow_it() -> None:
    """rt35 M2. With no egress policy, or a rule for every port, DNS was kept on UDP 53 alone."""
    open_egress = policy("web", "web", ingress=[])
    (resolver,) = [
        r
        for r in of(compiled(cluster(open_egress, EXACT[1]), traffic()), "web")["proposal"]["policy"]["spec"]["egress"]
        if r["to"] == [DNS_PEER]
    ]
    assert resolver["ports"] == [{"protocol": "TCP", "port": 53}, {"protocol": "UDP", "port": 53}]
    # The policy allows UDP 53 to the resolver and nothing else of DNS: a proposal must not widen it.
    udp_only = policy("web", "web", egress=[API_8080, DNS_RULE, DB_RULE], ingress=[])
    (resolver,) = [
        r
        for r in of(compiled(cluster(udp_only, EXACT[1]), traffic()), "web")["proposal"]["policy"]["spec"]["egress"]
        if r["to"] == [DNS_PEER]
    ]
    assert resolver["ports"] == [{"protocol": "UDP", "port": 53}]


def test_a_target_inside_a_directory_the_run_reads_is_refused(tmp_path: Path) -> None:
    """rt35 L1. The file does not exist yet, so it is no input today; the next run would read it as a policy."""
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "cluster.yaml").write_text(yaml.safe_dump_all(cluster(WIDE, EXACT[1])), encoding="utf-8")
    flows = tmp_path / "flows.json"
    flows.write_text("".join(line + "\n" for line in WIDE_TRAFFIC), encoding="utf-8")
    base = ["posture", "netpol", "-f", str(tmp_path / "in"), "--flows", str(flows), "-n", "shop"]
    base += ["--window-start", START, "--window-end", END, "--flows-unfiltered", "--write-policy"]
    for target in (tmp_path / "in" / "proposed.yaml", tmp_path / "in" / "sub" / "proposed.yaml"):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = cli.main([*base, str(target)])
        assert rc == 2 and "which -f reads" in err.getvalue() and not target.exists(), err.getvalue()
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main([*base, str(tmp_path / "proposed.yaml")])
    assert rc == 0 and (tmp_path / "proposed.yaml").exists(), err.getvalue()


@pytest.mark.parametrize(
    ("change", "why"),
    [
        (lambda p: p["metadata"].update(name="web\n---\nkind: Pod"), "its name is not a plain Kubernetes name"),
        (lambda p: p["metadata"].update(name="web\x1b[31m"), "its name is not a plain Kubernetes name"),
        (
            lambda p: p["spec"]["egress"][2]["to"][0]["podSelector"]["matchLabels"].update(app="db\x1b[2J"),
            "labels are not plain",
        ),
        (lambda p: p["spec"]["podSelector"]["matchLabels"].update(tier="a\u2028b"), "spec.podSelector has labels"),
        (lambda p: p["spec"]["egress"][3]["ports"][0].update(port="dns\x07"), "nor a port name"),
    ],
    ids=[
        "a name that starts a document",
        "an escape in a name",
        "an escape in a peer label",
        "a line break in a label",
        "a port name",
    ],
)
def test_a_policy_whose_text_is_not_plain_is_refused_before_anything_is_rendered(
    tmp_path: Path, change: Any, why: str
) -> None:
    """rt35 L4. A control character in a NetworkPolicy's name cut the header's `replaces:` line short of the name
    the annotation carried, and an escape in one reached the parse-back guard as an internal error (exit 4)."""
    import copy

    hostile = copy.deepcopy(WIDE)
    change(hostile)
    assert why in _refused(tmp_path, cluster(hostile, EXACT[1]))


def test_an_export_nobody_asserted_unfiltered_proposes_nothing_and_the_assertion_overrides_nothing(
    tmp_path: Path,
) -> None:
    """Whether `hubble observe` was given a filter is not in its output: the records can show a filter, never its
    absence. So the operator says so (--flows-unfiltered), it is recorded as an assertion and not as evidence, and
    the records are still read for a filter."""
    target = tmp_path / "proposed.yaml"
    docs = cluster(WIDE, EXACT[1])
    # The unfiltered fixture, not asserted: nothing never seen, nothing proposed, nothing written, exit 5.
    rc, out, _ = run(tmp_path, docs, WIDE_TRAFFIC, "--write-policy", str(target), asserted=False)
    assert rc == 5 and not target.exists()
    assert "flow export not asserted unfiltered" in out and "Re-run with --flows-unfiltered" in out
    assert "allowed, never seen" not in out and "proposal: NetworkPolicy" not in out
    rc, out, _ = run(tmp_path, docs, WIDE_TRAFFIC, "--format", "json", asserted=False)
    doc = json.loads(out)
    assert rc == 5 and doc["assertions"]["flowsUnfiltered"] is False and doc["summary"]["proposed"] == 0
    assert all(observed.NOT_ASSERTED in w["unwitnessed"] for w in doc["workloads"])
    assert all("allowedNeverSeen" not in d for w in doc["workloads"] for d in w["directions"].values())
    # The same fixture, asserted: a proposal, with the assertion in the report and in the file's header.
    rc, out, _ = run(tmp_path, docs, WIDE_TRAFFIC, "--format", "json", "--write-policy", str(target))
    doc = json.loads(out)
    assert rc == 0 and doc["summary"]["proposed"] == 1 and target.exists()
    assert doc["assertions"] == {"flowsUnfiltered": True, "note": observed.ASSERTION}
    header = target.read_text(encoding="utf-8").partition("---\n")[0]
    assert "Operator assertion (--flows-unfiltered), not evidence" in header
    # A filtered export, asserted unfiltered: the records still say otherwise, and the flag does not outvote them.
    target.unlink()
    by_pod = [x for x in WIDE_TRAFFIC if json.loads(x)["flow"]["source"].get("pod_name", "").startswith("web-")]
    rc, out, _ = run(tmp_path, docs, by_pod, "--write-policy", str(target))
    assert rc == 5 and not target.exists() and "every record from it has one source pod" in out
    assert "flow export asserted unfiltered by the operator" in out and "proposal: NetworkPolicy" not in out


def test_sarif_an_export_not_asserted_unfiltered_is_an_error(tmp_path: Path) -> None:
    rc, out, _ = run(tmp_path, cluster(WIDE, EXACT[1]), WIDE_TRAFFIC, "--format", "sarif", asserted=False)
    doc = json.loads(out)
    jsonschema.validate(doc, SARIF_SCHEMA)
    results = doc["runs"][0]["results"]
    assert rc == 5 and {r["ruleId"] for r in results} == {export.UNWITNESSED_RULE}
    assert all("flow export not asserted unfiltered" in r["message"]["text"] for r in results)
    assert doc["runs"][0]["invocations"][0]["properties"]["assertions"]["flowsUnfiltered"] is False
