"""An unknown value is never a pass: every value a containment reader keys on has a decision (G536).

On v0.14.0 three readers tested a field for the one value they acted on and read every other value as harmless:

- Hubble: only `FORWARDED` was a connection that went through, so a flow Cilium let through in policy-audit mode
  (`AUDIT`) or sent to its proxy (`REDIRECTED`) to the metadata endpoint read `contained`, exit 0; and a flow to
  the API server, or to another namespace's pod that the pod's NetworkPolicy denies, was "traffic between pods".
- The audit log: `pods/portforward` into the reviewed pod (`get` over a WebSocket, `create` over SPDY) read
  `contained`, exit 0, where `pods/exec` read undetermined.
- A forwarded flow the workload's own NetworkPolicies do not allow is the CNI not enforcing them, and every path the
  verdict closed on `cni-enforces-networkpolicy` is open.

Each table in `kube_noob.containment.enums` names every value upstream documents for one field and decides it; a value
no table knows is content the reader could not judge, and the report says so and is undetermined.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import auditpolicy, enums, observed, profile, runtime, sensors
from tests.containment_as_read import as_read
from tests.test_containment_sideways import ALL, BASE, NS, _dep, _np

Doc = dict[str, Any]
POD = "web-5d8f-x7k2q"
WEB = "Deployment/shop/web"
FIXTURES = Path(__file__).parent / "fixtures" / "containment"
NAMESPACES = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (NS, "payments")]
#: The peer's own namespace denies its egress too, so the peer is contained and only the flow can change web's verdict.
DENY_PAYMENTS = _np(ns="payments")


def _db(ns: str = "payments") -> Doc:
    d = _dep("db")
    d["metadata"]["namespace"] = ns
    return d


def _flow(
    dst_ip: str = "169.254.169.254",
    labels: list[str] | None = None,
    verdict: str = "FORWARDED",
    port: int = 80,
    pod: str = POD,
    ns: str = NS,
    dst: Doc | None = None,
    **extra: Any,
) -> Doc:
    flow: Doc = {
        "time": "2026-12-08T11:00:00Z",
        "verdict": verdict,
        "IP": {"source": "10.244.1.7", "destination": dst_ip},
        "l4": {"TCP": {"source_port": 40000, "destination_port": port}},
        "source": {"namespace": ns, "pod_name": pod, "labels": ["k8s:app=web"]},
        "destination": dst if dst is not None else {"labels": labels or ["reserved:world"]},
        "is_reply": False,
        "node_name": "n1",
        **extra,
    }
    return {"flow": flow, "node_name": "n1", "time": "2026-12-08T11:00:00Z"}


TO_DB = _flow("10.244.2.9", port=5432, dst={"namespace": "payments", "pod_name": "db-5d8f-a1b2c", "labels": []})
TO_API = _flow("10.0.0.1", port=6443, labels=["reserved:kube-apiserver"])


def _hubble(flows: list[Doc], docs: list[Doc] | None = None) -> Doc:
    read = sensors.read(json.dumps(f) for f in flows)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == WEB]
    return dict(found)


# -- the tables ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("table", enums.TABLES, ids=lambda t: f"{t.source}:{t.field}")
def test_every_table_decides_every_value_its_upstream_documents(table: enums.Table) -> None:
    missing = [v for v in table.upstream if v not in table.decisions]
    assert not missing, f"{table.source} {table.field}: no decision for {missing} ({table.cited})"
    assert len(set(table.upstream)) == len(table.upstream)
    for value, (decision, why) in table.decisions.items():
        assert decision and why.strip(), f"{table.field}={value} has a decision with no reason"


def test_the_readers_own_constants_are_their_tables() -> None:
    """One source of truth (class 9): the constants the readers branch on agree with the tables."""
    falco = {k.lower(): d for k, (d, _) in enums.FALCO_PRIORITY.decisions.items()}
    assert {k for k, d in falco.items() if d == enums.ALERT} == set(sensors.FALCO_ALERTS)
    assert {k for k, d in falco.items() if d == enums.QUIET} == set(sensors.FALCO_QUIET)
    kinds = enums.TETRAGON_EVENT.decisions
    assert {k for k, (d, _) in kinds.items() if d == enums.ALERT} == set(sensors.TETRAGON_DETECTIONS)
    assert {k for k, (d, _) in kinds.items() if d == enums.QUIET} == set(sensors.TETRAGON_QUIET)
    assert {k for k, (d, _) in kinds.items() if d == enums.LOSS} == set(sensors.TETRAGON_LOSS)
    verdicts = enums.HUBBLE_VERDICT.decisions
    assert {k for k, (d, _) in verdicts.items() if d == enums.NOT_A_VERDICT} == set(observed._NOT_A_VERDICT)
    writes = {k for k, (d, _) in enums.AUDIT_VERB.decisions.items() if d == enums.WRITE}
    assert writes == set(runtime._WRITES)


def test_the_audit_policy_is_asked_about_every_way_into_a_pod() -> None:
    """A policy that mutes pods/portforward writes the same quiet log as a cluster where nobody forwarded a port."""
    asked = {p.resource for p in auditpolicy.probes()}
    for sub in enums.ENTERING:
        assert f"pods/{sub}" in asked, sub


def test_a_value_no_table_knows_is_reported_and_never_decided() -> None:
    assert enums.HUBBLE_VERDICT.decide("FORWARDED_LATER") is None
    assert enums.POD_SUBRESOURCE.decide("teleport") is None


# -- Hubble -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["FORWARDED", "AUDIT", "REDIRECTED"])
def test_a_flow_that_went_through_to_the_metadata_endpoint_is_a_path_out_whatever_word_says_so(verdict: str) -> None:
    web = _web(_hubble([_flow(verdict=verdict)]))
    assert web["verdict"] == "not-contained", web["reasons"]
    assert web["objectives"]["RC-4"] == "not-contained"


@pytest.mark.parametrize("verdict", ["ERROR", "VERDICT_UNKNOWN"])
def test_a_flow_whose_record_cannot_say_it_went_through_leaves_the_path_open(verdict: str) -> None:
    web = _web(_hubble([_flow(verdict=verdict)]))
    assert web["objectives"]["RC-4"] == "undetermined", web["reasons"]


@pytest.mark.parametrize("verdict", ["DROPPED", "TRACED", "TRANSLATED"])
def test_the_negative_control_a_drop_and_a_record_that_is_no_verdict_change_nothing(verdict: str) -> None:
    report = _hubble([_flow(verdict=verdict)])
    assert report["verdict"] == "contained", _web(report)["reasons"]


@pytest.mark.parametrize(
    "flow",
    [
        _flow(verdict="FORWARDED_LATER"),
        _flow(verdict="forwarded-later"),
        _flow(traffic_direction="SIDEWAYS"),
        _flow(Type="QUANTUM"),
        _flow(traffic_direction=7),
    ],
)
def test_a_value_hubble_does_not_document_leaves_the_report_undetermined_and_is_named(flow: Doc) -> None:
    report = _hubble([flow])
    assert report["verdict"] == "undetermined"
    assert report["exitCode"] == 5
    assert any("no decision for" in r for r in report["sensors"]["reasons"]), report["sensors"]["reasons"]
    (hubble,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == "hubble"]
    assert hubble["enumDecisions"]["unjudgedRecords"] == 1


@pytest.mark.parametrize("verdict", ["FORWARDED", "AUDIT", "REDIRECTED"])
def test_a_flow_to_the_api_server_is_a_path_out_that_was_used(verdict: str) -> None:
    web = _web(_hubble([_flow("10.0.0.1", port=6443, labels=["reserved:kube-apiserver"], verdict=verdict)]))
    assert web["objectives"]["RC-4"] == "not-contained", web["reasons"]
    assert any("API server" in r for r in web["reasons"]), web["reasons"]


def test_a_flow_its_egress_policy_denies_refutes_that_the_cni_enforces_it() -> None:
    """Egress is denied to everything, and the dataplane forwarded a connection to another namespace's pod."""
    report = _hubble([TO_DB], [_dep(), _db(), DENY_PAYMENTS, *BASE, *NAMESPACES])
    web = _web(report)
    assert web["objectives"]["RC-4"] == "undetermined", web["reasons"]
    assert any("cni-enforces-networkpolicy" in r and "payments/db-5d8f-a1b2c" in r for r in web["reasons"])
    (row,) = report["sensors"]["refutedByFlows"]
    assert row["assumption"] == "cni-enforces-networkpolicy"
    assert row["workload"] == WEB
    assert report["exitCode"] == 5


def test_an_audit_mode_flow_refutes_enforcement_even_where_the_policy_allows_it() -> None:
    allow = _np([{"to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "db"}}}]}], "to-db")
    docs = [_dep(), _db(), DENY_PAYMENTS, *BASE, allow, *NAMESPACES]
    assert _hubble([TO_DB], docs)["verdict"] == "contained"
    audit = _flow("10.244.2.9", port=5432, verdict="AUDIT", dst=TO_DB["flow"]["destination"])
    assert _web(_hubble([audit], docs))["objectives"]["RC-4"] == "undetermined"


def test_the_negative_control_a_flow_the_policies_allow_changes_nothing() -> None:
    allow = _np([{"to": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "db"}}}]}], "to-db")
    report = _hubble([TO_DB], [_dep(), _db(), DENY_PAYMENTS, *BASE, allow, *NAMESPACES])
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["sensors"]["refutedByFlows"] == []


def test_a_flow_whose_policy_cannot_be_evaluated_does_not_pass_on_enforcement() -> None:
    """The Namespace is not in the input, so posture netpol could not say what the policy allows either."""
    web = _web(_hubble([TO_DB], [_dep(), _db(), DENY_PAYMENTS, *BASE]))
    assert web["objectives"]["RC-4"] == "undetermined"
    assert any("Namespace shop is not in the input" in r for r in web["reasons"]), web["reasons"]


def test_the_negative_control_a_flow_of_a_pod_this_review_does_not_read_changes_nothing() -> None:
    other = _flow("142.250.184.238", port=443, ns="payments", pod="db-5d8f-a1b2c")
    report = _hubble([other])
    assert report["verdict"] == "contained", _web(report)["reasons"]


@pytest.mark.parametrize(("verdict", "direction"), [("pass", "from-lport"), ("allow", "sideways")])
def test_an_ovn_verdict_or_direction_ovn_does_not_write_is_not_a_drop(verdict: str, direction: str) -> None:
    from tests.test_containment_sensors import _acl, _pod_report

    report = _pod_report([_acl("169.254.169.254", 80, verdict=verdict, direction=direction)])
    assert report["verdict"] == "undetermined"
    assert report["sensors"]["unjudged"][0]["source"] == "ovn"


def test_the_negative_control_an_ovn_drop_changes_nothing() -> None:
    from tests.test_containment_sensors import _acl, _pod_report

    assert _pod_report([_acl("169.254.169.254", 80, verdict="drop")])["verdict"] == "contained"


# -- the audit log --------------------------------------------------------------------------------------------------

T0, T1 = "2026-12-08T10:00:00Z", "2026-12-08T11:00:00.000000Z"


def _event(verb: str, sub: str = "", resource: str = "pods", name: str = POD, code: int = 101) -> Doc:
    ref = {"resource": resource, "namespace": NS, "name": name, **({"subresource": sub} if sub else {})}
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"{verb}-{sub}-{name}",
        "stage": "ResponseComplete",
        "verb": verb,
        "user": {"username": "jane"},
        "objectRef": ref,
        "responseStatus": {"code": code},
        "stageTimestamp": T1,
    }


OPENING = _event("get", resource="configmaps", name="x", code=200) | {
    "auditID": "opening",
    "stageTimestamp": "2026-12-08T09:59:00Z",
}


def _audit(events: list[Doc]) -> Doc:
    log = runtime.read([json.dumps(e) for e in [OPENING, *events]], since=T0)
    return as_read([_dep(), *BASE], profile.Profile(ALL), input_digest="d" * 64, log=log)


@pytest.mark.parametrize(
    ("sub", "verb"),
    [("portforward", "get"), ("portforward", "create"), ("proxy", "get"), ("proxy", "create"), ("attach", "get")],
)
def test_a_port_forward_or_a_proxy_into_the_pod_is_somebody_inside_it(sub: str, verb: str) -> None:
    report = _audit([_event(verb, sub)])
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    (entered,) = report["runtime"]["entered"]
    assert entered["pod"] == f"{NS}/{POD}"


@pytest.mark.parametrize(("sub", "verb"), [("log", "get"), ("status", "patch"), ("eviction", "create")])
def test_the_negative_control_a_subresource_that_puts_nobody_inside_changes_nothing(sub: str, verb: str) -> None:
    report = _audit([_event(verb, sub, code=200)])
    assert report["verdict"] == "contained", _web(report)["reasons"]


@pytest.mark.parametrize(
    "event", [_event("create", "teleport"), _event("frobnicate", resource="configmaps", name="x")], ids=["sub", "verb"]
)
def test_an_audit_value_kubernetes_does_not_document_leaves_the_report_undetermined(event: Doc) -> None:
    report = _audit([event])
    assert report["verdict"] == "undetermined"
    assert any("no decision for" in r for r in report["runtime"]["reasons"]), report["runtime"]["reasons"]
    (audit,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == "audit-log"]
    assert audit["enumDecisions"]["unjudgedRecords"] == 1


def test_the_completeness_report_says_how_many_upstream_values_each_source_decides() -> None:
    report = _hubble([_flow(verdict="DROPPED")])
    (hubble,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == "hubble"]
    cover = hubble["enumDecisions"]
    assert cover["decided"] == cover["of"] == 15
    assert cover["unjudged"] == []


# -- the command, on the runtime bundle -----------------------------------------------------------------------------


def _bundle(tmp_path: Path, extra: list[Doc]) -> Path:
    """The G511 bundle's audit log, as the review that found this wrote it: a lease renewed every 10 s around the
    collection time, so the log is proven, plus the events given."""
    start = datetime(2026, 12, 8, 9, 50, tzinfo=UTC)
    lines = []
    for i in range(360):
        at = (start + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        lines.append(
            {
                "kind": "Event",
                "apiVersion": "audit.k8s.io/v1",
                "level": "Metadata",
                "auditID": f"lease-{i}",
                "stage": "ResponseComplete",
                "verb": "update",
                "user": {"username": "system:node:n1", "groups": ["system:nodes"]},
                "sourceIPs": ["192.168.0.11"],
                "objectRef": {"resource": "leases", "namespace": "kube-node-lease", "name": "n1"},
                "responseStatus": {"code": 200},
                "requestReceivedTimestamp": at,
                "stageTimestamp": at,
            }
        )
    lines = sorted([*lines, *extra], key=lambda e: e["stageTimestamp"])
    path = tmp_path / "audit.log"
    path.write_text("".join(json.dumps(e) + "\n" for e in lines))
    return path


def _portforward(verb: str) -> Doc:
    at = "2026-12-08T10:20:00.500000Z"
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"pf-{verb}",
        "stage": "ResponseComplete",
        "verb": verb,
        "user": {"username": "jane", "groups": ["system:authenticated"]},
        "sourceIPs": ["203.0.113.9"],
        "objectRef": {"resource": "pods", "namespace": "shop", "name": "web", "subresource": "portforward"},
        "requestURI": "/api/v1/namespaces/shop/pods/web/portforward",
        "responseStatus": {"code": 101},
        "requestReceivedTimestamp": at,
        "stageTimestamp": at,
    }


def _contain(tmp_path: Path, *extra: str) -> int:
    from kube_noob.cli import main

    where = FIXTURES / "runtime"
    accepted = yaml.safe_load((where / "profile.yaml").read_text())
    accepted["spec"]["acceptedAssumptions"] = sorted(profile.KNOWN_ASSUMPTIONS)
    prof = tmp_path / "profile.yaml"
    prof.write_text(yaml.safe_dump(accepted))
    return main(["posture", "contain", "-f", str(where / "manifests.yaml"), "--profile", str(prof), *extra])


def _audited(tmp_path: Path, extra: list[Doc]) -> list[str]:
    policy = FIXTURES / "runtime" / "evidence" / "audit-policy.yaml"
    log = _bundle(tmp_path, extra)
    return ["--audit-log", str(log), "--audit-policy", str(policy), "--collected-at", "2026-12-08T10:00:00Z"]


def test_the_clean_bundle_with_a_proven_log_still_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _contain(tmp_path, *_audited(tmp_path, [])) == 0, capsys.readouterr().out


@pytest.mark.parametrize("verb", ["get", "create"])
def test_a_port_forward_into_the_bundles_pod_is_not_contained_any_more(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: str
) -> None:
    assert _contain(tmp_path, *_audited(tmp_path, [_portforward(verb)])) == 5, capsys.readouterr().out


@pytest.mark.parametrize(
    ("verdict", "code"), [("FORWARDED", 1), ("AUDIT", 1), ("REDIRECTED", 1), ("DROPPED", 0), ("ERROR", 5)]
)
def test_the_bundles_pod_reaching_the_metadata_endpoint_by_each_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verdict: str, code: int
) -> None:
    flow = _flow(verdict=verdict, pod="web")
    events = tmp_path / "hubble.json"
    events.write_text(json.dumps(flow) + "\n")
    assert _contain(tmp_path, "--sensor-events", str(events)) == code, capsys.readouterr().out


def test_the_bundles_pod_reaching_the_api_server_and_another_namespace_is_not_contained(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    to_db = copy.deepcopy(TO_DB)
    to_db["flow"]["source"]["pod_name"] = "web"
    flows = [_flow("10.0.0.1", port=6443, labels=["reserved:kube-apiserver"], pod="web"), to_db]
    events = tmp_path / "hubble.json"
    events.write_text("".join(json.dumps(f) + "\n" for f in flows))
    assert _contain(tmp_path, "--sensor-events", str(events)) == 1, capsys.readouterr().out
