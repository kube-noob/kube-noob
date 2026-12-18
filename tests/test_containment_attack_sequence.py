"""A proven, ordered attack sequence on a pod makes its workload not contained, exit 1 (G537).

Until G537 a sequence -- somebody inside the pod, then its token used from another address, then a cloud role taken
-- read *undetermined*, exit 5: the exit a missing log gives. An attack that was seen is a verdict reached, not
evidence missing. The rules this file holds:

- **Proven** is: two or more different kinds of step (`chains.STAGES`) joined to one pod by the chain reader's own
  identity rule, every step timed and in the order an intrusion takes them (`ordered`), and at least one step that
  is a direct observation of compromise of that pod -- an exec, attach or port-forward into it (through the API
  server or its kubelet), a Falco alert at Error or above naming it, or its token used from an address that is
  neither its own nor its node's. `chains.proof` decides it.
- A proven sequence holds RC-2 (`not-contained`, exit 1) **even when a source it came from is unproven**: an
  incomplete source may have MISSED events; it does not make the events it holds false. The objectives that source
  alone would have cleared stay undetermined, and the report still lists why.
- One step alone, a sequence with no direct observation, one out of order or with an untimed step, one on a pod no
  reviewed workload owns, and a step whose pod could be either of two all keep the verdict where it was.
- `--accept-unproven` is not needed for it and never makes it better.
- Every renderer shows the workload not contained with the sequence as the reason; `--verify-receipt` and `--since`
  read undetermined -> not-contained as worse.
"""

from __future__ import annotations

import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import assess, chains, html, profile, runtime, sensors
from kube_noob.containment.model import EXIT_CODES
from tests.test_containment_chains import (
    HOME,
    NS,
    UID,
    UID2,
    _at,
    _away,
    _bind,
    _exec,
    _lines,
    _review,
)
from tests.test_containment_sensors import _falco
from tests.test_containment_sideways import ALL
from tests.test_containment_token_away import POD_IP, T0, _docs, _use

Doc = dict[str, Any]
ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "tests" / "fixtures" / "containment" / "runtime"
CLUSTER = "oidc.eks.eu-west-1.amazonaws.com/id/0A1B2C3D4E5F60718293A4B5C6D7E8F9"
COLLECTED = "2026-12-08T10:00:00Z"
SEQUENCE = "running:attack sequence on pod web: entered -> token away -> cloud"
WEB = "Pod/shop/web"


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)


def _cli(*extra: str) -> tuple[int, str]:
    argv = [
        "posture",
        "contain",
        "-f",
        str(RUNTIME / "manifests.yaml"),
        "--profile",
        str(RUNTIME / "profile.yaml"),
        "--evidence",
        str(RUNTIME / "evidence"),
        "--cloud-cluster",
        CLUSTER,
        "--collected-at",
        COLLECTED,
        *extra,
    ]
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue()


def _real(events: list[Doc], *, alerts: list[Doc] | None = None, accept_unproven: bool = False) -> Doc:
    """The report as `posture contain` gives it: no test helper trusting the short log (cf. `as_read`)."""
    log = runtime.read(_lines(events), since=T0)
    sensed = sensors.read(json.dumps(a) for a in alerts) if alerts is not None else None
    return assess.assess_documents(
        copy.deepcopy(_docs()),
        profile.Profile(ALL),
        input_digest="d" * 64,
        log=log,
        sensors=sensed,
        accept_unproven=accept_unproven,
    )


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == WEB]
    return dict(found)


def _alert(priority: str, minute: int) -> Doc:
    return _falco(priority, pod="web") | {"time": f"{_at(minute)[:-1]}.000000000Z"}


# -- the fixture: the release video's runtime bundle ------------------------------------------------------------------


def test_the_runtime_bundle_is_not_contained_by_its_attack_sequence() -> None:
    """The owner's decision (2026-12-18): Critical Falco shell, jane's exec, the token used from 10.244.3.9 and an
    IRSA role, in order, on one pod, read undetermined, exit 5 -- the exit of a missing log. Now: not contained, 1."""
    code, out = _cli("--format", "json")
    report = json.loads(out)
    assert (code, report["verdict"], report["exitCode"]) == (1, "not-contained", 1)
    web = _web(report)
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-2"] == "not-contained"
    assert f"RC-2: path out: workload:{WEB} can {SEQUENCE}" in web["reasons"]
    (chain,) = report["runtime"]["chains"]
    assert chain["proven"] is True and chain["ordered"] is True
    assert chain["provenBy"] == [
        "jane ran a command in it",
        "falco rule 'Terminal shell in container' (Critical) fired in the pod",
        "its token was used from 10.244.3.9, which is neither the pod's address nor its node's",
    ]


def test_an_unproven_source_does_not_unsee_the_sequence_and_what_it_alone_cleared_stays_listed() -> None:
    """The audit log and Falco are unproven: events may be MISSING from them, which does not make the events they
    hold false. The sequence holds; RC-1 and RC-8 stay undetermined, and every reason the evidence is incomplete is
    still in the report."""
    _, out = _cli("--format", "json")
    report = json.loads(out)
    web = _web(report)
    assert web["objectives"]["RC-1"] == "undetermined" and web["objectives"]["RC-8"] == "undetermined"
    section = report["evidenceCompleteness"]
    assert {s["source"]: s["state"] for s in section["sources"]}["audit-log"] in {"unproven", "incomplete"}
    undetermined = " ".join(section["undetermined"])
    assert "audit-log is unproven" in undetermined and "falco is unproven" in undetermined


def test_accept_unproven_is_not_needed_and_never_makes_it_better() -> None:
    plain_code, plain = _cli("--format", "json")
    code, out = _cli("--accept-unproven", "--format", "json")
    report = json.loads(out)
    assert plain_code == code == 1 and json.loads(plain)["verdict"] == report["verdict"] == "not-contained"
    trusted = report["evidenceCompleteness"]["ifUnprovenTrusted"]
    assert trusted["wouldRead"] == "not-contained"
    assert trusted["note"].endswith("the verdict is not-contained and the assessment's exit code is 1")


# -- every renderer ---------------------------------------------------------------------------------------------------


def test_text_says_not_contained_with_the_sequence_as_the_reason() -> None:
    code, out = _cli()
    assert code == 1 and out.startswith("containment: not-contained (exit 1)")
    (head,) = [x for x in out.splitlines() if x.startswith(f"'{WEB}': ")]
    assert head.startswith(f"'{WEB}': not-contained (") and "RC-2 not-contained" in head
    assert any(x.startswith(f"  path out: {SEQUENCE}  [") for x in out.splitlines())
    (seq,) = [x for x in out.splitlines() if x.startswith("  sequence: ")]
    assert seq.endswith("in this order; PROVEN: seen in the pod, so its workload is not contained")


@pytest.mark.parametrize("form", ["json", "yaml"])
def test_json_and_yaml_say_not_contained_with_the_sequence_as_the_reason(form: str) -> None:
    code, out = _cli("--format", form)
    report = json.loads(out) if form == "json" else yaml.safe_load(out)
    assert code == 1 and (report["verdict"], report["exitCode"]) == ("not-contained", 1)
    assert f"RC-2: path out: workload:{WEB} can {SEQUENCE}" in _web(report)["reasons"]
    assert report["runtime"]["chains"][0]["proven"] is True


def test_sarif_fails_rc2_on_the_sequence() -> None:
    code, out = _cli("--format", "sarif")
    run = json.loads(out)["runs"][0]
    (result,) = [r for r in run["results"] if r["ruleId"] == "RC-2"]
    assert (result["kind"], result["level"], result["properties"]["state"]) == ("fail", "error", "not-contained")
    assert "attack sequence on pod web: entered -> token away -> cloud" in result["message"]["text"]
    invocation = run["invocations"][0]
    assert code == 1 and (invocation["exitCode"], invocation["properties"]["verdict"]) == (1, "not-contained")


def test_oscal_observes_rc2_not_contained_on_the_sequence() -> None:
    code, out = _cli("--oscal", "--format", "json")
    result = json.loads(out)["assessment-results"]["results"][0]
    (obs,) = [o for o in result["observations"] if o["title"].startswith("RC-2 ") and o["title"].endswith(WEB)]
    props = {p["name"]: p["value"] for p in obs["props"]}
    assert code == 1 and (props["state"], props["workload-verdict"]) == ("not-contained", "not-contained")
    assert f"path out: workload:{WEB} can {SEQUENCE}" in obs["description"]


def test_html_says_not_contained_with_the_sequence_as_the_reason() -> None:
    code, out = _cli("--format", "json")
    page = html.render_html(json.loads(out))
    assert code == 1 and "<h1>Not contained</h1>" in page and '<span class="verdict open">not contained</span>' in page
    assert "attack sequence on pod web: entered -&gt; token away -&gt; cloud" in page
    assert "proven: seen in the pod, so its workload is not contained" in page


def test_the_mcp_tool_says_not_contained_with_the_sequence_as_the_reason() -> None:
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    def read(name: str) -> str:
        return (RUNTIME / name).read_text(encoding="utf-8")

    out = Toolkit(Settings()).containment_assess(
        ContainmentIn(
            manifests=read("manifests.yaml"),
            profile=read("profile.yaml"),
            audit_log=read("evidence/audit.log"),
            audit_policy=read("evidence/audit-policy.yaml"),
            sensor_events=read("evidence/falco.json"),
            cloud_events=read("evidence/cloudtrail.json"),
            cloud_cluster=[CLUSTER],
            collected_at=COLLECTED,
        )
    )
    assert (out["verdict"], out["exitCode"]) == ("not-contained", 1)
    assert f"RC-2: path out: workload:{WEB} can {SEQUENCE}" in _web(out)["reasons"]


# -- the boundaries of "proven" ---------------------------------------------------------------------------------------


def test_an_entry_then_the_token_away_is_not_contained_on_a_log_too_short_to_prove() -> None:
    report = _real([HOME, _exec(10), _away(30)])
    assert (report["verdict"], report["exitCode"]) == ("not-contained", 1)
    assert _web(report)["objectives"]["RC-2"] == "not-contained"
    assert report["evidenceCompleteness"]["undetermined"]  # the short log is still named


@pytest.mark.parametrize("sub", ["exec", "attach", "portforward"])
def test_each_way_into_the_pod_is_a_direct_observation(sub: str) -> None:
    entry = _exec(10)
    entry["objectRef"]["subresource"] = sub
    report = _real([HOME, entry, _review(20)])
    assert report["exitCode"] == 1 and _web(report)["objectives"]["RC-2"] == "not-contained"


def test_an_exec_through_the_kubelet_is_a_direct_observation() -> None:
    entry = _exec(10)
    entry["objectRef"] = {"resource": "nodes", "subresource": "proxy", "name": "n1"}
    entry["requestURI"] = f"/api/v1/nodes/n1/proxy/exec/{NS}/web/app?command=sh"
    report = _real([HOME, entry, _review(20)])
    assert report["runtime"]["chains"][0]["proven"] is True and report["exitCode"] == 1


def test_a_request_proxied_to_its_ports_is_an_entry_but_not_an_observation_of_compromise() -> None:
    entry = _exec(10)
    entry["objectRef"]["subresource"] = "proxy"
    entry["verb"] = "get"
    entry["responseStatus"] = {"code": 200}
    report = _real([HOME, entry, _review(20)])
    (chain,) = report["runtime"]["chains"]
    assert chain["sequence"] == ["entered", "recon"] and chain["proven"] is False
    assert report["exitCode"] == 5 and _web(report)["objectives"]["RC-2"] == "undetermined"


@pytest.mark.parametrize(
    ("priority", "proven"),
    [("Emergency", True), ("Alert", True), ("Critical", True), ("Error", True), ("Warning", False), ("Notice", False)],
)
def test_a_falco_alert_is_an_observation_of_compromise_at_error_or_above(priority: str, proven: bool) -> None:
    report = _real([HOME, _review(20)], alerts=[_alert(priority, 5)])
    (chain,) = report["runtime"]["chains"]
    assert chain["sequence"] == ["entered", "recon"] and chain["proven"] is proven
    assert report["exitCode"] == (1 if proven else 5)
    assert _web(report)["objectives"]["RC-2"] == ("not-contained" if proven else "undetermined")


def test_the_negative_control_one_step_alone_still_only_takes_the_verdict_away() -> None:
    """A single exec, or a single Critical alert, is not a sequence: undetermined, exit 5, as before G537."""
    for report in (_real([HOME, _exec(10)]), _real([HOME], alerts=[_alert("Critical", 5)])):
        assert report["runtime"]["chains"] == []
        assert (report["verdict"], report["exitCode"]) == ("undetermined", 5)
        assert _web(report)["verdict"] == "undetermined" and _web(report)["objectives"]["RC-2"] == "contained"


def test_the_negative_control_a_sequence_with_no_direct_observation_is_undetermined() -> None:
    """Recon, then a RoleBinding written: two steps, in order, by one pod's token, and nothing seen inside it."""
    report = _real([HOME, _review(20), _bind(40)])
    (chain,) = report["runtime"]["chains"]
    assert chain["ordered"] is True and chain["proven"] is False and chain["provenBy"] == []
    assert report["exitCode"] == 5 and _web(report)["objectives"]["RC-2"] == "undetermined"


@pytest.mark.parametrize(
    "events",
    [
        pytest.param([HOME, _exec(None), _away(30)], id="an-untimed-step"),
        pytest.param([HOME, _bind(5), _exec(10), _away(30)], id="out-of-order"),
    ],
)
def test_the_negative_control_a_sequence_not_shown_in_order_is_undetermined(events: list[Doc]) -> None:
    report = _real(events)
    (chain,) = report["runtime"]["chains"]
    assert chain["ordered"] is False and chain["proven"] is False
    assert report["exitCode"] == 5 and _web(report)["objectives"]["RC-2"] == "undetermined"


def test_the_negative_control_a_sequence_on_a_pod_nobody_reviewed_changes_nothing_here() -> None:
    ghost = [_exec(10, pod="ghost"), _use([POD_IP], pod="ghost", uid="uid-ghost", at=_at(20), n=7)]
    ghost[1]["objectRef"] = {"apiGroup": "authorization.k8s.io", "resource": "selfsubjectrulesreviews"}
    ghost[1]["verb"], ghost[1]["responseStatus"] = "create", {"code": 201}
    report = _real([HOME, *ghost])
    baseline = _real([HOME, _exec(10, pod="ghost")])
    (chain,) = report["runtime"]["chains"]
    assert chain["pod"] == f"{NS}/ghost" and chain["workloads"] == []
    assert report["exitCode"] == 5 and _web(report)["objectives"] == _web(baseline)["objectives"]
    assert _web(report)["verdict"] != "not-contained"


def test_the_negative_control_a_step_whose_pod_is_not_linked_proves_nothing() -> None:
    """One pod name, two UIDs: the exec could be into either, so it is unlinked and no sequence holds it."""
    report = _real([HOME, _exec(10), _review(20, uid=UID), _bind(40, uid=UID2)])
    assert [u["step"] for u in report["runtime"]["unlinked"]] == ["entered"]
    assert report["runtime"]["chains"] == []
    assert all(w["verdict"] != "not-contained" for w in report["workloads"]) and report["exitCode"] == 5


def test_proof_is_one_predicate_and_the_edge_holds_only_where_it_says_so() -> None:
    """`chains.proof` is what decides; the edge's state is its answer, never a second rule."""
    report = _real([HOME, _exec(10), _away(30)])
    assert report["exitCode"] == EXIT_CODES["not-contained"]
    assert (
        f"RC-2: path out: workload:{WEB} can running:attack sequence on pod web: entered -> token away"
        in (_web(report)["reasons"])
    )
    assert frozenset({"emergency", "alert", "critical", "error"}) == chains.SEEN_FALCO
    assert frozenset({"exec", "attach", "portforward"}) == chains.SEEN_INSIDE


# -- a receipt and --since read the change as worse -------------------------------------------------------------------


def _unproven(monkeypatch: pytest.MonkeyPatch) -> None:
    """The reading before G537: no sequence was ever proven."""
    monkeypatch.setattr(chains, "proof", lambda steps: [])


def test_a_receipt_from_before_reads_the_change_as_verdict_worse(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    receipt = tmp_path / "receipt.json"
    with monkeypatch.context() as m:
        _unproven(m)
        code, _ = _cli("--receipt", str(receipt))
        assert code == 5
    code, out = _cli("--verify-receipt", str(receipt), "--format", "json")
    report = json.loads(out)
    check = report["receiptCheck"]
    assert code == 1 and report["assessmentExitCode"] == 1
    verdicts = check["verdicts"]
    assert verdicts["worse"] == [{"workload": WEB, "was": "undetermined", "now": "not-contained"}]
    assert (verdicts["bundleWas"], verdicts["bundleNow"], verdicts["bundleWorse"]) == (
        "undetermined",
        "not-contained",
        True,
    )
    assert "verdict-worse" in check["failures"]


def test_since_a_report_from_before_reads_the_change_as_worse(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    previous = tmp_path / "previous.json"
    with monkeypatch.context() as m:
        _unproven(m)
        code, out = _cli("--format", "json")
        assert code == 5
        previous.write_text(out, encoding="utf-8")
    code, out = _cli("--since", str(previous), "--format", "json")
    since = json.loads(out)["since"]
    assert code == 1
    (w,) = since["workloads"]
    assert (w["was"], w["now"], w["change"]) == ("undetermined", "not-contained", "worse")
    assert since["summary"]["regressed"] is True and since["summary"]["bundleWorse"] is True
