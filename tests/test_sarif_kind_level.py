"""Every SARIF document kube-noob writes pairs `kind` with `level` as SARIF 2.1.0 and its exit code say (G520).

SARIF 2.1.0 §3.27.9 and §3.27.10: when a result's `kind` is present with a value other than `fail`, its `level`
shall be `none` if present. The audit's and the gate's coverage results -- an object not audited, a rule not
evaluated, a file not read -- were `kind: "review"` with `level: "note"` or `"warning"`, which a strict validator
rejects. The deeper half is what a consumer does with them: GitHub code scanning reads `level`, so a gate that exited
5 because a file could not be read uploaded a `warning` and a `note`, and the check that decides a pull request
stayed green on a run the command itself refused to call a pass. The containment export (G518) already wrote every
result as `kind: fail` with `properties.classification`; these tests hold every producer to that one rule:

- `kind` is absent or `fail`, or `level` is `none`;
- a result that says part of the input reached no verdict (`properties.classification: evidence-gap`) is `error`
  exactly when the exit code is non-zero because of it, and never `error` on a run that exited 0, so the check a
  consumer derives from the file agrees with the process. `--fail-on never` everywhere, so no finding moves the code;
- the document validates against the vendored OASIS schema.

The producers are counted, not remembered (review class 21): `test_every_sarif_producer_is_one_these_tests_run`
fails when a module that writes a SARIF log is not one of them.
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from kube_noob import cli
from kube_noob.audit.controls import NO_REASON_RECORDED
from kube_noob.code import sarif as sarif_reader
from kube_noob.containment import export, profile
from kube_noob.gate import (
    EVIDENCE_GAP,
    EXCEPTION_INVALID_RULE,
    FINDINGS_WITHHELD_RULE,
    NOT_AUDITED_RULE,
    NOT_DECIDED_RULE,
    NOT_EVALUATED_RULE,
    NOT_READ_RULE,
    UNDETERMINED_RULE,
    WAIVER_INVALID,
    WITHHELD_BY_FILTER,
)
from tests.test_a_file_nobody_read_is_not_a_pass import DNS_POLICY, HARDENED_POD, REFUSED, UNPARSEABLE
from tests.test_absent_kinds import DEPLOYMENT, EXC_NOT_AUDITED
from tests.test_containment_sideways import ALL, BASE, RESTRICTED, _dep

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "tests" / "fixtures" / "sarif" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
DECLINED = ROOT / "tests" / "fixtures" / "control-plane" / "review6" / "q2-declined.yaml"
KNATIVE = (
    "apiVersion: serving.knative.dev/v1\nkind: Service\nmetadata: {name: hello, namespace: prod}\n"
    "spec:\n  template:\n    spec:\n      containers:\n        - image: hello:latest\n"
)
PRIVILEGED = {"securityContext": {**RESTRICTED, "privileged": True}}
CONFIGMAP = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm, namespace: default}\ndata: {a: b}\n"
#: The rules whose results say "this part reached no verdict" rather than "this is wrong".
GAP_RULES = frozenset({NOT_AUDITED_RULE, NOT_EVALUATED_RULE, NOT_DECIDED_RULE, NOT_READ_RULE, UNDETERMINED_RULE})
#: The gap rules whose level is below `error` whatever the exit code, because the exit code does not count them.
NEVER_ERROR = frozenset({NOT_EVALUATED_RULE, NOT_DECIDED_RULE})
#: A Pod with two medium findings and a low one, and nothing high: the threshold decides whether it fails.
MEDIUM_POD = HARDENED_POD.replace(
    "resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {memory: 32Mi, cpu: 100m}}", "resources: {}"
).replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false")
#: An AdminNetworkPolicy, which KN-N014 cannot judge without --cni: an unknown about an object in the input.
ANP = (
    "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\nmetadata: {name: deny-all}\n"
    "spec:\n  priority: 10\n  subject: {namespaces: {}}\n  ingress:\n  - name: deny\n    action: Deny\n"
    "    from: [{namespaces: {}}]\n"
)
#: An ExceptionList whose one entry expired: `audit` and `gate` exit 1 for it, with nothing else wrong.
EXPIRED = """apiVersion: kube-noob.io/v1
kind: ExceptionList
exceptions:
  - id: EXC-OLD
    rule: KN-S009
    scope: {namespace: nowhere, kind: DaemonSet, name: none}
    owner: team-web
    reason: accepted while the DaemonSet is retired
    expires: 2020-01-01
"""
#: An ExceptionList that accepts the medium Pod's KN-C004 finding, expiring inside the 400 days an entry may run.
ACCEPTS_C004 = f"""apiVersion: kube-noob.io/v1
kind: ExceptionList
exceptions:
  - id: EXC-C004
    rule: KN-C004
    scope: {{namespace: prod, kind: Pod, name: ok}}
    owner: team
    reason: reviewed by the security team
    expires: {(date.today() + timedelta(days=180)).isoformat()}
"""
EXAMPLE = ROOT / "examples" / "insecure-deployment.yaml"
Doc = dict[str, Any]


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


def _main(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue()


def _write(root: Path, **files: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name.replace("_yaml", ".yaml")).write_text(text, encoding="utf-8")
    return root


def _audit(tmp_path: Path, target: Path | str, *more: str, fail_on: str = "never") -> tuple[int, Doc]:
    rc, out = _main(["audit", "-f", str(target), "--fail-on", fail_on, "--format", "sarif", *more])
    return rc, json.loads(out)


def _gate(tmp_path: Path, target: Path | str, *more: str, fail_on: str = "never") -> tuple[int, Doc]:
    sarif = tmp_path / "gate.sarif"
    rc, _ = _main(["gate", "-f", str(target), "--fail-on", fail_on, "--sarif", str(sarif), "--quiet", *more])
    assert sarif.is_file(), f"the gate exited {rc} and wrote no SARIF"
    return rc, json.loads(sarif.read_text(encoding="utf-8"))


def _contain(tmp_path: Path, docs: list[Doc], accepted: frozenset[str]) -> tuple[int, Doc]:
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
    p = tmp_path / "profile.yaml"
    body = {
        "apiVersion": profile.API_VERSION,
        "kind": "ContainmentProfile",
        "spec": {"acceptedAssumptions": sorted(accepted)},
    }
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    rc, out = _main(["posture", "contain", "-f", str(m), "--profile", str(p), "--format", "sarif"])
    return rc, json.loads(out)


def _netpol(tmp_path: Path, lines: list[str], *, window: bool = True, asserted: bool = True) -> tuple[int, Doc]:
    """`posture netpol --format sarif` (G529), on the observed-traffic fixture: a wide policy and the flows that
    witness its window."""
    from tests import test_containment_observed_netpol as fx

    m, flows = tmp_path / "m.yaml", tmp_path / "flows.json"
    m.write_text(yaml.safe_dump_all(fx.cluster(fx.WIDE, fx.EXACT[1])), encoding="utf-8")
    flows.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    argv = ["posture", "netpol", "-f", str(m), "--flows", str(flows), "-n", "shop", "--format", "sarif"]
    if asserted:
        argv.append("--flows-unfiltered")
    if window:
        argv += ["--window-start", fx.START, "--window-end", fx.END]
    rc, out = _main(argv)
    return rc, json.loads(out)


def _flows(*more: str) -> list[str]:
    from tests import test_containment_observed_netpol as fx

    return [*fx.WIDE_TRAFFIC, *more]


def _stray() -> str:
    from tests import test_containment_observed_netpol as fx

    return fx.flow(fx.WEB, fx.API, 7000, "egress")


def _unread(tmp_path: Path) -> Path:
    return _write(tmp_path / "unread", pod_yaml=HARDENED_POD, broken_yaml=UNPARSEABLE)


def _refused(tmp_path: Path) -> Path:
    return _write(tmp_path / "refused", pod_yaml=HARDENED_POD, web_yaml=REFUSED)


def _knative(tmp_path: Path) -> list[str]:
    """A Knative Service no rule reads, beside an ExceptionList `notAudited:` entry that accepts it (G281)."""
    d = _write(tmp_path / "knative", v_yaml=KNATIVE + "---" + DEPLOYMENT, exc_yaml=EXC_NOT_AUDITED)
    return [str(d / "v.yaml"), "--exceptions", str(d / "exc.yaml")]


def _linked_out(tmp_path: Path) -> Path:
    """A link out of the directory: the walk declines to read it as a manifest, which forbids a verdict (G325)."""
    root = _write(tmp_path / "k8s", good_yaml=CONFIGMAP)
    _write(tmp_path / "outside", bad_yaml=REFUSED)
    os.symlink("../outside", root / "sub")
    return root


def _expired(tmp_path: Path) -> list[str]:
    d = _write(tmp_path / "expired", pod_yaml=HARDENED_POD, exc_yaml=EXPIRED)
    return [str(d / "pod.yaml"), "--exceptions", str(d / "exc.yaml")]


def _medium(tmp_path: Path) -> Path:
    return _write(tmp_path / "medium", pod_yaml=MEDIUM_POD, netpol_yaml=DNS_POLICY)


def _accepted_finding(tmp_path: Path) -> list[str]:
    d = _write(tmp_path / "accepted", m_yaml=MEDIUM_POD + "---\n" + DNS_POLICY, exc_yaml=ACCEPTS_C004)
    return [str(d / "m.yaml"), "--exceptions", str(d / "exc.yaml")]


def _anp(tmp_path: Path) -> Path:
    return _write(tmp_path / "anp", pod_yaml=HARDENED_POD, anp_yaml=ANP)


def _declined(tmp_path: Path) -> Path:
    return _write(tmp_path / "declined", declined_yaml=DECLINED.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class Case:
    name: str
    run: Callable[[Path], tuple[int, Doc]]
    #: The exit code this input has always had: the documents follow it, the test does not choose it.
    exit_code: int
    #: Whether the input holds something that reached no verdict, so the document must carry a gap result.
    gap: bool


CASES = [
    # The negative controls first: a run that read everything exits 0 and must raise no error-level gap.
    Case("audit/clean", lambda t: _audit(t, _write(t / "c", pod_yaml=HARDENED_POD)), 0, gap=True),
    Case("audit/an object no rule read", lambda t: _audit(t, _refused(t)), 1, gap=True),
    Case("audit/an object an exception accepted", lambda t: _audit(t, *_knative(t)), 0, gap=True),
    Case("audit/a file not read, waived", lambda t: _audit(t, _unread(t), "--skip-unreadable"), 0, gap=True),
    Case("audit/a rule that declined", lambda t: _audit(t, _declined(t), "--platform", "kubernetes"), 1, gap=True),
    Case("gate/clean", lambda t: _gate(t, _write(t / "c", pod_yaml=HARDENED_POD)), 0, gap=True),
    Case("gate/a file not read", lambda t: _gate(t, _unread(t)), 5, gap=True),
    Case("gate/a file not read, waived", lambda t: _gate(t, _unread(t), "--skip-unreadable"), 0, gap=True),
    Case("gate/an object no rule read", lambda t: _gate(t, _refused(t)), 1, gap=True),
    Case("gate/an object an exception accepted", lambda t: _gate(t, *_knative(t)), 0, gap=True),
    Case("gate/a link out of the directory", lambda t: _gate(t, _linked_out(t)), 5, gap=True),
    Case("gate/a rule that declined", lambda t: _gate(t, _declined(t), "--platform", "kubernetes"), 1, gap=True),
    # Exits that `--fail-on never` cannot show (rt26): a waiver that lapsed, and the threshold itself.
    Case("audit/an expired exception", lambda t: _audit(t, *_expired(t), fail_on="high"), 1, gap=True),
    Case("gate/an expired exception", lambda t: _gate(t, *_expired(t), fail_on="high"), 1, gap=True),
    Case("audit/medium findings at --fail-on medium", lambda t: _audit(t, _medium(t), fail_on="medium"), 1, True),
    Case("gate/medium findings at --fail-on medium", lambda t: _gate(t, _medium(t), fail_on="medium"), 1, True),
    Case("audit/high findings at --fail-on critical", lambda t: _audit(t, EXAMPLE, fail_on="critical"), 0, True),
    Case("gate/high findings at --fail-on critical", lambda t: _gate(t, EXAMPLE, fail_on="critical"), 0, True),
    Case("audit/a finding an exception accepted", lambda t: _audit(t, *_accepted_finding(t), fail_on="low"), 1, True),
    Case("gate/a finding an exception accepted", lambda t: _gate(t, *_accepted_finding(t), fail_on="low"), 1, True),
    Case(
        "audit/high findings withheld by --min-severity critical",
        lambda t: _audit(t, EXAMPLE, "--min-severity", "critical", fail_on="high"),
        1,
        gap=True,
    ),
    Case("audit/no CNI for an AdminNetworkPolicy", lambda t: _audit(t, _anp(t)), 0, gap=True),
    Case("gate/no CNI for an AdminNetworkPolicy", lambda t: _gate(t, _anp(t)), 0, gap=True),
    Case("contain/contained", lambda t: _contain(t, [_dep(), *BASE], ALL), 0, gap=False),
    Case("contain/undetermined", lambda t: _contain(t, [_dep(), *BASE], frozenset()), 5, gap=True),
    Case(
        "contain/a path out", lambda t: _contain(t, [_dep(), _dep("bad", container=PRIVILEGED), *BASE], ALL), 1, False
    ),
    # `posture netpol` (G529): a path allowed and never seen is a note on a run that exits 0, never a gap.
    Case("netpol/allowed and never seen", lambda t: _netpol(t, _flows()), 0, gap=False),
    Case("netpol/a window nobody witnessed", lambda t: _netpol(t, _flows(), window=False), 5, gap=True),
    Case("netpol/an export nobody asserted unfiltered", lambda t: _netpol(t, _flows(), asserted=False), 5, gap=True),
    Case("netpol/a connection nothing explains", lambda t: _netpol(t, _flows(_stray())), 5, gap=True),
]


def _is_gap(result: Doc) -> bool:
    props = result.get("properties") or {}
    return result.get("ruleId") in GAP_RULES or props.get("classification") == export.EVIDENCE_GAP


def _results(doc: Doc) -> list[Doc]:
    return [r for run in doc["runs"] for r in run.get("results") or []]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_kind_and_level_are_a_pair_sarif_allows(case: Case, tmp_path: Path) -> None:
    """§3.27.9/§3.27.10: a `kind` other than `fail` goes with `level: none`, stated, never left to a default."""
    rc, doc = case.run(tmp_path)
    assert rc == case.exit_code, f"{case.name}: the fixture no longer exits {case.exit_code}"
    for r in _results(doc):
        kind = r.get("kind", "fail")
        assert kind == "fail" or r.get("level") == "none", (case.name, r.get("ruleId"), kind, r.get("level"))
    for run in doc["runs"]:
        for rule in run["tool"]["driver"].get("rules") or []:
            # GitHub code scanning accepts note, warning and error as a rule's default and nothing else.
            level = (rule.get("defaultConfiguration") or {}).get("level")
            assert level in {None, "note", "warning", "error"}, (case.name, rule["id"], level)


def _decides(result: Doc) -> bool:
    """A result that says why the run did not pass: one the gate failed on (`failsGate`), or an `error` that is a gap
    in the evidence, a waiver that does not hold, or a proven deficiency (the containment export's word)."""
    props = result.get("properties") or {}
    if props.get("failsGate") is True:
        return True
    return result.get("level") == "error" and props.get("classification") in {
        EVIDENCE_GAP,
        WAIVER_INVALID,
        WITHHELD_BY_FILTER,
        export.DEFICIENCY,
    }


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_the_level_of_a_gap_agrees_with_the_exit_code(case: Case, tmp_path: Path) -> None:
    """A run that exits non-zero carries the reason as a result that decides it: a gap or a lapsed waiver at
    `error`, which is what a code-scanning check fails on, or a finding marked `failsGate`. A run that exits 0 has
    none, so a waiver and a rule with no subject in the input do not turn every repository's check red.

    The level of a FINDING is its severity, which is the SARIF convention a consumer ranks by, and does not follow
    `--fail-on`: `failsGate` is what says this run failed on it (rt26). The level of a gap follows the exit code.
    """
    rc, doc = case.run(tmp_path)
    assert rc == case.exit_code, f"{case.name}: the fixture no longer exits {case.exit_code}"
    results = _results(doc)
    gaps = [r for r in results if _is_gap(r)]
    if case.gap:
        assert gaps, f"{case.name}: something reached no verdict and the document does not say so"
    levels = sorted({str(r.get("level")) for r in gaps})
    if rc != 0:
        assert any(_decides(r) for r in results), (case.name, rc, [(r["ruleId"], r.get("level")) for r in results])
        # Each gap nobody accepted is itself an error, not only the summary beside it: a consumer that keys on the
        # object's or the file's own alert must not read it as a note. The rules with no subject in the input are
        # scope, and the rules that could not decide about the input do not move the exit code (AGENTS.md); a
        # declined rule is the undetermined result.
        open_gaps = [r for r in gaps if not (r.get("properties") or {}).get("acceptedBy")]
        if any(r["ruleId"] not in NEVER_ERROR for r in open_gaps):
            assert all(r["level"] == "error" for r in open_gaps if r["ruleId"] not in NEVER_ERROR), [
                (r["ruleId"], r["level"]) for r in open_gaps
            ]
    if rc == 0:
        assert not any(_decides(r) for r in results), [r["ruleId"] for r in results if _decides(r)]
        assert "error" not in levels, f"{case.name}: exit 0 and a gap at error: {levels}"
    for r in gaps:
        assert (r.get("properties") or {}).get("classification") == EVIDENCE_GAP, (case.name, r["ruleId"])
        assert r["ruleId"] not in NEVER_ERROR or r["level"] != "error", (case.name, r["ruleId"])
    for r in results:
        if (r.get("properties") or {}).get("acceptedBy"):
            # SARIF's word for a waiver, so the alert is shown as dismissed rather than open (rt26).
            assert [s["status"] for s in r.get("suppressions") or []] == ["accepted"], (case.name, r["ruleId"])


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_every_document_validates_against_the_vendored_schema(case: Case, tmp_path: Path) -> None:
    _, doc = case.run(tmp_path)
    try:
        jsonschema.validate(doc, SCHEMA)
    except jsonschema.ValidationError as exc:  # pragma: no cover - the message is the point
        pytest.fail(f"{case.name}: {exc.message} at {list(exc.absolute_path)}")


def test_every_sarif_producer_is_one_these_tests_run() -> None:
    """A module that writes a SARIF log names its version; a new one is a renderer these tests do not cover yet.
    `code/sarif.py` READS other tools' SARIF and writes none."""
    src = ROOT / "src" / "kube_noob"
    writers = sorted(
        str(p.relative_to(src))
        for p in src.rglob("*.py")
        if re.search(r'"version":\s*"2\.1\.0"', p.read_text(encoding="utf-8"))
    )
    # vuln/exports.py is held to the same rule in tests/test_vuln_exports.py
    assert writers == ["containment/export.py", "gate.py", "vuln/exports.py"], writers


# -- rt26: each finding, at the call site ------------------------------------------------------------------------


def _by_rule(doc: Doc, rule: str) -> list[Doc]:
    return [r for r in _results(doc) if r["ruleId"] == rule]


def _uris(result: Doc) -> list[str]:
    return [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in result.get("locations") or []]


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
def test_an_expired_or_refused_exception_is_an_error_at_the_exceptions_file(
    run: Callable[..., tuple[int, Doc]], tmp_path: Path
) -> None:
    """rt26 H1. A lapsed waiver made the run exit 1, and the SARIF held a scope note and nothing else, so the check
    passed on a run the command failed. Expired and refused alike, each its own result and a notification."""
    refused = EXPIRED.replace("expires: 2020-01-01", "expires: 2099-01-01").replace(
        "reason: accepted while the DaemonSet is retired", "reason: r"
    )
    for text, status in ((EXPIRED, "expired"), (refused, "refused")):
        d = _write(tmp_path / status, pod_yaml=HARDENED_POD, exc_yaml=text)
        rc, doc = run(tmp_path / status, d / "pod.yaml", "--exceptions", str(d / "exc.yaml"), fail_on="high")
        assert rc == 1, status
        (bad,) = _by_rule(doc, EXCEPTION_INVALID_RULE)
        assert (bad["level"], bad["kind"], bad["properties"]["classification"]) == ("error", "fail", WAIVER_INVALID)
        assert bad["properties"]["status"] == status and "EXC-OLD" in bad["message"]["text"]
        assert _uris(bad) == [f"{status}/exc.yaml"], "anchored at the file that holds the entry"
        assert bad["partialFingerprints"]["kubeNoob/v1"]
        notes = doc["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        assert any(n["level"] == "error" and "EXC-OLD" in n["message"]["text"] for n in notes)


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
def test_every_finding_says_whether_this_run_failed_on_it(run: Callable[..., tuple[int, Doc]], tmp_path: Path) -> None:
    """rt26 M2. A finding's level is its severity and does not follow `--fail-on`, so `--fail-on medium` exited 1
    with nothing above `warning`, and `--fail-on critical` exited 0 beside two `error`s. `failsGate` says which."""
    rc, doc = run(tmp_path, _medium(tmp_path), fail_on="medium")
    findings = {r["ruleId"]: r for r in _results(doc) if "classification" not in (r.get("properties") or {})}
    assert rc == 1
    assert {k: (r["level"], r["properties"]["failsGate"]) for k, r in findings.items()} == {
        "KN-C004": ("warning", True),
        "KN-C005": ("warning", True),
        "KN-S007": ("note", False),
    }
    rc, doc = run(tmp_path, EXAMPLE, fail_on="critical")
    findings = {r["ruleId"]: r for r in _results(doc) if "classification" not in (r.get("properties") or {})}
    assert rc == 0
    errors = [r for r in findings.values() if r["level"] == "error"]
    assert errors and all(r["properties"]["failsGate"] is False for r in errors)
    assert all("failsGate" in r["properties"] for r in findings.values())


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
def test_an_unknown_about_an_object_in_the_input_is_a_warning_apart_from_scope(
    run: Callable[..., tuple[int, Doc]], tmp_path: Path
) -> None:
    """rt26 M3. KN-N014 could not judge the AdminNetworkPolicy in the input with no --cni, and said so inside the
    scope note beside "no Service in the input". The exit code stays 0, as AGENTS.md has it."""
    rc, doc = run(tmp_path, _anp(tmp_path))
    assert rc == 0
    (undecided,) = _by_rule(doc, NOT_DECIDED_RULE)
    assert (undecided["level"], undecided["kind"]) == ("warning", "fail")
    assert "KN-N014" in undecided["message"]["text"] and "no CNI was given" in undecided["message"]["text"]
    (scope,) = _by_rule(doc, NOT_EVALUATED_RULE)
    assert scope["level"] == "note" and "KN-N014" not in scope["message"]["text"]
    assert "no Service in the input" in scope["message"]["text"]


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
def test_a_waiver_is_a_suppressed_result_not_an_open_alert_or_nothing(
    run: Callable[..., tuple[int, Doc]], tmp_path: Path
) -> None:
    """rt26 M4. An accepted gap was an open alert, and an accepted finding left the document. Both are results
    marked `suppressions: accepted`, and kube-noob's own SARIF reader leaves them out as suppressed."""
    rc, doc = run(tmp_path, *_accepted_finding(tmp_path), fail_on="high")
    assert rc == 0
    (accepted,) = _by_rule(doc, "KN-C004")
    assert accepted["properties"] == {"failsGate": False, "acceptedBy": "EXC-C004"}
    assert accepted["suppressions"] == [
        {"kind": "external", "status": "accepted", "justification": "accepted by EXC-C004"}
    ]
    assert accepted["level"] == "warning", "its severity, as an open finding's would be"
    rc, doc = run(tmp_path, *_knative(tmp_path))
    assert rc == 0
    (gap,) = _by_rule(doc, NOT_AUDITED_RULE)
    assert gap["suppressions"][0]["status"] == "accepted" and gap["properties"]["acceptedBy"] == "EXC-KNATIVE"
    rc, doc = run(tmp_path, _unread(tmp_path), "--skip-unreadable")
    (unread,) = _by_rule(doc, NOT_READ_RULE)
    assert unread["suppressions"][0]["justification"] == "accepted by --skip-unreadable"
    read = sarif_reader.parse(json.dumps(doc))
    assert not [f for f in read.findings + read.quality if f.rule_id in {NOT_READ_RULE, "KN-C004"}]


def test_a_whole_run_result_points_at_real_files_with_a_fingerprint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt26 M5 and L7. The undetermined result had no fingerprint; the audit's undetermined and not-evaluated
    results pointed at `manifests`, a path of no file; on stdin the undetermined result said `manifests` while the
    object beside it said `stdin`; and `audit -f k8s` wrote `tekton.yaml` where `gate -f k8s` wrote
    `k8s/tekton.yaml`, so the same file was two alerts."""
    monkeypatch.chdir(tmp_path)
    _write(tmp_path / "k8s", pod_yaml=HARDENED_POD, web_yaml=REFUSED)
    _, audit_doc = _audit(tmp_path, "k8s")
    _, gate_doc = _gate(tmp_path, "k8s")
    for doc in (audit_doc, gate_doc):
        for r in _results(doc):
            assert "manifests" not in _uris(r), r["ruleId"]
            assert r["partialFingerprints"]["kubeNoob/v1"], r["ruleId"]
            assert all(u.startswith("k8s/") for u in _uris(r)), (r["ruleId"], _uris(r))
    assert sorted(u for r in _results(audit_doc) for u in _uris(r)) == sorted(
        u for r in _results(gate_doc) for u in _uris(r)
    ), "the same files, named the same way, by both commands"
    (scope,) = _by_rule(audit_doc, NOT_EVALUATED_RULE)
    assert sorted(_uris(scope)) == ["k8s/pod.yaml", "k8s/web.yaml"]
    monkeypatch.setattr("sys.stdin", io.StringIO(REFUSED))
    _, out = _main(["audit", "-f", "-", "--fail-on", "never", "--format", "sarif"])
    doc = json.loads(out)
    (und,) = _by_rule(doc, UNDETERMINED_RULE)
    (row,) = _by_rule(doc, NOT_AUDITED_RULE)
    assert _uris(und) == _uris(row) == ["stdin"]


def test_kube_noob_s_own_reader_keeps_its_gaps_as_coverage_and_not_findings(tmp_path: Path) -> None:
    """rt26 L8. `gate --sarif-report` reads SARIF, kube-noob's own included. A gap was `kind: review`, which the
    reader counts as undecided; as `kind: fail` it became a quality finding. It reads the classification now."""
    assert sarif_reader.EVIDENCE_GAP == EVIDENCE_GAP == export.EVIDENCE_GAP
    _, doc = _gate(tmp_path, _unread(tmp_path))
    read = sarif_reader.parse(json.dumps(doc))
    assert not [f for f in read.findings + read.quality if f.rule_id in GAP_RULES]
    assert any("undecided" in why and "evidence gap" in why for why in read.incomplete), read.incomplete


# -- the muted-alert rule: an alert on every repository is worse than the gap it replaces -------------------------

#: Example manifests an ordinary run audits: nothing in them depends on a fact the caller has not given.
ORDINARY_EXAMPLES = ("insecure-deployment.yaml", "exercise-answer.yaml", "netpol-shop.yaml", "verify-web.yaml")


def _clean(tmp_path: Path) -> Path:
    """rt26's `clean`: the hardened Pod and a default-deny NetworkPolicy, as a directory (a whole namespace)."""
    return _write(tmp_path / "clean", pod_yaml=HARDENED_POD, netpol_yaml=DNS_POLICY)


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
@pytest.mark.parametrize("target", ["clean", *ORDINARY_EXAMPLES])
def test_an_ordinary_run_raises_no_not_decided_warning(
    run: Callable[..., tuple[int, Doc]], target: str, tmp_path: Path
) -> None:
    """The negative control for `KN-NOT-DECIDED`. Its first cut fired on every run: KN-S038 and KN-S039 declined
    with no recorded reason wherever no API server or etcd was in the input, KN-S036 declined for the registry
    allowlist nobody configured, and one file of a namespace left the namespace rules undecided. None of those is
    an unknown about the input: two are absent subjects, one a check the caller did not ask for, one a scope the
    caller chose. They stay in the scope note, each with its reason."""
    path = _clean(tmp_path) if target == "clean" else EXAMPLE.parent / target
    _, doc = run(tmp_path, path)
    assert _by_rule(doc, NOT_DECIDED_RULE) == [], _by_rule(doc, NOT_DECIDED_RULE)[0]["message"]["text"]
    (scope,) = _by_rule(doc, NOT_EVALUATED_RULE)
    assert NO_REASON_RECORDED not in scope["message"]["text"]
    for rule, why in (
        ("KN-S038", "no kube-apiserver"),
        ("KN-S039", "no etcd"),
        ("KN-S036", "not asked for: no registry allowlist was given"),
    ):
        assert why in scope["message"]["text"] and rule in scope["message"]["text"], (rule, why)


@pytest.mark.parametrize("run", [_audit, _gate], ids=["audit", "gate"])
def test_the_examples_admin_network_policy_still_raises_it(run: Callable[..., tuple[int, Doc]], tmp_path: Path) -> None:
    """The positive control beside it: KN-N014's verdict needs the CNI's semantics, which nobody gave."""
    _, doc = run(tmp_path, EXAMPLE.parent / "netpol-admin-tiers.yaml")
    (undecided,) = _by_rule(doc, NOT_DECIDED_RULE)
    assert "KN-N014" in undecided["message"]["text"] and undecided["level"] == "warning"


def test_findings_the_view_withheld_that_fail_the_run_are_one_error(tmp_path: Path) -> None:
    """`audit --min-severity critical --fail-on high` exits 1 on the high findings it does not show (G455), and the
    SARIF had no result for them: the check passed on a run the command failed. One result carries the count and
    the threshold; none when the withheld findings are below the threshold."""
    rc, doc = _audit(tmp_path, EXAMPLE, "--min-severity", "critical", fail_on="high")
    assert rc == 1
    (withheld,) = _by_rule(doc, FINDINGS_WITHHELD_RULE)
    assert (withheld["level"], withheld["kind"]) == ("error", "fail")
    props = withheld["properties"]
    assert props["classification"] == WITHHELD_BY_FILTER and props["failOn"] == "high"
    assert props["withheld"] == {"high": 2} and "--min-severity" in withheld["message"]["text"]
    assert withheld["partialFingerprints"]["kubeNoob/v1"]
    rc, doc = _audit(tmp_path, EXAMPLE, "--min-severity", "high", fail_on="high")
    assert rc == 1 and _by_rule(doc, FINDINGS_WITHHELD_RULE) == [], "nothing at the threshold was withheld"
    rc, doc = _audit(tmp_path, EXAMPLE, "--min-severity", "critical", fail_on="critical")
    assert rc == 0 and _by_rule(doc, FINDINGS_WITHHELD_RULE) == []
