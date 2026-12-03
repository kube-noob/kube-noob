"""A SARIF run that says it failed, or leaves results undecided, is not a clean scan (G465).

SARIF carries more than `results`: `invocations[].executionSuccessful` says whether the tool finished, and a
result's `kind` can be `review` or `open` -- the tool looked and did not decide. `code report` and `gate` read
only the failing results, so a scanner that crashed before it read a file (`executionSuccessful: false`,
`results: []`) produced "0 results, 0 findings" at exit 0, the same as a scan that read everything and found
nothing. A run that failed does not invalidate the findings it did report; it invalidates the inference that
the absence of findings means the code was assessed. So the findings stand, and the report is undetermined: an
`incomplete` list says which run and why, `code report` exits 1 at any `--fail-on` (as `audit` does for an
undetermined report), and the gate is `incomplete`, never `passed`.

What a run does not say is not read as failure: SARIF makes `invocations` optional, and most tools omit it, so a
run with no invocation is read as its results say. An invocation that is present and does not say true or false
is a shape this reader does not recognise, and is read as not successful. A failing result with no file
location is a finding the reader could not place, and it no longer goes only to a note.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.code import assess, sarif


def _sarif(results: list[dict[str, Any]], *runs_extra: dict[str, Any], **run: Any) -> str:
    first = {"tool": {"driver": {"name": "fixture-scanner", "version": "1.0.0"}}, "results": results, **run}
    return json.dumps({"version": "2.1.0", "runs": [first, *runs_extra]})


def _result(path: str = "a.py", **extra: Any) -> dict[str, Any]:
    return {
        "ruleId": "r1",
        "level": "error",
        "message": {"text": "m"},
        "properties": {"tags": ["security"]},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": 3}}}],
        **extra,
    }


FAILED = {
    "executionSuccessful": False,
    "exitCode": 2,
    "toolExecutionNotifications": [{"level": "error", "message": {"text": "Inventory collection failed"}}],
}


def _parse(text: str) -> sarif.SarifReport:
    return sarif.parse(text, "t.sarif", roots=[])


def test_a_successful_run_with_no_results_is_clean() -> None:
    rep = _parse(_sarif([], invocations=[{"executionSuccessful": True}]))
    assert rep.incomplete == []


def test_a_run_with_no_invocation_is_read_as_its_results_say() -> None:
    assert _parse(_sarif([])).incomplete == []


def test_a_failed_run_is_incomplete_and_says_why() -> None:
    rep = _parse(_sarif([], invocations=[FAILED]))
    assert len(rep.incomplete) == 1
    why = rep.incomplete[0]
    assert "fixture-scanner" in why and "did not finish" in why
    assert "exit code 2" in why and "Inventory collection failed" in why


@pytest.mark.parametrize("value", [None, "false", "true", 0, 1])
def test_an_invocation_that_does_not_say_true_or_false_is_not_success(value: Any) -> None:
    inv = {} if value is None else {"executionSuccessful": value}
    assert _parse(_sarif([], invocations=[inv])).incomplete


def test_one_failed_invocation_among_successful_ones_is_enough() -> None:
    assert _parse(_sarif([], invocations=[{"executionSuccessful": True}, FAILED])).incomplete


def test_a_successful_run_does_not_erase_a_failed_one() -> None:
    other = {"tool": {"driver": {"name": "second"}}, "results": [], "invocations": [FAILED]}
    rep = _parse(_sarif([], other, invocations=[{"executionSuccessful": True}]))
    assert len(rep.incomplete) == 1 and "second" in rep.incomplete[0]


def test_the_findings_a_failed_run_did_report_still_stand() -> None:
    rep = _parse(_sarif([_result()], invocations=[FAILED]))
    assert len(rep.findings) + len(rep.quality) == 1 and rep.incomplete


@pytest.mark.parametrize("kind", ["review", "open", "somethingElse"])
def test_a_result_the_tool_left_undecided_is_not_a_pass(kind: str) -> None:
    rep = _parse(_sarif([_result(kind=kind)]))
    assert rep.incomplete and "undecided" in rep.incomplete[0]


@pytest.mark.parametrize("kind", ["pass", "notApplicable", "informational"])
def test_a_result_that_says_it_passed_is_not_undecided(kind: str) -> None:
    assert _parse(_sarif([_result(kind=kind)])).incomplete == []


def test_a_failing_result_with_no_location_is_not_read_and_says_so() -> None:
    rep = _parse(_sarif([{"ruleId": "r1", "message": {"text": "no location"}}]))
    assert rep.incomplete and "without a file location" in rep.incomplete[0]


def test_a_passing_result_with_no_location_is_not_counted() -> None:
    rep = _parse(_sarif([{"ruleId": "r1", "kind": "pass", "message": {"text": "fine"}}]))
    assert rep.incomplete == []


def test_the_assessment_carries_the_reasons_and_a_verdict() -> None:
    out = assess.assess([_parse(_sarif([], invocations=[FAILED]))])
    assert out["verdict"] == "undetermined"
    assert out["incomplete"] and "fixture-scanner" in out["incomplete"][0]
    assert "undetermined" in assess.render_text(out)
    clean = assess.assess([_parse(_sarif([], invocations=[{"executionSuccessful": True}]))])
    assert "verdict" not in clean and "incomplete" not in clean


@pytest.mark.parametrize("fail_on", ["high", "critical", "never"])
def test_code_report_exits_1_on_a_failed_run_at_any_threshold(
    fail_on: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    f = tmp_path / "failed-scan.sarif"
    f.write_text(_sarif([], invocations=[FAILED]))
    assert main(["code", "report", "-s", str(f), "--repo", str(tmp_path), "--fail-on", fail_on]) == 1
    assert "undetermined" in capsys.readouterr().err


def test_code_report_still_exits_0_on_a_clean_successful_run(tmp_path: Path) -> None:
    f = tmp_path / "ok.sarif"
    f.write_text(_sarif([], invocations=[{"executionSuccessful": True}]))
    assert main(["code", "report", "-s", str(f), "--repo", str(tmp_path)]) == 0


def test_the_gate_is_incomplete_not_passed() -> None:
    from kube_noob import gate

    r = gate.run([], sarif_reports=[("failed-scan.sarif", _sarif([], invocations=[FAILED]))], fail_on="high")
    assert r["passed"] is False and r["incomplete"] is True
    assert any("fixture-scanner" in f for f in r["failures"])
    ok = gate.run(
        [], sarif_reports=[("ok.sarif", _sarif([], invocations=[{"executionSuccessful": True}]))], fail_on="high"
    )
    assert ok["passed"] is True and ok["incomplete"] is False
