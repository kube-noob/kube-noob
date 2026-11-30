"""`--min-severity` chooses which findings are shown. It may not choose the score (G455).

Measured on examples/insecure-deployment.yaml (2 high, 6 medium, 5 low) before this change: the score was 51.0 at
`--min-severity low`, 56.0 at `medium`, 80.0 at `high` and 100.0 at `critical`. A bundle with two high findings
scored a clean 100 because the caller asked to see only criticals -- a display filter turned into a pass, which the
product rule forbids. The backlog (#156) recorded the same file reading 53, 58 or 90.

The score is computed over every finding the rules made, and the report says how many the filter withheld
(`summary.belowMinSeverity`, counts by severity), so a reader of a filtered view can tell "nothing below high"
from "not shown". The exit code reads the withheld findings too: `--min-severity critical` on two high findings
exited 0 under the default `--fail-on high`.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from kube_noob.audit.engine import analyze
from kube_noob.audit.model import Severity
from kube_noob.cli import main

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "examples" / "insecure-deployment.yaml"
FILTERS = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _summary(level: Severity) -> dict:
    return analyze(BUNDLE.read_text(encoding="utf-8"), "kubernetes", None, min_severity=level).as_dict()["summary"]


def test_the_score_is_the_same_under_every_filter() -> None:
    scores = {lvl.name: _summary(lvl)["score"] for lvl in FILTERS}
    assert len(set(scores.values())) == 1, f"the score moved with the display filter: {scores}"
    assert scores["CRITICAL"] < 100.0, "two high findings scored 100 because only criticals were shown"


def test_the_report_says_how_many_findings_the_filter_withheld() -> None:
    full = _summary(Severity.INFO)["counts"]
    for lvl in FILTERS:
        s = _summary(lvl)
        withheld = {name: n for name, n in full.items() if n and Severity[name.upper()] < lvl}
        if withheld:
            assert s.get("belowMinSeverity") == withheld, (lvl.name, s)
        else:
            assert "belowMinSeverity" not in s, f"an unfiltered report changed shape at {lvl.name}: {s}"


def test_an_unfiltered_report_is_unchanged() -> None:
    s = _summary(Severity.INFO)
    assert s["score"] == 47.0 and "belowMinSeverity" not in s


def _run(*args: str) -> tuple[int, dict]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(["audit", "-f", str(BUNDLE), *args, "--format", "json"])
    return code, json.loads(buf.getvalue())["summary"]


@pytest.mark.parametrize("level", ["low", "medium", "high", "critical"])
def test_the_command_line_scores_and_exits_the_same_under_every_filter(level: str) -> None:
    base_code, base = _run("--min-severity", "info")
    code, summary = _run("--min-severity", level)
    assert summary["score"] == base["score"], (level, summary)
    assert code == base_code == 1, f"a bundle with high findings exited {code} at --min-severity {level}"


def test_a_withheld_finding_below_fail_on_does_not_fail_the_run() -> None:
    """The filter is display-only in both directions: withheld lows do not fail `--fail-on high`."""
    code, summary = _run("--min-severity", "critical", "--fail-on", "critical")
    assert code == 0 and summary["belowMinSeverity"]["high"] == 2
