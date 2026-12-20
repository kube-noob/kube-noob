"""Three clocks, and an order is taken across two only with room to spare (Grok, 19 Dec, C; G560).

`--collected-at` is the collector's clock, the audit log the API server's, a Falco snapshot or a canary a node's.
Healthy NTP keeps them within milliseconds; a node that stepped, or a collector run by hand, does not. Comparing
across two clocks as if they were one let a time a second on the wrong side decide: a Falco snapshot taken a moment
before the audit log ended proved the window, a write a second before the collection was taken to be in the export.
Now each such comparison holds only with `CLOCK_SLACK` (5 s) to spare in the direction that proves less. No time is
rewritten.
"""

from __future__ import annotations

from typing import Any

from kube_noob.containment import runtime
from tests.test_containment_runtime import QUIET, _event, _run
from tests.test_containment_window_proof import END, NONCE, _report, _snapshot, _source, _tetragon_canary

Doc = dict[str, Any]
NET = "networking.k8s.io"


def test_the_slack_is_five_seconds() -> None:
    assert runtime.CLOCK_SLACK == 5.0


def test_a_falco_snapshot_seconds_after_the_audit_log_ends_does_not_prove_the_window() -> None:
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:49:53", 90000)])
    falco = _source(report, "falco")
    assert falco["state"] != "no gap found" and report["verdict"] == "undetermined"
    assert any("may disagree by 5 s" in n for n in falco["notProven"]), falco["notProven"]


def test_a_falco_snapshot_seconds_before_the_collection_does_not_start_the_window() -> None:
    report = _report([_snapshot("2026-12-08T09:59:57", 1000), _snapshot("2026-12-08T10:50:00", 90000)])
    falco = _source(report, "falco")
    assert falco["state"] != "no gap found"
    assert any("within 5 s of their start" in n for n in falco["notProven"]), falco["notProven"]


def test_the_negative_control_snapshots_with_room_at_both_ends_prove_the_window() -> None:
    report = _report([_snapshot("2026-12-08T09:59:50", 1000), _snapshot(f"{END[:-2]}56", 90000)])
    assert _source(report, "falco")["state"] == "no gap found", _source(report, "falco")


def test_a_canary_seconds_after_the_audit_log_ends_covers_only_its_moment() -> None:
    events = [_tetragon_canary("2026-12-08T10:01:00"), _tetragon_canary("2026-12-08T10:49:53")]
    tetragon = _source(_report(events, canary=NONCE), "tetragon")
    assert tetragon["state"] != "no gap found", tetragon


def test_a_canary_with_room_after_the_end_covers_the_window() -> None:
    events = [_tetragon_canary("2026-12-08T10:01:00"), _tetragon_canary("2026-12-08T10:49:56")]
    assert _source(_report(events, canary=NONCE), "tetragon")["state"] == "no gap found"


def test_a_write_seconds_before_the_collection_may_be_after_it() -> None:
    """A policy the input does not hold, deleted 3 s before `--collected-at`: on two clocks the delete may come after
    the export was taken, so it is a change the review did not read, not one already in the input."""
    report = _run([_event("delete", "networkpolicies", "old", NET, at="2026-12-08T09:59:57Z"), QUIET])
    assert report["verdict"] == "undetermined"
    assert [c["at"] for c in report["runtime"]["changed"]] == ["2026-12-08T09:59:57Z"]


def test_the_negative_control_a_write_well_before_the_collection_is_already_in_it() -> None:
    report = _run([_event("delete", "networkpolicies", "old", NET, at="2026-12-08T09:59:54Z"), QUIET])
    assert report["verdict"] == "contained" and report["runtime"]["changed"] == []


def test_the_window_says_the_slack() -> None:
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:50:00", 90000)])
    assert "5 s to spare at each end" in report["evidenceCompleteness"]["window"]["how"]
