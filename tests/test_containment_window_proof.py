"""A sensor's proof holds the time it covers, and the review runs until the audit log ends (G546).

Two Falco metrics snapshots at 09:59 and 10:05 proved "no gap found" for a review whose audit log ran to 10:49:50:
the check was only that the collection time lay between them, so Falco was unaccounted for 44 of the 50 minutes
reviewed. One Tetragon canary at 10:01 did the same: a canary shows its sensor working at one moment, and nothing
after it. Both read contained, exit 0 (Fable red-team, 19 Dec, FP-1A and FP-1B).

The review window now has an end: the last event of the audit log given (without an audit log nothing says how
long the review runs, and the old rule stands). Falco's snapshots must reach it: a last snapshot before the end
leaves the stretch after it not proven, named. A node a canary was seen on is covered for the window only when one
was seen there at or after its end; an earlier one is said as one moment, with how to close it: fire the canary
again at the end of the window.
"""

from __future__ import annotations

import json
from typing import Any

import yaml

from kube_noob.containment import assess, auditpolicy, profile, runtime, sensors
from tests.test_containment_sensor_tamper import COLLECTED, FIXTURES, _leases

Doc = dict[str, Any]
NONCE = "7f3k9q2m4x1b"
END = "2026-12-08T10:49:50"  # the lease log's last event


def _docs() -> list[Doc]:
    docs = [d for d in yaml.safe_load_all((FIXTURES / "manifests.yaml").read_text()) if isinstance(d, dict)]
    for d in docs:
        if d.get("kind") == "Pod":
            d.setdefault("spec", {})["nodeName"] = "n1"
    return docs


def _snapshot(at: str, evts: int) -> Doc:
    return {
        "rule": "Falco internal: metrics snapshot",
        "priority": "Informational",
        "source": "internal",
        "hostname": "n1",
        "time": f"{at}.000000000Z",
        "output_fields": {
            "evt.hostname": "n1",
            "scap.n_evts": evts,
            "scap.n_drops": 0,
            "scap.n_drops_prev": 0,
            "scap.n_drops_perc": 0.0,
            "scap.evts_drop_rate_sec": 0.0,
            "falco.outputs_queue_num_drops": 0,
        },
    }


def _tetragon_canary(at: str) -> Doc:
    return {
        "process_exec": {
            "process": {
                "binary": "/bin/sh",
                "arguments": f'-c ": kube-noob-canary-{NONCE}"',
                "pod": {"namespace": "shop", "name": "web"},
            }
        },
        "node_name": "n1",
        "time": f"{at}Z",
    }


def _report(sensor_events: list[Doc], *, audit: bool = True, canary: str | None = None) -> Doc:
    log = None
    if audit:
        log = runtime.read([json.dumps(e) for e in _leases()], since=COLLECTED)
        policy = auditpolicy.load((FIXTURES / "evidence" / "audit-policy.yaml").read_text())
        log.blind = auditpolicy.blind(policy)
        log.policy_unread, log.policy_notes = auditpolicy.unread(policy), auditpolicy.notes(policy)
    sensed = sensors.read([json.dumps(e) for e in sensor_events])
    prof = profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS))
    return assess.assess_documents(
        _docs(), prof, input_digest="d" * 64, log=log, sensors=sensed, canary=canary, collected_at=COLLECTED
    )


def _source(report: Doc, name: str) -> Doc:
    (found,) = [s for s in report["evidenceCompleteness"]["sources"] if s["source"] == name]
    return dict(found)


def test_falco_snapshots_that_end_before_the_audit_log_does_are_not_proof_of_the_rest() -> None:
    """FP-1A: before G546, exit 0 and "no gap found"."""
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:05:00", 9000)])
    falco = _source(report, "falco")
    assert falco["state"] != "no gap found", falco
    assert report["verdict"] == "undetermined"
    (said,) = [n for n in falco["notProven"] if "after" in n and END in n]
    assert "2026-12-08T10:05:00" in said


def test_snapshots_that_span_the_whole_window_still_read_no_gap_found() -> None:
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:50:00", 90000)])
    assert _source(report, "falco")["state"] == "no gap found", _source(report, "falco")
    assert report["verdict"] == "contained", report["runtime"]["reasons"]


def test_without_an_audit_log_nothing_says_how_long_the_review_runs_and_the_span_rule_stands() -> None:
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:05:00", 9000)], audit=False)
    assert _source(report, "falco")["state"] == "no gap found"


def test_one_canary_proves_its_moment_and_not_the_window() -> None:
    """FP-1B: before G546, one canary at 10:01 read "no gap found" for a review to 10:49:50."""
    report = _report([_tetragon_canary("2026-12-08T10:01:00")], canary=NONCE)
    tetragon = _source(report, "tetragon")
    assert tetragon["state"] != "no gap found", tetragon
    assert report["verdict"] == "undetermined"
    (said,) = [n for n in tetragon["notProven"] if "canary" in n and END in n]
    assert "again" in said and "2026-12-08T10:01:00" in said


def test_a_canary_at_each_end_of_the_window_covers_it() -> None:
    events = [_tetragon_canary("2026-12-08T10:01:00"), _tetragon_canary("2026-12-08T10:50:00")]
    report = _report(events, canary=NONCE)
    assert _source(report, "tetragon")["state"] == "no gap found", _source(report, "tetragon")
    assert report["verdict"] == "contained", report["runtime"]["reasons"]


def test_the_review_window_is_said_in_the_report() -> None:
    report = _report([_snapshot("2026-12-08T09:59:00", 1000), _snapshot("2026-12-08T10:50:00", 90000)])
    window = report["evidenceCompleteness"]["window"]
    assert window["from"].startswith("2026-12-08T10:00:00") and window["to"].startswith(END)
