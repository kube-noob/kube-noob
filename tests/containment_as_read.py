"""What the containment readers reached, for a test that is about an event and not about the file it came in (G531).

Most of the containment tests give the assessor an audit log of two or three events, or a sensor file of one alert,
and ask what that event takes away from a workload: nothing, an objective, the verdict. Since G531 such a file leaves
the REPORT undetermined whatever is in it -- a log that short cannot show it has no hole -- so a test that read
`report["verdict"] == "contained"` to mean "this event took nothing away" would now be reading the file's shortness.

`as_read` runs the assessor as `posture contain --accept-unproven` does and hands back the report with the verdict it
says it would read if the unproven evidence were trusted. It does not look away from the real verdict to do it: a
report it rewrites is checked, here, to be undetermined or worse and never exit 0. That an unproven file is exit 5 is
held by `tests/test_containment_unproven_evidence.py`, on the report as the command prints it.
"""

from __future__ import annotations

from typing import Any

from kube_noob.containment import assess
from kube_noob.containment.model import EXIT_CODES, worst
from kube_noob.containment.profile import Profile


def trusting(report: dict[str, Any]) -> dict[str, Any]:
    """``report`` with the verdict it would read if its unproven evidence were trusted; itself when none is."""
    section = report.get("evidenceCompleteness") or {}
    trusted = section.get("ifUnprovenTrusted")
    if trusted is None:
        assert not section.get("undetermined"), "run the assessor with accept_unproven=True"
        return report
    would = trusted["wouldRead"]
    # Never a pass, whatever it would read: the verdict is the worse of that and undetermined.
    assert report["exitCode"] != 0 and report["verdict"] == worst([would, "undetermined"]), report["verdict"]
    return {**report, "verdict": would, "exitCode": EXIT_CODES[would]}


def as_read(docs: list[Any], prof: Profile, **given: Any) -> dict[str, Any]:
    return trusting(assess.assess_documents(docs, prof, accept_unproven=True, **given))
