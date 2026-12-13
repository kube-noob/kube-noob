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

TRUSTED_BY_A_TEST = "trustedByTestHelper"


def trusting(report: dict[str, Any]) -> dict[str, Any]:
    """``report`` with the verdict it would read if its unproven evidence were trusted; itself when none is.

    WARNING: what this returns is NOT a report `posture contain` ever writes. Its verdict and exit code are the
    would-read ones, which the command never gives. So it is marked: its ``evidenceCompleteness`` carries
    ``trustedByTestHelper: true``, and the reasons the real report was undetermined are moved from ``undetermined``
    to ``undeterminedBeforeTrusting`` -- a rewritten report cannot be mistaken for a real one, by a reader or by a
    renderer handed it. Never hand it to a test about the verdict, the exit code or a renderer of them.
    """
    section = report.get("evidenceCompleteness") or {}
    trusted = section.get("ifUnprovenTrusted")
    if trusted is None:
        assert not section.get("undetermined"), "run the assessor with accept_unproven=True"
        return report
    would = trusted["wouldRead"]
    real, code = report["verdict"], report["exitCode"]
    # Never a pass, and never better than undetermined, whatever it would read: the verdict is the worse of the two,
    # its exit code is that verdict's, and the note names both (rt37 M1).
    assert code != 0 and real == worst([would, "undetermined"]) and code == EXIT_CODES[real], (real, code, would)
    assert trusted["note"].endswith(f"the verdict is {real} and the assessment's exit code is {code}"), trusted["note"]
    marked = {k: v for k, v in section.items() if k not in {"undetermined", "ifUnprovenTrusted"}}
    marked |= {TRUSTED_BY_A_TEST: True, "undetermined": [], "undeterminedBeforeTrusting": section["undetermined"]}
    return {**report, "verdict": would, "exitCode": EXIT_CODES[would], "evidenceCompleteness": marked}


def as_read(docs: list[Any], prof: Profile, **given: Any) -> dict[str, Any]:
    return trusting(assess.assess_documents(docs, prof, accept_unproven=True, **given))
