"""Alerts Alertmanager left out of a webhook payload are named, not absent (G467).

A receiver's `max_alerts` caps how many alerts one webhook call carries, and Alertmanager says how many it dropped
in the payload's `truncatedAlerts`. The report never read the field: a group of seven firing alerts truncated to
two reported "2 alert(s)" with no word that five more were firing. The two are still diagnosed; the five are now a
`notIncluded` row with the count and the reason, and a caveat says the group is larger than the payload. A
`truncatedAlerts` that is not a whole number is a shape this reader does not recognise, and says so rather than
reading as zero.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import alert_report
from kube_noob.cli import main
from kube_noob.signals import alertmanager

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT / "examples" / "alertmanager-etcd.json").read_text())


def _payload(truncated: Any = "absent") -> str:
    doc = dict(BASE)
    if truncated == "absent":
        doc.pop("truncatedAlerts", None)
    else:
        doc["truncatedAlerts"] = truncated
    return json.dumps(doc)


def _body(text: str) -> dict[str, Any]:
    return alert_report.build(text, lambda *_: {}, memory_configured=False)


def _left_out(body: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in body["notIncluded"] if "Alertmanager left out" in r["what"]]


@pytest.mark.parametrize("truncated", ["absent", 0, None])
def test_a_payload_that_drops_nothing_says_nothing(truncated: Any) -> None:
    assert alertmanager.split(_payload(truncated)).truncated == 0  # type: ignore[union-attr]
    assert _left_out(_body(_payload(truncated))) == []


def test_alerts_left_out_are_a_row_with_their_count_and_a_caveat() -> None:
    body = _body(_payload(5))
    rows = _left_out(body)
    assert len(rows) == 1 and rows[0]["count"] == 5 and "max_alerts" in rows[0]["why"]
    assert any("5 more" in c for c in body["caveats"])
    assert body["summary"]["alerts"] == 2


@pytest.mark.parametrize("truncated", ["5", -1, 2.5, True, [5]])
def test_a_count_this_reader_does_not_recognise_is_not_read_as_zero(truncated: Any) -> None:
    rows = _left_out(_body(_payload(truncated)))
    assert len(rows) == 1 and rows[0]["count"] is None and "not a whole number" in rows[0]["why"]


def test_the_text_view_says_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "p.json"
    f.write_text(_payload(5))
    assert main(["alerts", "report", "-f", str(f)]) == 0
    out = capsys.readouterr().out
    assert "not included: 5 alerts Alertmanager left out of the payload" in out
