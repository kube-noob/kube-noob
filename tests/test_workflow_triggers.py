"""When the workflows run (G722): a failed run is a mail, so a commit that is pushed starts none."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

WF = Path(__file__).resolve().parents[1] / ".github" / "workflows"
#: What has to happen by itself: data that is published, and what only reads and reports.
ON_A_SCHEDULE = {"corpus-refresh", "db-image", "site-sync", "risk-review", "scorecard", "codeql"}


def _on(path: Path) -> dict[str, Any]:
    spec = yaml.safe_load(path.read_text(encoding="utf-8"))
    on: dict[str, Any] = spec.get("on", spec.get(True))
    return on


def test_a_pushed_commit_starts_nothing_but_a_tag_starts_the_release() -> None:
    pushed = {p.stem: _on(p)["push"] for p in WF.glob("*.yml") if "push" in _on(p)}
    assert pushed == {"release": {"tags": ["v*.*.*"]}}


def test_a_pull_request_is_checked_when_it_is_ready_and_not_on_each_commit() -> None:
    asked = {p.stem: _on(p)["pull_request"] for p in WF.glob("*.yml") if "pull_request" in _on(p)}
    assert {"ci", "codeql"} <= set(asked)
    for name, how in asked.items():
        assert how["types"] == ["opened", "reopened", "ready_for_review"], name


def test_only_what_has_to_runs_by_the_clock() -> None:
    assert {p.stem for p in WF.glob("*.yml") if "schedule" in _on(p)} == ON_A_SCHEDULE
