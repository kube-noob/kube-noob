"""The monitors video (G592): how a runtime control is checked, on the same stage as the other videos.

A text-to-video model is not the renderer. The evidence scene's exit code is what `posture contain` printed.
An unfired tripwire, a quiet log and a silent sensor are not a pass, and enforce mode is asked for, never assumed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
VIDEO = ROOT / "demos" / "video"
sys.path.insert(0, str(VIDEO))
sys.path.insert(0, str(VIDEO / "stage"))

import facts as vfacts  # noqa: E402
import video_script  # noqa: E402


@pytest.fixture(scope="module")
def facts() -> vfacts.Facts:
    return vfacts.Facts()


def _spec() -> dict[str, Any]:
    return json.loads((VIDEO / "stage" / "videos.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def test_the_monitors_video_is_the_stage_script_and_silence_is_not_a_pass(facts: vfacts.Facts) -> None:
    """The cut teaches the runtime path, and the only number on it is the command's own exit code."""
    spec = _spec()["videos"]["monitors"]
    kinds = [s["kind"] for s in spec["scenes"]]
    assert kinds == ["alarm", "arrive", "shell", "explain", "evidence", "split", "cta", "end"]
    evidence = next(s for s in spec["scenes"] if s["kind"] == "evidence")
    assert evidence["contain"] == "sequence"
    assert "board" not in evidence and "{contain.runtime_exit}" in evidence["vo"]
    raw = evidence["vo"].replace("{contain.runtime_exit}", "")
    assert not re.search(r"\b\d+\b", raw)

    loaded = video_script.load("monitors", facts)
    board = next(s for s in loaded["scenes"] if s["kind"] == "evidence")
    assert board["board"]["kind"] == "evidence"
    exit_code = facts.get("contain.runtime_exit")
    assert board["board"]["exit"] == exit_code
    spoken = " ".join(s.get("vo", "") for s in loaded["scenes"])
    assert str(exit_code) in spoken
    assert "never fired" in spoken and "never block" in spoken
    assert "unfired tripwire" in spoken and "quiet log" in spoken and "silent sensor" in spoken
    assert "shows nothing" in spoken
    shell = next(s for s in loaded["scenes"] if s["kind"] == "shell")
    commands = "\n".join(shell["term"])
    assert "--enforce-mode enforce" in commands
    assert commands.index("--enforce\n") < commands.index("--enforce-mode enforce")
    explain = next(s for s in loaded["scenes"] if s["kind"] == "explain")
    assert explain["answer"] == [
        "warn: Falco rules, never a block",
        "monitor: Tetragon posts the event and does not kill",
        "enforce: Override and Sigkill, only when asked",
    ]
