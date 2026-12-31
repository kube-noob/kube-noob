"""The runtime video (G710): a break-in that was done and recorded, and each scene drawn from the command run on it."""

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

SECRET = "winter-Sun-26"


@pytest.fixture(scope="module")
def loaded() -> dict[str, Any]:
    return video_script.load("runtime", vfacts.Facts())


def test_no_number_is_typed_and_no_secret_is_shown(loaded: dict[str, Any]) -> None:
    raw = json.loads((VIDEO / "stage" / "videos.json").read_text(encoding="utf-8"))["videos"]["runtime"]
    for s in raw["scenes"]:
        assert not re.search(r"\d", re.sub(r"\{[^}]*\}", "", s.get("vo", ""))), s["vo"]
    assert SECRET.encode() in (vfacts.RUNTIME / "db.pcap").read_bytes()
    assert SECRET not in json.dumps(loaded)


def test_the_voice_says_what_the_commands_say(loaded: dict[str, Any]) -> None:
    by = {s["kind"]: s for s in loaded["scenes"]}
    wire, tally = by["wire"]["board"], by["tally"]["board"]
    assert wire["denied"] == "a connection that the NetworkPolicies deny was made" and "password" in wire["secret"]
    count = dict(tally["counts"])
    assert len(tally["rows"]) == sum(count.values())
    assert f"{len(tally['rows'])} things that could go wrong" in by["tally"]["vo"]
    assert f"{count['not looked at']} were never looked at" in by["tally"]["vo"]
    term = "\n".join(line for s in loaded["scenes"] for line in s.get("term", []))
    assert "/tmp/sysupdate was written after the container began" in term
    assert "Operation not permitted" in term and "has no file anywhere" in term


def test_the_limits_are_in_it_and_get_no_tick(loaded: dict[str, Any]) -> None:
    scene = next(s for s in loaded["scenes"] if s["kind"] == "explain")
    assert scene["limits"] is True and "not on a cluster" in " ".join(scene["answer"])
    assert "sc.limits ?" in (VIDEO / "stage" / "stage.html").read_text(encoding="utf-8")


def test_a_recording_that_tells_something_else_is_not_drawn(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import shutil

    there = tmp_path / "runtime"
    shutil.copytree(vfacts.RUNTIME, there)
    text = (there / "node.txt").read_text(encoding="utf-8")
    (there / "node.txt").write_text(text.replace("/memfd:cache (deleted)", "/bin/busybox"), encoding="utf-8")
    monkeypatch.setattr(vfacts, "RUNTIME", there)
    with pytest.raises(vfacts.FactError):
        vfacts.Facts().runtime("wire")
