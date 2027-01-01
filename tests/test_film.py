"""The film (G710, demos/film/): a break-in that was done and recorded. Each finding on the screen is what the command
says of that recording today."""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
VIDEO, FILM = ROOT / "demos" / "video", ROOT / "demos" / "film"
sys.path.insert(0, str(VIDEO))

import facts as vfacts  # noqa: E402

SECRET = "winter-Sun-26"
WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5}


@pytest.fixture(scope="module")
def held() -> vfacts.Facts:
    return vfacts.Facts()


def _spoken() -> str:
    scenes: list[dict[str, Any]] = json.loads((FILM / "timeline.json").read_text(encoding="utf-8"))["scenes"]
    return " ".join(x["text"] for s in scenes for x in s["says"])


def _screen() -> str:
    return re.sub(r"\s+", " ", (FILM / "hud.js").read_text(encoding="utf-8").replace("<br>", " "))


def test_each_finding_on_the_screen_is_one_the_command_gives(held: vfacts.Facts) -> None:
    board, screen = held.runtime("wire"), _screen()
    said = "\n".join(
        [board["denied"], board["secret"]]
        + [x for k in ("programs", "memory", "blocked") for x in held.recording(f"runtime:{k}")]
    )
    shown = re.findall(r'ev\( ?"\w+", "(?:HIGH|REFUSED)", "([^"]+)"', screen)
    assert len(shown) == 5
    for line in shown:
        for part in re.split(r" \(process \d+\) ", line):
            assert part.replace(" (Redis, with AUTH)", "") in said, part
    assert board["policy"] in screen and "Operation not permitted" in said


def test_the_counts_that_are_spoken_are_the_threat_models(held: vfacts.Facts) -> None:
    count, spoken = dict(held.runtime("tally")["counts"]), _spoken().lower()
    for pattern, word in (
        (r"(\w+) threats happened", "happened"),
        (r"(\w+) walked past a rule", "contradicted"),
        (r"and (\w+), nobody had checked", "not looked at"),
    ):
        m = re.search(pattern, spoken)
        assert m and WORDS[m[1]] == count[word], word
    assert re.findall(r'\[ ?"(\d)", "', _screen()) == [
        str(count[w]) for w in ("happened", "contradicted", "not looked at")
    ]


def test_the_password_is_in_the_recording_and_in_no_word_of_the_film() -> None:
    assert SECRET.encode() in (vfacts.RUNTIME / "db.pcap").read_bytes()
    assert not [p.name for p in FILM.iterdir() if p.is_file() and SECRET in p.read_text(encoding="utf-8")]


def test_the_limits_are_spoken_and_the_staging_is_on_the_screen() -> None:
    assert "can't read encrypted traffic" in _spoken() and "not yet on a busy cluster" in _spoken()
    assert "A real attack, staged by us on one machine" in _screen()


def test_a_recording_that_tells_something_else_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    there = tmp_path / "runtime"
    shutil.copytree(vfacts.RUNTIME, there)
    text = (there / "node.txt").read_text(encoding="utf-8")
    (there / "node.txt").write_text(text.replace("/memfd:cache (deleted)", "/bin/busybox"), encoding="utf-8")
    monkeypatch.setattr(vfacts, "RUNTIME", there)
    with pytest.raises(vfacts.FactError):
        vfacts.Facts().runtime("wire")


def test_the_release_asks_for_its_files_and_does_not_render_it() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_deliverables as rd

    problems: list[tuple[str, str]] = []
    videos, names = rd._video_assets(ROOT, problems)
    assert not problems and "runtime" in videos
    assert {f"kube-noob-runtime{x}" for x in ("-4k.mp4", "-1080p.mp4", ".jpg", ".vtt")} <= names
    assert (
        "runtime" not in (ROOT / ".github/workflows/videos.yml").read_text(encoding="utf-8").split("matrix:")[1][:200]
    )
