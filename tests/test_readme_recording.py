"""The recording at the top of the README says what the commands print (G676)."""

from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PICTURE = ROOT / "docs" / "brand" / "readme-recording.svg"
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _lines() -> list[str]:
    held = re.findall(r"<text[^>]*>(.*?)</text>", PICTURE.read_text(encoding="utf-8"))
    return [html.unescape(re.sub(r"<[^>]+>", "", x)) for x in held]


def test_the_picture_is_what_the_commands_print() -> None:
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "readme_recording.py"), "--check"], capture_output=True,
                       text=True, check=False, timeout=120)  # fmt: skip
    assert p.returncode == 0, p.stdout + p.stderr


def test_it_can_be_read_without_motion_and_without_eyes() -> None:
    text = PICTURE.read_text(encoding="utf-8")
    assert "prefers-reduced-motion:reduce" in text and "<desc" in text
    assert "http" not in re.sub(r'xmlns="[^"]+"', "", text) and "<script" not in text  # GitHub shows it as an image
    assert max(len(x) for x in _lines()) <= 100


def test_the_alt_text_says_the_same() -> None:
    alt = re.search(r'readme-recording\.svg" alt="([^"]+)"', README)
    assert alt is not None
    said = " ".join(_lines())
    assert "not-determined" in said and "kube-noob plan: deny" in said
    assert said.count("- Service") == 2 and said.count("- Ingress") == 1 and "loses 4 running pods" in said
    assert "2 Services, an Ingress and 4 running pods" in alt[1]
