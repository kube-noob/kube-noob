"""`examples/nightly`: what it finds, what it keeps, when it tells, and what it does when it cannot look (G738)."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

from tests.test_vuln_scan import ELF, LOUD, adv, dpkg, image

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "examples" / "nightly"
TEXT = (HERE / "nightly.yml").read_text(encoding="utf-8")
FLOW = yaml.safe_load(TEXT)


@pytest.fixture
def box(tmp_path: Path) -> Path:
    """Stands in for the registry and for the place of the advisories. kube-noob and the shell are real."""
    tools = {
        "kube-noob": f'exec "{sys.executable}" -m kube_noob "$@"',
        # curl ... -o FILE URL/<name>/all.zip
        "curl": 'for a; do [ "$was" = -o ] && to=$a; was=$a; done\ncp "$BOX/$(basename "$(dirname "$was")").zip" "$to"',
        # skopeo copy ... docker://r.example/web:1 oci-archive:FILE
        "skopeo": 'for a; do was=$at; at=$a; done\ncp "$BOX/$(basename "$was" | tr : -).tar" "${at#oci-archive:}"',
    }
    (tmp_path / "bin").mkdir()
    for name, body in tools.items():
        at = tmp_path / "bin" / name
        at.write_text(f"#!/bin/sh\n{body}\n")
        at.chmod(at.stat().st_mode | stat.S_IXUSR)
    for tag, version in (("1", "3.0.11-1~deb12u2"), ("2", "3.0.15-1~deb12u1")):
        held = dpkg(("libssl3", version, "openssl", ["usr/lib/libssl.so.3"])) | {"usr/lib/libssl.so.3": ELF}
        layout = image(tmp_path / f"web{tag}", held)
        with tarfile.open(tmp_path / f"web-{tag}.tar", "w") as tar:
            for p in sorted(layout.iterdir()):
                tar.add(p, p.name)
    ends = ("introduced", "0"), ("fixed", "3.0.14-1~deb12u1")
    rated = [{"type": "CVSS_V3", "score": LOUD}]
    hole = adv("DEBIAN-CVE-2026-0001", "Debian:12", "openssl", *ends, upstream=["CVE-2026-0001"], severity=rated)
    with zipfile.ZipFile(tmp_path / "Debian.zip", "w") as z:
        z.writestr("a.json", json.dumps(hole))
    return tmp_path


def night(box: Path, images: str, **more: str) -> tuple[int, str]:
    """One run, and what the reader was sent."""
    (box / "images.txt").write_text(images)
    (box / "sent").unlink(missing_ok=True)
    path = f"{box / 'bin'}:{os.environ['PATH']}"
    env = {**os.environ, "PATH": path, "PYTHONPATH": str(ROOT / "src"), "BOX": str(box), "FROM": "Debian"}
    env |= {"TELL": "cat > sent", **more}
    sh = shutil.which("dash") or "/bin/sh"
    got = subprocess.run([sh, str(HERE / "nightly.sh")], cwd=box, env=env, capture_output=True, text=True, check=False)
    return got.returncode, (box / "sent").read_text() if (box / "sent").exists() else ""


def test_what_is_new_is_told_once_and_what_is_mended_is_kept(box: Path) -> None:
    code, sent = night(box, "# ours\nr.example/web:1\n\n")
    assert code == 1 and "CVE-2026-0001" in sent
    assert night(box, "r.example/web:1") == (0, ""), "it was told the night before"
    assert night(box, "r.example/web:2") == (0, "")
    (kept,) = json.loads((box / "findings.json").read_text())["findings"]
    assert "CVE-2026-0001" in json.dumps(kept) and "fixed" in json.dumps(kept)
    assert "CVE-2026-0001" in (box / "out/findings.csv").read_text() and (box / "out/findings.html").exists()


@pytest.mark.parametrize(
    ("images", "env", "told"),
    [
        ("r.example/web:1\nr.example/web:9\n", {}, "r.example/web:9 could not be fetched"),
        ("", {}, "names no image"),
        ("--all\n", {}, "which is no image"),
        ("r.example/web:1\n", {"FROM": "Debian npm"}, "the advisories of npm"),
        ("r.example/web:1\n", {"FROM": "npm"}, "there are no advisories"),
    ],
)
def test_what_it_could_not_look_at_is_told_and_is_no_quiet_night(
    box: Path, images: str, env: dict[str, str], told: str
) -> None:
    night(box, "r.example/web:1")
    code, sent = night(box, images, **env)
    assert code == 5 and told in sent and told in (box / "out/missed.txt").read_text()
    (kept,) = json.loads((box / "findings.json").read_text())["findings"]
    assert "fixed" not in json.dumps(kept), "a night without a look mends nothing"


def test_a_message_that_could_not_be_sent_is_a_failure(box: Path) -> None:
    assert night(box, "r.example/web:1", TELL="false")[0] == 1
    assert night(box, "r.example/web:9", TELL="false")[0] == 1


def test_a_memory_that_cannot_be_read_is_not_begun_again(box: Path) -> None:
    (box / "findings.json").write_text("{")
    code, sent = night(box, "r.example/web:1")
    assert code == 5 and "were not kept" in sent and (box / "findings.json").read_text() == "{"


def test_the_workflow_is_off_and_asks_for_what_it_uses() -> None:
    assert FLOW[True] == {"workflow_dispatch": None}
    assert FLOW["permissions"] == {"contents": "write", "issues": "write"}
    ours = "".join(p.read_text(encoding="utf-8") for p in (ROOT / ".github" / "workflows").glob("*.yml"))
    used = re.findall(r"uses: (\S+ # \S+)", TEXT)
    assert len(used) == 2 and all(u in ours for u in used), "the actions are pinned as in this repository"
    for step in FLOW["jobs"]["look"]["steps"]:
        if run := step.get("run"):
            subprocess.run(["bash", "-n"], input=run, text=True, check=True)  # noqa: S607
            assert "${{" not in run, "nothing of the event is put into a script"
