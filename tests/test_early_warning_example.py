"""`examples/early-warning`: the workflow a reader copies is off, asks for nothing, and does what it says."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.test_vuln_early import below, rec, sbom

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "examples" / "early-warning" / "early-warning.yml").read_text(encoding="utf-8")
FLOW = yaml.safe_load(TEXT)
STEPS = FLOW["jobs"]["look"]["steps"]


def test_it_is_off_and_may_do_nothing_but_read() -> None:
    assert FLOW[True] == {"workflow_dispatch": None}
    assert FLOW["permissions"] == {"contents": "read"} and FLOW["jobs"]["look"]["timeout-minutes"] <= 10
    ours = "".join(p.read_text(encoding="utf-8") for p in (ROOT / ".github" / "workflows").glob("*.yml"))
    used = re.findall(r"uses: (\S+ # \S+)", TEXT)
    assert len(used) == 3 and all(u in ours for u in used), "the actions are pinned as in this repository"


@pytest.mark.parametrize(("version", "code"), [("8.16.0", 1), ("8.23.4", 0), (None, 1)])
def test_the_last_step_fails_when_an_image_is_affected_or_none_was_there(
    version: str | None, code: int, tmp_path: Path
) -> None:
    (tmp_path / "bin").mkdir()
    tool = tmp_path / "bin" / "kube-noob"
    tool.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m kube_noob "$@"\n')
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    for folder in ("sboms", "records"):
        (tmp_path / folder).mkdir()
    if version:
        (tmp_path / "sboms" / "a.json").write_text(json.dumps(sbom(f"pkg:npm/wsx@{version}")))
    record = rec("CVE-2026-1000", [below("8.23.4", packageURL="pkg:npm/wsx")])
    subprocess.run(
        [sys.executable, "-c", "import sys, zipfile; zipfile.ZipFile(sys.argv[1], 'w').writestr(*sys.argv[2:])",
         str(tmp_path / "records" / "now.zip"), "CVE-2026-1000.json", json.dumps(record)], check=True,
    )  # fmt: skip
    env = {
        **os.environ, "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "PYTHONPATH": str(ROOT / "src"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }  # fmt: skip
    got = subprocess.run(
        ["bash", "-c", STEPS[-1]["run"]],  # noqa: S607 - the shell that the runner uses
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert got.returncode == code, got.stdout + got.stderr
    if version:
        assert "CVE" in (tmp_path / "summary").read_text() and (tmp_path / "ledger.json").exists()
    else:
        assert "no image was looked at" in got.stdout
