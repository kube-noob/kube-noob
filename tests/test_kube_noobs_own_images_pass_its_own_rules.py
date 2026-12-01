"""kube-noob's own images are held to KN-B001, and CI does not fail on one refused token (G457).

Two things were wrong on 2026-11-30.

- Each of the three Containerfiles defaulted `BASE_IMAGE` to a `:latest` tag, so `kube-noob build audit` raised its
  own KN-B001 against kube-noob, and a local build was not reproducible. The release workflows already resolve the
  tag to a digest; the default now is that digest (the one the last release and db-image runs resolved), so the rule
  passes and a release still pulls a fresh one.
- Red Hat's registry refused the anonymous token twice in one day (`brew.registry.redhat.io ... 401 Unauthorized`),
  failing `helm-and-dogfood` on #169 and `e2e-kind (OpenShift 4.22)` on main for a reason that had nothing to do
  with the change. Every CI step that builds from a Red Hat base now pulls it first through
  `scripts/ci_pull_base.sh`, which retries; a digest already in the local store needs no token at build time.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

BASH = shutil.which("bash") or "/bin/bash"

ROOT = Path(__file__).resolve().parents[1]
CONTAINERFILES = ["Containerfile", "Containerfile.db", "Containerfile.seed"]
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
#: A FROM line or BASE_IMAGE default on Red Hat's registry, matched as a whole reference rather than a substring.
_RED_HAT_BASE = re.compile(r"(?m)(?:\bFROM\s+|BASE_IMAGE=)registry\.access\.redhat\.com/")


def _default_base(name: str) -> str:
    m = re.search(r"^ARG BASE_IMAGE=(\S+)$", (ROOT / name).read_text(), flags=re.M)
    assert m, f"{name} no longer declares a BASE_IMAGE default"
    return m.group(1)


@pytest.mark.parametrize("name", CONTAINERFILES)
def test_the_default_base_is_a_digest(name: str) -> None:
    base = _default_base(name)
    assert DIGEST.search(base), f"{name} defaults BASE_IMAGE to {base}, a tag that can be moved"
    host, _, path = base.partition("/")
    assert host == "registry.access.redhat.com" and path.startswith("ubi9/"), base


@pytest.mark.parametrize("name", CONTAINERFILES)
def test_kube_noob_does_not_raise_kn_b001_against_itself(name: str) -> None:
    out = subprocess.run(
        [sys.executable, "-m", "kube_noob", "build", "audit", "-f", str(ROOT / name), "--format", "json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    assert out.stdout, out.stderr
    report = json.loads(out.stdout)
    assert "KN-B001" in report["checks"], f"KN-B001 was not evaluated on {name}, so its absence proves nothing"
    fired = [f for f in report["findings"] if f.get("id") == "KN-B001"]
    assert not fired, f"KN-B001 fires on kube-noob's own {name}: {fired}"


def _run_blocks() -> list[tuple[str, str]]:
    blocks = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        blocks += [(wf.name, b) for b in re.split(r"\n\s*- (?:name|run|uses):", wf.read_text())]
    blocks += [(p.name, p.read_text()) for p in sorted((ROOT / "scripts").glob("e2e_*.sh"))]
    return blocks


def test_every_build_from_a_red_hat_base_pulls_it_with_retries_first() -> None:
    bad = []
    for where, block in _run_blocks():
        for m in re.finditer(r"docker build\b[^\n]*", block):
            before = block[: m.start()]
            builds_red_hat = "Containerfile" in m.group(0) or bool(_RED_HAT_BASE.search(before))
            if builds_red_hat and "ci_pull_base.sh" not in block[: m.start()]:
                bad.append(f"{where}: {m.group(0)[:100]}")
    assert not bad, "a build that one refused token can fail:\n" + "\n".join(bad)


def test_no_workflow_builds_from_a_moving_red_hat_tag() -> None:
    bad = [
        f"{where}: {line.strip()[:120]}"
        for where, block in _run_blocks()
        for line in block.splitlines()
        if re.search(r"FROM registry\.access\.redhat\.com/\S+:latest\b", line)
    ]
    assert not bad, "\n".join(bad)


def _helper(tmp_path: Path, fail_first: int, *args: str) -> tuple[int, str, int]:
    """Run the helper against a fake `docker` that fails its first `fail_first` pulls."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    count = tmp_path / "count"
    count.write_text("0")
    docker = bin_dir / "docker"
    docker.write_text(
        f'#!/usr/bin/env bash\nn=$(( $(cat "{count}") + 1 )); echo "$n" > "{count}"\n[ "$n" -gt {fail_first} ]\n'
    )
    docker.chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "CI_PULL_WAIT": "0"}
    out = subprocess.run(
        [BASH, str(ROOT / "scripts" / "ci_pull_base.sh"), *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=env,
        check=False,
    )
    return out.returncode, out.stdout + out.stderr, int(count.read_text())


def test_the_pull_helper_retries_a_refused_pull(tmp_path: Path) -> None:
    code, out, pulls = _helper(tmp_path, 2, "Containerfile")
    assert code == 0 and pulls == 3, out
    assert "attempt 3" in out and DIGEST.search(_default_base("Containerfile"))


def test_the_pull_helper_fails_after_its_last_attempt(tmp_path: Path) -> None:
    code, out, pulls = _helper(tmp_path, 99, "registry.access.redhat.com/ubi9/ubi-minimal@sha256:" + "0" * 64)
    assert code == 1 and pulls == 4, out
    assert "after 4 attempts" in out


def test_the_pull_helper_refuses_a_containerfile_with_no_default(tmp_path: Path) -> None:
    empty = tmp_path / "Containerfile"
    empty.write_text("FROM scratch\n")
    code, out, pulls = _helper(tmp_path, 0, str(empty))
    assert code == 1 and pulls == 0, out
