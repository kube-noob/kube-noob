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

A red team on 31103a5 found the checks weaker than they read (G460): the KN-B001 test read `id` where findings carry
`ruleId`, so it passed with KN-B001 firing; the build test knew only `docker build`, so `docker buildx build`,
`podman build` and `docker/build-push-action` went unchecked, and it accepted a pull of one file before a build of
another; the helper pulled the FIRST `ARG BASE_IMAGE`, where Docker and KN-B001 use the last, and kept a CRLF `\r` or
quotes in the reference; and the seed image was built from the Containerfile default indefinitely while the release
and db images resolve a fresh digest, by an `imagetools inspect` with no retry.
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


#: An `ARG BASE_IMAGE=` default as Docker reads it: any case, any indentation, optional quotes, CRLF or LF.
_ARG_BASE = re.compile(r"""(?im)^[ \t]*ARG[ \t]+BASE_IMAGE=["']?([^\s"']+)["']?[ \t]*\r?$""")


def _default_base(name: str) -> str:
    found = _ARG_BASE.findall((ROOT / name).read_text())
    assert found, f"{name} no longer declares a BASE_IMAGE default"
    return found[-1]  # the last one wins, for Docker and for KN-B001


@pytest.mark.parametrize("name", CONTAINERFILES)
def test_each_containerfile_declares_its_base_once(name: str) -> None:
    assert len(_ARG_BASE.findall((ROOT / name).read_text())) == 1, f"{name} declares BASE_IMAGE more than once"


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
    fired = [f for f in report["findings"] if f["ruleId"] == "KN-B001"]
    assert not fired, f"KN-B001 fires on kube-noob's own {name}: {fired}"


def test_the_kn_b001_check_above_can_fail(tmp_path: Path) -> None:
    """The check read `id`, which findings do not carry, so it passed with KN-B001 firing (G460)."""
    moved = tmp_path / "Containerfile"
    moved.write_text((ROOT / "Containerfile").read_text().replace(_default_base("Containerfile"), _MOVING))
    report = json.loads(
        subprocess.run(
            [sys.executable, "-m", "kube_noob", "build", "audit", "-f", str(moved), "--format", "json"],
            capture_output=True,
            text=True,
            cwd=ROOT,
            check=False,
        ).stdout
    )
    assert [f for f in report["findings"] if f["ruleId"] == "KN-B001"], "KN-B001 no longer fires on a :latest base"


_MOVING = "registry.access.redhat.com/ubi9/python-312:latest"


def _run_blocks() -> list[tuple[str, str]]:
    blocks = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        blocks += [(wf.name, b) for b in re.split(r"\n\s*- (?:name|run|uses):", wf.read_text())]
    blocks += [(p.name, p.read_text()) for p in sorted((ROOT / "scripts").glob("e2e_*.sh"))]
    return blocks


#: Every way the repo might build an image from a shell line (G460: only `docker build` was matched).
_BUILD = re.compile(r"\b(?:docker|podman|buildah)[ \t]+(?:buildx[ \t]+|image[ \t]+)?(?:build|bud)\b[^\n]*")


def _built_file(line: str) -> str | None:
    m = re.search(r"(?:-f|--file)[ \t=]+[\"']?([^\s\"']+)", line)
    return m.group(1).rsplit("/", 1)[-1] if m else None


def test_every_build_from_a_red_hat_base_pulls_that_base_with_retries_first() -> None:
    bad = []
    for where, block in _run_blocks():
        for m in _BUILD.finditer(block):
            before = block[: m.start()]
            built = _built_file(m.group(0))
            builds_red_hat = "Containerfile" in m.group(0) or bool(_RED_HAT_BASE.search(before))
            if not builds_red_hat:
                continue
            pulls = re.findall(r"ci_pull_base\.sh[^\n]*", before)
            if not pulls:
                bad.append(f"{where}: no retried pull before {m.group(0)[:90]}")
            elif built and built.startswith("Containerfile") and not any(built in p.split() or "$" in p for p in pulls):
                bad.append(f"{where}: pulls {pulls[-1][:60]!r} but builds {built}")
    assert not bad, "a build that one refused token can fail:\n" + "\n".join(bad)


def _action_steps() -> list[tuple[str, str]]:
    steps = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        steps += [(wf.name, s) for s in re.split(r"\n\s*- (?=name:|uses:|id:|run:)", wf.read_text())]
    return steps


def _file_line(step: str) -> str:
    m = re.search(r"file:[^\n]*", step)
    return m.group(0) if m else "?"


def test_every_build_action_from_a_containerfile_gets_a_freshly_resolved_base() -> None:
    """`docker/build-push-action` builds in a BuildKit container that does not see a local pull; it must be handed
    the digest the workflow resolved, never the Containerfile's pinned default."""
    bad = [
        f"{where}: {_file_line(s)}"
        for where, s in _action_steps()
        if "docker/build-push-action" in s and re.search(r"file:\s*Containerfile", s)
        if "BASE_IMAGE=${{ steps.base.outputs.ref }}" not in s
    ]
    assert not bad, "\n".join(bad)


def test_every_digest_is_resolved_through_the_retrying_helper() -> None:
    bad = [
        f"{where}: {line.strip()[:100]}"
        for where, block in _run_blocks()
        for line in block.splitlines()
        if "imagetools inspect" in line and "ci_pull_base.sh" not in line
    ]
    assert not bad, "an unretried digest lookup fails on one refused token:\n" + "\n".join(bad)


def test_the_published_seed_image_resolves_its_base_like_the_others() -> None:
    text = (ROOT / ".github" / "workflows" / "jira-db-image.yml").read_text()
    assert "ci_pull_base.sh --resolve" in text, "the seed image is built from the Containerfile default forever"
    assert '--build-arg "BASE_IMAGE=${base}"' in text


def test_no_workflow_builds_from_a_moving_red_hat_tag() -> None:
    bad = [
        f"{where}: {line.strip()[:120]}"
        for where, block in _run_blocks()
        for line in block.splitlines()
        if re.search(r"FROM registry\.access\.redhat\.com/\S+:latest\b", line)
    ]
    assert not bad, "\n".join(bad)


def _helper(tmp_path: Path, fail_first: int, *args: str, digest: str = "sha256:" + "a" * 64) -> tuple[int, str, int]:
    """Run the helper against a fake `docker` that fails its first `fail_first` calls; `imagetools inspect` prints
    a manifest whose digest is `digest`."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    count = tmp_path / "count"
    count.write_text("0")
    docker = bin_dir / "docker"
    docker.write_text(
        "#!/usr/bin/env bash\n"
        f'n=$(( $(cat "{count}") + 1 )); echo "$n" > "{count}"\n'
        f'[ "$n" -gt {fail_first} ] || exit 1\n'
        f'case "$*" in *"imagetools inspect"*) printf \'{{"digest":"{digest}"}}\';; esac\n'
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


def test_the_pull_helper_asks_a_second_mirror_for_an_official_image(tmp_path: Path) -> None:
    code, out, calls = _helper(tmp_path, 1, "public.ecr.aws/docker/library/debian:13-slim")
    assert code == 0 and calls == 3, out  # refused, pulled from the other mirror, tagged
    assert "asking for mirror.gcr.io/library/debian:13-slim" in out and "attempt 1" in out


def test_the_pull_helper_asks_no_second_mirror_for_a_digest(tmp_path: Path) -> None:
    code, out, calls = _helper(tmp_path, 99, "public.ecr.aws/docker/library/debian@sha256:" + "0" * 64)
    assert code == 1 and calls == 4 and "mirror.gcr.io" not in out, "a tag cannot stand for a digest"


def test_the_pull_helper_fails_after_its_last_attempt(tmp_path: Path) -> None:
    code, out, pulls = _helper(tmp_path, 99, "registry.access.redhat.com/ubi9/ubi-minimal@sha256:" + "0" * 64)
    assert code == 1 and pulls == 4, out
    assert "after 4 attempts" in out


@pytest.mark.parametrize(
    "text",
    [
        "ARG BASE_IMAGE=registry.example/old:latest\nARG BASE_IMAGE=registry.example/new@sha256:" + "1" * 64 + "\n",
        "ARG BASE_IMAGE=registry.example/new@sha256:" + "1" * 64 + "\r\nFROM ${BASE_IMAGE}\r\n",
        'ARG BASE_IMAGE="registry.example/new@sha256:' + "1" * 64 + '"\n',
        "  arg BASE_IMAGE=registry.example/new@sha256:" + "1" * 64 + "\n",
    ],
    ids=["last-wins", "crlf", "quoted", "indented-lowercase"],
)
def test_the_pull_helper_reads_the_default_the_way_docker_does(tmp_path: Path, text: str) -> None:
    cf = tmp_path / "Containerfile"
    cf.write_bytes(text.encode())
    code, out, pulls = _helper(tmp_path, 0, str(cf))
    assert code == 0 and pulls == 1, out
    assert "pulled registry.example/new@sha256:" + "1" * 64 + " " in out, out


def test_the_helper_resolves_a_tag_to_a_digest_with_retries(tmp_path: Path) -> None:
    code, out, calls = _helper(tmp_path, 2, "--resolve", "registry.example/ubi9/python-312:latest")
    assert code == 0 and calls == 3, out
    assert "registry.example/ubi9/python-312@sha256:" + "a" * 64 in out.splitlines(), out


def test_the_helper_refuses_to_resolve_to_anything_but_a_digest(tmp_path: Path) -> None:
    code, out, _ = _helper(tmp_path, 0, "--resolve", "registry.example/ubi9/python-312:latest", digest="null")
    assert code == 1, out


def test_the_pull_helper_refuses_a_containerfile_with_no_default(tmp_path: Path) -> None:
    empty = tmp_path / "Containerfile"
    empty.write_text("FROM scratch\n")
    code, out, pulls = _helper(tmp_path, 0, str(empty))
    assert code == 1 and pulls == 0, out
