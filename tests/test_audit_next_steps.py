"""The audit's text view ends with what to run next, and every command it names runs (G555).

GPT and Gemini, asked separately how kube-noob could be easier to use, both said a first-time reader is left at the
end of a long report with no next command (`claude/kube-noob-gpt-gemini-functional-feedback-2026-12-19.md`, item 6).
The text view of `kube-noob audit` now ends with a `next:` block chosen from the verdict it just printed:

- findings listed: `kube-noob explain <the first one's rule>`, and for a file or directory, `kube-noob fix` writing
  the mechanical fixes to a new file;
- exit 0: `kube-noob gate` on the same input, the same check in CI;
- undetermined: the objects nobody read, and the two honest ways forward (pass them in a form the rules read, or
  accept each with an owner and an expiry). No command there, because none makes an unread object read.

Every command is parsed by the real parser, the fix command is run and does what its line says, the block is in the
text view only, and a path that cannot be typed back safely is not printed as one.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

from kube_noob import cli

ROOT = Path(__file__).resolve().parents[1]
INSECURE = "examples/insecure-deployment.yaml"
CLEAN = "tests/fixtures/mechanism/deploy/complete"
#: kube-noob keeps a learning file under $HOME; these runs keep theirs out of the repository.
HOME = tempfile.mkdtemp(prefix="kn-next-")
ENV = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin", "HOME": HOME, "KUBE_NOOB_LEARNING_ENABLED": "false"}


def _audit(*args: str, cwd: Path = ROOT, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "kube_noob", "audit", *args],
        cwd=cwd,
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env=ENV,
    )


def _block(out: str) -> list[str]:
    lines = out.splitlines()
    assert "next:" in lines, out[-2000:]
    return lines[lines.index("next:") + 1 :]


def _commands(block: list[str]) -> list[str]:
    return [line.strip() for line in block if line.startswith("    kube-noob ")]


def test_an_audit_with_findings_ends_with_explain_and_fix_for_the_first_finding() -> None:
    run = _audit("-f", INSECURE)
    assert run.returncode == 1
    first = next(
        m.group(1) for line in run.stdout.splitlines() if (m := re.match(r"\[[A-Z ]+\] (KN-[A-Z]+\d+) ", line))
    )
    assert _commands(_block(run.stdout)) == [
        f"kube-noob explain {first}",
        f"kube-noob fix -f {INSECURE} -o kube-noob-fixed.yaml",
    ]
    assert run.stdout.rstrip().splitlines()[-1].strip() == f"kube-noob fix -f {INSECURE} -o kube-noob-fixed.yaml"


def test_a_clean_audit_ends_with_the_same_check_as_a_ci_gate() -> None:
    run = _audit("-f", CLEAN, "--fail-on", "high")
    assert run.returncode == 0
    commands = _commands(_block(run.stdout))
    assert commands[-1] == f"kube-noob gate -f {CLEAN}"


def test_every_command_the_block_names_parses_with_the_real_parser() -> None:
    parser = cli.build_parser()
    seen = []
    for args in (("-f", INSECURE), ("-f", CLEAN)):
        for command in _commands(_block(_audit(*args).stdout)):
            argv = shlex.split(command)
            assert argv[0] == "kube-noob"
            parser.parse_args(argv[1:])
            seen.append(argv[1])
    assert set(seen) == {"explain", "fix", "gate"}


def test_the_fix_line_writes_a_new_file_and_leaves_the_input_alone(tmp_path: Path) -> None:
    shutil.copy(ROOT / INSECURE, tmp_path / "app.yaml")
    before = (tmp_path / "app.yaml").read_bytes()
    run = _audit("-f", "app.yaml", cwd=tmp_path)
    fix = next(c for c in _commands(_block(run.stdout)) if c.startswith("kube-noob fix"))
    argv = shlex.split(fix)
    assert argv == ["kube-noob", "fix", "-f", "app.yaml", "-o", "kube-noob-fixed.yaml"]
    done = subprocess.run(
        [sys.executable, "-m", "kube_noob", *argv[1:]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        env=ENV,
    )
    assert done.returncode in (0, 1), done.stderr
    assert (tmp_path / "app.yaml").read_bytes() == before
    fixed = [d for d in yaml.safe_load_all((tmp_path / "kube-noob-fixed.yaml").read_text("utf-8")) if d]
    original = [d for d in yaml.safe_load_all(before.decode("utf-8")) if d]
    assert [d["kind"] for d in fixed] == [d["kind"] for d in original]
    again = _audit("--format", "json", "-f", "kube-noob-fixed.yaml", cwd=tmp_path)
    first = json.loads(_audit("--format", "json", "-f", "app.yaml", cwd=tmp_path).stdout)
    assert len(json.loads(again.stdout)["findings"]) < len(first["findings"])


def test_the_explain_line_names_a_rule_explain_knows() -> None:
    command = _commands(_block(_audit("-f", INSECURE).stdout))[0]
    rule = shlex.split(command)[2]
    explained = subprocess.run(
        [sys.executable, "-m", "kube_noob", "explain", rule],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env=ENV,
    )
    assert explained.returncode == 0 and rule in explained.stdout


@pytest.mark.parametrize("fmt", ["json", "yaml", "sarif"])
def test_the_block_is_in_the_text_view_only(fmt: str) -> None:
    run = _audit("--format", fmt, "-f", INSECURE)
    assert "next:" not in run.stdout.splitlines()
    assert "kube-noob-fixed.yaml" not in run.stdout


def test_stdin_gets_explain_and_no_fix_line_that_names_a_file_nobody_has() -> None:
    run = _audit("-f", "-", stdin=(ROOT / INSECURE).read_text("utf-8"))
    commands = _commands(_block(run.stdout))
    assert len(commands) == 1 and commands[0].startswith("kube-noob explain KN-")


def test_a_path_with_a_space_is_quoted_so_it_can_be_pasted(tmp_path: Path) -> None:
    (tmp_path / "my app").mkdir()
    shutil.copy(ROOT / INSECURE, tmp_path / "my app" / "app.yaml")
    run = _audit("-f", "my app/app.yaml", cwd=tmp_path)
    fix = next(c for c in _commands(_block(run.stdout)) if c.startswith("kube-noob fix"))
    assert shlex.split(fix)[3] == "my app/app.yaml"


def test_a_path_that_cannot_be_shown_as_typed_is_not_printed_as_a_command(tmp_path: Path) -> None:
    """A path is the caller's text. One with a control character cannot be pasted back as printed, and printed raw it
    could rewrite the terminal line, so the fix line names no path and says why."""
    odd = "app\x1b[2K.yaml"
    shutil.copy(ROOT / INSECURE, tmp_path / odd)
    run = _audit("-f", odd, cwd=tmp_path)
    block = _block(run.stdout)
    assert "\x1b" not in run.stdout
    assert [c for c in _commands(block) if c.startswith("kube-noob fix")] == []
    assert any("cannot be typed back" in line for line in block)


def test_an_undetermined_audit_says_what_was_not_read_and_names_no_command_that_pretends_to_fix_it(
    tmp_path: Path,
) -> None:
    text = (ROOT / INSECURE).read_text("utf-8")
    rollout = text.replace("apiVersion: apps/v1", "apiVersion: argoproj.io/v1alpha1").replace(
        "kind: Deployment", "kind: Rollout"
    )
    (tmp_path / "rollout.yaml").write_text(rollout, encoding="utf-8")
    run = _audit("--format", "json", "-f", "rollout.yaml", cwd=tmp_path)
    assert json.loads(run.stdout)["summary"]["verdict"] == "undetermined"
    block = _block(_audit("-f", "rollout.yaml", cwd=tmp_path).stdout)
    assert any("not audited" in line for line in block)
    assert any("notAudited" in line and "--exceptions" in line for line in block)
    assert not [c for c in _commands(block) if c.startswith("kube-noob gate")]
