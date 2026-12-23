"""`kube-noob --help` says where to start (G545).

The top-level help listed 53 subcommands in one flat block, with no example and no word on what the exit codes
mean. GPT and Gemini, asked separately how a first-time user abandons a tool like this, both put "which of these do I
run?" first. The help now ends with a short "start here" block: five things a person comes to do, one command each,
copy-pasteable, and the exit codes in one line. Every command in it is parsed with the real parser here, so one that
is renamed or loses a flag fails this test instead of misleading a first-time user.
"""

from __future__ import annotations

import io
import re
import shlex
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from kube_noob import cli


def _help() -> str:
    out = io.StringIO()
    with redirect_stdout(out), pytest.raises(SystemExit) as done:
        cli.build_parser().parse_args(["--help"])
    assert done.value.code == 0
    return out.getvalue()


def test_the_help_ends_with_where_to_start_and_what_the_exit_codes_mean() -> None:
    text = _help()
    assert "start here" in text
    tail = text[text.index("start here") :]
    for wanted in ("demo", "verify", "gate", "collect", "posture contain", "drill", "exit codes"):
        assert wanted in tail, wanted
    # The legend says what each code means for the commands that use it, as AGENTS.md's table does.
    assert "5 undetermined" in tail and "never a pass" in tail


def test_every_command_in_start_here_parses_with_the_real_parser() -> None:
    commands = [line.strip() for line in cli.START_HERE.splitlines() if line.strip().startswith("kube-noob ")]
    assert len(commands) >= 6, commands
    parser = cli.build_parser()
    for command in commands:
        argv = shlex.split(command.replace('"$(cat export/collected-at)"', "2026-12-08T10:00:00Z").partition(" > ")[0])
        assert argv[0] == "kube-noob", command
        ns = parser.parse_args(argv[1:])
        assert ns.cmd, command


def test_the_block_keeps_its_line_breaks_and_carries_no_prompt_sign() -> None:
    """argparse rewraps an epilog unless told not to, and a `$ ` in front breaks a paste into a shell."""
    assert "$ kube-noob" not in cli.START_HERE
    text = _help()
    for line in cli.START_HERE.splitlines():
        if line.strip().startswith("kube-noob "):
            assert line.rstrip() in text, line


def _listed(text: str) -> list[str]:
    """The commands a help text lists, each with its description: two spaces, a name, and more spaces."""
    return re.findall(r"^    ([a-z][a-z-]+)(?: {2,}|$)", text.split("start here", maxsplit=1)[0], re.M)


def test_the_help_lists_the_few_commands_to_know_first_and_says_where_the_rest_are() -> None:
    """55 commands in one block hid the ones a person needs (G611)."""
    text = _help()
    assert _listed(text) == list(cli.FIRST_COMMANDS)
    assert "kube-noob --help-all" in text and "must-gather" not in text


def test_help_all_lists_every_command_the_parser_has(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as done:
        cli.main(["--help-all"])
    assert done.value.code == 0
    parser = cli.build_parser()
    every = next(a.choices for a in parser._actions if a.dest == "cmd")
    assert every is not None and len(every) > 50
    assert set(_listed(capsys.readouterr().out)) == set(every)


def test_a_command_the_short_help_leaves_out_still_works(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as done:
        cli.main(["must-gather", "--help"])
    assert done.value.code == 0 and "must-gather" in capsys.readouterr().out


def test_the_readme_opens_with_the_check_before_a_change() -> None:
    """The first block a reader copies: every line parses, and it holds nothing the last release lacks (G612)."""
    text = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    first = text.split("```bash\n", 1)[1].split("```", 1)[0].splitlines()
    assert first[0] == "kube-noob hook install --claude-code --user --write"
    parser = cli.build_parser()
    assert [parser.parse_args(shlex.split(line)[1:]).cmd for line in first] == ["hook", "verify"]
    lead = " ".join(text.split("```bash\n", 1)[0].split())
    assert 'allow, deny or "I can\'t tell"' in lead
    assert "can get round a hook" in " ".join(text.split())
