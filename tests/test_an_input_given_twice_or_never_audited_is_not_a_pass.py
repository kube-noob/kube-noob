"""Two ways an audit read less than it was given and still said clean (G461, from a red team on main at 31103a5).

- `audit -f app.yaml -f cm.yaml` exited 0 with score 100: argparse keeps the last of a repeated single-value option,
  so the privileged Pod in app.yaml was never read. `fix -f app.yaml -f cm.yaml -o out.yaml` wrote the ConfigMap
  alone and exited 0. `gate`, `verify` and `validate-test` take `-f` as a list and read every file; the commands
  that take one file now refuse a second (exit 2) instead of dropping the first.
- The MCP/REST `audit_manifests` tool with `stages: ["validate"]` (or `[]`, or `["red-team"]`) returned score 100.0,
  every count 0 and no verdict on a privileged Pod: no audit rule ran, and the report said so nowhere a reader
  checks. A run without the audit stage now has `verdict: undetermined`, so its score is null and `audit` exits 1.
  Narrowing the other stages (no red-team, no calibrate) still keeps the number, as `Report.undetermined` intends.
"""

from __future__ import annotations

import argparse
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from kube_noob import toolkit as tk
from kube_noob.cli import build_parser, main
from kube_noob.config import load_settings
from kube_noob.receipt import audit_exit_code

PRIVILEGED = (
    "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
    "spec:\n  containers: [{name: c, image: nginx, securityContext: {privileged: true}}]\n"
)
CONFIGMAP = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {a: b}\n"


@pytest.fixture
def two(tmp_path: Path) -> tuple[Path, Path]:
    app, cm = tmp_path / "app.yaml", tmp_path / "cm.yaml"
    app.write_text(PRIVILEGED)
    cm.write_text(CONFIGMAP)
    return app, cm


def _run(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as e:
            code = int(e.code or 0)
    return code, out.getvalue() + err.getvalue()


@pytest.mark.parametrize("command", ["audit", "fix", "ksi", "validate"])
def test_a_second_file_is_refused_not_swapped_for_the_first(two: tuple[Path, Path], command: str) -> None:
    app, cm = two
    code, out = _run([command, "-f", str(app), "-f", str(cm)])
    assert code == 2, f"{command} -f A -f B exited {code}: the first file was dropped\n{out}"
    assert "-f" in out and "more than once" in out, out


def test_every_single_file_option_refuses_a_repeat() -> None:
    """Any subcommand that stores one `-f` refuses a second: none is left keeping the last silently."""
    singles: list[str] = []
    seen = 0

    def walk(parser: argparse.ArgumentParser) -> None:
        nonlocal seen
        for action in parser._actions:
            if "-f" in action.option_strings and action.nargs is None and action.const is None:
                if type(action) is argparse._StoreAction:
                    singles.append(f"{parser.prog}: {action.option_strings}")
                elif type(action).__name__ == "_OneFile":
                    seen += 1
            if isinstance(action, argparse._SubParsersAction):
                for sub in dict.fromkeys(action.choices.values()):
                    walk(sub)

    walk(build_parser())
    assert not singles, "a single-value -f that keeps the last silently:\n" + "\n".join(singles)
    assert seen >= 8, f"only {seen} single-value -f options found; the walk no longer reaches them"


def test_one_file_still_works(two: tuple[Path, Path]) -> None:
    app, _ = two
    code, out = _run(["audit", "-f", str(app), "--format", "json"])
    assert code == 1 and json.loads(out)["summary"]["counts"]["critical"] >= 1, out


def _audit(stages: list[str] | None) -> dict:
    kit = tk.Toolkit(load_settings())
    kw: dict = {"manifests": PRIVILEGED, "platform": "kubernetes"}
    if stages is not None:
        kw["stages"] = stages
    return kit.audit(tk.AuditIn(**kw))


@pytest.mark.parametrize("stages", [["validate"], [], ["red-team"], ["calibrate"], ["validate", "red-team"]])
def test_a_run_without_the_audit_stage_is_not_a_verdict(stages: list[str]) -> None:
    rep = _audit(stages)
    s = rep["summary"]
    assert s.get("verdict") == "undetermined", (stages, s)
    assert s["score"] is None, (stages, s)
    assert "audit" in s["verdictReason"] and "stage" in s["verdictReason"], s["verdictReason"]
    assert audit_exit_code(rep, "high") == 1, f"stages={stages} exits 0 on a privileged Pod"


@pytest.mark.parametrize("stages", [None, ["validate", "audit"], ["audit", "calibrate"]])
def test_a_run_with_the_audit_stage_keeps_its_number(stages: list[str] | None) -> None:
    s = _audit(stages)["summary"]
    assert s.get("verdict") != "undetermined" and s["score"] is not None, (stages, s)
