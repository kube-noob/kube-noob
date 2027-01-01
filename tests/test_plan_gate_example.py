"""`examples/plan-gate`: the workflow a reader copies does what its page says (idea 36)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.cli import main

HERE = Path(__file__).resolve().parents[1] / "examples" / "plan-gate"
WORKFLOW = yaml.safe_load((HERE / "plan-gate.yml").read_text(encoding="utf-8"))
STEP = WORKFLOW["jobs"]["plan"]["steps"][-1]


@pytest.mark.parametrize(("change", "code"), [("passes", 0), ("fails", 1)])
def test_the_two_changes(change: str, code: int, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    monkeypatch.chdir(HERE)
    assert main(["plan", "-f", "cluster.yaml", "--complete", f"kubectl -n shop apply -f {change}"]) == code
    said = capsys.readouterr().out
    shown = re.search(r"```text\n(.*?)```", (HERE / "README.md").read_text(encoding="utf-8"), re.DOTALL)
    assert shown is not None and (shown[1] in said) is (change == "fails"), "the page shows what the command prints"


def _run(tmp_path: Path, answer: int, **env: str) -> tuple[int, str, str]:
    """The step's own script, with a kube-noob that gives one answer."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    stub = bin_ / "kube-noob"
    lines = [f"#!{sys.executable}", "import os, sys", 'print("asked:", *sys.argv[1:])',
             'print("mode:", oct(os.stat(os.environ["KUBECONFIG"]).st_mode)[-3:])',
             f"sys.exit({answer})", ""]  # fmt: skip
    stub.write_text("\n".join(lines), encoding="utf-8")
    stub.chmod(0o755)
    held = {"PATH": f"{bin_}:{os.environ['PATH']}", "RUNNER_TEMP": str(tmp_path), "KUBECONFIG_READER": "token: hunter2",
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"), **WORKFLOW["env"], **env}  # fmt: skip
    p = subprocess.run([shutil.which("bash") or "/bin/bash", "-e", "-o", "pipefail", "-c", STEP["run"]], env=held,
                       capture_output=True, text=True, timeout=60, check=False)  # fmt: skip
    summary = tmp_path / "summary"
    return p.returncode, p.stdout, summary.read_text(encoding="utf-8") if summary.exists() else ""


@pytest.mark.parametrize(
    ("answer", "unknown", "code", "says"),
    [(0, "warn", 0, "nothing that runs is lost"), (1, "warn", 1, "breaks something"), (5, "warn", 0, "::warning"),
     (5, "fail", 1, "::warning"), (2, "warn", 1, "could not answer (exit 2)"), (4, "warn", 1, "could not answer")],
)  # fmt: skip
def test_what_the_workflow_makes_of_each_answer(
    tmp_path: Path, answer: int, unknown: str, code: int, says: str
) -> None:
    got, out, summary = _run(tmp_path, answer, UNKNOWN=unknown)
    assert got == code and says in out
    assert "asked: --cluster-enabled plan kubectl -n shop apply -f k8s/" in summary and "mode: 600" in summary
    assert "hunter2" not in out + summary


def test_without_the_secret_nothing_passes(tmp_path: Path) -> None:
    code, out, summary = _run(tmp_path, 0, KUBECONFIG_READER="")
    assert code == 1 and "nothing was checked" in out and not summary


def test_the_workflow_runs_with_no_more_than_it_needs() -> None:
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert set(WORKFLOW[True]) == {"pull_request"}, "`on:` reads as true; never pull_request_target"
    ours = (HERE.parents[1] / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for step in WORKFLOW["jobs"]["plan"]["steps"]:
        assert "uses" not in step or step["uses"] in ours, "the pins move with CI's"


def test_the_account_may_list_what_plan_reads_and_nothing_else() -> None:
    page = (HERE.parents[1] / "docs" / "permissions.md").read_text(encoding="utf-8")
    row = next(x for x in page.splitlines() if x.startswith("| `plan` |"))
    reads = {("" if g == "core" else g, r) for g, held in re.findall(r"\*\*([^*]+)\*\*: ([^;|]+)", row)
             for r in re.findall(r"`([a-z]+)`", held)}  # fmt: skip
    role = next(d for d in yaml.safe_load_all((HERE / "reader.yaml").read_text(encoding="utf-8"))
                if d["kind"] == "ClusterRole")  # fmt: skip
    may = {(g, r) for rule in role["rules"] for g in rule["apiGroups"] for r in rule["resources"]}
    # Their content would be in reach of the token. Without them a new name is not determined (kube_noob.starts).
    assert may - reads <= {("", "nodes"), ("", "persistentvolumes")} and reads - may == {("", "configmaps")}
    assert {v for rule in role["rules"] for v in rule["verbs"]} == {"list"}
    assert not may & {("", "secrets"), ("", "configmaps")}
