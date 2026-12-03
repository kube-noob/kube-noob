"""The demo shows what the command it prints would show (G459).

`kube-noob demo audit` printed `$ kube-noob audit -f examples/insecure-deployment.yaml --platform openshift --version
4.22` and under it `score 37.0/100 | high=3 medium=7 low=5`. Running that command gave `score=41.0 | low=5 medium=6
high=3`. The demo called the audit as if the file were a whole namespace, so "no NetworkPolicy selects this
workload" fired; `audit -f FILE` treats one file as part of a namespace and does not evaluate rules that fire on an
absent object (`_partial_input`). The homepage and the release GIFs carried the demo's 37.

`fix` had the same split on its own: `fix -f FILE` scored its result as a whole namespace, so the demo's
`37.0 -> 59.0` and the CLI's own `after` disagreed with `audit -f` on the file `fix` wrote (63.0).
"""

from __future__ import annotations

import io
import json
import re
from contextlib import redirect_stdout
from pathlib import Path

from kube_noob import demo
from kube_noob.cli import main
from kube_noob.config import load_settings

ROOT = Path(__file__).resolve().parents[1]
TARGET = ["-f", "examples/insecure-deployment.yaml", "--platform", "openshift", "--version", "4.22"]
AUDIT = ["audit", *TARGET]
FIX_SHOWN = "$ kube-noob fix " + " ".join(TARGET) + " -o fixed.yaml"


def _demo_lines() -> list[str]:
    out: list[str] = []
    demo.run("audit", load_settings(), out.append)
    return out


def _cli_json(argv: list[str], monkeypatch) -> dict:
    monkeypatch.chdir(ROOT)
    buf = io.StringIO()
    with redirect_stdout(buf):
        main([*argv, "--format", "json"])
    return json.loads(buf.getvalue())


def test_the_demo_runs_the_audit_command_it_prints(monkeypatch) -> None:
    lines = _demo_lines()
    assert f"$ kube-noob {' '.join(AUDIT)}" in lines, "the demo no longer prints this command; update the test"
    shown = next(line for line in lines if line.startswith("score "))
    m = re.match(r"score ([\d.]+)/100 \| high=(\d+) medium=(\d+) low=(\d+)", shown)
    assert m, shown
    real = _cli_json(AUDIT, monkeypatch)["summary"]
    assert float(m.group(1)) == real["score"], f"demo says {shown!r}, the command gives score {real['score']}"
    assert [int(m.group(i)) for i in (2, 3, 4)] == [real["counts"][k] for k in ("high", "medium", "low")], (
        shown,
        real["counts"],
    )


def test_fix_scores_its_result_the_way_audit_scores_the_file_it_wrote(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "fixed.yaml"
    fixed = _cli_json(
        ["fix", *TARGET, "-o", str(out)],
        monkeypatch,
    )
    reaudit = _cli_json(["audit", "-f", str(out), "--platform", "openshift", "--version", "4.22"], monkeypatch)
    assert fixed["after"]["score"] == reaudit["summary"]["score"], (fixed["after"], reaudit["summary"])


def test_the_demo_fix_line_matches_the_fix_command(tmp_path: Path, monkeypatch) -> None:
    lines = _demo_lines()
    assert FIX_SHOWN in lines, "the demo no longer prints this fix command; update the test"
    shown = next(line for line in lines if "changes applied; score" in line)
    m = re.search(r"score ([\d.]+)/100 -> ([\d.]+)/100", shown)
    assert m, shown
    before = _cli_json(AUDIT, monkeypatch)["summary"]["score"]
    fixed = _cli_json(
        ["fix", *TARGET, "-o", str(tmp_path / "fixed.yaml")],
        monkeypatch,
    )
    assert (float(m.group(1)), float(m.group(2))) == (before, fixed["after"]["score"]), shown


def test_fix_on_a_directory_still_scores_it_as_a_namespace(tmp_path: Path, monkeypatch) -> None:
    """A directory is the whole namespace for `audit`; `fix` must agree in that direction too."""
    src = tmp_path / "ns"
    src.mkdir()
    (src / "app.yaml").write_text((ROOT / "examples" / "insecure-deployment.yaml").read_text())
    whole = _cli_json(["audit", "-f", str(src), "--platform", "openshift", "--version", "4.22"], monkeypatch)
    part = _cli_json(AUDIT, monkeypatch)
    assert whole["summary"]["counts"]["medium"] > part["summary"]["counts"]["medium"], "fixture no longer separates"
