"""`posture contain` has its own budgets, and every one of them refuses rather than answers in part (G524).

It read under the parser's 1,000-object cap that every command shares, so a whole-cluster review -- OpenShift's
ClusterRoles alone exceed it -- was refused. It now reads up to ``budget.DEFAULT_MAX_OBJECTS`` (``--max-objects``
up to ``MAX_OBJECTS_CEILING``), with a YAML node budget scaled to match, the command line's byte cap, and a time
budget (``--time-budget``) checked between phases and per object. Whatever runs out, the run exits 4 with one
line that names the budget, the limit and what was observed, and writes nothing: no report in any format, no
--fix file, no receipt. An exhausted budget is never a verdict on the part that fitted.

The negative control comes first: every other command keeps the caps it had.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import attack_paths, cli, drift, limits, yamlio
from kube_noob.config import load_settings
from kube_noob.containment import budget, inpod, remedy
from kube_noob.errors import BudgetExceeded, ManifestError
from kube_noob.toolkit import ContainmentIn, Toolkit
from tests.test_containment_sideways import BASE, _dep

Doc = dict[str, Any]
RENDERERS = [
    ["--format", "text"],
    ["--format", "json"],
    ["--format", "yaml"],
    ["--format", "html"],
    ["--format", "sarif"],
    ["--oscal", "--format", "json"],
]


def _bundle(n: int) -> list[Doc]:
    """``n`` objects: one workload with what it needs to be judged, and ConfigMaps to make up the count."""
    head = [_dep(), *BASE]
    fill = [
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": f"c{i}", "namespace": "shop"}}
        for i in range(n - len(head))
    ]
    return [*head, *fill]


def _write(tmp_path: Path, docs: list[Doc], name: str = "in.yaml", as_list: bool = False) -> Path:
    path = tmp_path / name
    if as_list:
        path.write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "List", "items": docs}), encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return path


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


# --- the negative control: the other commands' caps did not move ---


def test_the_shared_caps_are_unchanged() -> None:
    assert yamlio.MAX_DOCUMENTS == 1000 and yamlio.MAX_NODE_VISITS == 500_000
    assert limits.MAX_LOCAL_BYTES == 16_000_000 and limits.MAX_REQUEST_CHARS == 1_000_000
    assert attack_paths.MAX_OBJECTS == 50_000 and drift.MAX_OBJECTS == 50_000
    # The ceiling is the attack-path inventory's cap, which every containment reader is built on.
    assert budget.MAX_OBJECTS_CEILING == attack_paths.MAX_OBJECTS


@pytest.mark.parametrize("command", [["audit"], ["gate"], ["posture", "scan"]])
def test_every_other_command_still_refuses_1001_objects(command: list[str], tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(1001))
    code, _, err = _run([*command, "-f", str(path)])
    assert code == 4 and "More than 1000 YAML documents; split the input." in err, (command, code, err[-300:])
    assert "budget" not in err


def test_contains_budget_does_not_leak_into_the_next_parse(tmp_path: Path) -> None:
    """The budget is a ContextVar for the length of one run: after it (and after a refusal) the parser's cap is back."""
    path = _write(tmp_path, _bundle(30))
    assert _run(["posture", "contain", "-f", str(path), "--max-objects", "10"])[0] == 4
    assert limits.current_budget() is None
    with pytest.raises(ManifestError, match=r"More than 1000 YAML documents"):
        yamlio.load_documents(yaml.safe_dump_all(_bundle(1001)))


# --- the object budget ---


def test_1001_objects_are_now_reviewed(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(1001))
    code, out, err = _run(["posture", "contain", "-f", str(path), "--format", "json"])
    report = json.loads(out)
    assert code == report["exitCode"] and report["verdict"] in {"contained", "not-contained", "undetermined"}, err
    assert any(w["workload"] == "Deployment/shop/web" for w in report["workloads"])


@pytest.mark.parametrize("as_list", [False, True], ids=["documents", "one-list"])
@pytest.mark.parametrize("fmt", RENDERERS, ids=lambda f: "-".join(f).replace("--", ""))
def test_one_over_the_default_is_refused_with_no_verdict_in_any_renderer(
    fmt: list[str], as_list: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default is read at the call: lowered here so the test does not parse 20,000 objects."""
    monkeypatch.setattr(budget, "DEFAULT_MAX_OBJECTS", 40)
    path = _write(tmp_path, _bundle(41), as_list=as_list)
    code, out, err = _run(["posture", "contain", "-f", str(path), *fmt])
    assert code == 4 and out == "", (code, out[:300])
    assert "object budget exceeded, limit 40 objects, observed at least 41" in err
    assert "no verdict is given" in err and "--max-objects" in err
    for word in ("contained", "undetermined", 'verdict":', "results"):
        assert word not in out


def test_at_the_limit_is_reviewed_and_one_over_is_not(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(40))
    assert _run(["posture", "contain", "-f", str(path), "--max-objects", "40", "--format", "json"])[0] in {0, 1, 5}
    code, out, err = _run(["posture", "contain", "-f", str(path), "--max-objects", "39"])
    assert code == 4 and out == "" and "limit 39 objects, observed at least 40" in err


def test_a_refusal_writes_no_fix_file_and_no_receipt(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(41))
    fix, receipt = tmp_path / "fixed.yaml", tmp_path / "r.json"
    code, out, _ = _run(
        ["posture", "contain", "-f", str(path), "--max-objects", "40", "--fix", str(fix), "--receipt", str(receipt)]
    )
    assert code == 4 and out == "" and not fix.exists() and not receipt.exists()


@pytest.mark.parametrize(
    ("flags", "said"),
    [
        (["--max-objects", "50001"], "--max-objects is 50,001; it is at least 1 and at most 50,000"),
        (["--max-objects", "0"], "--max-objects is 0"),
        (["--time-budget", "3601"], "--time-budget is 3601 s"),
        (["--time-budget", "0"], "--time-budget is 0 s"),
    ],
)
def test_a_budget_outside_its_range_is_a_usage_error_before_anything_is_read(flags: list[str], said: str) -> None:
    code, out, err = _run(["posture", "contain", "-f", "no-such-file.yaml", *flags])
    assert code == 2 and out == "" and said in err, err


def test_the_ceiling_itself_is_accepted(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(12))
    code, out, _ = _run(["posture", "contain", "-f", str(path), "--max-objects", "50000", "--time-budget", "3600"])
    assert code in {0, 1, 5} and out


# --- the YAML node budget scales with the object budget ---


def _wide(names: int) -> Doc:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "w"},
        "data": {f"k{i}": "v" for i in range(names)},
    }


def test_the_node_budget_is_scaled_to_the_object_budget(tmp_path: Path) -> None:
    """``NODES_PER_OBJECT`` per object: 2 objects allow 1,000 nodes, 3 allow 1,500. Without the scaling a cap of
    20,000 objects would be refused by a node budget sized for 1,000, and with it unbounded an alias bomb would not."""
    assert budget.NODES_PER_OBJECT == yamlio.MAX_NODE_VISITS // yamlio.MAX_DOCUMENTS == 500
    path = _write(tmp_path, [_wide(1200)])  # about 1,205 nodes: values and the mappings that hold them
    code, out, err = _run(["posture", "contain", "-f", str(path), "--max-objects", "2"])
    assert code == 4 and out == "" and "YAML node budget exceeded, limit 1,000 nodes" in err, err
    code, out, _ = _run(["posture", "contain", "-f", str(path), "--max-objects", "3", "--format", "json"])
    assert code in {0, 1, 5} and json.loads(out)["verdict"]


# --- the byte budget: the command line's own cap, named as a budget ---


def test_the_byte_budget_is_named_with_its_limit_and_what_was_seen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(limits, "MAX_LOCAL_BYTES", 2_000)
    path = _write(tmp_path, _bundle(30))
    size = len(path.read_text(encoding="utf-8").encode())
    code, out, err = _run(["posture", "contain", "-f", str(path), "--format", "sarif"])
    assert code == 4 and out == ""
    assert f"byte budget exceeded, limit 2,000 bytes, observed {size:,} bytes" in err, err
    assert "no flag raises the byte budget" in err
    # The negative control: another command over the same cap says what it always said.
    code, _, err = _run(["audit", "-f", str(path)])
    assert code == 4 and "budget" not in err and "one run reads at most 2,000" in err


# --- the time budget: a deadline checked where the run stands, never a partial verdict ---


class _Clock:
    """A monotonic clock that stands still until ``jump`` is called."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def jump(self, seconds: float) -> None:
        self.now += seconds


@pytest.mark.parametrize("fmt", RENDERERS, ids=lambda f: "-".join(f).replace("--", ""))
def test_a_run_over_its_time_budget_is_refused_after_some_workloads_were_judged(
    fmt: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Time passes inside the first reader (in-pod, RC-1/RC-7), which has finished its verdicts; the next reader's
    check refuses, and the in-pod results are not printed."""
    clock = _Clock()
    monkeypatch.setattr(limits, "_now", clock)
    real = inpod.objectives

    def slow(*args: Any, **kwargs: Any) -> Any:
        out = real(*args, **kwargs)
        assert out, "the in-pod reader judged nothing, so this test would prove nothing"
        clock.jump(budget.DEFAULT_TIME_BUDGET + 1)
        return out

    monkeypatch.setattr(inpod, "objectives", slow)
    path = _write(tmp_path, _bundle(12))
    code, out, err = _run(["posture", "contain", "-f", str(path), *fmt])
    assert code == 4 and out == "", (code, out[:300])
    over = budget.DEFAULT_TIME_BUDGET + 1
    limit = budget.DEFAULT_TIME_BUDGET
    assert f"time budget exceeded, limit {limit} s, observed {over}.00 s, while reading the identities" in err, err
    assert "--time-budget" in err


def test_the_time_budget_is_checked_inside_one_list_while_it_is_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A whole-cluster export is one `kind: List` per kind: one document, composed in one call. The loader reads the
    deadline every 1,024 nodes, so the refusal comes while that one document is being parsed."""
    calls = {"n": 0}

    def clock() -> float:
        calls["n"] += 1
        return 0.0 if calls["n"] <= 2 else 10_000.0  # the budget's start, and the check before the one document

    monkeypatch.setattr(limits, "_now", clock)
    path = _write(tmp_path, _bundle(300), as_list=True)
    code, out, err = _run(["posture", "contain", "-f", str(path), "--time-budget", "60"])
    assert code == 4 and out == ""
    assert "time budget exceeded, limit 60 s, observed 10000.00 s, while parsing the manifests" in err, err


def test_the_time_budget_is_checked_while_aliases_are_walked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fewer than 1,024 nodes composed, many thousands walked: an alias is walked as often as it is named, so the
    deadline is also read in that walk, which a node budget of 25,000,000 at the ceiling could otherwise outlast."""
    calls = {"n": 0}

    def clock() -> float:
        calls["n"] += 1
        return 0.0 if calls["n"] <= 2 else 10_000.0

    monkeypatch.setattr(limits, "_now", clock)
    bomb = (
        "a: &a ["
        + ", ".join(["x"] * 60)
        + "]\nb: &b ["
        + ", ".join(["*a"] * 60)
        + "]\nc: ["
        + ", ".join(["*b"] * 3)
        + "]\n"
    )
    path = tmp_path / "bomb.yaml"
    path.write_text("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: bomb}\ndata:\n  " + bomb.replace("\n", "\n  "))
    code, out, err = _run(["posture", "contain", "-f", str(path), "--time-budget", "60"])
    assert code == 4 and out == ""
    assert "time budget exceeded, limit 60 s, observed 10000.00 s, while walking the parsed manifests" in err, err


def test_the_last_check_comes_before_the_fix_file_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = _Clock()
    monkeypatch.setattr(limits, "_now", clock)
    real = remedy.remediate

    def slow(*args: Any, **kwargs: Any) -> Any:
        out = real(*args, **kwargs)
        clock.jump(budget.DEFAULT_TIME_BUDGET + 1)
        return out

    monkeypatch.setattr(remedy, "remediate", slow)
    path, fix = _write(tmp_path, _bundle(12)), tmp_path / "fixed.yaml"
    code, out, err = _run(["posture", "contain", "-f", str(path), "--fix", str(fix)])
    assert code == 4 and out == "" and "while finishing the review" in err, err
    assert not fix.exists()


def test_within_the_time_budget_nothing_changes(tmp_path: Path) -> None:
    path = _write(tmp_path, _bundle(12))
    plain = _run(["posture", "contain", "-f", str(path), "--format", "json"])
    budgeted = _run(["posture", "contain", "-f", str(path), "--format", "json", "--time-budget", "3600"])
    assert plain[0] == budgeted[0] and plain[1] == budgeted[1]


# --- the MCP tool: the same budgets at their defaults, and a refusal, never a partial result ---


def _toolkit() -> Toolkit:
    return Toolkit(load_settings(overrides={"offline": True}))


def test_the_mcp_tool_reviews_1001_objects() -> None:
    out = _toolkit().containment_assess(ContainmentIn(manifests=yaml.safe_dump_all(_bundle(1001))))
    assert out["verdict"] in {"contained", "not-contained", "undetermined"}
    assert limits.current_budget() is None


def test_the_mcp_tool_refuses_over_the_default_and_returns_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(budget, "DEFAULT_MAX_OBJECTS", 40)
    with pytest.raises(BudgetExceeded, match="object budget exceeded, limit 40 objects, observed at least 41") as hit:
        _toolkit().containment_assess(ContainmentIn(manifests=yaml.safe_dump_all(_bundle(41))))
    assert (hit.value.budget, hit.value.limit) == ("object", "40 objects")


def test_the_mcp_tool_says_its_limits() -> None:
    spec = next(s for s in _toolkit().specs() if s.name == "containment_assess")
    text = spec.description
    assert f"{budget.DEFAULT_MAX_OBJECTS:,} objects" in text and f"{limits.MAX_REQUEST_CHARS:,} characters" in text
    assert f"{budget.DEFAULT_TIME_BUDGET} seconds" in text


# --- what the command line and collect say ---


def test_the_help_and_collect_name_the_budgets_from_the_constants() -> None:
    from kube_noob import collect

    pct = cli.build_parser().parse_args(["posture", "contain", "-f", "x"])
    assert pct.max_objects is None and pct.time_budget is None
    plan = collect.plan("kubernetes")
    assert any(f"at most {budget.DEFAULT_MAX_OBJECTS} objects by default" in x for x in plan["limits"])
    script = "\n".join(plan["script"]) if isinstance(plan["script"], list) else plan["script"]
    assert f'"$N" -gt {budget.DEFAULT_MAX_OBJECTS} ]' in script and "reads at most 1000" not in script
