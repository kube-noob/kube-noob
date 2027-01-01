"""The accuracy page says what the record holds, misses included, and no more than that (G614)."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import accuracy_doc as acc  # noqa: E402

LOG = """2026-12-23T09:20:00.1Z ok   scale-to-zero: as predicted
2026-12-23T09:20:01.1Z FAIL delete-namespace: 1 pods are left | and 0 were predicted
2026-12-23T09:20:02.1Z ok   some-other-check: as predicted
2026-12-23T09:20:03.1Z echo "ok   delete-service: as predicted"
"""


def _run(run: int, when: str, k8s: str, **results: str) -> dict[str, Any]:
    named = {k.replace("_", "-"): v for k, v in results.items()}
    return {"run": run, "commit": "c", "when": when, "kubernetes": k8s, "results": named}


def _cases(script: str, *names: str) -> set[str]:
    """The case names of a script's lists, read from its source: it needs a cluster to import and run."""
    tree = ast.parse((ROOT / "scripts" / script).read_text(encoding="utf-8"))
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign | ast.AnnAssign) or not isinstance(node.value, ast.List):
            continue
        target = node.targets[0] if isinstance(node, ast.Assign) else node.target
        if isinstance(target, ast.Name) and target.id in names:
            found |= {ast.literal_eval(t.elts[0]) for t in node.value.elts if isinstance(t, ast.Tuple)}
    return found


def test_the_page_is_written_from_the_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["accuracy_doc.py", "--check"])
    assert acc.main() == 0


def test_every_case_ci_runs_is_one_the_page_can_name() -> None:
    assert _cases("plan_kind_test.py", "CASES") == set(acc.PLAN)
    assert _cases("drain_kind_test.py", "CASES") == set(acc.DRAIN)
    assert _cases("quota_kind_test.py", "CASES") | {"quota-cut"} == set(acc.QUOTA)
    assert _cases("edits_kind_test.py", "CASES") == set(acc.EDIT)
    assert _cases("paths_kind_test.py", "CASES") == set(acc.PATHS)
    assert _cases("ordered_kind_test.py", "CASES") == set(acc.ORDERED)
    assert _cases("pod_security_kind_test.py", "CASES") == set(acc.POD_SECURITY)
    assert _cases("takes_back_kind_test.py", "CASES") == set(acc.TAKES_BACK)
    assert _cases("rights_kind_test.py", "CASES") == set(acc.RIGHTS)
    assert _cases("crowd_kind_test.py", "CASES") == set(acc.CROWD)
    assert _cases("rehearse_kind_test.py", "CASES") == set(acc.REHEARSE)
    assert _cases("webhook_kind_test.py", "CASES", "STARTS") == set(acc.WEBHOOK)
    assert _cases("edits_kind_test.py", "STARTS") == set(acc.START)
    assert _cases("webhook_kind_test.py", "EDITS") == set(acc.HOOK)


def test_only_result_lines_of_known_cases_are_read_from_a_log() -> None:
    assert acc.results(LOG) == {"scale-to-zero": "", "delete-namespace": "1 pods are left | and 0 were predicted"}


def test_a_miss_stays_after_it_is_fixed_and_is_not_counted_as_holding_while_it_is_not() -> None:
    wrong = _run(1, "2026-01-01T00:00:00Z", "1.33", delete_namespace="1 pods | left", scale_to_zero="")
    page = acc.page([wrong])
    assert "1 of 2 hold today" in page and "| Delete a namespace | **wrong** |" in page
    fixed = _run(2, "2026-01-02T00:00:00Z", "1.33", delete_namespace="", scale_to_zero="")
    page = acc.page([fixed, wrong])
    assert "2 of 2 hold today" in page and "| Delete a namespace | right |" in page
    assert "1 pods \\| left" in page and "actions/runs/1)" in page, "the miss and the run it was in"


def test_running_a_prediction_again_does_not_make_the_count_larger() -> None:
    runs = [_run(n, f"2026-01-0{n}T00:00:00Z", "1.33", scale_to_zero="") for n in (1, 2, 3)]
    page = acc.page(runs)
    assert "**1 different predictions**" in page and "1 of 1 hold today" in page and "3 CI runs" in page


def test_a_version_a_prediction_was_not_made_on_says_so() -> None:
    page = acc.page([
        _run(1, "2026-01-01T00:00:00Z", "1.9", scale_to_zero="", delete_service=""),
        _run(1, "2026-01-01T00:00:00Z", "1.10", scale_to_zero=""),
    ])  # fmt: skip
    assert "| Prediction | 1.9 | 1.10 |" in page and "| Delete a Service | right | not run |" in page


def test_the_committed_record_holds_the_first_runs_misses() -> None:
    record = json.loads(acc.RECORD.read_text(encoding="utf-8"))
    misses = {(r["kubernetes"], c) for r in record if r["run"] == 51282816112 for c, w in r["results"].items() if w}
    assert misses == {
        ("1.35", "scale-statefulset"), ("1.35", "delete-namespace"),
        ("1.37", "scale-statefulset"), ("1.37", "delete-statefulset"),
    }  # fmt: skip


def test_a_case_that_is_asked_another_way_now_keeps_its_miss_and_leaves_the_count() -> None:
    page = acc.page([_run(1, "2026-01-01T00:00:00Z", "1.33", scale_to_zero="", subresources_only="it was refused")])
    assert "1 of 1 hold today" in page and "it was refused" in page


def test_only_a_run_id_is_put_in_a_request() -> None:
    with pytest.raises(SystemExit):
        acc.add("1/../../x", [])


def test_two_jobs_of_one_run_are_one_entry_for_a_version(monkeypatch: pytest.MonkeyPatch) -> None:
    names = {1: "predict-kind (OpenShift 4.20, Kubernetes 1.33)", 2: "change-kind (OpenShift 4.20, Kubernetes 1.33)"}
    said = {1: "Z ok   scale-to-zero: as predicted\n", 2: "Z FAIL delete-namespace: 1 pod is left\n"}

    def gh(path: str) -> str:
        if path.endswith("/logs"):
            return "2026-12-24T09:20:00.1" + said[int(path.split("/")[-2])]
        jobs = [{"id": i, "name": n, "completed_at": f"2026-12-24T0{i}:00:00Z", "conclusion": "success"}
                for i, n in names.items()]  # fmt: skip
        return json.dumps({"jobs": jobs} if "/jobs" in path else {"head_sha": "c"})

    monkeypatch.setattr(acc, "_gh", gh)
    record: list[dict[str, Any]] = []
    assert acc.add("7", record) == 1 and acc.add("7", record) == 0
    assert record[0]["results"] == {"scale-to-zero": "", "delete-namespace": "1 pod is left"}
    assert record[0]["when"] == "2026-12-24T02:00:00Z"


def test_every_job_that_prints_results_is_read() -> None:
    import yaml

    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    for job in jobs.values():
        runs = " ".join(str(s.get("run", "")) for s in job["steps"])
        if any(f"{s}_kind_test.py" in runs for s in ("plan", "crowd", "rehearse", "webhook", "drain", "quota")):
            assert acc._JOB.search(job["name"].replace("${{ matrix.k8s }}", "1.33")), job["name"]
