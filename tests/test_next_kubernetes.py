"""scripts/next_kubernetes.py (G681): the suites of CI on the Kubernetes that is not out yet."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).parents[1]


def _module() -> Any:
    spec = importlib.util.spec_from_file_location("next_kubernetes", ROOT / "scripts" / "next_kubernetes.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


nk = _module()


def test_it_runs_what_ci_runs() -> None:
    text = nk.CI.read_text(encoding="utf-8")
    mine = {w[1] for job in nk.JOBS for w in nk.suites(job)}
    assert {"scripts/plan_kind_test.py", "scripts/undo_kind_test.py", "scripts/rehearse_kind_test.py"} <= mine
    assert len(mine) >= 15 and all((ROOT / x).is_file() and x in text for x in mine)
    # Whatever a suite is given in CI from its environment is given here.
    left = {w for job in nk.JOBS for c in nk.suites(job) for w in c if w.startswith("$")}
    assert left == {"$NODE_IMAGE"}
    assert f'k8s: "1.{nk.tested()}"' in text and f'k8s: "1.{nk.tested() + 1}"' not in text


@pytest.mark.parametrize(("names", "found"), [
    (["v1.37.1", "v1.38.0-alpha.0"], []), (["v1.37.2", "v1.38.0-alpha.1"], ["v1.38.0-alpha.1"]),
    (["v1.38.0", "v1.39.0-alpha.0", "v1.38.1-rc.0"], ["v1.38.1-rc.0"]),
    (["v1.38.0-beta.2", "v1.38.0-rc.0", "v1.38.0-alpha.3"], ["v1.38.0-rc.0"]),
    (["v1.38.0-rc.1", "v1.38.0"], ["v1.38.0"]), (["v1.39.0-beta.0", "v1.38.2"], ["v1.38.2", "v1.39.0-beta.0"]),
    (["v1.36.9"], []),
])  # fmt: skip
def test_which_versions_are_tried(names: list[str], found: list[str]) -> None:
    assert nk.newer(names, 37) == found


def test_what_is_no_version_is_refused() -> None:
    for wrong in ("<html>", "", "v2.0.0", "v1.38.0; rm"):
        with pytest.raises(ValueError, match="not a version"):
            nk.newer([wrong], 37)


def test_what_a_suite_said() -> None:
    text = (
        "noise\nok   scale-up: 5 pods\nFAIL drain-fits: said allow, 1 pod waits\n  ok   not-one: indented\n1 of 2 held"
    )
    assert nk.answers(text) == {"scale-up": "", "drain-fits": "said allow, 1 pod waits"}


def test_a_suite_that_breaks_is_no_prediction_that_held(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    good, bad, dead = tmp_path / "good.py", tmp_path / "bad.py", tmp_path / "dead.py"
    good.write_text("import sys; print('ok   one: ' + sys.argv[1])")
    bad.write_text("import sys; print('FAIL two: it was not so'); sys.exit(1)")
    dead.write_text("raise SystemExit('no cluster')")
    held = [["python", str(good), "$NODE_IMAGE"], ["python", str(bad)], ["python", str(dead)]]
    monkeypatch.setattr(nk, "suites", lambda _: held)
    r = nk.run("predict-kind", "img")
    assert r["right"] == ["one"] and r["wrong"] == {"two": "it was not so"}
    assert len(r["broken"]) == 1 and r["broken"][0].endswith("dead.py: no cluster")
    told = nk.summary("v1.38.0-rc.0", "predict-kind", r)
    assert "1 predictions held, 1 did not, and 1 suites could not" in told and "**two** did not hold" in told
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    for only, code in ((held[:1], 0), (held[1:2], 1), (held[2:], 1), ([], 1)):
        monkeypatch.setattr(nk, "suites", lambda _, only=only: only)
        monkeypatch.setattr("sys.argv", ["x", "--run", "predict-kind", "--image", "img"])
        assert nk.main() == code


def test_a_version_that_is_out_counts_for_the_accuracy_page_and_a_candidate_does_not() -> None:
    spec = importlib.util.spec_from_file_location("accuracy_doc", ROOT / "scripts" / "accuracy_doc.py")
    assert spec and spec.loader
    doc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(doc)
    named = {"predict-kind on v1.38.0": "1.38", "change-kind on v1.39.0-rc.0": None, "hold on v1.38.0": None,
             "predict-kind (OpenShift next, Kubernetes 1.37)": "1.37", "record (1.37, v0.33.0)": None}  # fmt: skip
    for name, version in named.items():
        m = doc._JOB.search(name)
        assert (m and m.group(1)) == version, name
