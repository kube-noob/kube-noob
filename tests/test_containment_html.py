"""`posture contain --format html`: the containment report as one page (G492). The rules in the module's docstring."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

import tests.test_containment_token_away as T
from kube_noob.containment import assess, html, profile, runtime
from tests.test_containment_sideways import ALL, _dep

Doc = dict[str, Any]


def _report(name: str = "web") -> Doc:
    docs = [*T._docs(T._pod(name)), _dep("db", {"hostPID": True}), _dep("api")]
    text = "\n".join(json.dumps(e) for e in [T.OPENING, T.HOME, T._use([T.OTHER], n=2), T.CLOSING])
    log = runtime.read(text.splitlines(), since=T.T0)
    return assess.assess_documents(copy.deepcopy(docs), profile.Profile(ALL), input_digest="d" * 64, log=log)


def test_every_state_the_report_reached_is_on_the_page_as_a_word() -> None:
    report = _report()
    page = html.render_html(report)
    assert "<h1>Not contained</h1>" in page
    for w in report["workloads"]:
        assert html._esc(w["workload"]) in page
        assert f'class="verdict {html._state(w["verdict"])[2]}">{html._state(w["verdict"])[0]}<' in page
    assert "the token of shop/web from <code>10.244.3.9</code>" in page


def test_the_worst_workload_comes_first_and_only_the_contained_ones_are_folded() -> None:
    page = html.render_html(_report())
    order = re.findall(r'<details class="workload (\w+)"( open)?>', page)
    assert [cls for cls, _ in order] == ["open", "unknown", "ok"]
    assert [bool(o) for _, o in order] == [True, True, False]


@pytest.mark.parametrize("verdict", ["contained-ish", None, 7, "CONTAINED"])
def test_a_state_the_page_has_no_word_for_is_never_drawn_as_contained(verdict: Any) -> None:
    report = _report()
    report["verdict"] = verdict
    report["workloads"][0]["verdict"] = verdict
    report["workloads"][0]["objectives"]["RC-1"] = verdict
    page = html.render_html(report)
    assert "<h1>Unrecognised</h1>" in page
    assert "read it as not contained" in page
    assert ">unrecognised<" in page


def test_nothing_from_the_input_is_markup() -> None:
    report = _report()
    report["workloads"][0]["workload"] = "<script>alert(1)</script> https://evil.example/x [x]"
    report["workloads"][0]["reasons"] = ['"><img src=x onerror=alert(1)>' + chr(0x202E) + ""]
    page = html.render_html(report)
    assert "<script" not in page and "<img" not in page and "&lt;img" in page
    assert "://" not in page
    assert chr(0x202E) not in page


def test_the_page_fetches_nothing_runs_nothing_and_is_the_same_bytes_every_time() -> None:
    page = html.render_html(_report())
    assert page == html.render_html(_report())
    assert page.isascii()
    assert "default-src 'none'" in page and "script-src" not in page
    assert not re.search(r"<script|https?:|url\(|@import|src=", page)


def test_a_report_without_a_log_says_so_and_names_the_flag() -> None:
    report = _report()
    report["runtime"] = None
    assert "No audit log was given" in html.render_html(report)


def test_a_log_that_cannot_support_a_verdict_is_shown_as_such() -> None:
    report = _report()
    report["runtime"]["reasons"] = ["the audit policy does not write a command run in a pod (pods/exec), create"]
    page = html.render_html(report)
    assert "Why this log cannot support a verdict" in page and "pods/exec" in page


def test_the_seal_is_also_written_out_for_a_screen_reader() -> None:
    page = html.render_html(_report())
    assert 'aria-label="Seal: RC-1 not contained, RC-2 contained' in page


def test_the_command_writes_the_page_and_keeps_its_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.cli import main

    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep("db", {"hostPID": True})]))
    code = main(["--format", "html", "posture", "contain", "-f", str(tmp_path / "m.yaml")])
    out = capsys.readouterr().out
    assert code in {1, 5} and out.startswith("<!DOCTYPE html>") and "Deployment/shop/db" in out


def test_other_commands_still_refuse_html(capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import main

    assert main(["--format", "html", "posture", "scan", "-f", "nothing.yaml"]) == 2
    assert "posture contain" in capsys.readouterr().err
