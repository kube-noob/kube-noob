"""An SBOM that declares its own inventory incomplete cannot show that nothing in it is vulnerable (G466).

CycloneDX lets a producer say how complete its inventory is: each `compositions[]` entry has an `aggregate` of
`complete`, one of the `incomplete*` values, `unknown` or `not_specified`. `vuln report` read `components` and
`vulnerabilities` and never `compositions`, so a document that said "this list is incomplete" and carried
`vulnerabilities: []` reported 0 findings at exit 0 -- "no vulnerable dependencies" -- when the only defensible
statement is "none declared in an inventory its own author calls partial". The findings it does carry still
stand; the image and the report carry an `incomplete` line naming the composition, the report is
`verdict: undetermined`, `vuln report` exits 1 at any `--fail-on` as `audit` does, and the gate is `incomplete`.

A document with no `compositions` makes no claim either way, and is read as before: that is most of what Trivy and
Syft write, and reading it as incomplete would make every report undetermined without telling anyone anything new.
An `aggregate` that is missing, not a string, or not one CycloneDX defines is an unrecognised shape, read as not
complete.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from kube_noob.vuln import assess
from kube_noob.vuln import reports as rep


def _bom(compositions: Any = None, vulnerabilities: Any = (), **extra: Any) -> str:
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "container", "bom-ref": "application", "name": "application", "version": "1.0.0"}
        },
        "components": [{"type": "library", "bom-ref": "lib", "name": "known-library", "version": "1.0.0"}],
        **extra,
    }
    if vulnerabilities is not None:
        doc["vulnerabilities"] = list(vulnerabilities)
    if compositions is not None:
        doc["compositions"] = compositions
    return json.dumps(doc)


INCOMPLETE = [{"aggregate": "incomplete", "assemblies": ["application"]}]


def test_a_document_with_no_compositions_makes_no_claim() -> None:
    assert rep.parse(_bom()).incomplete == []


def test_a_complete_composition_is_complete() -> None:
    assert rep.parse(_bom([{"aggregate": "complete", "assemblies": ["application"]}])).incomplete == []


@pytest.mark.parametrize(
    "aggregate",
    [
        "incomplete",
        "incomplete_first_party_only",
        "incomplete_third_party_opensource_only",
        "unknown",
        "not_specified",
        "somethingElse",
        None,
        7,
    ],
)
def test_every_aggregate_but_complete_is_not_complete(aggregate: Any) -> None:
    comp: dict[str, Any] = {"assemblies": ["application"]}
    if aggregate is not None:
        comp["aggregate"] = aggregate
    lines = rep.parse(_bom([comp])).incomplete
    assert len(lines) == 1 and "compositions[0]" in lines[0]


def test_the_line_says_what_the_composition_covers() -> None:
    line = rep.parse(_bom(INCOMPLETE)).incomplete[0]
    assert "incomplete" in line and "1 assembly" in line


def test_one_incomplete_composition_among_complete_ones_is_enough() -> None:
    comps = [{"aggregate": "complete", "assemblies": ["lib"]}, *INCOMPLETE]
    assert len(rep.parse(_bom(comps)).incomplete) == 1


def test_compositions_that_are_not_a_list_are_not_complete() -> None:
    assert rep.parse(_bom({"aggregate": "complete"})).incomplete


def test_the_report_is_undetermined_and_the_image_names_why() -> None:
    out = assess.assess([rep.parse(_bom(INCOMPLETE), "incomplete-sbom.json")])
    assert out["verdict"] == "undetermined"
    assert out["incomplete"] and "incomplete-sbom.json" in out["incomplete"][0]
    assert out["images"][0]["incomplete"]
    assert "undetermined" in assess.render_text(out)


def test_a_complete_report_is_unchanged() -> None:
    out = assess.assess([rep.parse(_bom([{"aggregate": "complete"}]))])
    assert "verdict" not in out and "incomplete" not in out and "incomplete" not in out["images"][0]


def test_the_findings_an_incomplete_document_carries_still_stand() -> None:
    vuln = {
        "id": "CVE-2099-0001",
        "ratings": [{"severity": "high"}],
        "affects": [{"ref": "lib"}],
    }
    out = assess.assess([rep.parse(_bom(INCOMPLETE, [vuln]))])
    assert out["counts"]["findings"] == 1 and out["verdict"] == "undetermined"


@pytest.mark.parametrize("fail_on", ["critical", "never"])
def test_vuln_report_exits_1_at_any_threshold(fail_on: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "incomplete-sbom.json"
    f.write_text(_bom(INCOMPLETE))
    assert main(["vuln", "report", "-r", str(f), "--fail-on", fail_on, "--no-corpus-vex"]) == 1
    assert "undetermined" in capsys.readouterr().err


def test_vuln_report_exits_0_on_a_complete_document(tmp_path: Path) -> None:
    f = tmp_path / "sbom.json"
    f.write_text(_bom([{"aggregate": "complete"}]))
    assert main(["vuln", "report", "-r", str(f), "--no-corpus-vex"]) == 0


def test_the_gate_is_incomplete_not_passed() -> None:
    from kube_noob import gate

    r = gate.run([], scanner_reports=[("incomplete-sbom.json", _bom(INCOMPLETE))], fail_on="high")
    assert r["passed"] is False and r["incomplete"] is True
    assert any("incomplete-sbom.json" in f for f in r["failures"])
    ok = gate.run([], scanner_reports=[("sbom.json", _bom([{"aggregate": "complete"}]))], fail_on="high")
    assert ok["passed"] is True and ok["incomplete"] is False
