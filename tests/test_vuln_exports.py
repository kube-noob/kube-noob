"""`vuln scan --sarif` and `--cyclonedx` (G709): what other tools take in, with what was not looked at still in it."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.vuln import exports, reports
from tests.test_gate_sarif import NPM, _ajv, _validate
from tests.test_vuln_scan import ELF, FIXED, LOUD, SSL, adv, ask, dpkg, image


@pytest.fixture
def written(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> tuple[dict[str, Any], dict[str, Any], int]:
    files = dpkg(SSL) | {"usr/lib/libssl.so.3": ELF, "opt/a tool": ELF}
    deb = adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED, upstream=["CVE-2024-1001"], details="a hole")
    s, c = tmp_path / "s.sarif", tmp_path / "c.json"
    code, _ = ask(tmp_path, capsys, image(tmp_path / "i", files), deb, more=("--sarif", str(s), "--cyclonedx", str(c)))
    return json.loads(s.read_text()), json.loads(c.read_text()), code


def test_sarif_has_the_hole_and_what_was_not_looked_at(written: tuple[Any, Any, int]) -> None:
    (run,) = written[0]["runs"]
    by = {r["ruleId"]: r for r in run["results"]}
    assert set(by) == {"CVE-2024-1001", exports.OPEN} == {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert "fixed in 3.0.14-1~deb12u1; nobody has rated it" in by["CVE-2024-1001"]["message"]["text"]
    # `kind: open` is hidden by code scanning, so a gap is an error, as the scan itself does not exit 0 with one.
    assert by[exports.OPEN]["level"] == "error" and "kind" not in by[exports.OPEN]
    assert by[exports.OPEN]["properties"]["classification"] == "evidence-gap"
    assert "/opt/a tool" in by[exports.OPEN]["message"]["text"]
    assert run["properties"]["notDetermined"] == 1


def test_sarif_is_what_its_schema_says(written: tuple[Any, Any, int], tmp_path: Path) -> None:
    if (node := _ajv()) is None:
        pytest.skip(f"ajv is not installed: {NPM}")
    (tmp_path / "x.sarif").write_text(json.dumps(written[0]))
    done = _validate(node, tmp_path / "x.sarif")
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.mark.parametrize(
    ("tool", "vector", "fail_on", "want"),
    [
        (False, LOUD, "high", 1),
        (False, LOUD, "never", 0),
        (False, "", "critical", 1),  # nobody rated it, and that is not low
        (True, LOUD, "never", 5),
        (False, "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", "high", 0),
    ],
)
def test_an_error_is_in_the_file_exactly_when_the_scan_does_not_exit_0(
    tool: bool, vector: str, fail_on: str, want: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = dpkg(SSL) | {"usr/lib/libssl.so.3": ELF} | ({"opt/tool": ELF} if tool else {})
    rated = {"severity": [{"type": "CVSS_V3", "score": vector}]} if vector else {}
    deb = adv("DEBIAN-CVE-2024-1001", "Debian:12", "openssl", *FIXED, upstream=["CVE-2024-1001"], **rated)
    out = tmp_path / "s.sarif"
    code, _ = ask(tmp_path, capsys, image(tmp_path / "i", files), deb, more=("--sarif", str(out), "--fail-on", fail_on))
    levels = {r["level"] for r in json.loads(out.read_text())["runs"][0]["results"]}
    assert code == want and ("error" in levels) is (want != 0)


def test_the_sbom_is_read_back_and_says_that_it_is_not_whole(written: tuple[Any, Any, int]) -> None:
    bom = written[1]
    assert bom["compositions"][0]["aggregate"] == "incomplete"
    assert bom["metadata"]["properties"][0]["name"] == "kube-noob:notDetermined"
    refs = [c["bom-ref"] for c in bom["components"]]
    (hole,) = bom["vulnerabilities"]
    assert len(refs) == len(set(refs)) and hole["affects"][0]["ref"] in refs
    assert hole["ratings"] == [{"severity": "unknown"}] and "3.0.14-1~deb12u1" in hole["recommendation"]
    back = reports.parse(json.dumps(bom), "c.json", 100)
    assert "CVE-2024-1001" in repr(back)
