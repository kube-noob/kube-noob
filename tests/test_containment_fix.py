"""The containment ledger, remediated and re-read (G505).

`posture contain --fix FILE` writes the manifests with `kube-noob fix`'s deterministic changes and containment's own
cuts (a privileged container, a host namespace, an added capability, escalation allowed, and an egress policy where a
network path out was proven), then re-reads them with the same profile. The rules this file holds:

- A path is closed only when the re-read no longer finds it. One the fix could not change is still open; one that
  became undetermined is named so, never closed; one a cut-short ledger no longer lists is "not shown".
- A workload the review found contained is not changed by containment's own pass.
- Nothing is applied to a cluster; the same input gives the same file and the same section.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import profile, remedy
from tests.test_containment_sideways import BASE, _dep

Doc = dict[str, Any]


def _text(*docs: Doc) -> str:
    return yaml.safe_dump_all(list(docs))


def _open(name: str = "web", **sc: Any) -> Doc:
    return _dep(name, container={"securityContext": {"allowPrivilegeEscalation": True, **sc}})


def test_the_negative_control_a_contained_workload_gets_no_containment_change() -> None:
    text = _text(_dep(), *BASE)
    _, section = remedy.remediate(text, profile.Profile(frozenset(profile.KNOWN_ASSUMPTIONS)))
    assert not [c for c in section["changes"] if c["ruleId"] == "contain"]
    assert section["workloads"] == []


def test_a_proven_path_the_fix_cuts_is_closed_on_the_re_read() -> None:
    privileged = _dep("web", {"hostPID": True}, container={"securityContext": {"privileged": True}})
    fixed, section = remedy.remediate(_text(privileged, *BASE), profile.Profile())
    (w,) = section["workloads"]
    assert w["before"] == "not-contained" and w["after"] != "not-contained"
    assert w["closed"] and not w["stillOpen"]
    paths = {c["path"] for c in section["changes"] if c["ruleId"] == "contain"}
    assert any(p.endswith("hostPID") for p in paths) and any(p.endswith("privileged") for p in paths)
    assert "privileged: true" not in fixed and "hostPID: true" not in fixed


def test_a_path_the_fix_cannot_change_is_still_open_and_a_person_is_asked() -> None:
    host = _dep("web", {"volumes": [{"name": "h", "hostPath": {"path": "/"}}]})
    _, section = remedy.remediate(_text(host, *BASE), profile.Profile())
    (w,) = section["workloads"]
    assert w["after"] == "not-contained" and w["stillOpen"]
    assert any("hostPath" in m for m in section["manual"])


def test_a_network_path_out_gets_an_egress_policy_to_pods_only() -> None:
    fixed, section = remedy.remediate(_text(_open(), BASE[0]), profile.Profile())
    policies = [d for d in yaml.safe_load_all(fixed) if d and d.get("kind") == "NetworkPolicy"]
    (p,) = [d for d in policies if d["metadata"]["name"].startswith(remedy.POLICY_PREFIX)]
    assert p["spec"]["egress"] == [{"to": [{"namespaceSelector": {}}]}]
    assert p["spec"]["podSelector"]["matchLabels"] == {"app": "web"}
    (w,) = section["workloads"]
    assert not any(c.startswith("network:") and "metadata" in c for c in w["stillOpen"])


def test_a_path_that_only_became_undetermined_is_not_closed() -> None:
    before = {"workloads": [{"workload": "W", "verdict": "not-contained", "ledger": {"cut": [{"path": "p"}]}}]}
    after = {
        "workloads": [{"workload": "W", "verdict": "undetermined", "ledger": {"cut": [], "supply": [{"path": "p"}]}}]
    }
    (w,) = remedy.compare(before, after)
    assert w["nowUndetermined"] == ["p"] and w["closed"] == []


def test_a_path_a_cut_short_ledger_no_longer_lists_is_not_shown_never_closed() -> None:
    before = {"workloads": [{"workload": "W", "verdict": "not-contained", "ledger": {"cut": [{"path": "p"}]}}]}
    after = {"workloads": [{"workload": "W", "verdict": "not-contained", "ledger": {"cut": [], "cutWithheld": 3}}]}
    (w,) = remedy.compare(before, after)
    assert w["notShown"] == ["p"] and w["closed"] == []


def test_the_same_input_gives_the_same_file_and_section() -> None:
    text = _text(_open(), *BASE)
    one, two = remedy.remediate(text, profile.Profile()), remedy.remediate(text, profile.Profile())
    assert one[0] == two[0] and json.dumps(one[1], sort_keys=True) == json.dumps(two[1], sort_keys=True)


def test_the_command_writes_the_file_and_refuses_to_overwrite_its_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.cli import main

    src = tmp_path / "m.yaml"
    src.write_text(_text(_open(), *BASE))
    code = main(["--format", "json", "posture", "contain", "-f", str(src), "--fix", str(tmp_path / "out.yaml")])
    report = json.loads(capsys.readouterr().out)
    assert code == 1 and report["remediation"]["after"]["verdict"] != "not-contained"
    assert (tmp_path / "out.yaml").read_text().startswith("apiVersion") or "kind:" in (
        tmp_path / "out.yaml"
    ).read_text()
    assert main(["posture", "contain", "-f", str(src), "--fix", str(src)]) not in (0, 1, 5)
    assert main(["posture", "contain", "-f", str(src), "--fix-platform", "openshift"]) not in (0, 1, 5)


def test_the_page_shows_the_fix_re_read_and_the_mcp_tool_returns_it() -> None:
    from kube_noob.config import Settings
    from kube_noob.containment import assess, html
    from kube_noob.toolkit import ContainmentIn, Toolkit

    text = _text(_open(), *BASE)
    report = assess.assess_text(text, profile.Profile())
    report["fixedManifests"], report["remediation"] = remedy.remediate(text, profile.Profile())
    assert "The fix, re-read" in html.render_html(report)
    tool = Toolkit(Settings()).containment_assess(ContainmentIn(manifests=text, fix=True))
    assert tool["remediation"] == report["remediation"] and tool["fixedManifests"] == report["fixedManifests"]
