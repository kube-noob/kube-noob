"""A high finding names something the API server does, and nothing it does not (G449).

The Helm benchmark of 2026-11-28 (25 public charts, OpenShift 4.22) is to be shown to the charts' maintainers.
G448 removed two rules that fired on valid objects. This is the same reading for the high and critical rules that
were left, each against the source that decides it: openshift/apiserver-library-go
`pkg/securitycontextconstraints` at 7aae4f33 for the SCC, and kubernetes v1.35.0 for RBAC and admission. The charts
were rendered from their git sources at the pinned tags, which approximates the packaged chart.

**KN-S004 (G449).** `sccmatching/provider.go` validates the pod's fsGroup (`ValidatePodSecurityContext`) and each
container's EFFECTIVE runAsUser (`ValidateContainerSecurityContext`, through
`NewEffectiveContainerSecurityContextAccessor`). It never reads the pod's runAsUser on its own, runAsGroup has no
strategy at all, and restricted-v2's supplementalGroups is RunAsAny.

| the pod                                                        | before        | after         |
|----------------------------------------------------------------|---------------|---------------|
| no securityContext; `runAsNonRoot: true` and no UID            | -             | -             |
| pod `fsGroup: 1000`                                            | KN-S004       | KN-S004       |
| container `runAsUser: 1000`                                    | KN-S004       | KN-S004       |
| pod `runAsUser: 1000`, a container that sets none              | KN-S004       | KN-S004       |
| pod `runAsUser: 1000`, every container sets its own            | KN-S004 (pod) | - for the pod |
| pod `runAsUser: 1000`, no container at all                     | KN-S004       | KN-S004       |
| `runAsGroup`, `supplementalGroups`                             | -             | -             |
| `runAsUser: true`                                              | KN-S004       | - (KN-V007)   |

And the render: `helm template` knows no API but the built-in ones unless it is told, so a chart that asks
`.Capabilities.APIVersions.Has "security.openshift.io/v1"` and drops its fixed IDs on OpenShift was audited as it
installs on another cluster. redis-ha 4.39.0 and external-secrets 2.15.0 do exactly that; rendered with the API
versions OpenShift serves they have no KN-S004 finding (7 and 3 before).
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from kube_noob.audit.engine import analyze

ROOT = Path(__file__).resolve().parents[1]


def _found(manifests: str, rule_id: str, platform: str = "openshift", **kwargs: Any) -> list[tuple[str, str, str]]:
    """(severity, path, message) of every finding of one rule."""
    version = "4.22" if platform == "openshift" else None
    report = analyze(manifests, platform=platform, version=version, **kwargs)
    return [(f.severity.name, f.path, f.message) for f in report.findings if f.rule_id == rule_id]


# -- KN-S004: what restricted-v2 refuses ---------------------------------------------------------------------------


def _pod(pod_sc: str = "", *containers: str, init: str = "") -> str:
    spec: dict[str, Any] = {"containers": []}
    if pod_sc:
        spec["securityContext"] = yaml.safe_load(pod_sc)
    for n, sc in enumerate(containers):
        c: dict[str, Any] = {"name": f"c{n}", "image": "registry.example.com/app:1"}
        if sc:
            c["securityContext"] = yaml.safe_load(sc)
        spec["containers"].append(c)
    if init:
        spec["initContainers"] = [
            {"name": "init", "image": "registry.example.com/app:1", "securityContext": yaml.safe_load(init)}
        ]
    doc = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "selector": {"matchLabels": {"app": "web"}},
            "template": {"metadata": {"labels": {"app": "web"}}, "spec": spec},
        },
    }
    return yaml.safe_dump(doc)


def _s004(manifests: str) -> list[str]:
    return [path.removeprefix("spec.template.spec.") for _sev, path, _msg in _found(manifests, "KN-S004")]


def test_a_pod_that_fixes_no_id_is_admitted_and_is_not_a_finding() -> None:
    assert _s004(_pod("", "")) == []
    assert _s004(_pod("{runAsNonRoot: true}", "{runAsNonRoot: true, allowPrivilegeEscalation: false}")) == []


def test_a_fixed_fsgroup_and_a_fixed_container_uid_are_each_what_restricted_v2_refuses() -> None:
    assert _s004(_pod("{fsGroup: 1000}", "")) == ["securityContext.fsGroup"]
    assert _s004(_pod("", "{runAsUser: 1000}")) == ["containers[0].securityContext.runAsUser"]
    assert _s004(_pod("", "", init="{runAsUser: 1000}")) == ["initContainers[0].securityContext.runAsUser"]


def test_a_pod_level_uid_is_refused_through_a_container_that_inherits_it() -> None:
    assert _s004(_pod("{runAsUser: 1000}", "")) == ["securityContext.runAsUser"]
    # one container of two inherits it: the pod's value is the one admission reads for that container
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 2000}", "")) == [
        "securityContext.runAsUser",
        "containers[0].securityContext.runAsUser",
    ]
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 2000}", init="{runAsNonRoot: true}")) == [
        "securityContext.runAsUser",
        "containers[0].securityContext.runAsUser",
    ]


def test_a_pod_level_uid_every_container_overrides_is_a_value_admission_never_reads() -> None:
    """redis-ha 4.39.0 sets 1000 on the pod and again on each of its four containers: five findings for four
    refusals. The containers' own values are still reported, each one."""
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: 1000}", "{runAsUser: 1001}", init="{runAsUser: 1000}")) == [
        "containers[0].securityContext.runAsUser",
        "containers[1].securityContext.runAsUser",
        "initContainers[0].securityContext.runAsUser",
    ]
    # fsGroup has no container-level field, so nothing overrides it
    assert _s004(_pod("{runAsUser: 1000, fsGroup: 1000}", "{runAsUser: 1000}")) == [
        "securityContext.fsGroup",
        "containers[0].securityContext.runAsUser",
    ]


def test_a_pod_level_uid_is_reported_when_no_container_can_be_read_to_override_it() -> None:
    doc = yaml.safe_load(_pod("{runAsUser: 1000}"))
    assert _s004(yaml.safe_dump(doc)) == ["securityContext.runAsUser"]
    doc["spec"]["template"]["spec"]["containers"] = [{"name": "a", "image": "x:1", "securityContext": "none"}]
    assert _s004(yaml.safe_dump(doc)) == ["securityContext.runAsUser"]
    # a container whose own runAsUser is not a number overrides nothing this rule can read
    assert _s004(_pod("{runAsUser: 1000}", "{runAsUser: '1000'}")) == ["securityContext.runAsUser"]


def test_groups_the_scc_has_no_range_for_are_left_alone() -> None:
    assert _s004(_pod("{runAsGroup: 3000, supplementalGroups: [4000]}", "{runAsGroup: 3000}")) == []


def test_a_boolean_is_not_a_uid() -> None:
    assert _s004(_pod("{runAsUser: true, fsGroup: true}", "{runAsUser: true}")) == []


def test_the_rule_is_openshift_s_and_says_so_elsewhere() -> None:
    report = analyze(_pod("{fsGroup: 1000}", "{runAsUser: 1000}"), platform="kubernetes")
    assert not [f for f in report.findings if f.rule_id == "KN-S004"]
    assert "KN-S004" in report.as_dict()["notEvaluated"]


# -- the benchmark renders a chart as it installs on OpenShift ---------------------------------------------------------


def _hb() -> ModuleType:
    spec = importlib.util.spec_from_file_location("helm_benchmark_g449", ROOT / "scripts" / "helm_benchmark.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


FAKE_HELM = """#!/usr/bin/env python3
import json, os, pathlib, sys
with open(os.environ["FAKE_HELM_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "version":
    print("v0.0.0+fake")
elif sys.argv[1] == "pull":
    dest = pathlib.Path(sys.argv[sys.argv.index("--destination") + 1])
    (dest / "chart-1.2.3.tgz").write_bytes(b"x")
elif sys.argv[1] == "template":
    print("apiVersion: v1\\nkind: ConfigMap\\nmetadata: {name: a, namespace: bench}\\n")
"""

_LIST: dict[str, Any] = {
    "platform": "openshift",
    "platformVersion": "4.22",
    "kubeVersion": "1.35.0",
    "release": "bench",
    "namespace": "bench",
    "charts": [
        {
            "id": "web",
            "category": "app",
            "repo": "https://charts.example.com/web",
            "chart": "web",
            "version": "1.2.3",
            "versionSource": "a test",
            "values": "defaults",
        }
    ],
}


def _chart_list(tmp_path: Path, **changes: Any) -> Path:
    spec = {**_LIST, **changes}
    path = tmp_path / "charts.yaml"
    path.write_text(yaml.safe_dump({k: v for k, v in spec.items() if v is not None}), encoding="utf-8")
    return path


def _template_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, charts: Path) -> list[list[str]]:
    hb = _hb()
    helm = tmp_path / "helm"
    helm.write_text(FAKE_HELM, encoding="utf-8")
    helm.chmod(0o755)
    log = tmp_path / "helm.log"
    monkeypatch.setenv("FAKE_HELM_LOG", str(log))
    assert hb.main(["render", "--charts", str(charts), "--out", str(tmp_path / "out"), "--helm", str(helm)]) == 0
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return [c for c in calls if c[0] == "template"]


def _api_versions(call: list[str]) -> list[str]:
    return [call[i + 1] for i, arg in enumerate(call) if arg == "--api-versions"]


def test_helm_is_told_the_api_versions_the_chart_list_says_the_platform_serves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wanted = ["security.openshift.io/v1", "security.openshift.io/v1/SecurityContextConstraints"]
    (call,) = _template_calls(tmp_path, monkeypatch, _chart_list(tmp_path, apiVersions=wanted))
    assert _api_versions(call) == wanted
    assert os.environ["FAKE_HELM_LOG"]


def test_a_chart_list_that_names_no_api_versions_renders_as_it_did(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (call,) = _template_calls(tmp_path, monkeypatch, _chart_list(tmp_path))
    assert "--api-versions" not in call


@pytest.mark.parametrize(
    "bad",
    [
        "security.openshift.io/v1",  # a string, not a list
        {"security.openshift.io/v1": True},  # a mapping iterates as its keys
        ["security.openshift.io/v1", 7],
        ["--set=a=b"],
        ["security.openshift.io/v1 --set a=b"],
        ["security.openshift.io"],  # a group with no version
        ["v1/Pod/extra/more"],
        [],
    ],
)
def test_an_api_version_that_is_not_one_is_a_chart_list_this_refuses(tmp_path: Path, bad: Any) -> None:
    hb = _hb()
    with pytest.raises(hb.ChartListError, match="apiVersions"):
        hb.load_charts(_chart_list(tmp_path, apiVersions=bad))


def test_the_benchmark_s_own_list_renders_for_the_platform_it_audits_for() -> None:
    """The audit is `--platform openshift`, so the render is OpenShift's too: the SCC group is the one a chart
    asks for before it drops a fixed UID, and the Route group the one it asks for before it renders a Route."""
    hb = _hb()
    charts = hb.load_charts(ROOT / "bench" / "charts.yaml")
    assert charts.platform == "openshift"
    for wanted in ("security.openshift.io/v1", "route.openshift.io/v1"):
        assert wanted in charts.api_versions
        assert any(v.startswith(wanted + "/") for v in charts.api_versions), "helm also matches group/version/Kind"


def test_the_report_says_which_api_versions_the_render_was_given(tmp_path: Path) -> None:
    hb = _hb()
    charts = hb.load_charts(_chart_list(tmp_path, apiVersions=["security.openshift.io/v1"]))
    data = hb.build(charts, tmp_path / "nothing-rendered", "2026-11-29")
    assert data["apiVersions"] == ["security.openshift.io/v1"]
    md = hb.markdown(data)
    assert "--api-versions security.openshift.io/v1" in md
    # and one that was given none says nothing about them
    plain = hb.build(hb.load_charts(_chart_list(tmp_path)), tmp_path / "nothing-rendered", "2026-11-29")
    assert plain["apiVersions"] == [] and "--api-versions" not in hb.markdown(plain)
