"""Rights that open another pod without a NetworkPolicy saying so, and how the API server's version changes exec (G484,
G485).

- **Through the API server.** `pods/proxy`, `services/proxy` and `pods/portforward` let a token reach a pod's ports
  through the API server, which no NetworkPolicy of the pod's namespace sees. Every pod in the right's scope is a
  peer, exactly as if an egress rule allowed it: contained if they all are, undetermined otherwise.
- **`get` on `pods/exec`.** A WebSocket upgrade is a GET, so before Kubernetes 1.35 `get` alone opened a shell. From
  1.35 the API server also checks `create`, unless `AuthorizePodWebsocketUpgradeCreatePermission` is turned off
  (https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates/). The verdict cannot see the
  version, so a get-only grant is closed only under `websocket-upgrade-needs-create`; the audit rule, which has no
  assumptions, reports it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from kube_noob.audit.engine import analyze
from kube_noob.containment import identity, profile
from tests.test_containment_sideways import ALL, BASE, _dep, _grant, _of, _run

Doc = dict[str, Any]
HELD = [_dep("web", {"automountServiceAccountToken": True}), *BASE]


def _rule(resource: str, verbs: list[str]) -> list[Doc]:
    return [{"apiGroups": [""], "resources": [resource], "verbs": verbs}]


@pytest.mark.parametrize("resource", ["pods/proxy", "services/proxy", "pods/portforward"])
def test_reaching_a_pod_through_the_api_server_makes_it_a_peer(resource: str) -> None:
    rights = _grant(_rule(resource, ["get", "create"]))
    contained_peer = _run([*HELD, _dep("db"), *rights])
    assert _of(contained_peer)["verdict"] == "contained", _of(contained_peer)["reasons"]
    open_peer = _of(_run([*HELD, _dep("db", {"hostPID": True}), *rights]))
    assert open_peer["verdict"] == "undetermined"
    assert any("through the API server" in r and "Deployment/shop/db" in r for r in open_peer["reasons"])


def test_a_cluster_wide_relay_reaches_pods_of_every_namespace() -> None:
    other = _dep("db", {"hostPID": True})
    other["metadata"]["namespace"] = "data"
    rights = _grant(_rule("pods/proxy", ["get"]), cluster=True)
    assert _of(_run([*HELD, other, *rights]))["verdict"] == "undetermined"
    assert _of(_run([*HELD, other, *_grant(_rule("pods/proxy", ["get"]))]))["verdict"] == "contained"


def test_a_relay_to_pods_the_input_does_not_hold_needs_the_input_to_be_complete() -> None:
    rights = _grant(_rule("pods/proxy", ["get"]))
    web = _of(_run([*HELD, *rights], ALL - {"workload-input-complete"}))
    assert web["verdict"] == "undetermined"


def test_a_relay_no_longer_reads_as_a_right_nobody_explains() -> None:
    web = _of(_run([*HELD, *_grant(_rule("services/proxy", ["get"]))]))
    assert not any("unclassified" in s["path"] for s in web["ledger"]["supply"])


WS = identity.WEBSOCKET_CREATE


@pytest.mark.parametrize("resource", ["pods/exec", "pods/attach"])
def test_get_alone_on_exec_closes_only_when_the_api_server_also_checks_create(resource: str) -> None:
    rights = _grant(_rule(resource, ["get"]))
    assert _run([*HELD, *rights])["verdict"] == "contained"
    without = _of(_run([*HELD, *rights], ALL - {WS}))
    assert without["verdict"] == "undetermined"
    assert WS in without["ledger"]["accept"]
    assert _run([*HELD, *_grant(_rule(resource, ["create"]))])["verdict"] == "not-contained"


def test_the_assumption_is_known_and_explained() -> None:
    assert WS in profile.KNOWN_ASSUMPTIONS
    assert "1.35" in profile.KNOWN_ASSUMPTIONS[WS]


def _s017(verbs: list[str]) -> list[str]:
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "r", "namespace": "shop"},
        "rules": _rule("pods/exec", verbs),
    }
    import yaml

    report = analyze(yaml.safe_dump(role), "kubernetes", None, partial_bundle=False).as_dict()
    return [f["message"] for f in report["findings"] if f["ruleId"] == "KN-S017"]


def test_the_audit_reports_get_alone_on_exec() -> None:
    """KN-S017 has no assumptions to rest a pass on: before 1.35, or with the gate off, `get` opens a shell."""
    (message,) = _s017(["get"])
    assert "1.35" in message
    assert _s017(["list", "watch"]) == []
    assert len(_s017(["create"])) == 1


def test_the_mcp_tool_and_the_command_give_one_answer(tmp_path: Any, capsys: pytest.CaptureFixture[str]) -> None:
    """`containment_assess` (G486) is `posture contain` for a model: one report, byte for byte."""
    import json

    import yaml

    from kube_noob.cli import main
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    docs = [*HELD, _dep("db", {"hostPID": True}), *_grant(_rule("pods/proxy", ["get"]))]
    # The file ends in a newline, as a written file does: the tool must hash the same bytes the command read (rt3 F2;
    # every other tool strips the whitespace around its arguments).
    text = yaml.safe_dump_all(docs)
    assert text.endswith("\n")
    body = {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    prof = yaml.safe_dump(body)
    (tmp_path / "m.yaml").write_text(text)
    (tmp_path / "p.yaml").write_text(prof)
    argv = ["--format", "json", "posture", "contain", "-f", str(tmp_path / "m.yaml"), "--profile"]
    code = main([*argv, str(tmp_path / "p.yaml")])
    from_cli = json.loads(capsys.readouterr().out)
    from_tool = Toolkit(Settings()).containment_assess(ContainmentIn(manifests=text, profile=prof))
    assert from_tool == from_cli
    # db shares the node's process namespace: not contained, whatever the profile accepts.
    assert code == from_tool["exitCode"] == 1


def test_the_mcp_tool_refuses_a_time_with_no_log() -> None:
    from kube_noob.config import Settings
    from kube_noob.errors import ConfigError
    from kube_noob.toolkit import ContainmentIn, Toolkit

    with pytest.raises(ConfigError):
        Toolkit(Settings()).containment_assess(
            ContainmentIn(manifests="kind: Pod", collected_at="2026-12-08T10:00:00Z")
        )


def test_the_claude_plugin_offers_the_containment_tool() -> None:
    """The identity reader once spelled out cloud credential variable names, which the plugin directory refuses, so
    the plugin left the package out; it now builds them from parts and the plugin ships the tool (G538)."""
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import sync_plugin_server

    shipped = sync_plugin_server.plugin_modules()
    assert "kube_noob.toolkit" in shipped
    assert {"kube_noob.containment.assess", "kube_noob.containment.identity"} <= shipped
