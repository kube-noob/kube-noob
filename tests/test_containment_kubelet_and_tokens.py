"""Ways into a running pod, or its identity, that the audit log records and the reader passed over (G489).

Found by the fable1 red team, each read contained, exit 0:

- `nodes/proxy` is the kubelet's whole API behind one RBAC word. The reader knew `/exec`, `/run` and `/attach`. It
  now names the paths it knows to be harmless (health, metrics, stats, specs, logs) and takes the verdict away for
  every other path, `/checkpoint` (which writes a container's memory to the node's disk) and `/portForward` included;
  a path is decoded and its slashes collapsed before it is read.
- `kubectl debug node/<node>` creates a pod that shares the node's namespaces and mounts its root filesystem; its
  name is `node-debugger-<node>-<suffix>`, in whatever namespace it was run in.
- `serviceaccounts/<name>/token` (TokenRequest) mints a token for a reviewed workload's account, for whoever asked: a
  credential of that identity outside its pods. A kubelet asks for its own pods' projected tokens; nobody else needs
  to.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest

from tests.test_containment_runtime import BASE, NS, QUIET, _dep, _event, _run, _web

Doc = dict[str, Any]


def _kubelet(path: str, node: str = "n1", **over: Any) -> Doc:
    return _event("get", "nodes", node, sub="proxy", code=200) | {
        "requestURI": f"/api/v1/nodes/{node}/proxy/{path}",
        "objectRef": {"resource": "nodes", "name": node, "subresource": "proxy"},
        **over,
    }


@pytest.mark.parametrize(
    "path", ["healthz", "metrics", "metrics/cadvisor", "metrics/resource", "stats/summary", "pods", "spec/", "logs/"]
)
def test_the_negative_control_a_kubelet_path_that_reads_its_health_changes_nothing(path: str) -> None:
    assert _run([_kubelet(path), QUIET])["verdict"] == "contained"


@pytest.mark.parametrize(
    "path",
    [
        "checkpoint/shop/web-5d8f-x7k2q/a",
        "portForward/shop/web-5d8f-x7k2q",
        "debug/pprof/heap",
        "configz",
        "e%78ec/shop/web-5d8f-x7k2q/a?command=sh",
        "/exec/shop/web-5d8f-x7k2q/a?command=sh",
        "cri/exec/abc",
        "something-new/shop/web",
    ],
)
def test_any_other_kubelet_path_takes_the_verdict_away(path: str) -> None:
    report = _run([_kubelet(path), QUIET])
    assert _web(report)["verdict"] == "undetermined", path


def test_a_checkpoint_of_a_pod_is_somebody_inside_it() -> None:
    report = _run([_kubelet("checkpoint/shop/web-5d8f-x7k2q/a"), QUIET])
    (entered,) = report["runtime"]["entered"]
    assert entered["pod"] == "shop/web-5d8f-x7k2q" and "memory" in entered["how"]


def test_a_kubelet_path_on_another_node_leaves_a_pod_placed_elsewhere_alone() -> None:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "pinned", "namespace": NS},
        "spec": {**copy.deepcopy(_dep()["spec"]["template"]["spec"]), "nodeName": "n2"},
    }
    report = _run([_kubelet("debug/pprof/heap", node="n1"), QUIET], [pod, *BASE])
    assert report["verdict"] == "contained"
    report = _run([_kubelet("debug/pprof/heap", node="n2"), QUIET], [pod, *BASE])
    assert report["verdict"] == "undetermined"


def test_a_refused_kubelet_request_changes_nothing() -> None:
    for path in ("checkpoint/shop/web-5d8f-x7k2q/a", "debug/pprof/heap"):
        refused = _kubelet(path, responseStatus={"code": 403})
        assert _run([refused, QUIET])["verdict"] == "contained", path


def test_a_node_debugging_pod_puts_somebody_on_the_node() -> None:
    debug = _event("create", "pods", "node-debugger-n1-k2x9p", user="jane", code=201) | {
        "objectRef": {"resource": "pods", "namespace": "default", "name": "node-debugger-n1-k2x9p"}
    }
    report = _run([debug, QUIET])
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    # A pod with an ordinary name, in a namespace the review did not read, is not that.
    other = _event("create", "pods", "web-1", user="jane", code=201) | {
        "objectRef": {"resource": "pods", "namespace": "default", "name": "web-1"}
    }
    assert _run([other, QUIET])["verdict"] == "contained"


def _token(user: str, account: str = "default", code: int = 201) -> Doc:
    return _event("create", "serviceaccounts", account, sub="token", user=user, code=code)


def test_a_token_minted_for_a_reviewed_account_is_its_identity_outside_its_pods() -> None:
    report = _run([_token("jane"), QUIET])
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    assert any("token" in r and "jane" in r for r in _web(report)["reasons"])


def test_the_negative_control_a_kubelet_minting_its_pods_tokens_and_a_refused_request() -> None:
    assert _run([_token("system:node:n1"), QUIET])["verdict"] == "contained"
    assert _run([_token("jane", code=403), QUIET])["verdict"] == "contained"
    assert _run([_token("jane", account="somebody-else"), QUIET])["verdict"] == "contained"


def test_the_text_report_names_the_node_and_the_path() -> None:
    from kube_noob.containment import assess

    lines = "\n".join(assess.render_text(_run([_kubelet("debug/pprof/heap"), QUIET])))
    assert "on a node: 'jane' called the kubelet's /debug/pprof/heap on node 'n1'" in lines
