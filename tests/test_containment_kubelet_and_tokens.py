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


# -- red team rt5 ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "pods/../exec/shop/web-5d8f-x7k2q/a?command=id",
        "metrics/../../exec/shop/web-5d8f-x7k2q/a",
        "logs/%2e%2e/portForward/shop/web-5d8f-x7k2q",
        "logs/?query=kubelet",
        "logs/journal?query=x",
    ],
)
def test_a_harmless_word_in_front_of_a_dangerous_path_is_not_harmless(path: str) -> None:
    """rt5 F1, F6: the API server joins the path with path.Join, so `pods/../exec` reaches the kubelet's /exec; and
    `/logs/?query=` runs the node's log query (CVE-2024-9042 on Windows nodes). Both read contained, exit 0."""
    report = _run([_kubelet(path), QUIET])
    assert report["verdict"] == "undetermined", path


def test_the_negative_control_node_logs_without_a_query_stay_quiet() -> None:
    assert _run([_kubelet("logs/journal"), QUIET])["verdict"] == "contained"


@pytest.mark.parametrize("node", ["n2:10250", "https:n2:10250"])
def test_a_port_or_scheme_in_the_node_name_is_still_that_node(node: str) -> None:
    """rt5 F2: `nodes/n2:10250/proxy` is node n2's kubelet (SplitSchemeNamePort)."""
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "pinned", "namespace": NS},
        "spec": {**copy.deepcopy(_dep()["spec"]["template"]["spec"]), "nodeName": "n2"},
    }
    report = _run([_kubelet("debug/pprof/heap", node=node), QUIET], [pod, *BASE])
    assert report["verdict"] == "undetermined"


def test_a_token_minted_or_a_kubelet_reached_before_the_review_is_not_in_it() -> None:
    """rt5 F3: a token minted before the manifests were collected stays valid after; a kubelet call left nothing in
    them either."""
    early = "2026-12-08T09:59:30Z"
    assert _run([_token("jane") | {"stageTimestamp": early}, QUIET])["verdict"] == "undetermined"
    assert _run([_kubelet("debug/pprof/heap", stageTimestamp=early), QUIET])["verdict"] == "undetermined"


def test_an_openshift_node_debugging_pod_puts_somebody_on_a_node() -> None:
    """rt5 F4: `oc debug node/n1` names its pod `<node>-debug-<5>` in a temporary `openshift-debug-*` namespace."""
    debug = _event("create", "pods", "n1-debug-4x7bz", code=201) | {
        "objectRef": {"resource": "pods", "namespace": "openshift-debug-8xq2z", "name": "n1-debug-4x7bz"}
    }
    assert _web(_run([debug, QUIET]))["objectives"]["RC-1"] == "undetermined"


def test_received_only_kubelet_and_token_requests_count() -> None:
    """rt5 F5: an audit policy that writes only RequestReceived dropped every request that did not enter a pod."""
    received = {"stage": "RequestReceived", "responseStatus": None}
    assert _run([_kubelet("debug/pprof/heap", **received), QUIET])["verdict"] == "undetermined"
    assert _run([_token("jane") | received, QUIET])["verdict"] == "undetermined"


def test_a_token_minted_while_acting_as_a_node_is_not_a_kubelet() -> None:
    """rt5 F5: the exemption read the impersonated user."""
    acted = _token("jane") | {"impersonatedUser": {"username": "system:node:n9"}}
    assert _run([acted, QUIET])["verdict"] == "undetermined"


# -- red team rt6 ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "event",
    [
        _event("create", "pods", "web-5d8f-x7k2q", sub="exec", code=101),
        _event("get", "pods", "web-5d8f-x7k2q", sub="attach", code=101),
        _token("jane"),
    ],
)
def test_a_dry_run_flag_does_not_erase_an_exec_an_attach_or_a_minted_token(event: Doc) -> None:
    """rt6 F3: connect subresources ignore dryRun, and TokenRequest never reads it: the token is real."""
    event = event | {"requestURI": "/api/v1/namespaces/shop/x?dryRun=All"}
    assert _run([event, QUIET])["verdict"] == "undetermined"


def test_a_dry_run_kubelet_call_is_still_a_kubelet_call() -> None:
    event = _kubelet("configz")
    event["requestURI"] += "?dryRun=All"
    assert _run([event, QUIET])["verdict"] == "undetermined"


def test_an_encoded_question_mark_does_not_hide_a_dot_dot_path() -> None:
    """rt6 F4: `pods%3F/../exec` decodes to `pods?/../exec`, which the API server joins to `/exec`."""
    event = _kubelet("x") | {"requestURI": "/api/v1/nodes/n1/proxy/pods%3F/../exec/shop/web-5d8f-x7k2q/a"}
    assert _run([event, QUIET])["verdict"] == "undetermined"


@pytest.mark.parametrize(
    ("node", "path", "verdict"),
    [("proxypods", "exec/shop/web-5d8f-x7k2q/a", "undetermined"), ("proxy-1", "metrics", "contained")],
)
def test_a_node_whose_name_starts_with_proxy_is_read_by_its_path(node: str, path: str, verdict: str) -> None:
    """rt6 F5: the path was cut at the first `/proxy`, which a node's name may hold."""
    assert _run([_kubelet(path, node=node), QUIET])["verdict"] == verdict
