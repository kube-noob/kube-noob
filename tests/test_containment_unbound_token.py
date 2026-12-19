"""A reviewed workload's ServiceAccount token that names no pod, used from elsewhere (Fable FP-4).

A token bound to a pod carries the pod's name, and G487 compares where it was used with that pod's address. A token
bound to no pod (a legacy Secret token, or one minted by a TokenRequest with no bound object) carries only the
account. It has every right the workload's pods have. Used from an address that is no pod running as that account,
nor their node, the account acts outside the workload; before this the request was skipped (`if not pod: continue`)
and the workload read contained, exit 0.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_token_away import HOME, NODE_IP, OTHER, POD_IP, SA, _docs, _pod, _run, _use, _web

Doc = dict[str, Any]


def _unbound(source: list[str], *, user: str = SA, n: int = 0, **over: Any) -> Doc:
    """A request with the account's token and no pod binding: `user.extra` names no pod."""
    return _use(source, n=100 + n, **over) | {"user": {"username": user, "groups": ["system:serviceaccounts"]}}


def test_the_accounts_token_used_from_elsewhere_is_not_a_pass() -> None:
    report = _run([HOME, _unbound([OTHER])])
    web = _web(report)
    assert web["objectives"]["RC-2"] == "undetermined"
    assert report["verdict"] != "contained"
    (found,) = report["runtime"]["tokenUse"]["unbound"]
    assert found["account"] == SA and found["sources"] == [OTHER] and found["requests"] == 1


def test_the_accounts_token_used_from_its_own_pod_or_node_is_at_home() -> None:
    report = _run([HOME, _unbound([POD_IP]), _unbound([NODE_IP], n=1)])
    assert _web(report)["objectives"]["RC-2"] == "contained"
    assert report["runtime"]["tokenUse"]["unbound"] == []


def test_an_account_no_reviewed_workload_runs_as_changes_nothing() -> None:
    other = "system:serviceaccount:shop:builder"
    report = _run([HOME, _unbound([OTHER], user=other)])
    assert report["verdict"] == "contained" and report["runtime"]["tokenUse"]["unbound"] == []


def test_without_a_status_for_any_pod_of_the_account_nothing_places_it() -> None:
    report = _run([HOME, _unbound([OTHER])], _docs(_pod(status=False)))
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    (found,) = report["runtime"]["tokenUse"]["unbound"]
    assert "no Pod running as it" in found["why"]


def test_an_impersonated_request_is_still_made_with_the_accounts_token() -> None:
    asked = _unbound([OTHER]) | {"impersonatedUser": {"username": "jane"}}
    report = _run([HOME, asked])
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    (found,) = report["runtime"]["tokenUse"]["unbound"]
    assert found["account"] == SA and found["sources"] == [OTHER]


def test_a_controllers_unbound_token_is_not_a_reviewed_workloads() -> None:
    ctl = "system:serviceaccount:kube-system:replicaset-controller"
    report = _run([HOME, _unbound([OTHER], user=ctl)])
    assert report["verdict"] == "contained"
