"""A pod's token used from somewhere that is not the pod (G487).

A bound ServiceAccount token names the pod it was issued to, and the API server writes that name and the pod's UID
into every audit event the token makes (`user.extra`). It also writes the address the request came from. The input's
Pod objects, when they were exported from a cluster, carry the pod's own address and its node's. A request made with
the pod's token from an address that is neither is the token working somewhere else: whoever holds it can act as the
workload without being inside it, which is a path out that no manifest shows.

Three things keep this honest:

- the address compared is the one the API server saw the connection come from (the last of `sourceIPs`), never an
  `X-Forwarded-For` entry, which the client writes;
- a log in which no pod's request comes from that pod's own address or node says that something between the pods and
  the API server (a load balancer, NAT) hides them, so nothing is compared, and the report says so;
- a token issued to an earlier pod of the same name (another UID) is not compared with this pod's addresses.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from kube_noob.containment import assess, profile, runtime
from tests.containment_as_read import as_read
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
SA = "system:serviceaccount:shop:default"
T0, T1, T2 = "2026-12-08T10:00:00Z", "2026-12-08T11:00:00Z", "2026-12-08T12:00:00Z"
POD_IP, NODE_IP, OTHER = "10.244.1.7", "192.168.0.11", "10.244.3.9"
UID = "3c5e2b1a-0000-4000-8000-000000000001"
REASON = 'RBAC: allowed by RoleBinding "r/shop" of Role "r" to ServiceAccount "default/shop"'


def _pod(name: str = "web", *, status: bool = True, uid: str = UID) -> Doc:
    spec = copy.deepcopy(_dep()["spec"]["template"]["spec"])
    spec["automountServiceAccountToken"] = True
    pod: Doc = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "uid": uid, "labels": {"app": name}},
        "spec": spec,
    }
    if status:
        pod["status"] = {
            "podIP": POD_IP,
            "podIPs": [{"ip": POD_IP}],
            "hostIP": NODE_IP,
            "hostIPs": [{"ip": NODE_IP}],
        }
    return pod


def _use(source: list[str], *, pod: str = "web", uid: str = UID, at: str = T1, n: int = 0, **over: Any) -> Doc:
    """One request the pod's token made: reading a ConfigMap, which bears on no other check."""
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"use-{n}-{at}",
        "stage": "ResponseComplete",
        "verb": "get",
        "user": {
            "username": SA,
            "extra": {
                "authentication.kubernetes.io/pod-name": [pod],
                "authentication.kubernetes.io/pod-uid": [uid],
            },
        },
        "sourceIPs": source,
        "objectRef": {"resource": "configmaps", "namespace": NS, "name": "x"},
        "responseStatus": {"code": 200},
        "requestReceivedTimestamp": at,
        "stageTimestamp": at,
        "annotations": {
            "authorization.k8s.io/decision": "allow",
            "authorization.k8s.io/reason": REASON,
        },
        **over,
    }


OPENING = {
    "kind": "Event",
    "auditID": "opening",
    "stage": "ResponseComplete",
    "verb": "get",
    "user": {"username": "jane"},
    "objectRef": {"resource": "configmaps", "namespace": NS, "name": "x"},
    "responseStatus": {"code": 200},
    "stageTimestamp": "2026-12-08T09:59:00Z",
}
CLOSING = {**OPENING, "auditID": "closing", "stageTimestamp": T2}
#: The pod's own request from its own address: proof that this log shows where pods' requests come from.
HOME = _use([POD_IP], at="2026-12-08T10:30:00Z", n=1)
RULES = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]


def _docs(*pods: Doc) -> list[Doc]:
    role = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "r", "namespace": NS}}
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "r", "namespace": NS},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "r"},
        "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": NS}],
    }
    return [*(pods or (_pod(),)), *BASE, {**role, "rules": RULES}, binding]


def _run(events: list[Doc], docs: list[Doc] | None = None) -> Doc:
    text = "\n".join(json.dumps(e) for e in [OPENING, *events, CLOSING])
    log = runtime.read(text.splitlines(), since=T0)
    given = copy.deepcopy(docs if docs is not None else _docs())
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, log=log)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == "Pod/shop/web"]
    return dict(found)


def test_the_negative_control_a_token_used_from_its_own_pod_or_node_is_quiet() -> None:
    """Requests from the pod's address, or all from its node's (a CNI that masquerades traffic leaving the pod
    network), are the token where it belongs. Both at once is G558's case."""
    for uses in ([HOME, _use([POD_IP], n=2)], [_use([NODE_IP], at="2026-12-08T10:30:00Z", n=1), _use([NODE_IP], n=2)]):
        report = _run(uses)
        assert report["verdict"] == "contained", _web(report)["reasons"]
        assert report["runtime"]["tokenAway"] == []
        assert report["runtime"]["tokenUse"]["compared"] == 2


def test_a_token_used_from_another_address_takes_the_verdict_away() -> None:
    report = _run([HOME, _use([OTHER], n=2)])
    assert report["verdict"] == "undetermined"
    web = _web(report)
    assert web["objectives"]["RC-2"] == "undetermined"
    assert any(OTHER in r and "neither" in r for r in web["reasons"]), web["reasons"]
    (away,) = report["runtime"]["tokenAway"]
    assert away["pod"] == f"{NS}/web" and away["from"] == OTHER
    assert any("token away from its pod" in line and OTHER in line for line in assess.render_text(report))


def test_a_forwarded_for_header_naming_the_pod_does_not_hide_where_the_request_came_from() -> None:
    """`sourceIPs` lists X-Forwarded-For first and the connection's own address last; the client writes the header."""
    report = _run([HOME, _use([POD_IP, OTHER], n=2)])
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["tokenAway"][0]["from"] == OTHER


def test_a_refused_request_still_shows_where_the_token_is() -> None:
    """The API server turned the request down; the token was still presented from somewhere else."""
    report = _run([HOME, _use([OTHER], n=2, responseStatus={"code": 403})])
    assert report["verdict"] == "undetermined"


def test_a_log_that_never_shows_a_pod_its_own_address_compares_nothing_and_says_so() -> None:
    """Behind a load balancer every request comes from the balancer: nothing can be compared. This test used to
    assert `contained` here, which claimed the token was used nowhere else when nobody could tell (G509): the
    workload whose token was used is undetermined on RC-2, and the report names the pod and why."""
    report = _run([_use([OTHER], n=1), _use([OTHER], n=2)])
    assert report["verdict"] == "undetermined"
    assert _web(report)["objectives"]["RC-2"] == "undetermined"
    use = report["runtime"]["tokenUse"]
    assert use["compared"] == 0 and "hides" in use["notCompared"]
    (entry,) = use["uncompared"]
    assert (entry["pod"], entry["requests"], entry["sources"]) == ("shop/web", 2, [OTHER])
    assert "load balancer" in entry["why"]
    assert any("token" in line and "not compared" in line for line in assess.render_text(report))


def test_a_token_of_an_earlier_pod_of_the_same_name_is_not_compared_with_this_one() -> None:
    """Not compared with this pod's addresses -- and not clean either: the earlier pod's address is not in the input,
    so where its token was used cannot be told (rt18 M1; this test used to assert `contained`)."""
    report = _run([HOME, _use([OTHER], uid="another-uid", n=2)])
    assert report["verdict"] == "undetermined"
    use = report["runtime"]["tokenUse"]
    assert use["earlierPod"] == 1 and "earlier pod" in use["uncompared"][0]["why"]


def test_a_pod_without_status_is_not_compared() -> None:
    """A manifest from git has no addresses; the check needs a cluster export's Pods. Its token was used, and where
    cannot be told, so the workload is undetermined on RC-2, not contained (G509; this test used to assert it was)."""
    report = _run([_use([OTHER], n=2)], _docs(_pod(status=False)))
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["tokenUse"]["compared"] == 0
    assert "no status" in report["runtime"]["tokenUse"]["uncompared"][0]["why"]


def test_an_impersonated_request_is_not_a_token_out_of_its_pod() -> None:
    """Somebody allowed to impersonate the account acted as it from their own address; that is the impersonation
    right, which the static reading already follows, not the pod's token."""
    acted = {"username": SA, "extra": {"authentication.kubernetes.io/pod-name": ["web"]}}
    report = _run([HOME, _use([OTHER], n=2, user={"username": "jane"}, impersonatedUser=acted)])
    assert report["verdict"] == "contained"


def test_a_token_taken_before_the_review_is_still_held_after_it() -> None:
    """A bound token stays valid for up to a year when the API server extends it for old clients: a theft before the
    manifests were collected is not in them."""
    report = _run([HOME, _use([OTHER], at="2026-12-08T09:59:30Z", n=2)])
    assert report["verdict"] == "undetermined"


def test_addresses_are_compared_as_addresses() -> None:
    """The same IPv6 address written two ways is one address."""
    pod = _pod()
    pod["status"]["podIPs"].append({"ip": "fd00:0:0:1::7"})
    report = _run([HOME, _use(["fd00:0000:0000:0001:0000:0000:0000:0007"], n=2)], _docs(pod))
    assert report["verdict"] == "contained"


# -- red team rt4 and fable1 (G487) ----------------------------------------------------------------------------------

WORKER_IP = "10.244.2.5"


def _worker() -> Doc:
    pod = _pod("worker", uid="3c5e2b1a-0000-4000-8000-000000000002")
    pod["status"].update({"podIP": WORKER_IP, "podIPs": [{"ip": WORKER_IP}]})
    return pod


def test_a_token_used_from_another_pods_own_address_is_decisive_without_any_home_request() -> None:
    """rt4 F1: a pod that never calls the API, and its token used from another pod. No request came from its own
    pod, so the check compared nothing and read contained, exit 0. A load balancer or NAT cannot produce another pod's
    own address: any request from an address the input places shows that addresses are not hidden."""
    report = _run([_use([WORKER_IP], n=2)], _docs(_pod(), _worker()))
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["tokenAway"][0]["from"] == WORKER_IP


def test_a_stolen_token_that_impersonates_somebody_is_still_compared() -> None:
    """rt4 F2: the request authenticated with the pod's token, from elsewhere, and asked to act as another account.
    The token that was presented is the authenticating user's, whoever it then acted as."""
    acted = {"username": "system:serviceaccount:shop:other"}
    report = _run([HOME, _use([OTHER], n=2, impersonatedUser=acted)])
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["tokenAway"][0]["from"] == OTHER


def test_an_ipv4_address_written_as_ipv6_is_the_same_address() -> None:
    """rt4 F3: `::ffff:10.244.1.7` is the pod's own address, re-spelled by whatever processed the log."""
    report = _run([HOME, _use([f"::ffff:{POD_IP}"], n=2)])
    assert report["verdict"] == "contained"


def test_a_refused_request_with_the_token_of_a_pod_said_to_hold_none_contradicts_the_review() -> None:
    """fable1: the API server authenticates before it authorizes, so a 403 still shows the token was presented. The
    static reading said the pod holds no token; that contradiction was skipped for a refused request."""
    pod = _pod()
    pod["spec"]["automountServiceAccountToken"] = False
    refused = _use([POD_IP], n=2, responseStatus={"code": 403})
    report = _run([refused], _docs(pod))
    assert report["verdict"] in {"undetermined", "contradicted"}, _web(report)["reasons"]
    # The negative control: no request at all leaves the static reading alone.
    assert _run([], _docs(pod))["verdict"] == "contained"


def test_the_text_names_the_pod_and_the_address() -> None:
    lines = assess.render_text(_run([HOME, _use([OTHER], n=2)]))
    assert f"the token of pod 'shop/web' was used from {OTHER}" in "\n".join(lines)


def test_a_kubelet_on_its_node_shows_the_log_sees_addresses() -> None:
    """rt4 A1c: the pod never calls the API; its node's kubelet does, from the node's address. That is enough to know
    nothing hides where requests come from, so the token used from outside is caught."""
    kubelet = {**OPENING, "auditID": "kubelet", "user": {"username": "system:node:n1"}, "sourceIPs": [NODE_IP]}
    assert _run([kubelet, _use([OTHER], n=2)])["verdict"] == "undetermined"
    # Behind a load balancer the kubelet's requests come from the balancer too: still nothing is compared, and the
    # token's use is undetermined, not clean (G509).
    hidden = {**kubelet, "sourceIPs": ["10.0.0.4"]}
    report = _run([hidden, _use([OTHER], n=2)])
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["tokenUse"]["compared"] == 0 and report["runtime"]["tokenUse"]["uncompared"]


def test_a_workloads_account_that_impersonated_somebody_shows_a_right_the_input_may_not_hold() -> None:
    """rt4 F2: a denied impersonation is refused before it is logged, so a logged `impersonatedUser` shows the
    account holds the right. The input may not hold it; whoever the account became is outside the review."""
    acted = {"username": "system:serviceaccount:shop:other"}
    report = _run([HOME, _use([POD_IP], n=2, impersonatedUser=acted)])
    assert report["verdict"] == "undetermined"
    assert any("impersonated" in r for r in _web(report)["reasons"]), _web(report)["reasons"]
    # The negative control: somebody else impersonating, from their own machine, is not this workload's doing.
    other = _use([OTHER], n=3, user={"username": "jane"}, impersonatedUser=acted)
    assert _run([HOME, other])["verdict"] == "contained"
