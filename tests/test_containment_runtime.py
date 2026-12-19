"""What happened to a contained workload WHILE IT RAN: the API audit log against the verdict (G479).

A verdict is about the objects it read. Between then and now somebody may have opened a NetworkPolicy, bound a role,
put a debugging container into the pod or run a command in it, and nothing in the manifests says so. The audit log does.
The rule every test here holds: **the log can only take a verdict away.** An event is evidence; a log that shows
nothing is not, because an audit policy that records nothing writes the same empty file as a cluster where nothing
happened.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.containment import assess, profile, runtime
from kube_noob.errors import KubeNoobError
from tests.containment_as_read import as_read
from tests.test_containment_sideways import ALL, BASE, NS, _dep, _grant

Doc = dict[str, Any]
WEB = "Deployment/shop/web"
SA = "system:serviceaccount:shop:default"
T0, T1, T2 = "2026-12-08T10:00:00Z", "2026-12-08T11:00:00.000000Z", "2026-12-08T12:00:00Z"


def _event(
    verb: str, resource: str, name: str = "", group: str = "", sub: str = "", user: str = "jane", **over: Any
) -> Doc:
    ref: Doc = {"resource": resource, "namespace": NS, "name": name, "apiGroup": group, "subresource": sub}
    body: Doc = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"{verb}-{resource}-{sub}-{name}-{user}-{over.get('at', T1)}",
        "stage": "ResponseComplete",
        "verb": verb,
        "user": {"username": user},
        "objectRef": {k: v for k, v in ref.items() if v},
        "responseStatus": {"code": over.pop("code", 200)},
        "stageTimestamp": over.pop("at", T1),
        "annotations": {"authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": ""},
    }
    return {**body, **over}


QUIET = _event("get", "configmaps", "x", at=T2)


#: A real log began before the review: every list of events below starts with this one, so that the case is about its
#: own events and not about a log that starts late (which has a test of its own).
OPENING = _event("get", "configmaps", "x", at="2026-12-08T09:59:00Z") | {"auditID": "opening"}


def _run(events: list[Doc] | str, docs: list[Doc] | None = None, since: str | None = T0) -> Doc:
    text = events if isinstance(events, str) else "\n".join(json.dumps(e) for e in [OPENING, *events])
    log = runtime.read(text.splitlines(), since=since)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, log=log)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == WEB]
    return dict(found)


def test_a_log_in_which_nothing_relevant_happened_leaves_the_verdict_alone() -> None:
    """The negative control: reads, status reports, other namespaces and refused requests are not changes."""
    report = _run(
        [
            QUIET,
            _event(
                "patch",
                "deployments",
                "web",
                "apps",
                "status",
                "system:serviceaccount:kube-system:deployment-controller",
            ),
            _event("update", "leases", "x", "coordination.k8s.io"),
            _event("delete", "networkpolicies", "deny", "networking.k8s.io", code=403),
            _event("create", "pods", "web-5d8f-x7k2q", user="system:serviceaccount:kube-system:replicaset-controller"),
            {
                **_event("delete", "networkpolicies", "deny", "networking.k8s.io"),
                "objectRef": {
                    "resource": "networkpolicies",
                    "namespace": "other",
                    "name": "deny",
                    "apiGroup": "networking.k8s.io",
                },
            },
            _event("patch", "deployments", "web", "apps") | {"requestURI": "/apis/apps/v1/x?dryRun=All"},
        ]
    )
    assert report["verdict"] == "contained", _web(report)["reasons"]
    assert report["runtime"]["changed"] == report["runtime"]["entered"] == []


@pytest.mark.parametrize(
    ("event", "objective"),
    [
        (_event("delete", "networkpolicies", "deny", "networking.k8s.io"), "RC-4"),
        (_event("create", "networkpolicies", "open", "networking.k8s.io"), "RC-4"),
        (_event("deletecollection", "networkpolicies", "", "networking.k8s.io"), "RC-4"),
        (_event("patch", "ciliumnetworkpolicies", "x", "cilium.io"), "RC-4"),
        (_event("create", "rolebindings", "x", "rbac.authorization.k8s.io"), "RC-2"),
        (_event("update", "clusterroles", "x", "rbac.authorization.k8s.io"), "RC-2"),
        (_event("patch", "serviceaccounts", "default"), "RC-2"),
        (_event("patch", "namespaces", NS), "RC-5"),
        (_event("patch", "namespaces", NS, sub="status"), "RC-5"),
        (_event("create", "mutatingwebhookconfigurations", "x", "admissionregistration.k8s.io"), "RC-5"),
        (_event("patch", "securitycontextconstraints", "x", "security.openshift.io"), "RC-5"),
        (_event("update", "clusterpolicies", "x", "kyverno.io"), "RC-5"),
        (_event("patch", "deployments", "web", "apps"), "RC-1"),
        (_event("patch", "pods", "web-5d8f-x7k2q"), "RC-1"),
    ],
)
def test_a_change_to_what_the_verdict_rests_on_takes_it_away(event: Doc, objective: str) -> None:
    report = _run([event, QUIET])
    assert report["verdict"] == "undetermined"
    assert report["exitCode"] == 5
    assert _web(report)["objectives"][objective] == "undetermined"
    assert len(report["runtime"]["changed"]) == 1


@pytest.mark.parametrize(
    ("sub", "verb", "code"),
    [("exec", "create", 101), ("exec", "get", 101), ("attach", "create", 200), ("ephemeralcontainers", "patch", 200)],
)
def test_somebody_inside_the_running_container_takes_it_away(sub: str, verb: str, code: int) -> None:
    report = _run([_event(verb, "pods", "web-5d8f-x7k2q", sub=sub, code=code), QUIET])
    assert _web(report)["objectives"]["RC-1"] == "undetermined"
    (entered,) = report["runtime"]["entered"]
    assert entered["pod"] == "shop/web-5d8f-x7k2q"
    assert entered["by"] == "jane"


def test_an_exec_that_is_still_open_counts() -> None:
    """An exec session is logged at ResponseStarted; ResponseComplete comes when it ends, which may be never."""
    event = _event("create", "pods", "web-5d8f-x7k2q", sub="exec", code=101, stage="ResponseStarted")
    assert _run([event, QUIET])["verdict"] == "undetermined"


def test_an_attempt_that_was_refused_is_reported_and_changes_nothing() -> None:
    report = _run([_event("create", "pods", "web-5d8f-x7k2q", sub="exec", code=403), QUIET])
    assert report["verdict"] == "contained"
    assert report["runtime"]["refused"] == 1


def test_a_pod_of_the_input_is_matched_by_its_owner_and_not_only_by_its_name() -> None:
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "odd-name", "namespace": NS},
        "spec": _dep()["spec"]["template"]["spec"],
    }
    report = _run([_event("create", "pods", "odd-name", sub="exec", code=101), QUIET], [_dep(), pod, *BASE])
    assert {w["workload"]: w["verdict"] for w in report["workloads"]}["Pod/shop/odd-name"] == "undetermined"
    assert _web(report)["verdict"] == "contained"


def test_an_exec_into_a_pod_nothing_here_owns_is_named_and_not_dropped() -> None:
    report = _run([_event("create", "pods", "stranger", sub="exec", code=101), QUIET])
    assert report["runtime"]["unmatched"] == ["shop/stranger"]


@pytest.mark.parametrize("at", ["2026-12-08T09:59:59Z", "2026-12-08T09:59:59.999999Z"])
def test_a_change_from_before_the_input_was_collected_is_already_in_it(at: str) -> None:
    # The input agrees: it holds no policy "old". One it still holds is a contradiction (G548).
    before = _event("delete", "networkpolicies", "old", "networking.k8s.io", at=at)
    assert _run([before, QUIET])["verdict"] == "contained"
    assert _run([before, QUIET], since=None)["verdict"] == "undetermined"  # nobody said when the input was collected


def test_an_event_whose_time_cannot_be_read_is_not_assumed_old() -> None:
    event = _event("delete", "networkpolicies", "deny", "networking.k8s.io", stageTimestamp="yesterday")
    assert _run([event, QUIET])["verdict"] == "undetermined"


# -- silence is not evidence ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["", "\n\n"])
def test_an_empty_log_is_not_a_clean_one(text: str) -> None:
    assert _run(text)["verdict"] == "undetermined"


def test_a_log_that_ends_before_the_input_was_collected_says_nothing_about_after() -> None:
    old = _event("get", "configmaps", "x", at="2026-12-08T09:00:00Z")
    report = _run([old])
    assert report["verdict"] == "undetermined"
    assert any("ends before" in r for r in report["runtime"]["reasons"])


@pytest.mark.parametrize("junk", ["{not json", '{"kind":"Event"', "plain text", '{"kind":"Pod"}', "[1]"])
def test_a_line_that_cannot_be_read_is_not_a_line_in_which_nothing_happened(junk: str) -> None:
    report = _run(json.dumps(QUIET) + "\n" + junk)
    assert report["verdict"] == "undetermined"
    assert report["runtime"]["unread"] == 1


def test_the_log_never_makes_a_verdict_better() -> None:
    worse = [_dep("web", {"hostPID": True}), *BASE]
    assert _run([QUIET], worse)["verdict"] == "not-contained"
    closed = assess.assess_documents([_dep(), *BASE], profile.Profile(), input_digest="d" * 64)
    log = runtime.read([json.dumps(QUIET)], since=T0)
    opened = assess.assess_documents([_dep(), *BASE], profile.Profile(), input_digest="d" * 64, log=log)
    assert closed["verdict"] == opened["verdict"] == "undetermined"


def test_without_a_log_the_report_does_not_claim_to_have_read_one() -> None:
    report = assess.assess_documents([_dep(), *BASE], profile.Profile(ALL), input_digest="d" * 64)
    assert report["runtime"] is None


# -- the second red team (G479) --------------------------------------------------------------------------------------

EXEC = _event("create", "pods", "web-5d8f-x7k2q", sub="exec", code=101)


def test_a_client_chosen_audit_id_hides_nothing() -> None:
    """A client may set its own audit ID, so two events under one ID are two events."""
    reused = {**_event("get", "configmaps", "x"), "auditID": "same"}
    assert _run([reused, {**EXEC, "auditID": "same"}, QUIET])["verdict"] == "undetermined"
    refused, allowed = {**EXEC, "auditID": "x", "responseStatus": {"code": 403}}, {**EXEC, "auditID": "x"}
    assert _run([refused, allowed, QUIET])["verdict"] == "undetermined"


def test_an_rbac_object_named_system_is_still_an_rbac_object() -> None:
    write = _event("create", "clusterrolebindings", "system:evil", "rbac.authorization.k8s.io")
    assert _run([write, QUIET])["verdict"] == "undetermined"
    bootstrap = {**write, "user": {"username": "system:apiserver"}}
    assert _run([bootstrap, QUIET])["verdict"] == "contained"


def test_a_pod_created_by_hand_is_a_workload_nobody_reviewed_whatever_its_name() -> None:
    for name in ("web-evil", "stranger"):
        assert _run([_event("create", "pods", name), QUIET])["verdict"] == "undetermined", name


@pytest.mark.parametrize(
    "user",
    ["system:serviceaccount:kube-system:tiller", "system:node:n1", "system:serviceaccount:openshift-infra:helper"],
)
def test_only_the_clusters_own_controllers_are_trusted_to_make_pods(user: str) -> None:
    assert _run([_event("create", "pods", "web-5d8f-zzzzz", user=user), QUIET])["verdict"] == "undetermined"
    assert _run([_event("patch", "deployments", "web", "apps", user=user), QUIET])["verdict"] == "undetermined"


def test_a_command_run_before_the_input_was_collected_is_not_in_the_input() -> None:
    """A Deployment's manifest carries no trace of an exec, so an earlier exec is not "already in" it."""
    early = {**EXEC, "stageTimestamp": "2026-12-08T09:59:59Z"}
    assert _run([early, QUIET])["verdict"] == "undetermined"


def test_a_command_run_through_the_nodes_kubelet_proxy_is_somebody_inside() -> None:
    proxied = _event("create", "nodes", "n1", sub="proxy", code=101) | {
        "requestURI": "/api/v1/nodes/n1/proxy/exec/shop/web-5d8f-x7k2q/a?command=sh",
        "objectRef": {"resource": "nodes", "name": "n1", "subresource": "proxy"},
    }
    report = _run([proxied, QUIET])
    assert _web(report)["objectives"]["RC-1"] == "undetermined"


def test_an_exec_into_a_pod_the_review_did_not_hold_refutes_that_it_held_them_all() -> None:
    report = _run([_event("create", "pods", "stranger", sub="exec", code=101), QUIET])
    assert report["verdict"] == "undetermined"


@pytest.mark.parametrize("code", [500, 504, 0])
def test_a_write_that_failed_on_the_server_may_still_have_happened(code: int) -> None:
    write = _event("delete", "networkpolicies", "deny", "networking.k8s.io", code=code)
    assert _run([write, QUIET])["verdict"] == "undetermined"


def test_a_log_that_begins_after_the_input_was_collected_misses_the_time_between() -> None:
    late = _event("get", "configmaps", "x", at="2026-12-08T12:00:00Z")
    report = _run(json.dumps(late))
    assert report["verdict"] == "undetermined"
    assert any("begins after" in r for r in report["runtime"]["reasons"])


def test_a_dry_run_changed_nothing() -> None:
    """GitOps controllers dry-run every object on every interval; that is not a change."""
    dry = _event("patch", "networkpolicies", "deny", "networking.k8s.io") | {
        "requestURI": "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/deny?dryRun=All&fieldManager=flux"
    }
    assert _run([dry, QUIET])["verdict"] == "contained"
    real = {**dry, "requestURI": "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/deny?dryRun=None"}
    assert _run([real, QUIET])["verdict"] == "undetermined"


@pytest.mark.parametrize("group", ["crd.antrea.io", "cilium.io"])
def test_more_policy_kinds_are_policies(group: str) -> None:
    for resource in ("networkpolicies", "ciliumcidrgroups", "clusternetworkpolicies"):
        assert _run([_event("patch", resource, "x", group), QUIET])["verdict"] == "undetermined", resource


def test_a_cloud_identity_association_written_since_is_a_change() -> None:
    write = _event("create", "podidentityassociations", "x", "eks.services.k8s.aws")
    assert _run([write, QUIET])["verdict"] == "undetermined"


def test_an_impersonated_account_is_the_account() -> None:
    reason = 'RBAC: allowed by RoleBinding "hidden/shop" of Role "r" to ServiceAccount "default/shop"'
    used = _event("get", "secrets", "x", user="jane") | {
        "impersonatedUser": {"username": SA},
        "annotations": {"authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": reason},
    }
    assert _run([used, QUIET], HELD)["verdict"] == "undetermined"


@pytest.mark.parametrize("bad", ["0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"])
def test_a_time_at_the_edge_of_the_calendar_is_not_a_crash(bad: str) -> None:
    assert _run([{**EXEC, "stageTimestamp": bad}, QUIET])["verdict"] == "undetermined"


def test_a_directory_given_as_the_log_is_a_usage_error(tmp_path: Path) -> None:
    from kube_noob.cli import main

    argv = _files(tmp_path, json.dumps(QUIET))
    assert main([*argv[:-1], str(tmp_path)]) == 2


def test_many_events_for_many_workloads_finish(tmp_path: Path) -> None:
    import time

    docs = [*[_dep(f"w{i}") for i in range(300)], *BASE]
    reads = [
        _event("get", "configmaps", "x", user=SA) | {"auditID": f"r{i}", "user": {"username": SA, "extra": {}}}
        for i in range(5000)
    ]
    writes = [
        _event("create", "rolebindings", f"b{i}", "rbac.authorization.k8s.io") | {"auditID": f"w{i}"}
        for i in range(300)
    ]
    started = time.monotonic()
    report = _run([*reads, *writes, QUIET], docs)
    elapsed = time.monotonic() - started
    assert report["verdict"] == "undetermined"
    assert elapsed < 60, elapsed


def test_an_exec_logged_only_when_it_was_received_still_counts() -> None:
    """An audit policy may omit the later stages. A request received and never answered in the log is not refused."""
    received = {**EXEC, "stage": "RequestReceived", "responseStatus": None}
    assert _run([received, QUIET])["verdict"] == "undetermined"
    refused = {**EXEC, "auditID": "z", "responseStatus": {"code": 403}}
    assert _run([{**received, "auditID": "z"}, refused, QUIET])["verdict"] == "contained"


def _received(audit_id: str, at: str, **over: Any) -> Doc:
    """One exec request as the API server logs it at each stage: every stage carries the time it was received."""
    return {**EXEC, "auditID": audit_id, "requestReceivedTimestamp": at, "stageTimestamp": at, **over}


def test_a_refusal_of_another_request_does_not_erase_an_exec_into_the_pod() -> None:
    """rt3 F1: a received-only exec was dropped when ANY refused event named the same pod and user -- a 400 for a
    container that does not exist, earlier or later, under another audit ID -- and the review read contained, exit 0.
    A request is matched to its own answer: the same audit ID, received at the same time."""
    session = _received("a2", "2026-12-08T10:05:00.000001Z", stage="RequestReceived", responseStatus=None)
    for refusal in (
        _received("a1", "2026-12-08T10:01:00.000001Z", responseStatus={"code": 400}),
        _received("a3", "2026-12-08T10:09:00.000001Z", responseStatus={"code": 403}),
        # A client chooses its own audit ID: the same ID on another request is still another request.
        _received("a2", "2026-12-08T10:09:00.000001Z", responseStatus={"code": 403}),
    ):
        assert _run([refusal, session, QUIET])["verdict"] == "undetermined", refusal
    # The negative control: the request's own answer, a refusal, means it did not happen.
    own = _received("a2", "2026-12-08T10:05:00.000001Z", responseStatus={"code": 403})
    own["stageTimestamp"] = "2026-12-08T10:05:00.000900Z"
    assert _run([session, own, QUIET])["verdict"] == "contained"


def test_a_delete_of_many_pods_adds_no_workload() -> None:
    """rt3 F3: `deletecollection` removes workloads, as `delete` does; neither shows one the input lacks."""
    report = _run([_event("deletecollection", "pods", user="bob"), QUIET])
    assert _web(report)["objectives"]["RC-4"] != "undetermined"


def test_an_exec_kept_from_its_received_stage_is_inside_the_span_the_log_covers() -> None:
    """rt3 F4: the log's span ignored the exec it kept, and said it ended before the input was collected."""
    log = runtime.read(
        [
            json.dumps(OPENING),
            json.dumps(_received("a2", "2026-12-08T10:05:00Z", stage="RequestReceived", responseStatus=None)),
        ],
        since=T0,
    )
    assert log.last is not None and log.last.isoformat().startswith("2026-12-08T10:05")
    assert not any("ends before" in r for r in log.reasons)


def test_a_workload_changed_in_a_reviewed_namespace_that_the_input_does_not_hold() -> None:
    """The review claimed it held every workload; the log shows one it did not."""
    report = _run([_event("patch", "deployments", "somebody-else", "apps"), QUIET])
    assert _web(report)["objectives"]["RC-4"] == "undetermined"


# -- the log against an accepted assumption ---------------------------------------------------------------------------

#: The workload's own pod, exported with its status: the account's requests below come from its address, so where its
#: token was used is placed (G549) and each case is about the right the account used.
POD_IP = "10.244.1.7"
PLACED = {
    "apiVersion": "v1",
    "kind": "Pod",
    "metadata": {"name": "web-5d8f-x7k2q", "namespace": NS},
    "spec": {"serviceAccountName": "default", "containers": [{"name": "app", "image": "nginx"}]},
    "status": {"podIP": POD_IP, "podIPs": [{"ip": POD_IP}]},
}
HELD = [_dep("web", {"automountServiceAccountToken": True}), PLACED, *BASE]


def _as_sa(verb: str, resource: str, reason: str, **over: Any) -> Doc:
    notes = {"authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": reason}
    return _event(verb, resource, "x", user=SA, annotations=notes, sourceIPs=[POD_IP], **over)


def test_a_right_the_account_used_and_the_input_does_not_grant_refutes_the_rbac_assumption() -> None:
    """The profile accepts `rbac-input-complete`. The log shows the account reading a Secret under a RoleBinding the
    input does not hold, so the input is not complete, whatever the profile says."""
    used = _as_sa(
        "get", "secrets", 'RBAC: allowed by RoleBinding "hidden/shop" of Role "r" to ServiceAccount "default/shop"'
    )
    report = _run([used, QUIET], HELD)
    assert report["verdict"] == "undetermined"
    assert any("the input does not hold" in r for r in _web(report)["reasons"])


def test_a_right_the_input_grants_refutes_nothing() -> None:
    rules = [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]
    used = _as_sa(
        "get", "configmaps", 'RBAC: allowed by RoleBinding "r/shop" of Role "r" to ServiceAccount "default/shop"'
    )
    assert _run([used, QUIET], [*HELD, *_grant(rules)])["verdict"] == "contained"


@pytest.mark.parametrize(
    "reason",
    [
        'RBAC: allowed by ClusterRoleBinding "system:basic-user" of ClusterRole "system:basic-user" to Group "x"',
        "",
    ],
)
def test_what_every_account_may_do_refutes_nothing(reason: str) -> None:
    assert _run([_as_sa("create", "selfsubjectaccessreviews", reason), QUIET], HELD)["verdict"] == "contained"


def test_an_account_the_review_says_no_pod_holds_and_the_log_says_a_pod_uses() -> None:
    """automountServiceAccountToken is false, so the review found no token; the API server saw one from the pod."""
    extra = {"authentication.kubernetes.io/pod-name": ["web-5d8f-x7k2q"]}
    used = _event("get", "configmaps", "x", user=SA) | {"user": {"username": SA, "extra": extra}}
    report = _run([used, QUIET])
    assert _web(report)["objectives"]["RC-2"] == "contradicted"
    assert report["exitCode"] == 5


# -- what runs is what was reviewed (G483) -----------------------------------------------------------------------------


def _pod(name: str, image_id: str | None, revision: str = "5d8f", owner: str = "web-5d8f") -> Doc:
    meta: Doc = {"name": name, "namespace": NS, "labels": {"app": "web", "pod-template-hash": revision}}
    if owner:
        meta["ownerReferences"] = [{"kind": "ReplicaSet", "name": owner, "controller": True}]
    pod: Doc = {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": _dep()["spec"]["template"]["spec"]}
    if image_id:
        pod["status"] = {"containerStatuses": [{"name": "a", "imageID": image_id}]}
    return pod


A, B = "registry.example.com/a@sha256:" + "a" * 64, "registry.example.com/a@sha256:" + "b" * 64


@pytest.mark.parametrize(
    ("pods", "verdict"),
    [
        ([_pod("w-1", A), _pod("w-2", B)], "undetermined"),
        ([_pod("w-1", A), _pod("w-2", A)], "contained"),
        ([_pod("w-1", A), _pod("w-2", A.replace("registry", "mirror"))], "contained"),
        ([_pod("w-1", A), _pod("w-2", None)], "contained"),
        ([_pod("w-1", A), _pod("w-2", B, "9c7a", "web-9c7a")], "contained"),  # a rollout: two templates
        ([_pod("w-1", A, owner=""), _pod("w-2", B, owner="")], "contained"),  # nobody says they are one workload
    ],
)
def test_two_pods_of_one_template_that_run_different_images_are_not_what_was_reviewed(
    pods: list[Doc], verdict: str
) -> None:
    report = assess.assess_documents([*pods, *BASE], profile.Profile(ALL), input_digest="d" * 64)
    assert report["verdict"] == verdict, [w["reasons"] for w in report["workloads"]]


# -- the command ------------------------------------------------------------------------------------------------------


def _files(tmp_path: Path, log: str) -> list[str]:
    (tmp_path / "m.yaml").write_text(yaml.safe_dump_all([_dep(), *BASE]))
    body = {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(body))
    (tmp_path / "audit.log").write_text(log)
    return [
        "posture",
        "contain",
        "-f",
        str(tmp_path / "m.yaml"),
        "--profile",
        str(tmp_path / "p.yaml"),
        "--audit-log",
        str(tmp_path / "audit.log"),
    ]


def test_the_command_reads_the_log_and_exits_with_the_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.cli import main

    argv = _files(tmp_path, json.dumps(OPENING) + "\n" + json.dumps(QUIET) + "\n")
    # G531 inverted this from exit 0: two events are too few to tell a silence from a quiet cluster, and no audit
    # policy says what was written at all, so the log is unproven and every objective read contained on what it did
    # not show. The log that does exit 0 is in tests/test_containment_unproven_evidence.py.
    assert main([*argv, "--collected-at", T0]) == 5
    out = capsys.readouterr().out
    assert "audit log: 2 event(s)" in out and "workloads: 1 contained" in out
    assert "UNDETERMINED: audit-log is unproven and RC-1, RC-2, RC-3, RC-4, RC-5 read contained" in out
    deleted = _event("delete", "networkpolicies", "deny", "networking.k8s.io")
    argv = _files(tmp_path, json.dumps(OPENING) + "\n" + json.dumps(deleted) + "\n")
    assert main([*argv, "--collected-at", T0]) == 5
    assert "changed since: 'networkpolicies shop/deny'" in capsys.readouterr().out


def test_a_time_that_is_not_one_is_a_usage_error(tmp_path: Path) -> None:
    from kube_noob.cli import main

    assert main([*_files(tmp_path, json.dumps(QUIET)), "--collected-at", "yesterday"]) == 2
    with pytest.raises(KubeNoobError):
        runtime.read([], since="yesterday")


def test_an_event_list_and_a_prefixed_line_are_read() -> None:
    """`kubectl get --raw` style lists, and `oc adm node-logs`, which writes the node's name before each event."""
    listed = json.dumps({"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": [QUIET, QUIET]})
    assert _run(listed)["runtime"]["events"] == 1  # one auditID, once
    assert _run("master-0.example.com " + json.dumps(QUIET))["runtime"]["events"] == 1


def test_names_in_the_log_print_nothing_of_their_own() -> None:
    event = _event("create", "pods", "web-5d8f-x7k2q", sub="exec", code=101, user="x\n'Deployment/shop/web': contained")
    text = "\n".join(assess.render_text(_run([event, QUIET])))
    assert "\n'Deployment/shop/web': contained" not in text
