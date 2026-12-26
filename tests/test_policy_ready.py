"""`kube-noob policy ready` (G673): which policies may go from warning to refusing."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob import policy_ready
from kube_noob.cli import main
from kube_noob.generate import policies as pol
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
T0 = datetime(2026, 12, 1, tzinfo=UTC)
MADE = {"creationTimestamp": "2026-12-01T00:00:00Z", "generation": 1}
NAME = "kube-noob-kn-s001"


def policy(spare: bool = False, rule: str = "KN-S001", actions: Any = ("Warn", "Audit")) -> list[Obj]:
    docs = pol.documents(pol.checks_for("kubernetes")[rule], "vap", "audit", "kubernetes", spare_existing=spare)
    for d in docs:
        d["metadata"] |= MADE
    docs[1]["spec"]["validationActions"] = list(actions)
    return docs


def workload(name: str = "web", privileged: bool = False, kind: str = "Deployment", **meta: Any) -> Obj:
    box = {"name": "a", "image": "registry.example.com/a:1", "securityContext": {"privileged": privileged}}
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": "shop", **meta},
            "spec": {"replicas": 1, "template": {"metadata": {}, "spec": {"containers": [box]}}}}  # fmt: skip


def by(kind: str, name: str = "web") -> list[Obj]:
    api = {
        "Job": "batch/v1",
        "CronJob": "batch/v1",
        "Rollout": "argoproj.io/v1alpha1",
        "ClusterPolicy": "nvidia.com/v1",
    }
    return [{"apiVersion": api.get(kind, "apps/v1"), "kind": kind, "name": name, "controller": True}]


SPACE = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}}


def event(hours: float, failed: Any = None, verb: str = "update", user: str = "ann", **more: Any) -> str:
    at = (T0 + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    ref = {"apiGroup": "apps", "resource": "deployments", "namespace": "shop", "name": "web"}
    body = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": f"a{hours}{user}", "stage": "ResponseComplete",
            "verb": verb, "user": {"username": user}, "objectRef": ref, "responseStatus": {"code": 200},
            "requestURI": "/apis/apps/v1/namespaces/shop/deployments/web",
            "requestReceivedTimestamp": at, "stageTimestamp": at, **more}  # fmt: skip
    if failed is not None:
        said = {"message": "m", "expressionIndex": 0, "validationActions": ["Warn", "Audit"]}
        rows = [{**said, "policy": f, "binding": f} for f in failed]
        body["annotations"] = {"validation.policy.admission.k8s.io/validation_failure": json.dumps(rows)}
    return json.dumps(body)


def quiet(first: int = 0, last: int = 24 * 9) -> list[str]:
    ref = {"apiGroup": "apps", "resource": "replicasets", "namespace": "shop", "name": "web-1"}
    return [event(h / 2, **({"objectRef": ref} if h % 2 else {})) for h in range(first * 2, last * 2)]


def ask(objects: list[Obj], log: list[str] | None = None, **more: Any) -> Obj:
    items = {"apiVersion": "v1", "kind": "List", "items": objects}
    seen = policy_ready.read_log(quiet() if log is None else log) if log != [] else None
    given = {"every": True, "complete": True} | more
    return policy_ready.report([("e.json", load_documents(json.dumps(items)))], seen, **given)


def why(r: Obj) -> str:
    return " | ".join(x["what"] for x in r["notDetermined"])


def test_a_quiet_week_and_nothing_there_that_breaks_it() -> None:
    r = ask([*policy(), SPACE, workload()])
    assert r["verdict"] == "ready" and policy_ready.exit_code(r) == 0
    row = r["bindings"][0]
    assert row["next"].startswith(f"kubectl patch validatingadmissionpolicybinding {NAME} --type merge -p ")
    assert '"validationActions":["Deny","Audit"]' in row["next"]


def test_a_quiet_log_is_not_enough() -> None:
    r = ask([*policy(), SPACE, workload(privileged=True), workload("ok")])
    assert r["verdict"] == "not-ready" and policy_ready.exit_code(r) == 1
    f = r["findings"][0]
    assert f["made"] == ["Deployment shop/web"] and f["severity"] == "high"
    assert "would not come back after a drain" in f["detail"] and "--spare-existing" in f["fix"]


def test_a_policy_that_spares_what_is_there_is_ready_with_it() -> None:
    assert ask([*policy(spare=True), SPACE, workload(privileged=True)])["verdict"] == "ready"


def test_a_set_that_belongs_to_a_deployment_is_not_told_twice() -> None:
    owner = by("Deployment", "web")
    r = ask([*policy(), SPACE, workload(privileged=True), workload("web-1", True, "ReplicaSet", ownerReferences=owner)])
    assert r["findings"][0]["made"] == ["Deployment shop/web"]


def test_what_somebody_tried_is_named_and_starts_the_time_anew() -> None:
    log = [*quiet(), event(24 * 8, [NAME], user="bob"), event(24 * 8.1, [NAME], user="bob")]
    r = ask([*policy(), SPACE, workload()], log)
    assert r["verdict"] == "not-ready"
    assert "update deployments shop/web by bob (2 times" in r["findings"][0]["tried"][0]
    assert ask([*policy(), SPACE, workload()], [*quiet(), event(5, [NAME], user="bob")])["verdict"] == "ready"


@pytest.mark.parametrize(
    "line",
    [
        event(200, [NAME], responseStatus={"code": 403}),
        event(200, ["another"], objectRef={"resource": "configmaps", "namespace": "shop", "name": "x"}),
    ],
)
def test_a_request_that_changed_nothing_here_does_not_count(line: str) -> None:
    assert ask([*policy(), SPACE, workload()], [*quiet(), line])["verdict"] == "ready"


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"log": []}, "no audit log is given"),
        ({"every": False}, "--every-api-server"),
        ({"log": quiet(0, 24 * 3)}, "without an hour missing"),
        ({"log": [*quiet(0, 24 * 8), *quiet(24 * 8 + 5, 24 * 9)]}, "without an hour missing"),
        ({"log": [*quiet(), "no json"]}, "could not be read"),
        ({"log": [*quiet(), event(200, [])]}, "and not which"),
        ({"complete": False}, "--complete"),
        ({"log": [*quiet(), event(200, ["another"])]}, "write only the first one"),
        ({"days": 30}, "30 days are asked for"),
    ],
)  # fmt: skip
def test_what_is_not_known_is_not_ready(change: Obj, said: str) -> None:
    r = ask([*policy(), SPACE, workload()], **change)
    assert r["verdict"] == "not-determined" and policy_ready.exit_code(r) == 5
    assert said in why(r)


def test_the_week_begins_after_the_last_change() -> None:
    docs = policy()
    docs[0]["metadata"]["managedFields"] = [{"time": "2026-12-08T00:00:00Z", "manager": "kubectl"}]
    r = ask([*docs, SPACE, workload()])
    assert r["verdict"] == "not-determined" and "2026-12-08" in why(r)
    docs[0]["metadata"]["managedFields"] = [{"time": "2026-12-08T00:00:00Z", "subresource": "status"}]
    assert ask([*docs, SPACE, workload()])["verdict"] == "ready"
    del docs[0]["metadata"]["managedFields"]
    docs[1]["metadata"]["generation"] = 2  # it was changed, and the export does not say when
    assert "--show-managed-fields" in why(ask([*docs, SPACE, workload()]))


def test_a_change_that_only_the_log_knows() -> None:
    ref = {"apiGroup": "admissionregistration.k8s.io", "resource": "validatingadmissionpolicybindings", "name": NAME}
    r = ask([*policy(), SPACE, workload()], [*quiet(), event(24 * 8, verb="patch", objectRef=ref)])
    assert r["verdict"] == "not-determined" and "2026-12-09 00:00" in why(r)


def cel_policy(
    expression: str, resource: str, group: str = "", version: str = "v1", ops: Any = ("CREATE",)
) -> list[Obj]:
    rule = {"apiGroups": [group], "apiVersions": [version], "operations": list(ops), "resources": [resource]}
    spec = {"failurePolicy": "Fail", "matchConstraints": {"resourceRules": [rule]},
            "validations": [{"expression": expression, "message": "no"}]}  # fmt: skip
    api = "admissionregistration.k8s.io/v1"
    return [{"apiVersion": api, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "p", **MADE}, "spec": spec},
            {"apiVersion": api, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "p", **MADE},
             "spec": {"policyName": "p", "validationActions": ["Audit"]}}]  # fmt: skip


def found(r: Obj) -> list[str]:
    return [w for f in r["findings"] for w in (*f["made"], *f["changes"], *f["tried"])]


def test_what_an_operator_made_is_asked_about() -> None:
    owner = by("ClusterPolicy", "gpu")
    r = ask([*policy(), SPACE, workload(), workload("driver", True, "DaemonSet", ownerReferences=owner)])
    assert set(found(r)) == {"DaemonSet shop/driver"}


def running(name: str = "web-1-x", owner: str = "Deployment", **spec: Any) -> Obj:
    ref = by(owner, "web")
    box = {"name": "a", "image": "registry.example.com/a:1"}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "shop", "ownerReferences": ref},
            "spec": {"containers": [box], **spec}, "status": {"phase": "Running"}}  # fmt: skip


OURS = by("Deployment", "web")
BAD = {"name": "i", "image": "registry.example.com/i:1", "securityContext": {"privileged": True}}


def rollout(now: bool, was: bool, *pods: Obj, old: int = 0) -> list[Obj]:
    """A Deployment, its set of today and the one before, which is kept at no replicas."""
    first = workload("web-1", was, "ReplicaSet", ownerReferences=OURS)
    first["spec"]["replicas"] = old
    first["spec"]["template"]["metadata"] = {"labels": {"pod-template-hash": "1"}, "annotations": {"restarted": "no"}}
    second = workload("web-2", now, "ReplicaSet", ownerReferences=OURS)
    second["spec"]["template"]["metadata"] = {"labels": {"pod-template-hash": "2"}, "creationTimestamp": None}
    return [workload("web", now), first, second, *pods]


def of(set_: str, **spec: Any) -> Obj:
    pod = running(f"{set_}-x", **spec)
    pod["metadata"]["ownerReferences"] = by("ReplicaSet", set_)
    return pod


def wrote(*resources: str) -> list[str]:
    """A quiet log in which somebody also wrote these."""
    ref = {"namespace": "shop", "name": "x"}
    return [*quiet(), *(event(3, objectRef={**ref, "resource": r}, user=r) for r in resources)]


def test_a_repaired_workload_is_not_held_to_what_is_left_of_it() -> None:
    assert ask([*policy(), SPACE, *rollout(False, True)])["verdict"] == "ready"
    assert (
        ask([*policy(), SPACE, *rollout(False, True, of("web-1", initContainers=[BAD]))], wrote("pods"))["verdict"]
        == "ready"
    )
    kept = workload("old", True, "ReplicaSet", ownerReferences=by("Rollout", "r"))
    kept["spec"]["replicas"] = 0
    assert ask([*policy(), SPACE, workload(), kept])["verdict"] == "ready"
    done = workload("migrate", True, "Job") | {"apiVersion": "batch/v1"}
    done["status"] = {"conditions": [{"type": "Complete", "status": "True"}]}
    assert ask([*policy(), SPACE, workload(), done], wrote("jobs"))["verdict"] == "ready"


def test_a_pod_of_today_is_taken_as_it_is() -> None:
    r = ask([*policy(), SPACE, *rollout(False, False, of("web-2", initContainers=[BAD]))])
    assert found(r) == ["Deployment shop/web"] and r["findings"][0]["severity"] == "high"
    debugged = of("web-2", ephemeralContainers=[BAD])
    assert ask([*policy(), SPACE, *rollout(False, False, debugged)], wrote("pods"))["verdict"] == "ready"


def test_an_older_pod_does_not_hide_the_template() -> None:
    number = {"deprecated.daemonset.template.generation": "3"}
    agent = workload("agent", True, "DaemonSet", generation=8, annotations=number)
    pod = running("agent-x")
    pod["metadata"] |= {"labels": {"pod-template-generation": "2"},
                        "ownerReferences": by("DaemonSet", "agent")}  # fmt: skip
    assert "DaemonSet shop/agent" in found(ask([*policy(), SPACE, workload(), agent, pod]))
    fixed = workload("agent", False, "DaemonSet", generation=8, annotations=number)
    pod["spec"]["initContainers"] = [BAD]
    assert ask([*policy(), SPACE, workload(), fixed, pod], wrote("pods", "daemonsets"))["verdict"] == "ready"
    pod["metadata"]["labels"]["pod-template-generation"] = "3"
    assert found(ask([*policy(), SPACE, workload(), fixed, pod])) == ["DaemonSet shop/agent"]
    del pod["metadata"]["labels"]
    r = ask([*policy(), SPACE, workload(), fixed, pod], wrote("pods", "daemonsets"))
    assert r["verdict"] == "not-determined" and "answered in another way than its template" in why(r)


def test_an_old_version_that_still_runs_is_asked_about() -> None:
    r = ask([*policy(), SPACE, *rollout(False, True, old=3)])
    assert r["findings"][0]["made"] == ["ReplicaSet shop/web-1 of Deployment shop/web"]
    r = ask([*policy(), SPACE, *rollout(False, False, of("web-1", initContainers=[BAD]), old=3)])
    assert found(r) == ["ReplicaSet shop/web-1 of Deployment shop/web"]
    r = ask([*policy(), SPACE, *rollout(True, True, old=3)])  # and it is part of what somebody accepts
    assert r["findings"][0]["made"] == ["Deployment shop/web", "ReplicaSet shop/web-1 of Deployment shop/web"]
    r = ask([*policy(), SPACE, *rollout(True, True)])
    assert r["findings"][0]["made"] == r["findings"][0]["changes"] == ["Deployment shop/web"]
    job = workload("n-1", True, "Job", ownerReferences=by("CronJob", "nightly")) | {"apiVersion": "batch/v1"}
    nightly = workload("nightly", kind="CronJob") | {"apiVersion": "batch/v1"}
    nightly["spec"] = {"jobTemplate": {"spec": {"template": workload()["spec"]["template"]}}}
    r = ask([*policy(), SPACE, nightly, job])
    assert r["findings"][0]["made"] == ["Job shop/n-1 of CronJob shop/nightly"]
    nightly["spec"]["jobTemplate"]["spec"]["template"] = workload(privileged=True)["spec"]["template"]
    job["spec"]["template"] = workload()["spec"]["template"]
    pod = running("n-1-x")
    pod["metadata"]["ownerReferences"] = by("Job", "n-1")
    pods_only = cel_policy("object.spec.containers.all(c, !c.securityContext.privileged)", "pods")
    r = ask([*pods_only, SPACE, nightly, job, pod])
    assert r["findings"][0]["made"][0] == "CronJob shop/nightly"


def test_a_stateful_set_makes_older_pods_again() -> None:
    db = workload("db", kind="StatefulSet", generation=4)
    db["spec"]["updateStrategy"] = {"type": "RollingUpdate", "rollingUpdate": {"partition": 2}}
    db["status"] = {"observedGeneration": 4, "updateRevision": "db-2"}
    pod = running("db-0", initContainers=[BAD])
    pod["metadata"] |= {"labels": {"controller-revision-hash": "db-1"}, "ownerReferences": by("StatefulSet", "db")}
    logs = wrote("pods", "statefulsets")
    assert found(ask([*policy(), SPACE, workload(), db, pod], logs)) == ["StatefulSet shop/db"]
    db["spec"]["updateStrategy"] = {"type": "OnDelete"}
    assert ask([*policy(), SPACE, workload(), db, pod], logs)["verdict"] == "ready"
    db["status"]["observedGeneration"] = 3
    assert ask([*policy(), SPACE, workload(), db, pod], logs)["verdict"] == "not-determined"


def test_a_paused_deployment_is_held_to_its_new_template() -> None:
    docs = rollout(False, False, of("web-2"))
    docs[0] = workload("web", True)
    docs[0]["spec"]["paused"] = True
    assert ask([*policy(), SPACE, *docs])["findings"][0]["made"] == ["Deployment shop/web"]


def test_what_an_owner_does_not_answer_for_is_asked_about() -> None:
    p = cel_policy("object.spec.type != 'LoadBalancer'", "services", ops=("CREATE", "UPDATE"))
    service = {"apiVersion": "v1", "kind": "Service", "spec": {"type": "LoadBalancer"}, "metadata": {
        "name": "s", "namespace": "shop", "ownerReferences": OURS}}  # fmt: skip
    r = ask([*p, SPACE, workload(), service], wrote("services"))
    assert r["verdict"] == "not-ready" and r["findings"][0]["changes"] == ["Service shop/s"]
    ref = by("Job", "train")
    ref[0]["apiVersion"] = "batch.volcano.sh/v1alpha1"
    train = {"apiVersion": "batch.volcano.sh/v1alpha1", "kind": "Job", "spec": {}, "metadata": {
        "name": "train", "namespace": "shop"}}  # fmt: skip
    pod = running("train-0", initContainers=[BAD])
    pod["metadata"]["ownerReferences"] = ref
    assert found(ask([*policy(), SPACE, workload(), train, pod], wrote("pods", "jobs"))) == ["Pod shop/train-0"]


def test_what_the_controllers_copy() -> None:
    both = cel_policy(
        "has(object.metadata.annotations) && 'owner' in object.metadata.annotations", "replicasets", "apps"
    )
    assert ask([*both, SPACE, workload(annotations={"owner": "a"})])["verdict"] != "not-ready"
    assert found(ask([*both, SPACE, workload()])) == ["Deployment shop/web"]
    db = workload("db", kind="StatefulSet")
    db["spec"] |= {"selector": {"matchLabels": {"app": "db"}}, "volumeClaimTemplates": [
        {"metadata": {"name": "data"}, "spec": {}}]}  # fmt: skip
    named = cel_policy("has(object.metadata.labels) && 'app' in object.metadata.labels", "persistentvolumeclaims")
    assert not found(ask([*named, SPACE, db]))
    db["spec"]["selector"] = {}
    r = ask([*named, SPACE, db])
    assert "could not grow" in r["findings"][0]["detail"] and r["findings"][0]["severity"] == "medium"


def test_who_asks_does_not_matter_where_every_answer_is_the_same() -> None:
    p = cel_policy("object.spec.replicas < 5", "deployments", "apps", ops=("CREATE", "UPDATE"))
    condition = {"name": "no-nodes", "expression": "!('system:nodes' in request.userInfo.groups)"}
    p[0]["spec"]["matchConditions"] = [condition]
    assert ask([*p, SPACE, workload(), workload("b")])["verdict"] == "ready"
    many = [workload(n) for n in ("a", "b", "c")]
    for w in many:
        w["spec"]["replicas"] = 9
    r = ask([*p, SPACE, *many])
    assert r["verdict"] == "not-determined" and len(r["notDetermined"]) == 1


def test_a_condition_that_fails_is_not_forgotten() -> None:
    p = cel_policy("object.spec.replicas < 5", "deployments", "apps", ops=("CREATE", "UPDATE"))
    user = {"name": "no-nodes", "expression": "!('system:nodes' in request.userInfo.groups)"}
    fails = {"name": "skip", "expression": "object.metadata.labels['skip'] != 'true'"}
    p[0]["spec"] |= {"failurePolicy": "Fail", "matchConditions": [user, fails]}
    assert ask([*p, SPACE, workload()])["verdict"] == "not-determined"
    assert ask([*p, SPACE, workload(labels={"skip": "no"})])["verdict"] == "ready"
    p[0]["spec"]["failurePolicy"] = "Ignore"
    assert ask([*p, SPACE, workload()])["verdict"] == "ready"


@pytest.mark.parametrize("expression", [
    "'breakglass' in request.userInfo.groups || object.metadata.labels['tier'] == 'web'",
    "request.userInfo.username != 'bot' && object.metadata.labels['tier'] == 'web'",
    "request.userInfo.extra['authentication.kubernetes.io/node-name'][0] != 'n1' || has(object.metadata.labels)",
    "!request.userInfo.username.startsWith('system:serviceaccount:') || object.metadata.labels['tier'] == 'web'",
])  # fmt: skip
def test_a_condition_that_reads_the_user_can_fail_too(expression: str) -> None:
    p = cel_policy("object.spec.replicas < 5", "deployments", "apps", ops=("CREATE", "UPDATE"))
    p[0]["spec"] |= {"failurePolicy": "Fail", "matchConditions": [{"name": "c", "expression": expression}]}
    assert ask([*p, SPACE, workload()])["verdict"] == "not-determined"
    assert ask([*p, SPACE, workload(labels={"tier": "web"})])["verdict"] == "ready"
    p[0]["spec"]["failurePolicy"] = "Ignore"
    assert ask([*p, SPACE, workload()])["verdict"] == "ready"


def test_another_object_of_the_kind_of_a_parameter_is_no_change() -> None:
    p = cel_policy("true", "deployments", "apps")
    p[0]["spec"]["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
    p[1]["spec"]["paramRef"] = {"name": "limit", "namespace": "shop", "parameterNotFoundAction": "Deny"}
    limit = {"apiVersion": "v1", "kind": "ConfigMap", "data": {}, "metadata": {
        "name": "limit", "namespace": "shop", **MADE}}  # fmt: skip

    def write(name: str) -> str:
        ref = {"resource": "configmaps", "namespace": "shop", "name": name}
        return event(24 * 8, objectRef=ref)

    assert ask([*p, SPACE, workload(), limit], [*quiet(), write("status")])["verdict"] == "ready"
    assert "2026-12-09 00:00" in why(ask([*p, SPACE, workload(), limit], [*quiet(), write("limit")]))


def test_a_namespace_that_came_into_the_scope() -> None:
    docs = policy()
    docs[1]["spec"]["matchResources"] = {"namespaceSelector": {"matchLabels": {"team": "a"}}}
    space = {**SPACE, "metadata": {"name": "shop", "labels": {"team": "a"}}}
    ref = {"resource": "namespaces", "name": "shop"}
    assert ask([*docs, space, workload()])["verdict"] == "ready"
    patched = why(ask([*docs, space, workload()], [*quiet(), event(24 * 8, verb="patch", objectRef=ref)]))
    assert "a namespace was changed" in patched and "2026-12-09" in patched
    for passing in ({"verb": "create"}, {"objectRef": {**ref, "subresource": "finalize"}}):
        log = [*quiet(), event(24 * 8, **{"objectRef": ref, **passing})]
        assert ask([*docs, space, workload()], log)["verdict"] == "ready"


def test_the_account_and_the_owner_of_a_pod_are_filled_in() -> None:
    no_default = cel_policy("object.spec.serviceAccountName != 'default'", "pods")
    assert found(ask([*no_default, SPACE, workload()])) == ["Deployment shop/web"]
    owned = cel_policy("has(object.metadata.ownerReferences) && object.metadata.name != ''", "pods")
    assert not found(ask([*owned, SPACE, workload()]))


def test_what_else_a_controller_makes() -> None:
    job = {"spec": {"template": {"spec": {"containers": []}}}}
    cron = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "q", "namespace": "shop"},
            "spec": {"schedule": "0 0 1 */3 *", "jobTemplate": job}}  # fmt: skip
    needs = cel_policy("has(object.spec.ttlSecondsAfterFinished)", "jobs", "batch")
    assert found(ask([*needs, SPACE, cron])) == ["CronJob shop/q"]
    claim = {"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteMany"]}}
    db = workload("db", kind="StatefulSet")
    db["spec"]["volumeClaimTemplates"] = [claim]
    one = cel_policy("!('ReadWriteMany' in object.spec.accessModes)", "persistentvolumeclaims")
    assert found(ask([*one, SPACE, db])) == ["StatefulSet shop/db"]


def test_a_job_that_is_done_makes_nothing_more() -> None:
    done = workload("migrate", True, "Job")
    done |= {"apiVersion": "batch/v1", "status": {"conditions": [{"type": "Complete", "status": "True"}]}}
    r = ask([*cel_policy("false", "pods"), SPACE, done])
    assert not found(r)


def test_a_delete_that_would_be_refused_is_in_the_log() -> None:
    p = cel_policy("false", "deployments", "apps", ops=("DELETE",))
    r = ask([*p, SPACE, workload()], [*quiet(), event(200, ["p"], verb="delete")])
    assert found(r)[0].startswith("delete deployments shop/web by ann")


def test_a_parameter_that_changed_begins_the_week_anew() -> None:
    p = cel_policy("true", "deployments", "apps")
    p[0]["spec"]["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
    p[1]["spec"]["paramRef"] = {"name": "limit", "namespace": "shop", "parameterNotFoundAction": "Deny"}
    limit = {"apiVersion": "v1", "kind": "ConfigMap", "data": {}, "metadata": {
        "name": "limit", "namespace": "shop", **MADE, "managedFields": [{"time": "2026-12-09T00:00:00Z"}]}}  # fmt: skip
    r = ask([*p, SPACE, workload(), limit])
    assert r["verdict"] == "not-determined" and "2026-12-09" in why(r)


def test_a_log_that_is_older_than_the_files() -> None:
    late = workload("late", creationTimestamp="2027-01-01T00:00:00Z")
    assert "the log ends on 2026-12-09" in why(ask([*policy(), SPACE, workload(), late]))


def test_a_page_of_a_log_is_not_whole() -> None:
    page = json.dumps({"nextToken": "x", "events": [{"timestamp": 1, "message": event(100)}]})
    assert "one page of more" in why(ask([*policy(), SPACE, workload()], [*quiet(), page]))


def test_a_line_from_before_the_answer_is_no_write() -> None:
    log = [json.dumps(json.loads(x) | {"stage": "RequestReceived", "responseStatus": {}}) for x in quiet()]
    assert "holds no write of" in why(ask([*policy(), SPACE, workload()], log))


@pytest.mark.parametrize("spoil", [{"validationActions": 5}, {"matchResources": 5}, {"paramRef": [1]}])
def test_a_binding_of_another_form_is_no_crash(spoil: Obj) -> None:
    docs = policy()
    docs[1]["spec"] |= spoil
    assert ask([*docs, SPACE, workload()])["verdict"] in ("ready", "not-determined")
    docs = policy()
    docs[0]["spec"]["matchConstraints"]["resourceRules"][0]["resources"] = [{"a": 1}]
    ask([*docs, SPACE, workload()])
    docs = policy()
    docs[0]["spec"]["validations"] = [{"message": "m"}]
    assert "could not be read" in why(ask([*docs, SPACE, workload()]))
    docs = policy()
    docs[1]["spec"]["matchResources"] = {"namespaceSelector": {"matchExpressions": 5}}
    ask([*docs, SPACE, workload(annotations=[1]), running()])


def test_a_log_without_a_write_of_what_it_looks_at() -> None:
    other = {"apiGroup": "", "resource": "secrets", "namespace": "shop", "name": "x"}
    log = [event(h / 2, objectRef=other) for h in range(24 * 9 * 2)]
    assert "the log holds no write of deployments" in why(ask([*policy(), SPACE, workload()], log))


def test_a_policy_that_only_warns_has_to_audit_first() -> None:
    r = ask([*policy(actions=["Warn"]), SPACE, workload()])
    assert r["verdict"] == "not-determined" and '["Warn","Audit"]' in why(r)


def test_one_that_refuses_already_is_no_question() -> None:
    r = ask([*policy(actions=["Deny"]), SPACE, workload(privileged=True)])
    assert r["verdict"] == "ready" and r["bindings"][0]["state"] == "refuses already"


def test_what_the_files_lack() -> None:
    docs = policy()
    assert "is not in the files" in why(ask([docs[1], SPACE]))
    assert "hold nothing it looks at" in why(ask([*docs, SPACE]))
    r = ask([docs[0], SPACE, workload()])
    assert r["verdict"] == "not-determined" and "has no binding" in str(r["notes"])


def test_what_is_accepted_is_what_was_seen() -> None:
    objects = [*policy(), SPACE, workload(privileged=True)]
    key = ask(objects)["findings"][0]["acceptAs"]
    assert ask(objects, accepted=[key])["verdict"] == "ready"
    r = ask([*objects, workload("db", True)], accepted=[key])
    assert r["verdict"] == "not-ready" and "nothing here is accepted" in why(r)
    objects[0]["spec"]["validations"][0]["expression"] = "false"  # another rule under the same name
    assert ask(objects, accepted=[key])["verdict"] == "not-ready"


def test_nothing_a_terminal_acts_on() -> None:
    log = [*quiet(), event(24 * 8.5, [NAME], user="bob\x1b[2J\nx")]
    r = ask([*policy(), SPACE, workload(privileged=True)], log)
    assert "\x1b" not in policy_ready.text(r) and "\nx" not in policy_ready.text(r)


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    items = {"apiVersion": "v1", "kind": "List", "items": [*policy(), SPACE, workload()]}
    (tmp_path / "e.json").write_text(json.dumps(items))
    (tmp_path / "audit.log").write_text("\n".join(quiet()))
    given = ["policy", "ready", "-f", str(tmp_path / "e.json"), "--audit-log", str(tmp_path / "audit.log")]
    assert main([*given, "--every-api-server", "--complete"]) == 0
    assert "switch it on: kubectl patch" in capsys.readouterr().out
    assert main([*given, "--format", "json"]) == 5
    assert json.loads(capsys.readouterr().out)["bindings"][0]["state"] == "not determined"
    assert main([*given, "--days", "0"]) == 2


def test_a_server_that_writes_every_policy_leaves_no_doubt() -> None:
    of_two = event(200, ["another", "third"], objectRef={"resource": "deployments", "namespace": "shop", "name": "x"})
    assert ask([*policy(), SPACE, workload()], [*quiet(), of_two])["verdict"] == "ready"
    twice = event(200, ["another", "another"], objectRef={"resource": "deployments", "namespace": "shop", "name": "x"})
    assert ask([*policy(), SPACE, workload()], [*quiet(), twice])["verdict"] == "not-determined"
