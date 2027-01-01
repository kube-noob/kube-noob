"""`kube-noob posture fixes` (G725) and the settings that do not go together (G723)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, contradicts, fixes, impact
from kube_noob.yamlio import dump_documents, load_documents

Obj = dict[str, Any]
HERE = Path(__file__).resolve().parent / "fixtures" / "kubescape"
SCAN = (HERE / "scan.json").read_text(encoding="utf-8")
CLUSTER = (HERE / "cluster.yaml").read_text(encoding="utf-8")


def _objects() -> list[Obj]:
    return [d.data for d in load_documents(CLUSTER)]


def _scan(*asks: tuple[str, str, Any], rid: str = "apps/v1/shop/Deployment/web", **more: Any) -> str:
    """A report in which each (control, path, value) failed on one object. A value of None takes the field away."""
    controls = []
    for cid, path, value in asks:
        p: Obj = (
            {"fixPath": {"path": "", "value": ""}, "deletePath": path}
            if value is None
            else {"fixPath": {"path": path, "value": value}}
        )
        controls.append({"controlID": cid, "name": cid, "status": {"status": "failed"}, "rules": [{"paths": [p]}]})
    return json.dumps(
        {"summaryDetails": {"controls": {}}, "results": [{"resourceID": rid, "controls": controls}], **more}
    )


def _rows(scan: str, cluster: str | list[Obj] = CLUSTER, complete: bool = True) -> dict[str, Obj]:
    text = cluster if isinstance(cluster, str) else dump_documents(cluster)
    said = fixes.report(scan, text, complete)[0]
    return {f"{o['object']} {f['field']}": f for o in said["objects"] for f in o["fixes"]}


WEB = "spec.template.spec.containers[0]"


# -- a real report ------------------------------------------------------------------------------------------------


def test_a_real_report_says_each_change_once_with_all_that_ask_for_it() -> None:
    said, canaries = fixes.report(SCAN, CLUSTER, True)
    assert said["verdict"] == "breaks" and fixes.exit_code(said) == 1
    assert said["fixes"] < said["listed"]
    assert said["fixes"] == sum(said["counts"].values())
    rows = _rows(SCAN)
    root = rows["Deployment shop/web container web: securityContext.readOnlyRootFilesystem"]
    assert [c["id"] for c in root["controls"]] == ["C-0017", "C-0211"]
    assert root["verdict"] == "try" and "write" in root["question"]
    assert rows["Namespace shop metadata.labels.pod-security.kubernetes.io/enforce"]["verdict"] in {
        "breaks",
        "not-determined",
    }
    assert {c["id"] for c in said["notChecked"]} == {"C-0001"}
    assert "C-0236" in str(said["noFixNamed"])
    # The agent mounts its node, so there is no second one. The web server has nothing that forbids it.
    assert [c["metadata"]["annotations"][fixes.CANARY] for c in canaries] == ["Deployment/web"]


def test_a_fix_that_is_refused_alone_is_told_with_the_one_it_needs() -> None:
    row = _rows(SCAN)["DaemonSet shop/logs container logs: securityContext.allowPrivilegeEscalation"]
    assert row["with"] == ["container logs: securityContext.privileged"]
    assert "alone it is refused" in row["notes"][0]
    assert '"privileged":false' in row["command"] and '"allowPrivilegeEscalation":false' in row["command"]
    # And without the other one in the report it breaks.
    only = _scan(("C-1", f"{WEB}.securityContext.allowPrivilegeEscalation", "false"), rid="apps/v1/shop/DaemonSet/logs")
    row = next(iter(_rows(only).values()))
    assert row["verdict"] == "breaks" and "the API server refuses it" in row["why"][0]


# -- what must not read as good -----------------------------------------------------------------------------------


def test_a_token_that_may_be_used_is_never_called_safe() -> None:
    scan = _scan(("C-0034", "spec.template.spec.automountServiceAccountToken", "false"))
    row = next(iter(_rows(scan).values()))
    assert row["verdict"] == "try" and "is not known" in row["why"][0]
    # Without a binding it may still want the token: to sign in to a vault, or to learn its namespace.
    nobody = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
              "metadata": {"name": "x", "namespace": "shop"}, "roleRef": {"kind": "Role", "name": "x"},
              "subjects": [{"kind": "ServiceAccount", "name": "other", "namespace": "shop"}]}  # fmt: skip
    cluster = {**nobody, "kind": "ClusterRoleBinding", "metadata": {"name": "y"}}
    assert next(iter(_rows(scan, [*_objects(), nobody, cluster]).values()))["verdict"] == "try"


def test_a_control_that_changes_another_object_is_not_read_as_done() -> None:
    scan = json.loads(_scan(("C-0053", "subjects[0]", None)))
    path = scan["results"][0]["controls"][0]["rules"][0]["paths"][0]
    path["resourceID"] = "path=1/api=rbac.authorization.k8s.io/v1//ClusterRoleBinding/boss"
    said = fixes.report(json.dumps(scan), CLUSTER, True)[0]
    assert said["counts"]["done"] == 0 and "ClusterRoleBinding boss" in str(said["notDetermined"])


@pytest.mark.parametrize(
    ("scan", "why"),
    [
        (_scan(("C", "a..b", "x")), "cannot be read"),
        (_scan(("C", f"{WEB}.image", "x"), rid="apps/v1/shop/Deployment/gone"), "not in the files"),
        (_scan(("C", "spec.x", "y"), rid="x.io/v1/shop/Widget/w"), "not modelled"),
        (_scan(("C", "spec.x", "y"), rid="odd"), "which object"),
        (_scan(), "no result for any object"),
    ],
)
def test_what_cannot_be_rehearsed_is_open(scan: str, why: str) -> None:
    said = fixes.report(scan, CLUSTER, True)[0]
    assert said["verdict"] == "not-determined" and fixes.exit_code(said) == 5
    assert why in str(said["notDetermined"])


@pytest.mark.parametrize("text", ["", "[]", "{}", "nonsense", '{"results": [], "summaryDetails": 1}'])
def test_what_is_no_report_is_refused(text: str) -> None:
    with pytest.raises(fixes.FixError):
        fixes.report(text, CLUSTER, True)


def test_a_clean_report_is_clean_and_says_what_was_not_looked_at() -> None:
    clean = {
        "summaryDetails": {
            "controls": {"C-1": {"name": "a", "status": "passed"}, "C-2": {"name": "b", "status": "skipped"}}
        },
        "results": [
            {
                "resourceID": "apps/v1/shop/Deployment/web",
                "controls": [{"controlID": "C-1", "name": "a", "status": {"status": "passed"}}],
            }
        ],
    }
    said = fixes.report(json.dumps(clean), CLUSTER, True)[0]
    assert fixes.exit_code(said) == 0 and [c["id"] for c in said["notChecked"]] == ["C-2"]
    assert "which is not a pass" in fixes.text(said)


def test_a_value_that_is_left_to_the_user_is_not_rehearsed() -> None:
    rows = _rows(
        _scan(
            ("C", f"{WEB}.resources.limits.cpu", "YOUR_VALUE"),
            ("D", f"{WEB}.securityContext.seccompProfile", "YOUR_VALUE"),
            ("E", f"{WEB}.securityContext.seccompProfile.type", "RuntimeDefault"),
        )
    )
    assert rows["Deployment shop/web container web: resources.limits.cpu"]["verdict"] == "yours"
    # One control leaves it open and another names it: it is one change.
    named = rows["Deployment shop/web container web: securityContext.seccompProfile.type"]
    assert [c["id"] for c in named["controls"]] == ["D", "E"] and len(rows) == 2


def test_a_fix_of_another_version_of_the_object_is_not_guessed() -> None:
    rows = _rows(_scan(("C", "spec.template.spec.containers[3].securityContext.privileged", "true")))
    assert next(iter(rows.values()))["verdict"] == "not-determined"
    rows = _rows(_scan(("C", f"{WEB}.name", "other")))
    assert "makes it another one" in next(iter(rows.values()))["why"][0]


def test_what_a_chart_holds_gets_no_command_for_all_of_it() -> None:
    objects = _objects()
    for o in objects:
        o["metadata"].setdefault("labels", {})["app.kubernetes.io/managed-by"] = "Helm"
        o["metadata"].setdefault("annotations", {})["meta.helm.sh/release-name"] = "web"
    said = fixes.report(SCAN, dump_documents(objects), True)[0]
    held = [o for o in said["objects"] if o["managedBy"]]
    assert held and all(o["command"] is None for o in held)


def test_two_levels_of_one_label_are_put_as_the_stricter_one() -> None:
    safe = {
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
        "runAsNonRoot": True,
        "runAsUser": 7,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "p", "namespace": "shop"},
        "spec": {"containers": [{"name": "c", "image": "i", "securityContext": safe}]},
        "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
    }
    empty = [{"apiVersion": "v1", "kind": f"{k}List", "items": []} for k in ("CronJob", "Job")]
    space = [*(o for o in _objects() if o["kind"] == "Namespace"), pod, *empty]
    label = "metadata.labels[pod-security.kubernetes.io/enforce]"
    scan = _scan(("A", label, "restricted"), ("B", label, "baseline"), rid="v1//Namespace/shop")
    said = fixes.report(scan, dump_documents(space), True)[0]
    assert said["verdict"] == "holds" and "enforce=restricted" in said["objects"][0]["command"]


# -- a pod to ask with ---------------------------------------------------------------------------------------------

PROBE = {"httpGet": {"path": "/", "port": 80}}
UP = {"name": "web", "ready": True, "restartCount": 0, "state": {"running": {"startedAt": "2027-01-01T00:00:00Z"}}}
READY: Obj = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}], "containerStatuses": [UP]}


def _web(objects: list[Obj]) -> Obj:
    spec: Obj = next(o for o in objects if o["kind"] == "Deployment")["spec"]["template"]["spec"]
    return spec


def _probed() -> list[Obj]:
    objects = _objects()
    _web(objects)["containers"][0]["resources"] = {"limits": {"memory": "1Gi"}}
    _web(objects)["containers"][0]["readinessProbe"] = PROBE
    return objects


def _after(*canaries: tuple[Obj, Any], here: list[Obj] | None = None) -> tuple[Obj, Obj]:
    """The answer when these canaries are in the cluster, each with its status and what changed it on its way in."""
    here = here if here is not None else _probed()
    made = fixes.report(SCAN, dump_documents(here), True)[1][0]
    pods = []
    for n, (status, change) in enumerate(canaries):
        pod = copy.deepcopy(made)
        pod["metadata"]["name"] += f"-{n}"
        pod["spec"]["nodeName"] = "n1"
        for c in pod["spec"]["containers"]:  # as the API server does
            if "resources" in c:
                c["resources"]["requests"] = dict(c["resources"]["limits"])
        pod["status"] = status
        if change:
            change(pod)
        pods.append(pod)
    said = fixes.report(SCAN, dump_documents([*here, *pods]), True)[0]
    web = next(o for o in said["objects"] if o["object"] == "Deployment shop/web")
    return web, next(f for f in web["fixes"] if "readOnlyRootFilesystem" in f["field"])


def test_a_canary_gets_no_traffic_and_answers() -> None:
    canary = fixes.report(SCAN, CLUSTER, True)[1][0]
    assert "app" not in canary["metadata"]["labels"]
    web, row = _after((READY, None))
    assert row["verdict"] == "holds" and "became ready" in row["why"][0] and web["canary"] is None
    assert "readOnlyRootFilesystem" in web["command"]


def test_ready_without_a_probe_shows_only_that_it_started() -> None:
    web, row = _after((READY, None), here=_objects())
    assert row["verdict"] == "try" and "no readiness probe" in row["why"][0] and not web["command"]


WAITS = {"name": "web", "restartCount": 0, "state": {"waiting": {"reason": "CreateContainerConfigError"}}}


@pytest.mark.parametrize(
    "status",
    [
        {"phase": "Pending", "containerStatuses": [WAITS]},
        {**READY, "containerStatuses": [{**UP, "restartCount": 2}]},
        {**READY, "containerStatuses": []},
        {**READY, "containerStatuses": [{**UP, "state": {}}]},
        {**READY, "phase": "Succeeded"},
        {"phase": "Pending"},
        {},
    ],
)
def test_a_canary_that_is_not_up_settles_nothing(status: Obj) -> None:
    # It has all of the fixes and no labels, so which of them it was is not known either.
    assert _after((status, None))[1]["verdict"] == "not-determined"


def test_the_worst_of_several_canaries_counts() -> None:
    bad = {**READY, "containerStatuses": [{**UP, "restartCount": 5}]}
    assert _after((READY, None), (bad, None))[1]["verdict"] == "not-determined"


def _less(p: Obj) -> None:
    p["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False


def _sleeps(p: Obj) -> None:
    p["spec"]["containers"][0]["command"] = ["sleep", "inf"]


def _tmp(p: Obj) -> None:
    p["spec"]["volumes"].append({"name": "tmp", "emptyDir": {}})
    p["spec"]["containers"][0]["volumeMounts"].append({"name": "tmp", "mountPath": "/tmp"})


def _sidecar(p: Obj) -> None:
    p["spec"]["containers"].append({"name": "mesh", "image": "mesh"})


def _going(p: Obj) -> None:
    p["metadata"]["deletionTimestamp"] = "2027-01-01T00:00:00Z"


@pytest.mark.parametrize("change", [_less, _sleeps, _tmp, _sidecar, _going])
def test_a_canary_that_is_not_as_it_was_written_proves_nothing(change: Any) -> None:
    assert _after((READY, change))[1]["verdict"] == "not-determined"


def test_a_canary_of_other_fixes_or_of_another_namespace_is_none() -> None:
    def older(p: Obj) -> None:
        p["metadata"]["annotations"][fixes.ANSWERS] = "0" * 40

    def elsewhere(p: Obj) -> None:
        p["metadata"]["namespace"] = "other"

    assert all(_after((READY, c))[1]["verdict"] == "try" for c in (older, elsewhere))


def test_what_admission_adds_to_every_pod_is_no_change() -> None:
    def admitted(p: Obj) -> None:
        name, at = "kube-api-access-x1", "/var/run/secrets/kubernetes.io/serviceaccount"
        p["spec"] |= {"serviceAccountName": "default", "serviceAccount": "default", "priority": 0,
                      "preemptionPolicy": "PreemptLowerPriority", "dnsPolicy": "ClusterFirst", "tolerations": [
                          {"key": f"node.kubernetes.io/{k}", "operator": "Exists", "effect": "NoExecute",
                           "tolerationSeconds": 300} for k in ("not-ready", "unreachable")]}  # fmt: skip
        p["spec"]["volumes"].append({"name": name, "projected": {"sources": []}})
        p["spec"]["containers"][0]["volumeMounts"].append({"name": name, "mountPath": at, "readOnly": True})

    assert _after((READY, admitted))[1]["verdict"] == "holds"


POLICY = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
          "metadata": {"name": "web", "namespace": "shop"},
          "spec": {"podSelector": {"matchLabels": {"app": "web"}}, "policyTypes": ["Egress"]}}  # fmt: skip


CLAIM = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "x", "namespace": "shop"},
         "spec": {"accessModes": ["ReadWriteMany"], "volumeName": "v", "resources": {"requests": {"storage": "1Gi"}}},
         "status": {"phase": "Bound"}}  # fmt: skip


@pytest.mark.parametrize(
    ("volume", "init", "more", "why"),
    [
        ({"persistentVolumeClaim": {"claimName": "x"}}, None, [CLAIM], "may write there"),
        ({"hostPath": {"path": "/x"}}, None, [], "may write there"),
        ({"nfs": {"server": "a", "path": "/x"}}, None, [], "may write there"),
        ({"csi": {"driver": "efs.csi.aws.com"}}, None, [], "may write there"),
        (None, {"name": "migrate", "image": "i", "command": ["./manage", "migrate"]}, [], "init containers"),
        (None, None, [POLICY], "goes by its labels"),
    ],
)
def test_no_second_copy_where_it_could_do_harm(volume: Any, init: Any, more: list[Obj], why: str) -> None:
    objects = _objects()
    if volume:
        _web(objects)["volumes"].append({"name": "data", **volume})
    if init:
        _web(objects)["initContainers"] = [init]
    said, canaries = fixes.report(SCAN, dump_documents([*objects, *more]), True)
    web = next(o for o in said["objects"] if o["object"] == "Deployment shop/web")
    assert not canaries and why in web["noCanary"]


def test_no_canary_when_the_network_policies_were_not_read() -> None:
    world = impact.FileWorld(CLUSTER, complete=False)
    web = next(o for o in _objects() if o["kind"] == "Deployment")
    obj = fixes._Object(world, ("Deployment", "shop", "web"), web)
    assert "NetworkPolicies were not read" in fixes._unfit(obj, web["spec"]["template"]["spec"])


# -- a hold is earned (the findings of a red team) --------------------------------------------------------------------


@pytest.mark.parametrize("how", ["CronJob", "ReplicaSet", "StatefulSet", "paused", "none"])
def test_a_program_that_runs_later_is_asked_as_well(how: str) -> None:
    web = next(o for o in _objects() if o["kind"] == "Deployment")
    spec, kind, path = web["spec"], "Deployment", "spec.template.spec"
    if how == "CronJob":
        kind, path = how, "spec.jobTemplate.spec.template.spec"
        web["apiVersion"] = "batch/v1"
        web["spec"] = {"schedule": "* * * * *", "jobTemplate": {"spec": {"template": spec["template"]}}}
    elif how in {"ReplicaSet", "StatefulSet"}:
        kind = how
    else:
        spec |= {"paused": True} if how == "paused" else {"replicas": 0}
    web["kind"] = kind
    scan = _scan(("C", f"{path}.containers[0].securityContext.readOnlyRootFilesystem", "true"),
                 rid=f"{web['apiVersion']}/shop/{kind}/web")  # fmt: skip
    said, _ = fixes.report(scan, dump_documents([web, *(o for o in _objects() if o["kind"] == "Namespace")]), True)
    assert said["verdict"] == "not-determined" and not said["objects"][0]["command"], said


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("spec.template.spec.containers[7].securityContext.privileged", "false"),
        ("spec.template.spec.containers[7].securityContext.capabilities.add[0]", None),
        ("spec.containers[name]", "true"),
        ("spec.template.spec.containers[name].x", "true"),
        ("spec.nonsense", "true"),
        ("metadata.labels[a]", ["1"]),
        ("metadata.labels[a]", {"a": 1}),
    ],
)
def test_a_field_that_is_not_there_is_no_fix_that_is_done(path: str, value: Any) -> None:
    said = fixes.report(_scan(("C", path, value)), CLUSTER, True)[0]
    assert said["verdict"] == "not-determined" and not said["counts"]["done"] and not said["counts"]["holds"]


def test_a_label_is_text() -> None:
    label = "metadata.labels[sidecar.istio.io/inject]"
    row = next(iter(_rows(_scan(("C", f"spec.template.{label}", "true"))).values()))
    assert row["value"] == "true" and row["verdict"] == "try" and "sidecar" in row["question"]
    assert next(iter(_rows(_scan(("C", label, "true"))).values()))["verdict"] == "holds"


def test_another_api_with_a_kind_of_that_name_is_another_kind() -> None:
    scan = _scan(("C", "metadata.labels[a]", "b"), rid="serving.knative.dev/v1/shop/Service/web")
    said = fixes.report(scan, CLUSTER, True)[0]
    assert said["verdict"] == "not-determined" and "Service.serving.knative.dev" in said["notDetermined"][0]


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["results"][0]["controls"][0].update(status={"status": "Failed"}),
        lambda d: d["results"][0]["controls"][0].update(status="failed"),
        lambda d: d["results"][0]["controls"][0].pop("status"),
        lambda d: d["results"][0].update(controls={"a": 1}),
        lambda d: d["results"].append("text"),
        lambda d: d["summaryDetails"]["controls"].update({"C-9": {"name": "x", "status": "failed"}}),
        lambda d: d["summaryDetails"]["controls"].update({"C-9": {"name": "x", "status": "odd"}}),
        lambda d: d["summaryDetails"]["controls"].update({"C-9": 1}),
    ],
)
def test_a_part_of_the_report_that_is_not_read_is_open(change: Any) -> None:
    good = {"controlID": "C-1", "name": "a", "status": {"status": "passed"}}
    doc: Obj = {"summaryDetails": {"controls": {"C-1": {"name": "a", "status": "passed"}}}, "results": [
        {"resourceID": "apps/v1/shop/Deployment/web", "controls": [dict(good), dict(good)]}]}  # fmt: skip
    assert fixes.exit_code(fixes.report(json.dumps(doc), CLUSTER, True)[0]) == 0
    change(doc)
    assert fixes.exit_code(fixes.report(json.dumps(doc), CLUSTER, True)[0]) == 5


def test_what_a_report_says_is_shown_and_quoted_and_never_run() -> None:
    import shlex

    evil = "x\x1b]52;c;aaaa\x07\u202e\u200b\ny"
    label = "metadata.labels[a]"
    doc = json.loads(_scan(("C-1", label, "$(id)"), ("C-2", label, "a'; id #"), ("C-3", label, evil)))
    for c in doc["results"][0]["controls"]:
        c["name"] = c["controlID"] = c["controlID"] + evil
    doc["results"].append({"resourceID": f"apps/v1/shop/Deployment/{evil}", "controls": doc["results"][0]["controls"]})
    doc["results"].append({"resourceID": evil, "controls": doc["results"][0]["controls"]})
    doc["summaryDetails"]["controls"] = {evil: {"name": evil, "status": "skipped"}, evil + "2": {"status": evil}}
    said, _ = fixes.report(json.dumps(doc), CLUSTER, True)
    shown = fixes.text(said) + json.dumps(said, ensure_ascii=False)
    assert not {"\x1b", "\x07", "\u202e", "\u200b"} & set(shown)
    for f in said["objects"][0]["fixes"]:
        if f["command"] and "\n" not in str(f["value"]):
            words = shlex.split(f["command"])
            assert words[:5] == ["kubectl", "-n", "shop", "patch", "deployment"] and len(words) == 8


def test_a_list_of_controls_that_is_none_is_refused() -> None:
    with pytest.raises(fixes.FixError):
        fixes.report('{"summaryDetails": {"controls": [1]}, "results": []}', CLUSTER, True)


# -- settings that do not go together, in `plan` ------------------------------------------------------------------


def _plan(command: str, objects: list[Obj], strict: bool = False) -> Obj:
    world = impact.FileWorld(dump_documents(objects), complete=True)
    return impact.study(command, lambda _: (world, None, None), None, strict)[0]


def _patch(kind: str, name: str, context: Obj) -> str:
    body = {"spec": {"template": {"spec": {"containers": [{"name": name, "securityContext": context}]}}}}
    return f"kubectl -n shop patch {kind} {name} -p '{json.dumps(body)}'"


@pytest.mark.parametrize(
    ("kind", "name", "context", "verdict", "key"),
    [
        ("ds", "logs", {"allowPrivilegeEscalation": False}, "deny", "blocks"),
        ("ds", "logs", {"allowPrivilegeEscalation": False, "privileged": False}, "allow", "blocks"),
        ("ds", "logs", {"runAsNonRoot": True}, "deny", "fails"),
        ("ds", "logs", {"runAsNonRoot": True, "runAsUser": 7}, "allow", "fails"),
        ("deploy", "web", {"runAsNonRoot": True}, "not-determined", "fails"),
        ("deploy", "web", {"runAsNonRoot": True, "runAsUser": 7}, "allow", "fails"),
    ],
)
def test_plan_sees_settings_that_do_not_go_together(kind: str, name: str, context: Obj, verdict: str, key: str) -> None:
    said = _plan(_patch(kind, name, context), _objects())
    assert said["verdict"] == verdict and bool(said[key]) == (verdict == "deny")


def _with_user(uid: Any) -> list[Obj]:
    objects = _objects()
    rs = {
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "spec": {"replicas": 1},
        "metadata": {
            "name": "web-1",
            "namespace": "shop",
            "uid": "r1",
            "ownerReferences": [
                {"apiVersion": "apps/v1", "kind": "Deployment", "name": "web", "uid": "d1", "controller": True}
            ],
        },
    }
    web = next(o for o in objects if o["kind"] == "Deployment")
    web["metadata"]["uid"] = "d1"
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "web-1-a",
            "namespace": "shop",
            "labels": {"app": "web"},
            "ownerReferences": [
                {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": "r1", "controller": True}
            ],
        },
        "spec": {"containers": [{"name": "web", "image": "nginx:1.27"}]},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [
                {"name": "web", "ready": True, "restartCount": 0, "user": {"linux": {"uid": uid, "gid": 0}}}
            ],
        },
    }
    return [*objects, rs, pod]


def test_the_user_a_pod_runs_as_settles_it() -> None:
    said = _plan(_patch("deploy", "web", {"runAsNonRoot": True}), _with_user(0))
    assert said["verdict"] == "deny" and "the pods there are say user 0" in said["fails"][0]
    said = _plan(_patch("deploy", "web", {"runAsNonRoot": True}), _with_user(101))
    assert said["verdict"] == "not-determined" and "runAsUser: 101 settles it" in said["notDetermined"][0]
    for odd in ("0", True, -1, None):
        assert _plan(_patch("deploy", "web", {"runAsNonRoot": True}), _with_user(odd))["verdict"] == "not-determined"


def test_what_the_api_server_refuses() -> None:
    def box(**more: Any) -> Obj:
        return {"containers": [{"name": "c", "image": "i", **more}]}

    no = {"allowPrivilegeEscalation": False}
    assert contradicts.refused(box(securityContext={**no, "capabilities": {"add": ["CAP_SYS_ADMIN"]}}))
    assert not contradicts.refused(box(securityContext={**no, "capabilities": {"add": ["SYS_ADMIN"]}}))
    assert contradicts.refused(box(resources={"requests": {"cpu": "2"}, "limits": {"cpu": "1500m"}}))
    assert not contradicts.refused(box(resources={"requests": {"cpu": "1"}, "limits": {"cpu": "1000m"}}))
    assert contradicts.refused(box(volumeMounts=[{"name": "v", "mountPath": "/x"}]))
    assert not contradicts.refused(box(volumeMounts=[{"name": "v", "mountPath": "/x"}]), ["v"])
    for what, ask, limit, bad in (("nvidia.com/gpu", "1", "2", True), ("nvidia.com/gpu", "1", "1", False),
                                  ("hugepages-2Mi", "2Mi", "4Mi", True), ("hugepages-2Mi", "2Mi", None, True),
                                  ("memory", "1Gi", "1024Mi", False), ("cpu", "1", None, False)):  # fmt: skip
        found = contradicts.refused(box(resources={"requests": {what: ask}, "limits": {what: limit} if limit else {}}))
        assert bool(found) == bad, what


def test_a_windows_pod_has_no_user_number() -> None:
    box = {"containers": [{"name": "c", "securityContext": {"runAsNonRoot": True, "runAsUser": 0}}]}
    assert contradicts.not_root(box)[0]
    assert contradicts.not_root({**box, "nodeSelector": {"kubernetes.io/os": "windows"}}) == ({}, {})


def test_another_image_of_what_asked_not_to_be_root_before() -> None:
    objects = _with_user(1000)
    _web(objects)["containers"][0]["securityContext"] = {"runAsNonRoot": True}
    assert _plan("kubectl -n shop set image deploy/web web=nginx:2", objects)["verdict"] == "allow"


# -- whether new pods start ---------------------------------------------------------------------------------------


def test_an_image_that_nothing_shows_is_said_and_strict_makes_it_no_allow() -> None:
    command = "kubectl -n shop set image deploy/web web=nginx:no-such-tag"
    said = _plan(command, _objects())
    assert said["verdict"] == "allow" and "nginx:no-such-tag can be had" in said["unshown"][0]
    assert "this allow is about what runs now" in impact.text(said)
    strict = _plan(command, _objects(), strict=True)
    assert strict["verdict"] == "not-determined" and impact.exit_code(strict) == 5


@pytest.mark.parametrize(
    "command",
    ["rollout restart deploy/web", "scale deploy/web --replicas=5", "delete pod web-1-a", "apply -f new.yaml"],
)
def test_strict_asks_of_every_new_pod(command: str) -> None:
    here = _with_user(101)
    job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j", "namespace": "shop"},
           "spec": {"template": {"spec": {"restartPolicy": "Never", "containers": [
               {"name": "c", "image": "reg.io/none:9"}]}}}}  # fmt: skip

    def ask(objects: list[Obj]) -> list[str]:
        world = impact.FileWorld(dump_documents(objects), complete=True)
        said = impact.study(f"kubectl -n shop {command}", lambda _: (world, None, None), lambda _: [json.dumps(job)])[0]
        return list(said["unshown"])

    here[-1]["status"]["containerStatuses"][0]["ready"] = False
    assert ask(here), command  # no pod is known to have got this image
    if "apply" not in command:
        here[-1]["status"]["containerStatuses"][0]["state"] = {"running": {}}
        here[-1]["status"]["containerStatuses"][0]["ready"] = True
        assert not any("can be had" in x for x in ask(here))


def test_an_image_that_is_here_is_not_held_against_the_change() -> None:
    def node(*names: str) -> Obj:
        return {
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": f"n{len(names)}"},
            "spec": {},
            "status": {"images": [{"names": list(names)}], "allocatable": {"cpu": "8", "memory": "8Gi", "pods": "99"}},
        }

    def shown(image: str, *more: Obj) -> bool:
        said = _plan(f"kubectl -n shop set image deploy/web web={image}", [*_objects(), *more])
        return "can be had" not in str(said["unshown"])

    assert shown("nginx:2", node("docker.io/library/nginx:2"))
    assert not shown("nginx:2", node("docker.io/library/nginx:2"), node("docker.io/library/redis:1", "b:1"))
    assert not shown("nginx:latest", node("docker.io/library/nginx:latest"))  # the registry is asked each time
    assert not shown("nginx:2")


# -- the command --------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    scan, here, out = tmp_path / "s.json", tmp_path / "c.yaml", tmp_path / "canary.yaml"
    scan.write_text(SCAN, encoding="utf-8")
    here.write_text(CLUSTER, encoding="utf-8")
    line = ["posture", "fixes", str(scan), "-f", str(here), "--complete", "--canary", str(out)]
    assert cli.main(line) == 1
    assert "alone it is refused" in capsys.readouterr().out
    assert load_documents(out.read_text(encoding="utf-8"))[0].data["kind"] == "Pod"
    assert cli.main(line) == 2 and "nothing is written over it" in capsys.readouterr().err
    assert cli.main(["--format", "json", *line[:-2]]) == 1
    assert json.loads(capsys.readouterr().out)["verdict"] == "breaks"
    here.write_text("just text", encoding="utf-8")
    assert cli.main(line[:-2]) in {2, 4}
