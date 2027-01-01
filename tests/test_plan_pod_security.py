"""`kube-noob plan`: pods that Pod Security does not let in (G631)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, podsecurity
from tests.applied import as_applied

Obj = dict[str, Any]
CASES = Path(__file__).parent / "fixtures" / "pod-security" / "cases.json.gz"

STRICT: Obj = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}, "runAsNonRoot": True,
               "seccompProfile": {"type": "RuntimeDefault"}}  # fmt: skip


@pytest.mark.parametrize("which", sorted(json.loads(gzip.decompress(CASES.read_bytes()))))
def test_it_decides_the_pods_of_kubernetes_own_tests_as_they_say(which: str) -> None:
    level, version, want = which.split("/")
    held = json.loads(gzip.decompress(CASES.read_bytes()))[which]
    assert len(held) > 10
    for case in held:
        meta = {"annotations": case.get("annotations") or {}}
        said = podsecurity.violations(level, int(version.split(".")[1]), meta, case["spec"])
        assert bool(said) is (want == "fail"), (case["name"], said)


def _spec(image: str = "web:1", **context: Any) -> Obj:
    return {"containers": [{"name": "c", "image": image, "securityContext": context}]}


def _world(spec: Obj, labels: Obj | None = None, kind: str = "Deployment", running: Obj | None = None) -> list[Obj]:
    template = {"metadata": {"labels": {"app": "web"}}, "spec": spec}
    top = {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": "web", "namespace": "shop", "uid": "u"},
           "spec": {"replicas": 3, "selector": {"matchLabels": {"app": "web"}}, "template": template}}  # fmt: skip
    owner = {"apiVersion": "apps/v1", "kind": kind, "name": "web", "uid": "u", "controller": True}
    middle = []
    if kind == "Deployment":
        middle = [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "spec": {"replicas": 3, "template": template},
                   "metadata": {"name": "web-1", "namespace": "shop", "uid": "r",
                                "ownerReferences": [owner]}}]  # fmt: skip
        owner = {**owner, "kind": "ReplicaSet", "name": "web-1", "uid": "r"}
    status = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
    pods = [{"apiVersion": "v1", "kind": "Pod", "spec": running or spec, "status": status,
             "metadata": {"name": f"web-{i}", "namespace": "shop", "labels": {"app": "web"},
                          "ownerReferences": [owner]}}
            for i in range(3)]  # fmt: skip
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop", "labels": labels or {}}}
    return [space, top, *middle, *pods]


def _plan(command: str, objects: list[Obj], *files: Obj) -> Obj:
    world = impact.FileWorld(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": as_applied(objects)}), complete=True
    )
    return impact.plan(command, lambda _: (world, None, "shop"), lambda _: [json.dumps(f) for f in files])


def _level(level: str, version: str | None = None) -> Obj:
    return {podsecurity.ENFORCE: level, **({podsecurity.VERSION: version} if version else {})}


LABEL = f"kubectl label ns shop {podsecurity.ENFORCE}=restricted"


def test_a_label_that_shows_on_the_day_a_pod_is_lost() -> None:
    r = _plan(LABEL, _world(_spec()))
    assert r["verdict"] == "deny" and not r["stops"] and not r["refuses"]
    assert r["later"] == [
        "Deployment shop/web: a pod that is lost is not made again: Pod Security restricted:latest does not allow it: "
        'allowPrivilegeEscalation != false (container "c"), unrestricted capabilities (container "c"), runAsNonRoot != '
        'true (container "c"), seccompProfile (pod or container "c" must set it to RuntimeDefault or Localhost)'
    ]
    fits = _plan(LABEL, _world(_spec(**STRICT)))
    assert (fits["verdict"], fits["later"]) == ("allow", [])
    assert _plan(LABEL.replace("restricted", "baseline"), _world(_spec()))["verdict"] == "allow"


def test_what_a_level_that_is_there_already_does_to_new_pods() -> None:
    here = _world(_spec(), _level("restricted"))
    r = _plan("kubectl rollout restart deploy/web", here)
    assert (
        r["verdict"] == "deny" and "stops with 3 old and 0 new pods, and the old pods keep running" in r["refuses"][0]
    )
    assert "Pod Security restricted:latest does not allow them" in r["refuses"][0]
    r = _plan("kubectl scale deploy/web --replicas=5", here)
    assert "asks for 5 pods and runs 3" in r["refuses"][0]
    r = _plan("kubectl delete pod web-0", here)
    assert "web-0 is not made again" in r["refuses"][0]
    r = _plan("kubectl rollout restart sts/web", _world(_spec(), _level("restricted"), "StatefulSet"))
    assert "1 fewer than now" in r["refuses"][0]
    assert (
        _plan("kubectl rollout restart deploy/web", _world(_spec(**STRICT), _level("restricted")))["verdict"] == "allow"
    )


def test_a_template_the_namespace_does_not_take() -> None:
    here = _world(_spec(), _level("baseline"))
    file = {**here[1], "metadata": {"name": "web", "namespace": "shop"}}
    file = json.loads(json.dumps(file))
    file["spec"]["template"]["spec"] = _spec("web:2", privileged=True)
    r = _plan("kubectl apply -f x", here, file)
    assert r["verdict"] == "deny" and 'privileged (container "c")' in r["refuses"][0]
    file["spec"]["template"]["spec"] = _spec("web:2")
    assert _plan("kubectl apply -f x", here, file)["verdict"] == "allow"


def test_a_level_and_the_templates_that_meet_it_in_one_command() -> None:
    here = _world(_spec())
    space = {**here[0], "metadata": {"name": "shop", "labels": _level("restricted")}}
    file = json.loads(json.dumps({**here[1], "metadata": {"name": "web", "namespace": "shop"}}))
    # Without a user of its own, a container that asks for runAsNonRoot for the first time may not start (G723).
    file["spec"]["template"]["spec"] = _spec("web:2", **STRICT, runAsUser=1000)
    r = _plan("kubectl apply -f x", here, space, file)
    assert (r["verdict"], r["later"], r["refuses"]) == ("allow", [], [])
    file["spec"]["template"]["spec"] = _spec("web:2")
    assert _plan("kubectl apply -f x", here, space, file)["refuses"]
    assert _plan("kubectl apply -f x", here, space)["later"]


def test_a_new_namespace_with_a_level_its_own_pods_do_not_meet() -> None:
    old = [o for o in _world(_spec()) if o["kind"] == "Namespace"]
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "new", "labels": _level("restricted")}}
    file = {**_world(_spec())[1], "metadata": {"name": "web", "namespace": "new"}}
    r = _plan("kubectl apply -f x", old, space, file)
    assert "Deployment new/web asks for 3 pods and runs 0" in str(r["refuses"])


def test_what_a_webhook_did_to_the_pod_that_runs() -> None:
    fixed = _world(_spec(), _level("restricted"), running=_spec(**STRICT))
    assert _plan("kubectl rollout restart deploy/web", fixed)["verdict"] == "allow"
    file = json.loads(json.dumps({**fixed[1], "metadata": {"name": "web", "namespace": "shop"}}))
    file["spec"]["template"]["spec"]["containers"][0]["image"] = "web:2"
    assert (
        _plan("kubectl apply -f x", fixed, file)["verdict"] == "allow"
    )  # it is broken as before, and mended as before
    file["spec"]["template"]["spec"]["hostPID"] = True
    assert "hostPID=true" in str(_plan("kubectl apply -f x", fixed, file)["refuses"])
    worse = _world(_spec(**STRICT), _level("restricted"), running=_spec(privileged=True))
    r = _plan("kubectl rollout restart deploy/web", worse)
    assert r["verdict"] == "not-determined" and "more than its template" in str(r["notDetermined"])


def test_the_version_decides_and_latest_is_not_read() -> None:
    probe = _spec(**STRICT)
    probe["containers"][0]["livenessProbe"] = {"httpGet": {"port": 80, "host": "10.0.0.1"}}
    here = _world(probe)
    assert _plan(LABEL, here)["verdict"] == "not-determined"
    pinned = f"{LABEL} {podsecurity.VERSION}="
    assert _plan(pinned + "v1.33", here)["verdict"] == "allow"
    assert _plan(pinned + "v1.34", here)["verdict"] == "not-determined"  # an API server of 1.33 takes its own rules
    node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n"}, "spec": {},
            "status": {"nodeInfo": {"kubeletVersion": "v1.34.2+k3s1"}}}  # fmt: skip
    assert _plan(pinned + "v1.34", [*here, node])["verdict"] == "deny"
    assert _plan(LABEL, [*here, node])["verdict"] == "deny"
    old = _spec()
    old["securityContext"] = {"sysctls": [{"name": "net.ipv4.tcp_keepalive_time", "value": "1"}]}
    node["status"] = {"nodeInfo": {"kubeletVersion": "v1.28.0"}}
    assert _plan(LABEL.replace("restricted", "baseline"), [*_world(old), node])["verdict"] == "not-determined"


@pytest.mark.parametrize(
    ("words", "verdict", "says"),
    [
        (f"{podsecurity.ENFORCE}=strict --overwrite", "deny", "enforce must be privileged, baseline or restricted"),
        (f"{podsecurity.ENFORCE}=baseline {podsecurity.VERSION}=1.35", "deny", "enforce-version must be"),
        (f"{podsecurity.PREFIX}warn=restricted", "allow", "refuses no pod"),
        ("team=a", "not-determined", "that is not judged"),
        (f"{podsecurity.ENFORCE}=privileged", "deny", "another value, and without --overwrite"),
        (f"{podsecurity.ENFORCE}=privileged --overwrite", "deny", "lets privileged pods in"),
        (f"{podsecurity.ENFORCE}-", "deny", "names no level any more"),
        (f"{podsecurity.ENFORCE}=baseline", "allow", "has these labels already"),
        ("", "not-determined", "sets no label"),
    ],
)
def test_the_words_of_kubectl_label(words: str, verdict: str, says: str) -> None:
    r = _plan(f"kubectl label namespace shop {words}", _world(_spec(), _level("baseline")))
    assert r["verdict"] == verdict and says in json.dumps(r)


def test_other_kinds_are_not_labelled_here() -> None:
    assert _plan("kubectl label deploy web a=b", _world(_spec()))["verdict"] == "not-determined"


def test_a_cron_job_whose_next_run_is_refused() -> None:
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "night", "namespace": "shop"},
           "spec": {"schedule": "0 1 * * *", "jobTemplate": {"spec": {"template": {"spec": _spec()}}}}}  # fmt: skip
    r = _plan(LABEL, [_world(_spec())[0], job])
    assert "CronJob shop/night: its next run is refused: Pod Security" in r["later"][0]


WORSE: Obj = {**_spec(**STRICT), "hostPID": True}


def _as_file(o: Obj, spec: Obj, **more: Any) -> Obj:
    out: Obj = json.loads(json.dumps({**o, "metadata": {"name": o["metadata"]["name"], "namespace": "shop"}}))
    out.pop("status", None)
    out["spec"]["template"]["spec"] = spec
    out["spec"].update(more)
    return out


def test_a_new_daemon_set_gets_no_pod() -> None:
    here = _world(_spec(**STRICT), _level("restricted"))
    file = _as_file(_world(_spec(), kind="DaemonSet")[1], _spec())
    file["metadata"]["name"] = "agent"
    del file["spec"]["replicas"]
    r = _plan("kubectl apply -f x", here, file)
    assert r["verdict"] == "deny" and "DaemonSet shop/agent: it is new, and none of its pods is let in" in str(r)
    file["spec"]["template"]["spec"] = _spec(**STRICT)
    assert _plan("kubectl apply -f x", here, file)["verdict"] == "allow"


@pytest.mark.parametrize(
    ("kind", "more", "says"),
    [
        ("ReplicaSet", {}, "a pod that is lost is not made again"),
        ("Deployment", {"paused": True}, "no pod of its template is let in"),
        ("StatefulSet", {"updateStrategy": {"type": "OnDelete"}}, "a pod that is lost is not made again"),
        ("StatefulSet", {"updateStrategy": {"rollingUpdate": {"partition": 3}}}, "no pod of its template is let in"),
        ("DaemonSet", {"updateStrategy": {"type": "OnDelete"}}, "a pod that is lost is not made again"),
    ],
)
def test_a_template_that_shows_only_later(kind: str, more: Obj, says: str) -> None:
    here = _world(_spec(**STRICT), _level("restricted"), kind)
    here[1]["spec"].update(more)
    r = _plan("kubectl apply -f x", here, _as_file(here[1], WORSE, **more))
    assert r["verdict"] == "deny" and says in r["later"][0] and "hostPID=true" in r["later"][0]
    again = _plan("kubectl apply -f x", here, _as_file(here[1], _spec("web:2", **STRICT), **more))
    assert (again["later"], again["notDetermined"]) == ([], [])


def test_a_level_and_a_template_are_read_together_whatever_waits() -> None:
    for spec, then, verdict in ((_spec(**STRICT), WORSE, "deny"), (_spec(), _spec(**STRICT, runAsUser=1000), "allow")):
        here = _world(spec, kind="ReplicaSet")
        space = {**here[0], "metadata": {"name": "shop", "labels": _level("restricted")}}
        for files in ([space, _as_file(here[1], then)], [_as_file(here[1], then), space]):
            assert _plan("kubectl apply -f x", here, *files)["verdict"] == verdict


def test_a_pod_older_than_its_template_does_not_speak_for_it() -> None:
    here = _world(WORSE, _level("restricted"), "StatefulSet", running=_spec(**STRICT))
    here[1]["spec"]["updateStrategy"] = {"type": "OnDelete"}
    assert _plan("kubectl delete pod web-0", here)["verdict"] == "not-determined"
    here[1]["status"] = {"currentRevision": "a", "updateRevision": "b"}
    for pod in here[2:]:
        pod["metadata"]["labels"]["controller-revision-hash"] = "a"
    r = _plan("kubectl delete pod web-0", here)
    assert r["verdict"] == "deny" and "web-0 is not made again" in r["refuses"][0]
    # Below the partition a pod is made again as it was.
    here[1]["spec"]["updateStrategy"] = {"type": "RollingUpdate", "rollingUpdate": {"partition": 2}}
    assert _plan("kubectl delete pod web-0", here)["verdict"] == "allow"
    assert _plan("kubectl delete pod web-2", here)["verdict"] == "deny"


def test_a_container_that_something_adds_does_not_hide_behind_another() -> None:
    old = _spec()
    old["containers"][0]["ports"] = [{"containerPort": 80, "hostPort": 80}]
    added = {"name": "istio-init", "image": "i", "securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}
    here = _world(old, running={**old, "initContainers": [added]})
    space = {**here[0], "metadata": {"name": "shop", "labels": _level("baseline")}}
    r = _plan("kubectl apply -f x", here, space, _as_file(here[1], _spec()))
    assert r["verdict"] != "allow"


def test_openshift_fills_in_what_a_new_pod_does_not_say() -> None:
    here = _world(_spec(**STRICT), _level("restricted"))
    here[0]["metadata"]["annotations"] = {"openshift.io/sa.scc.uid-range": "1000/10000"}
    file = _as_file(_world(_spec())[1], _spec())
    file["metadata"]["name"] = "new"
    r = _plan("kubectl apply -f x", here, file)
    assert r["verdict"] == "not-determined" and "OpenShift fills in" in str(r["notDetermined"])
    file["spec"]["template"]["spec"] = WORSE
    assert _plan("kubectl apply -f x", here, file)["verdict"] == "deny"


def test_a_webhook_leaves_new_pods_open_when_none_runs_to_show_it() -> None:
    hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
            "metadata": {"name": "inject"}, "webhooks": [{
                "name": "a.b.c", "failurePolicy": "Ignore", "clientConfig": {"url": "https://h.example"},
                "rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
                           "resources": ["pods"]}]}]}  # fmt: skip
    here = [*_world(_spec(**STRICT), _level("restricted")), hook]
    file = _as_file(here[1], _spec(**STRICT))
    file["metadata"]["name"] = "new"
    assert "none runs to show it" in str(_plan("kubectl apply -f x", here, file)["notDetermined"])


def test_the_pods_of_a_job() -> None:
    def job(spec: Obj, **status: Any) -> list[Obj]:
        owner = {"apiVersion": "batch/v1", "kind": "Job", "name": "j", "uid": "j", "controller": True}
        spec = {**spec, "restartPolicy": "Never"}
        return [{"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j", "namespace": "shop", "uid": "j"},
                 "spec": {"completions": 5, "template": {"spec": spec}}, "status": status},
                {"apiVersion": "v1", "kind": "Pod", "spec": spec, "status": {"phase": "Running"},
                 "metadata": {"name": "j-x", "namespace": "shop", "ownerReferences": [owner]}}]  # fmt: skip

    space = _world(_spec(), _level("restricted"))[0]
    r = _plan("kubectl delete pod j-x", [space, *job(_spec())])
    assert r["verdict"] == "deny" and "shop/j-x is not made again" in r["refuses"][0]
    assert _plan("kubectl delete pod j-x", [space, *job(_spec(**STRICT))])["refuses"] == []
    free = _world(_spec())[0]
    assert "Job shop/j: a pod that is lost" in _plan(LABEL, [free, *job(_spec())])["later"][0]
    assert _plan(LABEL, [free, *job(_spec(), succeeded=5)])["later"] == []


def test_a_cron_job_in_the_files() -> None:
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "night", "namespace": "shop"},
           "spec": {"schedule": "0 1 * * *", "jobTemplate": {"spec": {"template": {"spec": _spec()}}}}}  # fmt: skip
    here = _world(_spec(**STRICT), _level("restricted"))
    assert "its next run is refused" in _plan("kubectl apply -f x", here, job)["later"][0]


def test_labels_that_could_not_be_read_are_no_pass() -> None:
    held = _world(_spec())[1:]
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": held}))
    r = impact.plan("kubectl rollout restart deploy/web", lambda _: (world, None, "shop"))
    assert r["verdict"] == "not-determined" and "whether Pod Security lets new pods in" in str(r["notDetermined"])


def test_one_namespace_is_read_when_the_list_is_refused() -> None:
    from kube_noob.debug.cluster import ClusterAccessError

    class Backend:
        name = "fake"

        def get(self, resource: str, name: str | None = None, namespace: str | None = None, **_: Any) -> Any:
            held = [o for o in _world(_spec(), _level("restricted")) if o["kind"] == impact._KIND_OF[resource]]
            if resource == "namespaces" and name:
                return held[0]
            if resource in {"namespaces", "nodes"}:
                raise ClusterAccessError("forbidden")
            return {"kind": "List", "items": held}

    world = impact.LiveWorld(Backend())
    r = impact.plan("kubectl rollout restart deploy/web", lambda _: (world, None, "shop"))
    assert "Pod Security restricted:latest does not allow them" in str(r["refuses"])


C = ("containers", 0, "securityContext")


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("securityContext",), "x"), (C, [1]), ((*C, "capabilities"), "ALL"), ((*C, "capabilities"), {"drop": "ALL"}),
        ((*C, "capabilities"), {"add": [["x"]], "drop": ["ALL"]}), ((*C, "seccompProfile"), "RuntimeDefault"),
        ((*C, "seccompProfile"), {"type": ["RuntimeDefault"]}), ((*C, "seLinuxOptions"), {"type": ["a"]}),
        ((*C, "appArmorProfile"), "x"), ((*C, "windowsOptions"), "x"), ((*C, "procMount"), ["Unmasked"]),
        ((*C, "allowPrivilegeEscalation"), 0), ((*C, "privileged"), "true"), ((*C, "runAsUser"), "0"),
        (("volumes",), "data"), (("volumes",), [1]), (("securityContext",), {"sysctls": [1]}), (("os",), "windows"),
        (("hostPID",), "false"), (("containers", 0, "ports"), [80]), (("containers", 0, "livenessProbe"), "x"),
        (("containers", 0, "lifecycle"), {"preStop": "x"}), (("containers", 0, "name"), {"a": 1}),
        (("containers",), []), (("initContainers",), [None]),
    ],
)  # fmt: skip
def test_an_object_of_another_shape_is_not_decided(path: tuple[Any, ...], value: Any) -> None:
    spec = json.loads(json.dumps(_spec(**STRICT)))
    at = spec
    for step in path[:-1]:
        at = at[step]
    at[path[-1]] = value
    strict = podsecurity.Policy("restricted")
    assert podsecurity.next_pod(strict, {"spec": spec}, None)[0] == "unknown"
    assert podsecurity.next_pod(strict, {"spec": _spec(**STRICT)}, {"spec": spec})[0] == "unknown"
    job = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "night", "namespace": "shop"},
           "spec": {"schedule": "0 1 * * *", "jobTemplate": {"spec": {"template": {"spec": spec}}}}}  # fmt: skip
    assert _plan(LABEL, [_world(_spec())[0], job])["verdict"] == "not-determined"


def test_the_labels_as_the_api_server_and_kubectl_read_them() -> None:
    assert podsecurity.policy(_level("restricted", "v1.05"))[0].minor is None
    assert podsecurity.policy({podsecurity.VERSION: "v1.30"})[0] == podsecurity.Policy()
    here = _world(_spec())
    assert _plan(f"kubectl label ns shop {podsecurity.VERSION}=v1.30", here)["verdict"] == "allow"
    for words in (f"{podsecurity.ENFORCE}=baseline {podsecurity.ENFORCE}-", "a=b=c"):
        assert _plan(f"kubectl label ns shop {words}", here)["blocks"]
    assert _plan("kubectl label ns a=b shop", here)["verdict"] == "not-determined"


def test_names_are_cut() -> None:
    spec = _spec()
    spec["containers"] = [{"name": "c" * 500, "image": "i"}] * 50
    said = podsecurity.violations("restricted", 35, {}, spec)
    assert max(map(len, said)) < 500 and "and 45 more" in said[0]


def test_a_quota_is_not_blamed_for_what_pod_security_refuses() -> None:
    r = _plan("kubectl create quota q --hard=pods=1", _world(_spec(), _level("restricted")))
    assert r["later"] == [] and "Pod Security restricted:latest refuses its next pod" in str(r["notes"])


def _without(field: str) -> Obj:
    return _spec(**{k: v for k, v in STRICT.items() if k != field})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("allowPrivilegeEscalation", True), ("runAsNonRoot", False), ("seccompProfile", {"type": "Unconfined"}),
        ("capabilities", {"drop": ["ALL"], "add": ["NET_RAW"]}),
    ],
)  # fmt: skip
@pytest.mark.parametrize("kind", ["Deployment", "StatefulSet"])
def test_what_fills_a_field_does_not_mend_a_wrong_one(field: str, value: Any, kind: str) -> None:
    here = _world(_without(field), _level("restricted"), kind, running=_spec(**STRICT))
    r = _plan("kubectl apply -f x", here, _as_file(here[1], _spec(**{**STRICT, field: value})))
    assert r["verdict"] in {"not-determined", "deny"}


def test_pods_that_are_still_made_from_the_template_before() -> None:
    partition = {"updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"partition": 2}}}
    for kind, more in (("Deployment", {"paused": True}), ("StatefulSet", partition)):
        here = _world(_spec(), kind=kind)
        here[1]["spec"].update(more)
        space = {**here[0], "metadata": {"name": "shop", "labels": _level("restricted")}}
        r = _plan("kubectl apply -f x", here, space, _as_file(here[1], _spec(**STRICT), **more))
        assert r["verdict"] == "deny" and "a pod that is lost is not made again" in r["later"][0], kind


def test_a_template_that_waits_in_a_paused_deployment() -> None:
    here = _world(_spec(**STRICT))
    here[1] = json.loads(json.dumps(here[1]))
    here[1]["spec"].update({"paused": True, "template": {**here[1]["spec"]["template"], "spec": WORSE}})
    r = _plan(LABEL, here)
    assert r["verdict"] == "deny" and "no pod of its template is let in" in r["later"][0]
    # The pods there are come from the ReplicaSet, and so do those that take their place.
    held = [{**here[0], "metadata": {"name": "shop", "labels": _level("restricted")}}, *here[1:]]
    assert _plan("kubectl delete pod web-0", held)["verdict"] == "allow"
    assert _plan("kubectl scale deploy/web --replicas=6", held)["verdict"] == "allow"
    held[1]["spec"]["paused"] = False
    r = _plan("kubectl scale deploy/web --replicas=6", held)
    assert r["verdict"] == "not-determined" and "different templates" in str(r["notDetermined"])


def test_what_is_mended_without_a_reason_that_is_seen_is_not_relied_on() -> None:
    here = _world(WORSE, _level("restricted"), running=_spec(**STRICT))
    r = _plan("kubectl rollout restart deploy/web", here)
    assert r["verdict"] == "not-determined" and "nothing that was seen explains it" in str(r["notDetermined"])


def test_a_level_and_a_quota_in_one_command() -> None:
    here = _world(_spec())
    space = {**here[0], "metadata": {"name": "shop", "labels": _level("restricted")}}
    quota = {"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q", "namespace": "shop"},
             "spec": {"hard": {"pods": "9"}}}  # fmt: skip
    r = _plan("kubectl apply -f x", here, space, quota)
    assert len(r["later"]) == 1 and "before this change" not in str(r)


def test_complete_files_without_the_namespace_say_what_to_add() -> None:
    r = _plan("kubectl rollout restart deploy/web", _world(_spec())[1:])
    assert r["verdict"] == "not-determined" and "kubectl get namespace shop -o yaml" in str(r["notDetermined"])


def test_a_scale_up_makes_each_pod_from_the_template_its_partition_gives_it() -> None:
    for held, runs in ((3, 3), (4, 4), (6, None)):
        here = _world(WORSE, _level("restricted"), "StatefulSet", running=_spec(**STRICT))
        here[1]["spec"]["updateStrategy"] = {"type": "RollingUpdate", "rollingUpdate": {"partition": held}}
        here[1]["status"] = {"currentRevision": "a", "updateRevision": "b"}
        for pod in here[2:]:
            pod["metadata"]["labels"]["controller-revision-hash"] = "a"
        r = _plan("kubectl scale sts web --replicas=6", here)
        if runs is None:
            assert r["verdict"] == "allow"
        else:
            assert f"asks for 6 pods and runs {runs}" in r["refuses"][0]
    canary = {"updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"partition": 3}}}
    here = _world(_spec(**STRICT), _level("restricted"), "StatefulSet")
    here[1]["spec"].update(canary)
    r = _plan("kubectl apply -f x", here, _as_file(here[1], WORSE, replicas=5, **canary))
    assert r["verdict"] == "deny" and "asks for 5 pods and runs 3" in r["refuses"][0]
    wide = {"updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"partition": 5}}}
    r = _plan("kubectl apply -f x", here, _as_file(here[1], WORSE, replicas=5, **wide))
    assert r["refuses"] == [] and "no pod of its template is let in" in r["later"][0]


def test_a_scale_up_of_a_paused_deployment_makes_the_pods_it_has() -> None:
    here = _world(_spec(**STRICT), _level("restricted"))
    here[1] = json.loads(json.dumps(here[1]))
    here[1]["spec"]["paused"] = True
    r = _plan("kubectl apply -f x", here, _as_file(here[1], WORSE, replicas=6, paused=True))
    assert r["refuses"] == [] and "no pod of its template is let in" in r["later"][0]


@pytest.mark.parametrize("kind", ["Deployment", "StatefulSet", "ReplicaSet", "DaemonSet"])
def test_a_level_and_a_workload_that_runs_no_pod(kind: str) -> None:
    here = [o for o in _world(_spec(), kind=kind) if o["kind"] in {"Namespace", kind}]
    here[1]["spec"]["replicas"] = 0
    assert "no pod of its template is let in" in str(_plan(LABEL, here)["later"])


def test_a_pod_whose_own_template_was_wrong_does_not_show_what_openshift_fills_in() -> None:
    strict = podsecurity.Policy("restricted")
    now, then = (
        {"spec": _without("allowPrivilegeEscalation")},
        {"spec": _spec(**{**STRICT, "allowPrivilegeEscalation": True})},
    )
    for made_so, altered, state in ((False, "fills", "unknown"), (None, "fills", "unknown"), (False, "", "refused"),
                                    (True, "fills", "refused")):  # fmt: skip
        assert podsecurity.next_pod(strict, now, then, made_so=made_so, altered=altered)[0] == state
