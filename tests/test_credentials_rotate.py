# ruff: noqa: E501 -- manifests are clearer on one line
"""`kube-noob credentials rotate`: who still has the old value of a Secret (G739)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import rotation
from kube_noob.cli import main
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
CHANGED = datetime(2027, 1, 2, 10, 0, tzinfo=UTC)
EARLY, SOON, LATE = "2027-01-01T08:00:00Z", "2027-01-02T10:00:30Z", "2027-01-02T10:05:00Z"

VARIABLE: Obj = {"env": [{"name": "P", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}}}]}
ALL: Obj = {"envFrom": [{"secretRef": {"name": "db"}}]}
FILE: Obj = {"volumeMounts": [{"name": "v", "mountPath": "/etc/db"}]}
SUB: Obj = {"volumeMounts": [{"name": "v", "mountPath": "/etc/db/password", "subPath": "password"}]}
V: Obj = {"volumes": [{"name": "v", "secret": {"secretName": "db"}}]}
CSI: Obj = {"volumes": [{"name": "s", "csi": {"driver": "x", "nodePublishSecretRef": {"name": "db"}}}]}
PROJECTED: Obj = {"volumes": [{"name": "v", "projected": {"sources": [{"secret": {"name": "db"}}]}}]}


def spec(box: Obj, **pod: Any) -> Obj:
    return {"containers": [{"name": "c", "image": "a/b:1", **box}], **pod}


def deployment(s: Obj, name: str = "web", kind: str = "Deployment") -> Obj:
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": {"name": name, "namespace": "shop"},
            "spec": {"replicas": 1, "template": {"spec": s}}}  # fmt: skip


def pod(s: Obj, start: str | None, name: str = "web-5d5c-abcde", **status: Any) -> Obj:
    state = {"running": {"startedAt": start}} if start else {"waiting": {"reason": "ImagePullBackOff"}}
    meta = {"name": name, "namespace": "shop", "labels": {"pod-template-hash": "5d5c"},
            "ownerReferences": [{"kind": "ReplicaSet", "name": "web-5d5c", "controller": True}]}  # fmt: skip
    held = {"phase": "Running", "startTime": start, "containerStatuses": [{"name": "c", "state": state}], **status}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": s, "status": held}


def ask(*objects: Obj, changed: datetime | None = CHANGED, **how: Any) -> Obj:
    return rotation.study(objects, "db", "shop", now=how.pop("now", NOW), changed=changed, **how)


@pytest.mark.parametrize(
    ("box", "more", "start", "has", "verdict"),
    [
        (VARIABLE, {}, EARLY, "old", "no"),
        (VARIABLE, {}, LATE, "new", "yes"),
        (VARIABLE, {}, SOON, "unclear", "not-determined"),
        (VARIABLE, {}, None, "next", "yes"),
        (ALL, {}, EARLY, "old", "no"),
        (SUB, V, EARLY, "old", "no"),
        (SUB, V, LATE, "new", "yes"),
        (FILE, V, EARLY, "ask", "not-determined"),
        (FILE, PROJECTED, EARLY, "ask", "not-determined"),
        (FILE, V, LATE, "new", "yes"),
        ({}, {"imagePullSecrets": [{"name": "db"}]}, EARLY, "next", "yes"),
        ({}, CSI, EARLY, "old", "no"),
    ],
)  # fmt: skip
def test_what_a_container_has_is_known_by_how_it_got_it_and_when_it_started(
    box: Obj, more: Obj, start: str | None, has: str, verdict: str
) -> None:
    s = spec(box, **more)
    r = ask(deployment(s), pod(s, start))
    (row,) = r["workloads"]
    assert (row["workload"], row["has"], r["verdict"]) == ("Deployment shop/web", has, verdict)
    assert rotation.exit_code(r) == {"yes": 0, "no": 1, "not-determined": 5}[verdict]


def test_one_pod_of_many_that_still_has_it_is_enough() -> None:
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, LATE, "web-5d5c-a"), pod(s, EARLY, "web-5d5c-b"))
    assert r["verdict"] == "no" and "web-5d5c-b" in rotation.text(r)
    assert "kubectl rollout restart deployment/web -n shop" in rotation.text(r)


def test_a_program_that_reads_its_file_again_is_taken_at_your_word() -> None:
    s = spec(FILE, **V)
    assert ask(deployment(s), pod(s, EARLY), rereads=["deployment/web"])["verdict"] == "yes"
    # And still not within the two minutes that the kubelet takes
    soon = datetime(2027, 1, 2, 10, 1, tzinfo=UTC)
    assert ask(deployment(s), pod(s, EARLY), rereads=["Deployment/web"], now=soon)["verdict"] == "not-determined"
    # A variable is never read again
    s = spec(VARIABLE)
    assert ask(deployment(s), pod(s, EARLY), rereads=["Deployment/web"])["verdict"] == "no"
    with pytest.raises(ConfigError, match="nothing of that name"):
        ask(deployment(s), pod(s, EARLY), rereads=["Deployment/wep"])


def test_an_init_container_that_is_through_left_what_it_made_of_the_old_one() -> None:
    work = {"name": "w", "mountPath": "/work"}
    s: Obj = {
        "initContainers": [{"name": "i", "image": "a/b:1", "volumeMounts": [*FILE["volumeMounts"], work]}],
        "containers": [{"name": "c", "image": "a/b:1", "volumeMounts": [work]}],
        "volumes": [*V["volumes"], {"name": "w", "emptyDir": {}}],
    }
    through = [{"name": "i", "state": {"terminated": {"startedAt": EARLY, "finishedAt": EARLY}}}]
    r = ask(deployment(s), pod(s, EARLY, initContainerStatuses=through))
    assert r["verdict"] == "no" and "what it made of the old value" in rotation.text(r)
    # One that only asked a database leaves nothing that somebody could still have.
    s["containers"][0].pop("volumeMounts")
    r = ask(deployment(s), pod(s, EARLY, initContainerStatuses=through))
    assert r["verdict"] == "yes" and "is over" in rotation.text(r)


def test_a_container_that_was_started_again_in_an_old_pod_has_the_new_one() -> None:
    s = spec(VARIABLE)
    old = pod(s, LATE)
    old["status"]["startTime"] = EARLY
    assert ask(deployment(s), old)["verdict"] == "yes"


@pytest.mark.parametrize(
    ("objects", "why"),
    [
        ([], "nothing in these files has it"),
        ([deployment(spec(VARIABLE))], "there is no pod in these files"),
        ([deployment(spec(VARIABLE)), pod(spec({}), LATE, "other") | {"metadata": {"name": "o", "namespace": "shop"}}],
         "has 1 pods and none of them in these files"),
    ],
)  # fmt: skip
def test_what_is_not_in_the_files_is_no_yes(objects: list[Obj], why: str) -> None:
    r = ask(*objects)
    assert r["verdict"] == "not-determined" and why in " ".join(r["notDetermined"])


def test_a_pod_that_is_over_has_nothing_and_one_that_is_going_still_has() -> None:
    s = spec(VARIABLE)
    over, going = pod(s, EARLY, "web-5d5c-a", phase="Succeeded"), pod(s, EARLY, "web-5d5c-b")
    assert ask(deployment(s), over, pod(s, LATE))["verdict"] == "yes"
    going["metadata"]["deletionTimestamp"] = LATE
    assert ask(deployment(s), going, pod(s, LATE))["verdict"] == "no"


def secret(**more: Any) -> Obj:
    return {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "db", "namespace": "shop", **more},
            "data": {"password": "aHVudGVyMg=="}}  # fmt: skip


def test_the_time_of_the_change_comes_from_who_wrote_the_values() -> None:
    fields = [
        {"time": "2027-01-02T10:00:00Z", "fieldsV1": {"f:data": {"f:password": {}}}},
        {"time": "2027-01-02T11:00:00Z", "fieldsV1": {"f:metadata": {"f:labels": {}}}},
        {"time": "yesterday", "fieldsV1": {"f:data": {}}},
    ]
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, LATE), secret(managedFields=fields), changed=None)
    assert (r["changed"], r["verdict"]) == ("2027-01-02T10:00:00Z", "yes")
    r = ask(deployment(s), pod(s, LATE), secret(), changed=None)
    assert r["verdict"] == "not-determined" and "--changed" in " ".join(r["notDetermined"])


def test_the_secret_is_told_by_its_name() -> None:
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, EARLY), secret())
    assert r["name"] == "shop/db" and rotation.text(r).startswith("Secret shop/db")


def test_no_value_is_in_the_answer() -> None:
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, EARLY), secret())
    assert "aHVudGVyMg" not in str(r) and "hunter2" not in rotation.text(r)


def test_a_key_that_is_gone_keeps_the_next_start_from_working() -> None:
    renamed = secret() | {"data": {"passwort": "x"}}
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, EARLY), renamed)
    assert r["verdict"] == "no" and "has no key password" in rotation.text(r)
    r = ask(deployment(s), pod(s, LATE), renamed, changed=None, before=True)
    assert r["verdict"] == "blocked" and rotation.exit_code(r) == 1
    maybe: Obj = {
        "env": [{"name": "P", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password", "optional": True}}}]
    }
    assert ask(deployment(spec(maybe)), pod(spec(maybe), LATE), renamed)["verdict"] == "yes"


def test_before_the_change_it_says_what_it_takes() -> None:
    s, mounted = spec(VARIABLE), spec(FILE, **V)
    bare = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "one", "namespace": "shop"}, "spec": s}
    r = ask(deployment(s), deployment(mounted, "api", "StatefulSet"), bare, secret(), changed=None, before=True)
    said = rotation.text(r)
    assert r["verdict"] == "planned" and rotation.exit_code(r) == 0 and r["mayBeRevoked"] is None
    for command in ("rollout restart deployment/web", "rollout restart statefulset/api", "delete pod one"):
        assert command in said
    fixed = secret() | {"immutable": True}
    assert ask(deployment(s), fixed, changed=None, before=True)["verdict"] == "blocked"
    with pytest.raises(ConfigError, match="--before"):
        ask(deployment(s), before=True)


def test_who_makes_it_and_who_else_names_it() -> None:
    s = spec(VARIABLE)
    external = {"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
                "metadata": {"name": "db-from-vault", "namespace": "shop"}, "spec": {"target": {"name": "db"}}}  # fmt: skip
    database = {"apiVersion": "postgres.io/v1", "kind": "Database", "metadata": {"name": "main", "namespace": "shop"},
                "spec": {"superuserSecret": {"name": "db"}, "name": "db"}}  # fmt: skip
    ingress = {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": "i", "namespace": "shop"},
               "spec": {"tls": [{"secretName": "db"}]}}  # fmt: skip
    copy = secret() | {"metadata": {"name": "db", "namespace": "staging"}}
    r = ask(deployment(s), pod(s, LATE), external, ingress, copy)
    assert r["verdict"] == "yes" and r["madeBy"] == ["ExternalSecret shop/db-from-vault"]
    assert len(r["servedBy"]) == 1 and r["sameNameElsewhere"] == ["staging/db"]
    r = ask(deployment(s), pod(s, LATE), database)
    assert r["verdict"] == "not-determined" and "Database shop/main" in " ".join(r["questions"])


def test_a_service_account_pulls_for_the_pods_that_name_no_login() -> None:
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": "shop"},
               "imagePullSecrets": [{"name": "db"}]}  # fmt: skip
    s = spec({})
    r = ask(account, deployment(s), pod(s, EARLY))
    assert r["verdict"] == "yes" and "registry" in str(r["workloads"][0]["uses"])
    assert r["workloads"][0]["needsRestart"] is False


def test_another_namespace_is_another_secret() -> None:
    other = deployment(spec(VARIABLE))
    other["metadata"]["namespace"] = "staging"
    assert ask(other)["workloads"] == []


def test_the_change_is_not_tomorrow() -> None:
    with pytest.raises(ConfigError, match="future"):
        ask(changed=datetime(2027, 1, 3, tzinfo=UTC))


@pytest.mark.parametrize("junk", [
    {"kind": "Deployment"}, {"kind": "Deployment", "metadata": [], "spec": "x"}, {"kind": "Pod", "spec": {"containers": "x"}},
    {"kind": "Pod", "metadata": {"namespace": "shop", "name": ["db"]}, "spec": {"containers": [{"env": {"a": 1}}], "volumes": {}}},
    {"kind": "Deployment", "metadata": {"namespace": "shop"}, "spec": {"template": {"spec": {"containers": [None, 1]}}}},
])  # fmt: skip
def test_what_is_no_workload_ends_nothing(junk: Obj) -> None:
    s = spec(VARIABLE)
    assert ask(junk, deployment(s), pod(s, EARLY))["verdict"] == "no"


# -- what the red team found -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("more", [
    deployment(spec(VARIABLE)) | {"status": {"replicas": 3}},
    deployment(spec(VARIABLE), "agent", "DaemonSet") | {"status": {"currentNumberScheduled": 5}},
    {**deployment(spec(VARIABLE), "once", "Job"), "status": {"active": 1}},
    {"kind": "CronJob", "metadata": {"name": "nightly", "namespace": "shop"}, "status": {"active": [{"name": "nightly-1"}]},
     "spec": {"jobTemplate": {"spec": {"template": {"spec": spec(VARIABLE)}}}}},
    {**deployment(spec(VARIABLE), "canary", "Rollout"), "spec": {"replicas": 3, "template": {"spec": spec(VARIABLE)}}},
    {"kind": "Service", "apiVersion": "serving.knative.dev/v1", "metadata": {"name": "k", "namespace": "shop"}, "spec": {"template": {"spec": spec(VARIABLE)}}},
])  # fmt: skip
def test_pods_that_are_not_in_the_files_are_missed(more: Obj) -> None:
    s = spec(VARIABLE)
    r = ask(*([] if more["metadata"]["name"] == "web" else [deployment(s)]), pod(s, LATE), more)
    assert r["verdict"] == "not-determined" and "in these files" in " ".join(r["notDetermined"])


def test_what_runs_no_pod_now_takes_the_new_one() -> None:
    cron = {"kind": "CronJob", "metadata": {"name": "nightly", "namespace": "shop"}, "status": {},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": spec(VARIABLE)}}}}}  # fmt: skip
    assert ask(cron)["verdict"] == "yes"
    assert ask(deployment(spec(VARIABLE)) | {"status": {"replicas": 0}})["verdict"] == "yes"


@pytest.mark.parametrize("status", [None, {"phase": "Running", "containerStatuses": []}, {"phase": "Running"},
                                    {"phase": "Running", "containerStatuses": [{"name": "c", "state": {"running": {}}}]}])  # fmt: skip
def test_a_start_that_is_not_known_is_no_start_to_come(status: Obj | None) -> None:
    s = spec(VARIABLE)
    bare = {**pod(s, LATE), "status": status}
    r = ask(deployment(s), bare)
    assert (r["workloads"][0]["has"], r["verdict"]) == ("unclear", "not-determined")


def test_an_init_container_whose_time_is_gone_ran_when_the_pod_began() -> None:
    """The kubelet writes no time for one that the runtime has cleaned up."""
    work = {"volumeMounts": [{"name": "w", "mountPath": "/work"}]}
    s = {
        "initContainers": [{"name": "i", "image": "a/b:1", **VARIABLE, **work}],
        "containers": [{"name": "c", "image": "a/b:1", **work}],
        "volumes": [{"name": "w", "emptyDir": {}}],
    }
    through = [{"name": "i", "state": {"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": None}}}]
    assert ask(deployment(s), pod(s, EARLY, initContainerStatuses=through))["verdict"] == "no"
    assert ask(deployment(s), pod(s, None, initContainerStatuses=through))["verdict"] == "not-determined"


def test_one_that_is_about_to_start_may_still_get_the_old_one() -> None:
    s = spec(VARIABLE)
    soon = datetime(2027, 1, 2, 10, 1, tzinfo=UTC)
    assert ask(deployment(s), pod(s, None), now=soon)["verdict"] == "not-determined"
    assert ask(deployment(s), pod(s, None), seen=soon)["verdict"] == "not-determined"
    r = ask(deployment(s), pod(s, None), seen=datetime(2027, 1, 2, 9, 0, tzinfo=UTC))
    assert r["verdict"] == "not-determined" and "before the change" in " ".join(r["notDetermined"])


def test_a_node_keeps_an_immutable_secret_as_long_as_a_pod_has_it() -> None:
    fixed = secret() | {"immutable": True}
    s = spec(FILE, **V)
    assert ask(deployment(s), pod(s, EARLY), fixed, rereads=["deployment/web"])["verdict"] == "no"
    s = spec(VARIABLE)
    again = pod(s, LATE)
    again["status"]["startTime"] = EARLY
    assert ask(deployment(s), again, fixed)["verdict"] == "no"
    assert ask(deployment(s), pod(s, LATE), fixed)["verdict"] == "yes"
    old, new = pod(s, EARLY, "web-5d5c-a"), pod(s, LATE, "web-5d5c-b")
    for p in (old, new):
        p["spec"] = {**p["spec"], "nodeName": "n1"}
    r = ask(deployment(s), old, new, fixed)
    assert [p["has"] for p in r["workloads"][0]["pods"]] == ["old", "unclear"]


def written(at: str) -> Obj:
    return secret(managedFields=[{"time": at, "fieldsV1": {"f:data": {"f:password": {}}}}])


def test_of_two_times_the_later_one_counts() -> None:
    s = spec(VARIABLE)
    between, later = "2027-01-02T10:30:00Z", "2027-01-02T11:00:00Z"
    r = ask(deployment(s), pod(s, between), written(later))
    assert (r["verdict"], r["changed"]) == ("no", later) and "later than --changed" in r["changedFrom"]
    for pair in ((written(later), written("2027-01-02T10:00:00Z")), (written("2027-01-02T10:00:00Z"), written(later))):
        assert ask(deployment(s), pod(s, between), *pair, changed=None)["verdict"] == "no"


def test_an_object_that_names_no_namespace_is_not_left_out() -> None:
    s = spec(VARIABLE)
    bare = pod(s, EARLY)
    del bare["metadata"]["namespace"]
    assert ask(deployment(s), bare)["verdict"] == "no"


def other(kind: str, body: Obj, ns: str | None = "shop") -> Obj:
    return {
        "apiVersion": "x.io/v1",
        "kind": kind,
        "metadata": {"name": "main", **({"namespace": ns} if ns else {})},
        **body,
    }


@pytest.mark.parametrize("names", [
    other("PersistentVolume", {"spec": {"csi": {"nodeStageSecretRef": {"name": "db", "namespace": "shop"}}}}, None),
    other("ClusterSecretStore", {"spec": {"auth": {"tokenSecretRef": {"name": "db", "namespace": "shop"}}}}, None),
    other("ServiceMonitor", {"spec": {"endpoints": [{"basicAuth": {"password": {"name": "db", "key": "p"}}}]}}),
    other("PushSecret", {"spec": {"selector": {"secret": {"name": "db"}}}}),
    other("Certificate", {"spec": {"secretName": "tls", "keystores": {"jks": {"passwordSecretRef": {"name": "db"}}}}}),
    other("ConfigMap", {"data": {"DB_SECRET": "shop/db"}}),
    other("Deployment", {"spec": {"template": {"spec": {"containers": [{"name": "c", "args": ["--default-ssl-certificate=shop/db"]}]}}}}, "ingress"),
    {**secret(), "metadata": {"name": "db-copy", "namespace": "staging", "annotations": {"reflector.v1.k8s.emberstack.com/reflects": "shop/db"}}},
])  # fmt: skip
def test_whoever_names_it_is_asked(names: Obj) -> None:
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, LATE), names)
    assert r["verdict"] == "not-determined" and len(r["questions"]) == 1, r
    what = f"{names['kind']}/{names['metadata']['name']}".lower()
    assert ask(deployment(s), pod(s, LATE), names, rereads=[what])["verdict"] == "yes"


@pytest.mark.parametrize("names", [
    other("PersistentVolume", {"spec": {"csi": {"nodeStageSecretRef": {"name": "db", "namespace": "staging"}}}}, None),
    other("ConfigMap", {"data": {"DB_HOST": "db"}}), other("Role", {"rules": [{"resourceNames": ["db"]}]}),
    other("ServiceMonitor", {"spec": {"basicAuth": {"password": {"name": "db"}}}}, "staging"),
    other("Certificate", {"spec": {"secretName": "db"}}),
])  # fmt: skip
def test_what_is_called_the_same_is_not_asked(names: Obj) -> None:
    s = spec(VARIABLE)
    assert ask(deployment(s), pod(s, LATE), names)["verdict"] == "yes"


@pytest.mark.parametrize("box", [
    {"args": ["--db-secret=shop/db"]}, {"args": ["--db-secret", "db"]}, {"env": [{"name": "DB_SECRET_NAME", "value": "db"}]},
])  # fmt: skip
def test_a_program_that_is_told_the_name_is_asked_while_it_is_an_old_one(box: Obj) -> None:
    s = spec(box)
    assert ask(deployment(s), pod(s, EARLY))["verdict"] == "not-determined"
    assert ask(deployment(s), pod(s, EARLY), rereads=["deployment/web"])["verdict"] == "yes"
    assert ask(deployment(s), pod(s, LATE))["verdict"] == "yes"
    host = spec({"env": [{"name": "DB_HOST", "value": "db"}]})
    assert ask(deployment(host), pod(host, EARLY))["workloads"] == []


def test_the_files_of_a_secret_store_are_the_same_credential() -> None:
    volume = {
        "name": "s",
        "csi": {"driver": "secrets-store.csi.k8s.io", "volumeAttributes": {"secretProviderClass": "vault"}},
    }
    s = spec({"volumeMounts": [{"name": "s", "mountPath": "/s"}]}, volumes=[volume])
    made = other("SecretProviderClass", {"spec": {"secretObjects": [{"secretName": "db"}]}})
    made["metadata"]["name"] = "vault"
    uses = spec(VARIABLE)
    api = pod(uses, LATE)
    api["metadata"] = {"name": "api-1", "namespace": "shop", "ownerReferences": [{"kind": "Deployment", "name": "api", "controller": True}]}  # fmt: skip
    both = [deployment(uses, "api"), api]
    r = ask(deployment(s), pod(s, EARLY), *both)
    assert r["verdict"] == "not-determined" and "SecretProviderClass vault" in " ".join(r["notDetermined"])
    r = ask(deployment(s), pod(s, EARLY), made, *both)
    assert r["verdict"] == "not-determined" and "rotation" in rotation.text(r) and r["madeBy"]
    assert ask(deployment(s), pod(s, LATE), made, *both)["verdict"] == "yes"


def test_a_kind_with_templates_of_its_own_is_answered_by_its_pods() -> None:
    s = spec(VARIABLE)
    ray = other("RayCluster", {"spec": {"headGroupSpec": {"template": {"spec": s}}}})
    mine = pod(s, LATE)
    mine["metadata"] |= {"labels": {}, "ownerReferences": [{"kind": "RayCluster", "name": "main", "controller": True}]}
    assert ask(ray, mine)["verdict"] == "yes"
    assert ask(ray, deployment(s), pod(s, LATE))["verdict"] == "not-determined"


def owned(o: Obj, kind: str, name: str) -> Obj:
    return {**o, "metadata": {**o["metadata"], "ownerReferences": [{"kind": kind, "name": name, "controller": True}]}}


def test_what_an_operator_made_is_counted_too() -> None:
    s = spec(VARIABLE)
    pg = owned(deployment(s, "pg", "StatefulSet"), "Postgresql", "pg") | {"status": {"replicas": 3}}
    r = ask(deployment(s), pod(s, LATE), pg)
    assert r["verdict"] == "not-determined" and "StatefulSet shop/pg has 3 pods" in " ".join(r["notDetermined"])
    mine = pod(s, EARLY, "pg-0")
    mine["metadata"] |= {"labels": {}, "ownerReferences": [{"kind": "StatefulSet", "name": "pg", "controller": True}]}
    assert ask(pg | {"status": {"replicas": 1}}, mine)["workloads"][0]["restart"].startswith(
        "kubectl rollout restart statefulset/pg"
    )
    assert "StatefulSet shop/pg" in rotation.text(ask(pg, secret(), changed=None, before=True))
    # A Deployment that no longer has it, and the ReplicaSet of before that still has pods
    old = owned(deployment(s, "web-old", "ReplicaSet"), "Deployment", "web") | {"status": {"replicas": 2}}
    r = ask(deployment(spec({})), old, deployment(s, "api"), pod(s, LATE, "api-5d5c-a") | {"metadata": {"name": "api-1", "namespace": "shop", "ownerReferences": [{"kind": "Deployment", "name": "api", "controller": True}]}})  # fmt: skip
    assert r["verdict"] == "not-determined" and "web-old" in " ".join(r["notDetermined"])
    assert ask(deployment(s), pod(s, LATE), old | {"status": {"replicas": 0}})["verdict"] == "yes"


@pytest.mark.parametrize("names", [
    other("HelmRelease", {"spec": {"valuesFrom": [{"kind": "Secret", "name": "db"}]}}),
    other("Kustomization", {"spec": {"postBuild": {"substituteFrom": [{"kind": "Secret", "name": "db"}]}}}),
    other("AlertmanagerConfig", {"spec": {"receivers": [{"slackConfigs": [{"apiURL": {"name": "db", "key": "url"}}]}]}}),
    other("ClusterPolicy", {"spec": {"rules": [{"generate": {"kind": "Secret", "clone": {"name": "db", "namespace": "shop"}}}]}}, None),
    other("Store", {"spec": {"credentialsSecretRef": {"name": "db", "namespace": ""}}}),
])  # fmt: skip
def test_operators_that_name_it_in_their_own_way_are_asked(names: Obj) -> None:
    s = spec(VARIABLE)
    r = ask(deployment(s), pod(s, LATE), names)
    assert r["verdict"] == "not-determined" and len(r["questions"]) == 1, r


@pytest.mark.parametrize("names", [
    other("HelmRelease", {"spec": {"valuesFrom": [{"kind": "ConfigMap", "name": "db"}]}}),
    other("X", {"spec": {"configMapKeyRef": {"name": "db", "key": "url"}}}), other("X", {"spec": {"target": {"kind": "Deployment", "name": "db"}}}),
])  # fmt: skip
def test_a_configmap_of_that_name_is_not_it(names: Obj) -> None:
    s = spec(VARIABLE)
    assert ask(deployment(s), pod(s, LATE), names)["verdict"] == "yes"


def test_one_that_ran_once_and_wrote_for_another_is_an_old_one() -> None:
    work = {"volumeMounts": [{"name": "w", "mountPath": "/w"}]}
    s: Obj = {"restartPolicy": "Never", "containers": [{"name": "c", "image": "a/b:1", **VARIABLE, **work}, {"name": "app", "image": "a/b:1", **work}],
              "volumes": [{"name": "w", "emptyDir": {}}]}  # fmt: skip
    over = [
        {"name": "c", "state": {"terminated": {"startedAt": EARLY}}},
        {"name": "app", "state": {"running": {"startedAt": EARLY}}},
    ]
    bare = pod(s, EARLY, containerStatuses=over)
    bare["metadata"].pop("ownerReferences")
    assert ask(bare)["verdict"] == "no"


def test_a_page_of_a_list_and_a_bare_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    s = spec(VARIABLE)
    line = ["credentials", "rotate", "shop/db", "--changed", "2026-12-31T10:00:00Z", "--format", "text", "-f"]
    new = pod(s, "2027-01-01T10:00:00Z")
    (tmp_path / "page.json").write_text(json.dumps({"kind": "List", "apiVersion": "v1", "metadata": {"continue": "abc", "remainingItemCount": 400}, "items": [deployment(s), new]}))  # fmt: skip
    assert main([*line, str(tmp_path / "page.json")]) == 5
    assert "one page" in capsys.readouterr().out
    (tmp_path / "web.json").write_text(json.dumps({"kind": "List", "apiVersion": "v1", "items": [deployment(s), new]}))
    assert main([*line, str(tmp_path / "web.json")]) == 0
    (tmp_path / "bare.json").write_text(json.dumps([pod(s, "2026-12-30T10:00:00Z", "web-5d5c-b")]))
    assert main([*line, str(tmp_path / "web.json"), "-f", str(tmp_path / "bare.json")]) == 1
    os.utime(tmp_path / "web.json", (1_700_000_000, 1_700_000_000))
    capsys.readouterr()
    assert main([*line, str(tmp_path / "web.json")]) == 5
    assert "export them again" in capsys.readouterr().out


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    s = spec(VARIABLE)
    (tmp_path / "shop.yaml").write_text(yaml.safe_dump_all([deployment(s), pod(s, EARLY)]))
    line = ["credentials", "rotate", "shop/db", "-f", str(tmp_path / "shop.yaml"), "--changed", "2027-01-02T10:00:00Z"]
    with pytest.MonkeyPatch.context() as m:
        m.setattr(rotation, "study", lambda *a, **k: _study(*a, **{**k, "now": NOW}))
        assert main([*line, "--format", "text"]) == 1
    assert "May the old value be revoked? no" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main([*line[:2]])


_study = rotation.study
