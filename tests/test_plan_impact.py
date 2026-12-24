"""`kube-noob plan`: what a command would stop, cut off and destroy, before it runs (G607).

The cluster here is a small one that answers like the read-only backend. tests/e2e_plan_kind.py holds the same
predictions to a real cluster, by running the command and counting what is left.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import impact
from kube_noob.cli import main
from kube_noob.debug.cluster import BackendReadError, resolve_resource

Obj = dict[str, Any]


def _o(kind: str, name: str, ns: str | None = "shop", *, api: str = "v1", owner: Obj | None = None, **body: Any) -> Obj:
    meta: Obj = {"name": name, "uid": f"{kind}-{ns}-{name}", **body.pop("meta", {})}
    if ns:
        meta["namespace"] = ns
    if owner is not None:
        m = owner["metadata"]
        meta["ownerReferences"] = [{"kind": owner["kind"], "name": m["name"], "uid": m["uid"], "controller": True}]
    return {"apiVersion": api, "kind": kind, "metadata": meta, **body}


def _pod(name: str, owner: Obj | None, labels: Obj, *, ready: bool = True, node: str = "n1", **spec: Any) -> Obj:
    return _o(
        "Pod", name, owner=owner, meta={"labels": labels}, spec={"nodeName": node, **spec},
        status={"phase": "Running", "conditions": [{"type": "Ready", "status": str(ready)}]},
    )  # fmt: skip


def _node(name: str, *, labels: Obj | None = None, taints: list[Obj] | None = None, **allocatable: Any) -> Obj:
    meta = {"labels": {"kubernetes.io/hostname": name, **(labels or {})}}
    gives = {"cpu": "4", "memory": "8Gi", "ephemeral-storage": "50Gi", "pods": "110", **allocatable}
    return _o("Node", name, None, meta=meta, spec={"taints": taints or []}, status={"allocatable": gives})


def shop() -> list[Obj]:
    """web (3 pods, Service, Ingress), db (StatefulSet, 2 pods, Service, volumes), worker (no Service), one bare pod."""
    web = _o("Deployment", "web", api="apps/v1", spec={"replicas": 3})
    rs = _o("ReplicaSet", "web-1", api="apps/v1", owner=web, spec={"replicas": 3})
    worker = _o("Deployment", "worker", api="apps/v1", spec={"replicas": 1})
    wrs = _o("ReplicaSet", "worker-1", api="apps/v1", owner=worker, spec={"replicas": 1})
    db = _o(
        "StatefulSet",
        "db",
        api="apps/v1",
        spec={"replicas": 2, "volumeClaimTemplates": [{"metadata": {"name": "data"}}]},
    )
    svc = lambda n, sel: _o("Service", n, spec={"selector": sel})  # noqa: E731
    claims = [_o("PersistentVolumeClaim", f"data-db-{i}", spec={"volumeName": f"pv-{i}"}) for i in (0, 1)]
    volumes = [
        _o(
            "PersistentVolume",
            f"pv-{i}",
            None,
            spec={"persistentVolumeReclaimPolicy": p, "capacity": {"storage": "10Gi"}},
        )
        for i, p in ((0, "Delete"), (1, "Retain"))
    ]
    return [
        _o("Namespace", "shop", None), web, rs, worker, wrs, db, *claims, *volumes, *map(_node, ("n1", "n2", "n3")),
        *[_pod(f"web-1-{i}", rs, {"app": "web"}) for i in "abc"],
        _pod("worker-1-a", wrs, {"app": "worker"}),
        *[_pod(f"db-{i}", db, {"app": "db"}, node="n2") for i in (0, 1)],
        _pod("debug", None, {"app": "debug"}, node="n3"),
        svc("web", {"app": "web"}), svc("db", {"app": "db"}),
        _o("Ingress", "shop", api="networking.k8s.io/v1", spec={"rules": [
            {"host": "shop.example.com", "http": {"paths": [{"backend": {"service": {"name": "web"}}}]}}]}),
        _o("PodDisruptionBudget", "db", api="policy/v1", spec={"selector": {"matchLabels": {"app": "db"}}},
           status={"disruptionsAllowed": 0, "desiredHealthy": 2, "currentHealthy": 2}),
    ]  # fmt: skip


class Cluster:
    """Answers like KubectlBackend: a list per resource, and kubectl's own words for one it does not serve."""

    name = "fake"

    def __init__(self, objects: list[Obj], refuse: set[str] | None = None) -> None:
        self.objects, self.refuse, self.asked = objects, refuse or set(), []  # type: ignore[var-annotated]

    def get(self, resource: str, name: str | None = None, namespace: str | None = None, **_: Any) -> Obj:
        plural, rdef = resolve_resource(resource)  # the real allowlist: Secrets are refused
        self.asked.append((plural, namespace))
        if plural in self.refuse:
            raise BackendReadError("x", stderr=f'Error from server (Forbidden): {plural} is forbidden: User "u"')
        if plural in {"routes", "httproutes"}:
            kind = f"{plural}.{rdef.group_version.split('/')[0]}"
            raise BackendReadError("x", stderr=f'error: the server doesn\'t have a resource type "{kind}"')
        from kube_noob.debug.cluster import _names_kind

        found = [copy.deepcopy(o) for o in self.objects if _names_kind(o["kind"], plural)]
        found = [o for o in found if namespace is None or o["metadata"].get("namespace") == namespace]
        return {"kind": "List", "items": found}


def _plan(command: str, objects: list[Obj] | None = None, refuse: set[str] | None = None, ns: str = "shop") -> Obj:
    world = Cluster(shop() if objects is None else objects, refuse)
    return impact.plan(command, lambda context: (impact.LiveWorld(world), context or "here", ns))


def _says(rows: list[str], *words: str) -> bool:
    return any(all(w in r for w in words) for r in rows)


# -- scale ---------------------------------------------------------------------------------------------------------


def test_scaling_to_zero_names_the_service_and_the_host_that_go_dark() -> None:
    r = _plan("kubectl scale deploy/web --replicas=0")
    assert r["verdict"] == "deny" and len(r["stops"]) == 3
    assert _says(r["ends"], "Deployment shop/web", "no pod")
    assert _says(r["breaks"], "Service shop/web", "last ready endpoint", "3 now")
    assert _says(r["breaks"], "Ingress shop/shop", "shop.example.com", "web")
    assert not _says(r["breaks"], "db"), "another workload's Service is untouched"


def test_scaling_down_but_not_to_zero_is_a_reduction_and_not_an_outage() -> None:
    r = _plan("kubectl scale deploy/web --replicas=1")
    assert r["verdict"] == "allow", r
    assert _says(r["reduces"], "Service shop/web", "from 3 to 1") and r["breaks"] == []


def test_a_scale_down_removes_the_pods_that_are_not_ready_first() -> None:
    objects = shop()
    for o in objects:
        if o["metadata"]["name"] in {"web-1-b", "web-1-c"}:
            o["status"]["conditions"][0]["status"] = "False"
    assert _plan("kubectl scale deploy/web --replicas=1", objects)["verdict"] == "allow"


def test_a_pod_that_was_just_created_is_not_ready_and_one_with_no_status_is_not_known() -> None:
    """Seen on a real cluster: the second pod of a StatefulSet, Pending and with no conditions yet."""
    objects = [o for o in shop() if o["kind"] != "PodDisruptionBudget"]
    second = next(o for o in objects if o["metadata"]["name"] == "db-1" and o["kind"] == "Pod")
    second["status"] = {"phase": "Pending"}
    r = _plan("kubectl scale sts db --replicas=1", objects)
    assert r["verdict"] == "allow" and r["stops"] == ["shop/db-1"]
    assert _says(_plan("kubectl delete sts db", objects)["breaks"], "Service shop/db", "1 now")
    second["status"] = {}
    assert _plan("kubectl scale sts db --replicas=1", objects)["verdict"] == "not-determined"


def test_a_statefulset_loses_its_highest_ordinals_and_going_under_a_budget_is_said() -> None:
    r = _plan("kubectl scale sts db --replicas=1")
    assert r["stops"] == ["shop/db-1"]
    assert r["verdict"] == "deny" and _says(r["breaks"], "PodDisruptionBudget shop/db", "asks for 2", "1 remain")


def test_a_statefulset_that_deletes_claims_when_scaled_destroys_their_volumes() -> None:
    objects = shop()
    db = next(o for o in objects if o["kind"] == "StatefulSet")
    db["spec"]["persistentVolumeClaimRetentionPolicy"] = {"whenScaled": "Delete"}
    r = _plan("kubectl scale sts db --replicas=0", objects)
    assert _says(r["destroys"], "data-db-0", "10Gi") and _says(r["notes"], "data-db-1", "kept")
    assert _plan("kubectl scale sts db --replicas=0")["destroys"] == [], "the default policy retains them"


def test_scaling_up_or_to_the_same_count_breaks_nothing() -> None:
    for n in (3, 5):
        assert _plan(f"kubectl scale deploy web --replicas={n}")["verdict"] == "allow"


# -- delete --------------------------------------------------------------------------------------------------------


def test_deleting_a_namespace_counts_the_pods_the_endpoints_and_the_volumes() -> None:
    r = _plan("kubectl delete ns shop")
    assert r["verdict"] == "deny" and len(r["stops"]) == 7
    assert _says(r["ends"], "7 running pods", "3 workloads")
    assert _says(r["breaks"], "Service shop/web") and _says(r["breaks"], "Service shop/db")
    assert _says(r["destroys"], "data-db-0") and not _says(r["destroys"], "data-db-1")
    assert _says(r["notDetermined"], "custom resources"), "what a namespace holds and this cannot list is said"


def test_an_empty_namespace_is_still_not_an_allow() -> None:
    r = _plan("kubectl delete ns empty", [*shop(), _o("Namespace", "empty", None)])
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "custom resources")


def test_deleting_a_pod_with_a_controller_interrupts_only_when_it_is_the_last_one() -> None:
    assert _plan("kubectl delete pod web-1-a")["verdict"] == "allow"
    objects = [o for o in shop() if o["metadata"]["name"] not in {"web-1-b", "web-1-c"}]
    r = _plan("kubectl delete pod web-1-a", objects)
    assert r["verdict"] == "deny" and _says(r["interrupts"], "Service shop/web", "until a replacement")
    assert r["breaks"] == [] and r["stops"] == []


def test_deleting_a_pod_nothing_recreates_says_so() -> None:
    r = _plan("kubectl delete pod debug")
    assert r["verdict"] == "deny" and _says(r["ends"], "Pod shop/debug", "nothing recreates it")


def test_deleting_a_workload_without_a_service_still_stops_it() -> None:
    r = _plan("kubectl delete deployment.apps worker")
    assert r["verdict"] == "deny" and r["stops"] == ["shop/worker-1-a"] and r["breaks"] == []


def test_deleting_a_service_or_a_claim() -> None:
    assert _says(_plan("kubectl delete svc web")["breaks"], "Service shop/web is deleted", "3 pods answer")
    r = _plan("kubectl delete pvc data-db-0")
    assert r["verdict"] == "deny" and _says(r["destroys"], "data-db-0", "Delete")
    kept = _plan("kubectl delete pvc data-db-1")
    assert kept["destroys"] == [] and _says(kept["notes"], "kept")


def test_a_deleted_service_with_no_selector_or_an_outside_name_still_breaks_its_callers() -> None:
    by_hand = _o("Service", "legacy", spec={})
    outside = _o("Service", "bank", spec={"type": "ExternalName", "externalName": "bank.example.com"})
    for service, word in ((by_hand, "by hand"), (outside, "outside host")):
        front = _o(
            "Ingress",
            "f",
            api="networking.k8s.io/v1",
            spec={"defaultBackend": {"service": {"name": service["metadata"]["name"]}}},
        )
        r = _plan(f"kubectl delete svc {service['metadata']['name']}", [*shop(), service, front])
        assert r["verdict"] == "deny" and _says(r["breaks"], word) and _says(r["breaks"], "Ingress shop/f")


def test_a_pod_of_an_older_workload_with_the_same_name_is_not_counted() -> None:
    objects = shop()
    for o in objects:
        if o["metadata"]["name"] == "worker-1-a":
            o["metadata"]["ownerReferences"][0]["uid"] = "a-replicaset-that-was-deleted"
    assert _plan("kubectl scale deploy/worker --replicas=0", objects)["stops"] == []


def test_a_pod_already_being_deleted_is_not_an_endpoint_that_is_left() -> None:
    objects = shop()
    for o in objects:
        if o["metadata"]["name"] in {"web-1-b", "web-1-c"}:
            o["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
    r = _plan("kubectl delete pod web-1-a", objects)
    assert r["verdict"] == "deny" and _says(r["interrupts"], "Service shop/web")


def test_a_command_with_no_namespace_is_not_guessed_when_the_current_one_is_unknown() -> None:
    r = impact.plan("kubectl delete pod web-1-a", lambda c: (impact.LiveWorld(Cluster(shop())), None, None))
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "add -n")


def test_a_selector_and_several_names_choose_the_objects() -> None:
    assert len(_plan("kubectl delete pods -l app=web")["replaces"]) == 3
    assert len(_plan("kubectl delete pod/web-1-a pod/web-1-b")["replaces"]) == 2
    assert _plan("kubectl delete pods -l 'app in (web)'")["verdict"] == "not-determined"


# -- restart, drain, helm ------------------------------------------------------------------------------------------


def test_a_rolling_restart_is_allowed_and_a_recreate_one_interrupts() -> None:
    assert _plan("kubectl rollout restart deploy/web")["verdict"] == "allow"
    objects = shop()
    next(o for o in objects if o["metadata"]["name"] == "web")["spec"]["strategy"] = {"type": "Recreate"}
    r = _plan("kubectl rollout restart deploy/web", objects)
    assert r["verdict"] == "deny" and _says(r["interrupts"], "Service shop/web")


@pytest.mark.parametrize(
    ("rolling", "replicas", "down"),
    [
        ({}, 1, 0),
        ({}, 4, 1),
        ({"maxUnavailable": "100%"}, 3, 3),
        ({"maxUnavailable": 0, "maxSurge": 0}, 1, 1),
        ({"maxUnavailable": "50%", "maxSurge": 0}, 3, 1),
        ({"maxUnavailable": "half"}, 3, None),
    ],
)
def test_how_many_pods_a_rolling_update_takes_down(rolling: Obj, replicas: int, down: int | None) -> None:
    assert impact._unavailable(rolling, replicas) == down


def test_a_drain_names_the_budget_that_will_hang_it() -> None:
    r = _plan("kubectl drain n2 --ignore-daemonsets")
    assert r["verdict"] == "deny" and _says(r["blocks"], "PodDisruptionBudget shop/db", "no disruption")


def test_a_drain_refuses_a_pod_without_a_controller_unless_forced() -> None:
    assert _says(_plan("kubectl drain n3")["blocks"], "shop/debug", "--force")
    r = _plan("kubectl drain n3 --force")
    assert r["blocks"] == [] and _says(r["ends"], "nothing recreates")


def test_a_helm_release_is_the_objects_marked_with_it() -> None:
    objects = shop()
    for o in objects:
        if o["metadata"]["name"] == "web":
            o["metadata"]["annotations"] = {
                "meta.helm.sh/release-name": "front",
                "meta.helm.sh/release-namespace": "shop",
            }
    r = _plan("helm uninstall front -n shop", objects)
    assert r["verdict"] == "deny" and len(r["stops"]) == 3 and _says(r["breaks"], "Service shop/web")
    assert _plan("helm uninstall other -n shop", objects)["verdict"] == "not-determined"


# -- what is not known ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "resource"),
    [
        ("kubectl scale deploy/worker --replicas=2 -n shop", "deployments"),
        ("kubectl delete pod web-1-a", "pods"),
        ("kubectl delete pod web-1-a", "services"),
        ("kubectl scale deploy/web --replicas=1", "replicasets"),
        ("kubectl delete pvc data-db-1", "persistentvolumes"),
        ("kubectl drain n1", "poddisruptionbudgets"),
        ("kubectl rollout restart deploy/web", "pods"),
    ],
)
def test_a_read_the_cluster_refused_is_never_an_allow(command: str, resource: str) -> None:
    assert _plan(command, refuse={resource})["verdict"] != "allow"
    r = _plan(command, refuse={resource})
    assert _says(r["notDetermined"], resource) and any(resource in n["what"] for n in r["notRead"])


@pytest.mark.parametrize(
    "command",
    [
        "kubectl delete deploy nope",
        "kubectl delete deploy web --cascade=orphan",
        "kubectl delete configmap x",
        "kubectl delete all --all",
        "kubectl delete deployments.example.com web",
        "kubectl delete pod $POD",
        "kubectl delete pod web-1-a -A",
        "kubectl delete pod web-1-a --as=admin",
        "kubectl delete pod web-1-a --kubeconfig=/tmp/other",
        "KUBECONFIG=/tmp/other kubectl delete pod web-1-a",
        "sudo kubectl delete pod web-1-a",
        "kubectl delete pod web-1-a && kubectl delete ns shop",
        "kubectl delete -f web.yaml",
        "kubectl scale deploy/web --replicas=x",
        "kubectl apply -f web.yaml",
        "kubectl get pods",
        "helm upgrade web ./chart",
        "terraform destroy",
        "echo hi",
    ],
)
def test_a_command_it_does_not_model_is_not_determined_and_says_why(command: str) -> None:
    r = _plan(command)
    assert r["verdict"] == "not-determined" and r["notDetermined"], r


def test_a_pod_with_no_recorded_readiness_is_not_taken_for_ready() -> None:
    objects = shop()
    for o in objects:
        if o["kind"] == "Pod":
            o.pop("status")
    assert _plan("kubectl delete pod web-1-a", objects)["verdict"] == "not-determined"


def test_the_objects_come_from_the_context_the_command_names() -> None:
    asked: list[str | None] = []

    def open_world(context: str | None) -> tuple[impact.World, str | None, str | None]:
        asked.append(context)
        return impact.LiveWorld(Cluster(shop())), context, "shop"

    for flag in ("--context=prod", "--context prod"):
        impact.plan(f"kubectl {flag} delete pod web-1-a", open_world)
    impact.plan("helm uninstall web --kube-context prod", open_world)
    impact.plan("kubectl delete pod web-1-a", open_world)
    assert asked == ["prod", "prod", "prod", None]


def test_a_credential_on_the_line_is_never_printed() -> None:
    r = _plan("kubectl delete pod web-1-a --token=hunter2hunter2")
    assert "hunter2" not in json.dumps(r) and "hunter2" not in impact.text(r)


def test_secrets_are_never_asked_for() -> None:
    world = Cluster(shop())
    for command in ("kubectl delete ns shop", "helm uninstall web -n shop", "kubectl drain n1"):
        impact.plan(command, lambda context: (impact.LiveWorld(world), None, "shop"))
    assert world.asked and not [r for r, _ in world.asked if "secret" in r]


# -- the command line ----------------------------------------------------------------------------------------------


def _export(tmp_path: Path, objects: list[Obj]) -> str:
    path = tmp_path / "export.yaml"
    path.write_text(yaml.safe_dump({"apiVersion": "v1", "kind": "List", "items": objects}))
    return str(path)


def test_the_command_reads_an_export_and_exits_with_the_verdict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export = _export(tmp_path, shop())
    assert main(["plan", "-f", export, "kubectl delete ns shop"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("kube-noob plan: deny\n") and "data-db-0" in out
    assert "  - Ingress shop/shop (shop.example.com) sends traffic to web" in out.splitlines()
    assert (
        main(["--format", "json", "plan", "-f", export, "--", "kubectl", "-n", "shop", "delete", "pod", "debug"]) == 1
    )
    assert json.loads(capsys.readouterr().out)["namespace"] == "shop"
    assert main(["plan", "-f", export, "kubectl delete pod web-1-a"]) == 5, "no namespace was named"


def test_a_file_that_lacks_a_kind_does_not_say_there_is_none(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    export = _export(tmp_path, [o for o in shop() if o["kind"] != "Service"])
    assert main(["--format", "json", "plan", "-f", export, "kubectl -n shop delete pod web-1-a"]) == 5
    assert _says(json.loads(capsys.readouterr().out)["notDetermined"], "services")


def test_without_a_cluster_or_a_file_it_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["plan", "kubectl delete ns shop"]) == 2
    assert "--cluster-enabled" in capsys.readouterr().err


# -- what an independent review broke (G609) ------------------------------------------------------------------------


def _edit(kind: str, name: str, change: Any, objects: list[Obj] | None = None) -> list[Obj]:
    objects = shop() if objects is None else objects
    change(next(o for o in objects if o["kind"] == kind and o["metadata"]["name"] == name))
    return objects


def _budget(name: str, app: str, **status: Any) -> Obj:
    return _o("PodDisruptionBudget", name, api="policy/v1", spec={"selector": {"matchLabels": {"app": app}}},
              status=status)  # fmt: skip


def _file(objects: list[Obj], command: str, complete: bool = False) -> Obj:
    text = yaml.safe_dump_all(objects)
    return impact.plan(command, lambda context: (impact.FileWorld(text, complete), None, None))


def test_a_budget_that_could_not_be_read_is_not_a_budget_that_holds() -> None:
    objects = [*shop(), _budget("web", "web", desiredHealthy=3, currentHealthy=3, disruptionsAllowed=0)]
    line = "kubectl scale deploy web --replicas=2"
    assert _plan(line, objects)["verdict"] == "deny"
    r = _plan(line, objects, refuse={"poddisruptionbudgets"})
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "poddisruptionbudgets")
    without = [o for o in objects if o["kind"] != "PodDisruptionBudget"]
    assert _file(without, line + " -n shop")["verdict"] == "not-determined"


@pytest.mark.parametrize("line", ["kubectl delete deploy --all -n prod", "kubectl delete pods --all -n prod"])
def test_an_export_of_another_namespace_answers_nothing_about_this_one(line: str) -> None:
    r = _file(shop(), line)
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "in prod")


def test_pods_exported_from_another_namespace_are_not_the_pods_of_this_one() -> None:
    objects = [o for o in shop() if o["kind"] != "Pod"] + [_o("Pod", "x", "elsewhere")]
    for line in ("kubectl scale deploy web --replicas=0 -n shop", "kubectl delete sts db -n shop"):
        assert _file(objects, line)["verdict"] == "not-determined", line


def test_a_drain_is_not_judged_from_files_unless_the_user_says_they_are_complete() -> None:
    # n1 runs only the worker, which no Service selects.
    objects = [o for o in shop() if o["metadata"]["name"] not in {"debug", "web-1-a", "web-1-b", "web-1-c"}]
    r = _file(objects, "kubectl drain n1")
    assert r["verdict"] == "not-determined" and _says(r["notDetermined"], "--complete")
    assert _file(objects, "kubectl drain n1", complete=True)["verdict"] == "allow"
    assert _plan("kubectl drain n1", objects)["verdict"] == "allow"
    assert _file(objects, "kubectl drain n2")["verdict"] == "deny", "what the files do show still counts"


def test_a_complete_export_can_say_none_and_only_for_the_namespaces_it_holds() -> None:
    objects = [o for o in shop() if o["kind"] != "PodDisruptionBudget"]
    line = "kubectl scale deploy web --replicas=2 -n "
    assert _file(objects, line + "shop")["verdict"] == "not-determined"
    r = _file(objects, line + "shop", complete=True)
    assert r["verdict"] == "allow" and "on your word" in r["source"]
    assert _file(objects, "kubectl delete deploy --all -n prod", complete=True)["verdict"] == "not-determined"


def test_complete_is_about_files(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["--cluster-enabled", "plan", "--complete", "kubectl delete ns shop"]) == 2
    assert "--complete" in capsys.readouterr().err
    export = _export(tmp_path, [o for o in shop() if o["kind"] != "PodDisruptionBudget"])
    line = "kubectl -n shop delete pod web-1-a"
    assert main(["plan", "-f", export, "--complete", line]) == 0
    assert main(["plan", "-f", _export(tmp_path, [o for o in shop() if o["kind"] != "Service"]), line]) == 5


def _daemons(rolling: Obj | None, ready: str = "TT") -> list[Obj]:
    ds = _o(
        "DaemonSet", "ing", api="apps/v1", spec={"updateStrategy": {"rollingUpdate": rolling}} if rolling else {"a": 1}
    )
    pods = [_pod(f"ing-{i}", ds, {"app": "ing"}, ready=r == "T", node=f"n{i}") for i, r in enumerate(ready)]
    return [_o("Namespace", "shop", None), ds, *pods, _o("Service", "ing", spec={"selector": {"app": "ing"}})]


@pytest.mark.parametrize(
    ("rolling", "ready", "verdict"),
    [
        ({"maxUnavailable": "100%"}, "TT", "deny"),
        ({"maxUnavailable": 2}, "TT", "deny"),
        ({"maxUnavailable": "51%"}, "TT", "deny"),  # rounds up
        (None, "TT", "allow"),
        (None, "T", "deny"),
        ({"maxUnavailable": 2}, "TTT", "allow"),
        (None, "TF", "allow"),  # the pod that is not ready is the one taken down
        ({"maxUnavailable": 2}, "TFT", "allow"),
        ({"maxUnavailable": 0, "maxSurge": 1}, "T", "allow"),  # the old pod stays until the new one is ready
        ({"maxUnavailable": 0}, "T", "deny"),  # with no surge one pod goes all the same
        ({"maxUnavailable": "some"}, "TT", "not-determined"),
        ({"maxUnavailable": -1}, "TT", "not-determined"),
    ],
)
def test_a_daemonset_restart_is_judged_by_how_many_go_at_once(rolling: Obj | None, ready: str, verdict: str) -> None:
    r = _plan("kubectl rollout restart ds ing", _daemons(rolling, ready))
    assert r["verdict"] == verdict, r


def test_a_service_of_one_statefulset_pod_is_dark_while_that_pod_restarts() -> None:
    objects = _edit("Pod", "db-0", lambda p: p["metadata"]["labels"].update(one="db-0"))
    objects.append(_o("Service", "db-0", spec={"selector": {"one": "db-0"}}))
    r = _plan("kubectl rollout restart sts db", objects)
    assert r["verdict"] == "deny" and _says(r["interrupts"], "Service shop/db-0")
    assert not _says(r["interrupts"], "Service shop/db "), "one of two stays"
    # With partition 1, db-0 is never touched.
    _edit("StatefulSet", "db", lambda s: s["spec"].update(updateStrategy={"rollingUpdate": {"partition": 1}}), objects)
    assert _plan("kubectl rollout restart sts db", objects)["verdict"] == "allow"
    _edit("Pod", "db-1", lambda p: p["metadata"]["labels"].update(one="db-1"), objects)
    objects.append(_o("Service", "db-1", spec={"selector": {"one": "db-1"}}))
    assert _says(_plan("kubectl rollout restart sts db", objects)["interrupts"], "Service shop/db-1")


def test_a_service_loses_no_more_than_its_own_pods_of_the_workload() -> None:
    objects = _daemons({"maxUnavailable": 2}, "TTT")
    for i in (1, 2):
        _edit("Pod", f"ing-{i}", lambda p: p["metadata"].update(labels={"app": "x"}), objects)
    objects.append(_pod("other", None, {"app": "ing"}))
    assert _plan("kubectl rollout restart ds ing", objects)["verdict"] == "allow"


def test_two_workloads_restarted_at_once_may_empty_the_service_they_share() -> None:
    objects = _daemons(None, "T")
    other = _o("DaemonSet", "ing2", api="apps/v1", spec={"a": 1})
    objects += [other, _pod("ing2-0", other, {"app": "ing"}), _pod("ing2-1", other, {"app": "x"})]
    assert _plan("kubectl rollout restart ds ing", objects)["verdict"] == "allow"
    assert _plan("kubectl rollout restart ds ing ing2", objects)["verdict"] == "deny"


def test_deleting_the_route_or_the_schedule_is_an_outage() -> None:
    r = _plan("kubectl delete ingress shop")
    assert r["verdict"] == "deny" and _says(r["breaks"], "shop.example.com")
    job = _o("CronJob", "backup", api="batch/v1", spec={"schedule": "0 1 * * *"})
    r = _plan("kubectl delete cronjob backup", [*shop(), job])
    assert r["verdict"] == "deny" and _says(r["ends"], "CronJob shop/backup", "never runs again")
    job["spec"]["suspend"] = True
    assert _plan("kubectl delete cronjob backup", [*shop(), job])["verdict"] == "allow"


def test_deleting_a_claim_a_running_pod_mounts_is_not_an_allow() -> None:
    volume = {"name": "data", "persistentVolumeClaim": {"claimName": "data-db-1"}}
    objects = _edit("Pod", "db-1", lambda p: p["spec"].update(volumes=[{"name": "t", "emptyDir": {}}, volume]))
    r = _plan("kubectl delete pvc data-db-1", objects)
    assert r["verdict"] == "deny" and _says(r["breaks"], "data-db-1", "shop/db-1")
    assert _plan("kubectl delete pvc data-db-1")["verdict"] == "allow", "unused, and its volume is kept"


def test_a_pod_under_two_budgets_cannot_be_evicted() -> None:
    objects = [o for o in shop() if o["kind"] != "PodDisruptionBudget"]
    objects += [_budget(n, "worker", disruptionsAllowed=1) for n in ("one", "two")]
    r = _plan("kubectl drain n1", objects)
    assert r["verdict"] == "deny" and _says(r["blocks"], "worker-1-a", "2 PodDisruptionBudgets")
    pending = _edit("Pod", "worker-1-a", lambda p: p["status"].update(phase="Pending"), objects)
    assert _plan("kubectl drain n1", pending)["blocks"] == [], "a pod that has not started is evicted unasked"


def _set(path: str, value: Any) -> Any:
    def change(o: Obj) -> None:
        *parents, last = path.split(".")
        for p in parents:
            o = o.setdefault(p, {})
        o[last] = value

    return change


@pytest.mark.parametrize(
    ("kind", "name", "path", "value", "line"),
    [
        ("PodDisruptionBudget", "db", "spec.selector",
         {"matchExpressions": [{"key": "app", "operator": "In", "values": "db"}]}, "kubectl scale sts db --replicas=1"),
        ("PodDisruptionBudget", "db", "spec.selector",
         {"matchExpressions": [{"key": "app", "operator": "In", "values": 5}]}, "kubectl scale sts db --replicas=1"),
        ("Pod", "web-1-a", "status.phase", ["Running"], "kubectl delete pod web-1-b"),
        ("Pod", "web-1-a", "metadata.labels", "app=web", "kubectl delete pod web-1-b"),
        ("Deployment", "web", "spec", None, "kubectl rollout restart deploy web"),
        ("Deployment", "web", "spec.replicas", True, "kubectl rollout restart deploy web"),
        ("Deployment", "web", "spec.strategy", {"type": ["Recreate"]}, "kubectl rollout restart deploy web"),
        ("Service", "web", "spec.selector", ["app"], "kubectl delete pod web-1-b"),
        ("StatefulSet", "db", "spec.updateStrategy", {"rollingUpdate": {"partition": "1"}},
         "kubectl rollout restart sts db"),
    ],
)  # fmt: skip
def test_a_field_of_the_wrong_type_is_not_read_and_never_a_crash(
    kind: str, name: str, path: str, value: Any, line: str
) -> None:
    r = _plan(line, _edit(kind, name, _set(path, value)))
    assert r["verdict"] == "not-determined", r
    assert _says(r["notDetermined"], f"{kind} shop/{name}", "not of its type")


@pytest.mark.parametrize(
    "spec",
    [
        {"rules": 5},
        {"rules": [{"http": {"paths": 7}}]},
        {"rules": ["x"]},
        {"defaultBackend": {"service": {"name": ["web"]}}},
    ],
)
def test_a_malformed_ingress_hides_no_harm_and_does_not_crash(spec: Obj) -> None:
    r = _plan("kubectl scale deploy web --replicas=0", _edit("Ingress", "shop", _set("spec", spec)))
    assert r["verdict"] == "deny" and _says(r["notDetermined"], "Ingress shop/shop")


@pytest.mark.parametrize(
    "words", ["-shttps://admin:hunter2@k8s:6443", "--token=hunter2", "--token=hunter2$X", "-shttps://a:hunter2@$H"]
)
def test_a_credential_in_a_flag_this_does_not_model_is_never_printed(words: str) -> None:
    r = _plan(f"kubectl delete pod web-1-a {words}")
    assert r["verdict"] == "not-determined" and "hunter2" not in json.dumps(r) + impact.text(r)


def test_in_a_pod_with_a_kubeconfig_the_in_cluster_backend_is_not_the_cluster_kubectl_reaches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.debug import cluster

    class InCluster(Cluster):
        name = "in-cluster"

    monkeypatch.setattr(cluster, "get_backend", lambda settings: InCluster(shop()))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("KUBECONFIG", raising=False)
    line = ["--cluster-enabled", "plan", "kubectl delete pod web-1-a -n shop"]
    assert main(line) == 0
    config = tmp_path / ".kube" / "config"
    config.parent.mkdir()
    config.write_text("apiVersion: v1\n")
    assert main(line) == 2
    assert "cluster.backend" in capsys.readouterr().err
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "none"))
    assert main(line) == 0, "KUBECONFIG replaces the default file, and this one does not exist"
    monkeypatch.setenv("KUBECONFIG", f"{tmp_path / 'none'}:{config}")
    assert main(line) == 2
