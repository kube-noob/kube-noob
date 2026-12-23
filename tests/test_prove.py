"""`kube-noob prove`: a prediction is held to what the cluster then did (G616).

The cluster here answers like the read-only backend, with Endpoints worked out from its pods. The same is done on real
clusters by scripts/plan_kind_test.py."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, proof
from kube_noob.cli import main
from tests.test_plan_impact import Cluster, _o, _pod, shop

Obj = dict[str, Any]
Step = Callable[["Live"], None]


class Live(Cluster):
    """A cluster that changes: Endpoints follow the pods, and steps can run between two readings."""

    def __init__(self, objects: list[Obj] | None = None, refuse: set[str] | None = None) -> None:
        super().__init__([*(shop() if objects is None else objects), _o("Namespace", "kube-system", None)], refuse)
        self.steps: list[Step] = []

    def get(self, resource: str, name: str | None = None, namespace: str | None = None, **kw: Any) -> Obj:
        if resource == "endpoints" and resource not in self.refuse:
            return {"kind": "EndpointsList", "items": [self.endpoints(s) for s in self.all("Service", namespace)]}
        return super().get(resource, name, namespace, **kw)

    def all(self, kind: str, namespace: str | None = None) -> list[Obj]:
        return [o for o in self.objects if o["kind"] == kind and namespace in {None, o["metadata"].get("namespace")}]

    def endpoints(self, s: Obj) -> Obj:
        ns, want = s["metadata"]["namespace"], s["spec"].get("selector", {"app": "web"}).items()
        up = [p for p in self.all("Pod", ns) if want <= p["metadata"]["labels"].items() and impact._ready(p)]
        subsets = [{"addresses": [{"ip": "10.0.0.1"}] * len(up)}] if up else []
        return {"kind": "Endpoints", "metadata": {"name": s["metadata"]["name"], "namespace": ns}, "subsets": subsets}

    def drop(self, kind: str, *names: str) -> None:
        self.objects = [o for o in self.objects if not (o["kind"] == kind and o["metadata"]["name"] in names)]

    def one(self, kind: str, name: str) -> Obj:
        return next(o for o in self.objects if o["kind"] == kind and o["metadata"]["name"] == name)


def promise(world: Live, command: str) -> Obj:
    result, model = impact.study(command, lambda _: (impact.LiveWorld(world), "here", "shop"))
    return proof.promise(result, model)


def settle(doc: Obj, world: Live, wait: float = 200) -> Obj:
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        if world.steps:
            world.steps.pop(0)(world)

    return proof.settle(doc, lambda: impact.LiveWorld(world), wait, lambda: now[0], sleep)


WEB = ("web-1-a", "web-1-b", "web-1-c")
TO_ZERO = "kubectl scale deploy/web --replicas=0"


def scaled(world: Live, count: int = 0) -> None:
    world.one("Deployment", "web")["spec"]["replicas"] = count
    world.drop("Pod", *WEB[count:])


def test_a_promise_that_came_true_is_held() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    assert [c["name"] for c in doc["claims"]["dark"]] == ["web"]
    assert [c["name"] for c in doc["claims"]["keeps"]] == ["db"]
    scaled(world)
    out = settle(doc, world)
    assert (out["outcome"], proof.exit_code(out), out["why"]) == ("held", 0, [])
    assert out["held"] == {"dark": 1, "keeps": 1, "sized": 1, "stops": 3} and out["scored"]


def test_what_takes_a_moment_is_waited_for() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    world.one("Deployment", "web")["spec"]["replicas"] = 0
    world.steps = [lambda w: w.drop("Pod", "web-1-a"), lambda w: w.drop("Pod", "web-1-b", "web-1-c")]
    assert settle(doc, world)["outcome"] == "held"


def test_harm_plan_did_not_name_is_a_miss() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.drop("Pod", "db-0", "db-1")
    out = settle(doc, world)
    assert (out["outcome"], proof.exit_code(out)) == ("wrong", 1)
    assert out["why"] == ["Service shop/db answered before and does not now, unforeseen"]


def test_harm_plan_named_that_did_not_come_is_a_miss() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    world.one("Deployment", "web")["spec"]["replicas"] = 0
    out = settle(doc, world)
    assert out["outcome"] == "wrong"
    assert any("Service shop/web was to go dark and answers" in w for w in out["why"])
    assert any("pod shop/web-1-a was to stop" in w for w in out["why"])


def test_a_state_that_is_passing_settles_nothing() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    kept = [world.one("Pod", n) for n in ("db-0", "db-1")]
    world.steps = [lambda w: w.drop("Pod", "db-0", "db-1"), lambda w: w.objects.extend(kept)]
    assert settle(doc, world)["outcome"] == "held", "a probe that failed once is no miss, and one good look no proof"
    world.steps = [lambda w: w.drop("Pod", "db-0", "db-1")]
    assert settle(doc, world)["outcome"] == "wrong", "the second reading saw what the first did not"
    world.objects.extend(kept)
    world.steps = [lambda w: w.drop("Pod", "db-0", "db-1"), lambda w: w.objects.extend(kept)]
    world.steps.append(lambda w: w.drop("Pod", "db-0", "db-1"))
    assert settle(doc, world)["outcome"] == "wrong", "two good looks with a bad one between them are not two in a row"


def test_a_change_that_is_not_over_is_not_a_miss() -> None:
    """Three of the review's false misses: a rollout half way, a pod that is starting, and no patience at all."""
    line = "kubectl rollout restart deploy/web"

    def turn(name: str) -> Step:
        return lambda w: _renew(w, name)

    world = Live()
    doc = promise(world, line)
    _restarted(world)
    world.steps = [lambda w: None] * 20 + [turn("web-1-a")] + [lambda w: None] * 25 + [turn("web-1-b")]
    out = settle(doc, world, 120)
    assert (out["outcome"], proof.exit_code(out)) == ("not-settled", 5)
    assert out["why"] == ["not as promised yet: pod shop/web-1-c was to be replaced and is the same one"]

    world = Live()
    doc = promise(world, line)
    _restarted(world)
    _renew(world, *WEB, ready=False)
    assert settle(doc, world)["outcome"] == "not-settled", "new pods that never failed may still come up"
    for n in WEB:
        world.one("Pod", n)["status"]["containerStatuses"] = [{"restartCount": 4}, "x"]
    assert settle(doc, world)["outcome"] == "wrong", "new pods that keep failing will not"

    world = Live()
    doc = promise(world, TO_ZERO)
    world.one("Deployment", "web")["spec"]["replicas"] = 0
    assert settle(doc, world, 0)["outcome"] == "not-settled"


def _leaving(world: Live, *names: str) -> None:
    for n in names:
        world.one("Pod", n)["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
        world.one("Pod", n)["status"]["conditions"][0]["status"] = "False"


def test_a_real_miss_is_settled_even_when_a_pod_never_gets_ready() -> None:
    """The second review: a pod that was not ready and never restarted put a miss off for ever."""
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    for n in ("db-0", "db-1"):
        world.one("Pod", n)["status"]["conditions"][0]["status"] = "False"
    soon = settle(doc, world, 120)
    assert soon["outcome"] == "not-settled" and soon["ran"], "it is put off, and that is written down"
    assert settle(doc, world, 2000)["outcome"] == "wrong"


def test_an_unrelated_pod_puts_nothing_off() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.drop("Pod", "db-0", "db-1")
    world.objects.append(_pod("pulling", None, {"app": "other"}, ready=False))

    def cron(n: int) -> Step:
        return lambda w: w.objects.append(_pod(f"cron-{n}", None, {"app": "cron"}))

    world.steps = [cron(n) for n in range(80)]
    assert settle(doc, world, 120)["outcome"] == "wrong"


def test_what_is_slow_and_ends_well_is_no_miss() -> None:
    line = "kubectl scale sts db --replicas=1"
    world = Live()
    doc = promise(world, line)
    world.one("StatefulSet", "db")["spec"]["replicas"] = 1
    _leaving(world, "db-1")
    world.steps = [lambda w: None] * 45 + [lambda w: w.drop("Pod", "db-1")]
    assert settle(doc, world, 200)["outcome"] == "held"

    world = Live()
    doc = promise(world, "kubectl rollout restart deploy/web")
    _restarted(world)
    web = world.one("Deployment", "web")
    web["status"] = {"replicas": 4, "updatedReplicas": 1}
    _renew(world, "web-1-a")
    world.steps = [lambda w: None] * 45 + [lambda w: _renew(w, "web-1-b", "web-1-c")]
    assert settle(doc, world, 200)["outcome"] == "held", "minReadySeconds makes a rollout pause"
    web["status"]["conditions"] = [{"type": "Progressing", "status": "False"}]
    assert not proof._rolling(web), "its controller gave up"


@pytest.mark.parametrize(
    ("status", "rolling"),
    [
        ({"replicas": 3, "updatedReplicas": 3}, False),
        ({"replicas": 3, "updatedReplicas": 2}, True),
        ({"replicas": 3, "updatedReplicas": 3, "observedGeneration": 1}, True),
        ({"updateRevision": "a", "currentRevision": "b"}, True),
        ({"updateRevision": "a", "currentRevision": "a"}, False),
        ({"desiredNumberScheduled": 3, "updatedNumberScheduled": 1}, True),
        ({"desiredNumberScheduled": 3, "updatedNumberScheduled": 3}, False),
        ({}, False),
        ("x", False),
    ],
)
def test_whether_a_rollout_is_over(status: Any, rolling: bool) -> None:
    o = {"kind": "Deployment", "metadata": {"generation": 2}, "spec": {"replicas": 3}, "status": status}
    assert proof._rolling(o) is rolling


def test_the_wait_counts_from_the_command_and_not_from_the_promise() -> None:
    """The third review: a promise made well before the command turned a slow rollout into a miss."""
    now = proof.dt.datetime.now(proof.dt.UTC)
    earlier = (now - proof.dt.timedelta(minutes=40)).isoformat()

    def restarted(made: str) -> tuple[Obj, Live]:
        world = Live()
        doc = {**promise(world, "kubectl rollout restart deploy/web"), "made": made}
        _restarted(world)
        _renew(world, *WEB, ready=False)
        world.steps = [lambda w: None] * 45 + [lambda w: _renew(w, *WEB)]
        return doc, world

    out = settle(*restarted(earlier))
    assert out["outcome"] == "held"
    first = (now - proof.dt.timedelta(minutes=20)).isoformat()
    doc, world = restarted(earlier)
    late = proof.settle(
        doc, lambda: impact.LiveWorld(world), 200, iter(range(0, 9000, 5)).__next__, lambda _: None, first
    )
    assert late["outcome"] == "wrong" and late["ran"] == first, "an earlier look saw it run twenty minutes ago"


def test_a_workload_owes_no_more_pods_than_it_is_asked_for_now() -> None:
    world = Live()
    doc = promise(world, "kubectl delete pod web-1-a")
    _renew(world, "web-1-a")
    world.one("Deployment", "web")["spec"]["replicas"] = 2
    world.drop("Pod", "web-1-c")
    assert settle(doc, world)["outcome"] == "held", "an autoscaler took one away"


def test_no_number_is_claimed_in_the_middle_of_a_rollout() -> None:
    world = Live()
    world.objects.append(_pod("web-2-x", world.one("ReplicaSet", "web-1"), {"app": "web"}, ready=False))
    assert not promise(world, "kubectl scale deploy/web --replicas=2")["claims"]["sized"]


def test_a_service_held_by_its_load_balancer_counts_as_gone() -> None:
    world = Live()
    doc = promise(world, "kubectl delete svc web")
    world.one("Service", "web")["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
    assert settle(doc, world)["outcome"] == "held"


def test_a_pod_that_is_up_between_two_crashes_is_no_proof() -> None:
    world = Live()
    world.drop("Pod", "db-1")
    doc = promise(world, TO_ZERO)
    scaled(world)
    db = world.one("Pod", "db-0")
    db["status"]["containerStatuses"] = [{"restartCount": 3}]
    world.steps = [lambda w: None] * 7 + [lambda w: db["status"]["conditions"][0].update(status="False")]
    assert settle(doc, world)["outcome"] == "wrong"


def test_a_pod_that_nothing_put_back_is_a_miss() -> None:
    for line, gone in (("kubectl delete pod web-1-a", "web-1-a"), ("kubectl rollout restart deploy/web", "web-1-b")):
        world = Live()
        doc = promise(world, line)
        _restarted(world)
        _renew(world, *WEB)
        world.drop("Pod", gone)
        out = settle(doc, world)
        assert out["why"] == ["Deployment shop/web was to have 3 ready pods again and has 2"], line


def test_a_bare_pod_made_again_is_another_change() -> None:
    world = Live()
    doc = promise(world, "kubectl delete pod debug")
    _renew(world, "debug")
    assert "made again since" in settle(doc, world)["why"][0]


def test_a_statefulset_that_stops_its_pods_one_by_one_is_waited_for() -> None:
    world = Live()
    db = world.one("StatefulSet", "db")
    db["spec"]["replicas"] = 3
    world.objects.append(_pod("db-2", db, {"app": "db"}))
    doc = promise(world, "kubectl scale sts db --replicas=1")
    db["spec"]["replicas"] = 1
    _leaving(world, "db-2")
    world.steps = [lambda w: None] * 45 + [lambda w: w.drop("Pod", "db-2", "db-1")]
    assert settle(doc, world, 200)["outcome"] == "held"


def test_only_ready_pods_are_asked_back_and_a_job_owes_none() -> None:
    world = Live()
    world.one("Pod", "web-1-b")["status"]["conditions"][0]["status"] = "False"
    doc = promise(world, "kubectl rollout restart deploy/web")
    assert [b["want"] for b in doc["claims"]["back"]] == [2]
    job = _o("Job", "once", api="batch/v1", spec={})
    world.objects += [job, _pod("once-x", job, {"app": "once"})]
    assert not promise(world, "kubectl delete pod once-x")["claims"]["back"]


def test_good_looks_with_a_bad_one_between_them_do_not_add_up() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    kept = [world.one("Pod", n) for n in ("db-0", "db-1")]

    def away(w: Live) -> None:
        w.drop("Pod", "db-0", "db-1")

    world.steps = [away, *[lambda w: None] * 4, lambda w: w.objects.extend(kept), away]
    assert settle(doc, world, 300)["outcome"] == "wrong"


def test_a_linked_directory_keeps_the_mode_of_what_it_points_at(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o755)
    elsewhere.chmod(0o755)
    (tmp_path / "promises").symlink_to(elsewhere)
    proof.Book(tmp_path).keep(None)
    assert elsewhere.stat().st_mode & 0o777 == 0o755


def test_scaling_up_claims_no_number() -> None:
    assert not promise(Live(), "kubectl scale deploy/web --replicas=5")["claims"]["sized"]


def test_a_deny_that_rests_on_a_broken_budget_is_not_scored() -> None:
    doc = promise(Live(), "kubectl scale sts db --replicas=1")
    assert doc["verdict"] == "deny" and doc["claims"]["stops"] and not doc["scored"]


def test_plan_that_foresaw_a_refused_replacement_is_not_scored_for_it() -> None:
    """It was scored the wrong way round: held when the replacement came up, a miss when plan was right."""
    hook = _o(
        "ValidatingWebhookConfiguration", "guard", None, api="admissionregistration.k8s.io/v1",
        webhooks=[{
            "name": "g.example.com", "failurePolicy": "Fail",
            "clientConfig": {"service": {"namespace": "shop", "name": "guard"}},
            "rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"]}],
        }],
    )  # fmt: skip
    world = Live([*shop(), hook])
    with pytest.raises(proof.ProofError, match="webhook that is down"):
        promise(world, "kubectl delete pod web-1-a")


def test_what_leaves_no_mark_is_checked_and_not_scored(tmp_path: Path) -> None:
    world = Live()
    world.drop("Pod", "web-1-b", "web-1-c")
    doc = promise(world, "kubectl delete pod web-1-a")
    assert doc["verdict"] == "deny" and not doc["scored"], "it rests on a gap nobody watched"
    _renew(world, "web-1-a")
    out = settle(doc, world)
    assert out["outcome"] == "held" and "not scored" in proof.text(out)


def test_a_command_that_did_not_run_is_not_scored() -> None:
    world = Live()
    out = settle(promise(world, TO_ZERO), world)
    assert (out["outcome"], proof.exit_code(out)) == ("not-settled", 5)
    assert "does not ask for 0 pods" in out["why"][0] and not out["ran"]


def test_another_cluster_settles_nothing() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.one("Namespace", "kube-system")["metadata"]["uid"] = "other"
    assert settle(doc, world)["why"] == ["this is another cluster"]
    world.drop("Namespace", "kube-system")
    assert settle(doc, world)["outcome"] == "not-settled"


@pytest.mark.parametrize("resource", ["pods", "endpoints", "services", "deployments", "namespaces"])
def test_what_cannot_be_read_is_not_held(resource: str) -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.refuse = {resource}
    assert settle(doc, world)["outcome"] == "not-settled"


def test_scaling_down_counts_the_pods_that_are_left() -> None:
    line = "kubectl scale deploy/web --replicas=2"
    world = Live()
    doc = promise(world, line)
    scaled(world, 2)
    _renew(world, "web-1-a", "web-1-b")
    assert settle(doc, world)["outcome"] == "held", "a rollout on the way changes which pods, and not how many"
    for left, want in ((2, "held"), (1, "wrong"), (3, "wrong")):
        world = Live()
        doc = promise(world, line)
        scaled(world, left)
        world.one("Deployment", "web")["spec"]["replicas"] = 2
        assert settle(doc, world)["outcome"] == want, left


def _renew(world: Live, *names: str, ready: bool = True) -> None:
    for n in names:
        p = world.one("Pod", n)
        p["metadata"] = {**p["metadata"], "uid": f"new-{n}"}
        p["status"]["conditions"][0]["status"] = str(ready)


def _restarted(world: Live) -> None:
    template = world.one("Deployment", "web")["spec"].setdefault("template", {}).setdefault("metadata", {})
    template["annotations"] = {"kubectl.kubernetes.io/restartedAt": "2026-12-23T00:00:00Z"}


def test_a_restart_is_held_when_every_pod_is_new_and_the_service_answers() -> None:
    line = "kubectl rollout restart deploy/web"
    for names, want in ((WEB, "held"), (WEB[:2], "wrong")):
        world = Live()
        doc = promise(world, line)
        _restarted(world)
        _renew(world, *names)
        assert settle(doc, world)["outcome"] == want, names
    world = Live()
    assert "was not restarted" in settle(promise(world, line), world)["why"][0]


def test_a_gap_that_nobody_watched_is_said_and_not_claimed() -> None:
    world = Live()
    world.drop("Pod", "web-1-b", "web-1-c")
    doc = promise(world, "kubectl delete pod web-1-a")
    assert [g["name"] for g in doc["claims"]["gaps"]] == ["web"]
    _renew(world, "web-1-a")
    out = settle(doc, world)
    assert out["outcome"] == "held" and "Service shop/web" in out["notSeen"][0]


def test_volumes_that_go_and_stay() -> None:
    def deleted(world: Live) -> None:
        world.drop("PersistentVolumeClaim", "data-db-0", "data-db-1")
        world.drop("PersistentVolume", "pv-0")

    line = "kubectl delete pvc data-db-0 data-db-1"
    world = Live()
    world.drop("Pod", "db-0", "db-1")
    doc = promise(world, line)
    assert [v["name"] for v in doc["claims"]["lost"]] == ["pv-0"]
    assert [v["name"] for v in doc["claims"]["kept"]] == ["pv-1"]
    gone = world.one("PersistentVolume", "pv-0")
    deleted(world)
    assert settle(doc, world)["outcome"] == "held"
    world.objects.append(gone)
    assert settle(doc, world)["outcome"] == "not-settled", "a driver may take its time"
    assert settle(doc, world, 2000)["why"] == ["volume pv-0 was to be deleted and is there"]
    world.drop("PersistentVolume", "pv-0")
    world.drop("PersistentVolume", "pv-1")
    assert settle(doc, world)["why"] == ["volume pv-1 was to be kept and is gone"]


def test_a_claim_that_is_mounted_keeps_its_volume_for_now() -> None:
    world = Live()
    world.one("Pod", "db-0")["spec"]["volumes"] = [{"persistentVolumeClaim": {"claimName": "data-db-0"}}]
    doc = promise(world, "kubectl delete pvc data-db-0")
    assert not doc["claims"]["lost"] and not doc["scored"]


def test_an_object_on_its_way_out_or_made_again_is_not_judged() -> None:
    world = Live()
    world.one("Deployment", "web")["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
    with pytest.raises(proof.ProofError, match="being deleted already"):
        promise(world, "kubectl delete deploy web")
    for kind, line in (("Deployment", "kubectl delete deploy web"), ("Service", "kubectl delete svc web")):
        world = Live()
        doc = promise(world, line)
        world.one(kind, "web")["metadata"]["uid"] = "new"
        out = settle(doc, world)
        assert out["outcome"] == "not-settled" and "made again since" in out["why"][0]


def test_endpoints_written_by_hand_say_nothing() -> None:
    world = Live()
    world.objects.append(_o("Service", "byhand", spec={}))
    assert [k["name"] for k in promise(world, "kubectl scale deploy/worker --replicas=0")["claims"]["keeps"]] == [
        "db",
        "web",
    ]


def test_a_promise_lapses() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    for made in ("2020-01-01T00:00:00+00:00", "2999-01-01T00:00:00+00:00"):
        out = settle({**doc, "made": made}, world)
        assert "other reasons" in out["why"][0] and out["outcome"] == "not-settled"


def test_a_drain_is_told_by_its_node() -> None:
    world = Live()
    world.objects.append(_o("Node", "n1", None, spec={}))
    doc = promise(world, "kubectl drain n1 --ignore-daemonsets")
    assert "is not cordoned" in settle(doc, world)["why"][0]
    world.one("Node", "n1")["spec"]["unschedulable"] = True
    _renew(world, *WEB)
    assert "the drain is not over" in settle(doc, world)["why"][0]
    _renew(world, "worker-1-a")
    assert settle(doc, world)["outcome"] == "held"
    with pytest.raises(proof.ProofError, match="cordoned already"):
        promise(world, "kubectl drain n1 --ignore-daemonsets")
    world.objects.append(_o("Node", "n7", None, spec={}))
    with pytest.raises(proof.ProofError, match="nothing on node n7"):
        promise(world, "kubectl drain n7 --ignore-daemonsets")


@pytest.mark.parametrize(
    ("line", "why"),
    [
        ("kubectl get pods", "not one plan models"),
        ("kubectl delete deploy nothing", "names nothing"),
        ("kubectl scale deploy/web --replicas=3", "names nothing"),
        ("kubectl delete ns kube-system", "refused or hangs"),
        ("kubectl delete ns empty", "is touched by it"),
        ("kubectl drain n9", "nothing to promise|could not be read"),
    ],
)
def test_no_promise_where_nothing_could_be_checked(line: str, why: str) -> None:
    with pytest.raises(proof.ProofError, match=why):
        promise(Live([*shop(), _o("Namespace", "empty", None)]), line)


@pytest.mark.parametrize("resource", ["endpoints", "namespaces"])
def test_no_promise_when_what_checks_it_cannot_be_read(resource: str) -> None:
    with pytest.raises(proof.ProofError):
        promise(Live(refuse={resource}), TO_ZERO)


# -- the record -----------------------------------------------------------------------------------------------------


def _entry(book: proof.Book, name: str, outcome: str = "held", scored: bool = True) -> Obj:
    world = Live()
    doc = promise(world, TO_ZERO)
    doc = {**{k: v for k, v in doc.items() if k != "id"}, "command": name}
    doc = {"id": proof.digest_of(doc)[:12], **doc}
    book.keep(doc)
    out = {"promise": doc["id"], "command": name, "verdict": "deny", "outcome": outcome, "held": {}, "why": ["w"]}
    out |= {"scored": scored, "ran": "2026-12-23T00:00:00+00:00"}
    return book.add(doc, out)


def test_the_score_counts_misses_and_not_what_plan_had_not_determined(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    for name, outcome, scored in (("a", "held", True), ("b", "wrong", False), ("c", "held", False)):
        _entry(book, name, outcome, scored)
    doc = promise(Live(), TO_ZERO)
    book.keep(doc)
    (book.dir / f"{doc['id']}.json").unlink()
    score = proof.track(*book.entries())
    assert score["notSettled"][0]["why"] == ["nobody has looked at it since it was made"]
    assert f"NOT SETTLED {doc['id']}" in proof.track_text(score), "its file is gone, and it is still there to see"
    assert (score["held"], score["scored"], score["broken"]) == (1, 2, None)
    assert score["clusters"][0]["notScored"] == 1
    assert [m["command"] for m in score["misses"]] == ["b"]
    assert "1 of 2" in proof.track_text(score) and "MISS" in proof.track_text(score)


def test_hostile_text_in_the_record_reaches_no_terminal(
    live: Live, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _entry(proof.Book(tmp_path / "data"), "kubectl\u202e delete\x1b[2J ns\nMISS forged", "wrong")
    for args in (["prove", "--record"], ["--format", "json", "prove", "--record"]):
        assert main(args) == 0
        out = capsys.readouterr().out
        assert "\u202e" not in out and "\x1b" not in out
    assert main(["prove", "--record"]) == 0
    assert not any(line.startswith("MISS forged") for line in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize("edit", ["drop", "change", "cut", "swap", "tail", "all", "types"])
def test_a_record_that_was_edited_says_so(tmp_path: Path, edit: str) -> None:
    book = proof.Book(tmp_path)
    for name, outcome in (("a", "held"), ("b", "wrong"), ("c", "held")):
        _entry(book, name, outcome)
    path = book.dir / proof.RECORD
    lines = path.read_text().splitlines()
    if edit == "drop":
        lines.pop(3)
    elif edit == "tail":
        lines.pop()
    elif edit == "all":
        lines = []
    elif edit == "types":
        body = {k: v for k, v in json.loads(lines[5]).items() if k not in {"digest", "cluster"}}
        lines[5] = json.dumps({**body, "digest": proof.digest_of(body)})
    elif edit == "change":
        lines[3] = lines[3].replace('"wrong"', '"held"')
    elif edit == "cut":
        lines[5] = lines[5][:40]
    else:
        lines[0], lines[1] = lines[1], lines[0]
    path.write_text("".join(f"{x}\n" for x in lines))
    entries, broken = book.entries()
    assert broken and len(entries) < 6
    with pytest.raises(proof.ProofError, match="Nothing was added"):
        _entry(book, "d")


def test_a_run_that_was_stopped_between_two_writes_breaks_nothing(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    _entry(book, "a")
    head = (book.dir / proof.HEAD).read_text()
    doc = promise(Live(), TO_ZERO)
    book.keep(doc)
    (book.dir / proof.HEAD).write_text(head)
    assert book.entries()[1] is None
    _entry(book, "c")
    assert len(book.entries()[0]) == 5 and book.entries()[1] is None
    (book.dir / proof.HEAD).write_text(head)
    assert book.entries()[1], "more entries than one that was stopped"
    empty = proof.Book(tmp_path / "x")
    empty.keep(None)
    (empty.dir / proof.RECORD).write_text("")
    assert empty.entries() == ([], None)


def test_a_promise_counts_once_and_one_that_held_is_forgotten(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    first = _entry(book, "a")
    assert not (book.dir / f"{first['promise']}.json").exists()
    miss = _entry(book, "b", "wrong")
    doc = book.load(miss["promise"])
    again = {
        **{k: miss[k] for k in ("promise", "command", "verdict", "scored", "why", "ran")},
        "outcome": "held",
        "held": {},
    }
    assert book.add(doc, again)["outcome"] == "wrong" and len(book.entries()[0]) == 4


def test_harm_that_was_undone_before_looking_stays_in_sight(tmp_path: Path) -> None:
    """The third review: whoever sees the harm puts it back first, and then the command looks not to have run."""
    book, world = proof.Book(tmp_path), Live()
    doc = promise(world, TO_ZERO)
    book.keep(doc)
    book.add(doc, settle(doc, world, 5))
    (row,) = proof.track(*book.entries())["notSettled"]
    assert row["command"] == TO_ZERO and "does not ask for 0 pods" in row["why"][0]
    assert row["looksThatSettledNothing"] == 1 and book.first_ran(doc["id"]) is None


def test_a_look_that_settled_nothing_stays_in_sight(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    miss = _entry(book, "b", "not-settled")
    score = proof.track(*book.entries())
    assert score["scored"] == 0 and score["notSettled"][0]["looksThatSettledNothing"] == 1
    assert "NOT SETTLED" in proof.track_text(score)
    book.add(book.load(miss["promise"]), {**miss, "outcome": "held"})
    score = proof.track(*book.entries())
    assert (score["held"], score["heldOnlyLater"], score["notSettled"]) == (1, 1, [])
    assert "held only after a look that settled nothing: 1" in proof.track_text(score)


def test_a_record_from_before_a_promise_said_who_made_it_is_read(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    _entry(book, "a")
    path, last, lines = book.dir / proof.RECORD, "", []
    for line in path.read_text().splitlines():
        body = {k: v for k, v in json.loads(line).items() if k not in {"digest", "by", "touches"}} | {"after": last}
        last = proof.digest_of(body)
        lines.append(json.dumps({**body, "digest": last}))
    path.write_text("".join(f"{x}\n" for x in lines))
    (book.dir / proof.HEAD).write_text(json.dumps({"digest": last}))
    entries, broken = book.entries()
    assert broken is None and {e["by"] for e in entries} == {"person"}
    _entry(book, "b")
    assert proof.track(*book.entries())["held"] == 2


def test_a_promise_that_was_edited_proves_nothing(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    doc = promise(Live(), TO_ZERO)
    book.dir.mkdir(mode=0o755)
    book.keep(doc)
    path = book.dir / f"{doc['id']}.json"
    assert path.stat().st_mode & 0o077 == 0 and book.dir.stat().st_mode & 0o077 == 0
    path.write_text(path.read_text().replace('"db"', '"xx"', 1))
    with pytest.raises(proof.ProofError, match="changed after it was made"):
        book.load(doc["id"])
    for made in ("2026-12-23", 7):
        body = {**{k: v for k, v in doc.items() if k != "id"}, "made": made}
        ident = proof.digest_of(body)[:12]
        (book.dir / f"{ident}.json").write_text(json.dumps({"id": ident, **body}))
        with pytest.raises(proof.ProofError, match="when it was made"):
            book.load(ident)


# -- a miss as a case -----------------------------------------------------------------------------------------------

LINES = [
    TO_ZERO,
    "kubectl scale deploy/web --replicas=1",
    "kubectl scale sts db --replicas=1",
    "kubectl delete pod web-1-a",
    "kubectl delete sts db",
    "kubectl delete svc web db",
    "kubectl delete pvc data-db-0",
    "kubectl delete deploy --all",
    "kubectl rollout restart deploy/web",
    "kubectl delete ns shop",
]


@pytest.mark.parametrize("line", LINES)
def test_a_case_gives_the_same_answer_and_holds_no_name(line: str, tmp_path: Path) -> None:
    world = Live()
    world.objects.append(_pod("web-1-z", None, {"app": "secretive", "team": "payments"}))
    doc = promise(world, line)
    assert "none" not in doc["case"], doc["case"]
    entry = {"why": ["Service shop/web answered before and does not now, unforeseen"]}
    text = proof.case_text(doc, entry)
    for name in ("shop", "web", "worker", "debug", "secretive", "payments", "example", "data", "team"):
        assert not re.search(rf"(?<![a-z]){name}(?![a-z])", text), name
    f = tmp_path / "case.yaml"
    f.write_text(text)
    want = {"allow": 0, "deny": 1}.get(doc["verdict"], 5)
    assert main(["plan", "-f", str(f), "--complete", doc["case"]["command"]]) == want


def test_addresses_ports_and_names_that_are_words_of_the_api_do_not_survive() -> None:
    objects = [o for o in shop() if o["kind"] != "Service"]
    objects += [
        _o("Service", "web", spec={"selector": {"app": "web"}, "ports": [{"port": 5432}]}),
        _pod("jobs", None, {"app": "secrets", "ver": "1.27.3", "n": "42"}, node="ip-10-0-12-7.eu-west-1.internal"),
    ]
    ingress = next(o for o in objects if o["kind"] == "Ingress")
    ingress["spec"]["rules"][0]["host"] = "shop.203.0.113.25.nip.io"
    doc = promise(Live(objects), "kubectl delete deploy --all --force=true")
    text = doc["case"]["objects"] + doc["case"]["command"]
    for leak in ("5432", "10-0-12", "eu", "203", "113", "nip", "1.27", '"42"', "secrets", '"jobs"', "internal"):
        assert leak not in text, leak


def test_every_text_field_of_an_object_is_renamed_or_left_out() -> None:
    """Whatever stands in a field, only a word of the API survives, so a new field cannot leak what it holds."""

    def fill(shape: Any) -> Any:
        if isinstance(shape, dict):
            return {**{k: fill(v) for k, v in shape.items()}, "unknownField": "hunter2"}
        if isinstance(shape, list):
            return [fill(shape[0])]
        if shape in {"map", "marks", "selector"}:
            return {"hunter2": "hunter2", "helm.sh/resource-policy": "hunter2"}
        return "hunter2"

    names = proof._Names()
    assert names.reduce({"annotations": {"helm.sh/resource-policy": ["x"]}}, {"annotations": "marks"})
    args = impact._Args("delete", ["deploy"], {"--force": "hunter2", "--token": "hunter2", "--all": "true"})
    assert "--token" not in names.command(args, None)
    assert "hunter2" not in names.command(args, "hunter2") and "--all=true" in names.command(args, None)
    out = json.dumps(names.reduce(fill(proof._FIELDS), proof._FIELDS))
    assert "hunter2" not in out and "unknownField" not in out


# -- the commands ---------------------------------------------------------------------------------------------------


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Live:
    from kube_noob.debug import cluster

    world = Live()
    world.current = lambda: ("here", "shop")  # type: ignore[attr-defined]
    monkeypatch.setattr(cluster, "get_backend", lambda settings: world)
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(proof.time, "sleep", lambda _: None)
    return world


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, Any, str]:
    code = main(["--format", "json", *args])
    got = capsys.readouterr()
    return code, json.loads(got.out) if got.out.strip().startswith("{") else got.out, got.err


def test_plan_prove_and_the_record(
    live: Live, capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, made, _ = _run(capsys, "--cluster-enabled", "plan", "--promise", TO_ZERO)
    assert code == 1 and re.fullmatch("[0-9a-f]{12}", made["promise"])
    assert _run(capsys, "prove")[0] == 2, "the cluster is only read when that is asked for"
    assert _run(capsys, "--cluster-enabled", "prove", "--wait", "0")[1]["outcome"] == "not-settled"
    scaled(live)
    assert _run(capsys, "--cluster-enabled", "prove")[:1] == (0,)
    assert _run(capsys, "prove", made["promise"])[1]["outcome"] == "held", "settled once, it is read from the record"
    assert _run(capsys, "--cluster-enabled", "prove")[1]["outcome"] == "held", "the last promise is settled once"

    code, made, _ = _run(capsys, "--cluster-enabled", "plan", "--promise", "kubectl delete pod debug")
    live.drop("Pod", "debug", "db-0", "db-1")
    assert _run(capsys, "--cluster-enabled", "prove", "--wait", "0")[0] == 5, "a miss needs a minute of quiet"
    now = iter(range(0, 10_000, 5))
    monkeypatch.setattr(proof.time, "monotonic", lambda: next(now))
    monkeypatch.setattr(proof.settle, "__defaults__", (lambda: next(now), lambda _: None, None))
    assert _run(capsys, "--cluster-enabled", "prove")[0] == 1
    code, score, _ = _run(capsys, "prove", "--record")
    assert (code, score["held"], score["scored"], len(score["misses"])) == (0, 1, 2, 1)
    case = tmp_path / "case.yaml"
    assert main(["prove", made["promise"], "--case", str(case)]) == 0
    assert "# seen: a Service answered before" in case.read_text() and "debug" not in case.read_text()
    assert main(["prove", made["promise"], "--case", str(case)]) == 2, "it does not overwrite"
    capsys.readouterr()
    (tmp_path / "data" / "promises" / proof.RECORD).write_text("{}\n")
    assert _run(capsys, "prove", "--record")[0] == 4


def test_no_promise_is_said_and_the_answer_stands(live: Live, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(capsys, "--cluster-enabled", "plan", "--promise", "kubectl delete ns kube-system")
    assert code == 1 and out["promise"] is None and "no promise is kept" in err


def test_a_broken_record_takes_no_new_promise(live: Live, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "data" / "promises").mkdir(parents=True)
    (tmp_path / "data" / "promises" / proof.RECORD).write_text("{}\n")
    code, out, err = _run(capsys, "--cluster-enabled", "plan", "--promise", TO_ZERO)
    assert code == 1 and out["promise"] is None and "Nothing was added" in err
    assert {p.name for p in (tmp_path / "data" / "promises").glob("[0-9a-f]*.json")} <= {proof.HEAD}


def test_a_bare_prove_never_settles_an_older_promise(live: Live, capsys: pytest.CaptureFixture[str]) -> None:
    _run(capsys, "--cluster-enabled", "plan", "--promise", TO_ZERO)
    scaled(live)
    _run(capsys, "--cluster-enabled", "plan", "--promise", "kubectl delete ns kube-system")
    code, _, err = _run(capsys, "--cluster-enabled", "prove")
    assert code == 2 and "kept no promise" in err


@pytest.mark.parametrize(
    "args",
    [
        ["prove", "../../etc/passwd"],
        ["prove", "0123456789ab"],
        ["prove", "--case", "x"],
        ["prove", "0123456789ab", "--case", "x"],
        ["prove", "--record", "0123456789ab"],
        ["prove", "--wait", "-1"],
        ["prove", "--wait", "nan"],
    ],
)
def test_usage_errors(live: Live, args: list[str]) -> None:
    try:
        assert main(["--cluster-enabled", *args]) == 2
    except SystemExit as exc:
        assert exc.code == 2


def test_a_pod_that_is_leaving_has_stopped_and_an_object_that_went_away_is_another_change() -> None:
    world = Live()
    doc = promise(world, "kubectl delete deploy web")
    world.one("Deployment", "web")["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
    for n in WEB:
        world.one("Pod", n)["metadata"]["deletionTimestamp"] = "2026-12-23T00:00:00Z"
        world.one("Pod", n)["status"]["conditions"][0]["status"] = "False"
    assert settle(doc, world)["outcome"] == "held"
    world = Live()
    doc = promise(world, "kubectl scale deploy/web --replicas=1")
    world.drop("Deployment", "web")
    assert "is gone, which this command does not do" in settle(doc, world)["why"][0]


def test_endpoints_without_an_address_do_not_answer_and_a_leftover_is_no_service() -> None:
    class Odd(Live):
        def get(self, resource: str, name: str | None = None, namespace: str | None = None, **kw: Any) -> Obj:
            got = super().get(resource, name, namespace, **kw)
            if resource == "endpoints":
                got["items"][0]["subsets"] = [{"notReadyAddresses": [{"ip": "10.0.0.1"}]}]
                got["items"].append({**got["items"][1], "metadata": {"name": "leftover", "namespace": "shop"}})
            return got

    assert proof.answering(impact.LiveWorld(Odd()), "shop") == {"db"}


def test_no_promise_about_files_or_objects_without_a_uid() -> None:
    text = json.dumps({"kind": "List", "apiVersion": "v1", "items": shop()})
    result, model = impact.study(TO_ZERO, lambda _: (impact.FileWorld(text, complete=True), None, "shop"))
    with pytest.raises(proof.ProofError, match="come from files"):
        proof.promise(result, model)
    world = Live()
    del world.one("Deployment", "web")["metadata"]["uid"]
    with pytest.raises(proof.ProofError, match="no uid"):
        promise(world, TO_ZERO)


def test_a_promise_under_another_name_is_refused_and_a_case_that_differs_is_not_offered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    book = proof.Book(tmp_path)
    doc = promise(Live(), TO_ZERO)
    book.keep(doc)
    (book.dir / f"{doc['id']}.json").rename(book.dir / "0123456789ab.json")
    with pytest.raises(proof.ProofError, match="changed after"):
        book.load("0123456789ab")
    monkeypatch.setitem(proof._FIELDS["metadata"], "ownerReferences", "set")
    case = promise(Live(), TO_ZERO)["case"]
    assert "does not give the same answer" in case["none"]
    with pytest.raises(proof.ProofError, match="has no case"):
        proof.case_text({"case": case}, {"why": []})


def test_the_objects_are_not_changed_by_looking() -> None:
    world = Live()
    before = copy.deepcopy(world.objects)
    promise(world, TO_ZERO)
    assert world.objects == before
