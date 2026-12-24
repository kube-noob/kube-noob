"""`kube-noob plan`: pods that Pod Security does not let in (G631)."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, podsecurity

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
    world = impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}), complete=True)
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
    file["spec"]["template"]["spec"] = _spec("web:2", **STRICT)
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
    r = _plan("kubectl apply -f x", fixed, file)
    assert r["verdict"] == "not-determined" and "on their way in" in str(r["notDetermined"])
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
    assert _plan(pinned + "v1.34", here)["verdict"] == "deny"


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
