"""`kube-noob plan` for admission webhooks that are added, changed or deleted (G714).

scripts/webhook_kind_test.py holds the same predictions to real clusters.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact
from tests.test_plan_impact import Cluster

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import webhook_kind_test as kind

Obj = dict[str, Any]
API = "admissionregistration.k8s.io/v1"
DELETE = "kubectl delete validatingwebhookconfiguration guard"


def _o(kind: str, name: str, ns: str = "", api: str = "v1", **rest: Any) -> Obj:
    meta = {"name": name, **({"namespace": ns} if ns else {}), **rest.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def _space(name: str) -> Obj:
    return _o("Namespace", name, meta={"labels": {"kubernetes.io/metadata.name": name}})


def _hook(policy: str = "Fail", name: str = "guard.example.com", service: str = "guard", **more: Any) -> Obj:
    rule = {"apiGroups": ["*"], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE"], "resources": ["*"],
            "scope": "*"}  # fmt: skip
    return {"name": name, "failurePolicy": policy, "rules": [rule], "sideEffects": "None",
            "clientConfig": {"service": {"namespace": "guard", "name": service}, "caBundle": "eA=="},
            **more}  # fmt: skip


def _config(*hooks: Obj, kind: str = "Validating", **meta: Any) -> Obj:
    return _o(f"{kind}WebhookConfiguration", "guard", api=API, webhooks=list(hooks), meta=meta)


#: It is asked about ConfigMaps of one namespace: nothing the cluster needs to recover.
SMALL = {"rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"]}],
         "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}}  # fmt: skip


def _cluster(*more: Obj, ready: int = 2) -> list[Obj]:
    status = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
    pods = [_o("Pod", f"guard-{i}", "guard", meta={"labels": {"app": "guard"}}, spec={"nodeName": f"n{i}"},
               status=status) for i in range(ready)]  # fmt: skip
    front = _o("Service", "guard", "guard", spec={"selector": {"app": "guard"}, "ports": [{"port": 443}]})
    return [*map(_space, ("guard", "kube-system", "shop")), front, *pods, *more]


def _plan(command: str, there: list[Obj], *files: Obj, live: bool = False) -> Obj:
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": list(files)})
    held = json.dumps({"apiVersion": "v1", "kind": "List", "items": there})
    world: impact.World = impact.LiveWorld(Cluster(copy.deepcopy(there))) if live else impact.FileWorld(held, True)
    return impact.plan(command, lambda c: (world, c, None), lambda paths: [text])


def _apply(there: list[Obj], *files: Obj, **how: Any) -> Obj:
    return _plan("kubectl apply -f guard.yaml", there, *files, **how)


@pytest.mark.parametrize("live", [False, True])
def test_a_new_webhook_that_would_keep_itself_down_is_a_deny_while_it_is_up(live: bool) -> None:
    r = _apply(_cluster(), _config(_hook()), live=live)
    assert r["verdict"] == "deny" and r["breaks"] == []
    assert "is answered by 2 ready pods of guard/guard, and while that does not answer" in r["traps"][0]
    for what in ("starting its own pods", "starting pods in kube-system", "node heartbeats"):
        assert what in r["traps"][0]


def test_one_that_nothing_answers_refuses_from_then_on() -> None:
    r = _apply(_cluster(ready=0), _config(_hook(**SMALL)))
    assert r["verdict"] == "deny" and "nothing answers it (no pod is behind its Service)" in r["breaks"][0]
    r = _apply(_cluster(), _config(_hook(service="typo", **SMALL)))
    assert r["verdict"] == "deny" and "its Service does not exist" in r["breaks"][0]


def test_one_that_is_up_and_needs_nothing_vital_is_an_allow() -> None:
    r = _apply(_cluster(), _config(_hook(**SMALL)))
    assert r["verdict"] == "allow" and any("while guard/guard does not answer" in n for n in r["notes"])
    assert _apply(_cluster(ready=0), _config(_hook("Ignore")))["verdict"] == "allow"


def test_from_ignore_to_fail_is_the_change_that_counts() -> None:
    there = _cluster(_config(_hook("Ignore")))
    r = _apply(there, _config(_hook()))
    assert r["verdict"] == "deny" and r["traps"]
    back = _apply(_cluster(_config(_hook())), _config(_hook("Ignore")))
    assert back["verdict"] == "allow" and any("from Fail to Ignore" in n for n in back["notes"])


def test_what_was_so_before_is_not_held_against_a_fix() -> None:
    """Leaving the namespaces out is what `policy outage` tells people to do."""
    there = _cluster(_config(_hook()))
    away = {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn",
                                  "values": ["guard", "kube-system", "kube-node-lease"]}]}  # fmt: skip
    r = _apply(there, _config(_hook(namespaceSelector=away)))
    assert r["verdict"] == "allow" and r["traps"] == []
    assert _apply(there, _config(_hook(), labels={"a": "b"}))["verdict"] == "allow"


@pytest.mark.parametrize("live", [False, True])
def test_a_deleted_webhook_checks_nothing_any_more(live: bool) -> None:
    r = _plan(DELETE, _cluster(_config(_hook())), live=live)
    assert r["verdict"] == "deny" and "what it would refuse is let in, and nothing says so" in r["opens"][0]
    r = _plan(
        "kubectl delete mutatingwebhookconfigurations/guard", _cluster(_config(_hook(), kind="Mutating")), live=live
    )
    assert r["verdict"] == "deny" and "such as a sidecar or a default" in r["opens"][0]


def test_deleting_one_that_locks_the_cluster_is_the_way_out_and_no_deny() -> None:
    r = _plan(DELETE, _cluster(_config(_hook()), ready=0))
    assert r["verdict"] == "allow" and any("takes again what it refuses" in n for n in r["notes"])
    r = _plan(DELETE, _cluster(_config(_hook("Ignore")), ready=0))
    assert r["verdict"] == "allow" and any("checks nothing already" in n for n in r["notes"])


def test_one_of_two_that_is_taken_out() -> None:
    two = _config(_hook(**SMALL), _hook(name="other.example.com", **SMALL))
    r = _apply(_cluster(two), _config(_hook(**SMALL)))
    assert r["verdict"] == "allow", "an apply leaves what it never set"
    patch = json.dumps({"webhooks": [_hook(**SMALL)]})
    r = _plan(f"kubectl patch validatingwebhookconfiguration guard --type merge -p '{patch}'", _cluster(two))
    assert r["verdict"] == "deny" and "no longer has other.example.com" in r["opens"][0]


def test_one_without_a_ca_a_url_and_one_that_comes_with_its_service() -> None:
    bare = _hook(**SMALL)
    del bare["clientConfig"]["caBundle"]
    r = _apply(_cluster(), _config(bare))
    assert r["verdict"] == "not-determined" and "names no CA" in r["notDetermined"][0]
    filled = _config(bare, annotations={"cert-manager.io/inject-ca-from": "guard/guard"})
    assert _apply(_cluster(), filled)["verdict"] == "allow"
    url = _hook(clientConfig={"url": "https://guard.example.com"})
    assert _apply(_cluster(), _config(url))["verdict"] == "not-determined"
    front = _o("Service", "new", "guard", spec={"selector": {"app": "new"}, "ports": [{"port": 443}]})
    r = _apply(_cluster(), front, _config(_hook(service="new", **SMALL)))
    assert r["verdict"] == "not-determined" and any("comes with the same files" in x for x in r["notDetermined"])


def test_a_condition_this_does_not_run_is_not_determined() -> None:
    r = _apply(_cluster(), _config(_hook(matchConditions=[{"name": "x", "expression": "false"}])))
    assert r["verdict"] == "not-determined" and r["traps"] == []


def test_two_that_refuse_each_others_pods() -> None:
    def only(ns: str) -> Obj:
        return {"matchLabels": {"kubernetes.io/metadata.name": ns}}

    other = [_space("b"), _o("Service", "b", "b", spec={"selector": {"app": "b"}, "ports": [{"port": 443}]}),
             _o("Pod", "b-1", "b", meta={"labels": {"app": "b"}}, spec={},
                status={"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]})]  # fmt: skip
    pods = [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}]
    mine = _hook(rules=pods, namespaceSelector=only("b"))
    theirs = _hook(rules=pods, namespaceSelector=only("guard"))
    theirs["clientConfig"] = {"service": {"namespace": "b", "name": "b"}, "caBundle": "eA=="}
    first = {**_config(theirs), "metadata": {"name": "b"}}
    assert _apply(_cluster(*other), _config(mine))["verdict"] == "allow"
    r = _apply(_cluster(*other, first), _config(mine))
    assert r["verdict"] == "deny" and "b/b, guard/guard refuse each other's pods" in r["traps"][0]


@pytest.mark.parametrize("case", kind.EDITS, ids=lambda c: c[0])
def test_the_cases_ci_runs_on_a_cluster(case: Any) -> None:
    """The prediction alone. That the API server does as much is what CI adds."""
    name, was, then, refuses, verdict = case
    fields = {"rules": [kind.rule(["pods"])], **kind.BY_LABEL}
    on = _o("Namespace", kind.ON, meta={"labels": {**kind.LABEL, "kubernetes.io/metadata.name": kind.ON}})
    front = _o("Service", "guard", kind.HOME, spec={"selector": {"app": "guard"}, "ports": [{"port": 443}]})
    there = [on, _space(kind.HOME), _space("kube-system"), front]
    if was is not None:
        there.append(kind.config(name, **fields, failurePolicy=was))
    line = f"kubectl delete validatingwebhookconfiguration outage-{name}" if then is None else "kubectl apply -f x"
    r = _plan(line, there, *([kind.config(name, **fields, failurePolicy=then)] if then else []), live=True)
    assert r["verdict"] == verdict and bool(r["breaks"]) is refuses, r["notDetermined"]
