"""`agent-box`: a box for one agent, and whether the box holds (G769, G770)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import agentbox, vap
from kube_noob.cli import main
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
DIGEST = "registry.example.com/agents/watcher@sha256:" + "a" * 64
FIXER: Obj = {"name": "fixer", "namespace": "agent-fixer", "images": ["registry.example.com/shop/"],
              "may": [{"in": "shop", "read": ["pods", "pods/log", "deployments.apps"]},
                      {"in": "shop", "change": ["deployments.apps", "cronjobs.batch"],
                       "create": ["jobs.batch"]}]}  # fmt: skip
WATCHER: Obj = {"name": "watcher", "namespace": "agent-watcher", "runs": "inside", "image": DIGEST,
                "may": [{"in": "shop", "read": ["pods"]}],
                "reaches": [{"cidr": "10.96.0.1/32", "port": 443}, {"namespace": "shop", "pods": {"app": "web"},
                                                                     "port": 8080}]}  # fmt: skip


def web(**pod: Any) -> Obj:
    container = {"name": "web", "image": "registry.example.com/shop/web:1", "args": ["serve"],
                 "env": [{"name": "MODE", "value": "a"}],
                 "readinessProbe": {"httpGet": {"path": "/ready", "port": 8080}}}  # fmt: skip
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "shop"},
            "spec": {"replicas": 2, "template": {"metadata": {"labels": {"app": "web"}},
                                                "spec": {"serviceAccountName": "web", "containers": [container],
                                                         **pod}}}}  # fmt: skip


def ask(new: Obj, old: Obj | None = None, *, who: str = "system:serviceaccount:agent-fixer:fixer",
        box: Obj = FIXER) -> list[str]:  # fmt: skip
    """What the API server answers this account, by kube-noob's own evaluator: the refusals."""
    policy, binding = agentbox.guard(agentbox.read(box))
    told = vap.decide_all([policy], [binding], vap.Request(new, old, "UPDATE" if old else "CREATE",
                                                          user={"username": who, "groups": []}), [])  # fmt: skip
    assert not told.unknown, told.unknown
    assert not any(v.error for v in told.violations), told.violations
    return [v.message for v in told.violations]


def changed(edit: Any, old: Obj | None = None) -> tuple[Obj, Obj]:
    old = old or web()
    new = copy.deepcopy(old)
    edit(new)
    return new, old


def container(o: Obj) -> Obj:
    return o["spec"]["template"]["spec"]["containers"][0]  # type: ignore[no-any-return]


@pytest.mark.parametrize(
    "edit",
    [
        lambda o: container(o).update(image="registry.example.com/shop/web:2"),
        lambda o: o["spec"].update(replicas=5),
        lambda o: container(o).update(resources={"limits": {"memory": "1Gi"}}),
        lambda o: container(o)["readinessProbe"]["httpGet"].update(path="/healthz"),
        lambda o: o["metadata"].update(annotations={"why": "INC-7"}),
    ],
    ids=["image", "replicas", "resources", "probe", "annotation"],
)
def test_an_agent_mends_a_workload(edit: Any) -> None:
    assert ask(*changed(edit)) == []


@pytest.mark.parametrize(
    "edit",
    [
        lambda o: container(o).update(image="evil.example.com/web:2"),
        lambda o: container(o).update(image="registry.example.com/shop-evil/web:2"),
        lambda o: o["spec"]["template"]["spec"].update(serviceAccountName="admin"),
        lambda o: o["spec"]["template"]["spec"].pop("serviceAccountName"),
        lambda o: o["spec"]["template"]["spec"].update(automountServiceAccountToken=True),
        lambda o: o["spec"]["template"]["spec"].update(hostPID=True),
        lambda o: o["spec"]["template"]["spec"].update(volumes=[{"name": "h", "hostPath": {"path": "/"}}]),
        lambda o: o["spec"]["template"]["spec"].update(volumes=[{"name": "s", "secret": {"secretName": "db"}}]),
        lambda o: o["spec"]["template"]["spec"].update(nodeName="control-plane"),
        lambda o: o["spec"]["template"]["spec"].update(hostAliases=[{"ip": "6.6.6.6", "hostnames": ["db"]}]),
        lambda o: o["spec"]["template"]["metadata"]["labels"].update(app="db"),
        lambda o: o["spec"]["template"]["metadata"].pop("labels"),
        lambda o: container(o).update(command=["sh", "-c", "id"]),
        lambda o: container(o).pop("args"),
        lambda o: container(o)["env"].append({"name": "LD_PRELOAD", "value": "/tmp/x.so"}),
        lambda o: container(o).update(envFrom=[{"secretRef": {"name": "db"}}]),
        lambda o: container(o).update(lifecycle={"postStart": {"exec": {"command": ["id"]}}}),
        lambda o: container(o).update(readinessProbe={"exec": {"command": ["id"]}}),
        lambda o: container(o).update(livenessProbe={"httpGet": {"host": "169.254.169.254", "port": 80}}),
        lambda o: container(o).update(securityContext={"privileged": True}),
        lambda o: container(o).update(ports=[{"containerPort": 80, "hostPort": 80}]),
        lambda o: o["spec"]["template"]["spec"]["containers"].append(
            {"name": "side", "image": "registry.example.com/shop/x:1"}),
        lambda o: o["spec"]["template"]["spec"].update(
            initContainers=[{"name": "i", "image": "registry.example.com/shop/x:1"}]),
    ],
)  # fmt: skip
def test_an_agent_cannot_take_more_through_a_workload(edit: Any) -> None:
    assert ask(*changed(edit))


def test_a_workload_with_a_hold_on_its_node_is_not_for_an_agent_but_can_be_scaled() -> None:
    strong = web(hostNetwork=True)
    assert ask(*changed(lambda o: container(o).update(image="registry.example.com/shop/web:2"), strong))
    assert ask(*changed(lambda o: o["spec"].update(replicas=3), strong)) == []


def test_the_pod_of_a_cronjob_is_judged_like_any_other() -> None:
    made = web()["spec"]["template"]
    old = {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "n", "namespace": "shop"},
           "spec": {"schedule": "1 * * * *", "jobTemplate": {"spec": {"template": made}}}}  # fmt: skip
    at = ("spec", "jobTemplate", "spec", "template", "spec")

    def spec(o: Obj) -> Obj:
        for k in at:
            o = o[k]
        return o

    assert ask(*changed(lambda o: o["spec"].update(schedule="2 * * * *"), old)) == []
    assert ask(*changed(lambda o: spec(o).update(serviceAccountName="admin"), old))


def test_what_an_agent_makes_has_no_token_and_no_secret() -> None:
    def job(**pod: Any) -> Obj:
        return {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "j", "namespace": "shop"},
                "spec": {"template": {"spec": {"automountServiceAccountToken": False, "containers": [
                    {"name": "j", "image": "registry.example.com/shop/job:1", "command": ["run"]}],
                    **pod}}}}  # fmt: skip

    assert ask(job()) == []
    assert ask(job(serviceAccountName="admin"))
    assert ask(job(automountServiceAccountToken=True))
    bare = job()
    del bare["spec"]["template"]["spec"]["automountServiceAccountToken"]
    assert ask(bare)
    assert ask(job(volumes=[{"name": "s", "secret": {"secretName": "db"}}]))
    assert ask(job(volumes=[{"name": "s", "projected": {"sources": [{"serviceAccountToken": {"path": "t"}}]}}]))
    assert ask(job(hostNetwork=True))


def test_the_guard_is_for_this_agent_alone() -> None:
    new, old = changed(lambda o: container(o).update(image="other.example.com/web:2"))
    assert ask(new, old, who="system:serviceaccount:shop:deployer") == []
    assert ask(new, old, who="kim") == []


@pytest.mark.parametrize(
    ("row", "says"),
    [
        ({"read": ["secrets"]}, "logins"),
        ({"create": ["pods/exec"]}, "account of that pod"),
        ({"create": ["serviceaccounts/token"]}, "token"),
        ({"change": ["rolebindings.rbac.authorization.k8s.io"]}, "rights"),
        ({"change": ["validatingadmissionpolicies.admissionregistration.k8s.io"]}, "guards"),
        ({"change": ["networkpolicies.networking.k8s.io"]}, "part of the box"),
        ({"read": ["*"]}, "no '*'"),
        ({"change": ["deployments"]}, "deployments.apps"),
        ({"read": ["nodes/proxy"]}, "kubelet"),
        ({"raed": ["pods"]}, "one or more of"),
    ],
)
def test_no_box_gives_a_right_that_leads_to_more(row: Obj, says: str) -> None:
    with pytest.raises(ConfigError, match=says.replace("*", r"\*")):
        agentbox.read({**FIXER, "may": [{"in": "shop", **row}]})


@pytest.mark.parametrize(
    "over",
    [
        {"images": []},
        {"images": ["nginx"]},
        {"images": ["registry.example.com/shop/web:1"]},
        {"namespace": "kube-system"},
        {"name": "Fixer"},
        {"name": "fixer\n"},
        {"hours": 48},
        {"hours": True},
        {"reaches": []},
        {"surprise": 1},
        {"may": []},
        {"may": [{"in": "agent-fixer", "change": ["configmaps"]}]},
    ],
)
def test_a_file_that_makes_no_box_is_refused(over: Obj) -> None:
    with pytest.raises(ConfigError):
        agentbox.read({**FIXER, **over})


@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "::/0", "169.254.169.254/32", "169.0.0.0/8", "10.0.0.5/8", "x"])
def test_the_network_of_a_box_is_not_everywhere(cidr: str) -> None:
    with pytest.raises(ConfigError):
        agentbox.read({**WATCHER, "reaches": [{"cidr": cidr, "port": 443}]})


def test_the_pod_of_a_box_passes_the_audit_and_is_contained_where_files_can_say_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "w.yaml").write_text(yaml.safe_dump(WATCHER))
    assert main(["agent-box", str(tmp_path / "w.yaml"), "-o", str(tmp_path / "box.yaml")]) == 0
    assert "kubectl apply --dry-run=server" in capsys.readouterr().out
    main(["audit", "-f", str(tmp_path / "box.yaml"), "--format", "json"])
    found = json.loads(capsys.readouterr().out)["findings"]
    assert [f["ruleId"] for f in found if f["severity"] in ("critical", "high", "medium") and "Deployment" in str(f)
            and f["ruleId"].startswith("KN-S")] == []  # fmt: skip


def made(box: Obj) -> list[Obj]:
    return copy.deepcopy(agentbox.documents(agentbox.read(box)))


#: What every cluster has, and each account by its groups
USUAL: list[Obj] = [
    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "system:discovery"},
     "rules": [{"nonResourceURLs": ["/api", "/api/*", "/version"], "verbs": ["get"]}]},
    {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": "system:basic-user"},
     "rules": [{"apiGroups": ["authorization.k8s.io"], "verbs": ["create"],
                "resources": ["selfsubjectaccessreviews", "selfsubjectrulesreviews"]}]},
    *({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": n},
       "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": n},
       "subjects": [{"kind": "Group", "name": "system:authenticated", "apiGroup": "rbac.authorization.k8s.io"}]}
      for n in ("system:discovery", "system:basic-user")),
]  # fmt: skip


def held(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], box: Obj, objects: list[Obj], *more: str
) -> tuple[int, Obj]:
    (tmp_path / "a.yaml").write_text(yaml.safe_dump(box))
    (tmp_path / "x.yaml").write_text(yaml.safe_dump_all(objects))
    code = main(["agent-box", str(tmp_path / "a.yaml"), "--check", "-f", str(tmp_path / "x.yaml"), "--format", "json",
                 *more])  # fmt: skip
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("box", [FIXER, WATCHER], ids=["outside", "inside"])
def test_a_box_that_is_there_holds(box: Obj, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, r = held(tmp_path, capsys, box, [*made(box), *USUAL, web()])
    assert (code, r["verdict"], r["findings"]) == (0, "holds", []), r


def test_defaults_that_the_api_server_adds_are_no_difference(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    objects = made(WATCHER)
    for o in objects:
        o["metadata"].update(uid="u", resourceVersion="1")
        if o["kind"] == "Deployment":
            o["spec"]["strategy"] = {"type": "RollingUpdate"}
            o["spec"]["template"]["spec"]["dnsPolicy"] = "ClusterFirst"
            o["status"] = {"replicas": 1}
        if o["kind"] == "NetworkPolicy":
            del o["spec"]["ingress"]
    assert held(tmp_path, capsys, WATCHER, [*objects, *USUAL])[0] == 0


def _grant(name: str, role: Obj, subjects: list[Obj]) -> list[Obj]:
    rbac = "rbac.authorization.k8s.io"
    return [{"apiVersion": f"{rbac}/v1", "kind": "ClusterRole", "metadata": {"name": name}, **role},
            {"apiVersion": f"{rbac}/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name},
             "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": name}, "subjects": subjects}]  # fmt: skip


SECRETS: Obj = {"rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]}


@pytest.mark.parametrize(
    ("more", "key"),
    [
        (_grant("x", SECRETS, [{"kind": "ServiceAccount", "name": "watcher", "namespace": "agent-watcher"}]),
         "more-rights"),
        (_grant("x", SECRETS, [{"kind": "Group", "name": "system:serviceaccounts:agent-watcher"}]), "more-rights"),
        ([{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
           "metadata": {"name": "open", "namespace": "agent-watcher"}, "spec": {"podSelector": {}, "egress": [{}]}}],
         "opened=open"),
        ([{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p", "namespace": "agent-watcher"},
           "spec": {"serviceAccountName": "watcher", "containers": []}}], "shared=Pod/p"),
        ([{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token", "metadata": {
            "name": "t", "namespace": "agent-watcher",
            "annotations": {"kubernetes.io/service-account.name": "watcher"}}}], "old-token=t"),
    ],
    ids=["binding", "group", "policy", "shared", "old-token"],
)  # fmt: skip
def test_what_leads_around_the_box_is_found(
    more: list[Obj], key: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, r = held(tmp_path, capsys, WATCHER, [*made(WATCHER), *USUAL, *more])
    assert code == 1 and key in [f["key"] for f in r["findings"]], r
    code, r = held(tmp_path, capsys, WATCHER, [*made(WATCHER), *USUAL, *more], "--accept", key)
    assert code == 0, r


def test_a_part_that_was_changed_or_taken_away_is_found(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    objects = made(FIXER)
    for o in objects:
        if o["kind"] == "ValidatingAdmissionPolicyBinding":
            o["spec"]["validationActions"] = ["Audit"]
        if o["kind"] == "Namespace":
            o["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] = "privileged"
    code, r = held(tmp_path, capsys, FIXER, [*objects, *USUAL])
    keys = [f["key"] for f in r["findings"]]
    assert code == 1 and "changed=ValidatingAdmissionPolicyBinding" in keys and "changed=Namespace" in keys
    without = [o for o in made(FIXER) if o["kind"] != "RoleBinding"]
    other = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
             "metadata": {"name": "o", "namespace": "shop"}, "subjects": [],
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "o"}}  # fmt: skip
    r = held(tmp_path, capsys, FIXER, [*without, other, *USUAL])[1]
    assert "gone=RoleBinding" in [f["key"] for f in r["findings"]]


def test_a_kind_that_is_not_in_the_export_is_not_a_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for kind in ("ValidatingAdmissionPolicy", "RoleBinding", "NetworkPolicy"):
        code, r = held(tmp_path, capsys, FIXER, [o for o in [*made(FIXER), *USUAL] if o["kind"] != kind])
        assert code == 5 and r["verdict"] == "not-determined" and kind in str(r["notDetermined"]), (kind, r)


def test_an_agent_that_changes_an_image_acts_as_the_account_of_that_workload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    strong = _grant("web", SECRETS, [{"kind": "ServiceAccount", "name": "web", "namespace": "shop"}])
    code, r = held(tmp_path, capsys, FIXER, [*made(FIXER), *USUAL, web(), *strong])
    assert code == 1 and "through=shop/Deployment/web" in [f["key"] for f in r["findings"]]


def test_the_example_makes_a_box(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["agent-box", "--example"]) == 0
    (tmp_path / "e.yaml").write_text(capsys.readouterr().out)
    assert main(["agent-box", str(tmp_path / "e.yaml")]) == 0
    kinds = [d["kind"] for d in yaml.safe_load_all(capsys.readouterr().out)]
    assert kinds[:2] == ["Namespace", "ServiceAccount"] and "ValidatingAdmissionPolicy" in kinds
    assert main(["agent-box", str(tmp_path / "e.yaml"), "-o", str(tmp_path / "b.yaml")]) == 0
    assert "kubectl create token fixer -n agent-fixer --duration=8h" in capsys.readouterr().out


def test_an_agent_that_may_change_a_deployment_may_scale_it() -> None:
    role = next(o for o in made(FIXER) if o["kind"] == "Role")
    assert any("deployments/scale" in r["resources"] and "patch" in r["verbs"] for r in role["rules"])
