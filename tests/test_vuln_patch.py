"""`kube-noob vuln patch`: what rolling out the image that closes a hole breaks (G715)."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob.cli import main
from tests.applied import as_applied
from tests.test_plan_crowd import _node, _o, _pods, _work
from tests.test_plan_starts import DEFAULT, ROOT, SPACE, SYSTEM

Obj = dict[str, Any]
CVE = "CVE-2026-1234"
OLD, NEW = "r.example.com/web:1.4", "r.example.com/web:1.5"
TO = ["--to", f"{OLD}={NEW}"]
DIGEST = "sha256:" + "a" * 64


def _app(name: str = "web", image: str = OLD, replicas: int = 2, ns: str = "shop", kind: str = "Deployment",
         **spec: Any) -> list[Obj]:  # fmt: skip
    """A workload with its pods and a Service in front."""
    w = _work(name, "1", replicas, ns)
    w["kind"] = kind
    w["spec"]["template"]["spec"]["containers"][0]["image"] = image
    w["spec"] |= spec
    made = _pods(w, *(f"n{i % 3 + 1}" for i in range(replicas)))
    if kind != "Deployment":
        made = made[1:]
        for i, p in enumerate(made):
            p["metadata"] |= {
                "name": f"{name}-{i}",
                "ownerReferences": [{"kind": kind, "name": name, "controller": True}],
            }
    for p in made:
        if p["kind"] == "Pod":
            p["status"]["containerStatuses"] = [{"name": "c", "image": image, "imageID": f"r.example.com/web@{DIGEST}"}]
    return [w, *made, _o("Service", name, ns, spec={"selector": {"app": name}, "ports": [{"port": 80}]})]


def _report(path: Path, name: str, *cves: str, packages: bool = True) -> str:
    holes = [{"VulnerabilityID": c, "PkgName": "ssl", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}
             for c in cves]  # fmt: skip
    held = [{"Name": "ssl", "Version": "1", "Identifier": {"PURL": "pkg:npm/ssl@1"}}] if packages else []
    digest = DIGEST if name == OLD else "sha256:" + "b" * 64
    doc = {"SchemaVersion": 2, "ArtifactName": name, "ArtifactType": "container_image",
           "Metadata": {"RepoTags": [name], "RepoDigests": [f"{name.rpartition(':')[0]}@{digest}"]},
           "Results": [{"Target": "x", "Class": "lang-pkgs", "Type": "node-pkg", "Packages": held,
                        "Vulnerabilities": holes}]}  # fmt: skip
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


@pytest.fixture
def ask(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Any:
    def run(there: list[Obj], *argv: str, complete: bool = True, text: bool = False) -> tuple[int, Any]:
        objects = [*(_node(f"n{i}") for i in (1, 2, 3)), SPACE, *SYSTEM, ROOT, DEFAULT, *there]
        at = tmp_path / "export.json"
        items = as_applied(copy.deepcopy(objects))
        at.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), encoding="utf-8")
        how = ["--format", "text" if text else "json", *(["--complete"] if complete else [])]
        code = main(["vuln", "patch", CVE, *argv, "-f", str(at), *how])
        said = capsys.readouterr().out
        return code, said if text else json.loads(said)

    return run


def test_a_rollout_that_gets_through_and_the_commands_for_it(ask: Any) -> None:
    code, r = ask(_app(), *TO)
    assert (code, r["verdict"]) == (0, "gets-through")
    assert r["workloads"][0]["workload"] == "Deployment shop/web" and r["workloads"][0]["pods"] == 2
    assert r["commands"] == [f"kubectl -n shop set image deployment/web c={NEW}",
                             "kubectl -n shop rollout status deployment/web --timeout=10m"]  # fmt: skip
    assert any("is your word" in n for n in r["notes"]) and "Whether the new image starts" in r["limits"][0]
    _, said = ask(_app(), *TO, text=True)
    assert said.rstrip().endswith("rollout status deployment/web --timeout=10m") and " &&\n" in said


def test_a_quota_a_missing_configmap_and_a_full_cluster_stop_it(ask: Any) -> None:
    quota = _o("ResourceQuota", "q", "shop", spec={"hard": {"pods": "2"}},
               status={"hard": {"pods": "2"}, "used": {"pods": "2"}})  # fmt: skip
    code, r = ask([*_app(), quota], *TO)
    assert code == 1 and "ResourceQuota q" in r["workloads"][0]["breaks"][0] and r["commands"] == []
    web = _app()
    web[0]["spec"]["template"]["spec"]["containers"][0]["envFrom"] = [{"configMapRef": {"name": "gone"}}]
    code, r = ask(web, *TO)
    assert code == 1 and "ConfigMap shop/gone, which is not there" in r["workloads"][0]["breaks"][0]
    _, said = ask([*_app(), quota], *TO, text=True)
    assert "STOP Deployment shop/web" in said and "does not get through: Deployment shop/web" in said


def test_one_replica_that_goes_first_is_a_gap_with_a_command_of_its_own(ask: Any) -> None:
    code, r = ask([*_app(), *_app("db", replicas=1, kind="StatefulSet")], *TO)
    assert code == 1 and [w["workload"] for w in r["workloads"]] == ["Deployment shop/web", "StatefulSet shop/db"]
    assert r["workloads"][1]["gap"] is True and "has no ready endpoint until" in r["workloads"][1]["breaks"][0]
    assert r["commands"][0].endswith(f"deployment/web c={NEW}")
    assert r["commandsWithAGap"][0].endswith(f"statefulset/db c={NEW}")


def test_the_fix_does_not_reach_pods_that_are_not_replaced(ask: Any) -> None:
    for spec, why in (({"updateStrategy": {"type": "OnDelete"}}, "updates OnDelete"),
                      ({"updateStrategy": {"rollingUpdate": {"partition": 1}}}, "partition of 1")):  # fmt: skip
        code, r = ask(_app("db", kind="StatefulSet", **spec), *TO)
        assert code == 1 and why in r["workloads"][0]["breaks"][0] and r["commandsWithAGap"] == r["commands"] == []
    code, r = ask(_app(paused=True), *TO)
    assert code == 1 and "it is paused" in r["workloads"][0]["breaks"][0]


def test_what_the_cluster_needs_goes_last_and_the_smallest_first(ask: Any) -> None:
    hook = _o("ValidatingWebhookConfiguration", "g", api="admissionregistration.k8s.io/v1", webhooks=[
        {"name": "g.example.com", "failurePolicy": "Ignore", "rules": [],
         "clientConfig": {"service": {"namespace": "shop", "name": "guard"}}}])  # fmt: skip
    _, r = ask([*_app("big", replicas=3), *_app("guard", replicas=2), *_app("small", replicas=2), hook], *TO)
    assert [w["name"] for w in r["workloads"]] == ["small", "big", "guard"] and r["workloads"][2]["clusterNeedsIt"]


def test_what_git_holds_is_changed_there(ask: Any) -> None:
    web = _app()
    web[0]["metadata"]["labels"] = {"argocd.argoproj.io/instance": "web"}
    code, r = ask(web, *TO)
    assert code == 0 and r["workloads"][0]["managedBy"] == "Argo CD" and r["commands"] == []
    assert "Argo CD sets it back: change the image in Git" in ask(web, *TO, text=True)[1]


def test_an_image_is_not_said_to_be_unused_when_that_is_not_known(ask: Any) -> None:
    other = _app(image="r.example.com/else:1")
    assert ask(other, *TO)[0] == 0 and ask(other, *TO)[1]["verdict"] == "not-used"
    code, r = ask(other, *TO, complete=False)
    assert code == 5 and "does not mean that the cluster does not run it" in r["notDetermined"][0]
    code, r = ask(_app(image="r.example.com/web:1.3"), *TO)
    assert code == 5 and "another version of the same image" in r["notDetermined"][0]
    blank = _app(image="r.example.com/else:1")
    del blank[0]["spec"]["template"]["spec"]["containers"][0]["image"]
    assert ask(blank, *TO)[0] == 5
    rollout = _o("Rollout", "web", "shop", "argoproj.io/v1alpha1",
                 spec={"template": {"spec": {"containers": [{"name": "c", "image": OLD}]}}})  # fmt: skip
    code, r = ask([*other, rollout], *TO)
    assert code == 5 and f"Rollout shop/web names {OLD}" in r["notDetermined"][0]


def test_pods_of_an_owner_that_cannot_be_changed_here(ask: Any) -> None:
    bare = _app()[2]
    bare["metadata"] = {"name": "alone", "namespace": "shop"}
    code, r = ask([bare], *TO)
    assert code == 5 and "Pod shop/alone runs it and nothing makes it again" in r["notDetermined"][0]
    owned = _app()
    owned[0]["metadata"]["ownerReferences"] = [{"kind": "Shop", "name": "s", "controller": True}]
    code, r = ask(owned, *TO)
    assert code == 5 and "Shop s sets its image" in r["notDetermined"][0] and r["commands"] == []
    lost = _app("db", kind="StatefulSet")[1:]
    code, r = ask(lost, *TO)
    assert code == 5 and "StatefulSet shop/db runs it in pod db-0, and was not read" in r["notDetermined"][0]


def test_an_image_by_its_digest_is_known_from_the_report(ask: Any, tmp_path: Path) -> None:
    pinned = _app(image=f"r.example.com/web@{DIGEST}")
    assert ask(pinned, *TO)[0] == 5, "nothing says which version that digest is"
    old = _report(tmp_path / "old.json", OLD, CVE)
    code, r = ask(pinned, *TO, "-r", old)
    assert code == 0 and r["workloads"][0]["workload"] == "Deployment shop/web"


def test_the_reports_name_the_fixed_image(ask: Any, tmp_path: Path) -> None:
    old, new = _report(tmp_path / "old.json", OLD, CVE), _report(tmp_path / "new.json", NEW, "CVE-2020-1")
    code, r = ask(_app(), "-r", old, "-r", new)
    assert code == 0 and r["moves"] == [{"image": OLD, "fixedImage": NEW}] and r["notes"] == []
    code, r = ask(_app(), "-r", old)
    assert code == 5 and "which image replaces it is not known" in r["notDetermined"][0]
    code, r = ask(_app(), "-r", old, "-r", _report(tmp_path / "empty.json", NEW, packages=False))
    assert code == 5, "a report of nothing is not one without the hole"


def test_a_fix_that_has_the_hole_as_well(ask: Any, tmp_path: Path) -> None:
    code, r = ask(_app(), *TO, "-r", _report(tmp_path / "new.json", NEW, CVE))
    assert code == 1 and "it is not the fix" in r["stillAffected"][0]


def test_a_cronjob_takes_it_at_its_next_run_and_a_job_cannot(ask: Any) -> None:
    pod = {"template": {"spec": {"containers": [{"name": "c", "image": OLD}]}}}
    night = _o("CronJob", "night", "shop", "batch/v1", spec={"jobTemplate": {"spec": pod}})
    code, r = ask([night], *TO)
    assert code == 0 and r["commands"] == [f"kubectl -n shop set image cronjob/night c={NEW}"]
    code, r = ask([_o("Job", "once", "shop", "batch/v1", spec=pod)], *TO)
    assert code == 5 and "its template cannot be changed" in r["workloads"][0]["notDetermined"][0]


@pytest.mark.parametrize("argv", [["--to", "nonsense"], ["--to", f"{OLD}={OLD}"], ["--to", f"{OLD}=x;rm -rf /"], []])
def test_what_cannot_be_used_is_a_usage_error(argv: list[str], tmp_path: Path) -> None:
    at = tmp_path / "x.json"
    at.write_text(json.dumps(_app()[0]), encoding="utf-8")
    assert main(["vuln", "patch", CVE, *argv, "-f", str(at)]) == 2
    assert main(["vuln", "patch", "no-cve", *TO, "-f", str(at)]) == 2
