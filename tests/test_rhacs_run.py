"""`rhacs check`, `rhacs runtime` and `rhacs enforce` (G691, G692)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, detections, rhacs, rhacs_enforce, rhacs_run
from kube_noob import rhacs_engine as eng
from kube_noob import rhacs_objects as obj

Obj = dict[str, Any]


def policy(name: str, *sections: dict[str, Any], stage: str = "RUNTIME", source: str = "DEPLOYMENT_EVENT",
           **more: Any) -> Obj:  # fmt: skip
    """A policy whose sections are {criterion: value or values}."""
    made = [{"policyGroups": [{"fieldName": k, "values": [{"value": x} for x in ([v] if isinstance(v, str) else v)]}
                              for k, v in s.items()]} for s in sections]  # fmt: skip
    return {"id": name, "name": name, "policyVersion": "1.1", "severity": "HIGH_SEVERITY", "lifecycleStages": [stage],
            "policySections": made, **({"eventSource": source} if stage == "RUNTIME" else {}), **more}  # fmt: skip


def workload(name: str = "web", **spec: Any) -> Obj:
    pod = {"containers": [{"name": "app", "image": "nginx:1.27"}], **spec}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "shop"},
            "spec": {"template": {"metadata": {"labels": {"app": name}}, "spec": pod}}}  # fmt: skip


def execs(*told: Obj) -> list[str]:
    """Tetragon's `process_exec`, each {id, binary, args, parent, ...}."""
    out = []
    for t in told:
        inside = t.get("pod", "web-6d4b75cb6d-hxk2p")
        p: Obj = {"exec_id": t["id"], "binary": t["binary"], "arguments": t.get("args", ""), "uid": t.get("uid", 0),
                  "parent_exec_id": t.get("parent", ""), "start_time": t.get("at", "2026-12-31T10:00:00.1Z"),
                  "flags": t.get("flags", "execve clone")}  # fmt: skip
        if inside:
            p["pod"] = {"namespace": "shop", "name": inside, "workload": "web", "workload_kind": "Deployment",
                        "container": {"id": "containerd://aa", "name": "app"}}  # fmt: skip
        out.append(json.dumps({"process_exec": {"process": p}, "time": p["start_time"], "node_name": "n1"}))
    return out


SHIM = {"id": "0", "binary": "/usr/bin/containerd-shim-runc-v2", "pod": ""}
JAVA = {"id": "1", "binary": "/usr/bin/java", "args": "-jar app.jar", "parent": "0"}


def ask(policies: list[Obj], events: list[str] | None = None, log: list[Obj] | None = None, objects: Any = (),
        **more: Any) -> Obj:  # fmt: skip
    held = rhacs_run.read_policies(policies)
    assert not held.refused, held.refused
    return rhacs_run.runtime(
        held, list(objects), events, [json.dumps(e) for e in log] if log is not None else None, **more
    )


def request(verb: str, resource: str, sub: str = "", **more: Any) -> Obj:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "stage": "ResponseComplete",
        "auditID": more.pop("id", "a"),
        "verb": verb,
        "user": {"username": "mallory", "groups": ["dev"]},
        "objectRef": {
            "resource": resource,
            "subresource": sub,
            "namespace": "shop",
            "name": more.pop("name", "x"),
            "apiVersion": "v1",
        },
        "responseStatus": {"code": more.pop("code", 200)},
        "sourceIPs": ["10.0.0.1"],
        "userAgent": "kubectl/v1.35",
        "requestReceivedTimestamp": "2026-12-31T10:00:00.000000Z",
        "stageTimestamp": "2026-12-31T10:00:00.1Z",
        **more,
    }


# -- manifests


def test_what_the_file_does_not_hold_is_no_pass() -> None:
    held = rhacs_run.read_policies([policy("exposed", {"Exposed Node Port": "30022"}, stage="DEPLOY"),
                                    policy("cve", {"CVE": "CVE-2021-44228"}, stage="DEPLOY")])  # fmt: skip
    got = rhacs_run.check(held, [workload()])
    assert [(r["policy"], r["result"]) for r in got["results"]] == [
        ("cve", "undetermined"),
        ("exposed", "undetermined"),
    ]
    assert rhacs_run.exit_code(got) == 5
    whole = rhacs_run.check(held, [workload()], complete=True, image=False)
    assert (
        whole["results"] == [] and whole["leftOut"]["needOnlyTheImage"] == ["cve"] and rhacs_run.exit_code(whole) == 0
    )


def test_a_policy_that_can_never_be_violated_is_named() -> None:
    held = rhacs_run.read_policies([policy("spread", {"Mount Propagation": "HOSTTOCONTAINER"}, stage="DEPLOY")])
    got = rhacs_run.check(held, [workload()], complete=True)
    assert "guards nothing" in got["guardsNothing"][0]["why"] and rhacs_run.exit_code(got) == 1


def test_a_name_that_the_kernel_cuts_is_named() -> None:
    got = ask([policy("miner", {"Process Name": "cryptonight-miner"})], execs(SHIM, JAVA))
    assert "15 letters" in got["guardsNothing"][0]["why"]


def test_the_value_of_a_variable_is_not_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = workload(containers=[{"name": "app", "image": "x", "env": [{"name": "DB_PASSWORD", "value": "hunter2"}]}])
    (tmp_path / "w.yaml").write_text(yaml.safe_dump(w))
    for fmt in ("text", "json"):
        assert cli.main(["rhacs", "check", "-f", str(tmp_path / "w.yaml"), "--no-image", "--format", fmt]) == 1
        said = capsys.readouterr().out
        assert "DB_PASSWORD" in said and "hunter2" not in said


def test_a_refused_policy_and_an_unread_object_end_in_no_verdict() -> None:
    held = rhacs_run.read_policies([policy("bad", {"No Such Field": "x"}, stage="DEPLOY"),
                                    policy("host", {"Host PID": "true"}, stage="DEPLOY")])  # fmt: skip
    assert held.refused[0]["policy"] == "bad"
    assert rhacs_run.exit_code(rhacs_run.check(held, [workload()], complete=True)) == 5
    broken = workload(hostPID="yes")
    got = rhacs_run.check(rhacs_run.read_policies([policy("host", {"Host PID": "true"}, stage="DEPLOY")]), [broken])
    assert got["notRead"] and rhacs_run.exit_code(got) == 5


def test_a_policy_kept_as_a_resource_is_read_as_central_takes_it() -> None:
    spec = {"policyName": "host", "severity": "HIGH_SEVERITY", "categories": ["x"], "lifecycleStages": ["DEPLOY"],
            "exclusions": [{"name": "e", "deployment": {"name": "web", "scope": {"label": {}}}}],
            "policySections": policy("x", {"Host PID": "true"})["policySections"]}  # fmt: skip
    text = yaml.safe_dump({"apiVersion": "config.stackrox.io/v1alpha1", "kind": "SecurityPolicy",
                           "metadata": {"name": "p"}, "spec": spec})  # fmt: skip
    held = rhacs_run.read_policies(rhacs_run.raw_policies([("p.yaml", text)]))
    got = rhacs_run.check(held, [workload(hostPID=True), workload("api", hostPID=True)], complete=True)
    assert [r["about"] for r in got["results"]] == ["Deployment/api in shop"] and got["summary"]["excluded"] == 1
    with pytest.raises(rhacs.RhacsError, match="holds no policy"):
        rhacs_run.raw_policies([("x.yaml", "a: 1")])


def test_a_name_that_selects_nothing_is_an_error() -> None:
    with pytest.raises(rhacs.RhacsError, match="no policy is called"):
        rhacs_run.read_policies(rhacs_run.bundled(), only=["Privilegd Container"])


# -- processes


SHELL = policy("java shell", {"Process Name": "(ba)?sh", "Process Ancestor": ".*java"})


def test_a_process_is_held_to_what_started_it() -> None:
    sh = {"id": "2", "binary": "/bin/sh", "args": '-c "id; uname -a"', "parent": "1"}
    got = ask([SHELL], execs(SHIM, JAVA, sh))
    [row] = got["results"]
    assert (row["result"], row["about"], row["container"]) == ("violated", "Deployment/web in shop", "app")
    assert rhacs_run.exit_code(got) == 1
    entered = ask([SHELL], execs(SHIM, JAVA, {**sh, "parent": "0"}))
    assert entered["results"] == [] and rhacs_run.exit_code(entered) == 0


def test_a_parent_that_the_log_does_not_hold_is_not_no_parent() -> None:
    got = ask([SHELL], execs({"id": "2", "binary": "/bin/sh", "parent": "gone"}))
    assert got["results"][0]["result"] == "undetermined" and "every process above" in got["results"][0]["missing"][0]


@pytest.mark.parametrize(("flags", "field", "value"), [
    ("execve truncArgs", "Process Arguments", "evil"), ("execve errorFilename", "Process Name", "sh")])  # fmt: skip
def test_what_the_sensor_cut_is_not_decided(flags: str, field: str, value: str) -> None:
    got = ask([policy("p", {field: value})], execs({"id": "2", "binary": "/bin/ls", "parent": "", "flags": flags}))
    assert [r["result"] for r in got["results"]] == ["undetermined"]


def test_quotes_of_the_sensor_are_not_part_of_the_command() -> None:
    assert rhacs_run.arguments('-c "id; uname -a" ""') == ["-c id; uname -a "]
    assert len(rhacs_run.arguments('-c "echo "a b" c"')) > 1
    strict = policy("p", {"Process Arguments": "^-c id -u$"})
    assert ask([strict], execs({"id": "2", "binary": "/bin/sh", "args": '-c "id -u"'}))["summary"]["violated"] == 1
    two = ask([policy("p", {"Process Arguments": '^-c echo "a b" c$'})],
              execs({"id": "2", "binary": "/bin/sh", "args": '-c "echo "a b" c"'}))  # fmt: skip
    assert two["results"][0]["result"] == "undetermined"


def test_a_baseline_is_an_earlier_export_and_its_absence_is_said() -> None:
    odd = policy("odd", {"Unexpected Process Executed": "true"})
    now = execs(SHIM, JAVA, {"id": "2", "binary": "/tmp/x", "parent": "1"})
    assert {r["result"] for r in ask([odd], now)["results"]} == {"undetermined"}
    got = ask([odd], now, learned=execs(SHIM, JAVA))
    assert [(r["result"], r["ran"]) for r in got["results"]] == [("violated", "/tmp/x")]
    other = ask([odd], now, learned=execs(SHIM))
    assert {r["result"] for r in other["results"]} == {"undetermined"}


def test_a_criterion_about_the_workload_needs_the_workload() -> None:
    both = policy("p", {"Process Name": "iptables", "Privileged Container": "true"})
    ran = execs({"id": "2", "binary": "/sbin/iptables"})
    assert ask([both], ran)["results"][0]["result"] == "undetermined"
    root = workload(containers=[{"name": "app", "image": "x", "securityContext": {"privileged": True}}])
    assert ask([both], ran, objects=[root])["results"][0]["result"] == "violated"
    assert ask([both], ran, objects=[workload()])["results"] == []


def test_lost_unread_and_empty_events_are_no_pass() -> None:
    calm = policy("p", {"Process Name": "nmap"})
    assert rhacs_run.exit_code(ask([calm], execs(JAVA))) == 0
    for extra in ('{"rate_limit_info": {"number_of_dropped_process_events": "9"}}', "not json", '{"rule": "x"}'):
        assert rhacs_run.exit_code(ask([calm], [*execs(JAVA), extra])) == 5
    assert rhacs_run.exit_code(ask([calm], [])) == 5
    assert rhacs_run.exit_code(ask([calm], execs(SHIM))) == 5


def test_a_policy_nothing_here_can_answer_is_named() -> None:
    got = ask([policy("flow", {"Unexpected Network Flow Detected": "true"}), policy("p", {"Process Name": "nmap"})],
              execs(JAVA))  # fmt: skip
    assert got["cannotAsk"][0]["policy"] == "flow" and rhacs_run.exit_code(got) == 5


def test_the_same_again_is_one_finding_with_a_count() -> None:
    many = [{"id": str(i), "binary": "/usr/bin/nmap", "at": f"2026-12-31T10:00:{i:02}Z"} for i in range(5)]
    [row] = ask([policy("p", {"Process Name": "nmap"})], execs(*many))["results"]
    assert (row["count"], row["first"][-3:], row["last"][-3:]) == (5, "00Z", "04Z")


# -- requests


EXEC = policy("exec", {"Kubernetes Resource": "PODS_EXEC"})
SECRETS = policy("secrets", {"Kubernetes Resource": "SECRETS", "Kubernetes API Verb": "GET"}, source="AUDIT_LOG_EVENT")


def test_an_exec_is_told_once_and_not_where_nobody_is_asked() -> None:
    started = request("create", "pods", "exec", name="web-1", stage="ResponseStarted")
    done = request("create", "pods", "exec", name="web-1")
    [row] = ask([EXEC], log=[started, done])["results"]
    assert (row["count"], row["user"], row["about"]) == (1, "mallory", "Pod/web-1 in shop")
    assert ask([EXEC], log=[started])["summary"]["violated"] == 1
    # The client chooses the auditID: another pod under the same one is another request.
    assert ask([EXEC], log=[done, request("create", "pods", "exec", name="web-2")])["summary"]["violated"] == 2
    no = request("create", "pods", "exec", code=403, annotations={"authorization.k8s.io/decision": "forbid"})
    got = ask([EXEC], log=[no])
    assert got["results"] == [] and got["summary"]["refusedByRBAC"] == 1


def test_who_acted_as_somebody_else_is_told() -> None:
    e = request("create", "pods", "exec", impersonatedUser={"username": "admin", "groups": ["system:masters"]})
    mine = policy("p", {"Kubernetes Resource": "PODS_EXEC", "Kubernetes User Name": "mallory"})
    got = ask([mine, EXEC], log=[e])
    assert [(r["policy"], r["user"], r["actingAs"]) for r in got["results"]] == [("exec", "mallory", "admin")]
    assert got["centralNeverSees"] == [
        {"user": "mallory", "actingAs": "admin", "request": "exec, attach or port-forward", "count": 1}]  # fmt: skip


def test_a_list_of_every_secret_is_told_although_no_policy_is_asked() -> None:
    e = request("list", "secrets")
    e["objectRef"].pop("name")
    got = ask([SECRETS], log=[e, e, request("list", "secrets", code=403), request("get", "secrets")])
    assert [r["request"] for r in got["results"]] == ["get secrets x"]
    assert got["centralNeverSees"] == [{"user": "mallory", "request": "list secrets", "namespace": "shop", "count": 2}]
    assert "never see: list secrets in shop by mallory, 2 times" in rhacs_run.text(got)


def test_the_pod_is_followed_to_its_workload_for_an_exclusion() -> None:
    spared = {**EXEC, "exclusions": [{"name": "e", "deployment": {"name": "web"}}]}
    log = [request("create", "pods", "exec", name="web-6d4b75cb6d-hxk2p")]
    alone = ask([spared], log=log)
    assert alone["results"][0]["result"] == "undetermined"
    assert "the workload that the pod belongs to" in alone["results"][0]["missing"][0]

    def owned(kind: str, name: str, by: tuple[str, str]) -> Obj:
        return {"apiVersion": "v1" if kind == "Pod" else "apps/v1", "kind": kind,
                "metadata": {"name": name, "namespace": "shop", "ownerReferences": [
                    {"apiVersion": "apps/v1", "kind": by[0], "name": by[1], "controller": True}]},
                "spec": {"containers": []}}  # fmt: skip

    files = [workload(), owned("ReplicaSet", "web-6d4b75cb6d", ("Deployment", "web")),
             owned("Pod", "web-6d4b75cb6d-hxk2p", ("ReplicaSet", "web-6d4b75cb6d"))]  # fmt: skip
    assert ask([spared], log=log, objects=files)["results"] == []
    # The sensor names the workload as well.
    assert ask([spared], execs(JAVA), log=log)["results"] == []


def test_stackrox_own_policies_see_three_of_the_recorded_attacks() -> None:
    """What the comparison with RHACS says of its default policies is measured, and not remembered."""
    held = rhacs_run.read_policies(rhacs_run.bundled())
    seen = []
    _, tapes = detections.recordings()
    for t in tapes:
        if t.attack:
            lines = [json.dumps(x) for x in t.lines]
            if rhacs_run.runtime(held, [], None, lines)["summary"]["violated"]:
                seen.append(t.id)
    assert sorted(seen) == ["pod-with-the-node", "shell-in-a-pod", "way-to-a-database"]


# -- admission


def compiled(p: Obj, **more: Any) -> rhacs_enforce.Compiled:
    return rhacs_enforce.compile_policy(eng.read_policy(p), **more)


def test_it_denies_only_where_central_would_block() -> None:
    assert compiled(EXEC).action == "Warn" and "only alerts" in " ".join(compiled(EXEC).notes)
    hard = {**EXEC, "enforcementActions": ["FAIL_KUBE_REQUEST_ENFORCEMENT"]}
    assert compiled(hard).action == "Deny" and compiled(EXEC, action="Audit").action == "Audit"


@pytest.mark.parametrize(("p", "why"), [
    (policy("p", {"Process Name": "nc"}), "runs in a container"),
    (policy("p", {"Privileged Container": "true", "CVSS": "> 7"}, stage="DEPLOY"), "in an image"),
    (policy("p", {"Privileged Container": "true", "Replicas": "3"}, stage="DEPLOY"), "Replicas: not carried over"),
    ({**EXEC, "exclusions": [{"name": "e", "deployment": {"name": "web"}}]}, "names only the pod"),
    ({**EXEC, "scope": [{"cluster": "c1"}]}, "--cluster"),
    ({**EXEC, "scope": [{"label": {"key": "a", "value": "b"}}]}, "labels of the workload"),
    (SECRETS, "audit log"),
])  # fmt: skip
def test_what_would_guard_less_is_refused(p: Obj, why: str) -> None:
    with pytest.raises(rhacs_enforce.CannotCarry, match=why):
        compiled(p)


def test_only_what_is_used_is_written() -> None:
    names = [v["name"] for v in compiled(EXEC).documents[0]["spec"].get("variables", [])]
    assert names == []
    scoped = compiled({**EXEC, "scope": [{"namespace": "prod"}]}).documents[0]["spec"]["variables"]
    assert [v["name"] for v in scoped] == ["space"]


def test_a_pod_that_names_an_owner_is_asked_unless_a_controller_makes_it() -> None:
    from kube_noob import vap

    body, binding = compiled(policy("p", {"Host PID": "true"}, stage="DEPLOY"), action="Deny").documents
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "x", "namespace": "shop", "ownerReferences": [
        {"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "r", "uid": "u"}]},
        "spec": {"hostPID": True, "containers": [{"name": "a", "image": "x"}]}}  # fmt: skip
    space = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}}

    def by(user: str) -> str:
        return vap.decide(body, [binding], vap.Request(pod, namespace=space, user={"username": user})).outcome

    assert by("mallory") == "denied"
    assert by("system:serviceaccount:kube-system:replicaset-controller") == "not-matched"
    assert obj.world([pod]).workloads == [], "StackRox's sensor leaves this pod to its owner"


def test_the_command_writes_the_file_and_says_what_it_left(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "guards.yaml"
    args = ["rhacs", "enforce", "--policy", "Privileged Container", "--action", "Deny", "-o", str(out)]
    assert cli.main([*args, "--format", "text"]) == 0
    kinds = [d["kind"] for d in yaml.safe_load_all(out.read_text())]
    assert kinds == ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"]
    assert "nothing is applied" in capsys.readouterr().out
    assert cli.main(["rhacs", "enforce", "--policy", "Latest tag", "--format", "json"]) == 5
    assert json.loads(capsys.readouterr().out)["notCarried"][0]["policy"] == "Latest tag"


def test_runtime_needs_an_input(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert cli.main(["rhacs", "runtime"]) == 2
    assert "--events" in capsys.readouterr().err
    log = tmp_path / "audit.log"
    log.write_text(json.dumps(request("create", "pods", "exec")) + "\n")
    assert cli.main(["rhacs", "runtime", "--audit-log", str(log), "--format", "text"]) == 1
    assert "mallory: create pods/exec x, answered 200" in capsys.readouterr().out
