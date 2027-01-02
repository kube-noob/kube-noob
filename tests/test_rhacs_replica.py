"""The rest of what RHACS does, without Central: files and flows (G727, G728), the risk of a workload (G730), tracing
policies for what runs (G731), images in an admission policy, and what answers and stops each policy (G732)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli, rhacs_cover, rhacs_enforce, rhacs_files, rhacs_image, rhacs_kill, rhacs_risk, rhacs_run, vap
from kube_noob import rhacs_engine as eng
from tests.test_rhacs_image import NOW, config, facts, hole, trivy
from tests.test_rhacs_run import JAVA, SHIM, ask, execs, policy, workload

Obj = dict[str, Any]
ROOT = Path(__file__).resolve().parent.parent


# -- files


def path(p: str) -> Obj:
    return {"path_arg": {"path": p}}


def opened(p: str, mask: int = 2) -> Obj:
    return {"function_name": "security_file_permission", "args": [{"file_arg": {"path": p}}, {"int_arg": mask}]}


def kprobe(event: Obj, **of: Any) -> str:
    """An event of a file hook by the process of `execs`."""
    made = json.loads(execs({"id": "1", "binary": "/usr/bin/vi", "args": "x", "parent": "0", **of})[0])
    return json.dumps({"process_kprobe": {"process": made["process_exec"]["process"], **event}, "time": made["time"]})


FILE = policy("f", {"File Path": "/etc/passwd"})


def touched(event: Obj, *policies: Obj, objects: Any = None, **of: Any) -> Obj:
    given = [workload()] if objects is None else objects
    return ask(list(policies) or [FILE], [*execs(SHIM), kprobe(event, **of)], objects=given)


@pytest.mark.parametrize(
    ("event", "operation"),
    [
        (opened("/etc/passwd"), "OPEN"),
        (
            {"function_name": "security_path_chmod", "args": [path("/etc/passwd"), {"int_arg": 511}]},
            "PERMISSION_CHANGE",
        ),
        ({"function_name": "security_path_chown", "args": [path("/etc/passwd")]}, "OWNERSHIP_CHANGE"),
        ({"function_name": "security_path_unlink", "args": [path("/etc"), path("/passwd")]}, "UNLINK"),
        ({"function_name": "security_path_mknod", "args": [path("/etc"), path("/etc/passwd")]}, "CREATE"),
        (
            {
                "function_name": "security_path_rename",
                "args": [path("/tmp"), path("/x"), path("/etc"), path("/passwd")],
            },
            "RENAME",
        ),
        (
            {
                "function_name": "security_path_rename",
                "args": [path("/etc"), path("/passwd"), path("/tmp"), path("/x")],
            },
            "RENAME",
        ),
    ],
)
def test_each_thing_done_to_a_file_is_told_by_its_name(event: Obj, operation: str) -> None:
    got = touched(event)
    [row] = got["results"]
    assert (row["result"], row["did"]) == ("violated", operation) and rhacs_run.exit_code(got) == 1
    named = policy("f", {"File Path": "/etc/passwd", "File Operation": operation.lower()})
    other = policy("g", {"File Path": "/etc/passwd", "File Operation": "XATTR_CHANGE"})
    assert [r["policy"] for r in touched(event, named, other)["results"]] == ["f"]


def test_a_file_that_is_being_made_is_not_taken_for_one_that_is_gone() -> None:
    """As Tetragon 1.7 wrote it on a cluster: the entry is not in its folder yet when the hook is asked."""
    made = {"function_name": "security_path_mknod", "args": [path("/etc"), path("/etc/passwd (deleted)")]}
    [row] = touched(made)["results"]
    assert (row["did"], row["file"]) == ("CREATE", "/etc/passwd")


def test_a_file_that_was_only_read_is_nothing_to_stackrox() -> None:
    got = touched(opened("/etc/passwd", 4))
    assert got["results"] == [] and got["summary"]["filesTouched"] == 0 and rhacs_run.exit_code(got) == 0


def test_a_hook_that_does_not_say_whether_it_was_to_write_settles_nothing() -> None:
    event = {"function_name": "security_file_open", "args": [{"file_arg": {"path": "/etc/passwd"}}]}
    named = policy("f", {"File Path": "/etc/passwd", "File Operation": "OPEN"})
    [row] = touched(event, named)["results"]
    assert row["result"] == "undetermined" and "opened to write" in row["missing"][0]


def test_the_path_on_the_node_is_known_from_a_host_path() -> None:
    boxes = [{"name": "app", "image": "a", "volumeMounts": [{"name": "h", "mountPath": "/host"}]}]
    w = workload(containers=boxes, volumes=[{"name": "h", "hostPath": {"path": "/etc"}}])
    [row] = touched(opened("/host/passwd"), objects=[w])["results"]
    assert row["result"] == "violated" and row["file"] == "/host/passwd"
    assert touched(opened("/host/passwd"))["results"] == []
    got = touched(opened("/host/passwd"), objects=[])
    assert rhacs_run.exit_code(got) == 5 and any("on the node is not known" in x for x in got["notDetermined"])


def test_a_path_is_a_pattern_of_folders_and_not_of_letters() -> None:
    one, all_ = policy("one", {"File Path": "/etc/*"}), policy("all", {"File Path": "/etc/**"})
    assert [r["policy"] for r in touched(opened("/etc/ssh/sshd_config"), one, all_)["results"]] == ["all"]


def test_a_program_of_the_node_is_asked_the_policies_about_nodes_alone() -> None:
    node = policy("node", {"File Path": "/etc/passwd"}, source="NODE_EVENT")
    got = ask([node, FILE], [kprobe(opened("/etc/passwd"), pod="")])
    assert [(r["policy"], r["about"]) for r in got["results"]] == [("node", "the node")]
    assert [r["policy"] for r in touched(opened("/etc/passwd"), node, FILE)["results"]] == ["f"]


def test_who_did_it_can_be_asked_in_the_same_section() -> None:
    mine = policy("vi", {"File Path": "/etc/passwd", "Process Name": "vi"})
    other = policy("ed", {"File Path": "/etc/passwd", "Process Name": "ed"})
    assert [r["policy"] for r in touched(opened("/etc/passwd"), mine, other)["results"]] == ["vi"]


def test_events_without_a_file_hook_are_no_sign_of_untouched_files() -> None:
    got = ask([FILE], execs(SHIM, JAVA))
    assert rhacs_run.exit_code(got) == 5 and "--tetragon" in got["notDetermined"][0]


def test_an_event_that_names_no_file_is_counted() -> None:
    got = touched({"function_name": "security_path_chmod", "args": [{"int_arg": 1}]})
    assert rhacs_run.exit_code(got) == 5 and any("name none" in x for x in got["notDetermined"])


def test_the_tracing_policy_lets_through_what_the_policies_ask_for() -> None:
    made, gaps = rhacs_files.tracing_policies(
        [eng.read_policy(policy("f", {"File Path": ["/etc/{passwd,shadow}", "/root/.ssh/**"]}))]
    )
    assert gaps[0] == "f: XATTR_CHANGE: no hook of the kernel tells the whole path of such a file"
    assert any(g.startswith("OPEN: a file of the node") for g in gaps)
    hooks = {h["call"]: h for m in made for h in m["spec"]["kprobes"]}
    for m in made:  # More than eight filters of a kind, and Tetragon does not load it
        kinds = [x["operator"] for h in m["spec"]["kprobes"] for s in h["selectors"] for x in s["matchArgs"]]
        assert max(kinds.count(o) for o in ("Prefix", "Postfix")) <= 8
    assert (
        sum(len(m["spec"]["kprobes"]) for m in made) == len(hooks) and len({m["metadata"]["name"] for m in made}) == 2
    )
    assert set(hooks) == {h.call for hooks_ in rhacs_files._HOOKS.values() for h in hooks_}
    wanted = [x["matchArgs"][0] for x in hooks["security_path_chmod"]["selectors"]]
    assert wanted == [
        # By the last name: a container that has the node's /etc elsewhere touches /host/shadow
        {"index": 0, "operator": "Postfix", "values": ["/passwd", "/shadow"]},
        {"index": 0, "operator": "Prefix", "values": ["/root/.ssh/"]},
    ]
    folder = [x["matchArgs"][0]["values"] for x in hooks["security_path_unlink"]["selectors"]]
    assert folder == [["/etc", "/root/.ssh"]]
    shared = hooks["security_mmap_file"]["selectors"][0]["matchArgs"]
    assert [x["operator"] for x in shared] == ["Postfix", "Mask", "Mask"] and "security_path_truncate" in hooks


def test_a_mapping_that_writes_to_the_file_is_told_from_a_private_copy() -> None:
    def mapped(*numbers: int) -> Obj:
        args = [{"file_arg": {"path": "/etc/passwd"}}, *({"uint_arg": n} for n in numbers)]
        return {"function_name": "security_mmap_file", "args": args}

    named = policy("f", {"File Path": "/etc/passwd", "File Operation": "OPEN"})
    said = [[r["result"] for r in touched(mapped(*n), named)["results"]] for n in ((3, 1), (3, 2), (3,), (1, 1))]
    assert said == [["violated"], ["undetermined"], ["undetermined"], []]


def test_a_part_of_a_host_path_is_where_it_is_on_the_node() -> None:
    def at(**mount: Any) -> list[str]:
        boxes = [{"name": "app", "image": "a", "volumeMounts": [{"name": "h", "mountPath": "/cfg", **mount}]}]
        w = workload(containers=boxes, volumes=[{"name": "h", "hostPath": {"path": "/"}}])
        return [r["result"] for r in touched(opened("/cfg/passwd"), objects=[w])["results"]]

    assert at(subPath="etc") == ["violated"] and at(subPath="opt") == [] == at()
    assert at(subPathExpr="$(WHERE)") == ["undetermined"]


def test_a_call_that_tetragon_refused_did_nothing() -> None:
    got = touched({**opened("/etc/passwd"), "action": "KPROBE_ACTION_OVERRIDE"})
    assert got["results"] == [] and got["summary"]["filesKept"] == 1


@pytest.mark.parametrize(
    ("binary", "args", "kept"),
    [
        ("/usr/bin/mysql", "-uroot -pS3cretPassw0rd! -h db", "-h db"),
        ("/usr/bin/mysql", "-u root -p S3cretPassw0rd! db", "-u root"),
        ("/usr/bin/redis-cli", "-a S3cretPassw0rd! ping", "ping"),
        ("/usr/bin/tool", "--password S3cretPassw0rd! --verbose", "--verbose"),
        ("/usr/bin/tool", "--db-token=S3cretPassw0rd! run", "run"),
        ("/usr/bin/curl", "-u bob:S3cretPassw0rd! https://x", "https://x"),
        ("/usr/bin/psql", "postgres://bob:S3cretPassw0rd!@db/x", "@db/x"),
        ("/bin/mkdir", "-p /var/lib/x", "-p /var/lib/x"),
    ],
)
def test_a_password_among_the_arguments_is_not_printed(binary: str, args: str, kept: str) -> None:
    every = policy("p", {"Process Name": ".*", "Process Arguments": ".*"})
    got = ask([every], execs(SHIM, {"id": "1", "binary": binary, "args": args, "parent": "0"}))
    said = json.dumps(got) + rhacs_run.text(got)
    assert "S3cretPassw0rd" not in said and kept in said


# -- flows


def hubble(src: str, dst: str, port: int, **more: Any) -> str:
    def end(x: str) -> Obj:
        if x == "world":
            return {"labels": ["reserved:world"]}
        return {
            "namespace": "shop",
            "pod_name": f"{x}-6d4b75cb6d-hxk2p",
            "labels": [],
            "workloads": [{"name": x, "kind": "Deployment"}],
        }

    flow = {
        "verdict": more.pop("verdict", "FORWARDED"),
        "source": end(src),
        "destination": end(dst),
        "is_reply": False,
        "IP": {"source": "10.0.0.1", "destination": "8.8.8.8"},
        "time": "2026-12-31T10:00:00Z",
        "l4": {more.pop("proto", "TCP"): {"source_port": more.pop("sport", 50000), "destination_port": port}},
        **more,
    }
    return json.dumps({"flow": flow, "time": flow["time"], "node_name": "n1"})


FLOW = policy("flow", {"Unexpected Network Flow Detected": "true"})


def flows(now: list[str], before: list[str] | None, *policies: Obj) -> Obj:
    return ask(list(policies) or [FLOW], None, flows=now, learned_flows=before)


USUAL = [hubble("web", "db", 5432), hubble("web", "world", 443), hubble("cron", "web", 80)]


def test_a_flow_past_the_usual_ones_is_a_violation_of_both_ends() -> None:
    assert flows(USUAL, USUAL)["results"] == []
    got = flows([*USUAL, hubble("web", "db", 22)], USUAL)
    assert sorted(r["about"] for r in got["results"]) == ["Deployment/db in shop", "Deployment/web in shop"]
    assert all(r["result"] == "violated" and "22/TCP" in r["flow"] for r in got["results"])


def test_the_internet_is_one_peer_by_its_port() -> None:
    other = json.loads(hubble("web", "world", 443))
    other["flow"]["IP"]["destination"] = "1.1.1.1"
    assert flows([json.dumps(other)], USUAL)["results"] == []
    assert [r["result"] for r in flows([hubble("web", "world", 4444)], USUAL)["results"]] == ["violated"]


def test_a_reply_is_the_flow_it_answers() -> None:
    back = hubble("db", "web", 50000, sport=5432, is_reply=True)
    assert flows([back], USUAL)["results"] == [] and flows([back], USUAL)["summary"]["flows"] == 1


def test_a_workload_that_was_not_there_before_is_not_determined() -> None:
    [row] = flows([hubble("new", "world", 443)], USUAL)["results"]
    assert row["result"] == "undetermined" and "nothing of Deployment/new in shop" in row["missing"][0]
    rows = flows(USUAL, None)["results"]
    assert {r["result"] for r in rows} == {"undetermined"} and "--learned-flows" in rows[0]["missing"][0]


def test_a_flow_that_was_dropped_was_none_and_lost_ones_are_told() -> None:
    assert flows([hubble("web", "db", 22, verdict="DROPPED"), *USUAL], USUAL)["results"] == []
    got = flows([*USUAL, json.dumps({"lost_events": {"num_events_lost": "4"}, "time": "2026-12-31T10:00:00Z"})], USUAL)
    assert rhacs_run.exit_code(got) == 5 and "lost flows" in got["notDetermined"][0]
    assert rhacs_run.exit_code(flows(["nonsense", *USUAL], USUAL)) == 5


def test_another_service_behind_an_address_nobody_knows_is_another_peer() -> None:
    def to(name: str) -> str:
        made = json.loads(hubble("web", "world", 443))
        made["flow"]["destination"] = {"labels": ["reserved:unknown"]}
        made["flow"]["destination_service"] = {"name": name, "namespace": "kube-system"}
        return json.dumps(made)

    assert flows([to("dns")], [*USUAL, to("dns")])["results"] == []
    [row] = flows([to("admin")], [*USUAL, to("dns")])["results"]
    assert row["result"] == "violated" and "Service/admin in kube-system" in row["flow"]


def test_a_flow_that_does_not_say_who_asked_is_settled_by_the_others_or_not_at_all() -> None:
    def record(src: str, dst: str, port: int, sport: int, **more: Any) -> str:
        made = json.loads(hubble(src, dst, port, sport=sport, **more))
        del made["flow"]["is_reply"]
        return json.dumps(made)

    usual = [hubble("web", "db", 50051, sport=40000)]
    answer = record("db", "web", 40000, 50051)
    got = flows([*usual, answer], usual)
    assert got["results"] == [] and rhacs_run.exit_code(got) == 0
    alone = flows([answer], usual)
    assert alone["results"] == [] and rhacs_run.exit_code(alone) == 5
    assert "which end asked" in " ".join(alone["notDetermined"])
    same = flows([*usual, record("db", "web", 5353, 5353, proto="UDP")], usual)
    assert same["results"] == [] and rhacs_run.exit_code(same) == 5
    guess = flows([*usual, record("web", "cron", 50051, 20000)], usual)  # StackRox guesses by the port for UDP alone
    assert guess["results"] == [] and rhacs_run.exit_code(guess) == 5
    for flags, client in (({"SYN": True}, "web"), ({"SYN": True, "ACK": True}, "db")):
        tcp = {"source_port": 40001, "destination_port": 40002, "flags": flags}
        rows = flows([*usual, record("web", "db", 1, 1, l4={"TCP": tcp})], usual)["results"]
        assert rows and all(r["flow"].startswith(f"Deployment/{client} ") for r in rows)


# -- the risk of a workload


def image(**more: Any) -> Obj:
    """The image of StackRox's own test (central/risk/scorer/image/scorer_test.go), by CVSS 3."""
    made = NOW - dt.timedelta(days=180)
    holes = [hole("CVE-1", Severity="HIGH"), hole("CVE-2", Severity="MEDIUM"), hole("CVE-3", Severity="CRITICAL")]
    return trivy(*holes, image=config(created=made.strftime("%Y-%m-%dT%H:%M:%SZ")), **more)


def risk(*objects: Obj, docs: Any = (), policies: Any = (), **more: Any) -> Obj:
    held = rhacs_run.read_policies(list(policies) or [policy("none", {"Namespace": "nowhere"}, stage="DEPLOY")])
    return rhacs_risk.report(held, list(objects), [facts(d) for d in docs], complete=True, now=NOW, **more)


def test_the_risk_of_an_image_is_what_stackrox_works_out() -> None:
    [w] = risk(workload(), docs=[image()])["workloads"]
    got = {f["name"]: f["score"] for f in w["factors"]}
    assert got[rhacs_risk.HOLES] == pytest.approx(1.5535, abs=1e-4)  # as in scorer_test.go
    assert got[rhacs_risk.AGE] == pytest.approx(1.25, abs=1e-4)


def test_the_risk_of_a_workload_is_what_stackrox_works_out() -> None:
    """central/risk/scorer/deployment/scorer_test.go, whose product is 12.1794405."""
    box = {
        "name": "app",
        "image": "nginx:1.27",
        "volumeMounts": [{"name": "rw", "mountPath": "/rw"}],
        "env": [{"name": "S", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}],
        "securityContext": {"privileged": True, "capabilities": {"add": ["ALL"]}},
        "ports": [{"containerPort": 22}, {"containerPort": 23}, {"containerPort": 24}],
    }

    def service(name: str, kind: str, port: int) -> Obj:
        return {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": name, "namespace": "shop"},
            "spec": {"type": kind, "selector": {"app": "web"}, "ports": [{"port": port}]},
        }

    objects = [
        workload(containers=[box], volumes=[{"name": "rw", "emptyDir": {}}]),
        service("a", "LoadBalancer", 22),
        service("b", "ClusterIP", 23),
        service("c", "NodePort", 24),
    ]
    critical = policy("Test", {"Privileged Container": "true"}, stage="DEPLOY") | {"severity": "CRITICAL_SEVERITY"}
    [w] = risk(*objects, docs=[image()], policies=[critical])["workloads"]
    got = {f["name"]: f["score"] for f in w["factors"]}
    assert got[rhacs_risk.POLICIES] == pytest.approx(1.96) and got[rhacs_risk.SETUP] == pytest.approx(2.0)
    assert got[rhacs_risk.REACH] == pytest.approx(1.6) and w["score"] == pytest.approx(12.1794405, abs=1e-3)


def test_a_risk_says_what_is_not_in_it_and_shares_a_rank() -> None:
    got = risk(
        workload("a"),
        workload("b"),
        workload("c", containers=[{"name": "x", "image": "y", "securityContext": {"privileged": True}}]),
    )
    assert [(w["workload"], w["rank"]) for w in got["workloads"]] == [
        ("Deployment/c", 1),
        ("Deployment/a", 2),
        ("Deployment/b", 2),
    ]
    assert all(w["atLeast"] for w in got["workloads"])
    assert any("what is in the image" in x for x in got["workloads"][0]["notDetermined"])


def test_programs_that_were_not_run_before_raise_the_risk_past_the_first_minute() -> None:
    late = [{"id": str(i), "binary": b, "parent": "0"} for i, b in enumerate(("/bin/sh", "/usr/bin/nc"), 5)]
    got = risk(workload(), events=execs(SHIM, JAVA, *late), learned=execs(SHIM, JAVA))
    factor = next(f for f in got["workloads"][0]["factors"] if f["name"] == rhacs_risk.PROCESSES)
    assert factor["score"] == pytest.approx(2.14)
    started = [json.loads(x) for x in execs(SHIM, JAVA, *late)]
    for e in started[1:]:
        e["process_exec"]["process"]["pod"]["container"]["start_time"] = "2026-12-31T09:59:30Z"
    got = risk(workload(), events=[json.dumps(e) for e in started], learned=execs(SHIM, JAVA))
    assert all(f["name"] != rhacs_risk.PROCESSES for f in got["workloads"][0]["factors"])


def test_events_that_cannot_be_read_leave_the_risk_open() -> None:
    def one(events: list[str], learned: list[str], *policies: Obj) -> tuple[Obj, Obj]:
        got = risk(workload(), docs=[image()], events=events, learned=learned, policies=policies)
        return got, got["workloads"][0]

    got, w = one(execs(SHIM, JAVA), execs(SHIM, JAVA))
    assert w["notDetermined"] == [] and rhacs_risk.exit_code(got) == 0
    got, w = one(['{"process_exec": {"proc', "x"], execs(SHIM, JAVA))
    assert w["atLeast"] and "events hold no process of it" in w["notDetermined"][0] and rhacs_risk.exit_code(got) == 5
    got, w = one(execs(SHIM, JAVA), [])
    assert "earlier export hold no process of it" in w["notDetermined"][0]
    kube = policy("exec", {"Kubernetes Resource": "PODS_EXEC"})
    _, w = one(execs(SHIM, JAVA), execs(SHIM, JAVA), kube)
    assert w["atLeast"] and "`rhacs runtime` answers" in w["notDetermined"][0]


# -- tracing policies


def traced(p: Obj, **more: Any) -> rhacs_enforce.Compiled:
    return rhacs_kill.compile_process(eng.read_policy(p), now=NOW, **more)


@pytest.mark.parametrize(
    ("pattern", "whole", "ends"),
    [
        ("apt-get|apt|dpkg", ["apt-get", "apt", "dpkg"], []),
        ("(/[s]*bin/){0,1}(ba|c|z){0,1}sh", ["sh", "bash", "csh", "zsh"], []),
        (".*xmrig|.*minerd", [], ["xmrig", "minerd"]),
        ("python3?", ["python", "python3"], []),
        ("NMAP|.*Miner", ["NMAP", "nmap"], ["Miner", "miner"]),  # StackRox knows no upper case
    ],
)
def test_a_pattern_of_names_is_spelled_out(pattern: str, whole: list[str], ends: list[str]) -> None:
    assert rhacs_kill.names(pattern) == (whole, ends)


@pytest.mark.parametrize("pattern", ["llvm-.*", ".*", ".*xmr-stak.*", "critical-stack-", "a+", "[^a]b"])
def test_a_pattern_that_no_filter_can_say_is_refused(pattern: str) -> None:
    with pytest.raises(rhacs_enforce.CannotCarry):
        rhacs_kill.names(pattern)


def test_a_name_is_asked_of_the_call_and_not_of_the_file() -> None:
    """The file behind a name can have another: addgroup is a link to adduser, and a script is read by bash."""
    body = traced(policy("p", {"Process Name": "nc"}), kill=True).documents[0]
    hooks = {h["call"]: h for h in body["spec"]["kprobes"]}
    assert set(hooks) == {"sys_execve", "sys_execveat"}
    assert all(s["matchActions"] == [{"action": "Sigkill"}] for h in hooks.values() for s in h["selectors"])
    assert hooks["sys_execve"]["selectors"][1]["matchArgs"] == [{"index": 0, "operator": "Equal", "values": ["nc"]}]
    assert body["spec"]["podSelector"] == {}  # Pods alone: without it the node's own programs are killed too


@pytest.mark.parametrize(
    "more",
    [
        {"Process Arguments": "-e"},
        {"Process UID": "0"},
        {"Process Ancestor": ".*java"},
        {"Privileged Container": "true"},
        {"Unexpected Process Executed": "true"},
    ],
)
def test_a_criterion_that_the_kernel_cannot_hold_is_no_reason_to_kill_more(more: Obj) -> None:
    for partly in (False, True):
        with pytest.raises(rhacs_enforce.CannotCarry):
            traced(policy("p", {"Process Name": "nc", **more}), partly=partly)


def test_what_a_policy_spares_is_not_killed() -> None:
    def spared(**deployment: Any) -> Obj:
        return policy("p", {"Process Name": "nc"}, exclusions=[{"name": "e", "deployment": deployment}])

    body = traced(spared(scope={"namespace": "kube-system"})).documents[0]
    assert body["spec"]["podSelector"]["matchExpressions"] == [
        {"key": "k8s:io.kubernetes.pod.namespace", "operator": "NotIn", "values": ["kube-system"]}
    ]
    one = spared(name="x", scope={"namespace": "infra"})
    with pytest.raises(rhacs_enforce.CannotCarry, match="a kill would reach"):
        traced(one)
    made = traced(one, partly=True)
    assert made.documents[0]["spec"]["podSelector"]["matchExpressions"][0]["values"] == ["infra"]
    assert any("everything in infra" in n for n in made.notes)
    for deployment in (
        {"name": "x"},
        {"name": "x", "scope": {"namespace": "openshift-.*"}},
        {"scope": {"label": {"key": "a", "value": "b"}}},
    ):
        with pytest.raises(rhacs_enforce.CannotCarry):
            traced(spared(**deployment), partly=True)


def test_the_command_kills_only_when_it_is_told_to(tmp_path: Path) -> None:
    out = tmp_path / "g.yaml"
    args = ["rhacs", "enforce", "--policy", "Netcat*", "--tetragon", "-o", str(out)]
    for action, word in (([], "Post"), (["--action", "Deny"], "Sigkill")):
        assert cli.main([*args, *action]) == 0
        [body] = yaml.safe_load_all(out.read_text())
        assert body["spec"]["kprobes"][0]["selectors"][0]["matchActions"] == [{"action": word}]
        assert "&id" not in out.read_text()
    assert cli.main(["rhacs", "enforce", "--policy", "Netcat*", "-o", str(out)]) == 5


# -- images in an admission policy


def pod(ref: str) -> Obj:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "x", "namespace": "shop"},
        "spec": {"containers": [{"name": "app", "image": ref}]},
    }


def test_images_that_violate_a_policy_are_refused_by_digest_and_by_tag() -> None:
    p = eng.read_policy(policy("p", {"Fixed By": ".*"}, stage="DEPLOY"))
    bad = facts(trivy(hole(FixedVersion="3.1")))
    made = rhacs_enforce.compile_policy(p, action="Deny", facts=[bad], now=NOW)
    body, binding = made.documents
    digest = next(iter(bad.digests))
    for ref, refused in (
        ("nginx:1.27", True),
        ("docker.io/library/nginx:1.27", True),
        (f"nginx@{digest}", True),
        (f"nginx:9@{digest}", True),
        ("nginx", False),
        ("redis:1.27", False),
        ("quay.io/library/nginx:1.27", False),
        ("nginx@sha256:" + "b" * 64, False),
    ):
        req = vap.Request(pod(ref), namespace={"metadata": {"name": "shop"}}, user={"username": "bob"})
        assert (vap.decide(body, [binding], req).outcome == "denied") is refused, ref
    with pytest.raises(rhacs_enforce.CannotCarry, match="none of the images"):
        rhacs_enforce.compile_policy(p, facts=[facts(trivy())], now=NOW)
    with pytest.raises(rhacs_enforce.CannotCarry, match="do not settle it"):
        rhacs_enforce.compile_policy(p, facts=[facts(trivy(Results=[]))], now=NOW)


def test_reports_that_do_not_agree_about_a_tag_keep_nobody_out() -> None:
    """A tag that was built again: what an old report says of it is about another image."""
    p = eng.read_policy(policy("p", {"Fixed By": ".*"}, stage="DEPLOY"))
    new = trivy()
    new["Metadata"]["RepoDigests"] = ["nginx@sha256:" + "c" * 64]
    old = facts(trivy(hole(FixedVersion="3.1"), CreatedAt="2026-01-01T00:00:00Z"))
    made = rhacs_enforce.compile_policy(p, action="Deny", facts=[old, facts(new)], now=NOW)
    said = made.documents[0]["spec"]["validations"][0]["expression"]
    assert next(iter(old.digests)) in said and "nginx:1.27" not in said
    assert any("does not settle it" in n and "nginx:1.27" in n for n in made.notes)


def asked_of(made: rhacs_enforce.Compiled, o: Obj, user: str = "bob", groups: Any = (), **more: Any) -> str:
    space = {"metadata": {"name": o["metadata"].get("namespace", "default")}}
    body, binding = made.documents
    who = {"username": user, "groups": list(groups)}
    return vap.decide(body, [binding], vap.Request(o, namespace=space, user=who, **more)).outcome


def test_what_the_cluster_needs_to_run_is_left_alone_as_central_leaves_it() -> None:
    p = eng.read_policy(policy("p", {"Privileged Container": "true"}, stage="DEPLOY"))
    bad = workload(containers=[{"name": "a", "image": "a", "securityContext": {"privileged": True}}])

    def at(space: str, **annotations: str) -> Obj:
        return {**bad, "metadata": {**bad["metadata"], "namespace": space, "annotations": annotations}}

    made = rhacs_enforce.compile_policy(p, action="Deny", spare=True, now=NOW)
    for space, left in (
        ("shop", False), ("kube-system", True), ("openshift-etcd", True), ("openshift-operators", False),
        ("stackrox", True), ("istio-system", True),
        ("kubeshop", False), ("openshiftish", False),  # Central lets these through as well, and says nothing of it
    ):  # fmt: skip
        assert (asked_of(made, at(space)) != "denied") is left, space
    for user, groups, left in (
        ("system:serviceaccount:kube-system:generic-garbage-collector", (), True),
        ("system:serviceaccount:openshift-gitops:argo", (), True),
        ("system:kube-scheduler", (), True), ("system:node:n1", ("system:nodes",), True),
        ("system:serviceaccount:shop:ci", (), False), ("system:serviceaccount:kubeshop:x", (), False),
        ("bob", (), False),
    ):  # fmt: skip
        assert (asked_of(made, at("shop"), user, groups, operation="UPDATE") != "denied") is left, user
    glass = {"admission.stackrox.io/break-glass": "INC-1"}
    assert asked_of(made, at("shop", **glass)) == "denied" and any("--break-glass" in n for n in made.notes)
    honoured = rhacs_enforce.compile_policy(p, action="Deny", spare=True, break_glass=True, now=NOW)
    assert asked_of(honoured, at("shop", **glass)) != "denied" and asked_of(honoured, at("shop")) == "denied"
    everywhere = rhacs_enforce.compile_policy(p, action="Deny", now=NOW)
    assert asked_of(everywhere, at("kube-system")) == "denied"


def test_the_command_spares_the_system_unless_it_is_told_not_to(capsys: pytest.CaptureFixture[str]) -> None:
    args = ["rhacs", "enforce", "--policy", "Privileged Container", "--format", "json"]
    for more, count in (([], 3), (["--everywhere"], 1), (["--everywhere", "--break-glass"], 2)):
        assert cli.main([*args, *more]) == 0
        [body, _] = json.loads(capsys.readouterr().out)["compiled"][0]["documents"]
        assert len(body["spec"]["matchConditions"]) == count


def test_a_container_without_an_image_is_no_error() -> None:
    """A DeploymentConfig can leave the image to a trigger."""
    p = eng.read_policy(policy("p", {"Image Tag": "latest"}, stage="DEPLOY"))
    o = {"apiVersion": "apps.openshift.io/v1", "kind": "DeploymentConfig",
         "metadata": {"name": "a", "namespace": "shop"},
         "spec": {"template": {"spec": {"containers": [{"name": "a"}]}}}}  # fmt: skip
    assert asked_of(rhacs_enforce.compile_policy(p, action="Deny", now=NOW), o) == "allowed"


def test_a_rare_letter_is_written_as_it_is() -> None:
    assert rhacs_enforce.lit("a\U0001f600\n") == '"a\U0001f600\\n"'  # CEL takes no pair of halves for it


# -- what answers and stops each policy


def test_coverage_calls_nothing_guarded_that_enforce_would_refuse() -> None:
    mixed = policy("p", {"Fixed By": ".*", "Port Exposure Method": "EXTERNAL"}, stage="DEPLOY")
    fine = policy("q", {"Fixed By": ".*", "Privileged Container": "true"}, stage="DEPLOY")
    rows = rhacs_cover.report(rhacs_run.read_policies([mixed, fine]))["policies"]
    assert [x["guard"] for x in rows] == ["none", "list of images"]
    for raw, written in ((mixed, False), (fine, True)):
        done, _ = rhacs_enforce.compile_all([eng.read_policy(raw)], facts=[facts(trivy(hole(FixedVersion="3.1")))])
        assert bool(done) is written


def test_every_policy_rhacs_comes_with_can_be_answered_without_central() -> None:
    held = rhacs_run.read_policies(rhacs_run.bundled(), every=True)
    got = rhacs_cover.report(held)
    assert got["summary"] == {
        "policies": 89,
        "answered": 89,
        "guarded": 68,
        "guards": {
            "admission policy": 26,
            "list of images": 23,
            "none": 21,
            "tracing policy": 12,
            "tracing policy, in part": 7,
        },
    }
    assert all(x["needs"] for x in got["policies"])


def test_what_coverage_says_answers_a_policy_does() -> None:
    """Each image policy that says a report answers it gets a yes or a no from a report that holds everything."""
    held = rhacs_run.read_policies(rhacs_run.bundled(), every=True)
    need = {x["policy"]: x["needs"] for x in rhacs_cover.report(held)["policies"]}
    asked = [p for p in held.held if any(s.image for s in p.sections) and rhacs_cover.CENTRAL not in need[p.name]]
    assert len(asked) == 24
    f = facts(trivy(hole(FixedVersion="3.1", CVSS={"nvd": {"V3Score": 8.0}})))
    o = {
        "Containers": [
            {
                "Name": "a",
                "SecurityContext": {"Privileged": True},
                "Image": rhacs_image.of(f, {"Id": "", "Name": f.names[0]}),
            }
        ]
    }
    assert {eng.decide(p, o, complete=True).word for p in asked} == {eng.YES, eng.NO}


def test_coverage_names_a_policy_that_never_fires() -> None:
    dead = policy("p", {"Port Exposure Method": "UNSET"}, stage="DEPLOY")
    got = rhacs_cover.report(rhacs_run.read_policies([dead]))
    assert "neverFires" in got["policies"][0] and rhacs_cover.exit_code(got) == 1
