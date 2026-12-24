"""What a manifest asks for against what the kernel says it applies (G634)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from kube_noob import applied
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src" / "kube_noob" / "data" / "node-evidence.sh"
ID, OTHER = "ab" * 32, "cd" * 32
HOST = "1 2 3 4 5 6"
OWN = "11 12 13 14 15 6"  # its own namespaces, and the node's user namespace
ALL = (1 << 41) - 1


def _bits(*names: str) -> int:
    return sum(1 << applied.CAPS.index(n) for n in names)


DEFAULT = _bits(*applied.DEFAULT_CAPS)


def _process(
    pid: int = 100, ident: str = ID, name: str = "app", uid: int = 1000, gid: int = 1000, groups: str = "1000",
    inner: int = 1, bnd: int = 0, eff: int = 0, nnp: int = 1, seccomp: int = 2, label: str = "", spaces: str = OWN,
    started: int = 0,
) -> str:  # fmt: skip
    rows = [
        f"process\t{pid}\t/kubepods.slice/kubepods-pod1.slice/cri-containerd-{ident}.scope",
        f"status\tName:\t{name}",
        f"status\tUid:\t{uid}\t{uid}\t{uid}\t{uid}", f"status\tGid:\t{gid}\t{gid}\t{gid}\t{gid}",
        f"status\tGroups:\t{groups} ", f"status\tNSpid:\t{pid}\t{inner}", "status\tCapInh:\t0000000000000000",
        f"status\tCapPrm:\t{eff:016x}", f"status\tCapEff:\t{eff:016x}", f"status\tCapBnd:\t{bnd:016x}",
        "status\tCapAmb:\t0000000000000000", f"status\tNoNewPrivs:\t{nnp}", f"status\tSeccomp:\t{seccomp}",
        f"label\t{label}", f"started\t{started or pid}", f"namespaces\t{spaces}", f"end\t{pid}",
    ]  # fmt: skip
    return "\n".join(rows)


def _node(
    *processes: str, extra: str = "", apparmor: str = "", selinux: str = "", root: str = "ro", mem: str = ""
) -> str:
    head = [
        applied.FORMAT, "node\tkernel/osrelease\t6.12", "node\tkernel/hostname\tn1", "node\tkernel/cap_last_cap\t40",
        f"node\tselinux/enforce\t{selinux}", f"node\tapparmor/enabled\t{apparmor}", f"node\tnamespaces\t{HOST}",
        "uidmap\t6\t0\t0\t4294967295", f"mount\t11\t/\t{root},relatime", "mount\t11\t/data\trw",
    ]  # fmt: skip
    limit = [f"limit\tcri-containerd-{ID}.scope\tmemory.max\t{mem}"] if mem else []
    return "\n".join([*head, *processes, *([extra] if extra else []), *limit, f"done\t{len(processes)}", ""])


STRICT = {
    "runAsUser": 1000, "runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
    "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"},
}  # fmt: skip


def _pod(context: Any = None, ident: str = ID, pod: Any = None, meta: Any = None, **container: Any) -> dict[str, Any]:
    c = {"name": "app", "image": "x", "securityContext": STRICT if context is None else context, **container}
    st = {"name": "app", "containerID": f"containerd://{ident}", "state": {"running": {}}}
    owner = {"kind": "ReplicaSet", "name": "web-5d", "controller": True}
    m = {"name": "web-5d-x", "namespace": "shop", "labels": {"pod-template-hash": "5d"}, "ownerReferences": [owner]}
    spec = {"nodeName": "n1", "containers": [c], **(pod or {})}
    status = {"containerStatuses": [st]}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {**m, **(meta or {})}, "spec": spec, "status": status}


def _report(evidence: str, *objects: Any, accept: Any = ()) -> dict[str, Any]:
    return applied.report([("n1.txt", evidence)], [("pods", documents_from_objects(list(objects)))], accept)


def _checks(evidence: str, *objects: Any) -> dict[str, str]:
    r = _report(evidence, *objects)
    assert not r["notDetermined"], r["notDetermined"]
    return {f["check"]: f"{f['asked']} | {f['applied']} | {f['why']}" for f in r["findings"]}


def test_a_container_that_got_what_it_asked_for() -> None:
    r = _report(_node(_process()), _pod())
    assert (r["verdict"], r["containers"], r["findings"], r["notDetermined"]) == ("as-asked", 1, [], [])
    assert applied.exit_code(r) == 0 and r["nodes"][0]["node"] == "n1"


@pytest.mark.parametrize(
    ("given", "check"),
    [
        ({"seccomp": 0}, "seccomp"),
        ({"nnp": 0}, "no-new-privs"),
        ({"bnd": _bits("NET_ADMIN")}, "capabilities"),
        ({"uid": 0}, "root"),
        ({"uid": 7}, "user"),
        ({"spaces": "11 12 3 14 15 6"}, "net-namespace"),
        ({"spaces": "11 2 13 14 15 6"}, "pid-namespace"),
    ],
)
def test_each_protection_that_did_not_arrive_is_named(given: dict[str, Any], check: str) -> None:
    assert check in _checks(_node(_process(**given)), _pod())


def test_a_writable_root_is_found_and_the_last_mount_on_a_place_counts() -> None:
    assert "read-only-root" in _checks(_node(_process(), root="rw"), _pod())
    assert not _checks(_node(_process(), root="rw", extra="mount\t11\t/\tro,relatime"), _pod())


def test_a_read_only_mount_that_can_be_written() -> None:
    mounts = [
        {"name": "d", "mountPath": "/data/", "readOnly": True},
        {"name": "t", "mountPath": "/var/run/x", "readOnly": True},
    ]
    found = _checks(_node(_process(), extra="mount\t11\t/run/x\tro"), _pod(volumeMounts=mounts))
    assert list(found) == ["read-only-mounts"] and "/data can be written" in found["read-only-mounts"]


def test_privileged_takes_back_what_the_same_manifest_asks_for() -> None:
    context = {"privileged": True, "seccompProfile": {"type": "RuntimeDefault"}, "capabilities": {"drop": ["ALL"]}}
    found = _checks(_node(_process(uid=0, bnd=ALL, eff=ALL, seccomp=0, nnp=0)), _pod(context))
    assert set(found) == {"seccomp", "capabilities"}
    assert "whatever it asks" in found["seccomp"] and "whatever is dropped" in found["capabilities"]
    assert not _checks(_node(_process(uid=0, bnd=ALL, eff=ALL, seccomp=0, nnp=0)), _pod({"privileged": True}))


def test_the_defaults_of_the_runtime_are_no_finding_and_more_than_them_is() -> None:
    plain = _process(uid=0, bnd=DEFAULT, eff=DEFAULT, seccomp=0, nnp=0)
    assert not _checks(_node(plain), _pod({}))
    found = _checks(_node(_process(uid=0, bnd=DEFAULT | _bits("SYS_ADMIN"), seccomp=0, nnp=0)), _pod({}))
    assert "SYS_ADMIN" in found["capabilities"] and "something on the node" in found["capabilities"]


def test_a_capability_that_a_process_that_is_not_root_never_gets() -> None:
    context = {**STRICT, "capabilities": {"drop": ["ALL"], "add": ["CAP_NET_BIND_SERVICE"]}}
    has = _bits("NET_BIND_SERVICE")
    found = _checks(_node(_process(bnd=has)), _pod(context))
    assert list(found) == ["capabilities-idle"] and "ip_unprivileged_port_start" in found["capabilities-idle"]
    assert not _checks(_node(_process(bnd=has, eff=has)), _pod(context)), "its program's file grants it"
    root = {**context, "runAsUser": 0, "runAsNonRoot": False}
    assert not _checks(_node(_process(uid=0, bnd=has, eff=has)), _pod(root))
    assert "capabilities-missing" in _checks(_node(_process(uid=0)), _pod(root))


def test_groups_that_the_image_adds() -> None:
    pod = _pod({**STRICT, "runAsGroup": 1000}, pod={"securityContext": {"fsGroup": 2000}})
    assert not _checks(_node(_process(groups="1000 2000")), pod)
    assert "50000" in _checks(_node(_process(groups="1000 2000 50000")), pod)["groups"]
    assert not _checks(_node(_process(groups="1000 50000")), _pod()), "nobody said which groups it is to have"


def test_apparmor_by_field_and_by_annotation() -> None:
    asks = _pod({**STRICT, "appArmorProfile": {"type": "RuntimeDefault"}})
    on = "cri-containerd.apparmor.d (enforce)"
    assert not _checks(_node(_process(label=on), apparmor="Y"), asks)
    assert "apparmor" in _checks(_node(_process(label="unconfined"), apparmor="Y"), asks)
    assert (
        "complain"
        in _checks(_node(_process(label="cri-containerd.apparmor.d (complain)"), apparmor="Y"), asks)["apparmor"]
    )
    assert "not on" in _checks(_node(_process()), asks)["apparmor"]
    old = {"annotations": {"container.apparmor.security.beta.kubernetes.io/app": "localhost/mine"}}
    assert "profile cri-containerd" in _checks(_node(_process(label=on), apparmor="Y"), _pod(meta=old))["apparmor"]
    assert _report(_node(_process(), apparmor="Y"), asks)["verdict"] == "not-determined", "no label was read"


def test_selinux_levels_are_compared_as_sets_and_a_permissive_node_enforces_nothing() -> None:
    asks = _pod({**STRICT, "seLinuxOptions": {"level": "s0:c26,c5"}})
    label = "system_u:system_r:container_t:s0:c5,c26"
    assert not _checks(_node(_process(label=label), selinux="1"), asks)
    assert "permissive" in _checks(_node(_process(label=label), selinux="0"), asks)["selinux"]
    assert "c1,c2" in _checks(_node(_process(label=label.replace("c5,c26", "c1,c2")), selinux="1"), asks)["selinux"]


def test_a_memory_limit_is_whole_pages_and_the_kubelets_own_word_wins() -> None:
    pod = _pod(resources={"limits": {"memory": "100001"}})
    assert not _checks(_node(_process(), mem=str(100001 // 4096 * 4096)), pod)
    assert "no memory limit" in _checks(_node(_process(), mem="max"), pod)["memory-limit"]
    assert "memory-limit" in _checks(_node(_process(), mem="4096"), pod)
    pod["status"]["containerStatuses"][0]["resources"] = {"limits": {"memory": "4096"}}
    assert not _checks(_node(_process(), mem="4096"), pod), "resized in place"
    pod["status"]["conditions"] = [{"type": "PodResizeInProgress", "status": "True"}]
    assert _report(_node(_process(), mem="8192"), pod)["verdict"] == "not-determined"


def test_a_process_with_more_than_the_container_was_given_did_not_come_from_it() -> None:
    stranger = _process(200, name="sh", inner=9, uid=0, bnd=ALL, eff=ALL, seccomp=0, nnp=0, spaces="11 12 3 14 15 6")
    pod = _pod({**STRICT, "runAsNonRoot": False})
    said = _checks(_node(_process(), stranger), pod)["stranger"]
    for part in ("process 200", "every capability", "no seccomp filter", "no_new_privs", "net namespace"):
        assert part in said, part
    assert list(_checks(_node(_process(), stranger), _pod())) == ["stranger"], "its being root is not the container's"


def test_the_runtime_starting_a_program_is_not_a_stranger() -> None:
    starting = _process(200, name="runc:[2:INIT]", inner=9, uid=0, bnd=ALL, seccomp=0, nnp=0)
    r = _report(_node(_process(), starting), _pod())
    assert r["verdict"] == "not-determined" and "run the script again" in r["notDetermined"][0]["what"]


def test_a_program_that_makes_itself_stricter_or_a_sandbox_of_its_own_is_no_stranger() -> None:
    loose = {"runAsUser": 1000}
    helper = _process(200, inner=2, bnd=DEFAULT, seccomp=0, nnp=0)
    assert not _checks(_node(_process(bnd=0), helper), _pod(loose)), "the first process gave up more than its child"
    sandbox = _process(201, inner=3, uid=1000, bnd=ALL, eff=ALL, spaces="21 22 23 24 25 26")
    assert not _checks(_node(_process(), sandbox), _pod()), "it rules over its own user namespace only"


def test_a_user_namespace_is_read_through_its_map() -> None:
    own = "11 12 13 14 15 77"
    pod = _pod(pod={"hostUsers": False})
    evidence = _node(_process(uid=66536 + 1000, groups="", spaces=own), extra="uidmap\t77\t0\t66536\t65536")
    assert not _checks(evidence, pod)
    assert "user-namespace" in _checks(_node(_process()), pod)
    assert _report(_node(_process(uid=67536, spaces=own)), pod)["verdict"] == "not-determined", "no map"


def test_a_pod_that_shares_its_processes_is_judged_by_its_oldest() -> None:
    late = _process(50, inner=30, started=900, name="late", uid=5)
    assert not _checks(_node(late, _process(300, inner=8, started=100)), _pod(pod={"shareProcessNamespace": True}))


@pytest.mark.parametrize("cut", ["done\t1\n", "done\t2\n"])
def test_evidence_that_is_cut_short_is_not_a_clean_answer(cut: str) -> None:
    evidence = _node(_process()).replace("done\t1\n", "" if cut == "done\t1\n" else cut)
    r = _report(evidence, _pod())
    assert r["verdict"] == "not-determined" and "cut short" in r["notDetermined"][0]["what"]


def test_a_line_that_a_debug_pod_says_first_is_passed_over() -> None:
    evidence = "Creating debugging pod node-debugger-n1\r\n" + _node(_process()).replace("\n", "\r\n")
    assert _report(evidence, _pod())["verdict"] == "as-asked"
    with pytest.raises(applied.NotEvidence):
        applied.read("x", applied.FORMAT.replace("1", "2"))


def test_what_was_not_seen_is_said() -> None:
    gone = _pod(ident=OTHER, meta={"name": "late"})
    r = _report(_node(_process()), _pod(), gone)
    assert r["verdict"] == "not-determined" and "no process of it is in" in r["notDetermined"][0]["what"]
    r = _report(_node(_process(ident=OTHER)), _pod())
    assert "hostPID: true" in r["notDetermined"][0]["what"] and r["containers"] == 0
    r = _report(_node(_process()), {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "x"}})
    assert "no running container" in r["notDetermined"][0]["what"]


def test_a_sandboxed_runtime_is_not_judged_by_what_the_node_sees() -> None:
    pod = _pod(pod={"runtimeClassName": "gvisor"})
    assert _report(_node(_process(seccomp=0)), pod)["verdict"] == "not-determined"
    runc = {"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass", "metadata": {"name": "gvisor"}, "handler": "runc"}
    assert _report(_node(_process(seccomp=0)), pod, runc)["verdict"] == "not-as-asked"


def test_the_copies_of_a_workload_are_one_finding_and_it_can_be_accepted() -> None:
    evidence = _node(_process(seccomp=0), _process(101, ident=OTHER, seccomp=0))
    pods = [_pod(), _pod(ident=OTHER, meta={"name": "web-5d-y"})]
    r = _report(evidence, *pods)
    assert [f["id"] for f in r["findings"]] == ["shop/web/app:seccomp"] and len(r["findings"][0]["pods"]) == 2
    assert "--accept shop/web/app:seccomp" in applied.text(r)
    assert _report(evidence, *pods, accept=["shop/web/app:seccomp"])["verdict"] == "as-asked"
    assert _report(evidence, *pods, accept=["shop/web/app:typo"])["notDetermined"]


def test_what_nobody_asked_for_and_is_there_is_shown() -> None:
    r = _report(_node(_process(bnd=DEFAULT)), _pod({}))
    assert r["verdict"] == "as-asked" and [a["containers"] for a in r["nodeAdds"]] == [1, 1]


def test_text_of_the_node_cannot_draw_on_the_terminal() -> None:
    evil = _process(name="\x1b[2Jfine", uid=0)
    r = _report(_node(evil), _pod())
    assert "\x1b" not in applied.text(r) and "\x1b" not in json.dumps(r, ensure_ascii=False)


@pytest.mark.parametrize(
    "line",
    [
        "node\tkernel/cap_last_cap\t99999999999999",
        "status\tCapBnd:\tzz",
        "process\tx\ty",
        "limit\t\t\t",
        "mount\t",
        "uidmap\t6\ta\tb\tc",
        "namespaces\t1 2",
        "end\t",
        "\t\t",
    ],
)
def test_damaged_lines_do_not_crash_it_or_pass(line: str) -> None:
    evidence = _node(_process()).replace("done\t1", f"{line}\ndone\t1")
    r = _report(evidence, _pod())
    assert r["verdict"] in {"as-asked", "not-determined"}
    if line.startswith(("node", "end")):
        assert r["verdict"] == "not-determined"


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", "applied", "--script"]) == 0
    assert capsys.readouterr().out == SCRIPT.read_text(encoding="utf-8")
    node, pods = tmp_path / "n1.txt", tmp_path / "pods.json"
    node.write_text(_node(_process(seccomp=0)), encoding="utf-8")
    pods.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [_pod()]}), encoding="utf-8")
    assert main(["posture", "applied", str(node), "-f", str(pods)]) == 1
    assert "asked for seccompProfile RuntimeDefault" in capsys.readouterr().out
    assert main(["--format", "json", "posture", "applied", str(node), "-f", str(pods)]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["check"] == "seccomp"
    assert main(["posture", "applied"]) == 2 and main(["posture", "applied", "--script", str(node)]) == 2
    assert main(["posture", "applied", str(pods), "-f", str(pods)]) == 2, "that is not evidence"


# -- the script itself -------------------------------------------------------------------------------------------


def _shells() -> list[list[str]]:
    found = [[s] for s in ("dash", "bash") if shutil.which(s)]
    return [*found, *([["busybox", "sh"]] if shutil.which("busybox") else [])] or [["sh"]]


def _tree(root: Path) -> tuple[Path, Path]:
    """A /proc and a /sys with a pod's container, one that ended half way, one without a pod, and what is no container:
    the first process, a service and conmon, which share the node's process numbers."""
    proc, sys_ = root / "proc", root / "sys"
    for pid, path in (("1", "/init.scope"), ("77", f"/kubepods/pod1/{ID}"), ("78", f"/crio-conmon-{ID}.scope"),
                      ("79", f"/kubepods/pod1/{ID}"), ("80", "/default/mine"),
                      ("81", "/system.slice/ssh.service")):  # fmt: skip
        d = proc / pid
        (d / "ns").mkdir(parents=True)
        (d / "attr").mkdir()
        (d / "cgroup").write_text(f"0::{path}\n")
        if pid == "79":
            continue
        (d / "status").write_text("Name:\ta (b) c\nUmask:\t0022\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nGroups:\t\n"
                                  "NSpid:\t77\t1\nCapPrm:\t0\nCapEff:\t0\nCapBnd:\t0\nNoNewPrivs:\t1\nSeccomp:\t2\n"
                                  "Seccomp_filters:\t1\n")  # fmt: skip
        (d / "stat").write_text(f"{pid} (a (b) c) S " + " ".join(str(n) for n in range(4, 53)) + "\n")
        (d / "attr" / "current").write_text("cri-containerd.apparmor.d (enforce)\n")
        (d / "uid_map").write_text("         0          0 4294967295\n")
        (d / "mountinfo").write_text("1 2 0:1 / / ro,relatime - overlay o rw\n3 1 0:2 / /a\\040b rw - tmpfs t rw\n")
        (d / "environ").write_text("TOKEN=hunter2")
        (d / "cmdline").write_text("app\0--password=hunter2")
        for n in ("mnt", "pid", "net", "ipc", "uts", "user"):
            if n == "pid" and pid in {"78", "81"}:
                (d / "ns" / n).hardlink_to(proc / "1" / "ns" / n)
            else:
                (d / "ns" / n).write_text("")
    for name, value in (("osrelease", "6.12"), ("hostname", "n1"), ("cap_last_cap", "40")):
        (proc / "sys" / "kernel").mkdir(parents=True, exist_ok=True)
        (proc / "sys" / "kernel" / name).write_text(value + "\n")
    group = sys_ / "fs" / "cgroup" / "kubepods" / "pod1" / ID
    group.mkdir(parents=True)
    (group / "memory.max").write_text("4096\n")
    (group / "cpu.max").write_text("max 100000\n")
    return proc, sys_


@pytest.mark.skipif(os.name == "nt", reason="a script for Linux nodes")
@pytest.mark.parametrize("shell", _shells(), ids=" ".join)
def test_the_script_reads_what_it_says_and_nothing_else(shell: list[str], tmp_path: Path) -> None:
    proc, sys_ = _tree(tmp_path)
    before = {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")}
    command = [*shell, str(SCRIPT), str(proc), str(sys_)]
    done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0 and done.stderr == ""
    assert "hunter2" not in done.stdout
    assert {p: p.stat().st_mtime_ns for p in tmp_path.rglob("*")} == before, "it writes nothing"
    ev = applied.read("n1", done.stdout)
    assert not ev.broken and [p.pid for p in ev.processes] == [77, 80], "no service, conmon or one that ended"
    assert ev.processes[1].path == "/default/mine"
    p = ev.processes[0]
    assert (p.name, p.inner, p.seccomp, p.no_new_privs, p.started) == ("a (b) c", 1, 2, 1, 22)
    assert p.label == "cri-containerd.apparmor.d (enforce)" and ev.facts["kernel/cap_last_cap"] == "40"
    assert ev.mounts[p.spaces["mnt"]] == {"/": {"ro", "relatime"}, "/a b": {"rw"}}
    assert ev.limits[ID] == {"memory.max": "4096", "cpu.max": "max 100000"}


def test_the_script_starts_only_programs_that_read() -> None:
    """No redirection to a file, and no program but the four its head names."""
    code = [x.split(" #")[0] for x in SCRIPT.read_text(encoding="utf-8").splitlines() if not x.lstrip().startswith("#")]
    text = "\n".join(code)
    for part in text.replace("2>/dev/null", "").replace(">&2", "").split("\n"):
        assert ">" not in part, part
    for word in (
        "curl",
        "wget",
        "nsenter",
        "mount ",
        "kill",
        "chmod",
        "rm ",
        "tee",
        "eval",
        "environ",
        "cmdline",
        "sudo",
    ):
        assert word not in text, word


@pytest.mark.parametrize("text", ["", "\n \n"])
def test_an_empty_file_is_not_taken_for_a_node_without_containers(text: str) -> None:
    with pytest.raises(applied.NotEvidence, match="is empty: the script did not run"):
        applied.read("NODE.txt", text)


def _elsewhere(pid: int, path: str, **rest: Any) -> str:
    return _process(pid, OTHER, **rest).replace(
        f"/kubepods.slice/kubepods-pod1.slice/cri-containerd-{OTHER}.scope", path
    )


def test_a_container_that_no_pod_has_is_named() -> None:
    """Started with the runtime's own tool, it is in no list of the cluster and under no policy of it."""
    mine = _elsewhere(300, "/default/miner", name="xmrig", uid=0, bnd=ALL, spaces="21 22 23 24 25 6")
    child = _elsewhere(301, "/default/miner", name="sh", uid=0, bnd=ALL, inner=2, spaces="21 22 23 24 25 6")
    r = _report(_node(_process(), child, mine), _pod())
    (f,) = r["findings"]
    assert (f["id"], f["pods"], f["nodes"], r["verdict"]) == ("n1/no pod/miner:no-pod", [], ["n1"], "not-as-asked")
    assert f["applied"].startswith(
        "process 300 of the node (xmrig) and 1 more in /default/miner, as root, may hold every"
    )
    assert "OPEN n1/no pod/miner" in applied.text(r) and "\n  on n1\n" in applied.text(r)
    assert r["nodes"][0]["notInTheFiles"] == 0, "it is a finding and not one that was only not exported"
    kept = applied.report([("n1", _node(_process(), mine))], [("p", documents_from_objects([_pod()]))], [f["id"]])
    assert kept["verdict"] == "as-asked"


def test_a_container_of_a_pod_that_was_not_exported_is_only_counted() -> None:
    r = _report(_node(_process(), _process(200, OTHER)), _pod())
    assert r["verdict"] == "as-asked" and r["nodes"][0]["notInTheFiles"] == 1
    # Without a pod's cgroup to go by, a kubelet may put its pods anywhere.
    flat = _process().replace("/kubepods.slice/kubepods-pod1.slice/", "/somewhere/")
    assert not _report(_node(flat, _elsewhere(300, "/default/x")), _pod())["findings"]


def test_two_namespaces_with_the_same_selinux_categories_are_not_kept_apart() -> None:
    label = "system_u:system_r:container_t:s0:c26,c5"
    other = _pod(ident=OTHER, meta={"namespace": "bank", "name": "db", "ownerReferences": []})
    two = _process(label=label), _process(200, OTHER, label=label.replace("c26,c5", "c5,c26"))
    r = _report(_node(*two, selinux="1"), _pod(), other)
    (f,) = r["findings"]
    assert f["check"] == "selinux-shared" and "containers of bank, shop" in f["applied"]
    assert not _report(_node(*two, selinux="0"), _pod(), other)["findings"], "SELinux keeps nobody apart there"
    same = _pod(ident=OTHER, meta={"name": "db", "ownerReferences": []})
    assert not _report(_node(*two, selinux="1"), _pod(), same)["findings"], "one namespace may share"
    apart = two[0], _process(200, OTHER, label=label.replace("c26", "c27"))
    assert not _report(_node(*apart, selinux="1"), _pod(), other)["findings"]
