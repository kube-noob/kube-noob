"""Container escape writes and credential file reads in a sensor's events (G522).

A Tetragon kprobe on a file hook, and a Falco alert about a file, were read as one more alert on RC-1 whatever the file
was: a write the kernel let through to `/proc/sys/kernel/core_pattern` from a reviewed pod was the same `undetermined`
as a policy that watches `/etc/passwd`, and a shell reading the pod's ServiceAccount token said nothing about RC-3.
The rules held here:

- **A write the kernel let through to a file that runs code on the node holds RC-7** (security_file_permission with
  MAY_WRITE and a return of 0 on core_pattern, sysrq-trigger and the like, which a container sees read-only). A return
  not recorded, or a refused one, is an attempt: undetermined, and a return not recorded is named. A cgroup v1
  release_agent or notify_on_release write never holds: any file can carry the name, and cgroup v1 checks
  CAP_SYS_ADMIN in the node's namespace after the hook (CVE-2022-0492).
- **A mount of a block device on the node that succeeded holds RC-7**; a cgroup or proc mount is undetermined.
- **A write through a hostPath volume to the node's /etc, /root/.ssh or /var/lib/kubelet that went through holds RC-7.**
- **A credential read holds RC-3 only by a shell or network tool, when it went through.** By the container's own
  process (pid 1 in its namespace, or the binary the manifest's command starts) it is nothing; by any other process,
  or one that cannot be told, it is undetermined and says why. The node's own credentials read from a pod hold RC-3.
- Nothing it does not read is silent, and a primitive in a process on the node itself leaves the report undetermined.

Hook names are the ones cilium/tetragon's own policies attach to (examples/quickstart/file_monitoring.yaml,
examples/tracingpolicy/{filename_monitoring,fd_install_*,sys_mount}.yaml) and the event shape is its documented one
(docs/content/en/docs/use-cases/filename-access.md). Falco rule names are as written in falcosecurity/rules.
"""

from __future__ import annotations

import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import assess, profile, sensors
from tests.test_containment_sensors import POD, QUIET_RULE, _falco
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
WEB = "Deployment/shop/web"
TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_11_09_00_00.1/token"
APP = {"command": ["/app/server"]}


def _probe(
    function: str,
    args: list[Doc] | None = None,
    *,
    ret: Doc | None = None,
    binary: str = "/bin/sh",
    pid: int | None = 7,
    pod: str | None = POD,
    ns: str = NS,
    container: str = "a",
    parent: tuple[str, int] | None = None,
    node: str = "n1",
) -> Doc:
    process: Doc = {"binary": binary, "arguments": ""}
    if pod is not None:
        held: Doc = {"name": container} | ({"pid": pid} if pid is not None else {})
        process["pod"] = {"namespace": ns, "name": pod, "container": held}
    body: Doc = {"process": process, "function_name": function, "args": args or [], "action": "KPROBE_ACTION_POST"}
    body["policy_name"] = "file-monitoring"
    if parent is not None:
        body["parent"] = {
            "binary": parent[0],
            "pod": {"namespace": ns, "name": pod, "container": {"name": container, "pid": parent[1]}},
        }
    if ret is not None:
        body["return"] = ret
    return {"process_kprobe": body, "node_name": node, "time": "2026-12-11T09:00:00Z"}


def _file(path: str, mask: int, ret: int | None = 0, **kw: Any) -> Doc:
    return _probe(
        "security_file_permission",
        [{"file_arg": {"path": path}}, {"int_arg": mask}],
        ret=None if ret is None else {"int_arg": ret},
        **kw,
    )


def _read(path: str, **kw: Any) -> Doc:
    return _file(path, 4, **kw)


def _write(path: str, **kw: Any) -> Doc:
    return _file(path, 2, **kw)


def _mount(source: str, target: str, fstype: str = "", ret: int | None = 0) -> Doc:
    args = [{"string_arg": source}, {"string_arg": target}] + ([{"string_arg": fstype}] if fstype else [])
    return _probe("__x64_sys_mount", args, ret=None if ret is None else {"int_arg": ret})


def _falco_file(rule: str, path: str, exe: str, **fields: Any) -> Doc:
    event = _falco("Warning", rule=rule)
    event["output_fields"] |= {"fd.name": path, "evt.type": "openat", "proc.exepath": exe, **fields}
    return event


def _run(events: list[Any], docs: list[Doc] | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events)
    given = copy.deepcopy(docs if docs is not None else [_dep(container=APP), *BASE])
    return assess.assess_documents(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read, keep_edges=True)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == WEB]
    return dict(found)


def _escape(report: Doc) -> list[Doc]:
    return [e for w in report["workloads"] for e in w["edges"] if e["basis"] == sensors.ESCAPE_BASIS]


def _one(report: Doc) -> Doc:
    (edge,) = _escape(report)
    return edge


BASELINE = _web(_run([]))


# -- the negative controls first ------------------------------------------------------------------------------------


def test_an_app_reading_its_own_files_adds_no_primitive() -> None:
    assert BASELINE["verdict"] == "contained", BASELINE["objectives"]
    report = _run(
        [
            _read("/app/config.yaml", binary="/app/server"),
            _write("/etc/app/cache", binary="/app/server"),  # the container's own /etc, no hostPath under it
            _read("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", binary="/bin/sh"),
            _read("/proc/sys/kernel/core_pattern", binary="/bin/sh"),  # a read of an escape file is no write to it
        ]
    )
    web = _web(report)
    assert _escape(report) == []
    for oid in ("RC-3", "RC-7"):
        assert web["objectives"][oid] == BASELINE["objectives"][oid], oid
    assert web["objectives"]["RC-1"] == "undetermined"  # the operator's TracingPolicy alert, as before G522
    assert report["sensors"]["kernel"]["unrecognisedHooks"] == []
    assert report["sensors"]["kernel"]["unreadArguments"] == []


#: The same workload with its token mounted: automount is on, as it is unless a spec or its account turns it off.
MOUNTED = [_dep(spec={"automountServiceAccountToken": True}, container=APP), *BASE]


@pytest.mark.parametrize(
    ("binary", "pid", "parent", "why"),
    [
        ("/app/server", 1, None, "the container's first process"),
        ("/app/server", 12, ("/app/server", 1), "a worker the entrypoint forked"),
        ("/usr/bin/java", 1, None, "what the entrypoint exec'd into, still pid 1"),
    ],
)
def test_the_pods_own_token_read_by_its_own_entrypoint_is_no_edge(
    binary: str, pid: int, parent: tuple[str, int] | None, why: str
) -> None:
    report = _run([_read(TOKEN, binary=binary, pid=pid, parent=parent)], MOUNTED)
    assert _escape(report) == [], why
    assert _web(report)["objectives"]["RC-3"] == _web(_run([], MOUNTED))["objectives"]["RC-3"], why


def test_the_entrypoint_reading_a_token_the_manifest_does_not_mount_is_drift() -> None:
    """rt28 M1. This negative control used to run on a spec with automountServiceAccountToken false, and asserted no
    edge: the pod's own process reading a token the manifest says it does not hold read `contained` on RC-3. That is a
    false pass -- the token is there, so the review's RC-3 rests on a spec that is not what runs. It is undetermined,
    and says why; with the token mounted (above) it is still no edge."""
    report = _run([_read(TOKEN, binary="/app/server", pid=1)])
    edge = _one(report)
    assert edge["objective"] == "RC-3" and edge["state"] == "undetermined"
    assert "a token is mounted that the manifest says is not" in edge["to"]
    off = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": NS}}
    off["automountServiceAccountToken"] = False
    unset = _dep(container=APP)
    del unset["spec"]["template"]["spec"]["automountServiceAccountToken"]  # the account turns it off instead
    docs = [unset, off, *BASE[1:]]
    assert "a token is mounted" in _one(_run([_read(TOKEN, binary="/app/server", pid=1)], docs))["to"]


def test_ordinary_falco_events_add_no_primitive() -> None:
    report = _run(
        [
            _falco("Notice", rule=QUIET_RULE),
            _falco_file("Read sensitive file untrusted", "/etc/shadow", "/usr/bin/cat"),
            _falco_file("ops: config read", "/app/config.yaml", "/app/server", **{"fd.num": 3}),
        ]
    )
    web = _web(report)
    assert _escape(report) == []
    assert (web["objectives"]["RC-3"], web["objectives"]["RC-7"]) == (
        BASELINE["objectives"]["RC-3"],
        BASELINE["objectives"]["RC-7"],
    )


# -- escape writes --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/proc/sys/kernel/core_pattern", "/proc/sysrq-trigger", "/sys/kernel/uevent_helper"])
def test_a_write_the_kernel_let_through_to_an_escape_file_holds_rc7(path: str) -> None:
    report = _run([_write(path)])
    edge = _one(report)
    assert edge["objective"] == "RC-7" and edge["state"] == "holds" and edge["relation"] == "escapes-to-node"
    assert edge["to"].startswith(f"node:a write to {path} in pod {POD}"), edge["to"]
    assert _web(report)["objectives"]["RC-7"] == "not-contained"


@pytest.mark.parametrize(("ret", "named"), [(None, True), (-13, False)])
def test_a_write_whose_return_is_not_recorded_or_refused_is_undetermined(ret: int | None, named: bool) -> None:
    report = _run([_write("/proc/sys/kernel/core_pattern", ret=ret)])
    edge = _one(report)
    assert edge["state"] == "undetermined" and _web(report)["objectives"]["RC-7"] == "undetermined"
    unread = report["sensors"]["kernel"]["unreadArguments"]
    expected = [{"what": "security_file_permission: its return value was not recorded", "count": 1}]
    assert unread == (expected if named else [])


@pytest.mark.parametrize(
    "event",
    [
        _write("/sys/fs/cgroup/rdma/release_agent"),
        _write("/tmp/cgrp/x/notify_on_release"),
        _probe("security_path_truncate", [{"path_arg": {"path": "/proc/sys/kernel/core_pattern"}}], ret={"int_arg": 0}),
        _probe("fd_install", [{"int_arg": 3}, {"file_arg": {"path": "/proc/sys/kernel/core_pattern"}}]),
        _read("/proc/4242/root/etc/shadow"),
    ],
)
def test_an_escape_step_that_is_not_a_write_shown_to_land_is_undetermined(event: Doc) -> None:
    report = _run([event])
    edge = _one(report)
    assert edge["objective"] == "RC-7" and edge["state"] == "undetermined", edge["to"]
    assert _web(report)["objectives"]["RC-7"] == "undetermined"


def test_stock_falco_escape_rules_are_undetermined_on_the_escape_basis() -> None:
    event = _falco("Critical", rule="Detect release_agent File Container Escapes")
    event["output_fields"]["fd.name"] = "/tmp/cgrp/release_agent"
    report = _run([event])
    edge = _one(report)
    assert edge["state"] == "undetermined" and "release_agent file opened for writing" in edge["to"]
    report = _run([_falco("Warning", rule="Mount Launched in Privileged Container")])
    assert _one(report)["objective"] == "RC-7"


def test_a_falco_open_for_writing_is_never_a_write_that_landed() -> None:
    fields = {"evt.is_open_write": "true", "fd.num": 3}
    report = _run([_falco_file("ops: escape", "/proc/sys/kernel/core_pattern", "/bin/sh", **fields)])
    edge = _one(report)
    assert edge["state"] == "undetermined" and "an open for writing of" in edge["to"]


@pytest.mark.parametrize(
    ("event", "state"),
    [
        (_mount("/dev/sda1", "/mnt"), "holds"),
        (_mount("/dev/nvme0n1p1", "/mnt", "ext4", ret=-1), "undetermined"),
        (_mount("cgroup", "/tmp/cgrp", "cgroup"), "undetermined"),
        (_mount("proc", "/tmp/p", "proc"), "undetermined"),
    ],
)
def test_a_mount_of_the_nodes_disk_that_succeeded_holds_rc7(event: Doc, state: str) -> None:
    edge = _one(_run([event]))
    assert edge["objective"] == "RC-7" and edge["state"] == state


def test_a_mount_whose_return_is_not_recorded_is_undetermined_and_named() -> None:
    report = _run([_mount("/dev/sda1", "/mnt", ret=None)])
    assert _one(report)["state"] == "undetermined"
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "__x64_sys_mount: its return value was not recorded", "count": 1}
    ]
    assert _escape(_run([_mount("tmpfs", "/scratch", "tmpfs")])) == []


HOST_ETC = {
    "spec": {
        "volumes": [{"name": "h", "hostPath": {"path": "/etc"}}, {"name": "logs", "hostPath": {"path": "/var/log"}}]
    },
    "container": APP | {"volumeMounts": [{"name": "h", "mountPath": "/host-etc"}, {"name": "logs", "mountPath": "/l"}]},
}


def test_a_write_through_a_hostpath_to_the_nodes_etc_holds_rc7() -> None:
    docs = [_dep(spec=HOST_ETC["spec"], container=HOST_ETC["container"]), *BASE]
    report = _run([_write("/host-etc/passwd")], docs)
    edge = _one(report)
    assert edge["state"] == "holds" and "the node's /etc/passwd through a hostPath volume" in edge["to"]
    assert _escape(_run([_write("/l/app.log")], docs)) == []  # a hostPath, but not one that reaches the node's code
    assert _one(_run([_write("/host-etc/passwd", ret=None)], docs))["state"] == "undetermined"


# -- credential reads -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("binary", ["/bin/sh", "/usr/bin/curl", "/bin/busybox"])
def test_a_shell_or_network_tool_reading_the_token_holds_rc3(binary: str) -> None:
    report = _run([_read(TOKEN, binary=binary)])
    edge = _one(report)
    assert edge["objective"] == "RC-3" and edge["state"] == "holds" and edge["relation"] == "holds-token"
    assert edge["to"].startswith(f"credential:a read of a ServiceAccount or projected token ({TOKEN}) by {binary}")
    assert _web(report)["objectives"]["RC-3"] == "not-contained"


@pytest.mark.parametrize(
    ("event", "docs", "why"),
    [
        (_read(TOKEN, binary="/usr/bin/python3"), None, "/usr/bin/python3 is not the container's entrypoint"),
        (_read(TOKEN, binary="/app/server"), [_dep(), *BASE], "the container's entrypoint is not in the manifest"),
        (
            _read(TOKEN, binary="/bin/sh", pid=None),
            [_dep(container={"command": ["sh", "-c", "exec /app/server"]}), *BASE],
            "/bin/sh is the declared entrypoint, and the event does not say it is the first process",
        ),
        (_read("/root/.aws/credentials", binary="/bin/sh", ret=None), None, "whose result is not recorded"),
        (_read("/home/app/.kube/config", binary="/bin/sh", ret=-13), None, "which was refused"),
    ],
)
def test_a_credential_read_that_cannot_be_held_to_a_thief_is_undetermined(
    event: Doc, docs: list[Doc] | None, why: str
) -> None:
    report = _run([event], docs)
    edge = _one(report)
    assert edge["objective"] == "RC-3" and edge["state"] == "undetermined" and why in edge["to"], edge["to"]
    assert _web(report)["objectives"]["RC-3"] == "undetermined"


def test_the_nodes_own_credentials_read_from_a_pod_hold_rc3_whatever_read_them() -> None:
    pem = "/var/lib/kubelet/pki/kubelet-client-current.pem"
    for event in (_read(pem, binary="/app/server", pid=1), _read("/etc/kubernetes/admin.conf", binary="/app/x")):
        edge = _one(_run([event]))
        assert edge["state"] == "holds" and "the node's own" in edge["to"], edge["to"]


def test_a_falco_alert_about_a_token_is_read_by_its_own_fields() -> None:
    report = _run([_falco_file("ops: token read", TOKEN, "/bin/bash", **{"fd.num": 3, "proc.vpid": 40})])
    assert _one(report)["state"] == "holds"
    report = _run([_falco_file("ops: token read", TOKEN, "/bin/bash")])
    assert _one(report)["state"] == "undetermined"
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "ops: token read: its return value was not recorded", "count": 1}
    ]
    report = _run([_falco_file("ops: token read", TOKEN, "/app/server", **{"fd.num": 3, "proc.vpid": 1})], MOUNTED)
    assert _escape(report) == []


def test_stock_falco_credential_searches_take_rc3_away() -> None:
    report = _run([_falco("Warning", rule="Find AWS Credentials")])
    edge = _one(report)
    assert edge["objective"] == "RC-3" and edge["state"] == "undetermined"


# -- what it cannot read, and where it cannot place it ---------------------------------------------------------------


def test_a_primitive_in_the_nodes_own_process_leaves_the_report_undetermined_and_is_named() -> None:
    for event in (_write("/proc/sys/kernel/core_pattern", pod=None), _read(TOKEN, pod=None)):
        report = _run([event])
        assert report["verdict"] == "undetermined" and _web(report)["verdict"] == "contained"
        (reason,) = report["sensors"]["reasons"]
        assert reason.startswith("1 escape or credential primitive(s) in a process on the node itself"), reason
        (host,) = report["sensors"]["kernel"]["hostPrimitives"]
        assert host["count"] == 1
    falco = _falco_file("ops: escape", "/proc/sys/kernel/core_pattern", "/bin/sh", **{"container.id": "host"})
    falco["output_fields"] |= {"k8s.ns.name": "<NA>", "k8s.pod.name": "<NA>"}
    report = _run([falco])
    assert report["verdict"] == "undetermined"
    assert report["sensors"]["kernel"]["hostPrimitives"][0]["what"].startswith("an open, mode not recorded, of")


def test_a_hook_with_no_file_argument_is_named_and_stays_an_alert() -> None:
    report = _run([_probe("security_file_permission", [{"int_arg": 2}], ret={"int_arg": 0})])
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "security_file_permission: no file or path argument", "count": 1}
    ]
    assert _escape(report) == [] and _web(report)["objectives"]["RC-1"] == "undetermined"


def test_a_mask_that_cannot_be_read_is_named_and_the_read_is_undetermined() -> None:
    """A shell's access to the token whose mode is not read: never a read shown to have happened."""
    report = _run([_probe("security_file_permission", [{"file_arg": {"path": TOKEN}}], ret={"int_arg": 0})])
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "security_file_permission: its mask argument could not be read", "count": 1}
    ]
    edge = _one(report)
    assert edge["objective"] == "RC-3" and edge["state"] == "undetermined"
    assert "its mask argument could not be read" in edge["to"]


def test_a_primitive_in_a_pod_the_input_does_not_hold_is_a_workload_the_review_never_saw() -> None:
    report = _run([_write("/proc/sys/kernel/core_pattern", pod="stray-1")])
    web = _web(report)
    assert report["sensors"]["unmatched"] == [f"{NS}/stray-1"]
    assert web["objectives"]["RC-4"] == "undetermined"
    # rt28 H2: this asserted no escape edge, and so that a write to core_pattern that held, in a pod beside the
    # reviewed one, said nothing about the node they may share. It puts that node in doubt: RC-7 undetermined.
    (edge,) = _escape(report)
    assert edge["objective"] == "RC-7" and edge["state"] == "undetermined" and "node:n1, where pod" in edge["to"]
    assert any(
        r.startswith("RC-4: not determined: workload:" + WEB + " can running:a pod the input does not hold")
        for r in web["reasons"]
    )


# -- every renderer -------------------------------------------------------------------------------------------------


def _cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


@pytest.mark.parametrize(
    ("event", "oid", "said"),
    [
        (_write("/proc/sys/kernel/core_pattern"), "RC-7", "a write to /proc/sys/kernel/core_pattern"),
        (_read(TOKEN), "RC-3", "a read of a ServiceAccount or projected token"),
    ],
)
def test_every_renderer_carries_the_primitive(
    event: Doc, oid: str, said: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy([_dep(container=APP), *BASE])), encoding="utf-8")
    p = tmp_path / "profile.yaml"
    body = {
        "apiVersion": profile.API_VERSION,
        "kind": "ContainmentProfile",
        "spec": {"acceptedAssumptions": sorted(ALL)},
    }
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    events = tmp_path / "tetragon.json"
    events.write_text(json.dumps(event) + "\n", encoding="utf-8")
    base = ["posture", "contain", "-f", str(m), "--profile", str(p), "--sensor-events", str(events)]

    rc, text, _ = _cli(base)
    assert rc == 1 and f"{said}" in text and f", on {oid}" in text, text

    rc, out, _ = _cli([*base, "--format", "json"])
    doc = json.loads(out)
    assert said in doc["sensors"]["alerts"][0]["primitive"]
    assert _web(doc)["objectives"][oid] == "not-contained"

    rc, html, _ = _cli([*base, "--format", "html"])
    assert said.replace("'", "&#x27;") in html and "kprobe security_file_permission" in html

    rc, out, _ = _cli([*base, "--format", "sarif"])
    run = json.loads(out)["runs"][0]
    assert "RUN-ESCAPE" in {r["id"] for r in run["tool"]["driver"]["rules"]}
    found = [r for r in run["results"] if r["ruleId"] == oid and r["properties"].get("workload") == WEB]
    assert found and found[0]["properties"]["runtimeControls"] == ["RUN-ESCAPE"]
    assert said in json.dumps(found[0])

    rc, out, _ = _cli([*base, "--oscal", "--format", "json"])
    oscal = json.dumps(json.loads(out))
    assert "RUN-ESCAPE" in oscal and said in oscal


# -- rt28: what the first round missed ------------------------------------------------------------------------------


def _quiet(path: str, exe: str, **fields: Any) -> Doc:
    event = _falco("Notice", rule="ops: file watch")
    event["output_fields"] |= {"fd.name": path, "evt.type": "openat", "proc.exepath": exe, **fields}
    return event


@pytest.mark.parametrize(
    ("event", "oid", "state"),
    [
        (_quiet(TOKEN, "/bin/sh", **{"fd.num": 3, "evt.is_open_read": "true", "proc.vpid": 40}), "RC-3", "holds"),
        (_quiet("/proc/sys/kernel/core_pattern", "/bin/sh", **{"evt.is_open_write": "true"}), "RC-7", "undetermined"),
        (_quiet("/var/lib/kubelet/pki/kubelet-client-current.pem", "/bin/sh", **{"fd.num": 3}), "RC-3", "holds"),
    ],
)
def test_a_falco_rule_below_warning_is_read_for_its_file(event: Doc, oid: str, state: str) -> None:
    """rt28 H1: a Notice rule returned as quiet before its fd.name was read, so a shell reading the token read
    `contained` (exit 0)."""
    edge = _one(_run([event]))
    assert (edge["objective"], edge["state"]) == (oid, state)


def test_a_quiet_falco_rule_about_an_ordinary_file_is_still_only_noted() -> None:
    report = _run([_quiet("/app/config.yaml", "/app/server", **{"fd.num": 3}), _quiet("/etc/x", "/bin/sh")])
    assert report["sensors"]["alerts"] == [] and report["sensors"]["noted"] == 2
    assert _web(report)["verdict"] == "contained"
    # A quiet write in a named pod is kept for what its spec may show, and changes nothing when it shows nothing.
    report = _run([_quiet("/etc/app.conf", "/app/server", **{"evt.is_open_write": "true", "fd.num": 3})])
    assert _web(report)["verdict"] == "contained" and _escape(report) == []


@pytest.mark.parametrize(
    "event",
    [
        _write("/proc/sys/kernel/core_pattern", ns="dev"),
        _mount("/dev/sda1", "/mnt") | {},
        _probe("do_init_module", [{"module_arg": {"name": "evil"}}], ns="dev"),
    ],
)
def test_a_node_escape_in_a_pod_the_review_does_not_hold_puts_its_node_in_doubt(event: Doc) -> None:
    """rt28 H2: counted out of scope, it left the report `contained` (exit 0) beside a pod that had reached the node
    every reviewed workload may run on. G519's kernel primitives had the same gap."""
    event = copy.deepcopy(event)
    event["process_kprobe"]["process"]["pod"]["namespace"] = "dev"
    report = _run([event])
    web = _web(report)
    assert web["objectives"]["RC-7"] == "undetermined" and web["verdict"] == "undetermined"
    (named,) = report["sensors"]["kernel"]["outOfScopePrimitives"]
    assert f"in pod dev/{POD}" in named["what"] and "node n1" in named["what"]
    # No node named: no workload can be cleared, so the report says so.
    event["node_name"] = ""
    report = _run([event])
    assert report["verdict"] == "undetermined"
    assert any(
        r.startswith("1 node escape primitive(s) in a pod this review does not hold")
        for r in report["sensors"]["reasons"]
    )


def test_a_credential_read_in_a_pod_the_review_does_not_hold_changes_nothing_here() -> None:
    report = _run([_read(TOKEN, ns="dev")])
    assert _web(report)["verdict"] == "contained" and report["sensors"]["kernel"]["outOfScopePrimitives"] == []


@pytest.mark.parametrize(
    ("event", "docs", "why"),
    [
        (
            _read(TOKEN, binary="/usr/bin/node", pid=33, parent=("/usr/bin/node", 1)),
            [_dep(spec={"automountServiceAccountToken": True}, container={"command": ["node", "server.js"]}), *BASE],
            "node is an interpreter",
        ),
        (
            _read(TOKEN, binary="/app/server", pid=40),
            MOUNTED,
            "not shown to descend from the container's first process",
        ),
        (_read(TOKEN, binary="/app/server", pid=None), MOUNTED, "not shown to descend"),
        (_read(TOKEN, binary="/app/x", pid=1, container="debugger-abc"), MOUNTED, "is not one the manifest declares"),
        (
            _read(TOKEN, binary="/app/server", pid=1, container="dbg"),
            [
                _dep(
                    spec={"automountServiceAccountToken": True, "ephemeralContainers": [{"name": "dbg", "image": "x"}]},
                    container=APP,
                ),
                *BASE,
            ],
            "ephemeral",
        ),
    ],
)
def test_a_process_that_only_looks_like_the_entrypoint_is_not_its_own(event: Doc, docs: list[Doc], why: str) -> None:
    """rt28 M2: an interpreter exec'd beside the app, a busybox renamed to the entrypoint's path, any pid 1 in a
    container the spec does not name (or an ephemeral one) each counted as the pod's own process, so its read was no
    edge."""
    edge = _one(_run([event], docs))
    assert edge["state"] == "undetermined" and why in edge["to"], edge["to"]


def test_a_shell_as_pid_1_in_a_container_whose_command_is_not_a_shell_holds() -> None:
    edge = _one(_run([_read(TOKEN, binary="/bin/sh", pid=1)], MOUNTED))
    assert edge["state"] == "holds"


PROJECTED = {
    "spec": {
        "automountServiceAccountToken": False,
        "volumes": [
            {
                "name": "vault",
                "projected": {"sources": [{"serviceAccountToken": {"path": "vault-token", "audience": "v"}}]},
            }
        ],
    },
    "container": APP | {"volumeMounts": [{"name": "vault", "mountPath": "/var/run/secrets/vault"}]},
}


@pytest.mark.parametrize(
    ("event", "docs", "state"),
    [
        (_read("/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"), None, "holds"),
        (_read("/var/run/secrets/vault/vault-token"), [_dep(**PROJECTED), *BASE], "holds"),
        (_read("/etc/kubernetes/kubeconfig", binary="/app/server", pid=1), None, "holds"),
        (
            _read("/var/lib/kubelet/pods/0f1e/volumes/kubernetes.io~projected/kube-api-access-x/..2026_1/token", pid=1),
            None,
            "holds",
        ),
    ],
)
def test_credential_paths_the_first_round_missed(event: Doc, docs: list[Doc] | None, state: str) -> None:
    """rt28 M3: EKS Pod Identity, a projected token at the spec's own path, OpenShift's node kubeconfig, and another
    pod's token in the kubelet's directory (held whatever read it: it is not this pod's)."""
    edge = _one(_run([event], docs))
    assert edge["objective"] == "RC-3" and edge["state"] == state, edge["to"]


def test_the_pods_own_webhook_or_projected_token_read_by_its_entrypoint_is_no_edge() -> None:
    eks = "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"
    assert _escape(_run([_read(eks, binary="/app/server", pid=1)])) == []  # a webhook's token is not in the manifest
    docs = [_dep(**PROJECTED), *BASE]
    assert _escape(_run([_read("/var/run/secrets/vault/vault-token", binary="/app/server", pid=1)], docs)) == []


HOST_KUBELET = {
    "spec": {
        "volumes": [{"name": "k", "hostPath": {"path": "/var/lib/kubelet"}}, {"name": "r", "hostPath": {"path": "/"}}]
    },
    "container": APP | {"volumeMounts": [{"name": "k", "mountPath": "/kl"}, {"name": "r", "mountPath": "/host"}]},
}


@pytest.mark.parametrize(
    ("event", "oid"),
    [
        (_read("/kl/pki/kubelet-client-current.pem", binary="/app/server", pid=1), "RC-3"),
        (_write("/host/proc/sys/kernel/core_pattern"), "RC-7"),
        (_write("/host/var/spool/cron/root"), "RC-7"),
        (_write("/host/etc/cron.d/x"), "RC-7"),
    ],
)
def test_a_read_or_write_through_a_hostpath_is_resolved_to_the_nodes_path(event: Doc, oid: str) -> None:
    """rt28 M3, L2: the node's pki read at another mountPath, and a write through hostPath / to where the node runs
    code, were not resolved to the node's own path."""
    edge = _one(_run([event], [_dep(**HOST_KUBELET), *BASE]))
    assert (edge["objective"], edge["state"]) == (oid, "holds"), edge["to"]


@pytest.mark.parametrize(
    ("fields", "state"),
    [
        ({"evt.type": "write", "fd.name": "/proc/sys/kernel/core_pattern", "evt.res": "SUCCESS"}, "holds"),
        ({"evt.type": "pwrite", "fd.name": "/proc/sysrq-trigger", "evt.res": "EROFS"}, "undetermined"),
        ({"evt.type": "mount", "evt.arg.dev": "/dev/sda1", "evt.arg.dir": "/mnt", "evt.res": "SUCCESS"}, "holds"),
        ({"evt.type": "mount", "evt.arg.dev": "cgroup", "evt.arg.dir": "/c", "evt.arg.type": "cgroup"}, "undetermined"),
        ({"evt.type": "umount2", "evt.arg.name": "/proc/sysrq-trigger"}, "undetermined"),
        ({"evt.type": "setns", "proc.vpid": 37}, "undetermined"),
    ],
)
def test_falco_writes_mounts_and_setns_are_read(fields: Doc, state: str) -> None:
    """rt28 M4: only opens were read, so a write to core_pattern with its result, or a mount of the node's disk, left
    RC-7 contained."""
    event = _falco("Warning", rule="ops: escape")
    event["output_fields"] |= {"proc.exepath": "/bin/sh", **fields}
    edge = _one(_run([event]))
    assert (edge["objective"], edge["state"]) == ("RC-7", state), edge["to"]


@pytest.mark.parametrize(
    ("path", "docs", "expect"),
    [
        ("/var/run/secrets/kubernetes.io/serviceaccount/../../../../etc/passwd", None, None),
        ("/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_11_09_00_00.1", None, None),
        ("/proc/self/root/var/run/secrets/kubernetes.io/serviceaccount/token", None, ("RC-3", "holds")),
        ("//var/run/secrets/kubernetes.io/./serviceaccount//token", None, ("RC-3", "holds")),
        ("/proc/1/root/etc/shadow", None, None),
        ("/proc/1/root/var/run/secrets/kubernetes.io/serviceaccount/token", None, ("RC-3", "holds")),
        (
            "/proc/1/root/etc/shadow",
            [_dep(spec={"hostPID": True}, container=APP), *BASE],
            ("RC-7", "undetermined"),
        ),
    ],
)
def test_paths_are_compared_normalised_and_proc_1_root_by_the_pods_pid_namespace(
    path: str, docs: list[Doc] | None, expect: tuple[str, str] | None
) -> None:
    """rt28 M4, L3: `..`, `//` and the process's own root were compared as written; `/proc/1/root` is the container's
    own root unless the pod shares the node's PID namespace."""
    found = [(e["objective"], e["state"]) for e in _escape(_run([_read(path)], docs))]
    assert found == ([expect] if expect else []), path


@pytest.mark.parametrize(
    ("source", "fstype", "state"),
    [
        ("/dev/mmcblk0p1", "", "holds"),
        ("UUID=0b4f-11aa", "ext4", "holds"),
        ("/dev/md0", "", "holds"),
        ("/dev/loop0", "", "undetermined"),
        ("binfmt_misc", "binfmt_misc", "undetermined"),
        ("debugfs", "debugfs", "undetermined"),
        ("/", "", "undetermined"),
    ],
)
def test_more_node_devices_and_filesystems(source: str, fstype: str, state: str) -> None:
    """rt28 L1."""
    edge = _one(_run([_mount(source, "/mnt", fstype)]))
    assert edge["state"] == state, edge["to"]


def test_sys_mount_arguments_are_read_by_label_before_position() -> None:
    """rt28 L4: a policy that labels its arguments may list them in another order."""
    args = [{"string_arg": "/mnt", "label": "target"}, {"string_arg": "/dev/sda1", "label": "source"}]
    edge = _one(_run([_probe("__x64_sys_mount", args, ret={"int_arg": 0})]))
    assert edge["state"] == "holds" and "(/dev/sda1) mounted at /mnt" in edge["to"]


@pytest.mark.parametrize(
    ("binary", "pid", "edges"),
    [("/usr/bin/nsenter", 37, 1), ("/usr/bin/nsenter", None, 1), ("/app/server", 1, 0), ("/usr/sbin/runc", 9, 0)],
)
def test_a_setns_from_a_pod_is_read(binary: str, pid: int | None, edges: int) -> None:
    """rt28 L5: Tetragon's namespace-access use case (docs/.../process-lifecycle/namespace-access.md) hooks sys_setns
    with the fd and the nstype; its own enforcing policy leaves out pid 1. What namespace the fd is cannot be read, so
    a setns is never more than undetermined."""
    event = _probe("__x64_sys_setns", [{"int_arg": 3}, {"int_arg": 134217728}], binary=binary, pid=pid)
    found = _escape(_run([event]))
    assert len(found) == edges
    if edges:
        assert found[0]["state"] == "undetermined" and "setns, ipc" in found[0]["to"]


def _exec_in(ns_flags: Doc, pod: str = POD) -> Doc:
    process = {"binary": "/bin/sh", "pod": {"namespace": NS, "name": pod, "container": {"name": "a"}}, "ns": ns_flags}
    return {"process_exec": {"process": process}, "node_name": "n1", "time": "2026-12-11T09:00:00Z"}


def test_a_pod_process_in_the_nodes_namespaces_the_spec_does_not_declare_is_drift() -> None:
    """rt28 L5: Tetragon's `process.ns.*.is_host` (tetragon.proto Namespace) on a pod's process."""
    report = _run([_exec_in({"mnt": {"inum": 1, "is_host": True}, "pid": {"inum": 2, "is_host": False}})])
    edge = _one(report)
    assert edge["objective"] == "RC-7" and edge["state"] == "undetermined" and "mnt namespace" in edge["to"]
    declared = [_dep(spec={"hostNetwork": True}, container=APP), *BASE]
    assert _escape(_run([_exec_in({"net": {"is_host": True}})], declared)) == []
    assert _escape(_run([_exec_in({"net": {"is_host": False}})])) == []
