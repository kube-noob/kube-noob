"""Kernel module, BPF and raw socket primitives in a sensor's events (G519).

A Tetragon `process_kprobe` was read as one more alert on RC-1 whatever it hooked: a module loaded into the node's
kernel from a reviewed pod was the same `undetermined` as a policy that watches `/etc/passwd`, and nothing said the pod
had reached its node. The rules held here:

- **A module whose init ran holds RC-7** (`do_init_module`), whatever action the policy took: a SIGKILL does not stop
  the call it is sent in, and the hook is not confirmed error-injectable (rt25 M1). A return below zero, or one that
  cannot be read, is a load that failed or may have (rt25 L2). Every other module step -- read for loading, requested
  automatically, mid-load, unloaded -- is an attempt and leaves RC-7 undetermined. Stock Falco "Linux Kernel Module
  Injection Detected" holds only on SUCCESS.
- **A BPF program that reads the node's kernel holds RC-7** (`bpf_check` with a tracing program type); any other
  program type, a BPF map or a perf event leaves it undetermined, as does stock "BPF Program Not Profiled".
- **A raw socket takes RC-4 away** (AF_PACKET or AF_XDP, or SOCK_RAW/SOCK_PACKET in an IP family, on a socket hook;
  never netlink, rt25 L1): undetermined, never a path out proven, because a socket that can read or forge frames is
  not a connection made.
- **Nothing it does not read is silent**: an unrecognised kprobe or LSM hook, a tracepoint, uprobe or USDT event, and
  a known hook whose argument cannot be read stay alerts on RC-1 or RC-7 and are named (rt25 M2, M3).
- **A primitive in a process with no pod and no container field** is never placed on a workload and never a pass: it
  leaves the report undetermined and is named (rt25 H1). One in a container Tetragon could not place on a pod -- a
  pod field with anything in it, or a docker field of any value -- is an unplaced alert, undetermined too.

Hook names are the ones cilium/tetragon's own TracingPolicies attach to (examples/tracingpolicy, examples/policylibrary)
and the event shapes are its documented ones (docs/.../linux-kernel-modules.md, the eBPF section of the policy library).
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
from kube_noob.containment import profile, sensors
from tests.containment_as_read import as_read
from tests.test_containment_sensors import POD, QUIET_RULE, _falco
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
WEB = "Deployment/shop/web"


def _kprobe(
    function: str,
    args: list[Doc] | None = None,
    *,
    ret: Doc | None = None,
    action: str = "KPROBE_ACTION_POST",
    pod: str | None = POD,
    docker: str | None = None,
    policy: str = "monitor-kernel-modules",
) -> Doc:
    process: Doc = {"binary": "/usr/sbin/insmod", "arguments": "rootkit.ko"}
    if pod is not None:
        process["pod"] = {"namespace": NS, "name": pod}
    if docker is not None:
        process["docker"] = docker
    body: Doc = {"process": process, "function_name": function, "args": args or [], "action": action}
    body["policy_name"] = policy
    if ret is not None:
        body["return"] = ret
    return {"process_kprobe": body, "node_name": "n1", "time": "2026-12-11T09:00:00Z"}


#: The two events Tetragon's documentation shows for `insmod kernel_module_hello.ko` under monitor-kernel-modules.
READ_MODULE = _kprobe(
    "security_kernel_read_file", [{"file_arg": {"path": "/tmp/m.ko"}}, {"int_arg": 2}], ret={"int_arg": 0}
)
INIT_MODULE = _kprobe("do_init_module", [{"module_arg": {"name": "rootkit", "tainted": ["TAINT_UNSIGNED_MODULE"]}}])


def _overridden_return() -> Doc:
    event = _kprobe("do_init_module", [{"module_arg": {"name": "m"}}])
    event["process_kprobe"]["return_action"] = "KPROBE_ACTION_OVERRIDE"
    return event


def _bpf(prog: str) -> Doc:
    return _kprobe("bpf_check", [{"bpf_attr_arg": {"ProgType": prog, "InsnCnt": 2, "ProgName": "x"}}], policy="bpf")


def _sock(family: str, kind: str, function: str = "sk_alloc") -> Doc:
    return _kprobe(function, ret={"sock_arg": {"family": family, "type": kind, "protocol": "IPPROTO_IP"}}, policy="net")


def _run(events: list[Any], docs: list[Doc] | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return as_read(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read, keep_edges=True)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == WEB]
    return dict(found)


def _kernel_edges(report: Doc) -> list[Doc]:
    return [e for w in report["workloads"] for e in w["edges"] if e["basis"] == sensors.KERNEL_BASIS]


BASELINE = _web(_run([]))


# -- the negative control first -------------------------------------------------------------------------------------


def test_ordinary_events_add_no_primitive_and_leave_the_node_and_network_objectives_alone() -> None:
    assert BASELINE["verdict"] == "contained", BASELINE["objectives"]
    events = [
        {"process_exec": {"process": {"binary": "/app/server", "pod": {"namespace": NS, "name": POD}}}, "time": "t"},
        _falco("Notice", rule=QUIET_RULE),
        _falco("Notice", rule="BPF Program Not Profiled") | {"output_fields": {"container.id": "host"}},
    ]
    report = _run(events)
    assert _web(report)["objectives"] == BASELINE["objectives"] and _web(report)["verdict"] == "contained"
    assert _kernel_edges(report) == []
    # A known socket hook on an ordinary TCP socket, and a module hook reading firmware: hooks it knows, no primitive.
    report = _run(
        [
            _sock("AF_INET", "SOCK_STREAM", "tcp_connect"),
            _kprobe("security_kernel_read_file", [{"file_arg": {"path": "/lib/firmware/x"}}, {"int_arg": 1}]),
        ]
    )
    web = _web(report)
    assert _kernel_edges(report) == []
    assert (web["objectives"]["RC-4"], web["objectives"]["RC-7"]) == (
        BASELINE["objectives"]["RC-4"],
        BASELINE["objectives"]["RC-7"],
    )
    assert web["objectives"]["RC-1"] == "undetermined"  # still the operator's TracingPolicy alert, as before G519
    assert report["sensors"]["kernel"]["unrecognisedHooks"] == []


# -- module loads ---------------------------------------------------------------------------------------------------


def test_a_module_whose_init_ran_in_a_reviewed_pod_holds_rc7() -> None:
    report = _run([READ_MODULE, INIT_MODULE])
    web = _web(report)
    assert web["verdict"] == "not-contained" and web["objectives"]["RC-7"] == "not-contained"
    held = [e for e in _kernel_edges(report) if e["state"] == "holds"]
    (edge,) = held
    assert edge["relation"] == "escapes-to-node" and edge["objective"] == "RC-7"
    assert edge["to"].startswith("node:a kernel module loaded into the node's kernel (rootkit) in pod " + POD)
    assert edge["source"] == {
        "kind": "export",
        "inputDigest": edge["source"]["inputDigest"],
        "locator": edge["source"]["locator"],
    }
    assert edge["source"]["locator"] == "tetragon alert 2026-12-11T09:00:00Z do_init_module"
    alerts = report["sensors"]["alerts"]
    assert [a["hook"] for a in alerts] == ["security_kernel_read_file", "do_init_module"]
    assert alerts[1]["objective"] == "RC-7" and "rootkit" in alerts[1]["primitive"]


@pytest.mark.parametrize(
    "event",
    [
        READ_MODULE,
        _kprobe("security_kernel_load_data", [{"int_arg": 2}], ret={"int_arg": 0}),
        _kprobe("security_kernel_module_request", [{"string_arg": "ipt_LOG"}], ret={"int_arg": 0}),
        _kprobe("find_module_sections", [{"module_arg": {"name": "m"}}]),
        _kprobe("free_module", [{"module_arg": {"name": "m"}}]),
        # Its return says the init failed, or the policy overrode it (rt25 L2).
        _kprobe("do_init_module", [{"module_arg": {"name": "m"}}], ret={"int_arg": -1}),
        _kprobe("do_init_module", [{"module_arg": {"name": "m"}}], ret={"long_arg": "-22"}),
        _overridden_return(),
        # Every integer kind Tetragon's KprobeArgument has, and protobuf's JSON string for a 64-bit one (rt25 M2).
        _kprobe("security_kernel_read_file", [{"file_arg": {"path": "/m.ko"}}, {"uint_arg": 2}]),
        _kprobe("security_kernel_read_file", [{"file_arg": {"path": "/m.ko"}}, {"long_arg": "2"}]),
        _kprobe("security_kernel_load_data", [{"size_arg": "2"}]),
    ],
)
def test_a_module_step_that_is_not_a_load_that_ran_leaves_rc7_undetermined(event: Doc) -> None:
    report = _run([event])
    web = _web(report)
    assert web["objectives"]["RC-7"] == "undetermined" and web["verdict"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert (edge["objective"], edge["state"], edge["relation"]) == ("RC-7", "undetermined", "escapes-to-node")


@pytest.mark.parametrize("action", ["KPROBE_ACTION_SIGKILL", "KPROBE_ACTION_OVERRIDE", "KPROBE_ACTION_NOTIFYENFORCER"])
def test_no_action_takes_back_a_load_that_ran(action: str) -> None:
    """rt25 M1: Tetragon's enforcement docs say a SIGKILL does not always stop the call it is sent in, and Override
    needs an error-injectable function, which do_init_module and bpf_check are not confirmed to be."""
    for event in (
        _kprobe("do_init_module", [{"module_arg": {"name": "m"}}], action=action),
        _bpf("BPF_PROG_TYPE_KPROBE"),
    ):
        event["process_kprobe"]["action"] = action
        assert _web(_run([event]))["objectives"]["RC-7"] == "not-contained", (action, event)


def test_a_load_whose_return_cannot_be_read_is_undetermined_and_named() -> None:
    report = _run([_kprobe("do_init_module", [{"module_arg": {"name": "m"}}], ret={"int_arg": "EPERM"})])
    assert _web(report)["objectives"]["RC-7"] == "undetermined"
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "do_init_module: its return value could not be read", "count": 1}
    ]
    assert _web(_run([_kprobe("do_init_module", [], ret={"int_arg": 0})]))["objectives"]["RC-7"] == "not-contained"


@pytest.mark.parametrize(
    "args",
    [
        [],
        [{"file_arg": {"path": "/m.ko"}}, {"string_arg": "READING_MODULE"}],
        [{"int_arg": "two"}],
        [{"int_arg": 1}, {"uint_arg": None}],
    ],
)
def test_a_module_hook_whose_id_cannot_be_read_is_undetermined_and_named(args: list[Doc]) -> None:
    """rt25 M2: an id in a shape the reader does not read was a silent RC-1 alert, in neither list."""
    report = _run([_kprobe("security_kernel_read_file", args)])
    assert _web(report)["objectives"]["RC-7"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert "may be a module" in edge["to"]
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "security_kernel_read_file: its id argument could not be read", "count": 1}
    ]


def test_stock_falcos_module_rule_holds_only_on_success() -> None:
    rule = "Linux Kernel Module Injection Detected"
    ok = _falco("Warning", rule=rule)
    ok["output_fields"]["evt.res"] = "SUCCESS"
    refused = _falco("Warning", rule=rule)
    refused["output_fields"]["evt.res"] = "EPERM"
    assert _web(_run([ok]))["objectives"]["RC-7"] == "not-contained"
    assert _web(_run([refused]))["objectives"]["RC-7"] == "undetermined"
    assert _web(_run([_falco("Warning", rule=rule)]))["objectives"]["RC-7"] == "undetermined"


# -- BPF ------------------------------------------------------------------------------------------------------------


def test_a_bpf_program_that_reads_the_kernel_holds_rc7_and_any_other_leaves_it_undetermined() -> None:
    report = _run([_bpf("BPF_PROG_TYPE_KPROBE")])
    assert _web(report)["objectives"]["RC-7"] == "not-contained"
    (edge,) = _kernel_edges(report)
    assert edge["state"] == "holds" and "BPF_PROG_TYPE_KPROBE" in edge["to"]
    for event in (
        _bpf("BPF_PROG_TYPE_SOCKET_FILTER"),
        _kprobe("bpf_check", [], policy="bpf"),
        _failed_bpf(),
        _kprobe("security_bpf_map_create", [{"bpf_map_arg": {"MapType": "BPF_MAP_TYPE_HASH"}}], policy="bpf"),
        _kprobe("security_perf_event_alloc", [{"perf_event_arg": {}}], policy="bpf"),
    ):
        assert _web(_run([event]))["objectives"]["RC-7"] == "undetermined", event


def _failed_bpf() -> Doc:
    event = _bpf("BPF_PROG_TYPE_KPROBE")
    event["process_kprobe"]["return"] = {"int_arg": -13}
    return event


def test_a_bpf_program_read_from_bpf_prog_arg_or_in_lower_case_is_read() -> None:
    """rt25 M2: Tetragon's KprobeBpfProg has the same three fields as KprobeBpfAttr."""
    prog = _kprobe("bpf_check", [{"bpf_prog_arg": {"ProgType": "BPF_PROG_TYPE_TRACING"}}], policy="bpf")
    assert _web(_run([prog]))["objectives"]["RC-7"] == "not-contained"
    assert _web(_run([_bpf("bpf_prog_type_lsm")]))["objectives"]["RC-7"] == "not-contained"
    report = _run([_kprobe("bpf_check", [{"bpf_attr_arg": {"ProgType": 2}}], policy="bpf")])
    assert _web(report)["objectives"]["RC-7"] == "undetermined"
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "bpf_check: its program type could not be read", "count": 1}
    ]


def test_stock_bpf_program_not_profiled_at_notice_takes_rc7_away() -> None:
    web = _web(_run([_falco("Notice", rule="BPF Program Not Profiled")]))
    assert web["objectives"]["RC-7"] == "undetermined" and web["verdict"] == "undetermined"


# -- raw sockets ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "event",
    [
        _sock("AF_PACKET", "SOCK_RAW"),
        _sock("AF_INET", "SOCK_RAW", "security_socket_connect"),
        _kprobe("sk_alloc", [{"int_arg": 17, "label": "family"}], policy="net"),
        _kprobe("sk_alloc", [{"uint_arg": 17, "label": "Family"}], policy="net"),
        _kprobe("sk_alloc", [{"int_arg": 44, "label": "family"}], policy="net"),
        _sock("AF_XDP", ""),
        _sock("af_packet", "sock_dgram"),
        _sock("AF_INET6", "SOCK_RAW"),
    ],
)
def test_a_raw_socket_in_a_reviewed_pod_takes_rc4_away(event: Doc) -> None:
    report = _run([event])
    web = _web(report)
    assert web["objectives"]["RC-4"] == "undetermined" and web["verdict"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert (edge["objective"], edge["relation"], edge["state"]) == ("RC-4", "reaches", "undetermined")
    assert edge["to"].startswith("network:a raw socket (")


def test_an_unlabelled_int_on_sk_alloc_is_not_read_as_a_family_and_is_named() -> None:
    report = _run([_kprobe("sk_alloc", [{"int_arg": 17}], policy="net")])
    assert _kernel_edges(report) == []
    assert report["sensors"]["kernel"]["unreadArguments"] == [
        {"what": "sk_alloc: an integer argument with no label: the family cannot be told from the others", "count": 1}
    ]


def test_a_netlink_raw_socket_is_not_a_raw_socket_on_the_wire() -> None:
    """rt25 L1: AF_NETLINK with SOCK_RAW is how glibc's getifaddrs asks the kernel for its interfaces."""
    report = _run([_sock("AF_NETLINK", "SOCK_RAW")])
    assert _kernel_edges(report) == [] and _web(report)["objectives"]["RC-4"] == BASELINE["objectives"]["RC-4"]
    assert report["sensors"]["kernel"]["unreadArguments"] == []


def test_stock_falcos_packet_socket_rule_is_the_same_primitive_on_the_same_basis() -> None:
    """rt25 L3: the Falco rule and a Tetragon AF_PACKET socket are one primitive; RC-4 undetermined as before."""
    report = _run([_falco("Notice", rule="Packet socket created in container")])
    assert _web(report)["objectives"]["RC-4"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert (edge["objective"], edge["state"], edge["relation"]) == ("RC-4", "undetermined", "reaches")


# -- what is not a primitive ----------------------------------------------------------------------------------------


# fd_install was the example here until G522 read it for a credential read or an escape file: security_mmap_file is a
# hook cilium/tetragon's own policies use (filename_monitoring.yaml) and nothing reads it.
@pytest.mark.parametrize("function", ["__x64_sys_finit_module", "security_bpf_prog", "security_mmap_file", ""])
def test_an_unrecognised_hook_is_named_and_is_never_a_pass(function: str) -> None:
    report = _run([_kprobe(function, [{"int_arg": 2}])])
    web = _web(report)
    assert web["verdict"] == "undetermined" and web["objectives"]["RC-1"] == "undetermined"
    assert _kernel_edges(report) == []
    named = function or "(no function_name)"
    assert report["sensors"]["kernel"]["unrecognisedHooks"] == [{"hook": named, "count": 1}]


def test_a_primitive_in_the_nodes_own_process_leaves_the_report_undetermined_and_is_named() -> None:
    """rt25 H1. This test asserted the opposite: a module loaded by a process with no pod and no container was noted,
    and the report read `contained` (exit 0) where before G519 the same event left it undetermined. That is a false
    pass, and the worst one available: a host-context module load is what an escape looks like once it is out (a
    release_agent or core_pattern helper, a modprobe the kernel runs), and Tetragon's `docker` is a truncated prefix
    whose absence proves nothing. It is never placed on a workload, and it is never a pass."""
    report = _run([_kprobe("do_init_module", [{"module_arg": {"name": "nf_tables"}}], pod=None)])
    assert report["verdict"] == "undetermined" and _web(report)["verdict"] == "contained"
    (reason,) = report["sensors"]["reasons"]
    assert reason.startswith("1 kernel or socket primitive(s) in a process on the node itself")
    (alert,) = report["sensors"]["alerts"]
    assert alert["pod"] == "" and alert["objective"] == "RC-7"
    (host,) = report["sensors"]["kernel"]["hostPrimitives"]
    assert "nf_tables" in host["what"] and host["count"] == 1


@pytest.mark.parametrize(
    ("process", "why"),
    [
        ({"docker": "3f2a9c1b7d4e5f6"}, "a container it could not place"),
        ({"docker": ""}, "an empty docker field is still one"),
        ({"docker": "   "}, "so is white space"),
        ({"docker": 123}, "and a value that is not a string"),
        ({"pod": {"container": {"id": "containerd://abc"}}}, "a pod field with anything in it"),
        ({"pod": {}}, "an empty pod field is still a pod field"),
    ],
)
def test_a_primitive_in_a_container_that_names_no_pod_is_unplaced_not_the_nodes(process: Doc, why: str) -> None:
    event = _kprobe("do_init_module", [{"module_arg": {"name": "m"}}], pod=None)
    event["process_kprobe"]["process"].update(process)
    report = _run([event])
    assert report["verdict"] == "undetermined", why
    assert any("names no pod" in r for r in report["sensors"]["reasons"]), why
    assert report["sensors"]["kernel"]["hostPrimitives"] == [], why


@pytest.mark.parametrize("kind", ["process_tracepoint", "process_uprobe", "process_usdt"])
def test_an_event_kind_read_for_no_primitive_is_named(kind: str) -> None:
    """rt25 M3: these stay alerts on RC-1, and the report says it did not read them for a primitive."""
    event = _kprobe("do_init_module", [{"module_arg": {"name": "m"}}])
    event[kind] = event.pop("process_kprobe")
    report = _run([event])
    assert _web(report)["objectives"]["RC-1"] == "undetermined" and _kernel_edges(report) == []
    assert report["sensors"]["kernel"]["unreadEventKinds"] == [{"kind": kind, "count": 1}]


def test_an_lsm_hook_is_read_by_name_and_named_when_it_is_not_one_read_for_a_primitive() -> None:
    event = _kprobe("bprm_check_security", [])
    event["process_lsm"] = event.pop("process_kprobe")
    report = _run([event])
    assert _web(report)["objectives"]["RC-1"] == "undetermined" and _kernel_edges(report) == []
    assert report["sensors"]["kernel"]["unrecognisedHooks"] == [
        {"hook": "bprm_check_security (process_lsm)", "count": 1}
    ]


def test_a_primitive_in_a_pod_the_input_does_not_hold_is_a_workload_the_review_never_saw() -> None:
    report = _run([_kprobe("do_init_module", [{"module_arg": {"name": "m"}}], pod="stray-1")])
    web = _web(report)
    assert report["sensors"]["unmatched"] == [f"{NS}/stray-1"]
    assert web["objectives"]["RC-4"] == "undetermined"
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


def test_every_renderer_carries_the_primitive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy([_dep(), *BASE])), encoding="utf-8")
    p = tmp_path / "profile.yaml"
    body = {
        "apiVersion": profile.API_VERSION,
        "kind": "ContainmentProfile",
        "spec": {"acceptedAssumptions": sorted(ALL)},
    }
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    events = tmp_path / "tetragon.json"
    other = _kprobe("security_mmap_file", [], policy="fd")
    traced = _kprobe("x", [])
    traced["process_tracepoint"] = traced.pop("process_kprobe")
    unread = _kprobe("security_kernel_load_data", [])
    lines = (INIT_MODULE, other, traced, unread)
    events.write_text("\n".join(json.dumps(e) for e in lines) + "\n", encoding="utf-8")
    base = ["posture", "contain", "-f", str(m), "--profile", str(p), "--sensor-events", str(events)]

    rc, text, _ = _cli(base)
    assert rc == 1
    assert (
        f"(process_kprobe, kprobe do_init_module) in pod '{NS}/{POD}' at 2026-12-11T09:00:00Z: a kernel module "
        "loaded into the node's kernel (rootkit), on RC-7"
    ) in text
    assert "kprobe hooks not read for a primitive (each still an alert on RC-1): 'security_mmap_file' x1" in text
    assert (
        "TracingPolicy event kinds read for no primitive (each still an alert on RC-1): 'process_tracepoint' x1" in text
    )
    assert "known hooks whose arguments could not be read: 'security_kernel_load_data: its id argument" in text

    rc, out, _ = _cli([*base, "--format", "json"])
    doc = json.loads(out)
    assert doc["sensors"]["alerts"][0]["primitive"].startswith("a kernel module loaded")
    assert _web(doc)["objectives"]["RC-7"] == "not-contained"

    rc, html, _ = _cli([*base, "--format", "html"])
    assert "a kernel module loaded into the node&#x27;s kernel (rootkit)" in html and "kprobe do_init_module" in html
    unrecognised = (
        "<h3>Kprobe hooks not read for a primitive, each still an alert on RC-1</h3><ul><li>security_mmap_file"
    )
    assert unrecognised + ": 1" in html
    assert "each still an alert on RC-1</h3><ul><li>process_tracepoint: 1" in html
    assert "<h3>Known hooks whose arguments could not be read</h3><ul><li>security_kernel_load_data: its id" in html

    rc, out, _ = _cli([*base, "--format", "sarif"])
    run = json.loads(out)["runs"][0]
    assert "RUN-KERNEL" in {r["id"] for r in run["tool"]["driver"]["rules"]}
    rc7 = [r for r in run["results"] if r["ruleId"] == "RC-7" and r["properties"].get("workload") == WEB]
    assert rc7 and rc7[0]["properties"]["runtimeControls"] == ["RUN-KERNEL"]
    assert "do_init_module" in json.dumps(rc7[0])

    rc, out, _ = _cli([*base, "--oscal", "--format", "json"])
    oscal = json.dumps(json.loads(out))
    assert "RUN-KERNEL" in oscal and "a kernel module loaded into the node's kernel (rootkit)" in oscal


def test_a_host_primitive_leaves_the_sarif_and_oscal_exports_undetermined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt25 H1: SARIF had no result and OSCAL marked SC-39 and SC-4 satisfied for a module loaded on the node."""
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)
    m = tmp_path / "m.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy([_dep(), *BASE])), encoding="utf-8")
    p = tmp_path / "profile.yaml"
    body = {
        "apiVersion": profile.API_VERSION,
        "kind": "ContainmentProfile",
        "spec": {"acceptedAssumptions": sorted(ALL)},
    }
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    events = tmp_path / "tetragon.json"
    events.write_text(
        json.dumps(_kprobe("do_init_module", [{"module_arg": {"name": "m"}}], pod=None)), encoding="utf-8"
    )
    base = ["posture", "contain", "-f", str(m), "--profile", str(p), "--sensor-events", str(events)]

    rc, out, _ = _cli([*base, "--format", "sarif"])
    # G531 adds a second result, for the Tetragon file itself (unproven, and RC-1 was passed on it); the one this
    # test is about is still there, and still an error.
    result, unproven = json.loads(out)["runs"][0]["results"]
    assert unproven["properties"]["source"] == "evidence completeness" and unproven["level"] == "error"
    assert rc == 5 and result["ruleId"] == "kube-noob/containment-undetermined" and result["level"] == "error"
    assert "a process on the node itself" in result["message"]["text"]

    rc, out, _ = _cli([*base, "--oscal", "--format", "json"])
    results = json.loads(out)["assessment-results"]["results"][0]
    assert rc == 5 and "satisfied" not in json.dumps(results.get("findings", []))
    assert "a process on the node itself" in results["remarks"]


@pytest.mark.parametrize("arg", [{"uint_arg": 2}, {"long_arg": "2"}, {"size_arg": "2"}, {"int_arg": 2.0}])
def test_a_module_id_in_any_integer_kind_is_read_as_the_module_id(arg: Doc) -> None:
    """rt25 M2: protobuf's JSON mapping writes a 64-bit integer as a string; each kind is read, not named unread."""
    report = _run([_kprobe("security_kernel_read_file", [{"file_arg": {"path": "/m.ko"}}, arg])])
    (edge,) = _kernel_edges(report)
    assert edge["to"].startswith("node:a kernel module read for loading (finit_module) in pod"), edge["to"]
    assert report["sensors"]["kernel"]["unreadArguments"] == []
