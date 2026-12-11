"""Kernel module, BPF and raw socket primitives in a sensor's events (G519).

A Tetragon `process_kprobe` was read as one more alert on RC-1 whatever it hooked: a module loaded into the node's
kernel from a reviewed pod was the same `undetermined` as a policy that watches `/etc/passwd`, and nothing said the pod
had reached its node. The rules held here:

- **A module whose init ran holds RC-7** (`do_init_module`): the pod put code into the node's kernel. Every other
  module step -- read for loading, requested automatically, mid-load, unloaded, or one the policy stopped -- is an
  attempt and leaves RC-7 undetermined. Stock Falco "Linux Kernel Module Injection Detected" holds only on SUCCESS.
- **A BPF program that reads the node's kernel holds RC-7** (`bpf_check` with a tracing program type); any other
  program type, a BPF map or a perf event leaves it undetermined, as does stock "BPF Program Not Profiled".
- **A raw socket takes RC-4 away** (AF_PACKET, SOCK_RAW, SOCK_PACKET on a socket hook): undetermined, never a path out
  proven, because a socket that can read or forge frames is not a connection made.
- **An unrecognised hook is not a pass and not a primitive**: it stays an alert on RC-1, and is named.
- **A primitive in the node's own process** (no pod, no container) is noted and named, never placed on a workload; one
  in a container Tetragon could not place on a pod stays an unplaced alert, which leaves the report undetermined.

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
from kube_noob.containment import assess, profile, sensors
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


def _bpf(prog: str) -> Doc:
    return _kprobe("bpf_check", [{"bpf_attr_arg": {"ProgType": prog, "InsnCnt": 2, "ProgName": "x"}}], policy="bpf")


def _sock(family: str, kind: str, function: str = "sk_alloc") -> Doc:
    return _kprobe(function, ret={"sock_arg": {"family": family, "type": kind, "protocol": "IPPROTO_IP"}}, policy="net")


def _run(events: list[Any], docs: list[Doc] | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events)
    given = copy.deepcopy(docs if docs is not None else [_dep(), *BASE])
    return assess.assess_documents(given, profile.Profile(ALL), input_digest="d" * 64, sensors=read, keep_edges=True)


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
        # The policy stopped it (modules-nohost.yaml overrides and kills): an attempt, never a load.
        _kprobe("do_init_module", [{"module_arg": {"name": "m"}}], action="KPROBE_ACTION_OVERRIDE"),
    ],
)
def test_a_module_step_that_is_not_a_load_that_ran_leaves_rc7_undetermined(event: Doc) -> None:
    report = _run([event])
    web = _web(report)
    assert web["objectives"]["RC-7"] == "undetermined" and web["verdict"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert (edge["objective"], edge["state"], edge["relation"]) == ("RC-7", "undetermined", "escapes-to-node")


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
        _kprobe("security_bpf_map_create", [{"bpf_map_arg": {"MapType": "BPF_MAP_TYPE_HASH"}}], policy="bpf"),
        _kprobe("security_perf_event_alloc", [{"perf_event_arg": {}}], policy="bpf"),
    ):
        assert _web(_run([event]))["objectives"]["RC-7"] == "undetermined", event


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
    ],
)
def test_a_raw_socket_in_a_reviewed_pod_takes_rc4_away(event: Doc) -> None:
    report = _run([event])
    web = _web(report)
    assert web["objectives"]["RC-4"] == "undetermined" and web["verdict"] == "undetermined"
    (edge,) = _kernel_edges(report)
    assert (edge["objective"], edge["relation"], edge["state"]) == ("RC-4", "reaches", "undetermined")
    assert edge["to"].startswith("network:a raw socket (")


def test_an_unlabelled_int_on_sk_alloc_is_not_read_as_a_family() -> None:
    assert _kernel_edges(_run([_kprobe("sk_alloc", [{"int_arg": 17}], policy="net")])) == []


# -- what is not a primitive ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("function", ["__x64_sys_finit_module", "security_bpf_prog", "fd_install", ""])
def test_an_unrecognised_hook_is_named_and_is_never_a_pass(function: str) -> None:
    report = _run([_kprobe(function, [{"int_arg": 2}])])
    web = _web(report)
    assert web["verdict"] == "undetermined" and web["objectives"]["RC-1"] == "undetermined"
    assert _kernel_edges(report) == []
    named = function or "(no function_name)"
    assert report["sensors"]["kernel"]["unrecognisedHooks"] == [{"hook": named, "count": 1}]


def test_a_primitive_in_the_nodes_own_process_is_noted_and_named_not_placed() -> None:
    report = _run([_kprobe("do_init_module", [{"module_arg": {"name": "nf_tables"}}], pod=None)])
    assert report["verdict"] == "contained" and report["sensors"]["reasons"] == []
    assert report["sensors"]["alerts"] == [] and report["sensors"]["noted"] == 1
    (host,) = report["sensors"]["kernel"]["hostPrimitives"]
    assert "nf_tables" in host["what"] and host["count"] == 1


def test_a_primitive_in_a_container_that_names_no_pod_leaves_the_report_undetermined() -> None:
    report = _run([_kprobe("do_init_module", [{"module_arg": {"name": "m"}}], pod=None, docker="3f2a9c1b7d4e5f6")])
    assert report["verdict"] == "undetermined"
    assert any("names no pod" in r for r in report["sensors"]["reasons"])
    assert report["sensors"]["kernel"]["hostPrimitives"] == []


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
    other = _kprobe("fd_install", [], policy="fd")
    events.write_text("\n".join(json.dumps(e) for e in (INIT_MODULE, other)) + "\n", encoding="utf-8")
    base = ["posture", "contain", "-f", str(m), "--profile", str(p), "--sensor-events", str(events)]

    rc, text, _ = _cli(base)
    assert rc == 1
    assert (
        f"(process_kprobe, kprobe do_init_module) in pod '{NS}/{POD}' at 2026-12-11T09:00:00Z: a kernel module "
        "loaded into the node's kernel (rootkit), on RC-7"
    ) in text
    assert "kprobe hooks not read for a primitive (each still an alert on RC-1): 'fd_install' x1" in text

    rc, out, _ = _cli([*base, "--format", "json"])
    doc = json.loads(out)
    assert doc["sensors"]["alerts"][0]["primitive"].startswith("a kernel module loaded")
    assert _web(doc)["objectives"]["RC-7"] == "not-contained"

    rc, html, _ = _cli([*base, "--format", "html"])
    assert "a kernel module loaded into the node&#x27;s kernel (rootkit)" in html and "kprobe do_init_module" in html
    assert "<h3>Kprobe hooks not read for a primitive, each still an alert on RC-1</h3><ul><li>fd_install: 1" in html

    rc, out, _ = _cli([*base, "--format", "sarif"])
    run = json.loads(out)["runs"][0]
    assert "RUN-KERNEL" in {r["id"] for r in run["tool"]["driver"]["rules"]}
    rc7 = [r for r in run["results"] if r["ruleId"] == "RC-7" and r["properties"].get("workload") == WEB]
    assert rc7 and rc7[0]["properties"]["runtimeControls"] == ["RUN-KERNEL"]
    assert "do_init_module" in json.dumps(rc7[0])

    rc, out, _ = _cli([*base, "--oscal", "--format", "json"])
    oscal = json.dumps(json.loads(out))
    assert "RUN-KERNEL" in oscal and "a kernel module loaded into the node's kernel (rootkit)" in oscal
