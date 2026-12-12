"""Runtime profile synthesis: `posture harden` (G530).

From what a sensor recorded a container doing, kube-noob proposes a seccomp profile and an executable allowlist, and
applies neither. The rules this file holds, the ones that keep quiet first:

- **No recording, no profile.** No syscall event, Falco's `evt.type` alone, or a tracepoint policy nobody named as the
  recorder: nothing is proposed, and the reason is listed.
- **An unwitnessed window is no window.** No canary, a node without one, a sensor that dropped events there, a pod the
  recording does not cover, a line that could not be read: nothing.
- **A window with a detection teaches nothing**, and what G515 holds against a container is never allowlisted.
- Log mode by default; `enforce` only when asked, and never without `execve`.
- The allowlist is monitor-only and goes through G525's dumper and parse-back guard.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.build import oci
from kube_noob.cli import main
from kube_noob.containment import harden, sensors, syscalls, tripwires
from kube_noob.errors import ConfigError, KubeNoobError
from tests.test_containment_canary import AFTER, COLLECTED, DB_POD, NONCE, WEB_POD, _pod, _tetragon_canary
from tests.test_containment_process_drift import _exec, _image, _pinned
from tests.test_containment_sideways import BASE, NS, _dep

Doc = dict[str, Any]
WEB, DB = f"Deployment/{NS}/web", f"Deployment/{NS}/db"
RECORDER = "syscall-recorder"
NODES = {WEB_POD: "n1", DB_POD: "n2"}
#: x64 numbers: write, close, execve, exit_group, openat. Not 0: the exporter writes no `id` for it (rt34 L3).
CALLS = (1, 3, 59, 231, 257)
#: A recording that holds the canary (AFTER, 11:00) and spans fifteen minutes.
T_START, T_END = "2026-12-10T10:55:00Z", "2026-12-10T11:10:00Z"


def _docs(image: str | None = None) -> list[Doc]:
    c = {"image": image, "command": ["/app/server"]} if image else None
    out = []
    for name, pod in (("web", WEB_POD), ("db", DB_POD)):
        dep = _dep(name, container=c)
        held = _pod(pod, NODES[pod], name)
        held["spec"]["containers"] = copy.deepcopy(dep["spec"]["template"]["spec"]["containers"])
        out += [dep, held]
    return [*out, *BASE]


def _call(
    number: int | None,
    *,
    pod: str = WEB_POD,
    container: str | None = "a",
    abi: str = "x64",
    policy: str = RECORDER,
    event: str = "sys_enter",
    at: str | None = T_END,
) -> Doc:
    """One raw_syscalls sys_enter event as Tetragon's protojson exporter writes it: `id` 0 is not written at all."""
    held: Doc = {"namespace": NS, "name": pod}
    if container is not None:
        held["container"] = {"name": container}
    syscall_id: Doc = {"abi": abi} if number in (0, None) else {"id": number, "abi": abi}
    return {
        "process_tracepoint": {
            "process": {"binary": "/app/server", "pod": held},
            "subsys": "raw_syscalls",
            "event": event,
            "args": [{"syscall_id": syscall_id}],
            "policy_name": policy,
        },
        "node_name": NODES.get(pod, "n1"),
        **({"time": at} if at is not None else {}),
    }


def _recording(
    pods: tuple[str, ...] = (WEB_POD, DB_POD),
    calls: tuple[int, ...] = CALLS,
    times: tuple[str | None, ...] = (T_START, T_END),
    **kw: Any,
) -> list[Doc]:
    """Every call at the start and at the end of the window, in every pod."""
    return [_call(n, pod=pod, at=at, **kw) for pod in pods for at in times for n in calls]


def _started(pods: tuple[str, ...] = (WEB_POD, DB_POD), at: str = AFTER) -> list[Doc]:
    """The container's own entrypoint exec'd by the runtime, as Tetragon records it."""
    out = [_exec("/app/server", pod=pod, parent="/usr/bin/runc", at=at) for pod in pods]
    for e, pod in zip(out, pods, strict=True):
        e["node_name"] = NODES[pod]
    return out


#: Manifests that state the command, so the entrypoint is known without an image.
COMMANDED = "example.invalid/app:1"


def _canaries(pods: tuple[str, ...] = (WEB_POD, DB_POD)) -> list[Doc]:
    return [_tetragon_canary(pod) for pod in pods]


def _plan(events: list[Doc | str], docs: list[Doc] | None = None, **kw: Any) -> Doc:
    log = sensors.read(e if isinstance(e, str) else json.dumps(e) for e in events)
    kw.setdefault("canary", NONCE)
    kw.setdefault("collected_at", COLLECTED if kw["canary"] else None)
    kw.setdefault("syscall_policies", (RECORDER,))
    return harden.compile_profiles(copy.deepcopy(docs if docs is not None else _docs()), log, **kw)


def _why(plan: Doc, ref: str, kind: str = "seccomp") -> str:
    found = [n["reason"] for n in plan["notGenerated"] if n["workload"] == ref and n["profile"] in (kind, "both")]
    assert found, plan["notGenerated"]
    return str(found[0])


def _seccomp(plan: Doc, ref: str = WEB) -> Doc:
    (found,) = [s for s in plan["seccomp"] if s["workload"] == ref]
    return dict(found)


# ------------------------------------------------------------------------------------------- the negative controls


def test_no_syscall_data_gets_no_seccomp_profile() -> None:
    plan = _plan([*_canaries(), _exec("/app/server")])
    assert plan["seccomp"] == []
    assert "records no syscalls for this container" in _why(plan, WEB)
    assert "records no syscalls for this container" in _why(plan, DB)


def test_falco_evt_type_alone_is_not_a_recording() -> None:
    quiet = {
        "rule": "my notice",
        "priority": "Notice",
        "source": "syscall",
        "time": AFTER,
        "hostname": "n1",
        "output_fields": {"k8s.ns.name": NS, "k8s.pod.name": WEB_POD, "container.name": "a", "evt.type": "openat"},
    }
    plan = _plan([*_canaries(), quiet])
    assert plan["seccomp"] == []
    assert "which is not a recording" in _why(plan, WEB)


def test_a_tracepoint_policy_nobody_named_is_not_a_recorder() -> None:
    plan = _plan([*_canaries(), *_recording()], syscall_policies=())
    assert plan["seccomp"] == []
    # Unnamed, its events are what `posture contain` reads them as: detections. The reason says how to name it.
    assert "no policy was named as the syscall recorder" in _why(plan, WEB, "both")
    assert plan["execAllowlist"] == []
    assert plan["tracepointPoliciesNotNamed"] == [{"policy": RECORDER, "events": 20}]


def test_without_a_canary_nothing_is_proposed() -> None:
    plan = _plan([*_recording(), _exec("/app/server")], canary=None)
    assert plan["seccomp"] == [] and plan["execAllowlist"] == []
    assert any("no canary was given" in r for r in plan["refused"])
    assert {n["workload"] for n in plan["notGenerated"]} == {WEB, DB}


def test_a_node_that_showed_no_canary_gets_no_profile_and_the_other_does() -> None:
    plan = _plan([*_canaries((WEB_POD,)), *_recording()])
    assert [s["workload"] for s in plan["seccomp"]] == [WEB]
    assert "showed no canary" in _why(plan, DB, "both") and "n2" in _why(plan, DB, "both")


def test_a_canary_from_before_the_collection_witnesses_nothing() -> None:
    plan = _plan([*_canaries(), *_recording()], collected_at="2026-12-10T12:00:00Z")
    assert plan["seccomp"] == []
    assert "showed no canary" in _why(plan, WEB, "both")


def test_a_sensor_that_dropped_events_on_the_node_gets_no_profile_there() -> None:
    lost = {"rate_limit_info": {"number_of_dropped_process_events": 3}, "node_name": "n2", "time": AFTER}
    plan = _plan([*_canaries(), *_recording(), lost])
    assert [s["workload"] for s in plan["seccomp"]] == [WEB]
    assert "dropped events on n2" in _why(plan, DB, "both")


def test_a_loss_on_a_node_nobody_placed_stops_everything() -> None:
    lost = {"rate_limit_info": {"number_of_dropped_process_events": 3}, "time": AFTER}
    plan = _plan([*_canaries(), *_recording(), lost])
    assert plan["seccomp"] == []
    assert any("dropped events on a node it does not name" in r for r in plan["refused"])


def test_a_line_that_could_not_be_read_stops_everything() -> None:
    plan = _plan([*_canaries(), *_recording(), '{"not": "a sensor event"}'])
    assert plan["seccomp"] == []
    assert any("could not be read" in r for r in plan["refused"])


def test_a_pod_the_recording_does_not_cover_gets_no_profile() -> None:
    docs = _docs()
    docs[0]["spec"]["replicas"] = 2
    second = _pod("web-5d8f-zzzzz", "n1", "web")
    plan = _plan([*_canaries(), *_recording()], [*docs, second])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert "no syscall was recorded for it in pod" in _why(plan, WEB)


def test_a_window_with_an_alert_about_the_workload_teaches_nothing() -> None:
    alert = {
        "process_kprobe": {
            "process": {"binary": "/bin/sh", "pod": {"namespace": NS, "name": WEB_POD}},
            "function_name": "sys_ptrace",
            "policy_name": "detect-ptrace",
        },
        "node_name": "n1",
        "time": AFTER,
    }
    plan = _plan([*_canaries(), *_recording(), alert])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert "would allow what was detected" in _why(plan, WEB, "both")


def test_a_recorder_that_also_wrote_other_tracepoint_events_is_not_a_recorder() -> None:
    plan = _plan([*_canaries(), *_recording(), _call(1, event="sys_exit")])
    assert plan["seccomp"] == []
    assert "is not only a recorder" in _why(plan, DB)


def test_a_recorded_call_that_names_no_container_cannot_be_placed() -> None:
    plan = _plan([*_canaries(), *_recording(), _call(2, container=None)])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert "name no container" in _why(plan, WEB)


@pytest.mark.parametrize(
    ("event", "said"),
    [
        (_call(11, abi="i386"), "i386 ABI, which no profile is written for"),
        (_call(11, abi="riscv"), "not an ABI Tetragon names"),
        (_call(99999), "syscall number 99999 (x64) is not in the table"),
        (_call(221, abi="arm64"), "one profile cannot name the calls of both"),
    ],
)
def test_a_call_kube_noob_cannot_name_gets_no_profile(event: Doc, said: str) -> None:
    plan = _plan([*_canaries(), *_recording(), event])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert said in _why(plan, WEB)


# ------------------------------------------------------------------------------------------------ what is proposed


def test_a_witnessed_recording_becomes_a_log_mode_profile() -> None:
    plan = _plan([*_canaries(), *_recording()])
    got = _seccomp(plan)
    assert plan["mode"] == "log" and plan["applied"] is False
    assert got["profile"] == {
        "defaultAction": "SCMP_ACT_LOG",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
        "syscalls": [{"names": ["close", "execve", "exit_group", "openat", "write"], "action": "SCMP_ACT_ALLOW"}],
    }
    assert got["localhostProfile"] == f"kube-noob/{NS}/deployment-web/a.json"
    assert got["window"] == {"first": T_START, "last": T_END, "events": 10}
    assert got["pods"] == [
        {
            "pod": f"{NS}/{WEB_POD}",
            "events": 10,
            "first": T_START,
            "last": T_END,
            "spanSeconds": 900,
            "beginsBeforeCollection": False,
            "canarySeenAt": AFTER,
            "distinctCalls": 5,
        }
    ]
    assert got["runcFloorAdded"] == [] and plan["summary"]["seccompProfiles"] == 2
    assert harden.validate_seccomp(got["profile"], "x64", "log") == []


def test_an_id_the_exporter_left_out_is_syscall_zero_and_a_record_that_names_no_call_is_counted() -> None:
    """protojson leaves out a zero `id`, so an `abi` with no `id` is syscall 0 of that ABI. A `syscall_id` with no
    `abi`, or a number that is not one, names no call: counted, and no enforcing profile beside it."""
    zero = syscalls.of_tetragon(_call(None), sensors._k8s)
    assert zero is not None and (zero.number, zero.abi, zero.readable) == (0, "x64", True)
    assert syscalls.table()["x64"][0] == "read" and syscalls.table()["arm64"][0] == "io_setup"
    events = [*_canaries(), *_recording(), *_started(), _call(None)]
    for mode in ("log", "enforce"):
        got = _seccomp(_plan(events, _docs(COMMANDED), mode=mode))
        assert got["recordsWithoutId"] == 0 and "read" in got["profile"]["syscalls"][0]["names"]
        assert "read" not in got["runcFloorAdded"]  # recorded, not lent by the floor

    def nameless(syscall_id: Doc) -> Doc:
        event = _call(5)
        event["process_tracepoint"]["args"] = [{"syscall_id": syscall_id}]
        return event

    for syscall_id in ({"id": 5}, {}, {"abi": "x64", "id": "5"}, {"abi": "x64", "id": -1}):
        found = syscalls.of_tetragon(nameless(syscall_id), sensors._k8s)
        assert found is not None and found.number == -1 and found.readable, syscall_id
        bad = [*events, nameless(syscall_id)]
        logged = _seccomp(_plan(bad, _docs(COMMANDED)))
        assert logged["recordsWithoutId"] == 1 and "fstat" not in logged["profile"]["syscalls"][0]["names"]
        enforced = _plan(bad, _docs(COMMANDED), mode="enforce")
        assert [s["workload"] for s in enforced["seccomp"]] == [DB], syscall_id
        assert "name no syscall" in _why(enforced, WEB)
    # Nothing but nameless records is no recording at all, in either mode.
    only = [*_canaries(), *_recording((DB_POD,)), *[nameless({}) | {"time": t} for t in (T_START, T_END)]]
    assert "names a syscall number and an ABI" in _why(_plan(only), WEB)


def test_enforce_is_written_only_when_asked_and_says_so() -> None:
    plan = _plan([*_canaries(), *_recording(), *_started()], _docs(COMMANDED), mode="enforce")
    assert _seccomp(plan)["profile"]["defaultAction"] == "SCMP_ACT_ERRNO"
    text = "\n".join(plan["header"])
    assert "FAILS with EPERM" in text and "rare path" in text and "derived for runc only" in text


def test_an_enforcing_profile_always_allows_what_runc_init_calls_after_the_filter() -> None:
    events = [*_canaries(), *_recording(), *_started()]
    got = _seccomp(_plan(events, _docs(COMMANDED), mode="enforce"))
    names = set(got["profile"]["syscalls"][0]["names"])
    floor = set(harden.runc_floor("x64"))
    assert floor <= names and {"capset", "close_range", "setuid", "getppid", "futex", "rt_sigreturn"} <= floor
    assert set(got["runcFloorAdded"]) == floor - {"write", "close", "execve", "exit_group", "openat"}
    assert got["recorded"] == 5 and got["syscalls"] == len(names)
    # Log mode refuses nothing, so it adds nothing: the profile is the recording.
    assert _seccomp(_plan(events, _docs(COMMANDED)))["syscalls"] == 5
    # Every name of the floor is one the tables hold for some ABI, and arm64 gets only its own.
    every = syscalls.names("x64") | syscalls.names("arm64")
    assert {n for n, _where in harden.RUNC_FLOOR} <= every
    assert "stat" not in harden.runc_floor("arm64") and "newfstatat" in harden.runc_floor("arm64")


def test_any_execve_will_not_do_the_containers_own_start_must_be_in_the_recording() -> None:
    """rt34 H1: the canary's `sh -c :` is an execve in the container, and the entrypoint ran before the file began."""
    canaries = _canaries()
    for c in canaries:
        c["process_exec"]["process"]["pod"]["container"] = {"name": "a"}
    events = [*canaries, *_recording()]
    plan = _plan(events, _docs(COMMANDED), mode="enforce")
    assert plan["seccomp"] == []
    assert "the container's own start is not inside the recording" in _why(plan, WEB)
    assert len(_plan(events, _docs(COMMANDED))["seccomp"]) == 2  # log mode refuses nothing, so it is proposed
    # The entrypoint exec'd before the recording began is not inside it either.
    early = [*_canaries(), *_recording(), *_started(at="2026-12-10T10:30:00Z")]
    assert "own start is not inside the recording" in _why(_plan(early, _docs(COMMANDED), mode="enforce"), WEB)


def test_enforce_is_refused_for_a_runtime_class_that_is_not_shown_to_be_runc() -> None:
    def docs(handler: str | None) -> list[Doc]:
        out = _docs(COMMANDED)
        for d in out:
            if d["kind"] == "Pod" and d["metadata"]["name"] == WEB_POD:
                d["spec"]["runtimeClassName"] = "sandboxed"
        if handler:
            out.append(
                {
                    "apiVersion": "node.k8s.io/v1",
                    "kind": "RuntimeClass",
                    "metadata": {"name": "sandboxed"},
                    "handler": handler,
                }
            )
        return out

    events = [*_canaries(), *_recording(), *_started()]
    for handler, said in ((None, "holds no RuntimeClass"), ("runsc", "whose handler is runsc, not runc")):
        plan = _plan(events, docs(handler), mode="enforce")
        assert [s["workload"] for s in plan["seccomp"]] == [DB]
        assert said in _why(plan, WEB) and "derived for runc only" in _why(plan, WEB)
    assert len(_plan(events, docs("runc"), mode="enforce")["seccomp"]) == 2
    assert len(_plan(events, docs(None))["seccomp"]) == 2  # log mode


# ------------------------------------------------------------------------ the recording is bound to the window


@pytest.mark.parametrize(
    ("recording", "said"),
    [
        (_recording((WEB_POD,), times=("2025-06-01T10:00:00Z", "2025-06-01T11:00:00Z")), "before the collection"),
        (_recording((WEB_POD,), times=(T_START, None)), "carry no time"),
        (_recording((WEB_POD,), times=(AFTER,)), "spans 0 second(s) over 5 event(s)"),
        (_recording((WEB_POD,), times=("2026-12-10T10:52:00Z", "2026-12-10T10:59:00Z")), "does not hold the canary"),
        (_recording((WEB_POD,), times=("2026-12-10T10:56:00Z", "2026-12-10T11:04:00Z")), "spans 480 second(s)"),
    ],
)
def test_a_recording_outside_the_window_is_not_evidence_about_it(recording: list[Doc], said: str) -> None:
    plan = _plan([*_canaries(), *recording, *_recording((DB_POD,))])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert said in _why(plan, WEB)


def test_a_recording_that_began_before_the_collection_and_runs_past_it_is_kept() -> None:
    """It overlaps the reviewed state: the pod is in the snapshot, and the canary and the span hold it to the window.
    One that ended before the collection (above) is about pods nobody reviewed."""
    events = [*_canaries(), *_recording(times=("2026-12-10T09:30:00Z", T_END)), *_started()]
    for mode in ("log", "enforce"):
        got = _seccomp(_plan(events, _docs(COMMANDED), mode=mode))
        assert got["pods"][0]["beginsBeforeCollection"] is True and got["pods"][0]["spanSeconds"] == 6000
    # Ending a minute before the collection is no overlap, however long it ran.
    ended = _recording((WEB_POD,), times=("2026-12-10T08:00:00Z", "2026-12-10T09:59:00Z"))
    plan = _plan([*_canaries(), *ended, *_recording((DB_POD,))])
    assert "ends at 2026-12-10T09:59:00Z, before the collection" in _why(plan, WEB)


def test_two_objects_of_one_name_get_no_profile_either_of_them() -> None:
    """Which copy was reviewed, and whose pods these are, is not known: both are refused, not only the second."""
    docs = _docs()
    other = copy.deepcopy(docs[0])
    other["spec"]["template"]["spec"]["containers"][0]["image"] = "example.invalid/other:2"
    plan = _plan([*_canaries(), *_recording()], [*docs, other])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    refused = {n["workload"]: n["reason"] for n in plan["notGenerated"] if n["workload"].startswith(WEB)}
    assert set(refused) == {WEB, f"{WEB}#2"}
    assert all("two objects of this name" in why for why in refused.values())


def _two_replicas() -> list[Doc]:
    docs = _docs(COMMANDED)
    docs[0]["spec"]["replicas"] = 2
    second = _pod("web-5d8f-zzzzz", "n1", "web")
    second["spec"]["containers"] = copy.deepcopy(docs[1]["spec"]["containers"])
    return [*docs, second]


def test_replicas_that_made_different_calls_are_listed_and_refused_under_enforce() -> None:
    other = "web-5d8f-zzzzz"
    events = [*_canaries(), *_recording(), *_recording((other,), calls=(*CALLS, 41))]
    events += [*_started(), *[{**e, "node_name": "n1"} for e in _started((WEB_POD,))]]
    events[-1]["process_exec"]["process"]["pod"]["name"] = other
    got = _seccomp(_plan(events, _two_replicas()))
    assert got["replicasDiverge"] == [{"pod": f"{NS}/{WEB_POD}", "lacks": ["socket"], "lacksCount": 1}]
    assert "socket" in got["profile"]["syscalls"][0]["names"]
    enforced = _plan(events, _two_replicas(), mode="enforce")
    assert [s["workload"] for s in enforced["seccomp"]] == [DB]
    why = _why(enforced, WEB)
    assert f"pod {NS}/{WEB_POD} lacks socket" in why and f"{NS}/{other}" in why
    # The control: the same two replicas with the same calls are accepted under enforce.
    same = [e for e in events if e not in _recording((other,), calls=(41,))]
    assert len(_plan(same, _two_replicas(), mode="enforce")["seccomp"]) == 2


def test_a_falco_event_that_names_no_container_adds_to_none_and_takes_the_pods_profiles() -> None:
    fields = {"k8s.ns.name": NS, "k8s.pod.name": WEB_POD, "evt.type": "ptrace"}
    loose = {"rule": "my notice", "priority": "Debug", "source": "syscall", "time": AFTER, "output_fields": fields}
    plan = _plan([*_canaries(), *_recording(), loose])
    assert [s["workload"] for s in plan["seccomp"]] == [DB]
    assert "names no container" in _why(plan, WEB)
    assert "ptrace" not in json.dumps(plan["seccomp"])


def test_a_container_in_the_pod_and_not_in_the_manifest_is_listed() -> None:
    docs = _docs()
    for d in docs:
        if d["kind"] == "Pod" and d["metadata"]["name"] == WEB_POD:
            d["spec"]["containers"].append({"name": "istio-proxy", "image": "x"})
            d["spec"]["ephemeralContainers"] = [{"name": "debugger-x", "image": "x"}]
    plan = _plan([*_canaries(), *_recording(), *_recording((WEB_POD,), container="recorded-only")], docs)
    listed = {n.get("container"): n["reason"] for n in plan["notGenerated"] if n["workload"] == WEB}
    assert set(listed) >= {"istio-proxy", "debugger-x", "recorded-only"}
    assert all("not in the reviewed manifest" in listed[c] for c in ("istio-proxy", "debugger-x", "recorded-only"))
    assert plan["summary"]["containersNotGenerated"] == len(
        {(n["workload"], n.get("container", "")) for n in plan["notGenerated"]}
    )


def test_the_header_states_the_window_the_evidence_and_what_a_node_needs() -> None:
    plan = _plan([*_canaries(), *_recording()])
    text = "\n".join(plan["header"])
    assert "NOTHING HERE HAS BEEN APPLIED" in text
    assert f"canary {NONCE}" in text and "2 node(s)" in text and T_START in text and T_END in text
    assert "at least 10 minutes" in text and "2 file(s) proposed" in text
    assert f"sha256:{plan['inputDigest']}" in text and f"sha256:{plan['sensorEventsDigest']}" in text
    assert "/var/lib/kubelet/seccomp" in text and "actions_logged" in text


def test_the_verdict_is_not_asked_for() -> None:
    docs = _docs()
    for d in docs[:2]:
        spec = d["spec"]["template"]["spec"] if d["kind"] == "Deployment" else d["spec"]
        spec["containers"][0]["securityContext"] = {"privileged": True}
    assert [s["workload"] for s in _plan([*_canaries(), *_recording()], docs)["seccomp"]] == [DB, WEB]


def test_the_table_is_the_kernels_and_a_profile_naming_anything_else_is_refused() -> None:
    table = syscalls.table()
    assert (table["x64"][59], table["arm64"][221], table["x64"][0], table["arm64"][63]) == ("execve",) * 2 + (
        "read",
    ) * 2
    bad = harden.seccomp_profile({"read", "not_a_call"}, "x64", "log")
    assert any("not_a_call is not a syscall of x64" in p for p in harden.validate_seccomp(bad, "x64", "log"))
    assert harden.validate_seccomp(harden.seccomp_profile({"read"}, "x64", "log"), "x64", "enforce")


# --------------------------------------------------------------------------------------- the executable allowlist


def _ran(img: oci.ImageFiles, *binaries: str, pods: tuple[str, ...] = (WEB_POD, DB_POD)) -> list[Doc]:
    out = []
    for pod in pods:
        out += [
            _exec(b, pod=pod, at=AFTER, parent="/usr/bin/runc" if b == "/app/server" else "/app/server")
            for b in binaries
        ]
        for e in out[-len(binaries) :]:
            e["node_name"] = NODES[pod]
    return out


def test_without_the_image_no_allowlist_is_written(tmp_path: Path) -> None:
    img = _image(tmp_path)
    plan = _plan([*_canaries(), *_ran(img, "/app/server")], _docs(_pinned(img)))
    assert plan["execAllowlist"] == []
    assert "no --image-layout was given" in _why(plan, WEB, "exec-allowlist")


def test_an_allowlist_names_what_ran_as_the_file_the_kernel_opens_and_only_monitors(tmp_path: Path) -> None:
    img = _image(tmp_path)
    plan = _plan([*_canaries(), *_ran(img, "/app/server", "/bin/cat")], _docs(_pinned(img)), images=[img])
    (web,) = [p["policy"] for p in plan["execAllowlist"] if p["workload"] == WEB]
    probe = web["spec"]["kprobes"][0]
    assert probe["call"] == "security_bprm_check"
    assert probe["selectors"] == [
        {"matchArgs": [{"index": 0, "operator": "NotEqual", "values": ["/app/server", "/bin/cat", "/usr/bin/cat"]}]}
    ]
    assert web["spec"]["containerSelector"] == {
        "matchExpressions": [{"key": "name", "operator": "In", "values": ["a"]}]
    }
    assert {"name": "policy-mode", "value": "monitor"} in web["spec"]["options"]
    assert "matchActions" not in json.dumps(web)
    text = harden.render_allowlists(plan)
    parsed = [d for d in yaml.safe_load_all(text) if d is not None]
    assert parsed == [p["policy"] for p in plan["execAllowlist"]]
    assert text.startswith("# kube-noob runtime profile synthesis")


@pytest.mark.parametrize("binary", ["/tmp/x", "/usr/bin/nc"])
def test_what_ran_and_is_held_against_the_container_is_never_allowlisted(tmp_path: Path, binary: str) -> None:
    img = _image(tmp_path)
    events = [*_canaries(), *_ran(img, "/app/server"), *_ran(img, binary, pods=(WEB_POD,))]
    plan = _plan(events, _docs(_pinned(img)), images=[img])
    assert [p["workload"] for p in plan["execAllowlist"]] == [DB]
    assert "would allow it" in _why(plan, WEB, "exec-allowlist")


def test_a_pod_with_no_exec_seen_gets_no_allowlist(tmp_path: Path) -> None:
    img = _image(tmp_path)
    plan = _plan([*_canaries(), *_ran(img, "/app/server", pods=(DB_POD,))], _docs(_pinned(img)), images=[img])
    assert [p["workload"] for p in plan["execAllowlist"]] == [DB]
    assert "no process_exec event names this container" in _why(plan, WEB, "exec-allowlist")


def test_an_allowlist_with_an_action_or_another_hook_fails_its_own_validation(tmp_path: Path) -> None:
    img = _image(tmp_path)
    plan = _plan([*_canaries(), *_ran(img, "/app/server")], _docs(_pinned(img)), images=[img])
    good = plan["execAllowlist"][0]["policy"]
    assert harden.validate_allowlist(good) == []
    acting = copy.deepcopy(good)
    acting["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Sigkill"}]
    assert any("no action of any kind" in p for p in harden.validate_allowlist(acting))
    enforcing = copy.deepcopy(good)
    enforcing["spec"]["options"][1]["value"] = "enforce"
    assert any("monitor mode only" in p for p in harden.validate_allowlist(enforcing))
    wide = copy.deepcopy(good)
    del wide["spec"]["containerSelector"]
    assert any("does not select one container" in p for p in harden.validate_allowlist(wide))
    odd = copy.deepcopy(good)
    odd["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["values"] = ["/app/server\n---\nkind: Pod"]
    assert any("not a plain absolute path" in p for p in harden.validate_allowlist(odd))


def test_text_from_the_input_cannot_put_a_document_in_the_allowlist_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = _image(tmp_path)
    evil = "x\n---\napiVersion: v1\nkind: Pod\nmetadata: {name: evil}"
    events = [*_canaries(), *_ran(img, "/app/server"), *_recording(policy=evil)]
    plan = _plan(events, _docs(_pinned(img)), images=[img], syscall_policies=(evil,))
    text = harden.render_allowlists(plan)
    assert [d["kind"] for d in yaml.safe_load_all(text) if d is not None] == ["TracingPolicyNamespaced"] * 2
    # The comment writer is what keeps it out, and the parse-back guard is what refuses the file without it.
    monkeypatch.setattr(tripwires, "_comment", lambda t: f"# {t}\n")
    with pytest.raises(KubeNoobError, match=r"the enforcement file does not .*, refused"):
        harden.render_allowlists(plan)


# -------------------------------------------------------------------------------------------------------- the CLI


def _write(tmp_path: Path, events: list[Doc], docs: list[Doc]) -> tuple[Path, Path]:
    manifests, sensed = tmp_path / "m.yaml", tmp_path / "events.json"
    manifests.write_text(yaml.safe_dump_all(docs))
    sensed.write_text("".join(json.dumps(e) + "\n" for e in events))
    return manifests, sensed


def test_the_command_writes_the_files_and_nothing_else(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    img = _image(tmp_path)
    layout = tmp_path / "img"
    events = [*_canaries(), *_recording(), *_ran(img, "/app/server")]
    manifests, sensed = _write(tmp_path, events, _docs(_pinned(img)))
    out = tmp_path / "out"
    argv = ["posture", "harden", "-f", str(manifests), "--sensor-events", str(sensed), "--syscall-policy", RECORDER]
    argv += ["--canary", NONCE, "--collected-at", COLLECTED, "--image-layout", str(layout), "--out", str(out)]
    assert main(argv) == 0
    assert "4 file(s) proposed (2 seccomp, 2 allowlist); 0 container(s) or workload(s) not generated" in (
        capsys.readouterr().err
    )
    assert not list(tmp_path.glob(".kube-noob-harden-*"))
    written = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file())
    assert written == [
        "exec-allowlist.yaml",
        "kube-noob-profiles.json",
        f"seccomp/kube-noob/{NS}/deployment-db/a.json",
        f"seccomp/kube-noob/{NS}/deployment-web/a.json",
    ]
    profile = json.loads((out / written[3]).read_text())
    assert set(profile) == {"defaultAction", "architectures", "syscalls"}
    assert profile["defaultAction"] == "SCMP_ACT_LOG"
    plan = json.loads((out / "kube-noob-profiles.json").read_text())
    assert plan["schema"] == "kube-noob/runtime-profiles v1" and plan["header"]
    # Nothing is overwritten: the same run into the directory it just filled is refused.
    assert main(argv) == 2
    assert "nothing is overwritten" in capsys.readouterr().err


def test_the_command_exits_5_and_writes_nothing_when_the_window_is_not_witnessed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifests, sensed = _write(tmp_path, _recording(), _docs())
    out = tmp_path / "out"
    argv = ["posture", "harden", "-f", str(manifests), "--sensor-events", str(sensed), "--syscall-policy", RECORDER]
    assert main([*argv, "--out", str(out), "--format", "json"]) == 5
    said = capsys.readouterr()
    assert json.loads(said.out)["seccomp"] == []
    assert "no profile is proposed" in said.err
    assert not out.exists()


def test_falco_adds_a_call_to_a_recorded_container_and_names_what_is_not_one() -> None:
    def quiet(kind: str) -> Doc:
        fields = {"k8s.ns.name": NS, "k8s.pod.name": WEB_POD, "container.name": "a", "evt.type": kind}
        return {"rule": "my notice", "priority": "Notice", "source": "syscall", "time": AFTER, "output_fields": fields}

    got = _seccomp(_plan([*_canaries(), *_recording(), quiet("socket"), quiet("pwrite")]))
    assert got["falcoAdded"] == ["socket"] and got["falcoNotSyscalls"] == ["pwrite"]
    assert "socket" in got["profile"]["syscalls"][0]["names"]
    assert "pwrite" not in got["profile"]["syscalls"][0]["names"]


@pytest.mark.parametrize("fmt", [[], ["--format", "json"], ["--format", "yaml"]])
def test_hostile_names_reach_no_output_and_no_file(
    fmt: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from tests.test_visible_everywhere import _clean, _hostile_inputs

    inputs = _hostile_inputs(tmp_path)
    sensed = tmp_path / "s.json"
    hostile = _call(1, policy=f"rec{inputs['T']}")
    hostile["node_name"] = f"n{inputs['T']}"
    sensed.write_text(json.dumps(hostile) + "\n" + json.dumps(_tetragon_canary()) + "\n", encoding="utf-8")
    out = tmp_path / "written"
    argv = [*fmt, "posture", "harden", "-f", inputs["M"], "--sensor-events", str(sensed), "--out", str(out)]
    rc = main([*argv, "--syscall-policy", f"rec{inputs['T']}", "--canary", NONCE, "--collected-at", COLLECTED])
    said = capsys.readouterr()
    text = said.out + said.err
    assert rc == 5, (rc, text[-400:])
    assert text.strip() and _clean(text) and "\x07" not in text, ascii(text)[:400]
    assert not out.exists()


def test_no_pod_to_hold_the_recording_to_is_not_every_pod_covered() -> None:
    """`every pod is recorded` is true of no pods at all: a workload with none placed gets nothing, whatever the
    file records (the empty collection is not the flattering answer)."""
    why, built = harden._seccomp_for(
        "a",
        [],
        {(NS, WEB_POD): syscalls.Seen()},
        sensors.SensorLog(),
        "log",
        (),
        {},
        since=None,
        canary_at={},
        started={},
        runtime_problem="",
    )
    assert built is None and "no pod of it on a node" in why
    why, paths, _ = harden._allowlist_for(WEB, "a", [], {(WEB, f"{NS}/{WEB_POD}", "a", "/x"): "/x"}, {}, {}, True)
    assert paths == [] and "no pod of it on a node" in why


def _argv(tmp_path: Path, events: list[Doc], docs: list[Doc]) -> list[str]:
    manifests, sensed = _write(tmp_path, events, docs)
    argv = ["posture", "harden", "-f", str(manifests), "--sensor-events", str(sensed), "--syscall-policy", RECORDER]
    return [*argv, "--canary", NONCE, "--collected-at", COLLECTED]


def test_a_run_that_left_a_container_out_says_so_on_stderr(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = _argv(tmp_path, [*_canaries(), *_recording((WEB_POD,))], _docs())
    assert main([*argv, "--format", "json"]) == 0
    said = capsys.readouterr()
    assert "1 file(s) proposed (1 seccomp, 0 allowlist); 2 container(s) or workload(s) not generated" in said.err
    assert json.loads(said.out)["summary"]["seccompProfiles"] == 1


def test_a_write_that_fails_leaves_out_absent_and_no_staging_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob import cli

    out = tmp_path / "out"
    with pytest.raises(OSError, match="too long"):
        cli._write_all_or_nothing(out, {"a.json": "{}", "x" * 300 + "/b.json": "{}"})
    assert not out.exists() and not list(tmp_path.glob(".kube-noob-harden-*"))
    # A directory that gained a file after it was looked at is never written into: the rename is the check.
    out.mkdir()
    (out / "theirs").write_text("kept")
    with pytest.raises(ConfigError, match="nothing was written"):
        cli._write_all_or_nothing(out, {"a.json": "{}"})
    assert sorted(p.name for p in out.iterdir()) == ["theirs"] and not list(tmp_path.glob(".kube-noob-harden-*"))
    capsys.readouterr()


def test_a_name_no_filesystem_holds_is_refused_before_anything_is_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """rt34 M3: a 253-character workload name makes a path component past NAME_MAX."""
    long = "w" * 253
    pod = f"{long[:50]}-5d8f-x7k2q"
    dep, held = _dep(long), _pod(pod, "n1", long)
    held["metadata"]["ownerReferences"] = [{"kind": "Deployment", "name": long, "controller": True}]
    events = [_tetragon_canary(pod), *_recording((pod,))]
    out = tmp_path / "out"
    assert main([*_argv(tmp_path, events, [dep, held, *BASE]), "--out", str(out)]) == 2
    assert "longer than 255 bytes" in capsys.readouterr().err and not out.exists()
    plan = _plan(events, [dep, held, *BASE, *_docs()[2:4]])
    assert "longer than 255 bytes" in _why(plan, f"Deployment/{NS}/{long}")


def test_a_symbolic_link_is_never_written_through(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    argv = _argv(tmp_path, [*_canaries(), *_recording()], _docs())
    real = tmp_path / "real"
    real.mkdir()
    for name, target in (("to-empty", real), ("dangling", tmp_path / "nowhere")):
        link = tmp_path / name
        link.symlink_to(target)
        assert main([*argv, "--out", str(link)]) == 2
        assert "symbolic link" in capsys.readouterr().err
    assert not any(real.iterdir()) and not (tmp_path / "nowhere").exists()


def test_the_yaml_plan_quotes_every_string(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """rt34 L1: a container named 1e3 is a float to a YAML 1.1 loader unless it is quoted."""
    docs = _docs()
    for d in docs[:2]:
        spec = d["spec"]["template"]["spec"] if d["kind"] == "Deployment" else d["spec"]
        spec["containers"][0]["name"] = "1e3"
    argv = _argv(tmp_path, [*_canaries(), *_recording(container="1e3")], docs)
    assert main(["--format", "yaml", *argv]) == 0
    text = capsys.readouterr().out
    assert '"container": "1e3"' in text and "container: 1e3" not in text
    assert yaml.safe_load(text)["seccomp"][0]["container"] == "1e3"
    plain = [
        node.value
        for node in yaml.scan(text)
        if isinstance(node, yaml.ScalarToken) and node.plain and tripwires.yaml11_type(node.value) == "str"
    ]
    assert plain == [], plain[:5]


def _falco_own(rule: str, fields: Doc, source: str = "internal") -> Doc:
    return {
        "rule": rule,
        "priority": "Debug",
        "source": source,
        "time": AFTER,
        "hostname": "n2",
        "output_fields": fields,
    }


@pytest.mark.parametrize(
    "lost",
    [
        _falco_own(sensors.FALCO_DROP, {"n_drops": 7}),
        _falco_own(sensors.FALCO_DROP, {"n_drops": 7}, source="syscall"),  # the drop event under another source
        _falco_own(sensors.FALCO_HEARTBEAT, {sensors.FALCO_DROP_RATES[0]: 2.5}),
        _falco_own(sensors.FALCO_HEARTBEAT, {sensors.FALCO_QUEUE_DROPS: 3}),
        {"rate_limit_info": {"number_of_dropped_process_events": 3}, "node_name": "n2", "time": AFTER},
        {"process_throttle": {"type": "THROTTLE_START", "cgroup": "c1"}, "node_name": "n2", "time": AFTER},
        # A stop this file never saw start: what was held back before it is in no file given.
        {"process_throttle": {"type": "THROTTLE_STOP", "cgroup": "c1"}, "node_name": "n2", "time": AFTER},
        {"lost_events": {"num_events_lost": 4, "first": T_START, "last": T_END}, "node_name": "n2", "time": AFTER},
    ],
    ids=[
        "falco-drop",
        "falco-drop-other-source",
        "falco-rate",
        "falco-queue",
        "rate-limit",
        "throttle",
        "stop",
        "hubble",
    ],
)
def test_every_kind_of_loss_record_takes_its_nodes_profiles(lost: Doc) -> None:
    """G528 gave a loss a structure; the node it names is read from that structure, for every record that is one."""
    assert sensors.read([json.dumps(lost)]).lost_nodes == {"n2"}
    plan = _plan([*_canaries(), *_recording(), lost])
    assert [s["workload"] for s in plan["seccomp"]] == [WEB]
    assert "dropped events on n2" in _why(plan, DB, "both")
