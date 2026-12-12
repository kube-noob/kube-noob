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
from kube_noob.errors import KubeNoobError
from tests.test_containment_canary import AFTER, COLLECTED, DB_POD, NONCE, WEB_POD, _pod, _tetragon_canary
from tests.test_containment_process_drift import _exec, _image, _pinned
from tests.test_containment_sideways import BASE, NS, _dep

Doc = dict[str, Any]
WEB, DB = f"Deployment/{NS}/web", f"Deployment/{NS}/db"
RECORDER = "syscall-recorder"
NODES = {WEB_POD: "n1", DB_POD: "n2"}
#: x64 numbers: read, write, close, execve, exit_group.
CALLS = (0, 1, 3, 59, 231)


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
    at: str = AFTER,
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
        "time": at,
    }


def _recording(pods: tuple[str, ...] = (WEB_POD, DB_POD), calls: tuple[int, ...] = CALLS, **kw: Any) -> list[Doc]:
    return [_call(n, pod=pod, **kw) for pod in pods for n in calls]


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
    assert plan["tracepointPoliciesNotNamed"] == [{"policy": RECORDER, "events": 10}]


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
        "syscalls": [{"names": ["close", "execve", "exit_group", "read", "write"], "action": "SCMP_ACT_ALLOW"}],
    }
    assert got["localhostProfile"] == f"kube-noob/{NS}/deployment-web/a.json"
    assert got["window"] == {"first": AFTER, "last": AFTER, "events": 5}
    assert harden.validate_seccomp(got["profile"], "x64", "log") == []


def test_an_id_the_exporter_left_out_is_syscall_zero_and_no_abi_is_not_read() -> None:
    assert syscalls.of_tetragon(_call(None), sensors._k8s).number == 0  # type: ignore[union-attr]
    bare = _call(5)
    bare["process_tracepoint"]["args"] = [{"syscall_id": {"id": 5}}]
    assert syscalls.of_tetragon(bare, sensors._k8s).readable is False  # type: ignore[union-attr]


def test_enforce_is_written_only_when_asked_and_says_so() -> None:
    plan = _plan([*_canaries(), *_recording()], mode="enforce")
    assert _seccomp(plan)["profile"]["defaultAction"] == "SCMP_ACT_ERRNO"
    assert any("FAILS with EPERM" in line for line in plan["header"])
    assert any("rare path" in line for line in plan["header"])


def test_an_enforcing_profile_without_execve_is_not_proposed() -> None:
    events = [*_canaries(), *_recording(calls=(0, 1, 3))]
    assert "the window did not record the container starting" in _why(_plan(events, mode="enforce"), WEB)
    assert len(_plan(events)["seccomp"]) == 2  # log mode refuses nothing, so the same recording is proposed


def test_the_header_states_the_window_the_evidence_and_what_a_node_needs() -> None:
    plan = _plan([*_canaries(), *_recording()])
    text = "\n".join(plan["header"])
    assert "NOTHING HERE HAS BEEN APPLIED" in text
    assert f"canary {NONCE}" in text and "2 node(s)" in text and AFTER in text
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
        out += [_exec(b, pod=pod, parent="/usr/bin/runc" if b == "/app/server" else "/app/server") for b in binaries]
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
    capsys.readouterr()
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

    got = _seccomp(_plan([*_canaries(), *_recording(), quiet("openat"), quiet("pwrite")]))
    assert got["falcoAdded"] == ["openat"] and got["falcoNotSyscalls"] == ["pwrite"]
    assert "openat" in got["profile"]["syscalls"][0]["names"]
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
    why, built = harden._seccomp_for(WEB, "a", [], {(NS, WEB_POD): syscalls.Seen()}, sensors.SensorLog(), "log", (), {})
    assert built is None and "no pod of it on a node" in why
    why, paths, _ = harden._allowlist_for(WEB, "a", [], {(WEB, f"{NS}/{WEB_POD}", "a", "/x"): "/x"}, {}, {}, True)
    assert paths == [] and "no pod of it on a node" in why
