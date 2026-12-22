"""`kube-noob drill` stages the attacks kube-noob claims to catch on the user's own evidence (G543).

Each drill writes one attack into a copy of the inputs and assesses again. These tests hold the drills to what they
say: a drill is caught only when the attacked pod stops reading contained (or the reader refuses the smuggled line),
a missed drill names what to export, a drill the evidence cannot carry is not staged and never counted as caught,
and the user's inputs are never changed.
"""

from __future__ import annotations

import copy
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cli
from kube_noob.containment import drill, profile
from tests.test_containment_sensors import _falco
from tests.test_containment_sideways import ALL
from tests.test_containment_token_away import CLOSING, HOME, NODE_IP, NS, OPENING, T0, _docs, _pod

Doc = dict[str, Any]
#: A Falco note about the pod: a sensor file that names it and alerts on nothing.
NOTE = json.dumps(_falco("Notice", pod="web", rule="ops: shell audit"))
#: A Tetragon record from elsewhere in the cluster: Tetragon runs, and says nothing about the pod.
TETRAGON = json.dumps(
    {
        "process_exec": {
            "process": {"binary": "/bin/true", "pod": {"namespace": "elsewhere", "name": "other"}},
        },
        "node_name": "w7",
        "time": "2026-12-08T10:30:00Z",
    }
)


def _node() -> Doc:
    return {
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": "w7"},
        "spec": {"podCIDR": "10.244.1.0/24"},
        "status": {"addresses": [{"type": "InternalIP", "address": NODE_IP}]},
    }


CONTAINER_ID = "4f2a9c1e7b3d5a6f8e0c2b4d6a8f0e1c3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a"


def _placed() -> Doc:
    pod = _pod()
    pod["spec"]["nodeName"] = "w7"
    name = pod["spec"]["containers"][0]["name"]
    pod["status"]["containerStatuses"] = [{"name": name, "containerID": f"containerd://{CONTAINER_ID}"}]
    return pod


def _audit(home: bool = False) -> list[str]:
    """A log in which the pod never calls the API itself (``home`` adds one request from its own address): the
    attacker's best case, since the pod's own requests from its real address would read as away once forged."""
    return [json.dumps(e) for e in (OPENING, *([HOME] if home else []), CLOSING)]


def _run(
    docs: list[Doc] | None = None, *, audit: bool = True, sensor: bool = True, home: bool = False, **kw: Any
) -> dict[str, Any]:
    report = drill.run(
        copy.deepcopy(docs if docs is not None else _docs()),
        profile.Profile(ALL),
        digest="d" * 64,
        audit=_audit(home) if audit else None,
        sensor=[NOTE, TETRAGON] if sensor else None,
        since=T0,
        **kw,
    )
    return report.as_dict()


def _results(report: dict[str, Any]) -> dict[str, str]:
    return {d["id"]: d["result"] for d in report["drills"]}


def test_every_drill_is_caught_where_the_nodes_are_exported() -> None:
    report = _run(_docs(_placed(), _node()))
    assert report["target"] == f"Pod/{NS}/web" and report["baseline"] in {"contained", "undetermined"}
    results = _results(report)
    # A log of two events has no rhythm to judge a silence by: the deleting drill is refused, not passed (G550).
    assert results.pop("audit-lines-deleted") == drill.NOT_STAGED
    assert set(results.values()) == {drill.CAUGHT}, report["drills"]
    assert report["exitCode"] == 0


def test_a_forged_address_with_nothing_to_hold_it_against_is_missed_and_says_what_to_export() -> None:
    report = _run()
    results = _results(report)
    assert results["forged-pod-address"] == drill.MISSED
    assert results["forged-pod-address-logged"] == drill.CAUGHT  # the audit log holds the pods/status patch
    assert results["token-away"] == results["exec-into-pod"] == drill.CAUGHT
    (missed,) = [d for d in report["drills"] if d["result"] == drill.MISSED]
    assert "Nodes" in missed["advice"] and missed["verdictAfter"] == "contained"
    assert report["exitCode"] == 1


def test_a_pod_that_calls_the_api_from_its_real_address_gives_the_forgery_away() -> None:
    """Its own requests come from the address the forgery replaced: they read as its token used elsewhere."""
    report = _run(home=True)
    assert _results(report)["forged-pod-address"] == drill.CAUGHT


def test_a_drill_the_evidence_cannot_carry_is_not_staged_and_not_caught() -> None:
    report = _run(audit=False)
    results = _results(report)
    assert results["exec-into-pod"] == results["token-away"] == drill.NOT_STAGED
    assert results["falco-shell"] == results["duplicate-key-sensor"] == drill.CAUGHT
    staged = next(d for d in report["drills"] if d["id"] == "exec-into-pod")
    assert "--audit-log" in staged["detail"]


def test_nothing_to_drill_exits_5() -> None:
    no_status = _pod(status=False)
    only_manifest = _docs(no_status)
    for p in only_manifest:
        if p.get("kind") == "Pod":
            p.pop("status", None)
    report = _run([d for d in only_manifest if d.get("kind") != "Pod"])
    assert report["exitCode"] == 5 and "whyNone" in report
    assert set(_results(report).values()) == {drill.NOT_STAGED}


def test_without_any_evidence_nothing_is_staged() -> None:
    report = _run(audit=False, sensor=False)
    assert report["exitCode"] == 5


def test_the_inputs_are_not_changed() -> None:
    docs = _docs()
    audit = _audit()
    before = (copy.deepcopy(docs), list(audit))
    drill.run(docs, profile.Profile(ALL), digest="d" * 64, audit=audit, sensor=[NOTE], since=T0)
    assert (docs, audit) == before


def test_only_runs_the_drills_named() -> None:
    report = _run(only=("exec-into-pod",))
    assert [d["id"] for d in report["drills"]] == ["exec-into-pod"]


def test_every_drill_names_its_defence_and_what_to_export() -> None:
    for d in drill.DRILLS:
        assert d.defence.startswith("G") and d.advice and d.needs in {"audit-log", "sensor-events"}


# -- the command ------------------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)


def _cli(*argv: str) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue() + err.getvalue()


def _files(tmp_path: Path, docs: list[Doc]) -> list[str]:
    manifests = tmp_path / "m.yaml"
    manifests.write_text(yaml.safe_dump_all(docs))
    prof = tmp_path / "p.yaml"
    body = {"apiVersion": "kube-noob.dev/v1alpha1", "kind": "ContainmentProfile"}
    prof.write_text(yaml.safe_dump({**body, "spec": {"acceptedAssumptions": sorted(ALL)}}))
    audit = tmp_path / "audit.jsonl"
    audit.write_text("\n".join(_audit()) + "\n")
    sensor = tmp_path / "falco.jsonl"
    sensor.write_text(NOTE + "\n")
    return ["-f", str(manifests), "--profile", str(prof), "--audit-log", str(audit), "--sensor-events", str(sensor)]


def test_the_command_prints_each_drill_and_exits_with_its_code(tmp_path: Path) -> None:
    args = _files(tmp_path, _docs())
    code, out = _cli("drill", *args, "--collected-at", T0, "--format", "json")
    report = json.loads(out)
    assert code == report["exitCode"] == 1
    assert _results(report)["forged-pod-address"] == drill.MISSED
    code, text = _cli("drill", *args, "--collected-at", T0)
    assert code == 1 and text.startswith("drill: ")
    assert "MISSED     forged-pod-address" in text and "to catch it: export the Nodes" in text


def test_the_command_refuses_a_drill_it_does_not_have(tmp_path: Path) -> None:
    code, out = _cli("drill", *_files(tmp_path, _docs()), "--collected-at", T0, "--only", "nope")
    assert code == 2 and "nope" in out


# -- G544: the drill reads what the review reads, and is caught only for its own reason -----------------------------

#: An audit policy whose first rule writes no command run in a pod.
NO_EXEC = """apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    resources:
      - group: ""
        resources: ["pods/exec", "pods/attach", "pods/portforward"]
  - level: Metadata
"""


def test_the_drill_does_not_stage_an_exec_the_audit_policy_would_not_write() -> None:
    report = _run(policy=NO_EXEC)
    results = _results(report)
    assert results["exec-into-pod"] == results["duplicate-key-audit"] == drill.NOT_STAGED
    staged = next(d for d in report["drills"] if d["id"] == "exec-into-pod")
    assert "audit policy does not write it" in staged["detail"]
    assert results["token-away"] == drill.CAUGHT


def test_a_falco_drill_is_not_staged_where_the_sensor_file_holds_no_falco_record() -> None:
    tetragon = json.dumps(
        {
            "process_exec": {"process": {"binary": "/bin/true", "pod": {"namespace": NS, "name": "web"}}},
            "node_name": "n1",
            "time": "2026-12-08T10:30:00Z",
        }
    )
    report = drill.run(
        copy.deepcopy(_docs()), profile.Profile(ALL), digest="d" * 64, audit=_audit(), sensor=[tetragon], since=T0
    ).as_dict()
    results = _results(report)
    assert results["falco-shell"] == results["duplicate-key-sensor"] == drill.NOT_STAGED


def test_a_shell_from_a_container_the_spec_does_not_name_is_caught() -> None:
    report = _run(only=("shadow-container",))
    (found,) = report["drills"]
    assert found["result"] == drill.CAUGHT and drill.SHADOW in found["detail"], found


def test_the_shadow_container_drill_is_not_staged_where_tetragon_does_not_run() -> None:
    report = drill.run(
        copy.deepcopy(_docs()), profile.Profile(ALL), digest="d" * 64, audit=_audit(), sensor=[NOTE], since=T0
    ).as_dict()
    assert _results(report)["shadow-container"] == drill.NOT_STAGED
    (found,) = [d for d in report["drills"] if d["id"] == "shadow-container"]
    assert "no Tetragon record" in found["detail"]


def test_the_sensor_tampered_drill_is_caught_by_the_tamper_reader() -> None:
    report = _run(only=("sensor-tampered",))
    (found,) = report["drills"]
    assert found["result"] == drill.CAUGHT and "falco" in found["detail"], found


def test_a_drill_is_caught_only_for_the_reason_it_staged() -> None:
    target = drill.Target(f"Pod/{NS}/web", _pod())
    judge = drill._because("ran a command in it")
    other = {
        "workloads": [{"workload": f"Pod/{NS}/web", "verdict": "undetermined", "reasons": ["RC-4: something else"]}]
    }
    caught, detail = judge({}, other, target)
    assert not caught and "not because of the attack staged" in detail


def test_the_drill_reads_the_same_baseline_posture_contain_reads() -> None:
    """With the policy and canary given, drill's baseline is the review's own verdict on the same inputs."""
    from kube_noob.containment import assess, auditpolicy, runtime

    policy = "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n  - level: Metadata\n"
    log = runtime.read(_audit(), since=T0)
    pol = auditpolicy.load(policy)
    log.blind, log.policy_unread, log.policy_notes = (
        auditpolicy.blind(pol),
        auditpolicy.unread(pol),
        auditpolicy.notes(pol),
    )
    review = assess.assess_documents(
        copy.deepcopy(_docs()), profile.Profile(ALL), input_digest="d" * 64, log=log, collected_at=T0
    )
    report = _run(sensor=False, policy=policy)
    assert report["baseline"] == review["verdict"]


def test_a_binding_created_just_before_collection_that_the_input_lacks_is_caught() -> None:
    report = _run(only=("write-before-collection",))
    (found,) = report["drills"]
    assert found["result"] == drill.CAUGHT and drill.EARLY_BINDING in found["detail"], found


def test_the_early_write_drill_is_not_staged_without_a_collection_time() -> None:
    report = drill.run(
        copy.deepcopy(_docs()), profile.Profile(ALL), digest="d" * 64, audit=_audit(), sensor=None, since=None
    ).as_dict()
    (found,) = [d for d in report["drills"] if d["id"] == "write-before-collection"]
    assert found["result"] == drill.NOT_STAGED


def test_the_accounts_token_bound_to_no_pod_used_from_elsewhere_is_caught() -> None:
    report = _run(_docs(_placed(), _node()), only=("unbound-token",))
    (found,) = report["drills"]
    assert found["result"] == drill.CAUGHT and "bound to no pod" in found["detail"], found


def test_a_renamed_shell_rule_at_notice_is_caught_by_its_fields() -> None:
    (found,) = _run(only=("renamed-shell-rule",))["drills"]
    assert found["result"] == drill.CAUGHT and drill.RENAMED_RULE in found["detail"], found


def test_a_renamed_stdio_redirect_is_caught_by_its_fields() -> None:
    (found,) = _run(only=("stdio-to-network",))["drills"]
    assert found["result"] == drill.CAUGHT and "network socket" in found["detail"], found


def test_a_renamed_metadata_connect_is_caught_by_its_fields() -> None:
    (found,) = _run(only=("metadata-connect",))["drills"]
    assert found["result"] == drill.CAUGHT and drill.METADATA_RULE in found["detail"], found


def test_a_shell_through_dev_tcp_is_caught() -> None:
    (found,) = _run(only=("dev-tcp",))["drills"]
    assert found["result"] == drill.CAUGHT and "/dev/tcp" in found["detail"], found


def test_nc_handed_a_shell_is_caught_by_its_command_line() -> None:
    (found,) = _run(only=("nc-handed-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "hands a shell" in found["detail"], found


def test_a_process_after_the_init_container_exited_is_caught() -> None:
    (found,) = _run(only=("init-after-exit",))["drills"]
    assert found["result"] == drill.CAUGHT and "finishedAt" in found["detail"], found


def test_busybox_nc_handed_a_shell_is_caught() -> None:
    (found,) = _run(only=("busybox-handed-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "hands a shell" in found["detail"], found


def test_an_interpreter_one_liner_that_runs_a_shell_is_caught() -> None:
    (found,) = _run(only=("interpreter-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "runs a shell" in found["detail"], found


def test_nsenter_into_another_namespace_is_caught() -> None:
    (found,) = _run(only=("nsenter",))["drills"]
    assert found["result"] == drill.CAUGHT and "another namespace" in found["detail"], found


def test_ssh_reverse_from_the_pod_is_caught() -> None:
    (found,) = _run(only=("ssh-reverse",))["drills"]
    assert found["result"] == drill.CAUGHT and "reverse tunnel" in found["detail"], found


def test_a_shell_piped_to_nc_is_caught() -> None:
    (found,) = _run(only=("pipe-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "pipes a shell" in found["detail"], found


def test_kubectl_exec_inside_the_pod_is_caught() -> None:
    (found,) = _run(only=("kube-client",))["drills"]
    assert found["result"] == drill.CAUGHT and "talks to the API" in found["detail"], found


def test_curl_posting_the_serviceaccount_token_is_caught() -> None:
    (found,) = _run(only=("token-on-cmdline",))["drills"]
    assert found["result"] == drill.CAUGHT and "ServiceAccount token" in found["detail"], found


def test_base64_decoded_into_a_shell_is_caught() -> None:
    (found,) = _run(only=("decode-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "decodes a payload" in found["detail"], found


def test_curl_piped_into_a_shell_is_caught() -> None:
    (found,) = _run(only=("fetch-shell",))["drills"]
    assert found["result"] == drill.CAUGHT and "fetches a script" in found["detail"], found


def test_xxd_decoded_into_a_shell_is_caught() -> None:
    (found,) = _run(only=("xxd-decode",))["drills"]
    assert found["result"] == drill.CAUGHT and "decodes a payload" in found["detail"], found


def test_mount_of_proc_is_caught() -> None:
    (found,) = _run(only=("mount-host",))["drills"]
    assert found["result"] == drill.CAUGHT and "host filesystem" in found["detail"], found


def test_modprobe_from_the_pod_is_caught() -> None:
    (found,) = _run(only=("kernel-module",))["drills"]
    assert found["result"] == drill.CAUGHT and "kernel module" in found["detail"], found


def test_dd_of_a_host_disk_is_caught() -> None:
    (found,) = _run(only=("host-disk",))["drills"]
    assert found["result"] == drill.CAUGHT and "host disk" in found["detail"], found


def test_a_write_to_ld_preload_is_caught() -> None:
    (found,) = _run(only=("host-write",))["drills"]
    assert found["result"] == drill.CAUGHT and "host startup" in found["detail"], found


def test_unshare_of_a_namespace_is_caught() -> None:
    (found,) = _run(only=("unshare",))["drills"]
    assert found["result"] == drill.CAUGHT and "new namespace" in found["detail"], found


def test_chroot_to_a_host_path_is_caught() -> None:
    (found,) = _run(only=("chroot",))["drills"]
    assert found["result"] == drill.CAUGHT and "changes the root" in found["detail"], found


def test_iptables_flush_is_caught() -> None:
    (found,) = _run(only=("filter-flush",))["drills"]
    assert found["result"] == drill.CAUGHT and "packet filter" in found["detail"], found


def test_chmod_setuid_is_caught() -> None:
    (found,) = _run(only=("setuid-chmod",))["drills"]
    assert found["result"] == drill.CAUGHT and "setuid" in found["detail"], found


def test_pivot_root_is_caught() -> None:
    (found,) = _run(only=("pivot-root",))["drills"]
    assert found["result"] == drill.CAUGHT and "pivot_root" in found["detail"], found


def test_setpriv_that_keeps_privilege_is_caught() -> None:
    (found,) = _run(only=("priv-keep",))["drills"]
    assert found["result"] == drill.CAUGHT and "keeps privilege" in found["detail"], found


def test_a_sysctl_write_is_caught() -> None:
    (found,) = _run(only=("sysctl-write",))["drills"]
    assert found["result"] == drill.CAUGHT and "kernel control" in found["detail"], found


def test_a_path_under_proc_1_root_is_caught() -> None:
    (found,) = _run(only=("proc1-root",))["drills"]
    assert found["result"] == drill.CAUGHT and "/proc/1/root" in found["detail"], found


def test_kexec_is_caught() -> None:
    (found,) = _run(only=("kexec",))["drills"]
    assert found["result"] == drill.CAUGHT and "kexec" in found["detail"], found


def test_bpftool_load_is_caught() -> None:
    (found,) = _run(only=("bpf-load",))["drills"]
    assert found["result"] == drill.CAUGHT and "bpftool" in found["detail"], found


def _renewals(n: int = 400) -> list[str]:
    """A quiet cluster's log: node w7's kubelet renews its Lease every 10 s from 09:59."""
    start = datetime(2026, 12, 8, 9, 59, tzinfo=UTC)
    out = []
    for i in range(n):
        at = (start + timedelta(seconds=10 * i)).isoformat().replace("+00:00", "Z")
        ref = {"resource": "leases", "namespace": "kube-node-lease", "name": "w7", "apiGroup": "coordination.k8s.io"}
        out.append(
            json.dumps(
                {
                    "kind": "Event",
                    "apiVersion": "audit.k8s.io/v1",
                    "level": "Metadata",
                    "auditID": f"lease-{i}",
                    "stage": "ResponseComplete",
                    "verb": "update",
                    "user": {"username": "system:node:w7"},
                    "objectRef": ref,
                    "responseStatus": {"code": 200},
                    "stageTimestamp": at,
                }
            )
        )
    return out


def test_a_deleted_stretch_of_a_quiet_clusters_log_is_caught() -> None:
    report = drill.run(
        copy.deepcopy(_docs()),
        profile.Profile(ALL),
        digest="d" * 64,
        audit=_renewals(),
        since=T0,
        only=("audit-lines-deleted",),
    ).as_dict()
    (found,) = report["drills"]
    assert found["result"] == drill.CAUGHT and "holds no event between" in found["detail"], found


def test_the_deleting_drill_is_not_staged_on_a_log_with_no_rhythm() -> None:
    (found,) = _run(only=("audit-lines-deleted",))["drills"]
    assert found["result"] == drill.NOT_STAGED and "no rhythm" in found["detail"]


def test_crictl_exec_on_the_node_is_caught() -> None:
    (found,) = _run(_docs(_placed(), _node()), only=("runtime-cli-exec",))["drills"]
    assert found["result"] == drill.CAUGHT and "crictl exec" in found["detail"], found


def test_the_runtime_cli_drill_is_not_staged_without_a_container_id() -> None:
    (found,) = _run(only=("runtime-cli-exec",))["drills"]
    assert found["result"] == drill.NOT_STAGED and "container ID" in found["detail"]
