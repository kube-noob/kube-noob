"""A container-runtime CLI on the node that enters a reviewed pod's container decides its RC-1 (Grok, 19 Dec, A10;
G559).

`crictl exec`, `ctr task exec`, `runc exec`, `nerdctl exec` and `docker exec` reach a running container through the
node's container runtime. The API server is not asked, so the audit log holds no `pods/exec`, and Falco and Tetragon
see a host process, not one in the pod: it was dropped. Its arguments name the container, by the ID the export's
`status.containerStatuses[].containerID` gives (crictl takes a prefix), so the pod is known.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from kube_noob.containment import profile, sensors
from tests.containment_as_read import as_read
from tests.test_containment_sensors import BASE, NS, _exported_pod
from tests.test_containment_sideways import ALL

Doc = dict[str, Any]
CID = "4f2a9c1e7b3d5a6f8e0c2b4d6a8f0e1c3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a"
NODE = "w7"


def _pod(node: str = NODE) -> Doc:
    pod = _exported_pod()
    pod["spec"]["nodeName"] = node
    pod["status"]["containerStatuses"] = [{"name": "app", "containerID": f"containerd://{CID}", "ready": True}]
    return pod


def _falco_host(cmdline: str, exe: str = "/usr/bin/crictl", host: str = NODE) -> Doc:
    return {
        "output": "Notice ops: host process",
        "priority": "Notice",
        "rule": "ops: host process",
        "source": "syscall",
        "time": "2026-12-08T11:00:00.000000000Z",
        "hostname": host,
        "output_fields": {
            "container.id": "host",
            "evt.type": "execve",
            "proc.name": exe.rsplit("/", 1)[-1],
            "proc.exepath": exe,
            "proc.cmdline": cmdline,
        },
    }


def _tetragon_host(binary: str, arguments: str, node: str = NODE) -> Doc:
    return {
        "process_exec": {"process": {"binary": binary, "arguments": arguments}},
        "node_name": node,
        "time": "2026-12-08T11:00:00Z",
    }


def _run(events: list[Doc], pod: Doc | None = None) -> Doc:
    read = sensors.read(json.dumps(e) for e in events)
    docs = copy.deepcopy([pod if pod is not None else _pod(), *BASE])
    return as_read(docs, profile.Profile(ALL), input_digest="d" * 64, sensors=read)


def _web(report: Doc) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == f"Pod/{NS}/web"]
    return dict(found)


def _entered(report: Doc) -> list[str]:
    """The reasons G559 gave: none for anything that does not enter a reviewed container. The verdict without them
    is the sensor file's own (this one proves no coverage), so the negative controls read the reasons."""
    return [r for r in _web(report)["reasons"] if "G559" in r]


def test_crictl_exec_into_a_reviewed_container_is_not_a_pass() -> None:
    web = _web(_run([_falco_host(f"crictl exec -it {CID[:13]} sh")]))
    assert web["verdict"] != "contained" and web["objectives"]["RC-1"] != "contained"
    (why,) = [r for r in web["reasons"] if "G559" in r]
    assert "crictl exec" in why and f"node {NODE}" in why and "outside the API server" in why


def test_ctr_task_exec_seen_by_tetragon() -> None:
    report = _run([_tetragon_host("/usr/bin/ctr", f"-n k8s.io task exec --exec-id dbg {CID} sh")])
    assert _web(report)["objectives"]["RC-1"] != "contained" and _entered(report)


def test_runc_exec_by_the_full_id() -> None:
    report = _run([_falco_host(f"runc --root /run/containerd/runc/k8s.io exec -t {CID} sh", "/usr/bin/runc")])
    assert _web(report)["objectives"]["RC-1"] != "contained" and _entered(report)


def test_the_negative_control_reading_a_container_enters_nothing() -> None:
    for line in (f"crictl inspect {CID[:13]}", f"crictl logs {CID[:13]}", "crictl ps -a", f"ctr task ls {CID}"):
        exe = "/usr/bin/ctr" if line.startswith("ctr") else "/usr/bin/crictl"
        assert not _entered(_run([_falco_host(line, exe)])), line


def test_an_id_the_export_does_not_hold_names_no_reviewed_pod() -> None:
    assert not _entered(_run([_falco_host("crictl exec -it 0123456789abcdef sh")]))


def test_a_prefix_shorter_than_twelve_digits_names_nothing() -> None:
    assert not _entered(_run([_falco_host(f"crictl exec -it {CID[:8]} sh")]))


def test_the_same_command_on_another_node_is_not_this_pods() -> None:
    assert not _entered(_run([_falco_host(f"crictl exec -it {CID[:13]} sh", host="w9")]))


def test_a_program_named_like_a_runtime_inside_a_container_is_the_containers_own() -> None:
    event = _falco_host(f"crictl exec -it {CID[:13]} sh")
    event["output_fields"]["container.id"] = "abc123def456"
    assert not _entered(_run([event]))
