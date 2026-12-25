"""`kube-noob posture host` (G664): protections the kernel was started without, and a node its pods can starve."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import host, kubelet
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
HEAD = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration"}
SAFE = {"meltdown": "Mitigation: PTI", "spectre_v1": "Mitigation: usercopy/swapgs barriers",
        "spectre_v2": "Mitigation: Retpolines; IBPB: conditional; STIBP: disabled; RSB filling; BHI: Not affected",
        "l1tf": "Not affected"}  # fmt: skip
RESERVED: Obj = {"systemReserved": {"memory": "1Gi"}, "podPidsLimit": 4096}


def holes(**held: str) -> tuple[str, str]:
    lines = {**SAFE, **held}
    return "holes", "".join(f"/sys/devices/system/cpu/vulnerabilities/{k}:{v}\n" for k, v in lines.items())


def running(**held: Any) -> kubelet.Sources:
    return kubelet.Sources(running=("configz", documents_from_objects([{"kubeletconfig": held}])))


def files(flags: str = "kubelet --config=/c.yaml", config: Obj | None = None, dropins: Any = None) -> kubelet.Sources:
    given = ("c.yaml", documents_from_objects([{**HEAD, **config}])) if config is not None else None
    return kubelet.Sources(cmdline=flags.replace(" ", "\0") + "\0", config=given, dropins=dropins)


def machine_config(name: str, arguments: Any) -> tuple[str, Any]:
    o = {"apiVersion": "machineconfiguration.openshift.io/v1", "kind": "MachineConfig", "metadata": {"name": name},
         "spec": {"kernelArguments": arguments}}  # fmt: skip
    return name, documents_from_objects([o])


def kernel(line: str, says: tuple[str, str] | None = None, accept: Any = ()) -> Obj:
    return host.report(host.Sources(cmdline=("cmdline", line + "\n"), holes=says or holes()), accept)


def found(r: Obj) -> dict[str, str]:
    return {f["acceptAs"]: f["severity"] for f in r["findings"]}


# -- the arguments ----------------------------------------------------------------------------------------------------


def test_the_line_is_split_as_the_kernel_splits_it() -> None:
    line = 'root=UUID=1 ro dyndbg="file a.c +p" "x y=z" page-poison=1 quiet --  nokaslr'
    assert host.words(line) == [
        ("root", "UUID=1"), ("ro", None), ("dyndbg", "file a.c +p"), ("x y", "z"), ("page_poison", "1"),
        ("quiet", None),
    ]  # fmt: skip


@pytest.mark.parametrize(("text", "number"), [
    ("0", 0), ("1", 1), ("00", 0), ("0x0", 0), ("+0", 0), ("010", 8), ("08", None), ("off", None), ("", None),
    (None, None), ("-0", None), ("0 ", None),
])  # fmt: skip
def test_a_number_is_read_as_the_kernel_reads_it(text: str | None, number: int | None) -> None:
    assert host._number(text) == number


def test_an_ordinary_line_is_fine() -> None:
    r = kernel("BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet mitigations=auto selinux=1 enforcing=1 audit=1 pti=on")
    assert (r["verdict"], r["findings"]) == ("ok", [])


@pytest.mark.parametrize(("line", "key", "severity"), [
    ("selinux=0", "kernel:selinux=0", "high"),
    ("enforcing=0", "kernel:enforcing=0", "high"),
    ("enforcing=1 enforcing=0", "kernel:enforcing=0", "high"),
    ("apparmor=0", "kernel:apparmor=0", "medium"),
    ("lsm=lockdown,yama,bpf", "kernel:lsm=lockdown,yama,bpf", "high"),
    ("security=none", "kernel:security=none", "high"),
    ("audit=off", "kernel:audit=off", "low"),
    ("nokaslr", "kernel:nokaslr", "medium"),
    ("norandmaps", "kernel:norandmaps", "medium"),
    ("rodata=off", "kernel:rodata=off", "high"),
    ("nosmep", "kernel:nosmep", "medium"),
    ("clearcpuid=smap", "kernel:clearcpuid=smap", "medium"),
    ("clearcpuid=100,308", "kernel:clearcpuid=100,308", "medium"),
])  # fmt: skip
def test_what_is_switched_off_is_found(line: str, key: str, severity: str) -> None:
    r = kernel(f"ro {line} quiet")
    assert found(r) == {key: severity} and r["verdict"] == "at-risk"
    assert kernel(f"ro {line} quiet", accept=[key])["verdict"] == "ok"


@pytest.mark.parametrize("line", [
    "selinux=0 selinux=1", "enforcing=0 enforcing=1", "ro -- selinux=0 nokaslr mitigations=off",
    "selinux=0 security=apparmor", "selinux=0 lsm=lockdown,yama,apparmor", "apparmor=0 security=selinux",
    "apparmor=0 lsm=selinux,bpf", 'x="a selinux=0 b"', "xselinux=0", "selinux.x=0", "rodata=full", "audit=1",
    "security=none lsm=selinux", "clearcpuid=514", "nokaslr_x", "enforcing=0 security=apparmor",
])  # fmt: skip
def test_what_does_not_count_is_not_found(line: str) -> None:
    assert found(kernel(line)) == {}


def test_what_else_is_on_the_line_is_never_shown() -> None:
    r = kernel("rd.luks.key=hunter2 ip=10.0.0.1 token=abc123 mitigations=off", holes(meltdown="Vulnerable"))
    assert "hunter2" not in json.dumps(r) and "abc123" not in json.dumps(r) and "10.0.0.1" not in json.dumps(r)


# -- holes of the processor -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "hole"), [
    ("mitigations=off", "meltdown"), ("mitigations=auto,no_user_kernel", "meltdown"), ("nopti", "meltdown"),
    ("pti=off", "meltdown"), ("kpti=0", "meltdown"), ("nospectre_v1", "spectre_v1"), ("l1tf=off", "l1tf"),
    ("spectre-v2=off", "spectre_v2"), ("mds=off", "mds"), ("retbleed=off", "retbleed"),
    ("spec_store_bypass_disable=off", "spec_store_bypass"), ("ssbd=force-off", "spec_store_bypass"),
])  # fmt: skip
def test_a_switch_that_leaves_a_hole_open(line: str, hole: str) -> None:
    r = kernel(line, holes(**{hole: "Vulnerable"}))
    key = f"kernel:{line.replace('spectre-v2', 'spectre_v2')}"
    assert found(r) == {key: "high"}
    assert hole in r["findings"][0]["detail"]


def test_a_switch_that_leaves_nothing_open_is_only_told() -> None:
    r = kernel("mitigations=off", holes(meltdown="Not affected"))
    assert r["verdict"] == "ok" and any("mitigations=off" in n and "nothing open" in n for n in r["notes"])
    r = kernel("retbleed=off")
    assert r["verdict"] == "ok" and any("does not know that hole" in n for n in r["notes"])


@pytest.mark.parametrize("line", ["mitigations=auto,nosmt", "pti=auto", "spectre_v2=retpoline", "l1tf=flush",
                                  "mitigations=off mitigations=auto", "kpti=1"])  # fmt: skip
def test_a_hole_no_argument_explains_is_one_finding_of_its_own(line: str) -> None:
    r = kernel(line, holes(mds="Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown",
                           spectre_v2="Mitigation: Enhanced IBRS; BHI: Vulnerable"))  # fmt: skip
    assert found(r) == {"kernel:open:mds+spectre_v2": "low"}


def test_without_what_the_kernel_says_a_switch_counts_and_its_absence_settles_nothing() -> None:
    r = host.report(host.Sources(cmdline=("cmdline", "ro mitigations=off")))
    assert found(r) == {"kernel:mitigations=off": "high"}
    r = host.report(host.Sources(cmdline=("cmdline", "ro")))
    assert r["verdict"] == "not-determined" and [u["acceptAs"] for u in r["notDetermined"]] == ["kernel:holes"]


def test_hyper_threading_and_guests_are_no_finding() -> None:
    says = {"mds": "Mitigation: Clear CPU buffers; SMT vulnerable", "srbds": "Unknown: Dependent on hypervisor status"}
    r = kernel("ro", holes(**says, vmscape="Vulnerable", itlb_multihit="KVM: Vulnerable"))
    assert r["verdict"] == "ok"
    assert any("share a core" in n for n in r["notes"]) and any("srbds" in n for n in r["notes"])


@pytest.mark.parametrize("text", [
    "", "Vulnerable\n", "/etc/passwd:root\n", "/sys/devices/system/cpu/vulnerabilities/mds:Not affected\n",
    holes()[1] + "/sys/devices/system/cpu/vulnerabilities/meltdown:Vulnerable\n",
])  # fmt: skip
def test_a_list_of_holes_that_is_none_settles_nothing(text: str) -> None:
    r = kernel("ro", ("holes", text))
    assert (r["verdict"], len(r["notDetermined"])) == ("not-determined", 1)
    assert found(kernel("nokaslr", ("holes", text))) == {"kernel:nokaslr": "medium"}


@pytest.mark.parametrize("line", ["", "ro\nquiet", "/usr/bin/kubelet --v=2", "kubelet\0--v=2"])
def test_a_line_that_is_not_the_kernels_settles_nothing(line: str) -> None:
    assert kernel(line)["verdict"] == "not-determined"


# -- MachineConfigs ---------------------------------------------------------------------------------------------------


def test_what_a_machine_config_asks_for() -> None:
    given = [machine_config("99-a", ["nokaslr mitigations=off", "enforcing=0"]), machine_config("99-b", ["nokaslr"]),
             machine_config("99-c", None)]  # fmt: skip
    r = host.report(host.Sources(machine_configs=given))
    assert found(r) == {
        "declared:nokaslr": "medium",
        "declared:mitigations=off": "high",
        "declared:enforcing=0": "high",
    }
    text = next(f for f in r["findings"] if f["acceptAs"] == "declared:nokaslr")
    assert "99-a, 99-b" in text["detail"] and "spec.kernelArguments" in text["fix"]
    assert host.report(host.Sources(machine_configs=[machine_config("ok", ["quiet"])]))["verdict"] == "ok"


@pytest.mark.parametrize("arguments", ["nokaslr", [1], {"a": "b"}])
def test_a_machine_config_of_another_shape_settles_nothing(arguments: Any) -> None:
    r = host.report(host.Sources(machine_configs=[machine_config("x", arguments)]))
    assert r["verdict"] == "not-determined"


# -- what is set aside ------------------------------------------------------------------------------------------------


def starve(given: kubelet.Sources, accept: Any = ()) -> Obj:
    return host.report(host.Sources(kubelet=given), accept)


def test_a_kubelet_as_kubeadm_leaves_it() -> None:
    r = starve(files(config={}))
    assert found(r) == {"host:memory": "medium", "host:processes": "medium"}
    assert starve(files(config={}), ["host:memory", "host:processes"])["verdict"] == "ok"


@pytest.mark.parametrize("held", [
    RESERVED,
    {"kubeReserved": {"memory": "500Mi", "pid": "1000"}, "systemReserved": {}},
    {**RESERVED, "evictionHard": {"memory.available": "100Mi", "nodefs.available": "10%"}},
    {**RESERVED, "evictionHard": {"imagefs.available": "15%"}, "mergeDefaultEvictionSettings": True},
    {**RESERVED, "enforceNodeAllocatable": ["pods", "system-reserved"]},
])  # fmt: skip
def test_a_node_with_something_set_aside(held: Obj) -> None:
    assert starve(files(config=held))["verdict"] == starve(running(**held))["verdict"] == "ok"


@pytest.mark.parametrize(("held", "key"), [
    ({"systemReserved": {"cpu": "500m"}}, "host:memory"),
    ({"systemReserved": {"memory": "0"}}, "host:memory"),
    ({"podPidsLimit": 0}, "host:processes"), ({"podPidsLimit": -1}, "host:processes"),
    ({"evictionHard": {}}, "host:evict:memory.available+nodefs.available"),
    ({"evictionHard": {"nodefs.available": "0%", "memory.available": "1Gi"}}, "host:evict:nodefs.available"),
    ({"evictionHard": {"nodefs.available": "10%", "memory.available": "100%"}}, "host:evict:memory.available"),
    ({"enforceNodeAllocatable": []}, "host:no-limit"), ({"enforceNodeAllocatable": ["none"]}, "host:no-limit"),
    ({"cgroupsPerQOS": False}, "host:no-limit"),
])  # fmt: skip
def test_what_lets_the_pods_starve_it(held: Obj, key: str) -> None:
    assert found(starve(files(config={**RESERVED, **held}))) == {key: "medium"}
    assert found(starve(running(**{**RESERVED, **held}))) == {key: "medium"}


def test_flags_and_drop_ins_count() -> None:
    flags = "kubelet --config=/c.yaml --config-dir=/d --system-reserved=memory=1Gi,pid=1000"
    dropin = documents_from_objects([{**HEAD, "podPidsLimit": 100}])
    assert starve(files(flags, {}, [("a.conf", dropin)]))["verdict"] == "ok"
    assert found(starve(files("kubelet --config=/c.yaml --pod-max-pids=-1", RESERVED))) == {"host:processes": "medium"}
    hard = files("kubelet --config=/c.yaml --eviction-hard=memory.available<1Gi", RESERVED)
    assert found(starve(hard)) == {"host:evict:nodefs.available": "medium"}


@pytest.mark.parametrize("given", [
    files(config=None), files("kubelet --config=/c.yaml --config-dir=/d", RESERVED),
    files("kubelet --config=/c.yaml --new-flag=1", RESERVED), kubelet.Sources(),
    running(**{**RESERVED, "podPidsLimit": "many"}), running(systemReserved={"memory": "lots"}),
    running(evictionHard="x"),
])  # fmt: skip
def test_what_is_not_known_is_not_ok(given: kubelet.Sources) -> None:
    assert starve(given)["verdict"] == "not-determined"


# -- the command ------------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "cmdline").write_text("ro quiet\n")
    (tmp_path / "holes").write_text(holes()[1])
    (tmp_path / "configz").write_text(json.dumps({"kubeletconfig": RESERVED}))
    (tmp_path / "mc.json").write_text(json.dumps(machine_config("x", ["nokaslr"])[1][0].data))
    node = ["posture", "host", "--kernel-cmdline", str(tmp_path / "cmdline"), "--vulnerabilities",
            str(tmp_path / "holes"), "--configz", str(tmp_path / "configz")]  # fmt: skip
    assert main(node) == 0
    assert "kube-noob posture host: ok" in capsys.readouterr().out
    assert main([*node, "-f", str(tmp_path / "mc.json")]) == 1
    capsys.readouterr()
    assert main(["--format", "json", "posture", "host", "--kernel-cmdline", str(tmp_path / "cmdline")]) == 5
    assert json.loads(capsys.readouterr().out)["verdict"] == "not-determined"


@pytest.mark.parametrize("args", [[], ["--configz", "x", "--cmdline", "y"], ["-f", "HERE"], ["--kernel-cmdline", "no"]])
def test_a_wrong_call(args: list[str], tmp_path: Path) -> None:
    (tmp_path / "pod.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata: {name: x}\n")
    assert main(["posture", "host", *(str(tmp_path / "pod.yaml") if a == "HERE" else a for a in args)]) == 2
