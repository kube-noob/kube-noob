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


def configz(**held: Any) -> Obj:
    """The answer of a running kubelet: its defaults are in it, and what is empty is left out of it."""
    hard = {"memory.available": "100Mi", "nodefs.available": "10%", "nodefs.inodesFree": "5%"}
    whole = {
        "enforceNodeAllocatable": ["pods"],
        "evictionHard": hard,
        "cgroupsPerQOS": True,
        "podPidsLimit": -1,
        **held,
    }
    if held.get("mergeDefaultEvictionSettings"):
        whole["evictionHard"] = {**hard, **held["evictionHard"]}
    return {"kubeletconfig": {k: v for k, v in whole.items() if v not in ([], {})}}


def running(**held: Any) -> kubelet.Sources:
    return kubelet.Sources(running=("configz", documents_from_objects([configz(**held)])))


def files(flags: str = "kubelet --config=/c.yaml", config: Obj | None = None, dropins: Any = None) -> kubelet.Sources:
    given = ("c.yaml", documents_from_objects([{**HEAD, **config}])) if config is not None else None
    return kubelet.Sources(cmdline=flags.replace(" ", "\0") + "\0", config=given, dropins=dropins)


def machine_config(name: str, arguments: Any) -> tuple[str, Any]:
    o = {"apiVersion": "machineconfiguration.openshift.io/v1", "kind": "MachineConfig", "metadata": {"name": name},
         "spec": {"kernelArguments": arguments}}  # fmt: skip
    return name, documents_from_objects([o])


ALL = "lockdown,capability,landlock,yama,apparmor,bpf"


def kernel(
    line: str,
    says: tuple[str, str] | None = None,
    accept: Any = (),
    modules: str | None = ALL,
    enforce: str | None = None,
) -> Obj:
    lsm = ("lsm", modules + "\n") if modules else None
    now = ("enforce", enforce) if enforce is not None else None
    given = host.Sources(cmdline=("cmdline", line + "\n"), holes=says or holes(), modules=lsm, enforce=now)
    return host.report(given, accept)


def unsettled(r: Obj) -> set[str]:
    return {u["acceptAs"].partition("@")[0] for u in r["notDetermined"]}


def found(r: Obj) -> dict[str, str]:
    return {f["acceptAs"]: f["severity"] for f in r["findings"]}


# -- the arguments ----------------------------------------------------------------------------------------------------


def test_the_line_is_split_as_the_kernel_splits_it() -> None:
    line = 'root=UUID=1 ro dyndbg="file a.c +p" "x y=z" page-poison=1 quiet --  nokaslr'
    assert host.words(line) == [
        ("root", "UUID=1"), ("ro", None), ("dyndbg", "file a.c +p"), ("x y", "z"), ("page_poison", "1"),
        ("quiet", None), ("nokaslr", None),
    ], "x86 looks for that last one by itself, wherever it is"  # fmt: skip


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
    ("audit=off", "kernel:audit=off", "low"),
    ("audit=0 audit=1", "kernel:audit=0", "low"),
    ("nokaslr", "kernel:nokaslr", "medium"),
    ("-- nokaslr", "kernel:nokaslr", "medium"),
    ('foo="x nokaslr y"', "kernel:nokaslr", "medium"),
    ("norandmaps", "kernel:norandmaps", "medium"),
    ("norandmapsx", "kernel:norandmapsx", "medium"),
    ("sysctl.kernel.randomize_va_space=0", "kernel:sysctl.kernel.randomize_va_space=0", "medium"),
    ("sysctl.kernel/randomize_va_space=0", "kernel:sysctl.kernel/randomize_va_space=0", "medium"),
    ("rodata=off", "kernel:rodata=off", "high"),
    ("rodata=0", "kernel:rodata=0", "medium"), ("rodata=nope", "kernel:rodata=nope", "medium"),
    ("sysctl/kernel/randomize_va_space=0", "kernel:sysctl/kernel/randomize_va_space=0", "medium"),
    ("nosmep", "kernel:nosmep", "medium"),
    ("clearcpuid=smap", "kernel:clearcpuid=smap", "medium"),
    ("-- clearcpuid=100,308", "kernel:clearcpuid=100,308", "medium"),
    ("clearcpuid=0308", "kernel:clearcpuid=0308", "medium"),
])  # fmt: skip
def test_what_is_switched_off_is_found(line: str, key: str, severity: str) -> None:
    r = kernel(f"ro quiet {line}")
    assert found(r) == {key: severity} and r["verdict"] == "at-risk"
    assert kernel(f"ro quiet {line}", accept=[key])["verdict"] == "ok"


@pytest.mark.parametrize("line", [
    "ro -- selinux=0 norandmaps mitigations=off", 'x="a audit=0 b"', "xselinux=0", "selinux.x=0", "rodata=full",
    "rodata=off rodata=on", "audit=1", "nokaslr_x", "nokaslr=1", "x=1\u2003nokaslr", "sysctl.vm.swappiness=0",
])  # fmt: skip
def test_what_does_not_count_is_not_found(line: str) -> None:
    r = kernel(line)
    assert (r["verdict"], found(r)) == ("ok", {})


def test_a_byte_that_is_a_space_to_the_kernel() -> None:
    assert found(kernel("x=1\udca0norandmaps")) == {"kernel:norandmaps": "medium"}


def test_a_feature_of_the_processor_that_is_hidden_is_not_settled() -> None:
    assert unsettled(kernel("clearcpuid=514")) == {"kernel:clearcpuid=514"}


# -- SELinux and AppArmor ---------------------------------------------------------------------------------------------

WITHOUT = "lockdown,capability,landlock,yama,bpf"
BY_SELINUX = "lockdown,capability,landlock,yama,selinux,bpf"


@pytest.mark.parametrize("line", [
    "selinux=0", "enforcing=0", "security=apparmor", "security=foo", "security=none", "selinux=0 apparmor=1",
    "enforcing=0 apparmor=1", "lsm=lockdown,yama", "selinux=0 selinux", "selinux=0 selinux=x", "enforcing=0 enforcing=",
    "selinux=0 lsm=landlock,yama,apparmor", "apparmor=0 selinux=1", "apparmor.enabled=0", "security=selinux",
])  # fmt: skip
def test_a_guard_that_is_taken_away_with_none_in_its_place(line: str) -> None:
    r = kernel(line, modules=WITHOUT)
    assert list(found(r).values()) == ["high"], r
    assert kernel(line, modules=None)["verdict"] != "ok"


@pytest.mark.parametrize("line", ["selinux=0", "enforcing=0", "selinux=0 security=apparmor", "lsm=yama,apparmor"])
def test_a_guard_that_was_never_the_nodes_own(line: str) -> None:
    r = kernel(line, modules=ALL)
    assert (r["verdict"], found(r)) == ("ok", {}) and any("AppArmor runs" in n for n in r["notes"])


def test_one_that_runs_and_only_writes_down() -> None:
    for enforce in (None, "0"):
        assert list(found(kernel("enforcing=0", modules=BY_SELINUX, enforce=enforce)).values()) == ["high"]
    assert found(kernel("ro", modules=BY_SELINUX, enforce="0\n")) == {"kernel:no-guard": "medium"}
    assert kernel("enforcing=0", modules=BY_SELINUX, enforce="1")["verdict"] == "ok", "switched on since"
    assert list(found(kernel("apparmor.mode=complain", modules=ALL)).values()) == ["high"]
    assert kernel("apparmor.mode=complain apparmor.mode=enforce", modules=ALL)["verdict"] == "ok"


@pytest.mark.parametrize("line", ["ro", "selinux=1 security=selinux", "apparmor=0 security=selinux",
                                  "lsm=lockdown,yama,selinux"])  # fmt: skip
def test_whether_selinux_enforces_is_asked_once(line: str) -> None:
    r = kernel(line, modules=BY_SELINUX)
    assert (found(r), unsettled(r)) == ({}, {"kernel:selinux-enforces"})
    assert kernel(line, modules=BY_SELINUX, enforce="1\n")["verdict"] == "ok"
    assert unsettled(kernel(line, modules=BY_SELINUX, enforce="Enforcing")) >= {"kernel:enforce"}


def test_whether_selinux_enforces_counts_without_the_modules() -> None:
    assert found(kernel("ro", modules=None, enforce="0")) == {"kernel:no-guard": "medium"}
    assert list(found(kernel("enforcing=0", modules=None, enforce="0")).values()) == ["high"]
    assert kernel("ro", modules=None, enforce="1")["verdict"] == "ok"


def test_a_node_without_either_and_no_word_of_it() -> None:
    assert found(kernel("ro", modules=WITHOUT)) == {"kernel:no-guard": "medium"}


def test_without_the_modules_one_switch_is_not_settled_and_two_are() -> None:
    assert kernel("selinux=0", modules=None)["verdict"] == "not-determined"
    assert list(found(kernel("selinux=0 apparmor=0", modules=None)).values()) == ["high"]
    assert unsettled(kernel("ro", modules="Permissive")) == {"kernel:modules"}


def test_a_value_is_shown_as_it_was_written() -> None:
    assert host.words('x=\u00fc "y=a \u00fc"') == [("x", "\u00fc"), ("y", "a \u00fc")]


def test_what_else_is_on_the_line_is_never_shown() -> None:
    r = kernel("rd.luks.key=hunter2 ip=10.0.0.1 token=abc123 mitigations=off", holes(meltdown="Vulnerable"))
    assert "hunter2" not in json.dumps(r) and "abc123" not in json.dumps(r) and "10.0.0.1" not in json.dumps(r)


# -- holes of the processor -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("line", "hole"), [
    ("mitigations=off", "meltdown"), ("mitigations=auto,no_user_kernel", "meltdown"), ("nopti", "meltdown"),
    ("mitigations=off mitigations=auto", "meltdown"), ("mitigations=off mitigations=bogus", "meltdown"),
    ("mitigations=offx", "meltdown"), ("pti=off", "meltdown"), ("kpti=0", "meltdown"), ("kpti=false", "meltdown"),
    ("nospectre_v1", "spectre_v1"), ("mds=off mds", "mds"), ("retbleed=off", "retbleed"),
    ("spectre-v2=off", "spectre_v2"), ("-- nospectre_v2", "spectre_v2"), ("spectre_v2=retpoline,lfence", "spectre_v2"),
    ("spec_store_bypass_disable=off", "spec_store_bypass"), ("ssbd=force-off", "spec_store_bypass"),
    ("no_rfi_flush", "meltdown"), ("nobp=0", "spectre_v2"),
])  # fmt: skip
def test_a_switch_that_leaves_a_hole_open(line: str, hole: str) -> None:
    r = kernel(line, holes(**{hole: "Vulnerable"}))
    assert list(found(r).values()) == ["high"] and hole in r["findings"][0]["detail"]


@pytest.mark.parametrize(("line", "says"), [
    ("spectre_v2_user=off", {"spectre_v2": "Mitigation: Retpolines; IBPB: disabled; STIBP: disabled"}),
    ("nospectre_bhb", {"spectre_v2": "Mitigation: CSV2, but not BHB"}),
    ("spec_rstack_overflow=ibpb-vmexit", {"spec_rstack_overflow": "Mitigation: IBPB on VMEXIT only"}),
    ("indirect_target_selection=vmexit", {"indirect_target_selection": "Mitigation: Vulnerable, KVM: Not affected"}),
])  # fmt: skip
def test_a_hole_that_is_open_in_other_words(line: str, says: dict[str, str]) -> None:
    assert found(kernel(line, holes(**says))) == {f"kernel:{line}": "high"}


def test_a_switch_that_leaves_nothing_open_is_only_told() -> None:
    clean = dict.fromkeys(SAFE, "Not affected") | {"spectre_v1": "Mitigation: __user pointer sanitization"}
    for line in ("mitigations=off", "nopti", "retbleed=off", "mds=off mds=full", "mitigations=auto,no_guest_host"):
        r = kernel(line, holes(**clean))
        assert r["verdict"] == "ok" and any(line.split()[0] in n and "nothing open" in n for n in r["notes"])


def test_what_a_switch_for_virtual_machines_opens_to_programs_too() -> None:
    line = "mitigations=auto,no_guest_host,no_guest_guest"
    assert found(kernel(line, holes(spectre_v2="Mitigation: Enhanced IBRS; BHI: Vulnerable"))) == {
        f"kernel:{line}": "high"
    }
    assert kernel(line)["verdict"] == "ok"
    r = host.report(host.Sources(machine_configs=[machine_config("x", [line])]))
    assert (found(r), r["verdict"]) == ({}, "not-determined")


@pytest.mark.parametrize(("arguments", "wanted"), [
    (["mds=off", "mds=on"], 1), (["mds=off", "mds=full"], 0), (["mds=full", "mds=off"], 1),
    (["tsx_async_abort=off", "tsx_async_abort=auto", "retbleed=off", "retbleed=1"], 2),
    (["pti=off", "-- pti=on"], 1), (["pti=on", "-- pti=off"], 1),
    (["retbleed=off", "retbleed=auto", "pti=off", "pti=on", "kpti=0", "kpti=1"], 0),
])  # fmt: skip
def test_only_a_value_the_kernel_knows_takes_a_switch_back(arguments: list[str], wanted: int) -> None:
    assert len(found(host.report(host.Sources(machine_configs=[machine_config("x", arguments)])))) == wanted


def test_more_arguments_than_a_kernel_takes_are_not_read() -> None:
    r = host.report(host.Sources(machine_configs=[machine_config("x", [f"mds=off,{n}" for n in range(20_000)])]))
    assert (r["verdict"], found(r)) == ("not-determined", {})


def test_a_switch_the_kernel_says_nothing_of_is_not_settled() -> None:
    for line in ("mitigations=off", "nopti", "nospectre_v1"):
        r = kernel(line)  # which says that all of them are mitigated: from another start?
        assert (found(r), unsettled(r)) == ({}, {f"kernel:{line}"}), r


@pytest.mark.parametrize("line", ["mitigations=auto,nosmt", "pti=auto", "spectre_v2=retpoline", "kpti=1", "l1tf=off"])
def test_a_hole_no_argument_explains_is_one_finding_of_its_own(line: str) -> None:
    r = kernel(line, holes(mds="Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown",
                           spectre_v2="Mitigation: Enhanced IBRS; BHI: Vulnerable"))  # fmt: skip
    assert found(r) == {"kernel:open:mds+spectre_v2": "low"}


def test_without_what_the_kernel_says_a_switch_counts_and_its_absence_settles_nothing() -> None:
    r = host.report(host.Sources(cmdline=("cmdline", "ro mitigations=off")))
    assert found(r) == {"kernel:mitigations=off": "high"}
    r = host.report(host.Sources(cmdline=("cmdline", "ro")))
    assert (r["verdict"], unsettled(r)) == ("not-determined", {"kernel:no-holes"})
    r = host.report(host.Sources(holes=holes()))
    assert (r["verdict"], unsettled(r)) == ("not-determined", {"kernel:no-command-line"})


def test_hyper_threading_and_guests_are_no_finding() -> None:
    says = {"mds": "Mitigation: Clear CPU buffers; SMT vulnerable", "srbds": "Unknown: Dependent on hypervisor status"}
    guests = {"vmscape": "Vulnerable", "itlb_multihit": "KVM: Vulnerable", "l1tf": "Mitigation: x; VMX: vulnerable"}
    r = kernel("ro", holes(**says, **guests))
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
        "declared:99-a:nokaslr": "medium", "declared:99-a:mitigations=off": "high", "declared:99-a:enforcing=0": "high",
        "declared:99-b:nokaslr": "medium",
    }  # fmt: skip
    text = next(f for f in r["findings"] if f["acceptAs"] == "declared:99-b:nokaslr")
    assert "99-b" in text["detail"] and "spec.kernelArguments" in text["fix"]
    assert host.report(host.Sources(machine_configs=[machine_config("ok", ["quiet"])]))["verdict"] == "ok"


@pytest.mark.parametrize("arguments", [
    ["security=apparmor"], ["selinux=0", "apparmor=1"], ["enforcing=0", "lsm=apparmor"], ["lsm=lockdown,yama"],
])  # fmt: skip
def test_red_hats_coreos_has_no_other_guard(arguments: list[str]) -> None:
    r = host.report(host.Sources(machine_configs=[machine_config("x", arguments)]))
    assert list(found(r).values()) == ["high"]


def test_apparmor_is_nothing_to_red_hats_coreos() -> None:
    given = [machine_config("x", ["apparmor=0", "security=selinux"])]
    assert host.report(host.Sources(machine_configs=given))["verdict"] == "ok"


@pytest.mark.parametrize("arguments", ["nokaslr", [1], {"a": "b"}, ["clearcpuid=514"]])
def test_a_machine_config_that_settles_nothing(arguments: Any) -> None:
    r = host.report(host.Sources(machine_configs=[machine_config("x", arguments)]))
    assert r["verdict"] == "not-determined"


# -- what is set aside ------------------------------------------------------------------------------------------------


def starve(given: kubelet.Sources, accept: Any = ()) -> Obj:
    return host.report(host.Sources(kubelet=given), accept)


def test_a_kubelet_as_kubeadm_leaves_it() -> None:
    r = starve(files(config={}))
    assert found(r) == {"node:memory": "medium", "node:processes": "medium"}
    assert starve(files(config={}), ["node:memory", "node:processes"])["verdict"] == "ok"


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
    ({"systemReserved": {"cpu": "500m"}}, "node:memory"),
    ({"systemReserved": {"memory": "0"}}, "node:memory"),
    ({"podPidsLimit": 0}, "node:processes"), ({"podPidsLimit": -1}, "node:processes"),
    ({"evictionHard": {}}, "node:evict:memory.available+nodefs.available"),
    ({"evictionHard": {"nodefs.available": "0%", "memory.available": "1Gi"}}, "node:evict:nodefs.available"),
    ({"evictionHard": {"nodefs.available": "0.0%", "memory.available": "1Gi"}}, "node:evict:nodefs.available"),
    ({"evictionHard": {"nodefs.available": "10%", "memory.available": "100%"}}, "node:evict:memory.available"),
    ({"enforceNodeAllocatable": []}, "node:no-limit"), ({"enforceNodeAllocatable": ["none"]}, "node:no-limit"),
    ({"cgroupsPerQOS": False}, "node:no-limit"),
])  # fmt: skip
def test_what_lets_the_pods_starve_it(held: Obj, key: str) -> None:
    assert found(starve(files(config={**RESERVED, **held}))) == {key: "medium"}
    assert found(starve(running(**{**RESERVED, **held}))) == {key: "medium"}


def test_flags_and_drop_ins_count() -> None:
    flags = "kubelet --config=/c.yaml --config-dir=/d --system-reserved=memory=1Gi,pid=1000"
    dropin = documents_from_objects([{**HEAD, "podPidsLimit": 100}])
    assert starve(files(flags, {}, [("a.conf", dropin)]))["verdict"] == "ok"
    assert found(starve(files("kubelet --config=/c.yaml --pod-max-pids=-1", RESERVED))) == {"node:processes": "medium"}
    hard = files("kubelet --config=/c.yaml --eviction-hard=memory.available<1Gi", RESERVED)
    assert found(starve(hard)) == {"node:evict:nodefs.available": "medium"}


def test_where_the_default_thresholds_come_from() -> None:
    line = "kubelet --system-reserved=memory=1Gi,pid=100 --pod-max-pids=100"
    dropin = [("a.conf", documents_from_objects([{**HEAD, "evictionHard": {"memory.available": "200Mi"}}]))]
    merge = [("a.conf", documents_from_objects([{**HEAD, "mergeDefaultEvictionSettings": True}]))]
    none, one = "node:evict:memory.available+nodefs.available", "node:evict:nodefs.available"
    assert set(found(starve(files(line)))) == {none}, "they are filled into the file of --config, and there is none"
    assert set(found(starve(files(f"{line} --config-dir=/d", dropins=dropin)))) == {one}
    both = f"{line} --config=/c.yaml --config-dir=/d"
    assert starve(files(both, {}, dropin))["verdict"] == "ok", "a drop-in is merged into the file, defaults and all"
    named = {"evictionHard": {"memory.available": "1Gi"}}
    assert set(found(starve(files(both, named, merge)))) == {one}, "only the file itself is filled up"


@pytest.mark.parametrize("given", [
    files(config=None), files("kubelet --config=/c.yaml --config-dir=/d", RESERVED),
    files("kubelet --config=/c.yaml --new-flag=1", RESERVED), kubelet.Sources(),
    running(**{**RESERVED, "podPidsLimit": "many"}), running(**{**RESERVED, "systemReserved": {"memory": "lots"}}),
    running(**{**RESERVED, "evictionHard": "x"}),
])  # fmt: skip
def test_what_is_not_known_is_not_ok(given: kubelet.Sources) -> None:
    assert starve(given)["verdict"] == "not-determined"


def test_a_file_without_the_flags_settles_nothing() -> None:
    config = {**RESERVED, "enforceNodeAllocatable": ["pods"], "cgroupsPerQOS": True, "kubeReserved": {"pid": "1000"},
              "evictionHard": {"memory.available": "1Gi", "nodefs.available": "10%"}}  # fmt: skip
    alone = kubelet.Sources(config=files(config=config).config)
    assert starve(alone)["verdict"] == "not-determined"
    assert starve(files(config=config))["verdict"] == "ok"
    flag = files("kubelet --config=/c.yaml --new-flag=1 --pod-max-pids=-1", config)
    assert unsettled(starve(flag)) == {"node:memory", "node:evict", "node:processes"}


def test_one_that_is_not_known_does_not_hide_the_others() -> None:
    r = starve(running(podPidsLimit="many", evictionHard={}))
    assert set(found(r)) == {"node:memory", "node:evict:memory.available+nodefs.available"}
    assert unsettled(r) == {"node:processes"}


def test_what_is_accepted_as_unknown_is_accepted_for_these_files_only() -> None:
    first = kubelet.Sources(config=files(config=RESERVED).config)
    keys = [u["acceptAs"] for u in starve(first)["notDetermined"]]
    assert starve(first, keys)["verdict"] == "ok"
    second = kubelet.Sources(config=files(config={**RESERVED, "evictionHard": {}}).config)
    assert starve(second, keys)["verdict"] == "not-determined"


# -- the command ------------------------------------------------------------------------------------------------------


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "cmdline").write_text("ro quiet\n")
    (tmp_path / "holes").write_text(holes()[1])
    (tmp_path / "lsm").write_text(ALL)
    (tmp_path / "configz").write_text(json.dumps(configz(**RESERVED)))
    (tmp_path / "mc.json").write_text(json.dumps(machine_config("x", ["nokaslr"])[1][0].data))
    node = ["posture", "host", "--kernel-cmdline", str(tmp_path / "cmdline"), "--vulnerabilities",
            str(tmp_path / "holes"), "--security-modules", str(tmp_path / "lsm"),
            "--configz", str(tmp_path / "configz")]  # fmt: skip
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
