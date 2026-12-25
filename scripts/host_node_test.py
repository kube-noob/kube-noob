"""Hold `kube-noob posture host` to a real kernel and a real kubelet (G664).

Usage (in CI): python scripts/host_node_test.py kernel VMLINUZ BUSYBOX    boots a kernel in QEMU with other arguments
               python scripts/host_node_test.py kubelet                   on a kind cluster

The first boots a kernel once for each command line and lets it say what it was started with, which holes of the
processor are open and which security modules run. The command must find a switch exactly where the kernel says that it
left something open. The second gives a kubelet other settings and starts it again each time. The cgroup that all pods
are in then says what they may take together, and the command must find a node they can starve exactly where that is all
of it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from kube_noob import host, kubelet
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
failed: list[str] = []


def expect(title: str, ok: bool, detail: object) -> None:
    if not ok:
        failed.append(title)
    print(f"::{'notice' if ok else 'error'} title=posture host {title}::{'ok' if ok else 'FAIL'} {str(detail)[:900]}")


def keys(r: Obj, *starts: str) -> set[str]:
    return {f["acceptAs"] for f in r["findings"] if not starts or f["acceptAs"].startswith(starts)}


# -- the kernel -------------------------------------------------------------------------------------------------------

INIT = """#!/bin/busybox sh
/bin/busybox mkdir -p /proc /sys
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
/bin/busybox dmesg -n 1
echo; echo "=== cmdline"; /bin/busybox cat /proc/cmdline
echo "=== holes"; /bin/busybox grep -H . /sys/devices/system/cpu/vulnerabilities/*
echo "=== lsm"; /bin/busybox cat /sys/kernel/security/lsm; echo
echo "=== apparmor"; /bin/busybox cat /sys/module/apparmor/parameters/enabled /sys/module/apparmor/parameters/mode
echo "=== maps"; /bin/busybox cat /proc/sys/kernel/randomize_va_space
echo "=== text"; /bin/busybox grep -m1 -w _text /proc/kallsyms
echo "=== flags"; /bin/busybox grep -m1 ^flags /proc/cpuinfo
echo "=== log"; /bin/busybox dmesg | /bin/busybox grep -iE "audit: |memory protection|write protecting|rodata"
echo "=== end"
/bin/busybox poweroff -f
"""


def boot(kernel: str, initrd: Path, arguments: str) -> dict[str, str]:
    line = f"console=ttyS0 quiet panic=-1 {arguments}"
    done = subprocess.run(
        [
            shutil.which("qemu-system-x86_64") or "qemu-system-x86_64",
            "-accel",
            "tcg",
            "-cpu",
            "Haswell-v4",
            "-m",
            "1024",
            "-nographic",
            "-no-reboot",
            "-kernel",
            kernel,
            "-initrd",
            str(initrd),
            "-append",
            line,
        ],
        capture_output=True,
        text=True,
        timeout=400,
        check=False,
        stdin=subprocess.DEVNULL,
        errors="replace",
    )
    out = done.stdout.replace("\r", "")
    if "=== end" not in out:
        raise SystemExit(
            f"::error title=posture host setup::no answer for {arguments}: {out[-1500:]}{done.stderr[-500:]}"
        )
    parts = {}
    for part in out.split("=== ")[1:]:
        name, _, held = part.partition("\n")
        parts[name.strip()] = held.strip("\n")
    return parts


def kernels(kernel: str, busybox: str) -> None:
    with tempfile.TemporaryDirectory() as held:
        root = Path(held) / "root"
        (root / "bin").mkdir(parents=True)
        shutil.copy(busybox, root / "bin/busybox")
        (root / "init").write_text(INIT)
        (root / "init").chmod(0o755)
        names = "".join(f"{p.relative_to(root)}\n" for p in sorted(root.rglob("*")))
        initrd = Path(held) / "initrd"
        with initrd.open("wb") as out:
            subprocess.run(
                [shutil.which("cpio") or "cpio", "-o", "-H", "newc"],
                cwd=root,
                input=names.encode(),
                stdout=out,
                check=True,
            )

        def ask(arguments: str) -> tuple[Obj, dict[str, str], set[str]]:
            says = boot(kernel, initrd, arguments)
            given = {k: (k, says[k]) for k in ("cmdline", "holes", "lsm")}
            r = host.report(host.Sources(cmdline=given["cmdline"], holes=given["holes"], modules=given["lsm"]))
            lines = (x.rpartition("/")[2].partition(":") for x in says["holes"].splitlines())
            vulnerable = {k for k, _, v in lines if any(p.strip().startswith("Vulnerable") for p in v.split(";"))}
            return r, says, vulnerable - {"vmscape", "itlb_multihit"}

        def switches(r: Obj) -> set[str]:
            return {k for k in keys(r, "kernel:") if not k.startswith("kernel:open:")}

        plain, says, before = ask("ro")
        expect("a kernel as it comes", not switches(plain) and not plain["notDetermined"],
               f"{keys(plain)}; {plain['notDetermined']}; open: {sorted(before)}; {says['lsm']}")  # fmt: skip
        expect("that has AppArmor", "apparmor" in says["lsm"] and says["apparmor"].startswith("Y"), says["apparmor"])
        clean = {"text": says["text"], "maps": says["maps"].strip(), "flags": says["flags"], "log": says["log"]}

        # What a switch leaves open is what the kernel says is open now and was not before.
        for arguments, hole in (
            ("mitigations=off", "meltdown"), ("nopti", "meltdown"), ("pti=off", "meltdown"),
            ("nospectre_v1", "spectre_v1"), ("spectre_v2=off", "spectre_v2"), ("nospectre_v2", "spectre_v2"),
            ("mitigations=auto mitigations=off", "spectre_v1"), ("mitigations=off mitigations=auto", "spectre_v1"),
        ):  # fmt: skip
            r, says, vulnerable = ask(arguments)
            named = " ".join(f["detail"] for f in r["findings"] if f["acceptAs"] in switches(r))
            new = vulnerable - before
            expect(arguments, hole in new and hole in named, f"named {sorted(switches(r))}; newly open {sorted(new)}")
        # And nothing is named where nothing is open, wherever this kernel looks for its switches.
        for arguments in ('dyndbg="file a.c nospectre_v1 mitigations=off +p"', "ro -- mitigations=off nospectre_v1",
                          "ro -- nospectre_v2", 'dyndbg="file a.c nospectre_v2 +p"',
                          "nospectre-v2 spectre_v2=auto", "pti=off pti=on",
                          "mitigations=auto,no_guest_host"):  # fmt: skip
            r, says, vulnerable = ask(arguments)
            new = vulnerable - before
            expect(arguments, bool(switches(r)) == bool(new), f"named {sorted(switches(r))}; newly open {sorted(new)}")

        # AppArmor says by itself whether it is on. SELinux has no policy here, and whether it enforces stays open.
        for arguments, wanted in (
            ("apparmor=0", "at-risk"), ("apparmor.enabled=0", "at-risk"), ("security=none", "at-risk"),
            ("security=nosuch", "at-risk"), ("lsm=lockdown,yama", "at-risk"), ("apparmor=0 apparmor=x", "at-risk"),
            ("lsm=lockdown,yama apparmor=1", "at-risk"), ("apparmor.mode=complain", "at-risk"),
            ("apparmor=0 security=selinux", "not-determined"), ("selinux=0", ""), ("enforcing=0", ""),
            ("lsm=lockdown,yama,apparmor", ""), ("security=none lsm=lockdown,apparmor", ""),
        ):  # fmt: skip
            r, says, _ = ask(arguments)
            on = "apparmor" in says["lsm"].split(",") and says["apparmor"].split()[-1:] != ["complain"]
            found = switches(r)
            state = "at-risk" if found else "not-determined" if r["notDetermined"] else ""
            detail = f"{state}; {sorted(found)}; {says['lsm']}; {says['apparmor'].split()}"
            expect(arguments, state == wanted and on == (wanted == ""), detail)

        # The rest, each by what the kernel shows of it
        for arguments, part in (
            ("norandmaps", "maps"), ("sysctl.kernel.randomize_va_space=0", "maps"), ("-- nokaslr", "text"),
            ("nokaslr", "text"), ("clearcpuid=smep", "flags"), ("-- clearcpuid=295", "flags"), ("audit=0", "log"),
            ("audit=0 audit=1", "log"), ("rodata=off", "log"),
        ):  # fmt: skip
            r, says, _ = ask(arguments)
            shows = {
                "maps": says["maps"].strip() == "0" != clean["maps"],
                "text": says["text"].startswith("ffffffff81000000") and clean["text"][:16] != "ffffffff81000000",
                "flags": " smep" in clean["flags"] and " smep" not in says["flags"],
                "log": any(x in says["log"] and x not in clean["log"] for x in ("disabled (until reboot)",
                                                                                "memory protection disabled")),
            }[part]  # fmt: skip
            expect(arguments, shows and len(switches(r)) == 1, f"{sorted(switches(r))}; {says[part][:300]}")


# -- the kubelet ------------------------------------------------------------------------------------------------------


def kubelets() -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from kubelet_kind_test import CONFIG, EXTRA, FOLDER, HEAD, KUBECTL, on, run, start

    node = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
    original, extra = on(node, f"cat {CONFIG}"), on(node, f"cat {EXTRA}", check=False)
    base = load_documents(original)[0].data

    def number(command: str) -> float:
        held = on(node, command).split()
        return float("inf") if held == ["max"] else float(held[0])

    def ask(title: str, change: Obj, flags: str = "", dropin: Obj | None = None) -> Obj:
        on(node, f"cat > {CONFIG}", stdin=json.dumps({**base, **change}))
        dropins = None
        if dropin is not None:
            on(node, f"mkdir -p {FOLDER} && cat > {FOLDER}/10-kn.conf", stdin=json.dumps({**HEAD, **dropin}))
            flags += f" --config-dir={FOLDER}"
            dropins = [("10-kn.conf", load_documents(json.dumps({**HEAD, **dropin})))]
        on(node, f"cat > {EXTRA}", stdin=f"{extra.strip()} {flags}\n")
        cmdline, running = start(node)
        files = kubelet.Sources(
            cmdline=cmdline, config=(CONFIG, load_documents(on(node, f"cat {CONFIG}"))), dropins=dropins
        )
        live = kubelet.Sources(running=("configz", load_documents(running)))
        r, same = (host.report(host.Sources(kubelet=s)) for s in (files, live))
        expect(
            f"{title}: files and running agree",
            keys(r) == keys(same) and r["verdict"] == same["verdict"],
            f"{sorted(keys(r))} and {sorted(keys(same))}; {r['notDetermined']}",
        )
        find = "$(find /sys/fs/cgroup -maxdepth 4 -type d -name '*kubepods.slice' | head -1)"
        memory, pids = number(f"cat {find}/memory.max"), number(f"cat {find}/pids.max")
        total = number("awk '$1 == \"MemTotal:\" { print $2 }' /proc/meminfo") * 1024
        most = min(number("cat /proc/sys/kernel/pid_max"), number("cat /proc/sys/kernel/threads-max"))
        all_memory, all_pids = memory > total - 2**20, pids >= most
        detail = f"{sorted(keys(r))}; pods may take {memory} of {total} bytes and {pids} of {most} processes"
        expect(f"{title}: memory", bool(keys(r, "node:memory", "node:no-limit")) == all_memory, detail)
        limited = change.get("podPidsLimit", -1) > 0
        expect(f"{title}: processes", bool(keys(r, "node:processes")) == (all_pids and not limited), detail)
        return r

    r = ask("as kind made it", {})
    expect("kind evicts nothing", keys(r, "node:evict") != set(), base.get("evictionHard"))
    ask("memory set aside", {"systemReserved": {"memory": "200Mi"}})
    ask("only for the processor", {"kubeReserved": {"cpu": "100m"}, "podPidsLimit": 1000})
    ask("process numbers set aside", {"kubeReserved": {"memory": "100Mi", "pid": "2000"}})
    ask("by a flag", {}, "--system-reserved=memory=150Mi,pid=500")
    ask("a flag that takes it away", {"systemReserved": {"memory": "200Mi"}}, "--system-reserved=cpu=100m")
    ask("not enforced", {"systemReserved": {"memory": "200Mi", "pid": "500"}, "enforceNodeAllocatable": []})
    # The kubelet leaves out of its answer what is empty, and fills in what is not named.
    without = {k: v for k, v in base.items() if k != "evictionHard"}
    base.clear()
    base.update(without)
    r = ask("its own eviction", {})
    expect("the default evicts", keys(r, "node:evict") == set(), sorted(keys(r)))
    r = ask("an empty list of thresholds", {"evictionHard": {}})
    expect("an empty list evicts nothing", keys(r, "node:evict") != set(), sorted(keys(r)))
    r = ask("one threshold in a drop-in", {}, dropin={"evictionHard": {"memory.available": "200Mi"}})
    expect("a drop-in is merged into the defaults", keys(r, "node:evict") == set(), sorted(keys(r)))
    some = {"evictionHard": {"memory.available": "200Mi"}}
    ask("filled up", {**some, "mergeDefaultEvictionSettings": True})
    ask("filled up by a drop-in", some, dropin={"mergeDefaultEvictionSettings": True})
    r = ask("one threshold", {"evictionHard": {"memory.available": "200Mi"}})
    expect("one switches off the others", keys(r, "node:evict") == {"node:evict:nodefs.available"}, sorted(keys(r)))
    on(node, f"rm -rf {FOLDER}; cat > {CONFIG}", stdin=original)
    on(node, f"cat > {EXTRA}", stdin=extra)
    start(node)


if __name__ == "__main__":
    if sys.argv[1:2] == ["kernel"] and len(sys.argv) == 4:
        kernels(sys.argv[2], sys.argv[3])
    elif sys.argv[1:] == ["kubelet"]:
        kubelets()
    else:
        raise SystemExit(__doc__)
    sys.exit(1 if failed else 0)
