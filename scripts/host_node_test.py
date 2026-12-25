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
    return {f["acceptAs"] for f in r["findings"] if f["acceptAs"].startswith(starts)}


# -- the kernel -------------------------------------------------------------------------------------------------------

INIT = """#!/bin/busybox sh
/bin/busybox mkdir -p /proc /sys
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t securityfs securityfs /sys/kernel/security
echo; echo "=== cmdline"; /bin/busybox cat /proc/cmdline
echo "=== holes"; /bin/busybox grep -H . /sys/devices/system/cpu/vulnerabilities/*
echo "=== lsm"; /bin/busybox cat /sys/kernel/security/lsm; echo
echo "=== maps"; /bin/busybox cat /proc/sys/kernel/randomize_va_space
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
            r = host.report(host.Sources(cmdline=("cmdline", says["cmdline"]), holes=("holes", says["holes"])))
            lines = (x.rpartition("/")[2].partition(":") for x in says["holes"].splitlines())
            vulnerable = {k for k, _, v in lines if any(p.strip().startswith("Vulnerable") for p in v.split(";"))}
            return r, says, vulnerable

        plain, says, before = ask("ro")
        expect(
            "a kernel as it comes",
            not keys(plain, "kernel:m", "kernel:n", "kernel:s", "kernel:a"),
            f"{keys(plain)}; open: {sorted(before)}; {says['lsm']}",
        )
        expect("that has a guard", bool({"apparmor", "selinux"} & set(says["lsm"].split(","))), says["lsm"])
        for arguments, hole in (
            ("mitigations=off", "meltdown"),
            ("nopti", "meltdown"),
            ("pti=off", "meltdown"),
            ("mds=off", "mds"),
            ("nospectre_v1", "spectre_v1"),
            ("spectre_v2=off", "spectre_v2"),
            ("nospectre-v2", "spectre_v2"),
            ("mitigations=auto mitigations=off", "spectre_v1"),
        ):
            r, says, vulnerable = ask(arguments)
            found = {k for k in keys(r, "kernel:") if not k.startswith("kernel:open:")}
            new = vulnerable - before
            # Where the processor's hole was open before, the switch is named for it all the same.
            expect(
                arguments,
                bool(found) == (hole in vulnerable) and (bool(new) <= bool(found)),
                f"found {sorted(found)}; newly open {sorted(new)}",
            )
        for arguments in (
            "mitigations=off mitigations=auto",
            'dyndbg="file a.c nopti nospectre_v1 +p"',
            "ro -- nopti mitigations=off nospectre_v1",
        ):
            r, says, vulnerable = ask(arguments)
            found = {k for k in keys(r, "kernel:") if not k.startswith("kernel:open:")}
            expect(arguments, not found and vulnerable == before, f"found {sorted(found)}; {sorted(vulnerable)}")
        for arguments in (
            "apparmor=0",
            "security=none",
            "lsm=lockdown,yama",
            "apparmor=0 security=selinux",
            "selinux=0",
            "lsm=lockdown,yama,apparmor",
            "security=none lsm=lockdown,apparmor",
        ):
            r, says, _ = ask(arguments)
            guards = {"apparmor", "selinux"} & set(says["lsm"].split(","))
            found = keys(r, "kernel:apparmor", "kernel:security", "kernel:lsm", "kernel:selinux")
            # `selinux=0` alone does not say that AppArmor runs, which is why it is found on a kernel that has it.
            expect(
                arguments, bool(found) == (not guards) or arguments == "selinux=0", f"{sorted(found)}; {says['lsm']}"
            )
        r, says, _ = ask("norandmaps")
        expect("norandmaps", keys(r, "kernel:norandmaps") != set() and says["maps"].strip() == "0", says["maps"])


# -- the kubelet ------------------------------------------------------------------------------------------------------


def kubelets() -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    from kubelet_kind_test import CONFIG, EXTRA, KUBECTL, on, run, start

    node = run(KUBECTL, "get", "nodes", "-o", "jsonpath={.items[0].metadata.name}")
    original, extra = on(node, f"cat {CONFIG}"), on(node, f"cat {EXTRA}", check=False)
    base = load_documents(original)[0].data

    def number(command: str) -> float:
        held = on(node, command).split()
        return float("inf") if held == ["max"] else float(held[0])

    def ask(title: str, change: Obj, flags: str = "") -> Obj:
        on(node, f"cat > {CONFIG}", stdin=json.dumps({**base, **change}))
        on(node, f"cat > {EXTRA}", stdin=f"{extra.strip()} {flags}\n")
        cmdline, running = start(node)
        files = kubelet.Sources(cmdline=cmdline, config=(CONFIG, load_documents(on(node, f"cat {CONFIG}"))))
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
        expect(f"{title}: memory", bool(keys(r, "host:memory", "host:no-limit")) == all_memory, detail)
        limited = change.get("podPidsLimit", -1) > 0
        expect(f"{title}: processes", bool(keys(r, "host:processes")) == (all_pids and not limited), detail)
        return r

    r = ask("as kind made it", {})
    expect("kind evicts nothing", keys(r, "host:evict") != set(), base.get("evictionHard"))
    ask("memory set aside", {"systemReserved": {"memory": "200Mi"}})
    ask("only for the processor", {"kubeReserved": {"cpu": "100m"}, "podPidsLimit": 1000})
    ask("process numbers set aside", {"kubeReserved": {"memory": "100Mi", "pid": "2000"}})
    ask("by a flag", {}, "--system-reserved=memory=150Mi,pid=500")
    ask("a flag that takes it away", {"systemReserved": {"memory": "200Mi"}}, "--system-reserved=cpu=100m")
    ask("not enforced", {"systemReserved": {"memory": "200Mi", "pid": "500"}, "enforceNodeAllocatable": []})
    on(node, f"cat > {CONFIG}", stdin=original)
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
