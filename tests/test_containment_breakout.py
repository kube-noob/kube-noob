"""Command lines that leave a container are not ordinary work (G588-G590, G593-G598).

None of them is a shell with a terminal, and none is ``nc -e``. In an image that has a shell they were a note.

The twin of each one is the same program printing its help, listing, reading, or dropping privilege.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_process_drift import _docs, _exec, _kinds
from tests.test_containment_process_drift import _run as _processes
from tests.test_containment_process_drift import _web as _workload
from tests.test_containment_sensors import _falco, _run, _web

Doc = dict[str, Any]
IMAGE = "example.invalid/app:1"


def _notice(name: str, exe: str, cmdline: str) -> Doc:
    event = _falco("Notice", rule="ops: command audit")
    event["output_fields"] |= {
        "evt.type": "execve",
        "proc.tty": 0,
        "proc.name": name,
        "proc.exepath": exe,
        "proc.cmdline": cmdline,
    }
    return event


def _decides(binary: str, args: str) -> list[str]:
    report = _processes([_exec(binary, args=args)], _docs(IMAGE))
    return _kinds(report, deciding=True)


def _contained(binary: str, args: str) -> bool:
    report = _processes([_exec(binary, args=args)], _docs(IMAGE))
    return _workload(report)["verdict"] == "contained" and _kinds(report, deciding=True) == []


def test_unshare_of_a_namespace_is_not_a_pass() -> None:
    assert "unshare" in _decides("/usr/bin/unshare", "-m /bin/sh")
    assert "unshare" in _decides("/usr/bin/unshare", "--net --pid /bin/sh")
    assert "unshare" in _decides("/bin/busybox", "unshare -r /bin/sh")
    assert "unshare" in _decides("/bin/sh", "-c 'unshare -m /bin/sh'")
    assert _web(_run([_notice("unshare", "/usr/bin/unshare", "unshare -m /bin/sh")]))["verdict"] != "contained"


def test_the_negative_control_unshare_help_stays_a_note() -> None:
    assert _contained("/usr/bin/unshare", "--help")
    assert _contained("/usr/bin/unshare", "/bin/true")
    assert _contained("/bin/sh", "-c 'unshare --version'")
    assert _web(_run([_notice("unshare", "/usr/bin/unshare", "unshare --help")]))["verdict"] == "contained"


def test_chroot_to_a_path_is_not_a_pass() -> None:
    assert "chroot" in _decides("/usr/sbin/chroot", "/host /bin/sh")
    assert "chroot" in _decides("/usr/sbin/chroot", "/")
    assert "chroot" in _decides("/bin/sh", "-c 'chroot /host /bin/bash'")
    assert _web(_run([_notice("chroot", "/usr/sbin/chroot", "chroot /host /bin/sh")]))["verdict"] != "contained"


def test_the_negative_control_chroot_help_or_no_path_stays_a_note() -> None:
    assert _contained("/usr/sbin/chroot", "--help")
    assert _contained("/usr/sbin/chroot", "")
    assert _contained("/usr/sbin/chroot", "--userspec=root:root")
    assert _web(_run([_notice("chroot", "/usr/sbin/chroot", "chroot --help")]))["verdict"] == "contained"


def test_flushing_the_packet_filter_is_not_a_pass() -> None:
    assert "filter-flush" in _decides("/usr/sbin/iptables", "-F")
    assert "filter-flush" in _decides("/usr/sbin/iptables", "-t nat -F")
    assert "filter-flush" in _decides("/usr/sbin/iptables", "-P INPUT ACCEPT")
    assert "filter-flush" in _decides("/usr/sbin/ip6tables", "--flush")
    assert "filter-flush" in _decides("/usr/sbin/nft", "flush ruleset")
    assert "filter-flush" in _decides("/bin/sh", "-c 'iptables -F'")
    event = _notice("iptables", "/usr/sbin/iptables", "iptables -F")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_listing_rules_stays_a_note() -> None:
    assert _contained("/usr/sbin/iptables", "-L")
    assert _contained("/usr/sbin/iptables", "-L -n")
    assert _contained("/usr/sbin/iptables", "-P INPUT DROP")
    assert _contained("/usr/sbin/nft", "list ruleset")
    assert _contained("/usr/sbin/iptables", "--help")
    assert _web(_run([_notice("iptables", "/usr/sbin/iptables", "iptables -L")]))["verdict"] == "contained"


def test_chmod_setuid_is_not_a_pass() -> None:
    assert "setuid" in _decides("/bin/chmod", "4755 /bin/sh")
    assert "setuid" in _decides("/bin/chmod", "u+s /bin/sh")
    assert "setuid" in _decides("/bin/chmod", "6755 /usr/bin/busybox")
    assert "setuid" in _decides("/bin/busybox", "chmod u+s /bin/sh")
    assert "setuid" in _decides("/bin/sh", "-c 'chmod 4755 /bin/sh'")
    assert _web(_run([_notice("chmod", "/bin/chmod", "chmod 4755 /bin/sh")]))["verdict"] != "contained"


def test_the_negative_control_an_ordinary_mode_stays_a_note() -> None:
    assert _contained("/bin/chmod", "644 /tmp/note")
    assert _contained("/bin/chmod", "755 /app/server")
    assert _contained("/bin/chmod", "u+x /app/server")
    assert _contained("/bin/chmod", "1777 /tmp")
    assert _contained("/bin/chmod", "--help")
    assert _web(_run([_notice("chmod", "/bin/chmod", "chmod 644 /tmp/note")]))["verdict"] == "contained"


def test_pivot_root_to_a_path_is_not_a_pass() -> None:
    assert "pivot-root" in _decides("/usr/sbin/pivot_root", "/new /old")
    assert "pivot-root" in _decides("/bin/busybox", "pivot_root /new /put_old")
    assert "pivot-root" in _decides("/bin/sh", "-c 'pivot_root /new /old'")
    event = _notice("pivot_root", "/usr/sbin/pivot_root", "pivot_root /new /old")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_pivot_root_help_stays_a_note() -> None:
    assert _contained("/usr/sbin/pivot_root", "--help")
    assert _contained("/usr/sbin/pivot_root", "")
    assert _contained("/bin/sh", "-c 'pivot_root --version'")
    assert _web(_run([_notice("pivot_root", "/usr/sbin/pivot_root", "pivot_root --help")]))["verdict"] == "contained"


def test_setpriv_or_capsh_that_keeps_privilege_is_not_a_pass() -> None:
    assert "priv-keep" in _decides("/usr/bin/setpriv", "--reuid=0 --regid=0 --inh-caps +all /bin/sh")
    assert "priv-keep" in _decides("/usr/bin/setpriv", "--ambient-caps +cap_sys_admin /bin/sh")
    assert "priv-keep" in _decides("/usr/bin/setpriv", "--keep-groups --reuid=1000 id")
    assert "priv-keep" in _decides("/usr/sbin/capsh", "--keep=1 -- -c /bin/bash")
    assert "priv-keep" in _decides("/usr/sbin/capsh", "--caps=cap_sys_admin+eip -- -c /bin/sh")
    assert "priv-keep" in _decides("/usr/sbin/capsh", "--uid=0 -- -c /bin/sh")
    assert "priv-keep" in _decides("/bin/sh", "-c 'setpriv --reuid=0 /bin/sh'")
    event = _notice("setpriv", "/usr/bin/setpriv", "setpriv --reuid=0 /bin/sh")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_dropping_privilege_stays_a_note() -> None:
    assert _contained("/usr/bin/setpriv", "--help")
    assert _contained("/usr/bin/setpriv", "--dump")
    assert _contained("/usr/bin/setpriv", "--no-new-privs --inh-caps=-all /bin/sh")
    assert _contained("/usr/bin/setpriv", "--reuid=1000 --regid=1000 --clear-groups id")
    assert _contained("/usr/sbin/capsh", "--print")
    assert _contained("/usr/sbin/capsh", "--help")
    assert _contained("/usr/sbin/capsh", "--drop=all -- -c id")
    assert _web(_run([_notice("capsh", "/usr/sbin/capsh", "capsh --print")]))["verdict"] == "contained"


def test_a_sysctl_write_of_a_kernel_control_is_not_a_pass() -> None:
    assert "sysctl-write" in _decides("/usr/sbin/sysctl", "-w kernel.modprobe=/tmp/pwn")
    assert "sysctl-write" in _decides("/usr/sbin/sysctl", "--write kernel.sysrq=1")
    assert "sysctl-write" in _decides("/usr/sbin/sysctl", "-w kernel.core_pattern=/tmp/core")
    assert "sysctl-write" in _decides("/bin/sh", "-c 'sysctl -w kernel.modprobe=/tmp/pwn'")
    assert "sysctl-write" in _decides("/bin/sh", "-c 'echo x > /proc/sys/kernel/modprobe'")
    assert "sysctl-write" in _decides("/bin/sh", "-c 'echo 1 > /proc/sysrq-trigger'")
    assert "sysctl-write" in _decides("/bin/busybox", "sysctl -w kernel.sysrq=1")
    event = _notice("sysctl", "/usr/sbin/sysctl", "sysctl -w kernel.modprobe=/tmp/pwn")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_reading_a_sysctl_stays_a_note() -> None:
    assert _contained("/usr/sbin/sysctl", "-a")
    assert _contained("/usr/sbin/sysctl", "-n kernel.hostname")
    assert _contained("/usr/sbin/sysctl", "kernel.osrelease")
    assert _contained("/usr/sbin/sysctl", "-w vm.swappiness=10")
    assert _contained("/usr/sbin/sysctl", "--help")
    assert _contained("/bin/sh", "-c 'cat /proc/sys/kernel/modprobe'")
    assert _contained("/bin/sh", "-c 'echo hi > /tmp/out'")
    assert _web(_run([_notice("sysctl", "/usr/sbin/sysctl", "sysctl -a")]))["verdict"] == "contained"


def test_a_path_under_proc_1_root_is_not_a_pass() -> None:
    assert "proc1-root" in _decides("/bin/cat", "/proc/1/root/etc/shadow")
    assert "proc1-root" in _decides("/bin/ls", "/proc/1/root/")
    assert "proc1-root" in _decides("/bin/sh", "-c 'cat /proc/1/root/etc/shadow'")
    event = _notice("cat", "/bin/cat", "cat /proc/1/root/etc/shadow")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_another_proc_path_stays_a_note() -> None:
    assert _contained("/bin/cat", "/proc/1/status")
    assert _contained("/bin/ls", "/proc/1/")
    assert _contained("/bin/cat", "/proc/self/root/etc/passwd")
    assert _contained("/bin/cat", "/proc/1/comm")
    assert _web(_run([_notice("cat", "/bin/cat", "cat /proc/1/status")]))["verdict"] == "contained"


def test_kexec_is_not_a_pass() -> None:
    assert "kexec" in _decides("/usr/sbin/kexec", "-l /boot/vmlinuz")
    assert "kexec" in _decides("/usr/sbin/kexec", "-e")
    assert "kexec" in _decides("/usr/sbin/kexec", "/boot/vmlinuz")
    assert "kexec" in _decides("/bin/sh", "-c 'kexec -l /boot/vmlinuz'")
    event = _notice("kexec", "/usr/sbin/kexec", "kexec -l /boot/vmlinuz")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_kexec_help_or_unload_stays_a_note() -> None:
    assert _contained("/usr/sbin/kexec", "--help")
    assert _contained("/usr/sbin/kexec", "-u")
    assert _contained("/usr/sbin/kexec", "--unload")
    assert _contained("/usr/sbin/kexec", "")
    assert _web(_run([_notice("kexec", "/usr/sbin/kexec", "kexec --help")]))["verdict"] == "contained"


def test_bpftool_load_is_not_a_pass() -> None:
    assert "bpf-load" in _decides("/usr/sbin/bpftool", "prog load /tmp/x.o /sys/fs/bpf/x")
    assert "bpf-load" in _decides("/usr/sbin/bpftool", "prog loadall /tmp/x.o /sys/fs/bpf/x")
    assert "bpf-load" in _decides("/bin/sh", "-c 'bpftool prog load /tmp/x.o /sys/fs/bpf/x'")
    event = _notice("bpftool", "/usr/sbin/bpftool", "bpftool prog load /tmp/x.o /sys/fs/bpf/x")
    assert _web(_run([event]))["verdict"] != "contained"


def test_the_negative_control_bpftool_show_stays_a_note() -> None:
    assert _contained("/usr/sbin/bpftool", "prog show")
    assert _contained("/usr/sbin/bpftool", "map dump id 1")
    assert _contained("/usr/sbin/bpftool", "--help")
    assert _contained("/usr/sbin/bpftool", "version")
    assert _web(_run([_notice("bpftool", "/usr/sbin/bpftool", "bpftool prog show")]))["verdict"] == "contained"
