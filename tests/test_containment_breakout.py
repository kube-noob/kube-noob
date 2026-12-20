"""``unshare``, ``chroot``, a packet-filter flush, and a setuid ``chmod`` are not ordinary work (G588-G590).

None of them is a shell with a terminal, and none is ``nc -e``. In an image that has a shell they were a note.

The twin of each one is the same program printing its help, listing rules, or setting an ordinary mode.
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
