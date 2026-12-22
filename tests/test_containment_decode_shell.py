"""A shell that decodes a payload and pipes it to a shell is not a script (G580).

``echo … | base64 -d | sh`` has no ``/dev/tcp``, no ``nc -e`` and no terminal. G551 leaves it a script, and the
workload stays contained. ``base64 -d`` of a file, and ``echo | base64`` with no decode into a shell, stay notes.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_process_drift import _docs, _exec, _kinds
from tests.test_containment_process_drift import _run as _processes
from tests.test_containment_process_drift import _web as _workload
from tests.test_containment_sensors import _falco, _run, _web

Doc = dict[str, Any]
IMAGE = "example.invalid/app:1"


def _notice(cmdline: str) -> Doc:
    event = _falco("Notice", rule="ops: command audit")
    event["output_fields"] |= {
        "evt.type": "execve",
        "proc.tty": 0,
        "proc.name": "sh",
        "proc.exepath": "/bin/sh",
        "proc.cmdline": cmdline,
    }
    return event


def test_base64_decoded_into_a_shell_is_not_a_pass() -> None:
    args = "-c 'echo aGVsbG8= | base64 -d | sh'"
    report = _processes([_exec("/bin/sh", args=args)], _docs(IMAGE))
    assert "decode-shell" in _kinds(report, deciding=True)
    assert _workload(report)["verdict"] != "contained"
    assert _web(_run([_notice(f"sh {args}")]))["verdict"] != "contained"


def test_the_negative_control_decoding_a_file_stays_a_note() -> None:
    report = _processes([_exec("/usr/bin/base64", args="-d /tmp/note.txt")], _docs(IMAGE))
    assert _kinds(report, deciding=True) == []
    assert _workload(report)["verdict"] == "contained"
    report = _processes([_exec("/bin/sh", args="-c 'echo hi | base64'")], _docs(IMAGE))
    assert _kinds(report, deciding=True) == []
    report = _processes([_exec("/bin/sh", args="-c 'echo hi | base64 -d | sha256sum'")], _docs(IMAGE))
    assert _kinds(report, deciding=True) == []
    assert _web(_run([_notice("sh -c 'base64 -d /tmp/note.txt'")]))["verdict"] == "contained"
