"""A Falco event that records an interactive shell in a container is read by what it records (Fable FP-6, G551).

Stock rules are read by their name whatever their priority (G508). An operator who copies "Terminal shell in
container" under a name of their own, and leaves it at Notice as Falco ships it, wrote the same detection under a
name no list holds: it was read as a note, and a shell in a reviewed pod read contained, exit 0. The rule's output
says what happened: a shell executed (`evt.type`), with a terminal attached (`proc.tty`), in a container
(`container.id`). That decides RC-1 whatever the rule is called.
"""

from __future__ import annotations

from typing import Any

from tests.test_containment_sensors import QUIET_RULE, _falco, _run, _web

Doc = dict[str, Any]


def _shell(rule: str = "ops: interactive session", priority: str = "Notice", **fields: Any) -> Doc:
    event = _falco(priority, rule=rule)
    event["output_fields"] |= {
        "evt.type": "execve",
        "proc.name": "bash",
        "proc.exepath": "/bin/bash",
        "proc.tty": 34816,
        "proc.cmdline": "bash",
    } | fields
    return event


def test_a_renamed_shell_rule_at_notice_is_not_a_pass() -> None:
    """As the stock rule at Notice reads (G508): an alert is evidence the workload ran something, never a pass."""
    renamed, stock = _web(_run([_shell()])), _web(_run([_falco("Notice", rule="Terminal shell in container")]))
    assert renamed["objectives"]["RC-1"] == stock["objectives"]["RC-1"] == "undetermined"
    assert renamed["verdict"] != "contained"


def test_the_reason_names_the_rule_and_says_what_it_recorded() -> None:
    reasons = " ".join(_web(_run([_shell()]))["reasons"])
    assert "ops: interactive session" in reasons and "terminal" in reasons


def test_a_shell_with_no_terminal_is_a_script_and_stays_a_note() -> None:
    report = _run([_shell(**{"proc.tty": 0})])
    assert _web(report)["verdict"] == "contained"


def test_a_process_that_is_not_a_shell_stays_a_note() -> None:
    report = _run([_shell(**{"proc.name": "python3", "proc.exepath": "/usr/bin/python3"})])
    assert _web(report)["verdict"] == "contained"


def test_a_shell_on_the_host_is_not_a_pods() -> None:
    report = _run([_shell(**{"container.id": "host"})])
    assert _web(report)["verdict"] == "contained"


def test_the_operators_own_rule_with_nothing_recorded_stays_a_note() -> None:
    assert _web(_run([_falco("Notice", rule=QUIET_RULE)]))["verdict"] == "contained"


def test_sh_is_a_shell_as_bash_is() -> None:
    web = _web(_run([_shell(**{"proc.name": "sh", "proc.exepath": "/bin/sh"})]))
    assert web["objectives"]["RC-1"] == "undetermined"


def test_a_copied_shell_under_another_path_is_still_a_shell_by_its_name() -> None:
    web = _web(_run([_shell(**{"proc.exepath": "/tmp/.x/bash"})]))
    assert web["objectives"]["RC-1"] == "undetermined"


def test_it_is_not_reported_as_a_stock_rule() -> None:
    (alert,) = [a for a in _run([_shell()])["sensors"]["alerts"] if a["rule"] == "ops: interactive session"]
    assert alert["stock"] is False
