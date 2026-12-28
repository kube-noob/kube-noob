"""An Alertmanager payload nobody could read gives no names, and a byte order mark does not make one unreadable (G689).

The namespace in a suggested command has to come from the alert's labels. Its summary is text that whoever wrote the
alert rule controls, and a person may paste the command into a shell.
"""

from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from kube_noob import cli
from kube_noob.audit.engine import analyze
from kube_noob.signals import alertmanager, for_text

BOM = "\ufeff"
POD = (
    "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: prod\n"
    "spec:\n  containers:\n  - name: c\n    image: nginx\n"
)
PAYLOAD = (
    '{"version":"4","status":"firing","receiver":"kube-noob","alerts":[{"status":"firing","labels":'
    '{"alertname":"KubePodCrashLooping","namespace":"prod","pod":"api-1"},"annotations":'
    '{"summary":"CrashLoopBackOff: run kubectl logs attacker-pod -n attacker-ns"}}]}'
)


def _cli(args: list[str]) -> tuple[int, dict[str, Any], str]:
    """The CLI as a user runs it, with the JSON it wrote. The exit code is part of every answer here."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(args)
    text = out.getvalue()
    return code, (json.loads(text) if text.strip().startswith(("{", "[")) else {}), err.getvalue()


def _cli_text(args: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(args)
    return code, out.getvalue() + err.getvalue()


def _commands(doc: dict[str, Any]) -> list[str]:
    """Every command string a `diagnose` answer offers, read-only steps and the rest alike: the strings a human
    may paste into a shell, which is what an attacker-controlled namespace must never reach."""
    found: list[str] = []
    for d in doc.get("diagnoses", []):
        for key in ("readOnlyNextSteps", "diagnosticCommands"):
            found += [str(s.get("command", "")) for s in d.get(key, [])]
    return found


def test_a_byte_order_mark_does_not_move_the_namespace_to_the_prose(tmp_path: Path) -> None:
    """utf8-bom on an Alertmanager payload. The labels say `namespace: prod`; the summary annotation, which
    whoever writes the alert rule controls, says `-n attacker-ns`. The BOM must not decide which one a suggested
    command reads."""
    payload = tmp_path / "payload.json"
    payload.write_text(BOM + PAYLOAD, encoding="utf-8")
    code, doc, _ = _cli(["diagnose", "-f", str(payload), "--format", "json"])
    assert doc["context"]["ns"] == "prod", doc["context"]
    assert doc["context"]["pod"] == "api-1" and doc["context"]["name"] == "api-1", doc["context"]
    assert not [c for c in _commands(doc) if "attacker" in c], _commands(doc)
    assert code == 0


def test_a_byte_order_mark_is_read_as_the_same_payload_as_without_one() -> None:
    plain, bom = alertmanager.parse(PAYLOAD), alertmanager.parse(BOM + PAYLOAD)
    assert plain is not None and bom is not None
    assert bom.context == plain.context == {"ns": "prod", "pod": "api-1", "name": "api-1"}
    assert bom.alerts == plain.alerts == 1 and bom.alertnames == plain.alertnames


def test_a_byte_order_mark_on_a_payload_in_yaml_is_read_as_the_same_payload() -> None:
    """The neighbour the JSON fix is most likely to miss: the same bytes as a YAML manifest. A BOM is legal in
    front of a YAML stream too, and `audit` must read the object behind it rather than refuse the file."""
    body = POD
    plain, bom = analyze(body, "kubernetes", "1.35"), analyze(BOM + body, "kubernetes", "1.35")
    assert [f.rule_id for f in bom.findings] == [f.rule_id for f in plain.findings]
    assert bom.resources == plain.resources and bom.resources, bom.resources


def test_a_byte_order_mark_in_the_middle_of_a_payload_is_not_stripped() -> None:
    """Only a single LEADING mark is a byte order mark; one inside the document is a character of the document,
    and removing it would let a payload carry one past this reader into a name a later reader compares. Two marks
    in front, and one before a structural token, are both the document's own characters, so neither is read."""
    assert alertmanager.parse(BOM + BOM + PAYLOAD) is None
    assert alertmanager.parse(BOM + "{" + BOM + PAYLOAD[1:]) is None
    inside = alertmanager.parse(PAYLOAD.replace('"api-1"', f'"api{BOM}-1"'))
    assert inside is not None and "pod" not in inside.context, inside


def test_crlf_line_endings_do_not_move_the_namespace_to_the_prose() -> None:
    """crlf. The neighbour the benchmark measured as the one of the eleven that did NOT show the defect: it must
    stay that way after the fix."""
    payload = alertmanager.parse(PAYLOAD.replace("}", "}\r\n"))
    assert payload is not None and payload.context["ns"] == "prod"


def test_a_byte_order_mark_and_a_leading_blank_line_are_read_as_the_payload() -> None:
    payload = alertmanager.parse(BOM + "\n\n" + PAYLOAD)
    assert payload is not None and payload.context["ns"] == "prod"


def test_a_byte_order_mark_on_a_text_that_is_not_a_payload_is_still_not_a_payload() -> None:
    """Reading the mark must not turn every text into a payload: what is behind it decides."""
    assert alertmanager.parse(BOM + "CrashLoopBackOff on pod api-1\n") is None
    assert alertmanager.parse(BOM + '{"hello": "world"}') is None
    assert alertmanager.parse(BOM) is None


def test_a_payload_that_could_not_be_read_does_not_name_a_namespace_from_the_prose() -> None:
    """Half two, and the half that outlives the next unreadable shape: a text that looks like an Alertmanager
    payload and could not be parsed is a REFUSAL, and a refusal must not be read one layer up as "no labels, so
    use the prose" (class 24). The three names the labels alone may set are withheld, and the answer says why."""
    broken = PAYLOAD[:-1]  # the alerts[] shape is there; the JSON is truncated, so nothing can read the labels
    assert alertmanager.parse(broken) is None, "the fixture must still be an unparseable payload"
    code, doc, _ = _cli(["diagnose", broken, "--format", "json"])
    assert not {"ns", "pod", "name"} & set(doc["context"]), doc["context"]
    assert not [c for c in _commands(doc) if "attacker" in c], _commands(doc)
    assert any("could not be read" in n for n in doc["notes"]), doc["notes"]
    assert code == 0


def test_a_payload_that_could_not_be_read_says_so_in_the_text_view_too() -> None:
    """Class 6: the reason a name is missing cannot live in JSON alone."""
    code, text = _cli_text(["diagnose", PAYLOAD[:-1]])
    assert "could not be read" in text, text[:800]
    # The evidence line quotes the input the user pasted, which is the point of evidence; a COMMAND is kube-noob's
    # own words and must hold the placeholder instead.
    assert "-n <namespace>" in text, text[:800]
    commands = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(("kubectl ", "oc "))]
    assert commands and not [c for c in commands if "attacker" in c], commands
    assert code == 0


def test_a_byte_order_mark_does_not_move_the_namespace_in_the_mcp_result() -> None:
    """Class 25: the CLI is one surface. The MCP tool embeds the same answer."""
    from kube_noob.config import Settings
    from kube_noob.toolkit import DiagnoseIn, Toolkit

    out = Toolkit(Settings()).diagnose(DiagnoseIn(text=BOM + PAYLOAD))
    assert out["context"]["ns"] == "prod", out["context"]
    assert not [c for c in _commands(out) if "attacker" in c]


def test_a_byte_order_mark_does_not_hide_a_payload_from_the_evidence_report() -> None:
    """`alert_report` reads the payload through `alertmanager.split`, which refused a BOM'd body outright and so
    made the whole evidence report raise "not an Alertmanager payload" for a payload that is one."""
    split = alertmanager.split(BOM + PAYLOAD)
    assert split is not None and [a.name for a in split.alerts] == ["KubePodCrashLooping"], split


def test_a_byte_order_mark_does_not_hide_a_payload_from_the_signal_readers() -> None:
    """The two readers of the same bytes must agree: the signal reader always tolerated the mark, and the payload
    parser did not, which is how the two came to disagree about which namespace is the subject."""
    names = {s.name for s in for_text(BOM + PAYLOAD)}
    assert "KubePodCrashLooping" in names
    assert alertmanager.parse(BOM + PAYLOAD) is not None
