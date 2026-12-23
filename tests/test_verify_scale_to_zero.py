"""`verify` allowed `kubectl scale deploy/web --replicas=0`, and the hook let it through in silence (G601).

A day-2 change was allowed because it cannot add a finding to a manifest. That is the wrong question for a change
whose own text says every pod of the workload stops. A count of zero, or one verify cannot read, is asked about;
a count of one or more stays allowed.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from kube_noob.cli import main

STOPS = [
    "kubectl scale deploy/web --replicas=0",
    "kubectl scale deploy web --replicas 0",
    "kubectl scale --replicas=0 deploy/web",
    "kubectl scale statefulset/postgres --replicas=0 -n prod",
    "kubectl scale rs/web --replicas=0",
    "kubectl scale -f web.yaml --replicas=0",
    "kubectl scale deploy/web --replicas=3 --replicas=0",
    "kubectl scale deploy/web --replicas=00",
    "kubectl scale deploy/web --replicas=0x0",
    "kubectl scale deploy/web --replicas='0'",
    "kubectl scale deploy/web --current-replicas=3 --replicas=0",
    "kubectl --context=prod scale deploy/web --replicas=0",
    "oc scale dc/web --replicas=0",
    "sudo kubectl scale deploy/web --replicas=0",
    "bash -c 'kubectl scale deploy/web --replicas=0'",
    'kubectl patch deploy web -p \'{"spec":{"replicas":0}}\'',
    'kubectl patch deploy web --subresource=scale -p \'{"spec":{"replicas":0}}\'',
    'kubectl patch deploy web --type=json -p \'[{"op":"replace","path":"/spec/replicas","value":0}]\'',
    'kubectl patch deploy web -p \'{"spec":{"paused":false,"replicas":0}}\'',
    'kubectl patch deploy web -p \'{"spec":{"replicas":3}}\' -p \'{"spec":{"replicas":0}}\'',
]
# A null or removed count is the API server's default, not zero: a change verify does not size, so it asks.
UNREAD = [
    'kubectl patch deploy web --type=json -p \'[{"op":"remove","path":"/spec/replicas"}]\'',
    'kubectl patch deploy web --type=merge -p \'{"spec":{"replicas":null}}\'',
    "kubectl scale deploy/web --replicas=$N",
    "kubectl scale deploy/web --replicas=$(cat count)",
    "kubectl scale deploy/web --replicas $N",
    'kubectl patch deploy web -p \'{"spec":{"replicas":"0"}}\'',
    'kubectl patch deploy web -p \'{"spec":{"replicas":false}}\'',
]
KEEPS_RUNNING = [
    "kubectl scale deploy/web --replicas=many",
    "kubectl scale deploy/web --replicas=-1",
    "kubectl scale deploy/web --replicas=1",
    "kubectl scale deploy web --replicas 10",
    "kubectl scale deploy/web --replicas=0 --replicas=3",
    "kubectl scale deploy/web --current-replicas=0 --replicas=3",
    'kubectl patch deploy web -p \'{"spec":{"replicas":3}}\'',
    'kubectl patch deploy web --type=json -p \'[{"op":"replace","path":"/spec/replicas","value":2}]\'',
    'kubectl patch deploy web -p \'{"spec":{"paused":true}}\'',
    "kubectl rollout restart deploy/web",
    "kubectl scale deploy/web --replicas=0 --dry-run=server",
]


def _verify(line: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, object]]:
    code = main(["--format", "json", "verify", "--command", line])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("line", STOPS)
def test_a_change_that_stops_every_pod_is_not_an_allow(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"]) == (5, "not-determined")
    assert "stops every pod" in json.dumps(out["notDetermined"])


@pytest.mark.parametrize("line", UNREAD)
def test_a_replica_count_verify_cannot_read_is_not_an_allow(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"]) == (5, "not-determined"), out


@pytest.mark.parametrize("line", KEEPS_RUNNING)
def test_a_count_of_one_or_more_stays_allowed(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"]) == (0, "allow"), out


def test_the_hook_asks_before_an_agent_scales_a_workload_to_zero(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def hook(command: str) -> tuple[int, str]:
        event = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "cwd": str(tmp_path),
            "tool_input": {"command": command},
        }
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()), encoding="utf-8"))
        return main(["hook", "claude-code"]), capsys.readouterr().out

    code, out = hook("kubectl scale deploy/web --replicas=0 -n prod")
    answer = json.loads(out)["hookSpecificOutput"]
    assert code == 0 and answer["permissionDecision"] == "ask"
    assert "stops every pod" in answer["permissionDecisionReason"]
    assert hook("kubectl scale deploy/web --replicas=3 -n prod") == (0, "")
