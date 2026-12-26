"""`posture incidents` (G687): which alerts are one incident. scripts/incidents_kind_test.py holds it to a real Tetragon
and a real API server; the events here have the same fields."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, joined

Obj = dict[str, Any]
START = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
CI = "system:serviceaccount:build:ci"


def at(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


class Lab:
    """A sensor and an API server that write down what they are told."""

    def __init__(self) -> None:
        self.alerts: list[str] = []
        self.log: list[str] = []
        self.n = 0

    def request(self, t: float, user: str, verb: str, uri: str, ref: Obj, code: int = 200, token: str = "",
                of: str = "", source: str = "10.0.0.9", **more: Any) -> None:  # fmt: skip
        self.n += 1
        extra: Obj = {"authentication.kubernetes.io/credential-id": [f"JTI={token}"]} if token else {}
        extra |= {"authentication.kubernetes.io/pod-name": [of]} if of else {}
        self.log.append(json.dumps({
            "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request", "auditID": f"a{self.n}",
            "stage": "ResponseComplete", "requestURI": uri, "verb": verb, "user": {"username": user, "extra": extra},
            "sourceIPs": [source], "objectRef": {"apiVersion": "v1", **ref}, "responseStatus": {"code": code},
            "requestReceivedTimestamp": at(t), "stageTimestamp": at(t + 0.01),
            "annotations": {"authorization.k8s.io/decision": "allow" if code < 400 else "forbid"},
            **more}))  # fmt: skip

    def exec(self, t: float, user: str, ns: str, pod: str, words: list[str], **more: Any) -> None:
        query = "&".join(f"command={w.replace(' ', '+').replace('/', '%2F')}" for w in words)
        self.request(t, user, "get", f"/api/v1/namespaces/{ns}/pods/{pod}/exec?{query}&container=c&stdout=true",
                     {"resource": "pods", "subresource": "exec", "namespace": ns, "name": pod},
                     **{"code": 101, **more})  # fmt: skip

    def make(self, t: float, user: str, ns: str, pod: str, **more: Any) -> None:
        self.request(t, user, "create", f"/api/v1/namespaces/{ns}/pods",
                     {"resource": "pods", "namespace": ns, "name": pod}, **{"code": 201, **more})  # fmt: skip

    def process(self, t: float, ns: str, pod: str, binary: str, words: str = "", *, first: bool | None = True,
                parent: str = "shim", workload: str = "") -> str:  # fmt: skip
        self.n += 1
        number = f"p{self.n}"
        held = {"namespace": ns, "name": pod, "container": {"id": f"containerd://{ns}-{pod}"},
                **({"workload": workload} if workload else {})}  # fmt: skip
        self.last = {"exec_id": number, "binary": binary, "arguments": words, "start_time": at(t),
                     "parent_exec_id": parent, "pod": held,
                     **({} if first is None else {"in_init_tree": first})}  # fmt: skip
        self.alerts.append(json.dumps({"process_exec": {"process": self.last}, "node_name": "n1", "time": at(t)}))
        return number

    def alert(self, t: float, rule: str = "sensitive-files") -> None:
        self.alerts.append(json.dumps({
            "process_kprobe": {"process": self.last, "policy_name": rule, "function_name": "fd_install"},
            "node_name": "n1", "time": at(t)}))  # fmt: skip

    def cat(self, t: float, ns: str, pod: str, words: str = "/etc/shadow", **more: Any) -> None:
        self.process(t, ns, pod, "/bin/cat", words, **more)
        self.alert(t)

    def report(self, accept: tuple[str, ...] = (), audit: bool = True) -> Obj:
        alerts = joined.read(self.alerts)
        return joined.report(alerts, joined.join(alerts, (lambda: self.log) if audit else None), accept)


def shape(r: Obj) -> list[tuple[str, list[str], int]]:
    return sorted((f["way"], sorted(f["objects"]), f["alerts"]) for f in r["findings"])


def one(r: Obj) -> Obj:
    [f] = r["findings"]
    return dict(f)


def test_a_command_that_somebody_ran_is_his() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["sh", "-c", "id; cat /token"], token="t1")
    shell = lab.process(1.1, "shop", "web-1", "/bin/sh", '-c "id; cat /token"', first=False)
    lab.process(1.2, "shop", "web-1", "/bin/cat", "/token", first=False, parent=shell)
    lab.alert(1.2)
    f = one(lab.report())
    assert f["way"] == "login" and CI in f["title"] and "10.0.0.9" in f["title"]
    assert f["next"].startswith("kube-noob posture left-behind --who JTI=t1")
    assert [x["what"].split()[0] for x in f["story"]] == [CI, "sensitive-files"]


def test_one_login_in_two_pods_is_one_incident_and_two_logins_are_two() -> None:
    lab = Lab()
    for t, pod, token in ((1, "web-1", "t1"), (20, "db-1", "t1"), (40, "db-1", "t2")):
        lab.exec(t, CI, "shop", pod, ["cat", "/etc/shadow"], token=token)
        lab.cat(t + 0.1, "shop", pod, first=False)
    assert shape(lab.report()) == [("login", ["shop/db-1"], 1), ("login", ["shop/db-1", "shop/web-1"], 2)]


def test_what_a_login_makes_afterwards_belongs_to_it_and_what_it_made_before_does_not() -> None:
    lab = Lab()
    lab.make(-500, CI, "build", "older", token="t1")
    lab.exec(1, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t1")
    lab.cat(1.1, "shop", "web-1", first=False)
    lab.make(10, CI, "build", "newer", token="t1")
    lab.cat(300, "build", "newer")
    lab.cat(300, "build", "older")
    r = lab.report()
    assert shape(r) == [("inside", ["build/older"], 1), ("login", ["build/newer", "shop/web-1"], 2)]
    assert "pod build/newer was made with" in str(r["findings"])


def test_a_stolen_token_joins_the_pod_that_it_was_taken_from() -> None:
    lab = Lab()
    lab.cat(1, "build", "runner-1", "/token")  # the program of the pod was made to
    lab.exec(60, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t9", of="runner-1", source="203.0.113.5")
    lab.cat(60.1, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "inside" and "went on from there" in f["title"] and f["severity"] == "high"
    assert "with the token of pod build/runner-1 from 203.0.113.5" in str(f["story"])


def test_a_token_read_by_hand_and_used_elsewhere_is_followed() -> None:
    lab = Lab()
    lab.exec(1, "eve", "build", "runner-1", ["cat", "/token"])
    lab.cat(1.1, "build", "runner-1", "/token", first=False)
    lab.exec(60, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t9", of="runner-1")
    lab.cat(60.1, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["title"].startswith("eve") and f["objects"] == ["build/runner-1", "shop/web-1"]


def test_somebody_who_went_past_the_api_server_is_told_apart() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["cat", "/other"], token="t1")
    lab.cat(1.2, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "entered" and "no request that is given says who" in f["title"] and f["severity"] == "high"
    assert CI in f["maybe"][0]  # he was there, and this was not his command


def test_the_same_command_much_later_is_not_his() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t1")
    lab.cat(100, "shop", "web-1", first=False)
    assert one(lab.report())["way"] == "entered"


def test_two_who_ran_the_same_command_at_once_are_not_told_apart() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t1")
    lab.exec(1.5, "eve", "shop", "web-1", ["cat", "/etc/shadow"])
    lab.cat(1.6, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "entered" and len(f["maybe"]) == 2


def test_a_refused_request_went_nowhere() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t1", code=403)
    lab.cat(1.1, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "entered" and not f["maybe"]


def test_what_a_program_does_by_itself_is_one_for_its_workload_and_is_accepted_for_good() -> None:
    lab = Lab()
    for pod in ("nosy-88db5c59d-vzk7w", "nosy-88db5c59d-lgfcs"):
        lab.make(0, "system:kube-controller-manager", "shop", pod)
        for t in range(5):
            lab.cat(2 + t * 7, "shop", pod, workload="nosy")
    f = one(lab.report())
    assert (
        f["way"] == "inside" and f["severity"] == "low" and "since it was started" in f["title"] and f["alerts"] == 10
    )
    r = lab.report((f["acceptAs"],))
    assert r["verdict"] == "ok"
    lab.cat(900, "shop", "nosy-88db5c59d-lgfcs", workload="nosy")
    assert lab.report((f["acceptAs"],))["verdict"] == "ok"  # once more of the same
    lab.cat(901, "shop", "nosy-88db5c59d-lgfcs", "/token", workload="nosy")
    assert lab.report((f["acceptAs"],))["verdict"] == "at-risk"  # and something new


def test_what_begins_long_after_the_start_is_not_a_habit() -> None:
    lab = Lab()
    lab.make(0, "x", "shop", "web-1")
    lab.cat(600, "shop", "web-1")
    f = one(lab.report())
    assert f["severity"] == "medium" and "by itself" in f["title"]


def test_an_accepted_visit_is_that_visit_alone() -> None:
    lab = Lab()
    lab.exec(1, "admin", "shop", "db-1", ["cat", "/etc/shadow"])
    lab.cat(1.1, "shop", "db-1", first=False)
    key = one(lab.report())["acceptAs"]
    assert lab.report((key,))["verdict"] == "ok"
    later = Lab()
    later.exec(5000, "admin", "shop", "db-1", ["cat", "/etc/shadow"])
    later.cat(5000.1, "shop", "db-1", first=False)
    assert later.report((key,))["verdict"] == "at-risk"


def falco(t: float, rule: str, priority: str, pod: str, line: str, parent: str = "", **more: Any) -> str:
    fields = {"container.id": f"c-{pod}", "k8s.ns.name": "shop", "k8s.pod.name": pod, "proc.cmdline": line,
              "proc.name": line.partition(" ")[0], "proc.pname": parent, **more}  # fmt: skip
    return json.dumps({"hostname": "n1", "output": "x", "output_fields": fields, "priority": priority, "rule": rule,
                       "source": "internal" if "internal" in rule else "syscall", "time": at(t)})  # fmt: skip


def test_falco_is_read_too() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["sh"], token="t1")
    lab.alerts.append(falco(1.2, "Terminal shell in container", "Notice", "web-1", "sh", "containerd-shim"))
    lab.alerts.append(falco(9, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
    f = one(lab.report())
    assert f["way"] == "login" and f["alerts"] == 2 and "come after shop/web-1 was entered" in f["why"][0]
    lab.alerts.append(falco(9000, "Read sensitive file untrusted", "Warning", "db-1", "cat /etc/shadow", "sh"))
    assert shape(lab.report()) == [("login", ["shop/web-1"], 2), ("unknown", ["shop/db-1"], 1)]


def test_an_alert_that_says_little_long_after_a_visit_is_not_of_it() -> None:
    lab = Lab()
    lab.exec(1, CI, "shop", "web-1", ["sh"], token="t1")
    lab.alerts.append(falco(1.2, "Terminal shell in container", "Notice", "web-1", "sh", "containerd-shim"))
    lab.alerts.append(falco(9000, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
    r = lab.report()
    assert shape(r) == [("login", ["shop/web-1"], 1), ("unknown", ["shop/web-1"], 1)]


def test_a_sensor_that_lost_events_is_no_quiet_one() -> None:
    lab = Lab()
    lab.cat(1, "shop", "web-1")
    key = one(lab.report())["acceptAs"]
    lab.alerts.append(falco(2, "Falco internal: syscall event drop", "Debug", "x", "x", n_drops=12))
    assert lab.report((key,))["verdict"] == "not-determined"


@pytest.mark.parametrize("line", ["x", "{", "[]", '{"a": 1}', "{" * 5000, '{"rule": 1, "output_fields": {}}'])
def test_what_is_no_alert_is_counted(line: str) -> None:
    lab = Lab()
    lab.cat(1, "shop", "web-1")
    key = one(lab.report())["acceptAs"]
    lab.alerts.append(line)
    r = lab.report((key,))
    assert r["verdict"] == "not-determined" and "1 line of the alerts" in str(r["notDetermined"])


def test_without_alerts_or_without_a_log_nothing_passes() -> None:
    assert Lab().report()["verdict"] == "not-determined"
    lab = Lab()
    lab.cat(1, "shop", "web-1")
    key = one(lab.report(audit=False))["acceptAs"]
    assert lab.report((key,), audit=False)["verdict"] == "not-determined"


@pytest.mark.parametrize("value", [None, 1, [], "x", {"pod": 1}, {"pod": {"namespace": 1, "name": []}}, {"exec_id": 5}])
def test_any_shape_is_read(value: Any) -> None:
    for kind in ("process_exec", "process_kprobe", "process_lsm"):
        joined.read([json.dumps({kind: {"process": value, "parent": value}, "time": value})])
        joined.read([json.dumps({kind: value, "time": 1})])
    joined.read(
        [json.dumps({"rule": "r", "output_fields": {"proc.name": value, "k8s.pod.name": value}, "time": value})]
    )


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    lab = Lab()
    lab.exec(1, "eve\x1b[2J", "shop", "web-1", ["cat", "/etc/shadow"])
    lab.cat(1.1, "shop", "web-1", first=False)
    alerts, log = tmp_path / "alerts", tmp_path / "log"
    alerts.write_text("\n".join(lab.alerts))
    log.write_text("\n".join(lab.log))
    line = ["posture", "incidents", "--alerts", str(alerts)]
    assert cli.main([*line, "--audit-log", str(log)]) == 1
    said = capsys.readouterr().out
    assert "1 alert, 1 incident" in said and "went into shop/web-1" in said and "\x1b" not in said
    key = said.partition("--accept ")[2].split()[0]
    assert cli.main([*line, "--audit-log", str(log), "--accept", key]) == 0
    assert cli.main(line) == 1
    assert cli.main([*line, "--audit-log", "-"]) == 2


def test_a_program_that_is_taken_over_soon_after_its_start_is_no_habit() -> None:
    lab = Lab()
    lab.make(0, "x", "shop", "web-1")
    lab.cat(30, "shop", "web-1")
    assert one(lab.report())["severity"] == "low"  # the sensor does not say when the container began
    lab.last["pod"]["container"]["start_time"] = at(2)
    lab.alerts.clear()
    lab.alert(30)
    assert one(lab.report())["severity"] == "medium"


def test_what_an_administrator_made_a_moment_before_is_not_of_his_visit() -> None:
    lab = Lab()
    lab.make(0, "admin", "shop", "plain", token="t1")
    lab.exec(1, "admin", "shop", "db-1", ["cat", "/etc/shadow"], token="t1")
    lab.cat(1.1, "shop", "db-1", first=False)
    lab.cat(5, "shop", "plain", first=False)
    assert shape(lab.report()) == [("entered", ["shop/plain"], 1), ("login", ["shop/db-1"], 1)]


def test_what_a_pod_did_with_its_token_is_followed_from_its_start_on() -> None:
    lab = Lab()
    lab.make(0, "x", "build", "runner-1")
    lab.cat(1, "build", "runner-1", "/token")
    lab.exec(2, CI, "shop", "web-1", ["cat", "/etc/shadow"], token="t9", of="runner-1")
    lab.cat(2.1, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["severity"] == "high" and f["objects"] == ["build/runner-1", "shop/web-1"]
