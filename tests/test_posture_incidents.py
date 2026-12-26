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
        held = {"namespace": ns, "name": pod, "container": {"id": f"containerd://{ns}-{pod}", "name": "c"},
                **({"workload": workload} if workload else {})}  # fmt: skip
        self.last = {"exec_id": number, "binary": binary, "arguments": words, "start_time": at(t),
                     "parent_exec_id": parent, "pod": held,
                     **({} if first is None else {"in_init_tree": first})}  # fmt: skip
        self.alerts.append(json.dumps({"process_exec": {"process": self.last}, "node_name": "n1", "time": at(t)}))
        return number

    def alert(self, t: float, rule: str = "sensitive-files", path: str = "/etc/shadow") -> None:
        self.alerts.append(json.dumps({
            "process_kprobe": {"process": self.last, "policy_name": rule, "function_name": "fd_install",
                               "args": [{"int_arg": self.n}, {"file_arg": {"path": path}}]},
            "node_name": "n1", "time": at(t)}))  # fmt: skip

    def cat(self, t: float, ns: str, pod: str, words: str = "/etc/shadow", **more: Any) -> None:
        self.process(t, ns, pod, "/bin/cat", words, **more)
        self.alert(t)

    def report(self, accept: tuple[str, ...] = (), audit: bool = True) -> Obj:
        alerts = joined.read(self.alerts)
        return joined.report(alerts, joined.join(alerts, self.log if audit else None), accept)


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
    assert f"{CI} from 10.0.0.9 made build/newer" in str([f["why"] for f in r["findings"]])
    older = next(f for f in r["findings"] if f["way"] == "inside")
    assert f"which {CI} from 10.0.0.9 made" in older["title"]  # and who did is said
    assert "he made build/older before" in str([f["maybe"] for f in r["findings"] if f["way"] == "login"])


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
    assert f["way"] == "habit" and f["severity"] == "low" and "since it was started" in f["title"] and f["alerts"] == 10
    r = lab.report((f["acceptAs"],))
    assert r["verdict"] == "ok"
    lab.exec(901, CI, "shop", "x", ["true"])  # the log goes on
    lab.cat(900, "shop", "nosy-88db5c59d-lgfcs", workload="nosy")
    assert lab.report((f["acceptAs"],))["verdict"] == "ok"  # once more of the same
    lab.cat(901, "shop", "nosy-88db5c59d-lgfcs", "/token", workload="nosy")
    assert lab.report((f["acceptAs"],))["verdict"] == "at-risk"  # and something new


def test_what_begins_long_after_the_start_is_not_a_habit() -> None:
    lab = Lab()
    lab.make(0, "x", "shop", "web-1")
    lab.cat(600, "shop", "web-1")
    f = one(lab.report())
    assert f["severity"] == "medium" and f["way"] == "inside"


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
    r = lab.report()
    # The shell is his. What ran in there later is only told to have run while he may have been in there.
    assert shape(r) == [("login", ["shop/web-1"], 1), ("unknown", ["shop/web-1"], 1)]
    assert CI in str([f["maybe"] for f in r["findings"] if f["way"] == "unknown"])


@pytest.mark.parametrize("name", ["sh", "a-name-of-more-than-fifteen"])
def test_falco_cuts_the_name_of_a_program(name: str) -> None:
    lab = Lab()
    lab.make(0, "x", "shop", "web-1")
    lab.exec(1, "eve", "shop", "web-1", [f"/tmp/{name}", "-x"])
    lab.alerts.append(falco(1.2, "Drop and execute", "Critical", "web-1", f"{name[:15]} -x", "runc"))
    assert one(lab.report())["way"] == "login"


def test_falco_alone_never_makes_a_command_a_habit() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    lab.exec(9, "eve", "shop", "web-1", ["sh"])
    lab.alerts.append(falco(12, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
    f = one(lab.report())
    assert f["way"] == "unknown" and "eve" in f["maybe"][0]
    lab.log.pop()  # and a policy that keeps no command is said
    r = lab.report()
    assert "keep pods/exec" in str(r["notDetermined"])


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
    assert cli.main(["posture", "incidents", "--alerts", "-", "--audit-log", "-"]) == 2


def test_a_program_that_is_taken_over_soon_after_its_start_is_no_habit() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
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


# what the review tried


def test_an_accepted_visit_does_not_cover_the_next_one_in_the_same_log() -> None:
    lab = Lab()
    lab.exec(1, "admin", "shop", "db-1", ["cat", "/etc/shadow"])
    lab.cat(1.1, "shop", "db-1", first=False)
    keys = (one(lab.report())["acceptAs"],)
    assert lab.report(keys)["verdict"] == "ok"
    lab.exec(5000, "admin", "shop", "db-1", ["cat", "/token"])
    lab.cat(5000.1, "shop", "db-1", "/token", first=False)
    assert lab.report(keys)["verdict"] == "at-risk"
    past = Lab()
    past.exec(0, CI, "shop", "other", ["true"])
    past.cat(1, "shop", "db-1", first=False)
    keys = (one(past.report())["acceptAs"],)
    assert past.report(keys)["verdict"] == "ok"
    past.cat(90_000, "shop", "db-1", first=False)
    past.exec(90_001, CI, "shop", "other", ["true"])
    assert past.report(keys)["verdict"] == "at-risk"


def test_an_attack_later_is_no_part_of_what_the_program_does_since_its_start() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    lab.cat(1, "shop", "web-1")
    lab.process(90_000, "shop", "web-1", "/bin/sh", "-c curl")
    lab.alert(90_000)
    assert shape(lab.report()) == [("habit", ["shop/web-1"], 1), ("inside", ["shop/web-1"], 1)]


def test_a_token_that_a_program_reads_at_its_start_and_somebody_uses_is_no_habit() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "build", "runner-1")
    lab.cat(1, "build", "runner-1", "/token")
    lab.make(9000, CI, "kube-system", "miner", token="t9", of="runner-1", source="203.0.113.5")
    lab.cat(9002, "kube-system", "miner", "/host/etc/shadow")
    f = one(lab.report())
    assert f["severity"] == "high" and "went on from there" in f["title"] and "203.0.113.5" in str(f["story"])


def test_a_debug_container_is_of_whoever_put_it_there() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    lab.request(20, "eve", "patch", "/api/v1/namespaces/shop/pods/web-1/ephemeralcontainers",
                {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "shop", "name": "web-1"},
                requestObject={"spec": {"ephemeralContainers": [{"name": "debugger-x"}]}})  # fmt: skip
    lab.process(22, "shop", "web-1", "/bin/cat", "/proc/1/root/etc/shadow")
    lab.last["pod"]["container"] |= {"name": "debugger-x", "start_time": at(22)}
    lab.alert(22)
    f = one(lab.report())
    assert f["way"] == "login" and f["title"].startswith("eve")


def test_whoever_attached_to_a_program_is_named_beside_it() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    lab.request(20, "eve", "create", "/api/v1/namespaces/shop/pods/web-1/attach?container=c",
                {"resource": "pods", "subresource": "attach", "namespace": "shop", "name": "web-1"}, 101)  # fmt: skip
    lab.cat(25, "shop", "web-1")
    f = one(lab.report())
    assert f["way"] == "inside" and "eve" in f["maybe"][0] and f["severity"] == "medium"


def test_who_made_a_pod_is_said_and_it_is_not_low() -> None:
    lab = Lab()
    lab.make(0, "eve", "shop", "x")
    lab.cat(1, "shop", "x", "/host/etc/shadow")
    lab.exec(60, "eve", "shop", "db-1", ["cat", "/etc/shadow"])
    lab.cat(60.1, "shop", "db-1", first=False)
    r = lab.report()
    assert {f["severity"] for f in r["findings"]} == {"medium"} and "which eve from 10.0.0.9 made" in str(r["findings"])
    assert "he made shop/x before" in str([f["maybe"] for f in r["findings"]])


def test_a_pod_with_the_name_of_an_accepted_workload_is_another_one() -> None:
    lab = Lab()
    for pod in ("nosy-88db5c59d-vzk7w", "nosy-88db5c59d-lgfcs"):
        lab.make(0, "system:kube-controller-manager", "shop", pod)
        lab.cat(2, "shop", pod)
    keys = (one(lab.report())["acceptAs"],)
    lab.make(50, "eve", "shop", "nosy-bcdfg")
    lab.cat(51, "shop", "nosy-bcdfg")
    r = lab.report(keys)
    assert r["verdict"] == "at-risk" and [f["objects"] for f in r["findings"] if not f["accepted"]] == [
        ["shop/nosy-bcdfg"]
    ]


def test_the_same_program_that_opens_something_else_is_something_new() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    lab.process(1, "shop", "web-1", "/bin/web", "--serve")
    lab.alert(1, path="/etc/passwd")
    keys = (one(lab.report())["acceptAs"],)
    lab.exec(1000, CI, "shop", "x", ["true"])  # the log goes on
    lab.alert(1000, path="/etc/passwd")
    assert lab.report(keys)["verdict"] == "ok"
    lab.alert(1001, path="/run/secrets/kubernetes.io/serviceaccount/token")
    r = lab.report(keys)
    assert r["verdict"] == "at-risk" and "serviceaccount/token" in str(r["findings"])


def test_one_request_starts_one_process() -> None:
    lab = Lab()
    lab.exec(1, "alice", "shop", "web-1", ["sh"])
    lab.request(8, "eve", "create", "/api/v1/nodes/n1/proxy/exec/shop/web-1/c",
                {"resource": "nodes", "subresource": "proxy", "name": "n1"})  # fmt: skip
    for t in (1.1, 9):
        shell = lab.process(t, "shop", "web-1", "/bin/sh", first=False)
        lab.process(t + 0.1, "shop", "web-1", "/bin/cat", "/token", first=False, parent=shell)
        lab.alert(t + 0.1)
    f = one(lab.report())  # there are two shells and one request, and nobody can say whose is which
    assert f["way"] == "entered" and "alice" in str(f["maybe"]) and "eve" in str(f["maybe"])


def test_a_process_without_an_alert_counts_as_well() -> None:
    lab = Lab()
    lab.exec(1, "alice", "shop", "web-1", ["sh"])
    lab.process(1.1, "shop", "web-1", "/bin/sh", first=False)  # hers, and quiet
    lab.process(9, "shop", "web-1", "/bin/sh", first=False)
    lab.alert(9)
    f = one(lab.report())
    assert f["way"] == "entered" and "alice" in str(f["maybe"])


def test_two_visits_with_one_login_are_both_his() -> None:
    lab = Lab()
    for t in (1, 4):
        lab.exec(t, "alice", "shop", "web-1", ["cat", "/etc/shadow"])
        lab.cat(t + 0.1, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "login" and len(f["story"]) == 3


def test_a_process_that_leaves_its_parent_is_still_not_the_program() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "web-1")
    main = lab.process(1, "shop", "web-1", "/bin/web")
    lab.exec(100, "eve", "shop", "web-1", ["sh", "-c", "(sleep 1; cat /token) &"])
    lab.cat(101, "shop", "web-1", "/token", first=False, parent=main)
    f = one(lab.report())
    assert f["way"] == "entered" and "eve" in f["maybe"][0]


def test_an_alert_from_before_its_pod_is_no_habit() -> None:
    lab = Lab()
    lab.cat(600, "shop", "db-0")
    lab.make(4000, "system:kube-controller-manager", "shop", "db-0")
    assert one(lab.report())["way"] == "inside"


def test_a_look_into_a_pod_that_runs_commands_all_day_does_not_make_these_his() -> None:
    lab = Lab()
    for t in (1, 500, 1000):
        lab.exec(t, "system:serviceaccount:ci:jenkins", "ci", f"agent-{t}", ["cat", "/etc/shadow"], token="t5",
                 of="jenkins-0")  # fmt: skip
        lab.cat(t + 0.1, "ci", f"agent-{t}", first=False)
        if t == 1:
            lab.exec(100, "alice", "ci", "jenkins-0", ["cat", "/etc/shadow"])
            lab.cat(100.1, "ci", "jenkins-0", first=False)
    r = lab.report()
    assert [f["objects"] for f in r["findings"] if f["title"].startswith("alice")] == [["ci/jenkins-0"]]


@pytest.mark.parametrize(
    "lost",
    [
        {"rate_limit_info": {"number_of_dropped_process_events": "48211"}, "node_name": "n1", "time": at(3)},
        {"process_throttle": {"type": "THROTTLE_START", "cgroup": "c"}, "node_name": "n1", "time": at(3)},
        {"process_exec": {}, "time": at(3)},
    ],
)
def test_what_tetragon_did_not_write_is_no_pass(lost: Obj) -> None:
    lab = Lab()
    lab.exec(0, CI, "shop", "x", ["true"])
    lab.cat(1, "shop", "web-1")
    keys = (one(lab.report())["acceptAs"],)
    assert lab.report(keys)["verdict"] == "ok"
    lab.alerts.append(json.dumps(lost))
    assert lab.report(keys)["verdict"] == "not-determined"


def test_a_log_of_another_time_is_no_pass() -> None:
    lab = Lab()
    lab.exec(-900_000, CI, "shop", "x", ["true"])
    lab.cat(1, "shop", "web-1")
    r = lab.report((one(lab.report())["acceptAs"],))
    assert r["verdict"] == "not-determined" and "does not reach 1 alert" in str(r["notDetermined"])


@pytest.mark.parametrize("when", [None, "0001-01-01T00:00:00Z", "x", 5])
def test_an_alert_without_a_time_is_no_pass(when: Any) -> None:
    lab = Lab()
    lab.exec(0, CI, "build", "runner-1", ["true"], of="web-1", token="t1")
    lab.cat(1, "shop", "web-1")
    x = json.loads(lab.alerts[-1])
    lab.alerts[-1] = json.dumps({**x, "time": when})
    r = lab.report((one(lab.report())["acceptAs"],))
    assert r["verdict"] == "not-determined" and "without a time" in str(r["notDetermined"])


def test_many_alerts_and_many_who_went_in(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each alert is held to those who went in near its time, and not to everybody."""
    lab = Lab()
    for n in range(300):
        lab.exec(n * 60, f"u{n}", "shop", "web-1", ["cat", "/etc/shadow"])
        lab.cat(n * 60 + 0.1, "shop", "web-1", first=False)
    asked = []
    matches = joined._matches
    monkeypatch.setattr(joined, "_matches", lambda a, e: asked.append(1) or matches(a, e))
    r = lab.report()
    assert len(r["findings"]) == 300 and len(asked) == 300 and sum(f["alerts"] for f in r["findings"]) == 300
    assert "not followed" in str(r["notDetermined"])


def test_falco_tells_the_same_command_of_another_one_apart() -> None:
    lab = Lab()
    for t, who in ((1, "alice"), (5000, "mallory")):
        lab.exec(t, who, "shop", "web-1", ["cat", "/etc/shadow"])
        for rule in ("Read sensitive file untrusted", "Another rule"):  # two of one process
            lab.alerts.append(falco(t + 0.2, rule, "Warning", "web-1", "cat /etc/shadow", "runc"))
    r = lab.report()
    assert [(f["title"].split()[0], f["alerts"]) for f in sorted(r["findings"], key=lambda f: f["title"])] == [
        ("alice", 2), ("mallory", 2)]  # fmt: skip


def test_what_is_accepted_with_somebody_beside_it_does_not_cover_the_next_one() -> None:
    lab = Lab()
    keys: tuple[str, ...] = ()
    for t, who in ((1, "alice"), (90_000, "mallory")):
        lab.exec(t, who, "shop", "web-1", ["sh"])
        lab.alerts.append(falco(t + 0.2, "Terminal shell in container", "Notice", "web-1", "sh", "runc"))
        lab.alerts.append(falco(t + 9, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
        r = lab.report(keys)
        assert r["verdict"] == "at-risk"
        keys = tuple(f["acceptAs"] for f in r["findings"])
        assert lab.report(keys)["verdict"] == "ok"


WEB = "/apis/apps/v1/namespaces/shop/deployments/web"
REF = {"resource": "deployments", "apiGroup": "apps", "namespace": "shop", "name": "web"}


@pytest.mark.parametrize(("verb", "code", "did"), [("patch", 200, "changed"), ("patch", 201, "made"), ("update", 200,
                                                   "changed"), ("create", 201, "made")])  # fmt: skip
def test_who_changed_a_workload_is_said(verb: str, code: int, did: str) -> None:
    lab = Lab()
    body = {"spec": {"template": {"spec": {}}}}
    lab.request(0, "ci", "create", WEB, REF, 201, requestObject=body)
    lab.request(100, "eve", verb, WEB, REF, code, requestObject=body)
    lab.request(110, "scaler", "patch", WEB, REF, requestObject={"spec": {"replicas": 3}})  # which changes no pod
    lab.make(120, "system:kube-controller-manager", "shop", "web-88db5c59d-vzk7w")
    lab.cat(121, "shop", "web-88db5c59d-vzk7w", "/host/etc/shadow")
    lab.request(500, "late", "update", WEB, REF, requestObject=body)
    f = one(lab.report())
    assert f"shop/web, which eve from 10.0.0.9 {did}," in f["title"] and f["severity"] == "medium"


def test_a_pod_of_a_cron_job_is_of_whoever_made_that() -> None:
    lab = Lab()
    lab.request(0, "eve", "create", "/apis/batch/v1/namespaces/shop/cronjobs",
                {"resource": "cronjobs", "apiGroup": "batch", "namespace": "shop", "name": "backup"}, 201)  # fmt: skip
    lab.make(60, "system:serviceaccount:kube-system:job-controller", "shop", "backup-29380321-x2m5n")
    lab.cat(61, "shop", "backup-29380321-x2m5n")
    assert "shop/backup, which eve" in one(lab.report())["title"]


@pytest.mark.parametrize("account", ["aws-load-balancer-controller", "replicaset-controller"])
def test_the_token_of_a_controller_is_one_like_any_other(account: str) -> None:
    lab = Lab()
    who = f"system:serviceaccount:kube-system:{account}"
    lab.exec(1, who, "shop", "web-1", ["cat", "/etc/shadow"], token="t1", source="203.0.113.5")
    lab.cat(1.1, "shop", "web-1", first=False)
    lab.make(30, who, "shop", "evil", token="t1", source="203.0.113.5", requestObject={"metadata": {"name": "evil"}})
    lab.cat(31, "shop", "evil")
    f = one(lab.report())
    assert account in f["title"] and "203.0.113.5" in f["title"] and f["objects"] == ["shop/web-1", "shop/evil"]


def test_the_same_program_that_somebody_else_made_is_something_new() -> None:
    lab = Lab()
    lab.make(0, "system:kube-controller-manager", "shop", "nosy-88db5c59d-vzk7w")
    lab.cat(1, "shop", "nosy-88db5c59d-vzk7w", workload="nosy")
    keys = (one(lab.report())["acceptAs"],)
    ref = {**REF, "name": "nosy"}
    lab.request(100, "eve", "create", WEB, ref, 201, requestObject={"spec": {"template": {}}})
    lab.make(101, "system:kube-controller-manager", "shop", "nosy-7f9c7f9c7-lgfcs")
    lab.cat(102, "shop", "nosy-7f9c7f9c7-lgfcs", workload="nosy")
    assert lab.report(keys)["verdict"] == "at-risk"


def test_a_debug_container_is_his_however_long_he_waits() -> None:
    lab = Lab()
    lab.request(20, "eve", "patch", "/api/v1/namespaces/shop/pods/web-1/ephemeralcontainers",
                {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "shop", "name": "web-1"},
                requestObject={"spec": {"ephemeralContainers": [{"name": "debugger-x"}]}})  # fmt: skip
    lab.process(9000, "shop", "web-1", "/bin/cat", "/etc/shadow")
    lab.last["pod"]["container"]["name"] = "debugger-x"
    lab.alert(9000)
    assert one(lab.report())["title"].startswith("eve")


def test_a_shell_that_is_open_for_hours_is_told_of_to_its_end() -> None:
    lab = Lab()
    lab.exec(1, "eve", "shop", "web-1", ["sh"])
    x = json.loads(lab.log[-1])
    lab.log[-1] = json.dumps({**x, "stage": "ResponseStarted"})
    lab.log.append(json.dumps({**x, "stageTimestamp": at(20_000)}))
    lab.alerts.append(falco(19_000, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
    assert "eve" in str(one(lab.report())["maybe"])


def test_what_is_accepted_stays_so_the_next_day_and_with_a_slow_pod() -> None:
    lab = Lab()
    for n, pod in enumerate(("nosy-88db5c59d-vzk7w", "nosy-88db5c59d-lgfcs")):
        lab.make(0, "system:kube-controller-manager", "shop", pod)
        lab.cat(1 + n, "shop", pod, workload="nosy")
        lab.cat(5 + n, "shop", pod, "/etc/passwd", workload="nosy")
    keys = (one(lab.report())["acceptAs"],)
    lab.make(100, "system:kube-controller-manager", "shop", "nosy-88db5c59d-zzzzz")
    lab.cat(300, "shop", "nosy-88db5c59d-zzzzz", workload="nosy")
    assert lab.report(keys)["verdict"] == "ok"
    tomorrow = Lab()
    tomorrow.exec(90_000, CI, "shop", "x", ["true"])
    tomorrow.cat(90_001, "shop", "nosy-88db5c59d-vzk7w", workload="nosy")
    assert tomorrow.report(keys)["verdict"] == "ok"  # it did only one of the two
    nothing = Lab()
    nothing.exec(90_000, "admin", "shop", "db-1", ["cat", "/etc/shadow"])
    nothing.cat(90_000.1, "shop", "db-1", first=False)
    assert nothing.report((*keys, one(nothing.report())["acceptAs"]))["verdict"] == "ok"  # and none of them


def test_the_port_that_a_connection_comes_from_is_no_part_of_it() -> None:
    lab = Lab()
    lab.exec(0, CI, "shop", "x", ["true"])
    for port in (43122, 43999):
        lab.alerts.append(falco(5, "Outbound", "Notice", "web-1", "curl x", "sh", **{
            "fd.name": f"10.1.1.1:{port}->1.2.3.4:443"}))  # fmt: skip
    assert one(lab.report())["acceptAs"].count(",") == 0


def test_the_lines_that_are_followed_are_those_that_lead_on() -> None:
    lab = Lab()
    kube = "system:serviceaccount:kube-system:"
    csr = {"resource": "certificatesigningrequests", "apiGroup": "certificates.k8s.io", "name": "b"}
    lab.request(1, f"{kube}certificate-controller", "update", "/x", {**csr, "subresource": "status"})
    lab.request(
        2, "eve", "get", "/api/v1/namespaces/a/secrets/b", {"resource": "secrets", "namespace": "a", "name": "b"}
    )
    lab.exec(3, f"{kube}replicaset-controller", "shop", "web-1", ["sh"])
    kept = list(lab.log)
    lab.request(4, f"{kube}replicaset-controller", "update", WEB, REF)
    lab.request(5, "eve", "update", WEB, {**REF, "subresource": "status"})
    lab.request(6, "eve", "get", WEB, REF)
    lab.request(7, "x", "create", "/x", {"resource": "subjectaccessreviews", "apiGroup": "authorization.k8s.io"}, 201)
    assert joined.read_log(lab.log).lines == kept


@pytest.mark.parametrize("words", ["/host/etc/shadow", "/etc/shadow"])
@pytest.mark.parametrize("later", [1, 500])
def test_who_changed_a_workload_is_told_of_the_pods_from_then_on(words: str, later: int) -> None:
    lab = Lab()
    body = {"spec": {"template": {"spec": {}}}}
    lab.request(0, "ci", "create", WEB, REF, 201, requestObject=body)
    lab.make(1, "system:kube-controller-manager", "shop", "web-88db5c59d-vzk7w")
    lab.cat(1 + later, "shop", "web-88db5c59d-vzk7w", workload="web")
    keys = (one(lab.report())["acceptAs"],)
    lab.request(800, "eve", "patch", WEB, REF, requestObject=body)
    lab.request(800.5, "flux", "patch", f"{WEB}?dryRun=All", REF, requestObject=body)
    lab.make(801, "system:kube-controller-manager", "shop", "web-7f9c7f9c7-lgfcs")
    lab.cat(801 + later, "shop", "web-7f9c7f9c7-lgfcs", words, workload="web")
    r = lab.report(keys)
    assert [f["title"].split(",")[1] for f in r["findings"] if not f["accepted"]] == [
        " which eve from 10.0.0.9 changed"]  # fmt: skip


def test_falco_a_command_past_the_api_server_is_accepted_for_that_time() -> None:
    lab = Lab()
    keys: tuple[str, ...] = ()
    lab.exec(0, CI, "shop", "x", ["true"])
    for t in (1, 500):
        lab.alerts.append(falco(t, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "runc"))
        assert lab.report(keys)["verdict"] == "at-risk"
        keys = (one(lab.report())["acceptAs"],)
        assert lab.report(keys)["verdict"] == "ok"


def test_whoever_keeps_his_shell_open_is_named_to_the_end() -> None:
    lab = Lab()
    lab.exec(1, "eve", "shop", "web-1", ["sh"])
    lab.log[-1] = json.dumps({**json.loads(lab.log[-1]), "stage": "ResponseStarted"})
    lab.alerts.append(falco(90_000, "Read sensitive file untrusted", "Warning", "web-1", "cat /etc/shadow", "sh"))
    assert "eve" in str(one(lab.report())["maybe"])


def test_falco_a_command_that_runs_again_and_again_is_not_all_his() -> None:
    lab = Lab()
    lab.exec(1, "alice", "shop", "web-1", ["cat", "/etc/shadow"])
    for n in range(50):
        lab.alerts.append(falco(1.2 + n * 2.2, "Read sensitive", "Warning", "web-1", "cat /etc/shadow", "runc"))
    r = lab.report()
    assert not [f for f in r["findings"] if f["way"] == "login" and f["alerts"] > 1]


def test_many_who_look_in_do_not_push_the_one_out() -> None:
    lab = Lab()
    for n in range(500):
        lab.exec(n, f"probe-{n % 250}", "shop", "web-1", ["true"])
    lab.exec(501, "eve", "shop", "web-1", ["sh"])
    lab.alerts.append(falco(510, "Read sensitive", "Warning", "web-1", "cat /etc/shadow", "sh"))
    f = one(lab.report())
    assert f["maybe"][0].startswith("eve") and f["more"] == 51 and "and once before" in f["maybe"][1]
    assert "and 243 more that are only likely" in joined.text(lab.report())


def test_a_command_in_a_debug_container_is_of_whoever_ran_it() -> None:
    lab = Lab()
    lab.request(20, "alice", "patch", "/api/v1/namespaces/shop/pods/web-1/ephemeralcontainers",
                {"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "shop", "name": "web-1"},
                requestObject={"spec": {"ephemeralContainers": [{"name": "c"}]}})  # fmt: skip
    lab.exec(100, "eve", "shop", "web-1", ["sh", "-c", "x &"])
    lab.cat(101, "shop", "web-1", first=False)
    f = one(lab.report())
    assert f["way"] == "entered" and "alice" in str(f["maybe"]) and "eve" in str(f["maybe"])


def test_two_open_shells_are_told_once_each() -> None:
    lab = Lab()
    for t in (1, 2):
        lab.exec(t, "eve", "shop", "web-1", ["sh"])
        lab.log[-1] = json.dumps({**json.loads(lab.log[-1]), "stage": "ResponseStarted"})
    for t in range(9):
        lab.alerts.append(falco(9000 + t * 9, "Read sensitive", "Warning", "web-1", f"cat /{t}", "sh"))
    assert one(lab.report())["maybe"] == [
        "eve from 10.0.0.9 runs in shop/web-1: sh, 2026-12-26T12:00:02Z, and once before"]  # fmt: skip


@pytest.mark.parametrize("words", ["/host/etc/shadow", "/etc/shadow"])
@pytest.mark.parametrize("known", [True, False])
def test_a_pod_that_is_made_again_under_its_name_is_another_one(words: str, known: bool) -> None:
    lab = Lab()
    ref = {**REF, "resource": "statefulsets", "name": "db"}
    body = {"spec": {"template": {"spec": {}}}}
    if known:
        lab.request(0, "ci", "create", WEB, ref, 201, requestObject=body)
    lab.make(1, "system:kube-controller-manager", "shop", "db-0")
    lab.cat(3, "shop", "db-0", workload="db")
    keys = (one(lab.report())["acceptAs"],)
    lab.request(800, "eve", "patch", WEB, ref, requestObject=body, source="203.0.113.5")
    lab.make(801, "system:kube-controller-manager", "shop", "db-0")
    lab.cat(803, "shop", "db-0", words, workload="db")
    left = [f for f in lab.report(keys)["findings"] if not f["accepted"]]
    assert [f["title"].split(",")[1] for f in left] == [" which eve from 203.0.113.5 changed"]
    assert left[0]["severity"] == "medium" and left[0]["alerts"] == 1


def test_a_bare_pod_that_somebody_else_makes_again_is_his() -> None:
    lab = Lab()
    keys: tuple[str, ...] = ()
    for t, who in ((0, "ci"), (500, "eve")):
        lab.make(t, who, "shop", "tool")
        lab.cat(t + 2, "shop", "tool")
        [f] = [f for f in lab.report(keys)["findings"] if not f["accepted"]]
        assert f"which {who} from" in f["title"]
        keys = (f["acceptAs"],)


def test_the_address_of_whoever_has_a_stolen_token_is_told() -> None:
    lab = Lab()
    body = {"spec": {"template": {"spec": {}}}}
    for t, source, end in ((0, "10.0.0.9", "vzk7w"), (800, "203.0.113.5", "lgfcs")):
        lab.request(t, CI, "patch", WEB, REF, requestObject=body, source=source)
        lab.make(t + 1, "system:kube-controller-manager", "shop", f"web-88db5c59d-{end}")
        lab.cat(t + 2, "shop", f"web-88db5c59d-{end}", workload="web")
    assert "203.0.113.5" in str([f["title"] for f in lab.report()["findings"]])


def test_falco_one_command_that_opens_two_files_is_one() -> None:
    lab = Lab()
    lab.exec(1, "alice", "shop", "web-1", ["cat", "/etc/shadow", "/etc/sudoers"])
    for file in ("/etc/shadow", "/etc/sudoers"):
        lab.alerts.append(falco(1.2, "Read sensitive", "Warning", "web-1", "cat /etc/shadow /etc/sudoers", "runc", **{
            "fd.name": file}))  # fmt: skip
    f = one(lab.report())
    assert f["way"] == "login" and f["alerts"] == 2


def test_the_token_of_a_secret_that_he_read_leads_on() -> None:
    lab = Lab()
    lab.exec(1, "eve", "shop", "web-1", ["cat", "/etc/shadow"])
    lab.cat(1.1, "shop", "web-1", first=False)
    ref = {"resource": "secrets", "namespace": "build", "name": "ci-token"}
    lab.request(5, "eve", "get", "/api/v1/namespaces/build/secrets/ci-token", ref)
    lab.exec(60, CI, "shop", "db-1", ["cat", "/etc/shadow"], annotations={
        "authentication.k8s.io/legacy-token-manual-secret": "ci-token"})  # fmt: skip
    lab.cat(60.1, "shop", "db-1", first=False)
    r = lab.report()
    assert len(r["findings"]) == 1 or "the token in Secret build/ci-token" in str([f["maybe"] for f in r["findings"]])


@pytest.mark.parametrize("wait", [0, 1, 300, 90_000])
def test_a_pod_that_waits_for_its_node_is_the_same_one(wait: int) -> None:
    lab = Lab()
    ref = {"resource": "pods", "subresource": "binding", "namespace": "shop", "name": "evil"}
    lab.make(0, "eve", "shop", "evil", source="203.0.113.5")
    lab.request(wait, "system:kube-scheduler", "create", "/x", ref, 201)
    lab.cat(wait + 2, "shop", "evil", "/host/etc/shadow")
    f = one(lab.report())
    assert "which eve from 203.0.113.5 made" in f["title"] and f["severity"] == "medium"
    # one that is bound again was made again, by whoever does not give it its name
    lab.request(wait + 900, "system:kube-scheduler", "create", "/x", ref, 201)
    lab.cat(wait + 902, "shop", "evil", "/host/etc/shadow")
    assert sorted("eve" in f["title"] for f in lab.report()["findings"]) == [False, True]


def test_a_read_is_done_whatever_its_query_says() -> None:
    lab = Lab()
    ref = {"resource": "secrets", "namespace": "build", "name": "ci-token"}
    lab.request(5, "eve", "get", "/api/v1/namespaces/build/secrets/ci-token?dryRun=All", ref)
    assert joined.read_log(lab.log).lines == lab.log


@pytest.mark.parametrize("case", ["made anew at once", "sent twice", "bound again"])
def test_a_second_node_soon_after_the_first_is_no_other_pod(case: str) -> None:
    lab = Lab()
    ref = {"resource": "pods", "subresource": "binding", "namespace": "shop", "name": "evil"}
    times: list[tuple[float, float, int]] = [(0, 0.1, 500 if case == "bound again" else 201)]
    times += [(2, 2.1, 201)] if case == "made anew at once" else []
    for made, bound, code in times:
        lab.make(made, "eve", "shop", "evil", source="203.0.113.5")
        lab.request(bound, "system:kube-scheduler", "create", "/x", ref, code)
    if case == "bound again":
        lab.request(1.5, "system:kube-scheduler", "create", "/x", ref, 201)
    lab.log *= 2 if case == "sent twice" else 1
    lab.cat(4, "shop", "evil", "/host/etc/shadow")
    f = one(lab.report())
    assert "which eve from 203.0.113.5 made" in f["title"] and f["severity"] == "medium"
