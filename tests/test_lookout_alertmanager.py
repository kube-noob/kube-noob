# ruff: noqa: E501 -- the payloads are easier to compare on one line
"""`posture lookout --alertmanager`: what is told is delivered, and that nobody is listening is told too (G741)."""

from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from kube_noob import follow, lookout, pager
from kube_noob.cli import main
from kube_noob.config import load_settings
from kube_noob.errors import ConfigError, DomainNotAllowedError, WebDisabledError
from kube_noob.net import Purpose, http_client
from tests.test_lookout import EVENTS

Obj = dict[str, Any]
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
INCIDENT = {"kind": "incident", "id": "cca8a6b23f", "level": "high", "namespace": "shop", "pod": "web-1", "workload": "web",
            "containers": ["web"], "node": "n1", "opened": "2027-01-02T11:59:00Z", "last": "2027-01-02T11:59:30Z",
            "cameIn": {"user": "mallory", "from": "198.51.100.7"}, "next": "kube-noob respond web-1 -n shop",
            "signals": ["a shell was started"]}  # fmt: skip


class Receiver:
    def __init__(self) -> None:
        self.got: list[list[Obj]] = []
        self.status = 200
        self.headers: list[Obj] = []

    def last(self, name: str) -> list[Obj]:
        return [a for a in self.got[-1] if a["labels"]["alertname"] == name]

    def ever(self, name: str) -> list[Obj]:
        return [a for batch in self.got for a in batch if a["labels"]["alertname"] == name]


@pytest.fixture
def served() -> Iterator[tuple[str, Receiver]]:
    r = Receiver()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            r.headers.append({"path": self.path, **{k.lower(): v for k, v in self.headers.items()}})
            if r.status == 200:
                r.got.append(json.loads(body))
            self.send_response(r.status)
            if r.status == 302:
                self.send_header("Location", "http://203.0.113.9/")
            self.end_headers()
            self.wfile.write(b"no\x1b[2Jthanks")

        def log_message(self, *_: Any) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", r
    server.shutdown()
    server.server_close()


def board(**labels: str) -> pager.Board:
    return pager.Board(labels)


def one(b: pager.Board, name: str, at: datetime = NOW) -> Obj:
    (x,) = [a for a in b.alerts(at) if a["labels"]["alertname"] == name]
    return x


def test_an_incident_is_an_alert_with_what_somebody_needs_at_night() -> None:
    b = board(cluster="prod")
    b.take(INCIDENT, NOW)
    a = one(b, "KubeNoobIncident")
    assert a["labels"] == {"alertname": "KubeNoobIncident", "severity": "warning", "level": "high", "namespace": "shop",
                           "pod": "web-1", "workload": "web", "node": "n1", "incident": "cca8a6b23f",
                           "source": "kube-noob", "cluster": "prod"}  # fmt: skip
    said = json.dumps(a["annotations"])
    assert "a shell was started" in said and "mallory" in said and "kube-noob respond web-1 -n shop" in said
    assert a["startsAt"] == "2027-01-02T11:59:00Z" and a["endsAt"] > "2027-01-02T20"


def test_an_old_log_gives_an_alert_that_still_fires() -> None:
    """Alertmanager takes an alert whose end is over for one that is solved, and tells nobody."""
    b = board()
    b.take({**INCIDENT, "opened": "2026-01-01T00:00:00Z", "last": "2026-01-01T00:00:00Z"}, NOW)
    assert one(b, "KubeNoobIncident")["endsAt"] > "2027-01-02T12"


def test_what_gets_worse_replaces_the_alert_it_was() -> None:
    b = board()
    b.take(INCIDENT, NOW)
    b.take({**INCIDENT, "kind": "worse", "level": "critical", "signals": ["read Secrets"]}, NOW + timedelta(minutes=1))
    old, new = sorted((a for a in b.alerts(NOW + timedelta(minutes=1)) if a["labels"]["alertname"] == "KubeNoobIncident"), key=lambda a: a["labels"]["level"], reverse=True)  # fmt: skip
    assert (old["labels"]["level"], new["labels"]["level"], new["labels"]["severity"]) == (
        "high",
        "critical",
        "critical",
    )
    assert old["endsAt"] == "2027-01-02T12:01:00Z" and new["endsAt"] > old["endsAt"]
    assert "a shell was started" in json.dumps(new) and "read Secrets" in json.dumps(new)


def test_that_it_watches_is_an_alert_that_ends_by_itself() -> None:
    b = board()
    a = one(b, "KubeNoobWatching")
    assert a["labels"]["severity"] == "none" and a["endsAt"] == "2027-01-02T12:05:00Z"


@pytest.mark.parametrize("told", [
    {"kind": "silent", "log": "events", "for": 300}, {"kind": "lost", "log": "events", "what": "12 events"},
    {"kind": "away", "from": "2027-01-02T10:00:00Z", "to": "2027-01-02T12:00:00Z"}, {"kind": "something-new", "log": "events", "what": "x"},
])  # fmt: skip
def test_what_was_not_seen_is_an_alert(told: Obj) -> None:
    b = board()
    b.take(told, NOW)
    assert one(b, "KubeNoobBlind")["labels"]["why"] == told["kind"]


def test_a_log_that_goes_on_again_ends_the_alert() -> None:
    b = board()
    b.take({"kind": "silent", "log": "events", "for": 300}, NOW)
    b.take({"kind": "silent", "log": "audit", "for": 300}, NOW)
    b.take({"kind": "back", "log": "events", "after": 400}, NOW + timedelta(minutes=2))
    later = {a["labels"]["log"]: a["endsAt"] for a in b.alerts(NOW + timedelta(minutes=2)) if a["labels"]["alertname"] == "KubeNoobBlind"}  # fmt: skip
    assert later["events"] == "2027-01-02T12:02:00Z" and later["audit"] > "2027-01-02T12:02:00Z"


def test_what_begins_changes_or_ends_is_no_alert() -> None:
    b = board()
    for kind in ("begin", "changed", "closed", "end"):
        b.take({**INCIDENT, "kind": kind, "log": "events", "what": "x"}, NOW)
    assert [a["labels"]["alertname"] for a in b.alerts(NOW)] == ["KubeNoobWatching"]


def test_a_flood_says_how_many_were_left_out() -> None:
    b = board()
    for n in range(pager.MOST + 7):
        for _ in range(3):  # it is told three times, and is one
            b.take({**INCIDENT, "id": f"i{n}", "pod": f"p{n}"}, NOW)
    got = b.alerts(NOW)
    assert len(got) <= pager.MOST + 3
    assert "7 more incidents" in json.dumps([a for a in got if a["labels"]["alertname"] == "KubeNoobIncidentsLeftOut"])
    # A worse one is sent all the same, and the number is not for ever
    b.take({**INCIDENT, "id": "worst", "level": "critical"}, NOW)
    assert any(a["labels"].get("incident") == "worst" for a in b.alerts(NOW))
    later = {a["labels"]["alertname"] for a in b.alerts(NOW + timedelta(hours=13))}
    assert "KubeNoobIncidentsLeftOut" not in later


def test_an_incident_that_goes_on_is_not_over_after_twelve_hours() -> None:
    on = {INCIDENT["id"]}
    b = pager.Board({}, "events", lambda: on)
    b.take(INCIDENT, NOW)
    for hour in range(1, 40):
        assert one(b, "KubeNoobIncident", NOW + timedelta(hours=hour))
    on.clear()
    assert one(b, "KubeNoobIncident", NOW + timedelta(hours=50))["endsAt"] == "2027-01-04T15:00:00Z"
    assert not [a for a in b.alerts(NOW + timedelta(hours=52)) if a["labels"]["alertname"] == "KubeNoobIncident"]


def test_two_watchers_on_one_node_are_missed_one_by_one() -> None:
    a, b = pager.Board({"node": "n1"}, "events"), pager.Board({"node": "n1"}, "audit")
    assert one(a, "KubeNoobWatching")["labels"] != one(b, "KubeNoobWatching")["labels"]


def test_one_that_answers_a_letter_at_a_time_does_not_hold_it_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pager, "DEADLINE", 0.5)
    server = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def drip() -> None:
        with contextlib.suppress(OSError):
            at, _ = server.accept()
            at.sendall(b"HTTP/1.1 200 OK\r\n")
            while not stop.wait(0.1):
                at.sendall(b"X-A: b\r\n")

    threading.Thread(target=drip, daemon=True).start()
    wrong = pager.Pager(f"http://127.0.0.1:{server.getsockname()[1]}", board(), print).send()
    stop.set()
    server.close()
    assert "did not answer" in wrong


def test_a_log_that_is_not_understood_is_as_good_as_silent(tmp_path: Path) -> None:
    lines = "\n".join(["what is this"] * 6 + [json.dumps({"process_kprobe2": {}})] * 6) + "\n"
    told: list[Obj] = []
    engine = lookout.Engine(told.append)
    at = [0.0]

    def clock() -> float:
        at[0] += 1
        return at[0]

    (tmp_path / "e.log").write_text(lines)
    ending = follow.Ending()
    source = follow.Source(str(tmp_path / "e.log"))
    threading.Timer(1.0, lambda: setattr(ending, "asked", time.monotonic())).start()
    lookout.run(engine, {"events": source}, ending, silence=3, clock=clock)
    (silent,) = [x for x in told if x["kind"] == "silent"]
    assert silent["log"] == "events" and "SILENT" in lookout.said(silent)


def test_a_program_name_calls_nobody_in_a_chat() -> None:
    """Whoever is in the pod chooses the name of his program, and a chat reads <!channel> and @here as a command."""
    b = board()
    b.take(
        {**INCIDENT, "signals": ["/tmp/<!channel> @here <https://evil.example|click> \x1b[2J\u202e was started"]}, NOW
    )
    said = json.dumps(one(b, "KubeNoobIncident")["annotations"], ensure_ascii=False)
    assert not any(x in said for x in ("<!", "@here", "<https", "](", "://", "\x1b", "\u202e")) and "channel" in said


def test_it_is_delivered_and_told_again_when_nobody_took_it(served: tuple[str, Receiver]) -> None:
    url, r = served
    r.status = 503
    told: list[str] = []
    p = pager.Pager(url, board(), told.append, every=0.05)
    p.start()
    p.take(INCIDENT)
    for _ in range(200):
        if told:
            break
        time.sleep(0.02)
    r.status = 200
    for _ in range(400):
        if r.got:
            break
        time.sleep(0.02)
    assert p.stop() is True
    assert r.last("KubeNoobIncident") and r.headers[0]["path"] == "/api/v2/alerts"
    assert "503" in told[0] and "\x1b" not in "".join(told) and any("again" in t for t in told[1:])
    assert len(told) == 2  # once when it failed, once when it went on


def test_what_was_never_delivered_is_told_at_the_end() -> None:
    told: list[str] = []
    p = pager.Pager("http://127.0.0.1:9", board(), told.append, every=0.05)
    p.start()
    p.take(INCIDENT)
    assert p.stop() is False and told


def test_the_token_is_read_each_time_and_never_shown(served: tuple[str, Receiver], tmp_path: Path) -> None:
    url, r = served
    token = tmp_path / "token"
    token.write_text("first-token\n")
    told: list[str] = []
    p = pager.Pager(url, board(), told.append, token=token, every=60)
    assert p.send() == ""
    token.write_text("second-token\n")
    r.status = 401
    wrong = p.send()
    assert [h["authorization"] for h in r.headers] == ["Bearer first-token", "Bearer second-token"]
    assert "401" in wrong and "token" not in wrong


def test_it_does_not_follow_to_another_place(served: tuple[str, Receiver]) -> None:
    url, r = served
    r.status = 302
    assert "302" in pager.Pager(url, board(), print).send()


@pytest.mark.parametrize("url", ["http://alerts.example.com", "ftp://x.svc", "alertmanager:9093", "http://u:p@alertmanager.m.svc:9093",
                                 "https://alerts.example.com/?x=1", ""])  # fmt: skip
def test_an_address_that_would_send_in_the_open_or_hold_a_password_is_refused(url: str) -> None:
    with pytest.raises(ConfigError) as e:
        pager.Pager(url, board(), print)
    assert "u:p" not in str(e.value)


def test_only_this_one_address_can_be_reached_and_the_lock_holds() -> None:
    s = load_settings()
    url = "https://alerts.example.com/am"
    done = httpx.MockTransport(lambda r: httpx.Response(200))
    with http_client(s, Purpose.ALERTS, endpoint=f"{url}/api/v2/alerts", transport=done) as c:
        assert c.post(f"{url}/api/v2/alerts", json=[]).status_code == 200
        with pytest.raises(WebDisabledError):
            c.get(f"{url}/api/v2/alerts")
        for other in ("https://alerts.example.com/am/api/v2/silences", "https://evil.example/am/api/v2/alerts"):
            with pytest.raises(DomainNotAllowedError):
                c.post(other, json=[])
    locked = s.model_copy(update={"offline": True})
    with pytest.raises(WebDisabledError):
        http_client(locked, Purpose.ALERTS, endpoint=f"{url}/api/v2/alerts")
    http_client(locked, Purpose.ALERTS, endpoint="http://alertmanager.monitoring.svc:9093/api/v2/alerts").close()
    with pytest.raises(WebDisabledError):
        http_client(s, Purpose.ALERTS)


def test_the_command_delivers(served: tuple[str, Receiver], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    url, r = served
    (tmp_path / "e.log").write_text("\n".join(EVENTS) + "\n")
    monkeypatch.setattr("sys.stdin", (tmp_path / "e.log").open())
    code = main(["posture", "lookout", "--events", "-", "--learn", "0", "--alertmanager", url, "--alert-label", "cluster=prod", "--level", "medium"])  # fmt: skip
    capsys.readouterr()
    assert code in (1, 5)
    (_, a) = [x for x in r.last("KubeNoobIncident") if x["endsAt"] > datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")]
    assert a["labels"]["cluster"] == "prod" and a["labels"]["pod"].startswith("web-")


def test_an_alert_that_nobody_took_is_no_quiet_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    (tmp_path / "e.log").write_text(EVENTS[0] + "\n")
    monkeypatch.setattr("sys.stdin", (tmp_path / "e.log").open())
    code = main(["posture", "lookout", "--events", "-", "--learn", "0", "--alertmanager", "http://127.0.0.1:9"])
    assert code == 5 and "NOT DELIVERED" in capsys.readouterr().out


@pytest.mark.parametrize("label", ["cluster", "a b=c", "alertname=x", "severity=none", "=x"])
def test_a_label_that_cannot_be_one_is_refused(label: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["posture", "lookout", "--events", "-", "--alertmanager", "http://127.0.0.1:9", "--alert-label", label])
        == 2
    )


def test_the_manifest_lets_it_reach_the_alertmanager_and_nothing_else(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(
            [
                "posture",
                "lookout",
                "--events",
                "/var/run/t/t.log",
                "--manifest",
                "--alertmanager",
                "http://alertmanager.monitoring.svc:9093",
            ]
        )
        == 0
    )
    docs = list(yaml.safe_load_all(capsys.readouterr().out))
    (policy,) = [d for d in docs if d["kind"] == "NetworkPolicy"]
    names, there = policy["spec"]["egress"]
    assert {p["port"] for p in names["ports"]} == {53, 5353}
    # A policy is held to the port of the pod, which a Service may map, so the namespace is named and the port is not.
    assert there == {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}}}]}
    (ds,) = [d for d in docs if d["kind"] == "DaemonSet"]
    box = ds["spec"]["template"]["spec"]["containers"][0]
    assert "node=$(NODE_NAME)" in box["args"] and box["env"][0]["valueFrom"]["fieldRef"]["fieldPath"] == "spec.nodeName"


@pytest.mark.parametrize(("url", "where"), [
    ("http://am-0.am.monitoring.svc", "monitoring"), ("https://am.monitoring.svc.cluster.local", "monitoring"), ("https://am.example.org", 443),
])  # fmt: skip
def test_the_way_to_it_is_by_its_address(url: str, where: str | int) -> None:
    there = lookout._way_to(url)[1]
    assert where in (there.get("ports") or [{}])[0].values() or where in json.dumps(there)


def test_the_pod_itself_is_no_alertmanager(capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["posture", "lookout", "--events", "/x/t.log", "--manifest", "--alertmanager", "http://localhost:9093"])
        == 2
    )


def test_without_it_the_manifest_reaches_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", "lookout", "--events", "/var/run/t/t.log", "--manifest"]) == 0
    (policy,) = [d for d in yaml.safe_load_all(capsys.readouterr().out) if d["kind"] == "NetworkPolicy"]
    assert "egress" not in policy["spec"]
