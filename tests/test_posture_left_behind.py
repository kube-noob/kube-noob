"""`posture left-behind` (G682): an intruder is followed from login to login, and what he made is held to an export.

scripts/left_behind_kind_test.py does the same on a real cluster."""

from __future__ import annotations

import base64
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import cli, detections, leftbehind
from kube_noob.containment.runtime import parse_time
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
CI, HELPER = "system:serviceaccount:build:ci", "system:serviceaccount:kube-system:helper"
RBAC = "rbac.authorization.k8s.io"
_count = itertools.count(1)


def at(minute: int, second: int = 0) -> str:
    return f"2026-12-26T10:{minute:02}:{second:02}Z"


def ev(minute: int, verb: str, kind: str, ns: str = "", name: str = "", who: str = CI, code: int = 201, jti: str = "",
       pod: str = "", source: str = "203.0.113.7", **more: Any) -> Obj:  # fmt: skip
    kind, _, sub = kind.partition("/")
    resource, _, group = kind.partition(".")
    extra = {**({"authentication.kubernetes.io/credential-id": [jti]} if jti else {}),
             **({"authentication.kubernetes.io/pod-name": [pod]} if pod else {})}  # fmt: skip
    ref = {"resource": resource, "apiGroup": group, "subresource": sub, "namespace": ns, "name": name}
    return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request", "auditID": f"id-{next(_count)}",
            "stage": "ResponseComplete", "requestURI": "/api", "verb": verb, "user": {"username": who, "extra": extra},
            "sourceIPs": [source], "userAgent": "x/1", "responseStatus": {"code": code}, "objectRef": {
                k: v for k, v in ref.items() if v}, "requestReceivedTimestamp": at(minute),
            "stageTimestamp": at(minute), **more}  # fmt: skip


def thing(kind: str, ns: str, name: str, minute: int = 1, api: str = "v1") -> Obj:
    return {"apiVersion": api, "kind": kind, "metadata": {
        "name": name, **({"namespace": ns} if ns else {}), "creationTimestamp": at(minute)}}  # fmt: skip


def told(log: list[Obj], now: list[Obj] | None = None, who: str = CI, accepted: tuple[str, ...] = (), since: int = 0,
         taken: int = 59) -> Obj:  # fmt: skip
    trail = leftbehind.follow([leftbehind.start(who)], lambda: iter(map(json.dumps, log)), parse_time(at(since)))
    held = None if now is None else leftbehind.Now(now)
    return leftbehind.report(trail, held, parse_time(at(taken)) if now is not None else None, accepted)


def there(r: Obj) -> dict[str, str]:
    return {f["objects"][0]: f["severity"] for f in r["findings"] if f["id"] == "still-there"}


ISSUED = {"annotations": {"authentication.kubernetes.io/issued-credential-id": "JTI=1"}}
#: Something of each kind that is asked about, so that the export would hold it
FULL = [thing(k, "x", "x", 0, a) for k, a in (("ConfigMap", "v1"), ("Secret", "v1"), ("ServiceAccount", "v1"),
    ("Pod", "v1"), ("CronJob", "batch/v1"), ("Deployment", "apps/v1"),
    ("ClusterRoleBinding", f"{RBAC}/v1"))]  # fmt: skip


# ------------------------------------------------------------------------------------------------- from login to login


def test_he_is_followed_from_login_to_login() -> None:
    log = [
        ev(1, "create", "serviceaccounts", "kube-system", "helper"),
        ev(2, "create", "serviceaccounts/token", "kube-system", "helper", **ISSUED),
        ev(3, "create", "cronjobs.batch", "kube-system", "cleanup", who=HELPER, jti="JTI=1"),
        ev(
            5,
            "create",
            "configmaps",
            "shop",
            "beacon",
            who="system:serviceaccount:kube-system:robot",
            pod="cleanup-1-abc",
        ),
        ev(
            6, "create", "configmaps", "shop", "no-of-his", who="system:serviceaccount:kube-system:robot", pod="other-1"
        ),
    ]
    now = [*FULL, thing("ServiceAccount", "kube-system", "helper"),
           thing("CronJob", "kube-system", "cleanup", 3, "batch/v1"),
           thing("ConfigMap", "shop", "beacon", 5), thing("ConfigMap", "shop", "no-of-his", 6)]  # fmt: skip
    # The log is not in order: each API server writes its own.
    for lines in (log, log[::-1]):
        r = told(lines, now)
        assert there(r) == {"serviceaccounts kube-system/helper": "medium",
                            "cronjobs.batch kube-system/cleanup": "high", "configmaps shop/beacon": "low"}  # fmt: skip
        assert r["verdict"] == "at-risk" and detections.exit_code(r) == 1 and r["requests"] == 4
        used = {x["login"]: x["requests"] for x in r["logins"] if x["requests"]}
        assert used == {CI: 2, "token JTI=1": 1, "the pods of kube-system/cleanup-": 1}
        assert any(f["title"].startswith("token JTI=1 for account kube-system/helper") for f in r["findings"])
    commands = {f["remove"] for f in r["findings"]}
    assert "kubectl delete cronjobs.batch cleanup -n kube-system" in commands
    assert "ran a command" not in leftbehind.text(r) and "had a token made" in leftbehind.text(r)


def test_only_from_when_he_had_it() -> None:
    log = [
        ev(1, "create", "configmaps", "shop", "before"),
        ev(5, "create", "configmaps", "shop", "after"),
        ev(4, "create", "pods", "shop", "p", who="alice"),
        ev(6, "create", "configmaps", "shop", "own", who="system:serviceaccount:shop:web", pod="web-1"),
        ev(7, "create", "pods/exec", "shop", "web-1"),
        ev(8, "create", "configmaps", "shop", "his", who="system:serviceaccount:shop:web", pod="web-1"),
    ]
    now = [*FULL, *(thing("ConfigMap", "shop", n, m) for n, m in (("before", 1), ("after", 5), ("own", 6), ("his", 8)))]
    r = told(log, now, since=3)
    assert there(r) == {"configmaps shop/after": "low", "configmaps shop/his": "low"}
    # The pod goes on with its own work, so that one may be nobody's doing but the pod's.
    titles = {f["title"] for f in r["findings"]}
    assert any("configmaps shop/his is still there: maybe made by pod shop/web-1" in t for t in titles)
    assert [x["what"] for x in r["enteredPods"]] == ["shop/web-1"]


@pytest.mark.parametrize(("who", "found"), [
    (CI, {"configmaps shop/a", "configmaps shop/b"}), (f"{CI}@203.0.113.7", {"configmaps shop/a"}),
    (f"{CI}@::ffff:203.0.113.7", {"configmaps shop/a"}), ("JTI=9", {"configmaps shop/b"}), ("eve", set()),
])  # fmt: skip
def test_who_is_followed(who: str, found: set[str]) -> None:
    log = [
        ev(1, "create", "configmaps", "shop", "a"),
        ev(2, "create", "configmaps", "shop", "b", source="10.0.0.9", jti="JTI=9"),
    ]
    now = [*FULL, thing("ConfigMap", "shop", "a", 1), thing("ConfigMap", "shop", "b", 2)]
    r = told(log, now, who)
    assert set(there(r)) == found
    if not found:
        assert r["verdict"] == "not-determined" and "no request of him" in str(r["notDetermined"])


def test_who_he_is_has_to_be_given() -> None:
    assert leftbehind.start("alice@example.com") == leftbehind.Login("user", "alice@example.com")
    assert leftbehind.start("alice@example.com@10.1.2.3") == leftbehind.Login("user", "alice@example.com", "10.1.2.3")
    with pytest.raises(ConfigError, match="--who takes"):
        leftbehind.start(" ")


def test_a_token_of_the_old_kind() -> None:
    old = {"annotations": {"authentication.k8s.io/legacy-token-manual-secret": "keep"}}
    log = [ev(1, "create", "secrets", "shop", "keep"),
           ev(9, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web", **old),
           ev(9, "create", "configmaps", "shop", "b", who="system:serviceaccount:other:web", **old)]  # fmt: skip
    now = [*FULL, *(thing("ConfigMap", "shop", n, 9) for n in "ab"), thing("Secret", "shop", "keep", 1)]
    assert set(there(told(log, now))) == {"configmaps shop/a", "secrets shop/keep"}
    # One that he only read is used by others too.
    log[0] = ev(1, "get", "secrets", "shop", "keep", code=200)
    r = told(log, now)
    assert set(there(r)) == {"configmaps shop/a"} and "maybe made" in r["findings"][0]["title"]
    assert [x["what"] for x in r["readSecrets"]] == ["shop/keep"]


CSR = "certificatesigningrequests.certificates.k8s.io"


def _request(name: str) -> str:
    """A signing request with a name on it, as far as a name is read from it."""

    def der(tag: int, body: bytes) -> bytes:
        assert len(body) < 128
        return bytes([tag, len(body)]) + body

    def part(oid: bytes, value: str) -> bytes:
        return der(0x31, der(0x30, der(0x06, oid) + der(0x0C, value.encode())))

    subject = der(0x30, part(b"\x55\x04\x0a", "dev") + part(b"\x55\x04\x03", name))
    whole = der(0x30, der(0x30, der(0x02, b"\x00") + subject) + der(0x30, b""))
    pem = b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.b64encode(whole) + b"\n-----END CERTIFICATE REQUEST-----\n"
    return base64.b64encode(pem).decode()


def test_a_certificate() -> None:
    assert leftbehind.subject(_request("backup")) == "backup"
    for wrong in ("", "x", "AAAA", base64.b64encode(b"-----BEGIN X-----\nAAAA\n-----END X-----\n").decode()):
        assert leftbehind.subject(wrong) == ""
    asks = ev(1, "create", CSR, "", "c", who="alice", requestObject={"spec": {"request": _request("backup")}})
    log = [asks, ev(2, "update", f"{CSR}/approval", "", "c"), ev(4, "create", "configmaps", "shop", "a", who="backup")]
    now = [*FULL, thing("ConfigMap", "shop", "a", 4)]
    r = told(log, now)
    assert r["findings"][0]["title"] == "configmaps shop/a is still there: made by backup"
    # Somebody of that name was there before: then it may be that one.
    r = told([ev(0, "list", "pods", who="backup"), *log], now)
    assert "maybe made by backup" in r["findings"][0]["title"]
    del asks["requestObject"]
    r = told(log, now)
    assert r["findings"] == [] and "does not hold whose name is on it" in str(r["notDetermined"])


def test_what_he_changed_is_his_only_in_part() -> None:
    log = [ev(1, "patch", "deployments.apps", "shop", "web", code=200),
           ev(3, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web",
              pod="web-5f-abc")]  # fmt: skip
    now = [*FULL, thing("Deployment", "shop", "web", 0, "apps/v1"), thing("ConfigMap", "shop", "a", 3)]
    r = told(log, now)
    by = {f["objects"][0]: f for f in r["findings"]}
    assert by["deployments.apps shop/web"]["title"].endswith("changed by system:serviceaccount:build:ci")
    assert by["deployments.apps shop/web"]["remove"] == "" and "maybe made" in by["configmaps shop/a"]["title"]
    # To scale it runs nothing of his.
    log[0] = ev(1, "patch", "deployments.apps/scale", "shop", "web", code=200)
    assert set(there(told(log, now))) == {"deployments.apps shop/web"}


# ------------------------------------------------------------------------------------------------- what is still there


def test_what_is_gone_and_what_nobody_knows() -> None:
    log = [ev(1, "create", "configmaps", "shop", "a"), ev(1, "create", "widgets.example.com", "shop", "w"),
           ev(2, "create", "configmaps", "shop", "b"), ev(3, "delete", "configmaps", "shop", "b", code=200),
           ev(2, "create", "configmaps", "shop", "c"),
           ev(3, "delete", "configmaps", "shop", "c", who="alice", code=200),
           ev(4, "create", "configmaps", "shop", "d", code=409), ev(4, "create", "configmaps", "shop", "e", code=403),
           ev(4, "create", "configmaps", "shop", "f", requestURI="/api?dryRun=All")]  # fmt: skip
    for lines in (log[::-1], log):
        r = told(lines, FULL)
        assert r["findings"] == [] and r["verdict"] == "not-determined"
    assert r["gone"] == ["configmaps shop/a: not in the export", "configmaps shop/b: he removed it himself",
                         "configmaps shop/c: removed by alice"]  # fmt: skip
    assert "widgets.example.com shop/w" in r["notDetermined"][0]["what"] and len(r["notDetermined"]) == 1
    key = (r["notDetermined"][0]["acceptAs"],)
    assert told(log, FULL, accepted=key)["verdict"] == "ok"
    # Without an export only what was removed in the log is known to be gone.
    r = told(log)
    assert "give an export of today with -f" in r["notDetermined"][0]["what"] and len(r["gone"]) == 2
    # Removed and made again by himself
    twice = [ev(1, "create", "configmaps", "shop", "a"), ev(2, "delete", "configmaps", "shop", "a", code=200),
             ev(3, "create", "configmaps", "shop", "a")]  # fmt: skip
    for lines in (twice, twice[::-1]):
        r = told(lines, [*FULL, thing("ConfigMap", "shop", "a", 3)])
        assert there(r) == {"configmaps shop/a": "low"} and r["gone"] == [] and r["removedByHim"] == []
    # Made again since, by whomever
    r = told(log, [*FULL, thing("ConfigMap", "shop", "c", 9)])
    assert "It was removed and made again since" in r["findings"][0]["why"]


def test_a_name_that_the_api_server_gave() -> None:
    log = [ev(5, "create", "pods", "shop", requestObject={"metadata": {"generateName": "worker-"}}),
           ev(7, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web",
              pod="worker-xyz12")]  # fmt: skip
    now = [*FULL, thing("ConfigMap", "shop", "a", 7), thing("Pod", "shop", "worker-xyz12", 5)]
    assert set(there(told(log, now))) == {"pods shop/worker-xyz12", "configmaps shop/a"}
    for other in ([thing("Pod", "shop", "worker-old", 1)], [thing("Pod", "other", "worker-a", 5)], []):
        r = told(log, [*FULL, thing("ConfigMap", "shop", "a", 7), *other])
        assert set(there(r)) == {"configmaps shop/a"}
        assert "no object of the export was made then" in str(r["notDetermined"])
    r = told(log, [*now, thing("Pod", "shop", "worker-two", 5)])
    assert "2 objects of the export may be it: worker-xyz12, worker-two" in str(r["notDetermined"])
    # Its answer says the name, where the policy keeps it.
    log[0]["responseObject"] = {"metadata": {"name": "worker-xyz12"}}
    assert "pods shop/worker-xyz12" in there(told(log, [*now, thing("Pod", "shop", "worker-two", 5)]))


def test_a_token_ends() -> None:
    made = ev(2, "create", "serviceaccounts/token", "shop", "web", **ISSUED)
    log = [made, ev(50, "list", "pods", who="alice", code=200)]
    account = thing("ServiceAccount", "shop", "web", 0)

    def lasts(now: list[Obj] | None) -> bool:
        return any(f["id"] == "login-lasts" for f in told(log, now)["findings"])

    assert lasts([*FULL, account]) and lasts(None)
    assert not lasts([*FULL, thing("ServiceAccount", "shop", "web", 9)])  # made again: its tokens ended
    assert not lasts(FULL)  # and so they do without it
    log.append(ev(8, "delete", "serviceaccounts", "shop", "web", who="alice", code=200))
    assert not lasts(None)
    log.pop()
    made["responseObject"] = {"spec": {"expirationSeconds": 600}}
    assert not lasts([*FULL, account])
    made["responseObject"] = {"spec": {"expirationSeconds": 36000}}
    r = told(log, [*FULL, account])
    assert "lasts until 2026-12-26T20:02:00Z" in r["findings"][0]["title"]
    made["annotations"] = {}
    r = told(log, [*FULL, account])
    assert r["findings"] == [] and "does not hold its number" in str(r["notDetermined"])


def test_what_he_read_and_removed_and_where_he_was() -> None:
    log = [ev(1, "list", "secrets", code=200), ev(2, "get", "secrets", "shop", "a", code=200),
           ev(2, "get", "secrets", "shop", "no", code=403), ev(3, "delete", "networkpolicies.networking.k8s.io", "shop",
           "n", code=200), ev(4, "get", "nodes/proxy", "", "n1", code=200)]  # fmt: skip
    r = told(log, FULL)
    assert [x["what"] for x in r["readSecrets"]] == ["every namespace/*", "shop/a"]
    assert [x["what"] for x in r["removedByHim"]] == ["networkpolicies.networking.k8s.io shop/n"]
    assert "reached the kubelet of node n1" in str(r["notDetermined"]) and r["verdict"] == "not-determined"


def test_what_the_log_leaves_out() -> None:
    one = ev(1, "create", "configmaps", "shop", "a")
    page = {"events": [{"message": json.dumps(one)}], "nextToken": "more"}
    assert "one page of a longer answer" in str(told([page], FULL)["notDetermined"])
    trail = leftbehind.follow([leftbehind.start(CI)], lambda: iter([json.dumps(one), "no json"]), None)
    r = leftbehind.report(trail, leftbehind.Now(FULL), parse_time("2026-12-27T10:00:00Z"))
    said = str(r["notDetermined"])
    assert "1 line of the log cannot be read" in said and "what he did in between is not known" in said


def test_he_is_followed_no_further_than_that(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(leftbehind, "MAX_STEPS", 3)
    log = [ev(1, "create", "serviceaccounts", "a", "s1")]
    log += [
        ev(i + 1, "create", "serviceaccounts", "a", f"s{i + 1}", who=f"system:serviceaccount:a:s{i}")
        for i in range(1, 6)
    ]
    assert "was followed no further" in str(told(log, FULL)["notDetermined"])
    monkeypatch.setattr(leftbehind, "MAX_STEPS", 20)
    assert told(log, FULL)["requests"] == 6


def test_strange_values_are_no_crash() -> None:
    kinds = (("create", "serviceaccounts/token"), ("create", "pods"), ("update", f"{CSR}/approval"), ("create", CSR),
             ("get", "secrets"), ("create", "cronjobs.batch"), ("get", "pods/exec"))  # fmt: skip
    for value in (None, [], {}, "x", 5, [[None]], {"a": []}):
        for part in (
            "user",
            "objectRef",
            "responseStatus",
            "requestObject",
            "responseObject",
            "annotations",
            "sourceIPs",
        ):
            log = [{**ev(1, *k, "shop", "a"), part: value} for k in kinds]
            leftbehind.text(told([*log, *log], FULL))
    odd = [
        None,
        5,
        {"items": [None, {"kind": 5}]},
        {"kind": "Pod", "metadata": {"name": 5}},
        {"kind": "Pod", "metadata": []},
    ]
    leftbehind.text(told([ev(1, "create", "pods", "shop", "a\x1b[2J")], odd))
    assert "\x1b" not in leftbehind.text(told([ev(1, "create", "pods", "shop", "a\x1b[2J")]))


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log, now = tmp_path / "a.log", tmp_path / "now.yaml"
    log.write_text(
        "\n".join(
            json.dumps(x) for x in (ev(1, "create", "configmaps", "shop", "a"), ev(2, "create", "pods", "a", "b"))
        )
    )
    now.write_text(
        json.dumps({"apiVersion": "v1", "kind": "List", "items": [*FULL, thing("ConfigMap", "shop", "a", 1)]})
    )
    line = ["posture", "left-behind", "--audit-log", str(log)]
    whole = [*line, "--who", CI, "--since", at(0), "-f", str(now), "--taken", at(30)]
    assert cli.main(whole) == 1
    out = capsys.readouterr().out
    assert "LOW configmaps shop/a is still there" in out and "take it away: kubectl delete configmaps a -n shop" in out
    key = out.split("--accept ")[1].split()[0]
    assert cli.main([*whole, "--accept", key]) == 0
    capsys.readouterr()
    assert cli.main(["--format", "json", *line, "--who", CI]) == 5
    assert json.loads(capsys.readouterr().out)["requests"] == 2
    for wrong in (["--who", ""], ["--who", CI, "--since", "soon"], ["--who", CI, "--taken", "x", "-f", str(now)],
                  ["--who", CI, "--audit-log", "-"]):  # fmt: skip
        assert cli.main([*line, *wrong]) == 2, wrong
        capsys.readouterr()
