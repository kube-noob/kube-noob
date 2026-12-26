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
         taken: int = 59, whole: bool = True) -> Obj:  # fmt: skip
    """What is told of a log that goes on until the export, unless it is not to."""
    log = [*log, *([ev(0, "list", "pods", who="alice"), ev(58, "list", "pods", who="alice")] if whole else [])]
    trail = leftbehind.follow([leftbehind.start(who)], lambda: iter(map(json.dumps, log)), parse_time(at(since)))
    held = None if now is None else leftbehind.Now(now, parse_time(at(taken)))
    return leftbehind.report(trail, held, accepted)


def there(r: Obj) -> dict[str, str]:
    return {f["objects"][0]: f["severity"] for f in r["findings"] if f["id"] == "still-there"}


ISSUED = {"annotations": {"authentication.kubernetes.io/issued-credential-id": "JTI=1"}}
#: Something of each kind that is asked about, so that the export would hold it, and of two namespaces
FULL = [thing("ConfigMap", "y", "y", 0), *(thing(k, "x", "x", 0, a) for k, a in (
    ("ConfigMap", "v1"), ("Secret", "v1"), ("ServiceAccount", "v1"), ("Pod", "v1"), ("CronJob", "batch/v1"),
    ("Deployment", "apps/v1"), ("ClusterRoleBinding", f"{RBAC}/v1")))]  # fmt: skip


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
            pod="cleanup-1-bcdfg",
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
        assert used == {CI: 2, "token JTI=1": 1, "the pods of kube-system/cleanup": 1}
        assert any(f["title"].startswith("token JTI=1 for kube-system/helper lasts") for f in r["findings"])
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


def _request(*names: str) -> str:
    """A signing request with names on it, as far as they are read from it."""

    def der(tag: int, body: bytes) -> bytes:
        assert len(body) < 128
        return bytes([tag, len(body)]) + body

    def part(oid: bytes, value: str) -> bytes:
        return der(0x31, der(0x30, der(0x06, oid) + der(0x0C, value.encode())))

    subject = der(0x30, part(b"\x55\x04\x0a", "dev") + b"".join(part(b"\x55\x04\x03", n) for n in names))
    whole = der(0x30, der(0x30, der(0x02, b"\x00") + subject) + der(0x30, b""))
    pem = b"-----BEGIN CERTIFICATE REQUEST-----\n" + base64.b64encode(whole) + b"\n-----END CERTIFICATE REQUEST-----\n"
    return base64.b64encode(pem).decode()


def _certificate(name: str) -> tuple[str, str]:
    """A certificate as the controller writes it into the request, and its fingerprint."""
    body = Path(__file__).parent.joinpath("fixtures", "left_behind_certificate.txt").read_text().split()
    assert name == "backup"
    return body[0], body[1]


def _login(r: Obj, name: str) -> Obj:
    return next(x for x in r["logins"] if x["login"].startswith(name))


def test_a_certificate_by_its_name() -> None:
    assert leftbehind.subjects(_request("backup")) == ["backup"]
    assert leftbehind.subjects(_request("decoy", "backup")) == ["decoy", "backup"]
    for wrong in ("", "x", "AAAA", base64.b64encode(b"-----BEGIN X-----\nAAAA\n-----END X-----\n").decode()):
        assert leftbehind.subjects(wrong) == []
    asks = ev(1, "create", CSR, "", "c", who="alice", requestObject={"spec": {"request": _request("no", "backup")}})
    log = [asks, ev(2, "update", f"{CSR}/approval", "", "c", code=200),
           ev(4, "create", "configmaps", "shop", "a", who="backup")]  # fmt: skip
    now = [*FULL, thing("ConfigMap", "shop", "a", 4)]
    r = told(log, now)
    assert [f["title"] for f in r["findings"]] == [
        "a certificate for backup lasts, and the log does not hold how long",
        "configmaps shop/a is still there: maybe made by backup"]  # fmt: skip
    # The API server takes the last name. A denial is no login, and neither is a request that nobody approved.
    for body in ({"status": {"conditions": [{"type": "Denied"}]}}, None):
        other = [asks, *([ev(2, "update", f"{CSR}/approval", "", "c", code=200, requestObject=body)] if body else []),
                 ev(1, "create", CSR, "", "c", requestObject=asks["requestObject"]), log[2]]  # fmt: skip
        assert [x["login"] for x in told(other, now)["logins"]] == [CI], body
    # What he asked for and somebody else approved is his
    asks["user"] = {"username": CI}
    log[1] = ev(2, "update", f"{CSR}/approval", "", "c", who="alice", code=200)
    assert _login(told(log, now), "backup")["requests"] == 1
    # A name that was used before for another request
    again = [ev(3, "create", CSR, "", "c", who="bob", requestObject={"spec": {"request": _request("bob")}}),
             ev(5, "update", f"{CSR}/approval", "", "c", who="alice", code=200)]  # fmt: skip
    assert not any("bob" in x["login"] for x in told([*log, *again], now)["logins"])
    asks["requestObject"] = None
    r = told(log, now)
    assert r["findings"] == [] and "does not hold whose name is on it" in str(r["notDetermined"])
    r = told([ev(2, "update", f"{CSR}/approval", "", "c", code=200)], now)
    assert "does not hold" in str(r["notDetermined"]) and len(r["logins"]) == 1


def test_a_certificate_by_its_number() -> None:
    body, number = _certificate("backup")
    asks = ev(1, "create", CSR, "", "c", requestObject={"spec": {"request": _request("backup")}})
    issued = ev(2, "update", f"{CSR}/status", "", "c", code=200, who="system:serviceaccount:kube-system:certificate-"
                "controller", requestObject={"status": {"certificate": body}})  # fmt: skip
    log = [asks, ev(2, "update", f"{CSR}/approval", "", "c", who="alice", code=200), issued,
           ev(4, "create", "configmaps", "shop", "a", who="backup", jti=number),
           ev(4, "create", "configmaps", "shop", "b", who="backup", jti="X509SHA256=00")]  # fmt: skip
    r = told(log, [*FULL, *(thing("ConfigMap", "shop", n, 4) for n in "ab")])
    assert there(r) == {"configmaps shop/a": "low"} and _login(r, "certificate")["surelyHis"]
    first = r["findings"][0]
    assert first["title"] == f"certificate {number} for backup lasts until 2027-12-26T10:01:16Z"
    assert first["severity"] == "high" and "Take the rights away" in first["why"]


def test_what_he_changed_is_his_only_in_part() -> None:
    log = [ev(1, "patch", "deployments.apps", "shop", "web", code=200),
           ev(3, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web",
              pod="web-5f7d9b-bcdfg")]  # fmt: skip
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
    assert r["gone"] == ["configmaps shop/a: not in the export", "configmaps shop/b: he removed it",
                         "configmaps shop/c: alice removed it"]  # fmt: skip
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
    assert "The log says that alice removed it, and not who made it again" in r["findings"][0]["why"]
    assert "maybe made" in r["findings"][0]["title"] and r["findings"][0]["remove"] == ""


def test_a_name_that_the_api_server_gave() -> None:
    log = [ev(5, "create", "pods", "shop", requestObject={"metadata": {"generateName": "worker-"}}),
           ev(7, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web",
              pod="worker-xzx42")]  # fmt: skip
    now = [*FULL, thing("ConfigMap", "shop", "a", 7), thing("Pod", "shop", "worker-xzx42", 5)]
    assert set(there(told(log, now))) == {"pods shop/worker-xzx42", "configmaps shop/a"}
    # Another age, another place or another end is not that one.
    for other in ([thing("Pod", "shop", "worker-zzzzz", 1)], [thing("Pod", "other", "worker-xzx42", 5)],
                  [thing("Pod", "shop", "worker-admin", 5)], []):  # fmt: skip
        r = told(log, [*FULL, thing("ConfigMap", "shop", "a", 7), *other])
        assert set(there(r)) == {"configmaps shop/a"} and "worker-: not in the export" in str(r["gone"])
    r = told(log, [*now, thing("Pod", "shop", "worker-twwww", 5)])
    assert "Any of these may be it: worker-xzx42, worker-twwww" in str(r["notDetermined"])
    assert "the export does not tell" in str(told(log, None)["notDetermined"])
    # Its answer says the name, where the policy keeps it.
    log[0]["responseObject"] = {"metadata": {"name": "worker-xzx42"}}
    assert "pods shop/worker-xzx42" in there(told(log, [*now, thing("Pod", "shop", "worker-twwww", 5)]))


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
    r = leftbehind.report(trail, leftbehind.Now(FULL, parse_time("2026-12-27T10:00:00Z")))
    said = str(r["notDetermined"])
    assert "1 line of the log cannot be read" in said and "what he did in between is not known" in said


def test_he_is_followed_no_further_than_that(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(leftbehind, "MAX_STEPS", 3)
    log = [ev(1, "create", "serviceaccounts", "a", "s1")]
    log += [
        ev(i + 1, "create", "serviceaccounts", "a", f"s{i + 1}", who=f"system:serviceaccount:a:s{i}")
        for i in range(1, 6)
    ]
    assert "still more to follow" in str(told(log, FULL)["notDetermined"])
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


def test_an_object_has_a_history() -> None:
    made, gone = ev(1, "create", "configmaps", "shop", "x"), ev(2, "delete", "configmaps", "shop", "x", code=200)
    by_alice = {"who": "alice"}
    now = [*FULL, thing("ConfigMap", "shop", "x", 3)]
    # Somebody else made it again
    r = told([made, gone, ev(3, "create", "configmaps", "shop", "x", **by_alice)], now)
    assert r["findings"] == [] and r["gone"] == ["configmaps shop/x: he removed it, and alice made it again"]
    r = told([made, ev(3, "create", "configmaps", "shop", "x", **by_alice)], now)
    assert r["findings"] == [] and "after a removal that the log does not hold" in r["gone"][0]
    # A removal that was only tried, in its address or its body, or refused, or not sure to have been one
    for tried in (
        {"requestURI": "/x?dryRun=All"},
        {"requestObject": {"dryRun": ["All"]}},
        {"code": 404},
        {"code": 504},
    ):
        r = told([made, ev(2, "delete", "configmaps", "shop", "x", **{"code": 200, **by_alice, **tried})], None)
        assert r["gone"] == [] and "configmaps shop/x" in str(r["notDetermined"]), tried
    # Server-side apply makes with a patch and says so with 201
    apply = [ev(1, "patch", "configmaps", "shop", "x"), gone, ev(3, "patch", "configmaps", "shop", "x")]
    assert [f["title"] for f in told(apply, now)["findings"]] == [f"configmaps shop/x is still there: made by {CI}"]
    # A create without an answer, or with an error of the server, may have made it
    for half in ({"code": 504}, {"stage": "RequestReceived", "responseStatus": None}):
        assert set(there(told([ev(3, "create", "configmaps", "shop", "x", **half)], now))) == {"configmaps shop/x"}
        r = told([ev(9, "create", "configmaps", "shop", "x", **half)], now)
        assert r["findings"] == [], "it was there before"
    # It is held back, or it is another one
    r = told(
        [made, ev(2, "delete", "configmaps", "shop", "x", code=200, **by_alice)],
        [*FULL, thing("ConfigMap", "shop", "x")],
    )
    assert "alice removed it, and it is still there" in r["findings"][0]["why"]
    r = told([made], [*FULL, thing("ConfigMap", "shop", "x", 9)])
    assert r["findings"][0]["remove"] == "" and "The one that is there was made at" in r["findings"][0]["why"]
    r = told([ev(1, "patch", "configmaps", "shop", "x", code=200)], now)
    assert r["findings"] == [] and "the one that he changed is not there any more" in r["gone"][0]
    # He put his own in the place of one that was there
    vwc = "validatingwebhookconfigurations.admissionregistration.k8s.io"
    log = [ev(1, "delete", vwc, "", "guard", code=200), ev(2, "create", vwc, "", "guard")]
    r = told(log, [*FULL, thing("ValidatingWebhookConfiguration", "", "guard", 2, "admissionregistration.k8s.io/v1")])
    assert r["findings"][0]["remove"] == "" and "put that back" in r["findings"][0]["why"]
    # A namespace has work of others in it
    r = told([ev(1, "create", "namespaces", "team", "team")], [*FULL, thing("Namespace", "", "team", 1)])
    assert there(r) == {"namespaces team": "medium"} and r["findings"][0]["remove"] == ""


def test_what_he_took_away() -> None:
    policy = "networkpolicies.networking.k8s.io"
    log = [ev(1, "delete", policy, "shop", "n", code=200), ev(1, "delete", "pods", "shop", "p", code=200),
           ev(1, "delete", "configmaps", "shop", "c", code=200)]  # fmt: skip
    kind = thing("NetworkPolicy", "x", "x", 0, "networking.k8s.io/v1")
    r = told(log, [*FULL, kind])
    assert [f["title"] for f in r["findings"]] == [f"{policy} shop/n is still missing: removed by {CI}"]
    assert len(r["removedByHim"]) == 3 and r["findings"][0]["severity"] == "medium"
    r = told(log, [*FULL, thing("NetworkPolicy", "shop", "n", 9, "networking.k8s.io/v1")])
    assert r["findings"] == [] and r["verdict"] == "ok"
    assert "does not tell whether they were put back" in str(told(log, FULL)["notDetermined"])


def test_the_export_has_to_be_able_to_tell() -> None:
    log = [ev(5, "create", "configmaps", "shop", "a")]
    one = [thing("ConfigMap", "x", "x", 0)]
    for held, taken in ((FULL, 3), (one, 59), ([], 59)):
        r = told(log, held, taken=taken)
        assert r["gone"] == [] and "configmaps shop/a" in str(r["notDetermined"]), (taken, len(held))
    assert told(log, [*one, thing("ConfigMap", "shop", "b", 0)])["gone"] == ["configmaps shop/a: not in the export"]
    trail = leftbehind.follow([leftbehind.start(CI)], lambda: iter([json.dumps(log[0])]), None)
    r = leftbehind.report(trail, leftbehind.Now(FULL))
    assert r["gone"] == [] and "does not show when it was made" in str(r["notDetermined"])
    # Another group with the same word is another kind.
    other = thing("ConfigMap", "shop", "a", 5, "example.com/v1")
    assert there(told(log, [*FULL, other])) == {}


def test_the_log_has_to_be_there() -> None:
    log = [ev(30, "create", "configmaps", "shop", "a"), ev(31, "delete", "configmaps", "shop", "a", code=200)]
    assert "the log begins at" in str(told(log, FULL, whole=False, taken=32)["notDetermined"])
    assert told(log, FULL, whole=False, taken=32, since=30)["verdict"] == "ok"
    assert "the log ends at" in str(told(log, FULL, whole=False, taken=50, since=30)["notDetermined"])
    later = {**ev(1, "list", "pods", who="alice"), "requestReceivedTimestamp": "2026-12-26T14:00:00Z"}
    trail = leftbehind.follow([leftbehind.start(CI)], lambda: (json.dumps(x) for x in (*log, later)), None)
    r = leftbehind.report(trail, leftbehind.Now(FULL, parse_time("2026-12-26T14:01:00Z")))
    assert "holds nothing between 2026-12-26T10:31:00Z and 2026-12-26T14:00:00Z" in str(r["notDetermined"])
    aks = {"category": "kube-audit-admin", "properties": {"log": json.dumps(log[0])}}
    assert "leaves out every get and list" in str(told([aks], FULL)["notDetermined"])


def test_the_names_of_pods() -> None:
    def names(kind: str, name: str, pod: str, ns: str = "shop", api: str = "", **body: Any) -> bool:
        kind = f"{kind}.{api}" if api else kind
        r = told([ev(1, "create", kind, ns, name, **body),
                  ev(3, "create", "configmaps", "x", "y", who=f"system:serviceaccount:{ns}:web", pod=pod)])  # fmt: skip
        return r["requests"] == 2

    long = "a" * 50 + "-bcdfg"
    for kind, name, pod, api in (
        ("deployments", "web", "web-5f7d9b-bcdfg", "apps"), ("replicasets", "web", "web-bcdfg", "apps"),
        ("daemonsets", "web", "web-bcdfg", "apps"), ("statefulsets", "web", "web-0", "apps"),
        ("jobs", "web", "web-bcdfg", "batch"), ("jobs", "web", "web-3-bcdfg", "batch"),
        ("cronjobs", "web", "web-29377000-bcdfg", "batch"), ("replicationcontrollers", "web", "web-bcdfg", ""),
        ("deploymentconfigs", "web", "web-1-bcdfg", "apps.openshift.io"), ("pods", "web", "web", ""),
        ("deployments", long, f"{long}-x"[:58] + "z2456", "apps"),
    ):  # fmt: skip
        assert names(kind, name, pod, api=api), (kind, pod)
    for kind, pod, api in (
        ("deployments", "web-admin-5f7d9b-bcdfg", "apps"), ("deployments", "web-bcdfg", "apps"),
        ("statefulsets", "web-admin-0", "apps"), ("jobs", "web-admin", "batch"), ("cronjobs", "web-bcdfg", "batch"),
        ("replicationcontrollers", "web-bcdfg", "example.com"), ("pods", "web-bcdfg", ""),
        ("deployments/scale", "web-5f7d9b-bcdfg", ""),
    ):  # fmt: skip
        assert not names(kind, "web", pod, api=api), (kind, pod)
    given = {"requestObject": {"metadata": {"generateName": "web-"}}}
    assert names("pods", "", "web-bcdfg", **given) and not names("pods", "", "web-admin", **given)
    assert names("jobs", "", "web-xxxxx-bcdfg", api="batch", **given)
    assert not names("jobs", "", "web-bcdfg", api="batch", **given)


def test_what_is_left_of_a_workload() -> None:
    log = [ev(1, "create", "cronjobs.batch", "shop", "tidy"), ev(1, "create", "deployments.apps", "shop", "web")]
    log += [ev(9, "delete", x["objectRef"]["resource"] + "." + x["objectRef"]["apiGroup"], "shop",
               x["objectRef"]["name"], who="alice", code=200) for x in log]  # fmt: skip
    left = [thing("Pod", "shop", "tidy-29377000-bcdfg", 5), thing("Job", "shop", "tidy-29377000", 5, "batch/v1"),
            thing("ReplicaSet", "shop", "web-5f7d9b", 5, "apps/v1"), thing("Pod", "shop", "web-admin-0", 5),
            thing("Pod", "shop", "tidy-29370000-bcdfg", 0)]  # fmt: skip
    r = told(log, [*FULL, *left])
    assert there(r) == {"pods shop/tidy-29377000-bcdfg": "medium", "jobs.batch shop/tidy-29377000": "medium",
                        "replicasets.apps shop/web-5f7d9b": "medium"}  # fmt: skip
    assert all("maybe made for him" in f["title"] for f in r["findings"])
    # A pod whose owner is there is told with that one.
    left[1]["metadata"]["uid"] = "u1"
    left[0]["metadata"]["ownerReferences"] = [{"kind": "Job", "uid": "u1"}]
    assert "pods shop/tidy-29377000-bcdfg" not in there(told(log, [*FULL, *left]))


def test_a_pod_that_he_was_in() -> None:
    for sub in ("exec", "attach"):
        log = [ev(5, "create", f"pods/{sub}", "shop", "web-1", code=101)]
        r = told(log, [*FULL, thing("Pod", "shop", "web-1", 1)])
        assert [f["title"] for f in r["findings"]] == ["pods shop/web-1 still runs, and he was inside"]
        assert told(log, [*FULL, thing("Pod", "shop", "web-1", 9)])["verdict"] == "ok"  # made anew
        assert told(log, FULL)["verdict"] == "ok"
        assert "whether these pods still run" in str(told(log)["notDetermined"])
    put = [ev(1, "patch", "pods/ephemeralcontainers", "shop", "web-1", code=200),
           ev(2, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web", pod="web-1")]  # fmt: skip
    r = told(put, [*FULL, thing("ConfigMap", "shop", "a", 2), thing("Pod", "shop", "web-1", 0)])
    assert there(r)["configmaps shop/a"] and "changed by" in str(r["findings"])
    # What such a pod does may be its own work: its tokens are told as that, and what he does himself later is his.
    log = [ev(1, "create", "pods/exec", "argo", "argo-0", code=101),
           ev(3, "create", "serviceaccounts/token", "shop", "web", who="system:serviceaccount:argo:argo", pod="argo-0",
              **ISSUED), ev(4, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web", jti="JTI=1"),
           ev(5, "patch", "configmaps", "shop", "a", code=200)]  # fmt: skip
    r = told(log, [*FULL, thing("ConfigMap", "shop", "a", 4), thing("ServiceAccount", "shop", "web", 0)])
    by = {f["id"]: f for f in r["findings"]}
    assert by["login-lasts"]["severity"] == "medium" and "maybe not he" in by["login-lasts"]["why"]
    assert not _login(r, "token JTI=1")["surelyHis"]
    # He has that token made himself as well: then it is his.
    log.append(ev(6, "create", "serviceaccounts/token", "shop", "web", **ISSUED))
    assert _login(told(log, FULL), "token JTI=1")["surelyHis"]


def test_a_login_ends_with_what_it_is_of() -> None:
    account, robot = "system:serviceaccount:shop:h", {"who": "system:serviceaccount:shop:web", "pod": "runner"}
    old = {"annotations": {"authentication.k8s.io/legacy-token-autogenerated-secret": "s"}}
    for kind, name, use in (("serviceaccounts", "h", {"who": account}), ("pods", "runner", robot),
                            ("secrets", "s", {"who": account, **old})):  # fmt: skip
        log = [ev(1, "create", kind, "shop", name), ev(2, "create", "configmaps", "shop", "his", **use),
               ev(5, "delete", kind, "shop", name, who="alice", code=200),
               ev(6, "create", kind, "shop", name, who="alice"),
               ev(7, "create", "configmaps", "shop", "hers", **use)]  # fmt: skip
        r = told(log, [*FULL, thing("ConfigMap", "shop", "his", 2), thing("ConfigMap", "shop", "hers", 7)])
        assert set(there(r)) == {"configmaps shop/his"}, kind


def test_secrets_that_he_got() -> None:
    old = {"annotations": {"authentication.k8s.io/legacy-token-manual-secret": "keep"}}
    use = ev(5, "create", "configmaps", "shop", "a", who="system:serviceaccount:shop:web", **old)
    now = [*FULL, thing("ConfigMap", "shop", "a", 5), thing("Secret", "shop", "keep", 0)]
    boxes = [{"name": "c", "env": [{"valueFrom": {"secretKeyRef": {"name": "keep"}}}]},
             {"name": "c", "envFrom": [{"secretRef": {"name": "keep"}}]}]  # fmt: skip
    specs: list[Obj] = [{"containers": [b]} for b in boxes]
    specs += [{"containers": [], k: [boxes[0]]} for k in ("initContainers", "ephemeralContainers")]
    specs += [{"containers": [], "imagePullSecrets": [{"name": "keep"}]},
              {"containers": [], "volumes": [{"secret": {"secretName": "keep"}}]},
              {"containers": [], "volumes": [{"projected": {"sources": [{"secret": {"name": "keep"}}]}}]}]  # fmt: skip
    got = [ev(1, "list", "secrets", "shop", code=200), ev(1, "watch", "secrets", code=200)]
    got += [ev(1, "create", "pods", "shop", "p", requestObject={"spec": spec}) for spec in specs]
    got += [ev(1, "create", "cronjobs.batch", "shop", "p", requestObject={"spec": {"jobTemplate": {"spec": {
            "template": {"spec": specs[0]}}}}})]  # fmt: skip
    for one in got:
        r = told([one, use], now)
        assert "maybe made" in str(r["findings"]) and "configmaps shop/a" in there(r), one
        assert "he read these Secrets" in str(r["notDetermined"]) and r["readSecrets"], one
    assert "configmaps shop/a" not in there(told([ev(1, "list", "secrets", "other", code=200), use], now))
    # The Secret is not there any more: nothing is left to change.
    gone = told([ev(1, "get", "secrets", "shop", "x", code=200)], FULL)
    assert gone["verdict"] == "ok"


def test_what_is_not_followed_is_said() -> None:
    group = {"kind": "Group", "name": "system:unauthenticated"}
    binding = f"clusterrolebindings.{RBAC}"
    node = {"spec": {"containers": [{"securityContext": {"privileged": True}}]}}
    pid = {"spec": {"containers": [], "hostPID": True}}
    host = {"spec": {"containers": [], "volumes": [{"hostPath": {"path": "/"}}]}}
    csr = {"kind": "ServiceAccount", "namespace": "shop", "name": "web"}
    for log, said in (
        ([ev(1, "create", binding, "", "b", requestObject={"subjects": [group]})], "rights to Group system:unauth"),
        ([ev(1, "create", binding, "", "b", requestObject={"subjects": [csr]})], "rights to ServiceAccount shop/web"),
        ([ev(1, "create", binding, "", "b")], "rights to somebody that the log does not name"),
        ([ev(1, "create", "oauthaccesstokens.oauth.openshift.io", "", "t")], "can let somebody in"),
        ([ev(1, "create", "clusterpolicies.kyverno.io", "", "g")], "what a controller made or changed"),
        ([ev(1, "create", "mutatingwebhookconfigurations.admissionregistration.k8s.io", "", "g")], "a controller made"),
        ([ev(1, "create", "pods", "shop", "p", requestObject=node)], "is privileged: what was done there"),
        ([ev(1, "create", "pods", "shop", "p", requestObject=host)], "has / of its node"),
        ([ev(1, "create", "pods", "shop", "p", requestObject=pid)], "sees the processes"),
        ([ev(1, "create", "pods/portforward", "shop", "db", code=101)], "opens pods/portforward in shop (db)"),
        ([ev(1, "get", "services/proxy", "shop", "db", code=200)], "opens services/proxy in shop (db)"),
        ([ev(1, "create", "pods/eviction", "shop", "db")], "create pods/eviction"),
        ([ev(1, "deletecollection", "configmaps", "shop", code=200)], "deletecollection configmaps in shop"),
        ([ev(1, "patch", "services/status", "shop", "db", code=200)], "services/status"),
        ([ev(1, "create", "serviceaccounts", "shop", requestObject={"metadata": {"generateName": "x-"}})], "its name"),
        ([ev(1, "list", "pods", source="10.9.9.9"), ev(1, "list", "pods")], "1 other request, from 10.9.9.9"),
    ):  # fmt: skip
        r = told(log, None, f"{CI}@203.0.113.7")
        assert said in str(r["notDetermined"]), said
        assert "kube-noob posture left-behind: not-determined" in leftbehind.text(r)
    # His own account is no somebody else, and a question leaves nothing.
    own = {"kind": "ServiceAccount", "namespace": "build", "name": "ci"}
    r = told([ev(1, "create", binding, "", "b", requestObject={"subjects": [own]}),
              ev(1, "create", "selfsubjectaccessreviews.authorization.k8s.io"),
              ev(1, "list", "pods", code=200)], FULL)  # fmt: skip
    assert "gave rights" not in str(r["notDetermined"]) and "he also did this" not in str(r["notDetermined"])


def test_other_logins() -> None:
    log = [ev(1, "create", "secrets", "kube-system", "bootstrap-token-abcdef"),
           ev(2, "create", "configmaps", "shop", "a", who="system:bootstrap:abcdef"),
           ev(1, "create", "users.user.openshift.io", "", "mallory"),
           ev(2, "create", "configmaps", "shop", "b", who="mallory")]  # fmt: skip
    assert set(there(told(log, [*FULL, *(thing("ConfigMap", "shop", n, 2) for n in "ab")]))) == {
        "configmaps shop/a", "configmaps shop/b"}  # fmt: skip
    imp = {"impersonatedUser": {"username": "alice", "groups": ["system:masters"]}}
    r = told([ev(1, "create", "configmaps", "shop", "a", **imp)], [*FULL, thing("ConfigMap", "shop", "a", 1)])
    assert set(there(r)) == {"configmaps shop/a"} and "alice in system:masters" in leftbehind.text(r)


def test_one_request_is_one() -> None:
    one = ev(1, "create", "pods/exec", "shop", "w", code=101)
    r = told([{**one, "stage": "RequestReceived"}, {**one, "stage": "ResponseStarted"}, one])
    assert r["requests"] == 1


def test_times_that_no_calendar_has() -> None:
    for when in ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", None):
        for kind in ("serviceaccounts/token", "serviceaccounts", CSR):
            odd = ev(1, "create", kind, "shop", "web", requestReceivedTimestamp=when, stageTimestamp=when, **ISSUED,
                     responseObject={"spec": {"expirationSeconds": 3600}})  # fmt: skip
            leftbehind.text(told([odd], [*FULL, thing("ServiceAccount", "shop", "web", 1)]))
        if when:
            trail = leftbehind.follow(
                [leftbehind.start(CI)], lambda: iter([json.dumps(ev(1, "list", "pods"))]), parse_time(when)
            )
            assert trail.requests == 1


def test_a_name_with_an_at_is_a_name() -> None:
    assert leftbehind.start("bob@fab.de") == leftbehind.Login("user", "bob@fab.de")
    assert leftbehind.start("bob@10.1") == leftbehind.Login("user", "bob@10.1")


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log, now = tmp_path / "a.log", tmp_path / "now.yaml"
    log.write_text(
        "\n".join(
            json.dumps(x)
            for x in (
                ev(0, "list", "pods", who="alice"),
                ev(1, "create", "configmaps", "shop", "a"),
                ev(2, "create", "pods", "a", "b"),
                ev(25, "list", "pods", who="alice"),
            )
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
