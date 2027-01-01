"""The portal (G721): each test is one attack or one way in which an answer could be taken for more than it is."""

from __future__ import annotations

import csv
import io
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

from kube_noob.portal import app, checks, pages, runner
from kube_noob.portal.store import IDLE, KEEP_ANSWERS, LONGEST, Store, StoreError

HOST = "localhost:8088"
ORIGIN = f"http://{HOST}"
PASSWORD = "correct horse battery"
NOW = Path(app.__file__).parent / "static" / "example-now.yaml"
CHANGE = Path(app.__file__).parent / "static" / "example-change.yaml"
HOSTILE = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "' onmouseover='x",
    "</textarea><b>",
    "{{7*7}}",
]
TURNED = "safe\u202egnihtyreve\u200b"  # a name that turns the letters after it around


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def portal(tmp_path: Path, clock: Clock) -> app.Portal:
    return app.Portal(Store(tmp_path / "data", clock), [HOST], secure=False, clock=clock)


def browser(p: app.Portal, **headers: str) -> TestClient:
    return TestClient(
        p.asgi(),
        base_url=ORIGIN,
        headers={"origin": ORIGIN, **headers},
        follow_redirects=False,
        raise_server_exceptions=False,
    )


def signed_in(p: app.Portal, name: str = "anna", role: str = "run") -> tuple[TestClient, str]:
    """A browser of that user, and the value its forms carry."""
    if p.store.user(name) is None:
        p.store.add_user(name, PASSWORD, role)
    c = browser(p)
    assert c.post("/login", data={"name": name, "password": PASSWORD}).status_code == 303
    found = re.search(r'name="form" value="([^"]+)"', c.get("/tokens").text)
    assert found
    return c, found[1]


def token(p: app.Portal, name: str = "anna", scope: str = "run", days: int = 1) -> dict[str, str]:
    user = p.store.user(name) or p.store.add_user(name, PASSWORD)
    return {"authorization": f"Bearer {p.store.add_token(user.id, 't', scope, days)}"}


def an_answer(verdict: str = checks.DENY, **more: Any) -> dict[str, Any]:
    return {
        "question": "change", "title": "Will this change break anything?", "verdict": verdict,
        "safe": checks.SAFE[verdict],
        "sentence": "s", "items": [], "unknown": [], "notes": [], "given": ["a.yaml"], "workedOutAt": 1_800_000_000.0,
        "fromCache": False, "version": "0", "exitCode": 1, "command": "kube-noob plan", "text": "t", "raw": {}, **more,
    }  # fmt: skip


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, bytes]]]:
    """The command line, answered at once. What it was asked is in the list."""
    asked: list[tuple[list[str], dict[str, bytes]]] = []

    def run(
        args: list[str], files: dict[str, bytes], _cache: Path, *, online: bool = False, form: str = "json"
    ) -> runner.Ran:
        if form == "text":
            return runner.Ran(0, "said in text", "")
        asked.append((args, dict(files)))
        return runner.Ran(0, json.dumps({"verdict": "allow", "notes": [], "limits": []}), "")

    monkeypatch.setattr(runner, "run", run)
    return asked


# -- getting in


def test_the_first_account_needs_the_code_and_is_made_once(portal: app.Portal) -> None:
    c = browser(portal)
    assert c.get("/").headers["location"] == "/setup"
    form = {"name": "st", "password": PASSWORD}
    assert c.post("/setup", data={**form, "code": "0" * 16}).status_code == 403
    assert portal.store.empty()
    assert c.post("/setup", data={**form, "code": portal.setup_code}).status_code == 303
    assert portal.store.user("st") and portal.store.user("st").role == "admin"  # type: ignore[union-attr]
    assert c.get("/").status_code == 200
    assert browser(portal).post("/setup", data={**form, "code": ""}).status_code == 404, "an empty code is not the code"


def test_guessing_passwords_has_to_wait_and_says_the_same_for_no_such_name(portal: app.Portal, clock: Clock) -> None:
    portal.store.add_user("anna", PASSWORD)
    c = browser(portal)
    said = {c.post("/login", data={"name": n, "password": "wrong password"}).text for n in ("anna", "nobody")}
    assert len(said) == 1
    for _ in range(4):
        c.post("/login", data={"name": "anna", "password": "wrong password"})
    got = c.post("/login", data={"name": "anna", "password": PASSWORD})
    assert got.status_code == 429 and int(got.headers["retry-after"]) > 0
    clock.now += app.TRY_WINDOW + 1
    assert c.post("/login", data={"name": "anna", "password": PASSWORD}).status_code == 303


def test_nobody_locks_somebody_else_out(tmp_path: Path, clock: Clock, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(app, "SLOW", 0.0)
    p = app.Portal(Store(tmp_path / "data", clock), ["portal.example.com"], secure=True, proxy=True, clock=clock)
    p.store.add_user("anna", PASSWORD)

    def sign_in(name: str, password: str, came: str) -> int:
        c = TestClient(p.asgi(), base_url="https://portal.example.com", follow_redirects=False,
                       headers={"origin": "https://portal.example.com", "x-forwarded-for": came})  # fmt: skip
        return c.post("/login", data={"name": name, "password": password}).status_code

    assert [sign_in("anna", "wrong password", "203.0.113.9") for _ in range(6)] == [401] * 5 + [429]
    assert sign_in("anna", PASSWORD, "203.0.113.9") == 429
    assert sign_in("anna", PASSWORD, "198.51.100.7") == 303, "her own address is another one"
    # What the client writes in front of what the proxy adds is not believed: it is the same address as before.
    assert sign_in("anna", PASSWORD, "198.51.100.7, 203.0.113.9") == 429
    assert [sign_in(f"made up {i}", "wrong password", "192.0.2.1") for i in range(app.TRIES_FROM + 1)][-2:] == [
        401,
        429,
    ]


def test_a_session_ends_and_the_file_lets_nobody_in(portal: app.Portal, clock: Clock, tmp_path: Path) -> None:
    c, form = signed_in(portal)
    cookie = c.cookies[portal.cookie]
    held = b"".join(f.read_bytes() for f in (tmp_path / "data").iterdir() if f.is_file())
    assert cookie.encode() not in held and PASSWORD.encode() not in held
    assert c.get("/").status_code == 200
    clock.now += IDLE + 1
    assert c.get("/").headers["location"] == "/login", "thirty minutes without use"
    c, form = signed_in(portal)
    for _ in range(int(LONGEST / (IDLE - 60)) + 2):
        clock.now += IDLE - 60
        last = c.get("/")
    assert last.status_code == 303, "used all the time, and still twelve hours at most"
    c, form = signed_in(portal)
    cookie = c.cookies[portal.cookie]
    assert c.post("/logout", data={"form": form}).status_code == 303
    assert browser(portal, cookie=f"{portal.cookie}={cookie}").get("/").status_code == 303


def test_the_cookie_is_for_this_site_and_no_script(tmp_path: Path, clock: Clock) -> None:
    p = app.Portal(Store(tmp_path, clock), ["portal.example.com"], secure=True, clock=clock)
    p.store.add_user("anna", PASSWORD)
    at = "https://portal.example.com"
    c = TestClient(p.asgi(), base_url=at, headers={"origin": at}, follow_redirects=False)
    said = c.post("/login", data={"name": "anna", "password": PASSWORD}).headers["set-cookie"].lower()
    assert said.startswith("__host-kube-noob=")
    for need in ("httponly", "secure", "samesite=strict", "path=/"):
        assert need in said
    assert "domain=" not in said


@pytest.mark.parametrize(
    "origin", [None, "null", "http://evil.example", "https://localhost:8088", "http://localhost:1"]
)
def test_a_form_of_another_page_is_refused(portal: app.Portal, origin: str | None) -> None:
    c, form = signed_in(portal)
    del c.headers["origin"]
    headers = {} if origin is None else {"origin": origin}
    got = c.post("/tokens", data={"form": form, "name": "x", "scope": "run", "days": "1"}, headers=headers)
    assert got.status_code == 403 and not portal.store.tokens(portal.store.user("anna").id)  # type: ignore[union-attr]


def test_a_form_without_its_value_is_refused(portal: app.Portal) -> None:
    c, _ = signed_in(portal)
    for form in ("", "wrong"):
        assert c.post("/tokens", data={"form": form, "name": "x", "scope": "run", "days": "1"}).status_code == 403


@pytest.mark.parametrize("host", ["evil.example", "localhost", "localhost:8089", ""])
def test_another_name_is_not_served_at_all(portal: app.Portal, host: str) -> None:
    c = browser(portal)
    for path in ("/", "/login", "/static/portal.css", "/healthz", f"{app.API}/openapi.json"):
        assert c.get(path, headers={"host": host}).status_code == 421


# -- who may do what


def test_every_route_says_who_may_use_it(portal: app.Portal, quick: list[Any]) -> None:
    """Each route, as nobody, as a user, as an admin and with each kind of token."""
    signed_in(portal, "anna")
    portal.store.add_user("root", PASSWORD, "admin")
    nobody = browser(portal)
    read, run = token(portal, scope="read"), token(portal, scope="run")
    user, _ = signed_in(portal, "anna")
    for r in app.ROUTES:
        path = r.path.replace("{id}", "x").replace("{name}", "portal.css")
        for m in r.methods:
            got = nobody.request(m, path)
            if r.who in ("page", "admin"):
                assert got.status_code == 303 and got.headers["location"] == "/login", (m, path)
            elif r.who in ("read", "run"):
                assert got.status_code == 401, (m, path)
                assert user.request(m, path).status_code == 401, "a cookie is no token"
                assert nobody.request(m, path, headers=run).status_code not in (401, 403), (m, path)
                want = 403 if r.who == "run" else None
                code = nobody.request(m, path, headers=read).status_code
                assert code == want if want else code not in (401, 403), (m, path)
            if r.who == "admin":
                assert user.request(m, path).status_code == 403, (m, path)
            if r.who in ("page", "admin"):
                assert nobody.request(m, path, headers=run).status_code == 303, "a token is no session"


def test_a_token_ends_is_revoked_and_never_stands_in_an_address(
    portal: app.Portal, clock: Clock, tmp_path: Path
) -> None:
    c = browser(portal)
    held = token(portal, days=2)
    secret = held["authorization"].split()[1]
    assert secret.startswith("kn_")
    assert c.get(app.API, headers=held).json()["user"] == "anna"
    assert secret.encode() not in b"".join(f.read_bytes() for f in (tmp_path / "data").iterdir() if f.is_file())
    assert c.get(f"{app.API}?token={secret}").status_code == 400
    assert (
        c.get(app.API, headers=[("authorization", "Bearer x"), ("authorization", held["authorization"])]).status_code
        == 401
    )
    clock.now += 2 * 86400 + 1
    assert c.get(app.API, headers=held).status_code == 401
    held = token(portal)
    user = portal.store.user("anna")
    assert user
    assert portal.store.revoke(user.id, portal.store.tokens(user.id)[0]["id"])
    assert c.get(app.API, headers=held).status_code == 401


def test_a_new_password_ends_sessions_and_tokens(portal: app.Portal) -> None:
    c, form = signed_in(portal)
    other, _ = signed_in(portal)
    held = token(portal)
    assert (
        c.post("/account", data={"form": form, "old": "not it at all", "password": "another long one"}).status_code
        == 403
    )
    assert c.post("/account", data={"form": form, "old": PASSWORD, "password": "another long one"}).status_code == 303
    assert c.get("/").status_code == 200
    assert other.get("/").status_code == 303
    assert c.get(app.API, headers=held).status_code == 401


def test_an_answer_is_its_owners(portal: app.Portal) -> None:
    anna, _ = signed_in(portal, "anna")
    user = portal.store.user("anna")
    assert user
    name = portal.store.keep(user.id, "change", an_answer(sentence="annas secret sentence"))
    assert anna.get(f"/answers/{name}").status_code == 200
    for who in ("bert", "root"):
        other, form = signed_in(portal, who, "admin" if who == "root" else "run")
        assert other.get(f"/answers/{name}").status_code == 404
        assert other.get(f"/answers/{name}/file?format=json").status_code == 404
        assert other.post(f"/answers/{name}/forget", data={"form": form}).status_code == 404
        held = token(portal, who)
        assert other.get(f"{app.API}/answers/{name}", headers=held).status_code == 404
        assert other.delete(f"{app.API}/answers/{name}", headers=held).status_code == 404
        for page in ("/", "/answers", f"{app.API}/answers"):
            assert "annas secret" not in other.get(page, headers=held).text
    assert anna.get(f"/answers/{name}").status_code == 200


def test_the_last_admin_stays(portal: app.Portal) -> None:
    root = portal.store.add_user("root", PASSWORD, "admin")
    with pytest.raises(StoreError, match="last admin"):
        portal.store.remove_user(root.id)
    portal.store.remove_user(portal.store.add_user("anna", PASSWORD).id)


# -- what is asked and kept


def ask(c: TestClient, held: dict[str, str], now: bytes = NOW.read_bytes(), **more: str) -> Any:
    files = {"change": ("../../etc/passwd", CHANGE.read_bytes()), "cluster": ("C:\\now.yaml", now)}
    return c.post(
        f"{app.API}/questions/change", headers=held, data={"do": "apply", "namespace": "shop", **more}, files=files
    )


def test_the_same_question_is_kept_for_an_hour_and_can_be_asked_anew(
    portal: app.Portal, quick: list[Any], clock: Clock
) -> None:
    c = browser(portal)
    anna, bert = token(portal, "anna"), token(portal, "bert")
    first, second = ask(c, anna).json(), ask(c, anna).json()
    assert (first["fromCache"], second["fromCache"], len(quick)) == (False, True, 1)
    assert ask(c, bert).json()["fromCache"] is False, "the age of an answer would tell what somebody else asked"
    quick.pop()
    assert ask(c, anna, fresh="yes").json()["fromCache"] is False and len(quick) == 2
    assert ask(c, anna, namespace="other").json()["fromCache"] is False and len(quick) == 3
    assert ask(c, anna, whole="yes").json()["fromCache"] is False and len(quick) == 4
    clock.now += 3601
    assert ask(c, anna).json()["fromCache"] is False


def test_another_version_does_not_use_what_was_kept(
    portal: app.Portal, quick: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    c, held = browser(portal), token(portal)
    ask(c, held)
    monkeypatch.setattr(checks, "__version__", "99.0")
    assert ask(c, held).json()["fromCache"] is False


def test_what_a_client_calls_a_file_is_never_a_path(portal: app.Portal, quick: list[Any]) -> None:
    got = ask(browser(portal), token(portal)).json()
    args, files = quick[0]
    assert set(files) == {"change.yaml", "cluster.yaml"} and "passwd" not in " ".join(args)
    assert got["given"] == ["passwd", "now.yaml"]
    for name in ("../x", "a/b", ".hidden"):
        with pytest.raises(runner.RunError):
            REAL_RUN(["--version"], {name: b""}, Path("unused"))


REAL_RUN = runner.run


@pytest.mark.parametrize("ns", ["shop; rm -rf /", "--kubeconfig=/x", "a b", "UPPER", "$(id)", "x\ny"])
def test_a_field_cannot_add_to_the_command(portal: app.Portal, quick: list[Any], ns: str) -> None:
    assert ask(browser(portal), token(portal), namespace=ns).status_code == 400
    assert not quick


def test_an_old_picture_of_a_cluster_makes_nothing_safe(portal: app.Portal, quick: list[Any], clock: Clock) -> None:
    c, held = browser(portal), token(portal, days=30)
    saved = c.post(
        f"{app.API}/clusters",
        headers=held,
        data={"name": "prod", "whole": "yes"},
        files={"body": ("n", NOW.read_bytes())},
    )
    assert saved.status_code == 201
    which = c.get(f"{app.API}/clusters", headers=held).json()["clusters"][0]["id"]

    def asked() -> Any:
        return c.post(f"{app.API}/questions/change", headers=held, data={"saved": which, "do": "apply"},
                      files={"change": ("c", CHANGE.read_bytes())}).json()  # fmt: skip

    assert (asked()["verdict"], asked()["safe"]) == ("allow", True)
    assert "--complete" in quick[0][0]
    clock.now += 8 * 86400
    old = asked()
    assert (old["verdict"], old["safe"]) == ("not-determined", None) and "8 days old" in old["unknown"][0]


def save(c: TestClient, held: dict[str, str], body: bytes, whole: str = "yes", name: str = "prod") -> Any:
    data = {"name": name, "whole": whole}
    return c.post(f"{app.API}/clusters", headers=held, data=data, files={"body": ("n", body)})


def test_a_saved_cluster_is_its_owners(portal: app.Portal, quick: list[Any]) -> None:
    """Everybody's answers rest on it: a picture with the change already in it would make of a Stop a Safe."""
    c, anna, bert = browser(portal), token(portal, "anna"), token(portal, "bert")
    portal.store.add_user("root", PASSWORD, "admin")
    assert save(c, anna, NOW.read_bytes()).status_code == 201
    which = c.get(f"{app.API}/clusters", headers=bert).json()["clusters"][0]
    assert which["by"] == "anna" and "owner" not in which
    for name in ("prod", "PROD"):
        assert save(c, bert, NOW.read_bytes() + b"\n---\n" + CHANGE.read_bytes(), name=name).status_code == 409
    assert c.delete(f"{app.API}/clusters/{which['id']}", headers=bert).status_code == 403
    got = c.post(f"{app.API}/questions/change", headers=bert, data={"saved": which["id"], "do": "apply"},
                 files={"change": ("c", CHANGE.read_bytes())}).json()  # fmt: skip
    assert got["given"] == ["c", "the cluster prod as anna saved it"]
    b, form = signed_in(portal, "bert")
    assert f"/clusters/{which['id']}/remove" not in b.get("/clusters").text
    assert b.post(f"/clusters/{which['id']}/remove", data={"form": form}).status_code == 403
    assert save(c, anna, NOW.read_bytes()).status_code == 201
    assert save(c, token(portal, "root"), NOW.read_bytes()).status_code == 201


def without_kind(body: bytes, kind: str) -> bytes:
    return b"\n---\n".join(d for d in body.split(b"\n---\n") if f"\nkind: {kind}\n".encode() not in b"\n" + d)


@pytest.mark.parametrize("gone", ["Pod", "Namespace"])
def test_an_export_that_cannot_be_everything_is_not_taken_for_it(portal: app.Portal, gone: str) -> None:
    """The tick is a word, and the export says otherwise: a Stop must not become a Safe by what is missing."""
    c, held = browser(portal), token(portal)
    body = without_kind(NOW.read_bytes(), gone)
    assert body != NOW.read_bytes()
    got = ask(c, held, body, whole="yes", namespace="shop").json()
    assert got["safe"] is not True and "--complete" not in got["command"]
    assert any("did not take your export for everything" in u for u in got["unknown"])
    saved = save(c, held, body)
    assert saved.status_code == 201 and saved.json()["notWhole"]
    assert portal.store.clusters()[0]["whole"] == 0


def test_a_kind_that_no_rule_reads_is_no_clean_file(portal: app.Portal) -> None:
    c, held = browser(portal), token(portal)
    widget = b"apiVersion: x.example/v1\nkind: Widget\nmetadata: {name: a}\nspec: {privileged: true}\n"

    def asked(body: bytes) -> Any:
        return c.post(f"{app.API}/questions/file", headers=held, files={"file": ("f", body)}).json()

    got = asked(widget)
    assert (got["verdict"], got["safe"]) == ("not-determined", None) and "Widget/a" in got["unknown"][0]
    plain = asked(b"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {a: b}\n")
    assert (plain["verdict"], plain["safe"]) == ("allow", None), "to find nothing is not to be safe"
    user = portal.store.user("anna")
    assert user
    b, _ = signed_in(portal)
    page = b.get(f"/answers/{plain['id']}").text
    assert "Nothing found" in page and ">Safe<" not in page


def test_a_fix_is_tried_on_what_runs(portal: app.Portal) -> None:
    c, held = browser(portal), token(portal)
    old = f"registry.example.com/checkout@sha256:{'a1' * 32}"
    fields = {"cve": "cve-2026-1234", "old": old, "new": "registry.example.com/checkout:1.5", "whole": "yes"}

    def asked(body: bytes = NOW.read_bytes(), **more: str) -> Any:
        return c.post(f"{app.API}/questions/fix", headers=held, data={**fields, **more}, files={"cluster": ("n", body)})

    got = asked().json()
    assert (got["verdict"], got["safe"]) == ("allow", True) and got["sentence"].startswith(
        "The fix rolls out. 1 workload"
    )
    assert any("set image deployment/checkout" in i["do"] for i in got["items"])
    budget = (
        b"\n---\napiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: shop}\n"
        b"spec: {hard: {pods: '4'}}\nstatus: {hard: {pods: '4'}, used: {pods: '4'}}\n"
    )
    full = asked(NOW.read_bytes() + budget).json()
    assert full["verdict"] == "deny" and full["sentence"].startswith("Do not roll this fix out yet"), full
    for bad in ({"cve": "x"}, {"old": "--config=/etc/passwd"}, {"new": "a b"}):
        assert asked(**bad).status_code == 400


def test_delete_is_answered_for_what_the_file_names(portal: app.Portal) -> None:
    c, held = browser(portal), token(portal)
    service = b"apiVersion: v1\nkind: Service\nmetadata: {name: payments-db, namespace: shop}\n"

    def asked(body: bytes) -> Any:
        return c.post(f"{app.API}/questions/change", headers=held, data={"do": "delete", "whole": "yes"},
                      files={"change": ("c", body), "cluster": ("n", NOW.read_bytes())})  # fmt: skip

    got = asked(service).json()
    assert got["verdict"] == "deny" and "'kubectl delete -n shop service/payments-db'" in got["command"]
    assert asked(b"kind: Service\nmetadata: {name: '-n kube-system --all'}\n").status_code == 400
    assert asked(service + b"---\n" + service.replace(b"shop", b"other")).status_code == 400


def test_answers_are_deleted_after_their_time(portal: app.Portal, clock: Clock) -> None:
    user = portal.store.add_user("anna", PASSWORD)
    old = portal.store.keep(user.id, "change", an_answer())
    clock.now += KEEP_ANSWERS + 1
    portal.store.keep(user.id, "change", an_answer())
    assert portal.store.answer(user.id, old) is None


MARKER = "marker-4711-topsecret"
SECRETS = f"""apiVersion: v1
kind: Secret
metadata: {{name: s, namespace: shop}}
stringData: {{password: {MARKER}-a}}
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: c, namespace: shop}}
data: {{settings: {MARKER}-b}}
---
apiVersion: v1
kind: Pod
metadata:
  name: p
  namespace: shop
  annotations: {{kubectl.kubernetes.io/last-applied-configuration: '{MARKER}-c'}}
spec:
  containers: [{{name: c, image: x, env: [{{name: DB_PASSWORD, value: {MARKER}-d}}, {{name: PLAIN, value: seen}}]}}]
""".encode()


def test_secrets_are_not_in_a_saved_cluster(portal: app.Portal, tmp_path: Path) -> None:
    c, form = signed_in(portal)
    got = c.post("/clusters", data={"form": form, "name": "prod"}, files={"body": ("n", SECRETS)})
    assert "Saved prod, with 3 objects" in got.text
    held = portal.store.cluster(portal.store.clusters()[0]["id"])
    assert held and MARKER.encode() not in held["body"] and b"password" in held["body"] and b"seen" in held["body"]
    assert MARKER.encode() not in b"".join(f.read_bytes() for f in (tmp_path / "data").iterdir() if f.is_file())


def test_logins_in_arguments_addresses_and_notes_are_taken_out() -> None:
    last = json.dumps({"kind": "Pod", "spec": {"containers": [{"name": "c", "args": [f"--password={MARKER}"]}]}})
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "p",
            "managedFields": [{"manager": "kubectl", "fieldsV1": {"f:spec": {}}}],
            "annotations": {"kubectl.kubernetes.io/last-applied-configuration": last, "me.example/note": MARKER},
        },
        "spec": {
            "containers": [
                {
                    "name": "c",
                    "args": ["--password", MARKER, f"--api-token={MARKER}", "--port", "80"],
                    "command": ["sh", "-c", f"run password={MARKER} -v"],
                    "env": [
                        {"name": "DATABASE_URL", "value": f"postgres://anna:{MARKER}@db.shop.svc:5432/x"},
                        {"name": "API_TOKEN", "value": 12345678},
                        {"name": "TOKEN_SERVICE", "value": "http://tokens.shop.svc:8080/v1"},
                    ],
                }
            ]
        },
    }
    body, n, _ = app.picture(json.dumps(pod).encode())
    assert n == 1 and MARKER.encode() not in body and b"12345678" not in body
    for kept in (b"db.shop.svc:5432", b"http://tokens.shop.svc:8080", b"managedFields", b"last-applied", b"- '80'"):
        assert kept in body, kept


def test_a_secret_that_the_command_line_printed_is_taken_out(
    portal: app.Portal, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def leaky(args: list[str], files: dict[str, bytes], *_: Any, **more: Any) -> runner.Ran:
        return runner.Ran(
            1,
            json.dumps({"findings": [{"severity": "high", "title": f"it is {MARKER}-a", "message": f"{MARKER}-d"}]}),
            "",
        )

    monkeypatch.setattr(runner, "run", leaky)
    c, held = browser(portal), token(portal)
    got = c.post(f"{app.API}/questions/file", headers=held, files={"file": ("f", SECRETS)})
    assert got.status_code == 200
    seen = [got.text] + [
        c.get(f"{app.API}/answers/{got.json()['id']}?format={f}", headers=held).text for f in checks.FORMATS
    ]
    assert not any(MARKER in s for s in seen) and "[removed]" in seen[0]
    assert MARKER.encode() not in b"".join(f.read_bytes() for f in (tmp_path / "data").iterdir() if f.is_file())


# -- an unknown is never fine


def test_not_determined_is_said_in_every_format(portal: app.Portal) -> None:
    user = portal.store.add_user("anna", PASSWORD)
    name = portal.store.keep(
        user.id, "change", an_answer(checks.OPEN, sentence="I cannot tell you that this is safe.", unknown=["the pods"])
    )
    c, held = browser(portal), token(portal)
    for form in checks.FORMATS:
        got = c.get(f"{app.API}/answers/{name}?format={form}", headers=held)
        assert got.headers["x-kube-noob-verdict"] == "not-determined"
        assert "not-determined" in got.text and "I cannot tell you" in got.text
    assert c.get(f"{app.API}/answers/{name}", headers=held).json()["safe"] is None
    page, _ = signed_in(portal)
    body = page.get(f"/answers/{name}").text
    assert (
        "<title>not-determined" in body
        and pages.MARK[checks.ALLOW] not in body
        and "Treat each of these as not checked" in body
    )


@pytest.mark.parametrize("code", [2, 4, 5, 70, 126])
def test_only_exit_0_can_be_an_allow(portal: app.Portal, monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    for name in ("change", "upgrade", "packets", "breakin", "file", "cve"):
        doc = {"resources": ["a"], "findings": [], "summary": {}}
        monkeypatch.setattr(runner, "run", lambda *_a, _d=doc, **_k: runner.Ran(code, json.dumps(_d), ""))
        given = {"cluster": ("c", b"a: b"), "change": ("c", b"a: b"), "capture": ("c", b"x"), "programs": ("c", b"x"),
                 "file": ("c", b"x"), "image": ("c", b"x")}  # fmt: skip
        got = checks.ask(portal.store, checks.CHECKS[name], {}, given, fresh=True)
        assert got["verdict"] == checks.OPEN and got["safe"] is None, name


def test_no_answer_is_an_error_and_not_an_answer(portal: app.Portal, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "run", lambda *_a, **_k: runner.Ran(0, "", "usage: x\nerror: it is no YAML"))
    got = ask(browser(portal), token(portal))
    assert got.status_code == 400 and "it is no YAML" in got.json()["error"]


# -- what comes out


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, tuple[str, ...]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.seen.append((tag, tuple(sorted(k for k, _ in attrs))))


def _tags(text: str) -> list[tuple[str, tuple[str, ...]]]:
    t = Tags()
    t.feed(text)
    return t.seen


def test_a_hostile_name_adds_nothing_to_a_page(portal: app.Portal) -> None:
    user = portal.store.add_user("anna", PASSWORD)
    c, _ = signed_in(portal)

    def shown(word: str) -> list[str]:
        item = dict.fromkeys(("what", "why", "where", "do"), word) | {"level": "high"}
        name = portal.store.keep(user.id, "change", an_answer(sentence=word, items=[item], unknown=[word], notes=[word],
                                                               given=[word],
                                                               text=word, command=word))  # fmt: skip
        out = [c.get(f"/answers/{name}").text, c.get(f"/answers/{name}/file?format=html").text, c.get("/answers").text]
        portal.store.forget(user.id, name)
        return out

    plain = [_tags(x) for x in shown("plain")]
    for word in HOSTILE:
        assert [_tags(x) for x in shown(word)] == plain, word


def test_every_answer_forbids_scripts_frames_and_keeping(portal: app.Portal) -> None:
    c = browser(portal)
    for path in ("/login", "/static/portal.js", "/nowhere", app.API, "/healthz"):
        h = c.get(path).headers
        assert "default-src 'none'" in h["content-security-policy"] and "unsafe" not in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
        assert h["cache-control"] in ("no-store", "no-cache")
    for page in (pages.login(), pages.setup()):
        assert not re.search(r"<script(?! src=\"/static/)|\son\w+=|style=", page)


def test_a_name_cannot_turn_a_page_around(portal: app.Portal) -> None:
    user = portal.store.add_user("anna", PASSWORD)
    made = portal.store.keep(user.id, "change", {**an_answer(), "sentence": TURNED, "given": [TURNED]})
    c, _ = signed_in(portal)
    for path in (f"/answers/{made}", f"/answers/{made}/file?format=html", f"/answers/{made}/file?format=csv"):
        text = c.get(path).text
        assert "gnihtyreve" in text and "\u202e" not in text, path
    with pytest.raises(StoreError):
        portal.store.add_user(TURNED, PASSWORD)


@pytest.mark.parametrize("word", ["=HYPERLINK(1)", "+1", "-1", "@x", "\t=1", "  =1", "|calc", "a\r\n=1"])
def test_a_spreadsheet_runs_nothing(word: str) -> None:
    item = dict.fromkeys(("what", "why", "where", "do"), word) | {"level": "high"}
    rows = list(csv.reader(io.StringIO(checks.as_csv(an_answer(sentence=word, items=[item], unknown=[word])))))
    assert len(rows) == 4
    assert not any(cell.lstrip()[:1] in "=+-@|\t" for row in rows for cell in row if cell)


def test_a_body_has_a_limit_while_it_arrives(portal: app.Portal) -> None:
    c, held = browser(portal), token(portal)
    assert c.post("/login", data={"name": "x" * 70_000, "password": "y"}).status_code == 413

    def stream() -> Any:
        for _ in range(80):
            yield b"x" * 1024

    assert (
        c.post("/login", content=stream(), headers={"content-type": "application/x-www-form-urlencoded"}).status_code
        == 413
    )
    assert c.get("/healthz").status_code == 200
    assert (
        c.post(f"{app.API}/questions/change", headers={**held, "content-length": str(app.MAX_BODY + 1)}).status_code
        == 413
    )


def test_json_asks_the_same_as_a_form(portal: app.Portal, quick: list[Any]) -> None:
    c, held = browser(portal), token(portal)
    body = {"fields": {"do": "apply", "namespace": "shop"},
            "files": {"change": {"name": "passwd", "text": CHANGE.read_text()},
            "cluster": {"name": "now.yaml", "text": NOW.read_text()}}}  # fmt: skip
    got = c.post(f"{app.API}/questions/change", headers=held, json=body).json()
    assert got["verdict"] == "allow" and ask(c, held).json()["fromCache"] is True
    for bad in ([], {"files": []}, {"files": {"change": {}}}, {"files": {"change": {"base64": "%"}}}):
        assert c.post(f"{app.API}/questions/change", headers=held, json=bad).status_code == 400
    deep = "[" * 100_000
    assert (
        c.post(
            f"{app.API}/questions/change", headers={**held, "content-type": "application/json"}, content=deep
        ).status_code
        == 400
    )
    assert (
        c.post(f"{app.API}/questions/change", headers={**held, "content-type": "text/plain"}, content="{}").status_code
        == 415
    )


def test_the_description_names_every_route_of_the_api() -> None:
    doc = app.openapi()
    told = {(m.upper(), p) for p, ops in doc["paths"].items() for m in ops}
    served = {(m, r.path) for r in app.ROUTES if r.path.startswith(app.API) and r.who != "open" for m in r.methods}
    asks = {("POST", f"{app.API}/questions/{c}") for c in checks.CHECKS}
    assert told == (served - {("POST", f"{app.API}/questions/{{id}}")}) | asks
    assert json.loads((Path(__file__).parents[1] / "docs/api/portal-openapi.json").read_text("utf-8")) == doc


def test_without_https_it_serves_this_machine_only(portal: app.Portal) -> None:
    for more in (
        {"host": "0.0.0.0"},
        {"host": "127.0.0.1", "proxy": True},
        {"host": "0.0.0.0", "cert": "c", "key": "k"},
    ):
        with pytest.raises(StoreError):
            app.serve(
                portal.store, **{"host": "", "port": 1, "names": [], "cert": None, "key": None, "proxy": False, **more}
            )  # type: ignore[arg-type]


# -- the real command line


def test_the_example_is_answered_by_the_real_thing(portal: app.Portal) -> None:
    c, form = signed_in(portal)
    page = c.get("/ask/change?example=yes").text
    assert "payments-db" in page
    sent = c.post("/ask/change", data={"form": form, "do": "apply", **portal._example()}, files={"change": ("", b"")})
    assert sent.status_code == 303, sent.text
    got = c.get(sent.headers["location"]).text
    assert "Do not apply this yet. 1 thing goes wrong." in got and "shop/checkout may no longer reach" in got


def test_the_child_sees_no_secret_of_the_server(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("KUBE_NOOB_HTTP_TOKEN", MARKER)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", MARKER)
    env = runner._environment(tmp_path, tmp_path, online=False)
    assert MARKER not in env.values() and env["KUBE_NOOB_OFFLINE"] == "1" and env["KUBECONFIG"] == "/dev/null"


def test_a_run_that_takes_too_long_is_stopped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(runner, "SECONDS", 0.05)
    with pytest.raises(runner.RunError, match="longer than"):
        runner.run(["rules"], {}, tmp_path)
    monkeypatch.setattr(runner, "WAIT", 0.01)
    monkeypatch.setattr(runner, "_SLOTS", runner.threading.BoundedSemaphore(1))
    with runner._SLOTS, pytest.raises(runner.RunError, match="busy") as busy:
        runner.run(["rules"], {}, tmp_path)
    assert busy.value.busy


def test_a_connection_that_says_nothing_is_hung_up_on(
    portal: app.Portal, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import socket
    import threading
    import time

    import uvicorn

    monkeypatch.setattr(app, "FIRST_REQUEST", 0.4)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    portal.hosts = frozenset({f"127.0.0.1:{port}"})
    config = uvicorn.Config(portal.asgi(), port=port, log_level="error", http=app._patient_no_more(3))
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.02)
    try:
        line = f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n".encode()
        held = [socket.create_connection(("127.0.0.1", port), 5) for _ in range(3)]
        held[1].sendall(line)  # half of a request
        held[2].sendall(line + b"\r\n")
        assert held[2].recv(4096).startswith(b"HTTP/1.1 200")
        held[2].sendall(line)  # a second one that never ends
        with socket.create_connection(("127.0.0.1", port), 5) as fourth:
            assert fourth.recv(10) == b"", "one address has no more than its share"
        for c in held:
            c.settimeout(5)
            while c.recv(4096):
                pass
            c.close()
        with socket.create_connection(("127.0.0.1", port), 5) as later:
            later.sendall(line + b"\r\n")
            assert later.recv(4096).startswith(b"HTTP/1.1 200")
    finally:
        server.should_exit = True
        t.join(5)


def test_the_error_text_has_a_small_limit(portal: app.Portal) -> None:
    c, held = browser(portal), token(portal)
    big = {**held, "content-length": str(app.TEXT_BODY + 1)}
    assert c.post(f"{app.API}/questions/error", headers=big).status_code == 413
