"""The portal's server: pages with a session cookie, ``/api/v1`` with a token, and never one for the other (G721).

Every route stands in ``ROUTES`` with who may use it; a route that is not there is not served. In front of all of them:
the Host must be one of ours (a page elsewhere cannot point its own name at us), a body has a limit that is counted
while it arrives, and every answer carries headers that forbid scripts from elsewhere, frames and keeping.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import functools
import hmac
import importlib.resources
import json
import logging
import secrets
import time
import traceback
from collections import Counter, OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import anyio
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from kube_noob import __version__
from kube_noob.errors import KubeNoobError
from kube_noob.portal import checks, pages, scrub
from kube_noob.portal.runner import RunError
from kube_noob.portal.store import NotYours, Session, Store, StoreError, User

_LOG = logging.getLogger("kube_noob.portal")
API = "/api/v1"
MAX_BODY = 64 * 1024 * 1024
SMALL_BODY = 64 * 1024
READ_SECONDS = 120.0
TRIES, TRY_WINDOW = 5, 300.0
TRIES_FROM = 30  # from one address, whatever the names: an office may share one
SLOW = 2.0  # seconds before a try for a name that was guessed at from somewhere else
TEXT_BODY = 1024 * 1024
JSON_BODY = 30 * 1024 * 1024
FIRST_REQUEST = 20.0
FROM_ONE = 60  # open connections from one address, when nothing stands in front of the portal
MAX_WAITING = 16
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
}


@dataclass
class Tries:
    """Wrong passwords within five minutes: after ``TRIES`` for a name from one address, or ``TRIES_FROM`` from that
    address for any names, the next one from there waits. Nobody can make somebody at another address wait."""

    clock: Callable[[], float]
    _seen: OrderedDict[str, list[float]] = field(default_factory=OrderedDict)

    def wait(self, *keys: str) -> int:
        now, longest = self.clock(), 0.0
        for k in keys:
            at = [t for t in self._seen.get(k, []) if now - t < TRY_WINDOW]
            most = TRIES_FROM if k.startswith("from ") else TRIES
            if len(at) >= most:
                longest = max(longest, TRY_WINDOW - (now - at[-most]))
        return int(longest) + 1 if longest else 0

    def wrong(self, *keys: str) -> None:
        for k in keys:
            self._seen.setdefault(k, []).append(self.clock())
            self._seen[k] = self._seen[k][-TRIES_FROM:]
            self._seen.move_to_end(k)
        while len(self._seen) > 10_000:
            self._seen.popitem(last=False)

    def right(self, *keys: str) -> None:
        for k in keys:
            self._seen.pop(k, None)


class Front:
    """Host, size and headers, before anything else sees a request."""

    def __init__(self, app: ASGIApp, hosts: frozenset[str]) -> None:
        self.app, self.hosts = app, hosts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                held = {k.lower() for k, _ in message["headers"]}
                message["headers"] = [
                    *message["headers"],
                    *((k.lower().encode(), v.encode()) for k, v in _HEADERS.items() if k.lower().encode() not in held),
                ]
            await send(message)

        host = [v.decode("latin-1").lower() for k, v in scope["headers"] if k == b"host"]
        if len(host) != 1 or host[0] not in self.hosts:
            await JSONResponse({"error": "this name is not one of the portal's (--name)"}, 421)(
                scope, receive, with_headers
            )
            return
        if scope["method"] not in {"GET", "HEAD", "POST", "DELETE"}:
            await JSONResponse({"error": "method not allowed"}, 405)(scope, receive, with_headers)
            return
        big = scope["path"].startswith(("/ask/", "/clusters", f"{API}/questions/", f"{API}/clusters"))
        limit = MAX_BODY if big else SMALL_BODY
        if scope["path"].rstrip("/") in ("/ask/error", f"{API}/questions/error"):
            limit = TEXT_BODY
        elif dict(scope["headers"]).get(b"content-type", b"").lower().startswith(b"application/json"):
            limit = min(limit, JSON_BODY)
        sent, started, over = 0, time.monotonic(), False

        async def counted() -> Message:
            nonlocal sent, over
            left = READ_SECONDS - (time.monotonic() - started)
            message: Message = {"type": "http.disconnect"}
            with anyio.move_on_after(max(left, 0.0) if sent < limit and not over else 0.0):
                message = await receive()
            if message["type"] == "http.disconnect" and time.monotonic() - started >= READ_SECONDS:
                raise HTTPException(408, "that took too long to arrive")
            sent += len(message.get("body", b""))
            if sent > limit:
                over = True
                raise HTTPException(413, f"that is more than {limit // 1024} KB")
            return message

        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if not declared.isdigit() or int(declared) > limit:
            await JSONResponse({"error": f"that is more than {limit // 1024} KB"}, 413)(scope, receive, with_headers)
            return
        # After the body is read a handler may still ask whether the client has gone: only the reading is timed.
        await self.app(scope, counted if scope["method"] in {"POST", "DELETE"} else receive, with_headers)


@dataclass(frozen=True)
class Rule:
    """A route and who may use it. ``open``: anybody. ``page``: a session. ``admin``: an admin's session. ``read`` and
    ``run``: a token with that right."""

    path: str
    methods: tuple[str, ...]
    who: str
    do: str


ROUTES = (
    Rule("/", ("GET",), "page", "home"),
    Rule("/setup", ("GET", "POST"), "open", "setup"),
    Rule("/login", ("GET", "POST"), "open", "login"),
    Rule("/logout", ("POST",), "page", "logout"),
    Rule("/account", ("GET", "POST"), "page", "account"),
    Rule("/ask/{id}", ("GET", "POST"), "page", "ask"),
    Rule("/answers", ("GET",), "page", "answers"),
    Rule("/answers/{id}", ("GET",), "page", "answer"),
    Rule("/answers/{id}/file", ("GET",), "page", "answer_file"),
    Rule("/answers/{id}/forget", ("POST",), "page", "answer_forget"),
    Rule("/clusters", ("GET", "POST"), "page", "clusters"),
    Rule("/clusters/{id}/remove", ("POST",), "page", "cluster_remove"),
    Rule("/tokens", ("GET", "POST"), "page", "tokens"),
    Rule("/tokens/{id}/revoke", ("POST",), "page", "token_revoke"),
    Rule("/people", ("GET", "POST"), "admin", "people"),
    Rule("/people/{id}/remove", ("POST",), "admin", "person_remove"),
    Rule("/api", ("GET",), "open", "api_page"),
    Rule("/healthz", ("GET",), "open", "health"),
    Rule("/static/{name}", ("GET",), "open", "static"),
    Rule(API, ("GET",), "read", "api_root"),
    Rule(f"{API}/openapi.json", ("GET",), "open", "api_description"),
    Rule(f"{API}/questions", ("GET",), "read", "api_questions"),
    Rule(f"{API}/questions/{{id}}", ("POST",), "run", "api_ask"),
    Rule(f"{API}/answers", ("GET",), "read", "api_answers"),
    Rule(f"{API}/answers/{{id}}", ("GET",), "read", "api_answer"),
    Rule(f"{API}/answers/{{id}}", ("DELETE",), "run", "api_forget"),
    Rule(f"{API}/clusters", ("GET",), "read", "api_clusters"),
    Rule(f"{API}/clusters", ("POST",), "run", "api_cluster_save"),
    Rule(f"{API}/clusters/{{id}}", ("DELETE",), "run", "api_cluster_remove"),
)
_STATIC = {
    "portal.css": "text/css; charset=utf-8",
    "portal.js": "text/javascript; charset=utf-8",
    "icon.svg": "image/svg+xml",
}


class Portal:
    def __init__(
        self,
        store: Store,
        names: list[str],
        *,
        secure: bool,
        proxy: bool = False,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.store, self.secure, self.proxy, self.clock = store, secure, proxy, clock
        self.cookie = "__Host-kube-noob" if secure else "kube-noob-session"
        self.hosts = frozenset(n.lower() for n in names)
        self.tries = Tries(clock)
        self.waiting = 0
        self.setup_code = secrets.token_hex(8) if store.empty() else ""
        root = importlib.resources.files("kube_noob.portal") / "static"
        self.static_files = {n: (root / n).read_bytes() for n in _STATIC}
        self.examples = {n: (root / n).read_text("utf-8") for n in ("example-change.yaml", "example-now.yaml")}

    def asgi(self) -> ASGIApp:
        routes = [Route(r.path, self._guarded(r), methods=list(r.methods)) for r in ROUTES]

        async def failed(request: Request, exc: Exception) -> Response:
            if isinstance(exc, ClientDisconnect):
                exc = HTTPException(408, "the connection ended before all of it was here")
            code = exc.status_code if isinstance(exc, HTTPException) else 500
            if code == 500:  # what was asked is not in it, only where in the program it went wrong
                _LOG.error("%s %s failed: %s", request.method, request.url.path, _place(exc))
            said = (
                str(exc.detail) if isinstance(exc, HTTPException) else "something went wrong here; nothing was changed"
            )
            headers = exc.headers if isinstance(exc, HTTPException) else None
            if request.url.path.startswith("/api/"):
                return JSONResponse({"error": said}, code, headers=headers)
            titles = {
                404: "That is not here",
                403: "That is not allowed",
                413: "That is too much",
                429: "Wait a moment",
            }
            return HTMLResponse(pages.wrong(titles.get(code, "That did not work"), said), code, headers=headers)

        app = Starlette(
            routes=routes, exception_handlers={HTTPException: failed, ClientDisconnect: failed, Exception: failed}
        )
        return Front(app, self.hosts)

    # -- who is it --------------------------------------------------------------------------------------------------

    def _origin(self, request: Request) -> str:
        return f"{'https' if self.secure else 'http'}://{request.headers['host']}"

    def _session(self, request: Request) -> Session | None:
        held = request.cookies.get(self.cookie, "")
        return self.store.session(held) if held else None

    def _same_origin(self, request: Request) -> None:
        """A form of ours comes from a page of ours. Browsers send Origin with every post; one without it is refused."""
        origin = request.headers.get("origin", "")
        if not hmac.compare_digest(origin.lower().encode(), self._origin(request).lower().encode()):
            raise HTTPException(403, "this form did not come from a page of this portal: open the page again")

    def _guarded(self, rule: Rule) -> Callable[[Request], Awaitable[Response]]:
        do = getattr(self, f"_{rule.do}")

        async def handle(request: Request) -> Response:
            if "token" in request.query_params or "access_token" in request.query_params:
                raise HTTPException(400, "a token does not go into an address: send it as `Authorization: Bearer ...`")
            if rule.who == "open":
                open_: Response = await do(request)
                return open_
            if rule.who in ("read", "run"):
                scripted: Response = await do(request, await run_in_threadpool(self._token, request, rule.who))
                return scripted
            session = await run_in_threadpool(self._session, request)
            if session is None:
                if await run_in_threadpool(self.store.empty):
                    return RedirectResponse("/setup", 303)
                return RedirectResponse("/login", 303)
            if rule.who == "admin" and session.user.role != "admin":
                raise HTTPException(403, "only an admin sees this page")
            if request.method == "POST":
                self._same_origin(request)
                form = await self._form(request)
                if not hmac.compare_digest(str(form[0].get("form", "")).encode(), session.form.encode()):
                    raise HTTPException(403, "this page was open for too long: open it again")
                request.state.form = form
            shown: Response = await do(request, session)
            return shown

        return functools.wraps(do)(handle)

    def _token(self, request: Request, need: str) -> User:
        sent = request.headers.getlist("authorization")
        scheme, _, secret = (sent[0] if len(sent) == 1 else "").partition(" ")
        held = self.store.bearer(secret.strip()) if scheme.lower() == "bearer" and secret else None
        if held is None:
            raise HTTPException(401, "give a token that is not revoked or ended", {"WWW-Authenticate": "Bearer"})
        user, scope = held
        if need == "run" and scope != "run":
            raise HTTPException(403, "this token may only read")
        return user

    async def _form(self, request: Request) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
        """Fields and files. A file's name is a label and is used for nothing else."""
        fields: dict[str, str] = {}
        files: dict[str, tuple[str, bytes]] = {}
        async with request.form(max_files=6, max_fields=40, max_part_size=4 * 1024 * 1024) as form:
            for name, value in form.multi_items():
                if isinstance(value, UploadFile):
                    body = await value.read()
                    if body:
                        files[name[:60]] = (_label(value.filename), body)
                else:
                    fields[name[:60]] = value
        return fields, files

    def _no_store(self, body: str, code: int = 200) -> Response:
        return HTMLResponse(body, code)

    # -- getting in -------------------------------------------------------------------------------------------------

    async def _setup(self, request: Request) -> Response:
        if not await run_in_threadpool(self.store.empty):
            raise HTTPException(404, "the portal is set up: sign in")
        if request.method == "GET":
            return self._no_store(pages.setup())
        self._same_origin(request)
        fields, _ = await self._form(request)
        where = f"from {self._peer(request)}"
        if wait := self.tries.wait(where):
            raise HTTPException(429, f"too many tries: wait {wait} seconds", {"Retry-After": str(wait)})
        if not self.setup_code or not hmac.compare_digest(
            fields.get("code", "").strip().encode(), self.setup_code.encode()
        ):
            self.tries.wrong(where)
            return self._no_store(
                pages.setup("That is not the code. It is in the terminal where the portal was started."), 403
            )
        try:
            user = await run_in_threadpool(
                functools.partial(
                    self.store.add_user, fields.get("name", ""), fields.get("password", ""), "admin", first=True
                )
            )
        except StoreError as exc:
            return self._no_store(pages.setup(_sentence(exc)), 400)
        self.setup_code = ""
        await run_in_threadpool(self.store.note, user.name, "set the portal up")
        return await self._in(user)

    async def _in(self, user: User) -> Response:
        secret = await run_in_threadpool(self.store.start, user)
        out = RedirectResponse("/", 303)
        out.set_cookie(self.cookie, secret, httponly=True, secure=self.secure, samesite="strict", path="/")
        return out

    def _peer(self, request: Request) -> str:
        """Who is at the other end. Behind a proxy that is what the proxy wrote, the last one in the list: what stands
        before it came from the client and is not believed."""
        if self.proxy:
            told = ",".join(request.headers.getlist("x-forwarded-for")).rpartition(",")[2].strip()
            if told:
                return told[:64]
        return request.client.host if request.client else "?"

    async def _login(self, request: Request) -> Response:
        if await run_in_threadpool(self.store.empty):
            return RedirectResponse("/setup", 303)
        if request.method == "GET":
            return self._no_store(pages.login())
        self._same_origin(request)
        fields, _ = await self._form(request)
        name = fields.get("name", "").strip()
        peer = self._peer(request)
        keys = (f"name {name.lower()[:64]} {peer}", f"from {peer}")
        everywhere = f"all {name.lower()[:64]}"
        if wait := self.tries.wait(*keys):
            raise HTTPException(429, f"too many tries: wait {wait} seconds", {"Retry-After": str(wait)})
        if self.tries.wait(everywhere):  # guessed at from many places: each try gets slow, and none is refused
            await anyio.sleep(SLOW)
        user = await run_in_threadpool(self.store.check_password, name, fields.get("password", ""))
        if user is None:
            self.tries.wrong(*keys, everywhere)
            return self._no_store(pages.login("That name and password do not go together."), 401)
        self.tries.right(keys[0], everywhere)
        if old := request.cookies.get(self.cookie):
            await run_in_threadpool(self.store.end, old)
        return await self._in(user)

    async def _logout(self, request: Request, _session: Session) -> Response:
        await run_in_threadpool(self.store.end, request.cookies.get(self.cookie, ""))
        out = RedirectResponse("/login", 303)
        out.delete_cookie(self.cookie, path="/", secure=self.secure, httponly=True, samesite="strict")
        return out

    async def _account(self, request: Request, session: Session) -> Response:
        if request.method == "GET":
            return self._no_store(pages.account(session))
        fields = request.state.form[0]
        key = f"old {session.user.id}"
        if wait := self.tries.wait(key):
            raise HTTPException(429, f"too many tries: wait {wait} seconds", {"Retry-After": str(wait)})
        if await run_in_threadpool(self.store.check_password, session.user.name, fields.get("old", "")) is None:
            self.tries.wrong(key)
            return self._no_store(pages.account(session, "That is not your password now."), 403)
        try:
            await run_in_threadpool(self.store.set_password, session.user.id, fields.get("password", ""))
        except StoreError as exc:
            return self._no_store(pages.account(session, _sentence(exc)), 400)
        await run_in_threadpool(self.store.note, session.user.name, "changed the password")
        return await self._in(session.user)

    # -- asking -----------------------------------------------------------------------------------------------------

    async def _home(self, request: Request, session: Session) -> Response:
        return await self._ask_page("change", session)

    async def _ask_page(
        self, name: str, session: Session, message: str = "", held: Mapping[str, str] | None = None, code: int = 200
    ) -> Response:
        clusters = await run_in_threadpool(self.store.clusters)
        recent = await run_in_threadpool(self.store.answers, session.user.id, 5)
        body = pages.ask(checks.CHECKS[name], session, clusters, recent, self.clock(), message, held)
        return self._no_store(body, code)

    def _example(self) -> dict[str, str]:
        """A small shop, and a rule that looks sensible and cuts its checkout off from the database."""
        return {
            "change_text": self.examples["example-change.yaml"],
            "cluster_text": self.examples["example-now.yaml"],
            "namespace": "shop",
            "whole": "yes",
        }

    async def _asked(
        self, name: str, user: User, fields: dict[str, str], files: dict[str, tuple[str, bytes]]
    ) -> checks.Obj:
        """Ask, and keep the answer for this user. Raises HTTPException with what to say."""
        if self.waiting >= MAX_WAITING:
            raise HTTPException(429, "the portal is busy: ask again in a moment", {"Retry-After": "10"})
        self.waiting += 1
        try:
            check = checks.CHECKS[name]
            call = functools.partial(
                checks.ask,
                self.store,
                check,
                fields,
                files,
                who=user.id,
                fresh=fields.get("fresh") in ("yes", "true", "1"),
            )
            answer = await run_in_threadpool(call)
            made = await run_in_threadpool(self.store.keep, user.id, name, answer)
        except RunError as exc:
            raise HTTPException(
                429 if exc.busy else 422, _sentence(exc), {"Retry-After": "10"} if exc.busy else None
            ) from exc
        except KubeNoobError as exc:
            raise HTTPException(400, _sentence(exc)) from exc
        finally:
            self.waiting -= 1
        return {"id": made, "asked": self.clock(), **answer}

    async def _ask(self, request: Request, session: Session) -> Response:
        name = request.path_params["id"]
        if name not in checks.CHECKS:
            raise HTTPException(404, "there is no such question")
        if request.method == "GET":
            return await self._ask_page(
                name, session, held=self._example() if name == "change" and "example" in request.query_params else None
            )
        fields, files = request.state.form
        try:
            answer = await self._asked(name, session.user, fields, files)
        except HTTPException as exc:
            return await self._ask_page(name, session, str(exc.detail), fields, exc.status_code)
        return RedirectResponse(f"/answers/{answer['id']}", 303)

    async def _answers(self, _request: Request, session: Session) -> Response:
        rows = await run_in_threadpool(self.store.answers, session.user.id, 200)
        return self._no_store(pages.answers(rows, session, self.clock()))

    async def _mine(self, user: User, name: str) -> checks.Obj:
        held = await run_in_threadpool(self.store.answer, user.id, name)
        if held is None:
            raise HTTPException(404, "there is no such answer, or it is not yours")
        return held

    async def _answer(self, request: Request, session: Session) -> Response:
        held = await self._mine(session.user, request.path_params["id"])
        return self._no_store(pages.answer(held, session, self.clock(), self._origin(request)))

    def _as_file(self, a: checks.Obj, form: str, *, download: bool) -> Response:
        if form not in checks.FORMATS:
            raise HTTPException(400, f"format is one of {', '.join(checks.FORMATS)}")
        body = {
            "json": lambda: json.dumps(checks.public(a), indent=2, ensure_ascii=False) + "\n",
            "csv": lambda: checks.as_csv(a),
            "text": lambda: checks.as_text(a),
            "html": lambda: pages.report(a, self.clock(), self.static_files["portal.css"].decode()),
        }[form]()
        headers = {"X-Kube-Noob-Verdict": a["verdict"], "X-Kube-Noob-Answer": a["id"]}
        end = {"text": "txt"}.get(form, form)
        if download or form == "html":  # a report is never shown as a page of ours: it has its own policy
            headers["Content-Disposition"] = f'attachment; filename="kube-noob-{a["verdict"]}-{a["question"]}.{end}"'
        return Response(body, media_type=checks.FORMATS[form], headers=headers)

    async def _answer_file(self, request: Request, session: Session) -> Response:
        held = await self._mine(session.user, request.path_params["id"])
        return self._as_file(held, request.query_params.get("format", "html"), download=True)

    async def _answer_forget(self, request: Request, session: Session) -> Response:
        if not await run_in_threadpool(self.store.forget, session.user.id, request.path_params["id"]):
            raise HTTPException(404, "there is no such answer, or it is not yours")
        return RedirectResponse("/answers", 303)

    # -- clusters ---------------------------------------------------------------------------------------------------

    async def _clusters(self, request: Request, session: Session, message: str = "", code: int = 200) -> Response:
        done = ""
        if request.method == "POST":
            fields, files = request.state.form
            try:
                n, short = await self._save_cluster(session.user, fields, files)
                done = f"Saved {fields.get('name', '').strip()}, with {n} objects."
                if short:
                    done += f" I do not take it for everything that is there: {short}."
            except HTTPException as exc:
                message, code = str(exc.detail), exc.status_code
        rows = await run_in_threadpool(self.store.clusters)
        return self._no_store(pages.clusters(rows, session, self.clock(), message, done), code)

    async def _save_cluster(
        self, user: User, fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]
    ) -> tuple[int, str]:
        """How many objects, and why it is not taken for the whole although that was said."""
        if "body" not in files:
            raise HTTPException(400, "Choose the file with what runs in the cluster.")
        if len(files["body"][1]) > checks.MAX_FILE:
            raise HTTPException(413, f"A file may have {checks.MAX_FILE // 1024 // 1024} MB.")
        try:
            body, n, short = await run_in_threadpool(picture, files["body"][1])
            said = fields.get("whole") == "yes"
            await run_in_threadpool(self.store.save_cluster, fields.get("name", ""), user, body, n, said and not short)
        except NotYours as exc:
            raise HTTPException(409, _sentence(exc)) from exc
        except KubeNoobError as exc:
            raise HTTPException(400, _sentence(exc)) from exc
        await run_in_threadpool(self.store.note, user.name, f"saved the cluster {fields.get('name', '').strip()[:64]}")
        return n, short if said else ""

    async def _removed(self, user: User, name: str) -> bool:
        try:
            return await run_in_threadpool(self.store.remove_cluster, name, user)
        except NotYours as exc:
            raise HTTPException(403, _sentence(exc)) from exc

    async def _cluster_remove(self, request: Request, session: Session) -> Response:
        if await self._removed(session.user, request.path_params["id"]):
            await run_in_threadpool(self.store.note, session.user.name, "removed a saved cluster")
        return RedirectResponse("/clusters", 303)

    # -- tokens and people ------------------------------------------------------------------------------------------

    async def _tokens(self, request: Request, session: Session) -> Response:
        message = made = ""
        if request.method == "POST":
            fields = request.state.form[0]
            try:
                days = fields.get("days", "")
                made = await run_in_threadpool(
                    self.store.add_token,
                    session.user.id,
                    fields.get("name", ""),
                    fields.get("scope", ""),
                    int(days) if days.isdecimal() else 0,
                )
                await run_in_threadpool(self.store.note, session.user.name, "made a token")
            except StoreError as exc:
                message = _sentence(exc)
        rows = await run_in_threadpool(self.store.tokens, session.user.id)
        return self._no_store(
            pages.tokens(rows, session, self.clock(), self._origin(request), message, made), 400 if message else 200
        )

    async def _token_revoke(self, request: Request, session: Session) -> Response:
        if await run_in_threadpool(self.store.revoke, session.user.id, request.path_params["id"]):
            await run_in_threadpool(self.store.note, session.user.name, "revoked a token")
        return RedirectResponse("/tokens", 303)

    async def _people(self, request: Request, session: Session, message: str = "") -> Response:
        if request.method == "POST":
            fields = request.state.form[0]
            try:
                who = await run_in_threadpool(
                    self.store.add_user, fields.get("name", ""), fields.get("password", ""), fields.get("role", "")
                )
                await run_in_threadpool(self.store.note, session.user.name, f"added {who.name} as {who.role}")
            except StoreError as exc:
                message = _sentence(exc)
        users = await run_in_threadpool(self.store.users)
        log = await run_in_threadpool(self.store.log)
        return self._no_store(pages.people(users, log, session, self.clock(), message), 400 if message else 200)

    async def _person_remove(self, request: Request, session: Session) -> Response:
        if request.path_params["id"] == session.user.id:
            raise HTTPException(400, "you cannot remove yourself")
        try:
            await run_in_threadpool(self.store.remove_user, request.path_params["id"])
        except StoreError as exc:
            raise HTTPException(400, _sentence(exc)) from exc
        await run_in_threadpool(self.store.note, session.user.name, "removed somebody")
        return RedirectResponse("/people", 303)

    # -- what anybody may see ---------------------------------------------------------------------------------------

    async def _health(self, _request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    async def _static(self, request: Request) -> Response:
        name = request.path_params["name"]
        if name not in self.static_files:
            raise HTTPException(404, "there is no such file")
        return Response(self.static_files[name], media_type=_STATIC[name], headers={"Cache-Control": "no-cache"})

    async def _api_page(self, request: Request) -> Response:
        session = await run_in_threadpool(self._session, request)
        return self._no_store(pages.api(session, self._origin(request)))

    async def _api_description(self, _request: Request) -> Response:
        return JSONResponse(openapi())

    # -- the API ----------------------------------------------------------------------------------------------------

    async def _api_root(self, _request: Request, user: User) -> Response:
        return JSONResponse(
            {"apiVersion": "v1", "version": __version__, "user": user.name, "openapi": f"{API}/openapi.json"}
        )

    async def _api_questions(self, _request: Request, _user: User) -> Response:
        return JSONResponse({"apiVersion": "v1", "questions": [_described(c) for c in checks.CHECKS.values()]})

    async def _inputs(self, request: Request) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
        """The same question as a form, or as JSON: ``{"fields": {}, "files": {"change": {"text": "..."}}}``."""
        kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if kind in ("multipart/form-data", "application/x-www-form-urlencoded"):
            return await self._form(request)
        if kind != "application/json":
            raise HTTPException(415, "send a form (multipart/form-data) or application/json")
        from kube_noob import sanitize

        text = (await request.body()).decode("utf-8", "replace")
        try:
            body = json.loads(text) if sanitize.json_nesting_ok(text) else None
        except (ValueError, RecursionError):
            body = None
        if (
            not isinstance(body, dict)
            or not isinstance(body.get("fields", {}), dict)
            or not isinstance(body.get("files", {}), dict)
        ):
            raise HTTPException(
                400, 'the body is {"fields": {...}, "files": {"name": {"text": "..."}}, "fresh": false}'
            )
        fields = {
            str(k)[:60]: "yes" if v is True else "" if v in (False, None) else str(v)
            for k, v in body.get("fields", {}).items()
        }
        if body.get("fresh") is True:
            fields["fresh"] = "yes"
        files = {}
        for name, f in body.get("files", {}).items():
            if not isinstance(f, dict) or not (isinstance(f.get("text"), str) ^ isinstance(f.get("base64"), str)):
                raise HTTPException(400, f"the file {str(name)[:60]} has either text or base64")
            try:
                data = (
                    f["text"].encode("utf-8", "replace")
                    if "text" in f
                    else base64.b64decode(f["base64"], validate=True)
                )
            except (binascii.Error, ValueError):
                raise HTTPException(400, f"the file {str(name)[:60]} is no base64") from None
            files[str(name)[:60]] = (_label(f.get("name")), data)
        return fields, files

    async def _api_ask(self, request: Request, user: User) -> Response:
        name = request.path_params["id"]
        if name not in checks.CHECKS:
            raise HTTPException(404, f"the questions are {', '.join(checks.CHECKS)}")
        form = request.query_params.get("format", "json")
        if form not in checks.FORMATS:
            raise HTTPException(400, f"format is one of {', '.join(checks.FORMATS)}")
        fields, files = await self._inputs(request)
        return self._as_file(await self._asked(name, user, fields, files), form, download=False)

    async def _api_answers(self, _request: Request, user: User) -> Response:
        rows = await run_in_threadpool(self.store.answers, user.id, 200)
        keys = ("id", "asked", "question", "verdict", "safe", "sentence", "given", "version")
        return JSONResponse({"apiVersion": "v1", "answers": [{k: a.get(k) for k in keys} for a in rows]})

    async def _api_answer(self, request: Request, user: User) -> Response:
        return self._as_file(
            await self._mine(user, request.path_params["id"]),
            request.query_params.get("format", "json"),
            download=False,
        )

    async def _api_forget(self, request: Request, user: User) -> Response:
        if not await run_in_threadpool(self.store.forget, user.id, request.path_params["id"]):
            raise HTTPException(404, "there is no such answer, or it is not yours")
        return Response(status_code=204)

    async def _api_clusters(self, _request: Request, _user: User) -> Response:
        rows = await run_in_threadpool(self.store.clusters)
        shown = [{k: v for k, v in c.items() if k != "owner"} for c in rows]
        return JSONResponse({"apiVersion": "v1", "clusters": shown})

    async def _api_cluster_save(self, request: Request, user: User) -> Response:
        fields, files = await self._inputs(request)
        n, short = await self._save_cluster(user, fields, files)
        held = {"apiVersion": "v1", "name": fields.get("name", "").strip(), "objects": n}
        return JSONResponse({**held, **({"notWhole": short} if short else {})}, 201)

    async def _api_cluster_remove(self, request: Request, user: User) -> Response:
        if not await self._removed(user, request.path_params["id"]):
            raise HTTPException(404, "there is no such cluster")
        await run_in_threadpool(self.store.note, user.name, "removed a saved cluster")
        return Response(status_code=204)


def _label(name: Any) -> str:
    """What the client called a file: shown, and never used as a path."""
    text = "".join(c for c in str(name or "a file").replace("\\", "/").rsplit("/", 1)[-1] if c.isprintable())
    return text[:80] or "a file"


def _place(exc: BaseException) -> str:
    at = traceback.extract_tb(exc.__traceback__)[-3:]
    return f"{type(exc).__name__} at " + ", ".join(f"{Path(f.filename).name}:{f.lineno}" for f in at)


def _sentence(exc: Exception) -> str:
    text = " ".join(str(exc).split())[:600]
    return f"{text[:1].upper()}{text[1:]}{'' if text.endswith(('.', '?', '!')) else '.'}"


def picture(body: bytes) -> tuple[bytes, int, str]:
    """A cluster's objects as they are kept (see ``scrub``), how many, and why they cannot be all there are, or ""."""
    import yaml

    from kube_noob.yamlio import load_documents

    docs = [
        d.data
        for d in load_documents(body.decode("utf-8", "replace"))
        if isinstance(d.data, dict) and d.data.get("kind")
    ]
    if not docs:
        raise checks.Asked("the file holds no Kubernetes object: run the command above, and give me what it wrote")
    for o in docs:
        scrub.scrub(o)
    dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
    text = yaml.dump_all(docs, Dumper=dumper, sort_keys=False, allow_unicode=True).encode()
    return text, len(docs), scrub.partial(docs)


# -- the description -----------------------------------------------------------------------------------------------


def _described(c: checks.Check) -> checks.Obj:
    return {
        "id": c.id,
        "title": c.title,
        "about": c.lead,
        "takes": [
            {
                "name": f.name,
                "kind": "file" if f.kind == "file" else "field",
                "about": f"{f.label}. {f.help}".strip(),
                "required": f.required,
                **({"oneOf": [v for v, _ in f.options]} if f.options else {}),
            }
            for f in c.fields
        ],
    }


def openapi() -> checks.Obj:
    """OpenAPI 3.1 of ``/api/v1``, made from the questions themselves."""
    text = {"type": "string"}
    err = {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}
    wrong = {
        "400": {"description": "The question is not complete", **err},
        "401": {"description": "No token, or one that ended", **err},
        "403": {"description": "The token may not do this", **err},
        "404": {"description": "Not there, or not yours", **err},
        "408": {"description": "It took too long to arrive", **err},
        "409": {"description": "Somebody else saved a cluster of that name", **err},
        "413": {"description": "Too large", **err},
        "422": {"description": "It was stopped: too much at once", **err},
        "429": {"description": "Busy: wait as long as Retry-After says", **err},
    }
    form = {"name": "format", "in": "query", "schema": {"enum": list(checks.FORMATS), "default": "json"}}
    which = {"name": "id", "in": "path", "required": True, "schema": text}
    said = {
        "description": "The answer",
        "headers": {"X-Kube-Noob-Verdict": {"schema": text}},
        "content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/Answer"}},
            **{t.partition(";")[0]: {"schema": text} for k, t in checks.FORMATS.items() if k != "json"},
        },
    }
    paths: checks.Obj = {}
    for c in checks.CHECKS.values():
        props: checks.Obj = {"fresh": {"type": "string", "enum": ["yes"], "description": "Do not use a kept answer"}}
        for f in c.fields:
            props[f.name] = {"type": "string", "description": f"{f.label}. {f.help}".strip()}
            if f.kind == "file":
                props[f.name]["contentMediaType"] = "application/octet-stream"
            if f.options:
                props[f.name]["enum"] = [v for v, _ in f.options]
        need = [f.name for f in c.fields if f.required]
        body = {
            "multipart/form-data": {"schema": {"type": "object", "properties": props, "required": need}},
            "application/json": {"schema": {"$ref": "#/components/schemas/Question"}},
        }
        paths[f"{API}/questions/{c.id}"] = {
            "post": {
                "operationId": f"ask_{c.id}",
                "summary": c.title,
                "description": c.lead,
                "parameters": [form],
                "requestBody": {"required": True, "content": body},
                "responses": {"200": said, **wrong},
            }
        }

    def simple(
        name: str, summary: str, code: str = "200", parameters: list[Any] | None = None, **more: Any
    ) -> checks.Obj:
        ok: checks.Obj = {"description": summary}
        if code != "204":
            ok["content"] = {"application/json": {"schema": {"type": "object"}}}
        few = {
            k: v for k, v in wrong.items() if k in ("401", "403", "404", *(("409",) if name == "save_cluster" else ()))
        }
        return {
            "operationId": name,
            "summary": summary,
            "parameters": parameters or [],
            "responses": {code: ok, **few},
            **more,
        }

    paths[API] = {"get": simple("root", "The version, and who the token belongs to")}
    paths[f"{API}/questions"] = {"get": simple("list_questions", "The questions, and what each one takes")}
    paths[f"{API}/answers"] = {"get": simple("list_answers", "Your answers, the newest first")}
    paths[f"{API}/answers/{{id}}"] = {
        "get": {
            "operationId": "get_answer",
            "summary": "One answer",
            "parameters": [which, form],
            "responses": {"200": said, **wrong},
        },
        "delete": simple("delete_answer", "Delete an answer", "204", [which]),
    }
    saved = {
        "type": "object",
        "required": ["name", "body"],
        "properties": {
            "name": text,
            "whole": {"enum": ["yes"]},
            "body": {"type": "string", "contentMediaType": "application/octet-stream"},
        },
    }
    paths[f"{API}/clusters"] = {
        "get": simple("list_clusters", "The saved clusters"),
        "post": simple(
            "save_cluster",
            "Save what runs in a cluster",
            "201",
            requestBody={"required": True, "content": {"multipart/form-data": {"schema": saved}}},
        ),
    }
    paths[f"{API}/clusters/{{id}}"] = {"delete": simple("delete_cluster", "Remove a saved cluster", "204", [which])}
    item = {"type": "object", "properties": dict.fromkeys(("level", "what", "why", "where", "do"), text)}
    a_file = {"type": "object", "properties": {"name": text, "text": text, "base64": text}}
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "kube-noob portal",
            "version": "1.0.0",
            "description": "Ask what the portal's pages ask, from a script. "
            "`safe` is true only when a change or an upgrade gets an `allow`. It is null when nobody could tell, and "
            "for the questions that look for something: there `allow` means that nothing was found.",
        },
        "security": [{"token": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "token": {"type": "http", "scheme": "bearer", "description": "Made on the page Tokens and API"}
            },
            "schemas": {
                "Error": {"type": "object", "required": ["error"], "properties": {"error": text}},
                "Question": {
                    "type": "object",
                    "properties": {
                        "fields": {"type": "object", "additionalProperties": text},
                        "files": {"type": "object", "additionalProperties": a_file},
                        "fresh": {"type": "boolean"},
                    },
                },
                "Answer": {
                    "type": "object",
                    "required": ["apiVersion", "id", "verdict", "safe", "sentence", "items", "unknown"],
                    "properties": {
                        "apiVersion": {"const": "v1"},
                        "id": text,
                        "question": text,
                        "sentence": text,
                        "verdict": {"enum": ["allow", "deny", "not-determined", "explained"]},
                        "safe": {"type": ["boolean", "null"]},
                        "items": {"type": "array", "items": item},
                        "unknown": {"type": "array", "items": text, "description": "What was not checked"},
                        "fromCache": {"type": "boolean"},
                        "workedOutAt": {"type": "number"},
                        "version": text,
                        "command": text,
                        "raw": {"type": "object"},
                    },
                },
            },
        },
    }


def own_names(host: str, port: int, names: list[str], default_port: bool) -> list[str]:
    """The Host values that are ours: the names given, or those of this machine when it serves itself only."""
    base = names or ["127.0.0.1", "localhost", "[::1]"]
    out = {n if ":" in n.rpartition("]")[2] else f"{n}:{port}" for n in base}
    if default_port or port in (80, 443):
        out |= set(base)
    return sorted(out)


def _patient_no_more(most: int) -> type[asyncio.Protocol]:
    """uvicorn's protocol, which waits for a request without end: this one hangs up after ``FIRST_REQUEST`` seconds
    without a whole one, and takes ``most`` connections from one address (0: any number, a proxy has one address)."""
    from uvicorn.protocols.http.h11_impl import H11Protocol

    open_from: Counter[str] = Counter()

    class Impatient(H11Protocol):
        _from = ""
        _tick: asyncio.TimerHandle | None = None
        _last: object = None

        def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
            super().connection_made(transport)
            self._from = self.client[0] if self.client else "?"
            open_from[self._from] += 1
            if most and open_from[self._from] > most:
                transport.close()
                return
            self._tick = self.loop.call_later(FIRST_REQUEST, self._look)

        def _look(self) -> None:
            """Between two requests nothing may hang for longer than one look and the next."""
            idle = self.cycle is None or self.cycle.response_complete
            if idle and (self.cycle is None or self.cycle is self._last):
                self.transport.close()
                return
            self._last = self.cycle if idle else None
            self._tick = self.loop.call_later(FIRST_REQUEST, self._look)

        def connection_lost(self, exc: Exception | None) -> None:
            if self._tick is not None:
                self._tick.cancel()
            open_from[self._from] -= 1
            if open_from[self._from] <= 0:
                del open_from[self._from]
            super().connection_lost(exc)

    return Impatient


def serve(
    store: Store, *, host: str, port: int, names: list[str], cert: str | None, key: str | None, proxy: bool
) -> None:
    import uvicorn

    secure = bool(cert) or proxy
    if not secure and host not in ("127.0.0.1", "::1", "localhost"):
        raise StoreError(
            "without HTTPS the portal serves this machine only: give --tls-cert and --tls-key, or --behind-proxy "
            "when something in front of it does HTTPS"
        )
    if (host not in ("127.0.0.1", "::1", "localhost") or proxy) and not names:
        raise StoreError("say by which name people open it: --name portal.example.com")
    for n in names:
        if urlsplit(f"//{n}").hostname is None or "/" in n:
            raise StoreError(f"{n[:80]!r} is no host name")
    portal = Portal(store, own_names(host, port, names, proxy), secure=secure, proxy=proxy)
    shown = f"{'https' if secure else 'http'}://{names[0] if names else 'localhost'}{'' if proxy else f':{port}'}"
    print(f"kube-noob portal: {shown}", flush=True)
    if portal.setup_code:
        print(f"Set it up with this code: {portal.setup_code}", flush=True)
    uvicorn.run(
        portal.asgi(),
        host=host,
        port=port,
        ssl_certfile=cert,
        ssl_keyfile=key,
        server_header=False,
        access_log=False,
        log_level="warning",
        proxy_headers=False,
        http=_patient_no_more(0 if proxy else FROM_ONE),
        timeout_keep_alive=15,
        limit_concurrency=200,
        h11_max_incomplete_event_size=65536,
    )
