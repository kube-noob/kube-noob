"""``posture lookout --alertmanager``: what the watcher tells is delivered to an Alertmanager, and so to people (G741).

A watcher that only writes to its own log wakes nobody. Alertmanager already knows who is on call, groups and silences,
so nothing of that is made again here. Three alerts are sent:

- ``KubeNoobIncident``: one for each incident. It fires as long as the incident goes on and twelve hours more, because
  an intrusion is not over when it is quiet.
- ``KubeNoobBlind``: a log is silent, was cut or was not watched, so nothing is known of that time.
- ``KubeNoobWatching``: fires as long as this runs, and ends by itself five minutes after the last time it was sent.
  Whoever waits for it learns that the watcher is gone, which the watcher cannot tell himself.

All are sent again each minute, since an Alertmanager that started anew has forgotten them. What cannot be delivered is
told in the log, is tried again, and is no quiet end.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kube_noob import sanitize
from kube_noob.config import is_local_url, load_settings
from kube_noob.errors import ConfigError, KubeNoobError

Obj = dict[str, Any]
#: How long an incident fires after the last that was told of it, a hole in the logs, and the word that somebody watches
HOLDS, BLIND, ALIVE = timedelta(hours=12), timedelta(hours=1), timedelta(minutes=5)
MOST = 200  # incidents that are kept at a time: whoever makes a thousand does not bury the first
_SEVERITY = {"critical": "critical", "high": "warning", "medium": "warning", "low": "info", "info": "info"}
_OURS = {
    "alertname",
    "severity",
    "level",
    "namespace",
    "pod",
    "workload",
    "node",
    "incident",
    "source",
    "log",
    "why",
    "watches",
}
#: What of ``lookout`` is no alert: it began, a file was rotated, an incident got quiet, and it ended
_NO_ALERT = {"begin", "changed", "closed", "end"}
#: A chat reads these in a name that whoever is in the pod chose: a mention, or a link with another text on it
_CHAT = str.maketrans({"<": "\u2039", ">": "\u203a", "@": "\uff20", "[": "\uff3b", "]": "\uff3d"})
#: A whole delivery, however slowly the other side answers
DEADLINE = 10
_TIME = "%Y-%m-%dT%H:%M:%SZ"


def _plain(v: Any, most: int = 300) -> str:
    return sanitize.one_line(str(v))[:most].translate(_CHAT).replace("://", ":\u2215\u2215")


def _z(at: datetime) -> str:
    return at.astimezone(UTC).strftime(_TIME)


def labels(given: list[str]) -> dict[str, str]:
    """``cluster=prod`` of the command line. A name that is ours would change what the alert says."""
    out = {}
    for x in given:
        name, sep, value = x.partition("=")
        if not sep or not name.isidentifier() or not name.isascii() or not value:
            raise ConfigError(
                f"--alert-label {_plain(x, 80)}: write name=value, with letters, digits and _ in the name"
            )
        if name in _OURS - {"node"}:
            raise ConfigError(f"--alert-label {name}: this label is kube-noob's own")
        out[name] = sanitize.one_line(value)[:300]
    return out


class Board:
    """The alerts that fire now. It knows nothing of a network. ``watches`` is the log that is followed: two watchers on
    one node are two alerts, or one of them could go without being missed."""

    def __init__(self, more: Mapping[str, str], watches: str = "", goes_on: Callable[[], set[str]] = set) -> None:
        self.more, self.watches, self.goes_on = dict(more), watches, goes_on
        self.incidents: OrderedDict[str, Obj] = OrderedDict()
        self.blind: dict[tuple[str, str], Obj] = {}
        self.ended: list[Obj] = []  # label sets that are over, until their end was told once
        self.left: dict[str, datetime] = {}  # incidents that there was no room for, until when they count
        self.begun = ""

    def _alert(self, name: str, severity: str, start: str, end: datetime, notes: Obj, **own: str) -> Obj:
        held = {**own, **self.more, "alertname": name, "severity": severity, "source": "kube-noob"}
        return {"labels": {k: v for k, v in held.items() if v}, "annotations": {k: v for k, v in notes.items() if v},
                "startsAt": start, "endsAt": _z(end)}  # fmt: skip

    def take(self, x: Obj, now: datetime) -> bool:
        """What `lookout` tells. Whether it changed what fires."""
        kind = str(x.get("kind"))
        if kind in _NO_ALERT:
            return False
        if kind in ("incident", "worse", "more", "who"):
            return self._incident(x, now)
        log = _plain(x.get("log") or "")
        if kind == "back":
            if (old := self.blind.pop(("silent", log), None)) is None:
                return False
            self.ended.append({**old, "endsAt": _z(now)})
            return True
        from kube_noob import lookout

        says = {"away": "nobody watched for a time", "silent": f"the log of {log} is silent"}
        self.blind[(kind, log)] = self._alert(
            "KubeNoobBlind", "warning", _z(now), now + BLIND,
            {"summary": f"kube-noob saw nothing: {says.get(kind, 'a part of the log of ' + log + ' is missing')}",
             "description": _plain(lookout.said(x), 1_000) + ". That is not the same as nothing happened."},
            why=_plain(kind, 40), log=log)  # fmt: skip
        return True

    def _room(self, x: Obj, now: datetime) -> bool:
        """A worse one takes the place of the oldest of the least: a hundred small ones do not hide it."""
        rank = {"critical": 3, "high": 2, "medium": 1}
        key, least = min(self.incidents.items(), key=lambda i: rank.get(i[1]["level"], 0))
        if rank.get(least["level"], 0) >= rank.get(str(x["level"]), 0):
            return False
        self.ended.append({**self.incidents.pop(key)["alert"], "endsAt": _z(now)})
        self.left[key] = now + HOLDS
        return True

    def _incident(self, x: Obj, now: datetime) -> bool:
        key = str(x["id"])
        old = self.incidents.get(key)
        if old is None and len(self.incidents) >= MOST and not self._room(x, now):
            if key in self.left or len(self.left) < 100_000:
                self.left[key] = now + HOLDS
            return True
        self.left.pop(key, None)
        signals = [*(old["signals"] if old else ()), *(_plain(s) for s in x.get("signals") or ())]
        who = x.get("cameIn") or {}
        where = "/".join(_plain(p) for p in (x["namespace"], x["pod"]) if p)
        came = f"Let in by {_plain(who.get('user'))} from {_plain(who.get('from'))}. " if who else ""
        alert = self._alert(
            "KubeNoobIncident", _SEVERITY.get(x["level"], "warning"), x["opened"], now + HOLDS,
            {"summary": f"{x['level']}: {signals[0] if signals else 'an incident'} in {where}",
             "description": came + "; ".join(dict.fromkeys(signals[:20])),
             "next": _plain(x.get("next") or "")},
            level=x["level"], namespace=_plain(x["namespace"]), pod=_plain(x["pod"]), incident=key,
            workload=_plain(x.get("workload") or ""), node=_plain(x.get("node") or ""))  # fmt: skip
        if old is not None and old["alert"]["labels"] != alert["labels"]:
            self.ended.append({**old["alert"], "endsAt": _z(now)})
        self.incidents[key] = {"alert": alert, "signals": signals[:20], "until": now + HOLDS,
                               "level": str(x["level"])}  # fmt: skip
        return True

    def alerts(self, now: datetime) -> list[Obj]:
        on = self.goes_on()
        for k, v in list(self.incidents.items()):
            if k in on:  # it is not told again, and it is not over
                v["until"] = now + HOLDS
                v["alert"]["endsAt"] = _z(v["until"])
            elif v["until"] <= now:
                del self.incidents[k]
        self.left = {k: until for k, until in self.left.items() if until > now}
        for b, x in list(self.blind.items()):
            if b[0] == "silent":  # as long as it is, and not for ever when this is stopped meanwhile
                x["endsAt"] = _z(now + ALIVE)
            elif x["endsAt"] <= _z(now):
                del self.blind[b]
        self.begun = self.begun or _z(now)
        alive = self._alert("KubeNoobWatching", "none", self.begun, now + ALIVE, {
            "summary": "kube-noob posture lookout is watching",
            "description": "This always fires. Send it to something that calls you when it stops."},
            watches=self.watches)  # fmt: skip
        out = [*self.ended, *(v["alert"] for v in self.incidents.values()), *self.blind.values(), alive]
        if self.left:
            out.append(self._alert("KubeNoobIncidentsLeftOut", "critical", self.begun, now + HOLDS, {
                "summary": f"{len(self.left)} more incidents are only in the log of kube-noob",
                "description": f"More than {MOST} at a time are not sent one by one."},
                watches=self.watches))  # fmt: skip
        return out


def address(url: str) -> str:
    """Where alerts are posted to, of an Alertmanager's own address."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ConfigError("--alertmanager is no address") from exc
    if parts.username or parts.password:
        raise ConfigError("--alertmanager must not hold a password: give a file with a token (--alertmanager-token)")
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment or port == 0:
        raise ConfigError("--alertmanager is an address such as http://alertmanager.monitoring.svc:9093")
    if parts.scheme == "http" and not is_local_url(url):
        raise ConfigError("--alertmanager: plain http is only for this machine and a Service (name.namespace.svc)")
    return url.rstrip("/") + "/api/v2/alerts"


class Pager:
    """Sends the board when it changes and each minute, from a thread of its own: a slow receiver stops no watching."""

    def __init__(self, url: str, board: Board, tell: Callable[[str], None], *, token: Path | None = None,
                 ca: Path | None = None, every: float = 60) -> None:  # fmt: skip
        self.url, self.board, self.tell, self.token, self.ca, self.every = address(url), board, tell, token, ca, every
        self.settings = load_settings()
        self._lock, self._wake, self._over = threading.Lock(), threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._run, name="alertmanager", daemon=True)
        self._failed = False
        if token is not None:
            self._headers()  # a file that is not there is told now and not in the night
        self._client().close()

    def _headers(self) -> dict[str, str]:
        if self.token is None:
            return {}
        try:
            value = self.token.read_text(encoding="ascii").strip()
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"the token file {self.token} cannot be read") from exc
        if not value or sanitize.has_invisible(value) or len(value.split()) != 1:
            raise ConfigError(f"the token file {self.token} holds no token")
        return {"Authorization": f"Bearer {value}"}

    def _client(self) -> Any:
        from kube_noob.net import Purpose, http_client

        return http_client(self.settings, Purpose.ALERTS, endpoint=self.url, ca_file=self.ca, timeout=5)

    def take(self, x: Obj) -> None:
        with self._lock:
            changed = self.board.take(x, datetime.now(UTC))
        if changed:
            self._wake.set()

    def send(self) -> str:
        """Once. What went wrong, or nothing."""
        with self._lock:
            now = self.board.alerts(datetime.now(UTC))
            over = list(self.board.ended)
        wrong = self._post(now)
        if not wrong:
            with self._lock:
                self.board.ended = [x for x in self.board.ended if x not in over]
        return wrong

    def _post(self, alerts: list[Obj]) -> str:
        """The timeout of a client is for each piece that arrives, and one that sends a letter a second never ends. So
        the whole has a deadline too, and the connection is closed under it."""
        import httpx

        answer: list[str] = []

        def go(http: Any, headers: dict[str, str]) -> None:
            try:
                with http.stream("POST", self.url, json=alerts, headers=headers) as got:
                    answer.append("" if got.status_code == 200 else f"it answered {got.status_code}")
            except (httpx.HTTPError, httpx.StreamError, KubeNoobError, OSError, ValueError, RuntimeError) as exc:
                answer.append(_plain(exc if isinstance(exc, KubeNoobError) else type(exc).__name__, 200))

        try:
            http, headers = self._client(), self._headers()
        except (KubeNoobError, OSError) as exc:
            return _plain(exc if isinstance(exc, KubeNoobError) else type(exc).__name__, 200)
        one = threading.Thread(target=go, args=(http, headers), name="alertmanager-send", daemon=True)
        one.start()
        one.join(DEADLINE)
        http.close()
        return answer[0] if answer else f"it did not answer within {DEADLINE} seconds"

    def _once(self) -> bool:
        wrong = self.send()
        if wrong and not self._failed:
            self.tell(f"NOT DELIVERED to the Alertmanager: {wrong}. It is tried again")
        elif self._failed and not wrong:
            self.tell("delivered to the Alertmanager again")
        self._failed = bool(wrong)
        return not wrong

    def _run(self) -> None:
        while not self._over.is_set():
            try:
                self._once()
            except Exception as exc:  # noqa: BLE001 -- a thread that ended would be silent for good
                self.tell(f"NOT DELIVERED to the Alertmanager: {type(exc).__name__}. It is tried again")
                self._failed = True
            self._wake.wait(self.every)
            if self._failed:  # what is new does not hurry one that does not answer
                self._over.wait(min(self.every, 5))
            self._wake.clear()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> bool:
        """The last that was told goes out too. Whether all was delivered."""
        self._over.set()
        self._wake.set()
        if self._thread.is_alive():
            self._thread.join(timeout=DEADLINE + 2)
        if self._thread.is_alive():
            self.tell("NOT DELIVERED to the Alertmanager: it is still being sent")
            return False
        return self._once()
