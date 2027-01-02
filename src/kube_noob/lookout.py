"""``kube-noob posture lookout`` and ``posture investigate``: attacks as they happen, and what happened (G703, G704).

One engine reads two logs together: what Tetragon writes of the processes on a node, and what the API server writes of
requests. Alone, the first does not know who began it, and the second does not know what was done in the pod. Together
they make one incident of what is one, with who came in, what ran, what the pod's token did afterwards, and the lines
that show it. ``lookout`` does it while the files grow, and ``investigate`` over files that were kept.

What sensors are hated for is the reason for how it speaks. One incident is told once and then counted. A container
that is new is learned first, and that it is still learning is said. What an intruder starts is never learned. And a
sensor that is silent, was cut or was away is told as loudly as an attack, because a quiet log looks like a quiet night.

Nothing here kills or blocks. What to do is given as the command that works it out for this pod (``kube-noob respond``).
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kube_noob import accounts, follow, rhacs_run, sanitize
from kube_noob import detections as sigma
from kube_noob import rhacs_engine as eng
from kube_noob.config import is_local_url
from kube_noob.containment import processes, runtime, sensors
from kube_noob.errors import ConfigError
from kube_noob.sanitize import many

Obj = dict[str, Any]
LEVELS = ("info", "low", "medium", "high", "critical")
_TREE = 200_000  # processes that are remembered, for what is above a new one
_ROOM = {"signal": 2_000, "audit": 2_000, "events": 4_000}  # steps that are kept of one incident
_ENTER = timedelta(seconds=15)  # between a request for exec and the program that it starts
_MAIN = timedelta(seconds=2)  # a container's own first program starts with it
_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")  # noqa: S108 -- where to look, and nothing is written
_SHELLS = {"sh", "bash", "dash", "ash", "zsh", "ksh", "busybox"}
_SERVERS = {
    "nginx", "httpd", "apache2", "java", "node", "php-fpm", "postgres", "mysqld", "mariadbd", "redis-server", "mongod",
    "gunicorn", "uwsgi", "haproxy", "envoy", "caddy", "traefik", "memcached", "beam.smp", "dotnet",
}  # fmt: skip
_HASHED = re.compile(r"(.+?)(?:-[a-f0-9]{8,10})?-[a-z0-9]{5}\Z")
_POD = "authentication.kubernetes.io/pod-name"
_STARTS = "start something"
_INTO = {"exec", "attach", "portforward", "ephemeralcontainers", "proxy"}


class WatchError(ValueError):
    """A state or a folder that cannot be used."""


def _z(at: datetime) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _day(text: str) -> datetime | None:
    return runtime._time(text)


# -- what is usual -----------------------------------------------------------------------------------------------------


@dataclass
class Usual:
    """What each container of a workload runs, learned for a while and then held against it."""

    learn: timedelta
    held: dict[str, Obj] = field(default_factory=dict)
    last: datetime | None = None

    @classmethod
    def open(cls, path: Path | None, learn: timedelta) -> Usual:
        if path is None or not path.exists():
            return cls(learn)
        try:
            doc = sanitize.loads_bounded(path.read_text(encoding="utf-8"))
            held: dict[str, Obj] = {
                str(k): {"from": str(v["from"]), "programs": dict(v["programs"])} for k, v in doc["usual"].items()
            }
            if doc["format"] != 1 or not all(_day(v["from"]) for v in held.values()):
                raise ValueError
            return cls(learn, held, _day(doc["last"]))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise WatchError(f"{path.name}: not a state that kube-noob wrote. Without it all is learned anew") from exc

    def save(self, path: Path, now: datetime) -> None:
        fresh = path.with_name(f".{path.name}.{os.getpid()}.new")
        fresh.write_text(json.dumps({"format": 1, "last": _z(now), "usual": self.held}) + "\n", encoding="utf-8")
        os.replace(fresh, path)

    def ask(self, key: str, binary: str, at: datetime) -> str:
        """known, new or learning."""
        one = self.held.setdefault(key, {"from": _z(at), "programs": {}})
        if binary in one["programs"]:
            return "known"
        began = _day(one["from"]) or at
        return "learning" if at - began < self.learn else "new"

    def accept(self, what: str) -> None:
        """NAMESPACE/WORKLOAD/CONTAINER=PROGRAM: somebody looked at it, and it is as it should be."""
        key, eq, program = what.partition("=")
        if not eq or not program or key.count("/") != 2:
            raise WatchError(f"--accept takes NAMESPACE/WORKLOAD/CONTAINER=PROGRAM, and not {what[:100]}")
        self.held.setdefault(key, {"from": _z(datetime.now(UTC)), "programs": {}})["programs"][program] = 1

    def late(self, space: str, container: str, at: datetime) -> bool:
        """Whether a container is new in a workload that is known: a debugging container, or a release that has one
        more. ``space`` is what the keys of the workload begin with."""
        if f"{space}{container}" in self.held:
            return False
        return any(k.startswith(space) and at - (_day(v["from"]) or at) >= self.learn for k, v in self.held.items())

    def add(self, key: str, binary: str) -> None:
        programs = self.held[key]["programs"]
        if len(programs) < 5_000:
            programs[binary] = programs.get(binary, 0) + 1

    def learning(self, now: datetime) -> int:
        return sum(now - (_day(v["from"]) or now) < self.learn for v in self.held.values())


# -- an incident -------------------------------------------------------------------------------------------------------


@dataclass
class Incident:
    id: str
    namespace: str
    pod: str
    workload: str
    opened: datetime
    last: datetime
    level: str = "info"
    node: str = ""
    containers: set[str] = field(default_factory=set)
    #: kind and title -> the first time, the level, the text, and how often
    signals: OrderedDict[tuple[str, str], Obj] = field(default_factory=OrderedDict)
    #: Who came in: user, address, verb and time, and how sure that is
    entered: list[Obj] = field(default_factory=list)
    #: Programs that were started from outside, and no request is known yet: the API server writes its log in batches
    wants: list[tuple[datetime, str, str]] = field(default_factory=list)
    timeline: list[Obj] = field(default_factory=list)
    lines: int = 0
    more: int = 0
    steps: int = 0
    #: How many more steps of each kind are kept: noise takes no room from what is told or from the requests
    room: dict[str, int] = field(default_factory=dict)
    chain: str = "0" * 64
    told: str = ""
    since: int = 0


@dataclass
class _Entry:
    at: datetime
    user: str
    source: str
    what: str
    container: str
    line: str
    used: bool = False


class Engine:
    """``say`` is given what there is to tell. Time comes from the events, so old files give the same answer."""

    def __init__(
        self,
        say: Callable[[Obj], None],
        *,
        rules: Sequence[sigma.Rule] = (),
        policies: Sequence[eng.Policy] = (),
        usual: Usual | None = None,
        keep: Path | None = None,
        quiet: timedelta = timedelta(minutes=30),
        least: str = "medium",
    ) -> None:
        self.say, self.rules, self.policies = say, [r for r in rules if not r.unread], list(policies)
        self.usual = usual or Usual(timedelta(hours=24))
        self.keep, self.quiet, self.least = keep, quiet, LEVELS.index(least)
        #: What is odd and no attack by itself opens one that is not told, so that what was before is known when it is
        self.opens = min(self.least, LEVELS.index("medium"))
        self.tree: OrderedDict[str, rhacs_run._Process] = OrderedDict()
        self.open: dict[tuple[str, str], Incident] = {}
        self.done: list[Incident] = []
        #: The process of an incident -> the pod it is in, so that all it starts belongs to it
        self.bad: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self.asked: dict[tuple[str, str], deque[_Entry]] = {}
        self.known = _nobody()
        self.cache: OrderedDict[tuple[Any, ...], list[tuple[Obj, Obj]]] = OrderedDict()
        self.processes = self.requests = self.unread = 0
        #: Lines of each log that meant something. A log of a format that is not known is as good as a silent one
        self.understood = {"events": 0, "audit": 0}
        self.lost: list[Obj] = []
        self.quiet_ones = 0
        self.span: dict[str, list[datetime]] = {}
        self.now = self.pruned = datetime.fromtimestamp(0, UTC)

    # processes

    def process_line(self, text: str) -> None:
        text = text.strip()
        if not text:
            return
        try:
            body = sanitize.loads_bounded(text[text.index("{") :])
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            self.unread += 1
            return
        self._seen("processes", _day(str(body.get("time") or "")))
        if any(k in body for k in sensors.TETRAGON_LOSS):
            told = sensors._tetragon(body)
            if isinstance(told, sensors._Lost):
                one = {"kind": "lost", "what": told.where, "time": str(body.get("time") or "")}
                self.lost.append(one)
                self.say(one)
            self.understood["events"] += 1
            return
        if isinstance(body.get("test"), dict) and not any(k.startswith("process_") for k in body):
            self.understood["events"] += 1
            return  # a sign of life, with nothing in it
        event = next((body[k] for k in ("process_exec", "process_exit") if isinstance(body.get(k), dict)), None)
        if event is None:
            self._alert(body, text)
            return
        self.understood["events"] += 1
        for x in (event.get("parent"), event.get("process")):
            number = x.get("exec_id") if isinstance(x, dict) else None
            if isinstance(x, dict) and isinstance(number, str) and number and number not in self.tree:
                self.tree[number] = rhacs_run._process(x)
        while len(self.tree) > _TREE:
            self.tree.popitem(last=False)
        if "process_exec" in body:
            self._exec(event, body, text)

    def _exec(self, event: Obj, body: Obj, text: str) -> None:
        raw = event.get("process")
        told = processes.exec_of(event, str(body.get("time") or ""), str(body.get("node_name") or ""), sensors._k8s)
        if told is None or not isinstance(raw, dict) or not told.pod:
            return
        self.processes += 1
        number = str(raw.get("exec_id") or "")
        p = self.tree.get(number) or rhacs_run._process(raw)
        at = _day(told.at) or self.now
        if told.probe or self._engine_itself(p):
            return
        where = (told.ns, told.pod)
        above = self.bad.get(p.parent)
        entered = self._entered(raw, p, at)
        signals = self._judge(told, p, entered)
        # Only kube-noob's own sensor says this: Tetragon's export has no word for it.
        own = body.get("kube_noob")
        if isinstance(own, dict) and own.get("writtenAfterStart") is True:
            end = ", and it was not let run" if own.get("refused") is True else ""
            signals.append(_signal("dropped", "high", f"{told.binary} was written after the container began{end}"))
        space = f"{told.ns}/{self._workload(p)}/"
        late = self.usual.late(space, told.container, at)
        usual = self.usual.ask(f"{space}{told.container}", told.binary, at)
        if _name(told.parent) in _SERVERS and _name(told.binary) in _SHELLS:
            # A server that starts a shell is how a hole in it looks. Some do so by design, and that is learned.
            level = "high" if usual == "new" else "medium"
            signals.append(_signal("server-shell", level, f"{_name(told.parent)} started {_name(told.binary)}"))
        if late:
            signals.append(
                _signal("new-container", "medium", f"{told.container} is a container that this workload had not")
            )
        if usual == "new":
            what = f"{told.binary} never ran in this container before"
            signals.append(
                _signal("unrecorded", "medium", f"a program ran of which this is not known: {told.unrecorded}")
                if told.unrecorded
                else _signal("unusual", "medium", what)
            )
        if usual == "known" and above is None and not entered:
            # What it always did is told once by a policy, and not as an attack.
            signals = [s for s in signals if s["kind"] not in ("policy", "server-shell") or s["level"] in LEVELS[3:]]
        entered = entered or late
        # What opens an incident is not learned, but for RHACS's policies, which name much that is ordinary.
        odd = {s["kind"] for s in signals if LEVELS.index(s["level"]) >= self.opens} - {"policy"}
        if usual == "learning" and not (above or entered or odd or where in self.open):
            self.usual.add(f"{space}{told.container}", told.binary)
        if above is not None or entered or signals:
            step = {"at": _z(at), "of": "process", "what": f"{told.binary} {told.args}".strip()[:500],
                    "container": told.container, "by": told.parent, "uid": p.uid}  # fmt: skip
            how = "ephemeralcontainers" if late else "exec"
            who = self._who_came(where, told.container, at, how) if entered else None
            if who:
                step["user"] = who["user"]
            self._add(where, at, signals, step, text, "events", p, told.node, told.container, who)
            if number and where in self.open:
                self.bad[number] = where
                while len(self.bad) > _TREE:
                    self.bad.popitem(last=False)

    def _engine_itself(self, p: rhacs_run._Process) -> bool:
        """The container engine's own step before a program: `/proc/self/exe init`, started from the node. The same
        path started by a program in the pod is that program's, and is how one runs without a file."""
        if not rhacs_run._runs_init(p) or p.args.strip() != "init":
            return False
        above = self.tree.get(p.parent)
        return above is None or not (above.number or above.pod)

    def _entered(self, raw: Obj, p: rhacs_run._Process, at: datetime) -> bool:
        """Whether somebody had this program started from outside: what is above it is the container's engine, and the
        container was there before it."""
        above = self.tree.get(p.parent)
        if above is not None and (above.number or above.pod) and not self._engine_itself(above):
            return False
        if above is None and p.parent:
            return False  # its parent was started before this looked, so nothing is known of it
        born = _day(str(rhacs_run._at(raw, "pod", "container", "start_time") or ""))
        return born is not None and at - born > _MAIN

    def _judge(self, e: processes.Exec, p: rhacs_run._Process, entered: bool) -> list[Obj]:
        out = []
        kind, why = processes.attack_command(e.binary, f"{e.binary} {e.args}")
        if kind:
            out.append(_signal(kind, "high", f"{e.binary.rpartition('/')[2]} {why}"))
        if e.fileless:
            out.append(_signal("fileless", "critical", f"a program ran from {e.fileless}"))
        elif e.binary.startswith(_WRITABLE):
            out.append(_signal("writable", "high", f"{e.binary} was started from a folder that anybody can write to"))
        if entered:
            shell = e.binary.rpartition("/")[2] in _SHELLS
            what = "a shell" if shell else e.binary
            out.append(_signal("entered", "medium", f"somebody had {what} started in the container from outside"))
        if e.privileged:
            out.append(_signal("privileged", "medium", f"{e.binary}: {e.privileged}"))
        if self.policies:
            above, whole = rhacs_run.ancestors(p, self.tree)
            key = (p.namespace, p.container, p.binary, p.args, p.uid, tuple(above), whole, p.cut)
            rows = self.cache.get(key)
            if rows is None:
                rows = rhacs_run._one_process(
                    self.policies, p, above, whole, rhacs_run._who(p, self.known), None, self.known, False,
                    datetime.now(UTC),
                )  # fmt: skip
                self.cache[key] = rows
                if len(self.cache) > 20_000:
                    self.cache.popitem(last=False)
            for row, _ in rows:
                if row["result"] == "violated":
                    out.append(_signal("policy", row["severity"], row["policy"]))
        return out

    def _alert(self, body: Obj, text: str) -> None:
        told = sensors._tetragon(body)
        if not isinstance(told, sensors.Alert):
            self.unread += told is False
            return
        self.understood["events"] += 1
        at = _day(told.at) or self.now
        shown = told.primitive.what if told.primitive else ""
        what = f"{told.rule}: {shown or told.hook or told.severity}"
        event = next((v for v in body.values() if isinstance(v, dict) and "process" in v), {})
        raw = _dict(event.get("process"))
        step = {"at": _z(at), "of": "sensor", "what": f"{what} by {raw.get('binary', '?')}"[:500]}
        signal = _signal("sensor", "high" if told.primitive else "medium", what)
        if told.pod:
            self._add((told.ns, told.pod), at, [signal], step, text, "events", rhacs_run._process(raw), told.node)
        elif told.host:
            self._add(("", f"node {told.node or '?'}"), at, [signal], step, text, "events", None, told.node)

    # requests

    def audit_line(self, text: str) -> None:
        notes: set[str] = set()
        for item, bad in accounts.events(text.strip(), notes) if text.strip() else ():
            if item is None:
                self.unread += 1
                continue
            self.unread += bad
            self.understood["audit"] += 1
            if item.get("stage") == "RequestReceived":
                continue
            self.requests += 1
            self._request(item, text.strip())

    def _request(self, item: Obj, text: str) -> None:
        one = sigma._shown(item)
        at = _day(one["time"]) or self.now
        self._seen("requests", at)
        ref, user = _dict(item.get("objectRef")), _dict(item.get("user"))
        code = rhacs_run._at(item, "responseStatus", "code")
        done = not (isinstance(code, int) and code >= 400)
        ips = item.get("sourceIPs")
        source = str(ips[-1])[:100] if isinstance(ips, list) and ips else ""
        name = one["user"] + (f" as {one['actingAs']}" if one["actingAs"] else "")
        ns, pod, sub = (str(ref.get(k) or "") for k in ("namespace", "name", "subresource"))
        step = {"at": _z(at), "of": "request", "user": name[:300], "what": f"{one['verb']} {one['what']}"[:500],
                "code": code, "from": source}  # fmt: skip
        if ref.get("resource") == "pods" and sub in _INTO and done and pod:
            box = _query(str(item.get("requestURI") or ""), "container")
            asked = self.asked.setdefault((ns, pod), deque(maxlen=50))
            asked.append(_Entry(at, name[:300], source, sub, box, text))
            self._late((ns, pod))
        line = sigma._Line(item)
        fired = [r for r in self.rules if r.on(line)]
        for r in self.rules:
            r.unread = ""  # one long value does not end a rule
        signals = []
        for r in fired:  # a request that was refused did nothing, and is one step less
            level = _level(r.level)
            less = LEVELS[max(LEVELS.index(level) - 1, 0)]
            title = r.title if done else f"{r.title}, and it was refused"
            signals.append(_signal("request", level if done else less, title, r.name))
        # A token says in which pod it was put, so what it does belongs to the pod that it was taken from.
        named = _dict(user.get("extra")).get(_POD)
        from_pod = str(named[0]) if isinstance(named, list) and named else ""
        parts = str(user.get("username") or "").split(":")
        if from_pod and parts[:2] == ["system", "serviceaccount"] and len(parts) == 4:
            where = (parts[2], from_pod)
            if done and (deed := _deed(one["verb"], ref)):
                usual = self.usual.ask(f"token of {parts[2]}/{parts[3]}", deed, at)
                if where in self.open:
                    signals.append(_signal("token", "high", f"the pod's own token was used to {deed}"))
                elif usual == "new":  # with the audit log alone this is what is seen of an intruder in a pod
                    level = "medium" if deed == _STARTS else "high"
                    signals.append(_signal("token", level, f"the pod's token was used to {deed}, which it never did"))
                elif usual == "learning":
                    self.usual.add(f"token of {parts[2]}/{parts[3]}", deed)
            if signals or where in self.open:
                self._add(where, at, signals, {**step, "with": "the pod's own token"}, text, "audit", None)
                return
        if not signals:
            if ref.get("resource") == "pods" and (ns, pod) in self.open:
                self._add((ns, pod), at, [], step, text, "audit", None)
            return
        if ref.get("resource") == "pods" and pod:
            self._add((ns, pod), at, signals, step, text, "audit", None)
        else:
            self._add(("", f"account {name[:200]}"), at, signals, step, text, "audit", None)

    # what belongs together

    def _workload(self, p: rhacs_run._Process) -> str:
        if all(p.owner):
            return p.owner[1]
        m = _HASHED.match(p.pod)
        return m[1] if m else p.pod

    def _who_came(self, where: tuple[str, str], container: str, at: datetime, how: str) -> Obj | None:
        """The request that had this program started. Two that fit are both named, and it is said."""
        fits = [
            x
            for x in self.asked.get(where, ())
            if -timedelta(seconds=2) <= at - x.at <= _ENTER and x.what == how and x.container in ("", container)
        ]
        if not fits:
            return None
        users = list(dict.fromkeys(x.user for x in fits))
        last = fits[-1]
        more = f" or {len(users) - 5} more" if len(users) > 5 else ""
        return {
            "user": " or ".join(users[:5]) + more, "from": last.source, "how": last.what, "at": _z(last.at),
            "sure": len(users) == 1,
        }  # fmt: skip

    def _late(self, where: tuple[str, str]) -> None:
        i = self.open.get(where)
        for want in list(i.wants) if i else ():
            who = self._who_came(where, want[1], want[0], want[2])
            if i and who:
                i.wants.remove(want)
                if who not in i.entered:
                    i.entered.append(who)
                if i.told:
                    self.say({"kind": "who", **head(i), "signals": []})

    def _seen(self, what: str, at: datetime | None) -> None:
        if at is None:
            return
        if at > datetime.now(UTC) + timedelta(hours=1):
            # A time that has not come yet would close what is open and keep all else open for ever.
            self.unread += 1
            return
        held = self.span.setdefault(what, [at, at])
        held[0], held[1] = min(held[0], at), max(held[1], at)
        if at > self.now:
            self.now = at
            for key in [k for k, i in self.open.items() if at - i.last > self.quiet]:
                self._close(key)
            if at - self.pruned > timedelta(minutes=1):
                self.pruned = at
                for where in [k for k, x in self.asked.items() if at - x[-1].at > self.quiet]:
                    del self.asked[where]

    def _add(
        self, where: tuple[str, str], at: datetime, signals: list[Obj], step: Obj, line: str, source: str,
        p: rhacs_run._Process | None, node: str = "", container: str = "", who: Obj | None = None,
    ) -> None:  # fmt: skip
        i = self.open.get(where)
        if i is None:
            if not any(LEVELS.index(s["level"]) >= self.opens for s in signals):
                return
            number = hashlib.sha256(f"{where}{_z(at)}{line}".encode()).hexdigest()[:10]
            work = self._workload(p) if p else self._work_of(where[1])
            i = self.open[where] = Incident(number, where[0], where[1], work, at, at)
            for x in self.asked.get(where, ()):  # who was there just before
                if timedelta(0) <= at - x.at <= self.quiet and x.line != line:
                    before = {"at": _z(x.at), "of": "request", "user": x.user, "what": f"{x.what} into the pod"}
                    i.timeline.append({**before, "from": x.source})
                    self._keep(i, x.line, "audit")
        i.last = max(i.last, at)
        i.node = i.node or node
        i.containers |= {container} - {""}
        if who and who not in i.entered:
            i.entered.append(who)
        elif not who and len(i.wants) < 100 and (kinds := {s["kind"] for s in signals} & {"entered", "new-container"}):
            i.wants.append((at, container, "exec" if "entered" in kinds else "ephemeralcontainers"))
        fresh = []
        for s in signals:
            key = (s["kind"], s["what"])
            old = i.signals.get(key)
            if old:
                old["count"] += 1
                old["last"] = _z(at)
                continue
            i.signals[key] = {**s, "at": _z(at), "last": _z(at), "count": 1}
            fresh.append(i.signals[key])
        i.steps += 1
        kind = "signal" if fresh else source
        if i.room.setdefault(kind, _ROOM[kind]) > 0:
            i.room[kind] -= 1
            i.timeline.append({**step, **({"signals": [s["what"] for s in signals]} if signals else {})})
            self._keep(i, line, source)
        else:
            i.more += 1
        level = max((LEVELS.index(s["level"]) for s in i.signals.values()), default=0)
        # Three things that are odd in different ways, in one pod, are more than each.
        if level == 2 and len({k for k, _ in i.signals}) >= 3:
            level = 3
        i.level = LEVELS[level]
        self._tell(i, fresh)

    @staticmethod
    def _work_of(pod: str) -> str:
        m = _HASHED.match(pod)
        return m[1] if m and " " not in pod else pod

    def _tell(self, i: Incident, fresh: list[Obj]) -> None:
        if LEVELS.index(i.level) < self.least:
            i.since += 1
        elif not i.told:
            i.told = i.level
            self.say({"kind": "incident", **head(i), "signals": [s["what"] for s in i.signals.values()]})
        elif LEVELS.index(i.level) > LEVELS.index(i.told):
            i.told = i.level
            self.say({"kind": "worse", **head(i), "signals": [s["what"] for s in fresh]})
        elif any(LEVELS.index(s["level"]) >= 3 for s in fresh):
            self.say({"kind": "more", **head(i), "signals": [s["what"] for s in fresh]})
        else:
            i.since += 1

    def _close(self, key: tuple[str, str]) -> None:
        i = self.open.pop(key)
        self.done.append(i)
        if self.keep is not None:  # the last line says how many there are, so that an end that is cut off is seen
            with (self.keep / f"{i.id}.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps({"end": i.lines, "sum": i.chain, "leftOut": i.more}) + "\n")
        self.quiet_ones += not i.told
        if i.told:
            self.say({"kind": "closed", **head(i), "steps": i.steps, "untold": i.since})
        if len(self.done) > 1_000:
            del self.done[0]

    def _keep(self, i: Incident, line: str, source: str) -> None:
        """The line itself, on the disk before the pod is gone. Each line's sum holds the one before it, so a line that
        is taken out or changed later is seen."""
        i.lines += 1
        i.chain = hashlib.sha256(f"{i.chain}{line}".encode()).hexdigest()
        if self.keep is not None:
            row = {"n": i.lines, "source": source, "sum": i.chain, "line": line}
            with (self.keep / f"{i.id}.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")

    def end(self) -> None:
        for key in list(self.open):
            self._close(key)


def _deed(verb: str, ref: Obj) -> str:
    """What an intruder does with a token, and an application seldom."""
    what, sub = str(ref.get("resource") or ""), str(ref.get("subresource") or "")
    writes = verb in ("create", "update", "patch", "delete", "deletecollection")
    if what == "secrets" and verb in ("get", "list", "watch"):
        return "read Secrets"
    if what == "serviceaccounts" and sub == "token" and writes:
        return "make another token"
    if what == "pods" and sub in _INTO:
        return "go into a pod"
    if what in ("roles", "rolebindings", "clusterroles", "clusterrolebindings") and writes:
        return "change who may do what"
    makes = {"pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs", "replicasets"}
    if what in makes and not sub and verb in ("create", "patch", "update"):
        return _STARTS
    return ""


def _name(path: str) -> str:
    return path.rpartition("/")[2]


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _nobody() -> Any:
    from kube_noob import rhacs_objects as obj

    return rhacs_run._Known(obj.world([]), {}, {}, "")


def _signal(kind: str, level: str, what: str, rule: str = "") -> Obj:
    return {
        "kind": kind,
        "level": level if level in LEVELS else "medium",
        "what": what[:300],
        **({"rule": rule} if rule else {}),
    }


def _level(level: str) -> str:
    return {"informational": "info", "": "medium"}.get(level, level if level in LEVELS else "medium")


def _query(uri: str, key: str) -> str:
    from urllib.parse import parse_qs

    got = parse_qs(uri.partition("?")[2]).get(key)
    return got[0][:200] if got else ""


def head(i: Incident) -> Obj:
    who = i.entered[-1] if i.entered else None
    return {
        "id": i.id,
        "level": i.level,
        "namespace": i.namespace,
        "pod": i.pod,
        "workload": i.workload,
        "containers": sorted(i.containers),
        "node": i.node,
        "opened": _z(i.opened),
        "last": _z(i.last),
        "cameIn": who,
        "next": f"kube-noob respond {i.pod} -n {i.namespace}" if i.namespace else "",
    }


def verify(path: Path) -> tuple[int, str]:
    """Reads what was kept of an incident: how many lines, and what is wrong with them, or nothing."""
    chain, n, over = "0" * 64, 0, False
    for text in path.read_text(encoding="utf-8").splitlines():
        try:
            row = sanitize.loads_bounded(text)
            if over:
                return n, "something was written after its end"
            if "end" in row:
                if row["end"] != n or row["sum"] != chain:
                    return n, "its end does not fit what is before it"
                over = True
                continue
            chain = hashlib.sha256(f"{chain}{row['line']}".encode()).hexdigest()
            if row["n"] != n + 1 or row["sum"] != chain:
                return n, f"line {n + 1} is not the one that was written there"
        except (ValueError, KeyError, TypeError):
            return n, f"line {n + 1} cannot be read"
        n += 1
    return n, "" if over else "its end is not there: it was cut off, or the incident still goes on"


# -- while the files grow ----------------------------------------------------------------------------------------------


@dataclass
class _Ear:
    name: str
    source: follow.Source
    heard: float
    silent: bool = False
    was: bool = False
    over: bool = False
    lines: int = 0  # since something was understood


def run(
    engine: Engine,
    files: dict[str, follow.Source],
    ending: follow.Ending,
    *,
    silence: float = 300,
    state: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    wall: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    """Until the files end or somebody ends it. ``files``: events and audit, by what they are."""
    each = {"events": engine.process_line, "audit": engine.audit_line}
    ears = [_Ear(n, s, clock()) for n, s in files.items()]
    bad = False
    if engine.usual.last is not None:
        away = {"kind": "away", "from": _z(engine.usual.last), "to": _z(wall())}
        engine.say(away)
        bad = True
    for e in ears:
        e.source.start()
    saved = clock()
    while not all(e.over for e in ears):
        if ending.asked is not None:
            for e in ears:
                e.source.stop.set()
            if time.monotonic() - ending.asked > follow._DRAIN:
                break
        busy = False
        for e in ears:
            for _ in range(2_000):
                try:
                    x = e.source.queue.get_nowait()
                except queue.Empty:
                    break
                busy = True
                if x is None:
                    e.over = True
                    break
                if isinstance(x, tuple):
                    engine.say({"kind": x[0], "log": e.name, "what": x[1]})
                    bad = bad or x[0] != "changed"
                    continue
                known = engine.understood[e.name]
                each[e.name](x)
                e.lines += 1
                if engine.understood[e.name] == known:
                    continue
                if e.silent:
                    engine.say({"kind": "back", "log": e.name, "after": round(clock() - e.heard)})
                e.silent, e.heard, e.lines = False, clock(), 0
        now = clock()
        for e in ears:
            if silence and not e.silent and not e.over and now - e.heard >= silence:
                e.silent = e.was = True
                engine.say({"kind": "silent", "log": e.name, "for": round(now - e.heard), "lines": e.lines})
        if state is not None and now - saved >= 60:
            saved = now
            engine.usual.save(state, wall())
        if not busy:
            time.sleep(0.05)
    for e in ears:
        e.source.stop.set()
        e.source.quit.set()
    engine.end()
    if state is not None:
        engine.usual.save(state, wall())
    engine.say({"kind": "end", "processes": engine.processes, "requests": engine.requests, "unread": engine.unread,
                "incidents": len(engine.done) - engine.quiet_ones, "odd": engine.quiet_ones,
                "learning": engine.usual.learning(wall())})  # fmt: skip
    if any(LEVELS.index(i.level) >= engine.least for i in engine.done):
        return 1
    heard = all((engine.processes if e.name == "events" else engine.requests) for e in ears)
    whole = heard and not (bad or engine.unread or engine.lost or any(e.was for e in ears))
    return 0 if whole and not engine.usual.learning(wall()) else 5


def said(x: Obj) -> str:
    kind, one = x["kind"], sanitize.one_line
    if kind in ("incident", "worse", "more", "closed", "who"):
        where = f"{x['namespace']}/{x['pod']}" if x["namespace"] else x["pod"]
        word = {
            "incident": "",
            "worse": "got worse: ",
            "more": "goes on: ",
            "closed": "is quiet: ",
            "who": "is known now: ",
        }[kind]
        who = f", let in by {x['cameIn']['user']} from {x['cameIn']['from']}" if x["cameIn"] else ""
        text = f"{x['last']} {x['level'].upper()} {x['id']} {word}{where}{who}"
        if kind == "closed":
            return one(f"{text}: {x['steps']} steps, {x['untold']} not told one by one")
        rows = [f"    {one(s)}" for s in x["signals"][:10]]
        rows += [f"    next: {one(x['next'])}"] if kind == "incident" and x["next"] else []
        return "\n".join([one(text), *rows])
    text = {
        "begin": f"watching {x.get('logs')}: {x.get('rules')} rules on requests, {x.get('policies')} policies on "
        f"programs; {x.get('usual')} containers are known, {x.get('learning')} are being learned",
        "lost": f"LOST {x.get('what')}: what was in these events is not known",
        "silent": f"SILENT the log of {x.get('log')} has had nothing for {x.get('for')} seconds"
        + (f" that is understood, in {x['lines']} lines: is it the right file?" if x.get("lines") else ""),
        "back": f"the log of {x.get('log')} goes on after {x.get('after')} seconds",
        "away": f"NOT WATCHED from {x.get('from')} to {x.get('to')}: look at that time with posture investigate",
        "end": f"ended: {many(x.get('incidents') or 0, 'incident')}, and {many(x.get('odd') or 0, 'odd thing')}, in "
        f"{x.get('processes')} programs and "
        f"{x.get('requests')} requests; {x.get('unread')} lines could not be read, {x.get('learning')} containers are "
        "still being learned",
        "delivery": str(x.get("what")),
    }.get(kind, f"{x.get('log')}: {x.get('what')}")
    return one(text)


def _way_to(url: str) -> list[Obj]:
    """To the names, and to the Alertmanager. A policy is held to the port of the pod, and a Service may map another."""
    parts = urlsplit(url)
    host = (parts.hostname or "").split(".")
    ports = [{"protocol": p, "port": n} for n in (53, 5353) for p in ("UDP", "TCP")]
    if "svc" in host[2:]:
        space = host[host.index("svc", 2) - 1]
        there: Obj = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": space}}}]}
    elif is_local_url(url):
        raise ConfigError("nothing listens at this address in the pod: name the Service, such as "
                         "http://alertmanager.monitoring.svc:9093")  # fmt: skip
    else:
        there = {"ports": [{"protocol": "TCP", "port": parts.port or (443 if parts.scheme == "https" else 80)}]}
    return [{"ports": ports}, there]


def manifests(
    image: str, events: str, audit: str, namespace: str = "kube-noob", pager: Sequence[str] = ()
) -> list[Obj]:
    """What runs this beside each node's logs. It reads two files, keeps its own, and can reach nothing, or only the
    Alertmanager that ``pager`` names: its address, and then the labels."""
    labels = {"app.kubernetes.io/name": "kube-noob-lookout"}
    sends: list[str] = []
    if pager:
        sends = ["--alertmanager", pager[0]]
        for x in ("node=$(NODE_NAME)", *pager[1:]):
            sends += ["--alert-label", x]

    def one(name: str, args: list[str], log: str, spec: Obj) -> Obj:
        folder = str(Path(log).parent)
        box = {
            "name": "lookout",
            "image": image,
            "args": ["posture", "lookout", *args, log, "--state", "/keep/state.json", "--keep", "/keep/evidence",
                     "--format", "json", *sends],
            **({"env": [{"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}}]}
               if sends else {}),
            "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
            "securityContext": {
                # The logs belong to root and nobody else may read them.
                "runAsUser": 0, "runAsNonRoot": False, "allowPrivilegeEscalation": False,
                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "volumeMounts": [{"name": "log", "mountPath": folder, "readOnly": True},
                             {"name": "keep", "mountPath": "/keep"}],
        }  # fmt: skip
        mine = {**labels, "app.kubernetes.io/component": name}
        return {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": f"kube-noob-lookout-{name}", "namespace": namespace, "labels": mine},
            "spec": {
                "selector": {"matchLabels": mine},
                "updateStrategy": {"type": "RollingUpdate"},
                "template": {
                    "metadata": {"labels": mine},
                    "spec": {
                        "automountServiceAccountToken": False,
                        "enableServiceLinks": False,
                        "containers": [box],
                        "volumes": [
                            {"name": "log", "hostPath": {"path": folder, "type": "Directory"}},
                            {
                                "name": "keep",
                                "hostPath": {"path": f"/var/lib/kube-noob/{name}", "type": "DirectoryOrCreate"},
                            },
                        ],
                        **spec,
                    },
                },
            },
        }

    level = {"pod-security.kubernetes.io/enforce": "privileged"}
    out: list[Obj] = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace, "labels": level}},
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "kube-noob-lookout", "namespace": namespace},
            "spec": {
                "podSelector": {"matchLabels": labels},
                "policyTypes": ["Ingress", "Egress"],
                **({"egress": _way_to(pager[0])} if pager else {}),
            },
        },
    ]
    every = {"tolerations": [{"operator": "Exists"}]}
    if events:
        out.append(one("programs", ["--events"], events, every))
    if audit:
        planes = {"nodeSelector": {"node-role.kubernetes.io/control-plane": ""}}
        out.append(one("requests", ["--audit-log"], audit, {**every, **planes}))
    return out


# -- over files that were kept -----------------------------------------------------------------------------------------

QUESTIONS = {
    "in": "how whoever did this came in: no request for exec fits, so it was the application itself, the node, or a "
    "time that the log does not hold",
    "audit": "what the pod's token did at the API server: no audit log was given",
    "events": "what ran in the pod: no export of Tetragon was given",
    "network": "what was sent out: neither log holds connections. A flow log does (posture contain --sensor)",
    "files": "which files were read: only a TracingPolicy for files writes that",
}


def investigate(engine: Engine, events: Iterable[str] | None, log: Iterable[str] | None, *, namespace: str = "",
                pod: str = "", after: datetime | None = None, before: datetime | None = None) -> Obj:  # fmt: skip
    """Both logs in the order of their times, so that who came in is known before what he did."""
    rows: list[tuple[datetime, int, str, str]] = []
    for name, lines in (("audit", log), ("events", events)):
        for n, line in enumerate(lines or ()):
            if line.strip():
                rows.append((_time_of(line, name), n, name, line))
    rows.sort(key=lambda r: (r[0], r[2], r[1]))
    for at, _, name, line in rows:
        if (after and at < after and at.year > 1970) or (before and at > before):
            continue
        (engine.audit_line if name == "audit" else engine.process_line)(line)
    engine.end()
    found = [i for i in engine.done if (not namespace or i.namespace == namespace) and (not pod or i.pod == pod)]
    found.sort(key=lambda i: (-LEVELS.index(i.level), i.opened))
    out = []
    for i in found:
        ask = [QUESTIONS["in"]] if not i.entered and i.namespace else []
        ask += [QUESTIONS["audit"]] if log is None else []
        ask += [QUESTIONS["events"]] if events is None else []
        ask += [QUESTIONS["network"], QUESTIONS["files"]]
        i.timeline.sort(key=lambda s: s["at"])
        out.append(
            {
                **head(i), "entered": i.entered, "signals": list(i.signals.values()), "timeline": i.timeline,
                "more": i.more, "open": ask, "evidence": {"lines": i.lines, "sum": i.chain, "leftOut": i.more},
            }
        )  # fmt: skip
    gaps = [x["what"] for x in engine.lost][:20]
    if engine.unread:
        gaps.append(f"{engine.unread} lines could not be read")
    if events is not None and not engine.processes:
        gaps.append("the export of Tetragon has no program in a pod")
    if log is not None and not engine.requests:
        gaps.append("the audit log has no request")
    if len(engine.span) == 2:
        (a, b), (c, d) = engine.span["processes"], engine.span["requests"]
        if a > d or c > b:
            gaps.append(f"the logs are of different times: programs {_z(a)} to {_z(b)}, requests {_z(c)} to {_z(d)}")
    return {
        "command": "posture investigate",
        "from": {k: [_z(v[0]), _z(v[1])] for k, v in sorted(engine.span.items())},
        "programs": engine.processes,
        "requests": engine.requests,
        "incidents": out,
        "notDetermined": gaps,
        "limits": [
            "The times are those of the node and of the API server. Two clocks can differ, so steps of the two logs "
            "that are a second or two apart can have been the other way round.",
            "What nobody recorded is not in here. No incident is not the same as nothing happened.",
        ],
    }


def _time_of(line: str, name: str) -> datetime:
    """The server's or the sensor's own time, and not one that a client wrote into an object."""
    never = datetime.fromtimestamp(0, UTC)
    if name == "audit":
        for item, _ in accounts.events(line.strip(), set()):
            if item is not None:
                return _day(str(item.get("requestReceivedTimestamp") or item.get("stageTimestamp") or "")) or never
        return never
    try:
        body = sanitize.loads_bounded(line[line.index("{") :])
    except (ValueError, RecursionError):
        return never
    return (_day(str(body.get("time") or "")) if isinstance(body, dict) else None) or never


def exit_code(r: Obj) -> int:
    return 1 if r["incidents"] else 5 if r["notDetermined"] else 0


def text(r: Obj, most: int = 40) -> str:
    one = sanitize.one_line
    what = f"{many(r['programs'], 'program')} and {many(r['requests'], 'request')}"
    out = [f"{many(len(r['incidents']), 'incident')} in {what}"]
    for i in r["incidents"]:
        where = f"{i['namespace']}/{i['pod']}" if i["namespace"] else i["pod"]
        out += ["", f"{i['level'].upper()} {i['id']} {where}, {i['opened']} to {i['last']}"]
        for w in i["entered"]:
            sure = "" if w["sure"] else " (more than one request fits)"
            out.append(f"  came in: {w['user']} from {w['from']} with {w['how']} at {w['at']}{sure}")
        out.append("  why:")
        out += [
            f"    {s['level']}: {s['what']}" + (f" ({s['count']} times)" if s["count"] > 1 else "")
            for s in i["signals"]
        ]
        out.append("  what happened:")
        for s in i["timeline"][:most]:
            by = f" by {s['user']}" if s.get("user") else ""
            code = f" -> {s['code']}" if s.get("code") else ""
            out.append(f"    {s['at']} {s['of']}{by}: {s['what']}{code}")
        left = len(i["timeline"]) - most + i["more"]
        out += [f"    and {left} more steps (--format json)"] if left > 0 else []
        out += [f"  not answered: {q}" for q in i["open"]]
        out += [f"  next: {i['next']}"] if i["next"] else []
        less = f"; {i['evidence']['leftOut']} more were left out" if i["evidence"]["leftOut"] else ""
        out.append(f"  evidence: {i['evidence']['lines']} lines, sum {i['evidence']['sum'][:16]}{less}")
    out += [f"not determined: {g}" for g in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(" " * (len(x) - len(x.lstrip(" "))) + one(x.lstrip(" ")) for x in out)
