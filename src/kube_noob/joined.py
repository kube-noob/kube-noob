"""``kube-noob posture incidents``: which alerts of a sensor are one incident, and who began it (G687).

A sensor writes a line for each process, and one intruder makes twenty of them in four pods. What joins them is not in
the sensor's file: it knows processes, and not who had them started. The API server's audit log knows that. So each
alert is followed to its way in: the request that started its process, somebody who went into the container on its
node, or the program of the container itself. Then the audit log is followed from there (as `posture left-behind`
does): with the login that began it, the tokens it could read and the pods it made. Alerts at the end of one such
trail are one incident.

Nothing is dropped, and time alone joins nothing: who else was in a pod then is told under ``maybe``. What an attacker
chooses, such as the words of a command, never makes something look like less than it is: where two could have begun
it, nobody is named as the one.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import re
import shlex
import time
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl

from kube_noob import accounts, leftbehind, limits, sanitize
from kube_noob.containment import runtime, sensors
from kube_noob.detections import _answer, _count, _digest

Obj = dict[str, Any]
Pod = tuple[str, str]
#: How far the clocks of a node and of the API server may be apart, and how long a command takes to start
_BEFORE, _AFTER = timedelta(seconds=3), timedelta(seconds=15)
#: How soon after its start a program's own habit shows: that of its container, or where the sensor does not say that,
#: that of its pod, which has to be put on a node and get its image first
_START, _POD_START = timedelta(seconds=10), timedelta(seconds=60)
#: How long after somebody was in a pod he is named beside an alert there
_STAYS = timedelta(hours=1)
#: How far beyond its first and last event a log is taken to reach
_EDGE = timedelta(minutes=10)
_RUNTIMES = re.compile(r"(?:runc|crun|conmon|containerd-shim.*|dockerd|docker-containe.*|crio.*)")
_PRIORITIES = {"emergency": "high", "alert": "high", "critical": "high", "error": "high", "warning": "medium"}
_KINDS = ("process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm", "process_usdt")
_QUIET = ("process_exit", "process_loader", "test")
_WORDS = "bcdfghjklmnpqrstvwxz2456789"
_ENDS = re.compile(rf"(?:-[{_WORDS}]{{8,10}})?-[{_WORDS}]{{5}}$")
_CONNECTS = frozenset({"exec", "attach", "ephemeralcontainers"})
#: What makes pods because it was asked to by an object, and nobody's doing by itself
_MAKERS = re.compile(
    r"system:serviceaccount:kube-system:(?:replicaset|replication|deployment|daemon-set|statefulset|job|cronjob)-controller"
    r"|system:kube-(?:controller-manager|scheduler)|system:node:.*"
)
MAX_ALERTS, MAX_FOLLOWED = 200_000, 40
#: Seconds for following logins, of the ten minutes that a command has
_FOLLOWS = 300.0
_SHOWN, _BESIDE, _TEXT, _CUT = 8, 200, 300, 15
_ACCOUNT = "system:serviceaccount:"
_ORDER = ("high", "medium", "low")


@dataclass
class Process:
    """A process as Tetragon tells of it."""

    at: datetime | None
    container: str
    line: tuple[str, str]
    parent: str
    #: False: the runtime put it into a container that was there already, as `kubectl exec` has it done
    first: bool | None
    pod: Pod | None = None
    name: str = ""


@dataclass
class Alert:
    at: datetime | None
    rule: str
    level: str
    pod: Pod | None
    container: str
    node: str
    #: What ran, and what of it the runtime started: the command of `kubectl exec`, or the container's own
    line: str
    entry: tuple[str, str] | None = None
    began: datetime | None = None
    #: The number of the process that the runtime started
    top: str = ""
    #: Whether somebody had it started in a running container: yes, no, or not known
    entered: bool | None = None
    workload: str = ""
    #: The name of its container, the image, and what the process touched
    name: str = ""
    image: str = ""
    touched: str = ""
    #: When its container was started
    start: datetime | None = None
    #: When its pod was made, the one of that name that was there then. Who made that himself, and who made it so: he,
    #: or whoever made its workload or changed it before that
    born: datetime | None = None
    own: Entry | None = None
    made: Entry | None = None


@dataclass
class Alerts:
    held: list[Alert] = field(default_factory=list)
    #: What the runtime started in a container, with or without an alert of it
    put: list[Alert] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    lost: list[str] = field(default_factory=list)
    more: int = 0


def _pick(item: Any, *path: str) -> Any:
    for k in path:
        item = item.get(k) if isinstance(item, dict) else None
    return item


def _str(value: Any, most: int = 4000) -> str:
    return value[:most] if isinstance(value, str) else ""


def _command(words: str) -> str:
    """A command line without what quotes it, so that two that tell of it can be held to each other."""
    return " ".join(words.replace('"', " ").replace("'", " ").replace("\\", " ").split())


def _pod(process: Any) -> Pod | None:
    ns, name = _str(_pick(process, "pod", "namespace")), _str(_pick(process, "pod", "name"))
    return (ns, name) if ns and name else None


def _process(p: Any) -> Process:
    first = p.get("in_init_tree")
    return Process(leftbehind._time(p.get("start_time")), _str(_pick(p, "pod", "container", "id")),
                   (_str(p.get("binary")), _str(p.get("arguments"))), _str(p.get("parent_exec_id")),
                   first if isinstance(first, bool) else None, _pod(p),
                   _str(_pick(p, "pod", "container", "name")))  # fmt: skip


def _top(number: str, known: dict[str, Process]) -> tuple[str, Process] | None:
    """The first process of this one's line that is in the container: what the runtime started there. One that was put
    into it and lost its parent belongs to the container's first process then, and is not of it."""
    here = known.get(number)
    if here is None:
        return None
    seen = {number}
    while here.parent not in seen:
        above = known.get(here.parent)
        if above is None or not above.container or above.container != here.container or _is_init(above):
            break
        if above.first is not here.first:
            break
        seen.add(number)
        number, here = here.parent, above
    return number, here


def _is_init(p: Process) -> bool:
    """`runc` itself, which goes into the container and there becomes the command."""
    return p.line[0].startswith("/proc/self/fd/") or _RUNTIMES.fullmatch(p.line[0].rpartition("/")[2]) is not None


def read(lines: Iterable[str]) -> Alerts:
    """The alerts of Falco (`json_output`) and Tetragon (its export), one in a line."""
    out = Alerts()
    known: dict[str, Process] = {}
    late: list[tuple[Alert, str]] = []
    for line in limits.timed_lines(lines, "reading the alerts"):
        text = line.strip()
        if not text:
            continue
        start = text.find("{")
        try:
            body = sanitize.loads_bounded(text[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            body = None
        alert, number = None, ""
        if isinstance(body, dict) and isinstance(body.get("output_fields"), dict) and isinstance(body.get("rule"), str):
            alert = _falco(body, body["output_fields"], out)
            if alert is None:
                continue
        elif isinstance(body, dict) and any(k in body for k in sensors.TETRAGON_LOSS):
            lost = sensors._tetragon(body)
            if isinstance(lost, sensors._Lost):
                out.lost.append(lost.where)
            elif not isinstance(lost, sensors._Stop):
                out.unread.append(_digest(text))
            continue
        elif isinstance(body, dict) and (kind := next((k for k in ("process_exec", *_KINDS) if k in body), "")):
            p = _pick(body, kind, "process")
            for x in (_pick(body, kind, "parent"), p):
                if isinstance(x, dict) and (n := _str(x.get("exec_id"))):
                    known.setdefault(n, _process(x))
            if not isinstance(p, dict):
                out.unread.append(_digest(text))
                continue
            if kind == "process_exec":
                continue
            alert, number = _tetragon(body, body[kind], p, kind), _str(p.get("exec_id"))
        elif isinstance(body, dict) and any(k in body for k in _QUIET):
            continue
        else:
            out.unread.append(_digest(text))
            continue
        if len(out.held) >= MAX_ALERTS:
            out.more += 1
            continue
        out.held.append(alert)
        if number:
            late.append((alert, number))
    for alert, number in late:
        if (found := _top(number, known)) is not None:
            alert.top, top = found
            alert.entry, alert.began = top.line, top.at
            own = known[number].first
            alert.entered = None if own is None else not own
    for number, x in known.items():
        if x.first is False and x.at and x.pod and not _is_init(x) and (_top(number, known) or ("",))[0] == number:
            out.put.append(Alert(x.at, "", "", x.pod, x.container, "", "", x.line, x.at, number, True, name=x.name))
    where = {a.container: a for a in out.held if a.container and a.pod}
    for a in out.held:
        if a.pod is None and (b := where.get(a.container)):
            a.pod, a.workload = b.pod, b.workload
    out.held.sort(key=lambda a: (a.at is None, a.at.timestamp() if a.at else 0.0))
    groups: dict[tuple[str, str], tuple[Alert, set[tuple[str, str]]]] = {}
    for a in out.held:  # Falco gives a process no number: two rules on one line at one time tell of one process
        if a.top or a.entry is None or a.at is None:
            continue
        told = a.rule, a.touched
        first, seen = groups.get((a.container, a.line), (a, {told}))
        if first is a or told in seen or not first.at or a.at - first.at > _BEFORE:
            groups[a.container, a.line] = a, {told}
            a.top, a.began = f"{a.container} {a.line} {a.at} {len(out.put)}", a.at
            out.put.append(a)
        else:
            seen.add(told)
            a.top, a.began = first.top, first.began
    return out


def _tetragon(body: Obj, event: Obj, p: Obj, kind: str) -> Alert:
    hook = _str(event.get("function_name")) or _str(event.get("event"))
    policy = _str(event.get("policy_name"))
    a = Alert(leftbehind._time(body.get("time")), policy or hook or kind, "medium", _pod(p),
              _str(_pick(p, "pod", "container", "id")), _str(body.get("node_name")),
              f"{_str(p.get('binary'))} {_str(p.get('arguments'))}".strip())  # fmt: skip
    of = _str(_pick(p, "pod", "workload_kind"))
    a.workload = f"{of} {name}" if (name := _str(_pick(p, "pod", "workload"))) else ""
    a.start = leftbehind._time(_pick(p, "pod", "container", "start_time"))
    a.name = _str(_pick(p, "pod", "container", "name"))
    a.image = _str(_pick(p, "pod", "container", "image", "name"))
    args = event.get("args")
    told = [_told(x) for x in args] if isinstance(args, list) else []
    a.touched = " ".join(x for x in (hook if policy else "", *told) if x)[:1000]
    return a


def _told(arg: Any) -> str:
    """What a process touched, of the argument of a hook. A number that is another one each time is no part of it."""
    held = next(iter(arg.values()), None) if isinstance(arg, dict) else None
    if isinstance(held, str):
        return held[:400]
    keys = ("path", "daddr", "dport", "name", "filename")
    return " ".join(str(held[k])[:400] for k in keys if held.get(k)) if isinstance(held, dict) else ""


def _falco(body: Obj, fields: Obj, out: Alerts) -> Alert | None:
    rule = str(body["rule"])
    if rule.startswith("Falco internal:"):
        lost = sensors._falco_internal(rule, body, fields)
        if isinstance(lost, sensors._Lost):
            out.lost.append(lost.where)
        return None
    name, parent = _str(fields.get("proc.name")), _str(fields.get("proc.pname"))
    line = _str(fields.get("proc.cmdline")) or name
    ns, pod = _str(fields.get("k8s.ns.name")), _str(fields.get("k8s.pod.name"))
    a = Alert(leftbehind._time(body.get("time")), rule, _PRIORITIES.get(_str(body.get("priority")).lower(), "low"),
              (ns, pod) if ns and pod and "<NA>" not in (ns, pod) else None, _str(fields.get("container.id")),
              _str(body.get("hostname")), line)  # fmt: skip
    a.began = a.at
    a.name, a.image = _str(fields.get("container.name")), _str(fields.get("container.image.repository"))
    a.touched = " ".join(_str(fields.get(k)) for k in ("fd.name", "evt.arg.path", "fs.path.name") if fields.get(k))
    a.touched = re.sub(r":\d+->", "->", a.touched)  # the port that a connection comes from is another one each time
    if parent and _RUNTIMES.fullmatch(parent):  # it is what the runtime started: a command, or the container's own
        first, _, rest = line.partition(" ")
        a.entry = first, rest
    return a


# ------------------------------------------------------------------------------------------------------ the way in


@dataclass
class Entry:
    """Somebody who went into a pod through the API server: a command, an attached terminal or a container of his."""

    at: datetime
    pod: Pod
    command: str
    user: str
    source: str
    credential: str
    #: The pod whose token it was, if it was one
    of: Pod | None
    what: str
    #: The containers that it is about
    names: frozenset[str] = frozenset()
    #: When it ended, of what lasts, and whether the log has no end of it
    end: datetime | None = None
    open: bool = False
    #: The Secrets that hold the token, of the old kind
    secrets: tuple[str, ...] = ()

    @property
    def login(self) -> leftbehind.Login:
        if self.credential:
            return leftbehind.Login("token", self.credential)
        return leftbehind.Login("user", self.user, self.source)

    @property
    def who(self) -> str:
        whose = f" with the token of pod {'/'.join(self.of)}" if self.of else ""
        return f"{self.user}{whose}" + (f" from {self.source}" if self.source else "")

    @property
    def did(self) -> str:
        if self.what == "exec":
            return f"runs in {_name(self.pod)}: {self.command[:_TEXT]}"
        if self.what == "node":
            return f"reached the kubelet of node {self.pod[1]}, which runs commands in every pod there"
        return f"attached to {_name(self.pod)}" if self.what == "attach" else f"put a container into {_name(self.pod)}"


@dataclass
class Log:
    """What the audit log says of pods."""

    went: list[Entry] = field(default_factory=list)
    #: When each pod was made, once or again under its name, and by whom if it was somebody and no controller
    born: dict[Pod, list[tuple[datetime, Entry | None]]] = field(default_factory=lambda: defaultdict(list))
    #: Who made the workloads of that name or changed what their pods are, by the time
    workloads: dict[Pod, list[Entry]] = field(default_factory=lambda: defaultdict(list))
    #: The pods whose token was used for something that leads on, and since when
    acted: dict[Pod, datetime] = field(default_factory=dict)
    #: The lines of it that can lead on
    lines: list[str] = field(default_factory=list)
    held: accounts._Log | None = None


def _asked(e: runtime.Event, item: Obj, when: datetime, pod: Pod, what: str, names: Iterable[str] = ()) -> Entry:
    query = (
        parse_qsl(e.uri.partition("?")[2], max_num_fields=2000) if what == "exec" and e.uri.count("&") < 2000 else []
    )
    who = e.authenticated or e.user
    ns = who.removeprefix(_ACCOUNT).partition(":")[0]
    return Entry(when, pod, _command(" ".join(v for k, v in query if k == "command")), who, e.source,
                 leftbehind._token(item), (ns, e.token[1]) if e.token[1] and who.startswith(_ACCOUNT) else None, what,
                 frozenset([*names, *(v for k, v in query if k == "container")]), secrets=tuple(sorted(
                     {f"{ns}/{x}" for n in leftbehind._OLD if (x := leftbehind._notes(item).get(n))})))  # fmt: skip


def _by_controller(who: str, item: Obj) -> bool:
    """Whether a controller of Kubernetes made it for an object. One that it makes for none is of whoever has its
    token."""
    if not _MAKERS.fullmatch(who):
        return False
    body = item.get("requestObject")
    owners = leftbehind._dicts(leftbehind._at(body, "metadata", "ownerReferences"))
    return who.startswith("system:node:") or not isinstance(body, dict) or bool(owners)


def _of_template(item: Obj) -> bool:
    """Whether a change of a workload is one of its pods, or may be."""
    body = item.get("requestObject")
    if not isinstance(body, dict) or item.get("verb") != "patch":
        return True
    held = leftbehind._at(body, "spec")
    return isinstance(held, dict) and ("template" in held or "jobTemplate" in held)


def _lives(made: list[tuple[datetime, Entry | None]], bound: list[datetime]) -> list[tuple[datetime, Entry | None]]:
    """When the pods of one name were made. Each gets its node once, and may wait for one for hours. A second time, long
    after the first, is that of another pod, which was made without a name in the log. Soon after it, it is the
    scheduler that tries again, a line that was sent twice, or a pod that was made anew at once."""
    out: list[tuple[datetime, Entry | None]] = []
    waits, last = False, None
    steps = [(t, 0, x) for t, x in made] + [(t + _BEFORE, 1, None) for t in bound]
    for when, binds, who in sorted(steps, key=lambda x: x[:2]):
        if not binds or not (waits or (last is not None and when - last <= _POD_START)):
            out.append((when - _BEFORE if binds else when, who))
        waits, last = not binds, when
    return out


def read_log(lines: Iterable[str]) -> Log:
    """One look at the audit log, which keeps what the rest needs: most of a log is reads that lead nowhere."""
    out = Log()
    seen: dict[tuple[str, str], Entry] = {}
    binds: dict[Pod, list[datetime]] = defaultdict(list)
    leads = False

    def each(e: runtime.Event, item: Obj) -> None:
        nonlocal leads
        writes = e.verb not in ("get", "list", "watch")
        who = e.authenticated or e.user
        on = (writes and e.resource not in leftbehind._NOTES) or e.sub or e.resource == "secrets"
        # What controllers write all the time gives nobody a login, but for the pods that they make.
        idle = e.resource.endswith("reviews") or (
            e.sub in ("status", "finalize", "log") and e.resource != "certificatesigningrequests")  # fmt: skip
        idle = idle or leftbehind._trial(e, item)
        on = on and not idle and (e.verb == "create" or e.sub or not _MAKERS.fullmatch(who))
        leads = leads or bool(on)
        when = leftbehind._when(e, item)
        if not on or not when or e.refused or item.get("stage") == "RequestReceived":
            return
        if e.token[1] and who.startswith(_ACCOUNT):
            of = who.removeprefix(_ACCOUNT).partition(":")[0], e.token[1]
            out.acted[of] = min(when, out.acted.get(of, when))
        name = leftbehind._name(e, item)
        pod = e.ns, name
        if (e.group, e.resource, e.sub) == ("", "nodes", "proxy"):
            seen.setdefault(e.request, _asked(e, item, when, ("", e.name), "node"))
        elif leftbehind._GROUPS.get(e.resource) == e.group and writes and not e.sub and name:
            if e.verb != "delete" and not _by_controller(who, item) and _of_template(item):
                new = e.verb == "create" or e.code == 201
                out.workloads[pod].append(_asked(e, item, when, pod, "made" if new else "changed"))
        elif (e.group, e.resource) == ("", "pods") and name:
            if e.verb == "create" and e.sub in ("", "binding"):
                if e.sub:
                    binds[pod].append(when)
                else:
                    mine = None if _by_controller(who, item) else _asked(e, item, when, pod, "made")
                    out.born[pod].append((when, mine))
            if e.sub in _CONNECTS and (e.sub != "ephemeralcontainers" or writes):
                held = leftbehind._dicts(leftbehind._at(item, "requestObject", "spec", "ephemeralContainers"))
                names = [str(c["name"]) for c in held if isinstance(c.get("name"), str)]
                one = seen.setdefault(e.request, _asked(e, item, when, pod, e.sub, names))
                if e.sub != "ephemeralcontainers":
                    one.open = (one.open or one.end is None) and item.get("stage") == "ResponseStarted"
                if item.get("stage") == "ResponseComplete":
                    one.end = leftbehind._time(item.get("stageTimestamp"))

    def told() -> Iterable[str]:
        nonlocal leads
        for line in limits.timed_lines(lines, "reading who went into which pod"):
            leads = False
            yield line
            if leads:
                out.lines.append(line)

    out.held = accounts.read_log(told(), each)
    out.went = sorted(seen.values(), key=lambda x: x.at)
    for pod in {*out.born, *binds}:
        out.born[pod] = _lives(out.born[pod], binds[pod])
    return out


# --------------------------------------------------------------------------------------------------- the incidents


@dataclass
class Incident:
    """The alerts of one way in, and after they are joined those of everything that came from it."""

    #: login: somebody went in, and it is known who. entered: somebody did, and no request says who. inside: the
    #: program there. habit: the program there, since it was started. unknown: the sensor does not say
    kind: str
    alerts: list[Alert]
    pod: Pod | None = None
    went: list[Entry] = field(default_factory=list)
    #: Who made the pod or its workload, where the log has that
    made: Entry | None = None
    #: Whether more processes began than there are requests for them, or two asked for the same
    unclear: bool = False
    #: Why others are in it
    joined: list[str] = field(default_factory=list)
    maybe: list[str] = field(default_factory=list)
    #: Who else was there: how often, and the last time
    beside: dict[tuple[leftbehind.Login, str, Pod], tuple[int, Entry]] = field(default_factory=dict)
    told: set[int] = field(default_factory=set)
    parts: list[Incident] = field(default_factory=list)
    #: Whether it went on to something else from here
    on: bool = False

    @property
    def first(self) -> datetime | None:
        return min([*(a.at for a in self.alerts if a.at), *(e.at for e in self.went)], default=None)

    @property
    def pods(self) -> list[Pod]:
        return list(dict.fromkeys(a.pod for a in self.alerts if a.pod))

    def was_there(self, e: Entry) -> None:
        if id(e) in self.told:
            return
        self.told.add(id(e))
        key = e.login, e.what, e.pod
        times, last = self.beside.get(key, (0, e))
        self.beside[key] = times + 1, max(last, e, key=lambda x: x.at)

    @property
    def perhapses(self) -> list[str]:
        """What is only likely, the newest first."""
        out = list(dict.fromkeys(self.maybe))
        for times, e in sorted(self.beside.values(), key=lambda x: x[1].at, reverse=True):
            before = f", and {'once' if times == 2 else f'{times - 1} times'} before" if times > 1 else ""
            out.append(f"{e.who} {e.did}, {leftbehind._said(e.at)}{before}")
        return out

    def perhaps(self, said: str) -> None:
        if said not in self.maybe and len(self.maybe) < 100:
            self.maybe.append(said)


def _name(pod: Pod | None) -> str:
    return "/".join(x for x in pod if x) if pod else "no pod that it names"


def _workload(a: Alert) -> str:
    """What a pod is one of. A pod that somebody made himself is one of nothing, whatever he calls it."""
    if a.pod is None:
        return f"node {a.node}" if a.node else a.container[:12] or "nothing that it names"
    of, _, name = a.workload.partition(" ")
    if a.own or of == "Pod":
        return _name(a.pod)
    return f"{a.pod[0]}/{name or re.sub(r'-[0-9]{8,}$', '', _ENDS.sub('', a.pod[1]))}"


def _signature(a: Alert) -> tuple[str, ...]:
    """What a program does, so that the same can be told from something new."""
    kind = "Pod" if a.own else a.workload.partition(" ")[0]
    return (_workload(a), kind, a.name, a.image, a.rule, a.line, " ".join(a.entry or ()), a.touched)


def _origins(alerts: Iterable[Alert], log: Log) -> None:
    """Which pod of its name each alert is of, and who made it so. A StatefulSet uses its names again and again."""
    known: dict[tuple[Any, ...], tuple[datetime | None, Entry | None, Entry | None]] = {}
    for a in alerts:
        when = a.start or a.at
        if a.pod is None or when is None:
            continue
        lives = log.born.get(a.pod, [])
        n = bisect.bisect_right(lives, when + _BEFORE, key=lambda x: x[0])
        key = a.pod, n, a.workload, None if n else when
        if key not in known:
            born, a.own = lives[n - 1] if n else (None, None)
            held = log.workloads.get((a.pod[0], _workload(a).partition("/")[2]), []) if a.own is None else []
            by = [e for e in held if e.at <= (born or when) + _BEFORE]
            known[key] = born, a.own, a.own or max(by, key=lambda e: e.at, default=None)
        a.born, a.own, a.made = known[key]


def _matches(a: Alert, e: Entry) -> bool:
    """Whether a process is the command of a request: the same words, in the container that it names."""
    if a.entry is None or e.what != "exec" or (e.names and a.name and a.name not in e.names):
        return False
    first, _, rest = e.command.partition(" ")
    asked, ran = first.rpartition("/")[2], a.entry[0].rpartition("/")[2]
    if a.entered is None:  # Falco has the name as the kernel cuts it, or as it was called
        return asked[:_CUT] == ran[:_CUT] and rest == _command(a.entry[1])
    return asked == ran and rest == _command(a.entry[1])


class _Into:
    """Who went into a pod, by the time."""

    def __init__(self, went: Iterable[Entry]) -> None:
        self.by: dict[Pod, list[Entry]] = defaultdict(list)
        self.long: dict[Pod, list[Entry]] = defaultdict(list)
        for e in went:
            self.by[e.pod].append(e)
            if e.open or (e.end and e.end - e.at > _STAYS):
                self.long[e.pod].append(e)
        self.at = {pod: [e.at for e in held] for pod, held in self.by.items()}
        self.told: dict[tuple[int, Pod], int] = {}

    def between(self, pod: Pod | None, start: datetime | None, end: datetime | None) -> list[Entry]:
        if pod is None or start is None or end is None or pod not in self.by:
            return []
        times = self.at[pod]
        return self.by[pod][bisect.bisect_left(times, start) : bisect.bisect_right(times, end)]

    def near(self, one: Incident, pod: Pod | None, when: datetime | None) -> list[Entry]:
        """Who may have been in a pod at a time, without those who were told of the same incident before."""
        if pod is None or when is None or pod not in self.by:
            return []
        times, key = self.at[pod], (id(one), pod)
        first = max(self.told.get(key, 0), bisect.bisect_left(times, when - _STAYS))
        last = self.told[key] = max(first, bisect.bisect_right(times, when + _BEFORE))
        still = [e for e in self.long.get(pod, ())
                 if e.at - _BEFORE <= when and (e.open or (e.end and when <= e.end + _STAYS))]  # fmt: skip
        return [*still, *self.by[pod][first:last]]


def _whose(
    put: Sequence[Alert], into: _Into
) -> tuple[dict[tuple[Pod | None, str], Entry], set[tuple[Pod | None, str]]]:
    """The request of each process that the runtime started, and the processes of which nobody can say whose they are.
    One request starts one process. Where more of them fit than there are requests, one came another way, and where two
    logins asked for the same there, either may have it."""
    fits: dict[tuple[Pod | None, str], list[Entry]] = {}
    of: dict[int, set[tuple[Pod | None, str]]] = defaultdict(set)
    began: dict[tuple[Pod | None, str], datetime] = {}
    for a in put:
        if a.began is None:
            continue
        key = a.pod, a.top
        near = into.between(a.pod, a.began - _AFTER, a.began + _BEFORE)
        if found := [e for e in near if _matches(a, e)]:
            fits[key], began[key] = found, a.began
            for e in found:
                of[id(e)].add(key)
    out: dict[tuple[Pod | None, str], Entry] = {}
    unclear: set[tuple[Pod | None, str]] = set()
    for key, found in fits.items():
        rivals = set().union(*(of[id(e)] for e in found))
        asked = {id(e): e for k in rivals for e in fits[k]}
        if len({e.login for e in asked.values()}) > 1 or len(rivals) > len(asked):
            unclear.add(key)
        else:
            out[key] = min(found, key=lambda e: abs(began[key] - e.at))
    return out, unclear


def _habits(alerts: Sequence[Alert], into: _Into) -> set[tuple[str, ...]]:
    """What programs do since they were started: in every container that does it, it began right after its start and
    before anybody was in there."""
    first: dict[tuple[tuple[str, ...], Pod | None, str, datetime | None], Alert] = {}
    for a in alerts:
        if a.entered is False and a.pod and a.at:  # a sensor that does not say it may tell of a command
            first.setdefault((_signature(a), a.pod, a.container, a.born), a)
    out: dict[tuple[str, ...], bool] = {}
    for (what, pod, _, _), a in first.items():
        start, longest = (a.start, _START) if a.start else (a.born, _POD_START)
        soon = a.at is not None and start is not None and -_BEFORE <= a.at - start <= longest
        alone = soon and not into.between(pod, start and start - _BEFORE, a.at)
        out[what] = out.get(what, True) and bool(alone)
    return {what for what, so in out.items() if so}


def _by_way_in(alerts: Alerts, log: Log) -> list[Incident]:
    _origins(alerts.held, log)
    into, nodes = _Into(log.went), _Into(e for e in log.went if e.what == "node")
    (whose, unclear), habits = _whose(alerts.put, into), _habits(alerts.held, into)
    boxes: dict[tuple[Pod, str], dict[leftbehind.Login, Entry]] = defaultdict(dict)
    for e in log.went:
        if e.what == "ephemeralcontainers":
            for name in e.names:
                boxes[e.pod, name][e.login] = e
    held: dict[tuple[Any, ...], Incident] = {}
    for n, a in enumerate(alerts.held):
        if not n % 1024:
            limits.check_time("looking for the way in of each alert", evidence=True)
        by = whose.get((a.pod, a.top)) if a.top and a.entered is not False else None
        box = boxes.get((a.pod, a.name), {}) if a.pod and a.name else {}
        if by is None and len(box) == 1 and a.entered is not True:  # a container that he put there
            by = next(iter(box.values()))
        what, made = _signature(a), a.made and (a.made.user, a.made.source)
        if by is not None:
            one = held.setdefault(("login", by.login), Incident("login", [], a.pod))
            if by not in one.went:
                one.went.append(by)
        elif what in habits and not box:
            one = held.setdefault(("habit", what[:2], made), Incident("habit", [], a.pod))
        else:
            kind = (
                "entered" if a.entered or (a.pod, a.top) in unclear else "inside" if a.entered is False else "unknown"
            )
            one = held.setdefault((kind, a.pod or a.node or a.container, made), Incident(kind, [], a.pod))
            one.unclear = one.unclear or (a.pod, a.top) in unclear
            for x in [*box.values(), *into.near(one, a.pod, a.at), *nodes.near(one, ("", a.node), a.at)]:
                if kind != "inside" or x.what != "exec":  # a command in a pod is no part of its program
                    one.was_there(x)
        one.alerts.append(a)
        if by is None and one.made is None:
            one.made = a.made
    return list(held.values())


def _join(into: Incident, one: Incident, why: str) -> None:
    into.parts += [one, *one.parts]
    into.alerts += one.alerts
    into.joined += [why, *one.joined]
    into.maybe += one.maybe
    into.beside = {**one.beside, **into.beside}


def _trail(i: Incident, log: Log) -> leftbehind.Trail | None:
    first = i.first
    if first is None or (i.kind != "login" and i.pod is None):
        return None
    who = [i.went[0].login] if i.kind == "login" else [
        leftbehind.Login("pod", _name(p)) for p in i.pods if p in log.acted]  # fmt: skip
    # Both of a login's times are the API server's, and what it made before is told as such.
    since = min(e.at for e in i.went) if i.kind == "login" else first - _BEFORE
    return leftbehind.follow(who, lambda: log.lines, since)


def _his(t: leftbehind.Trail, e: Entry, slack: timedelta = _BEFORE) -> tuple[leftbehind.Login, leftbehind._Got] | None:
    """The login of a trail with which something was asked for."""
    asked = [e.login, leftbehind.Login("user", e.user, e.source), leftbehind.Login("user", e.user)]
    if e.of:
        asked += [leftbehind.Login("pod", _name(e.of)), *leftbehind._Names(t.logins).of(*e.of)]
    for secret in e.secrets:
        ns = secret.partition("/")[0]
        asked += [leftbehind.Login("secret", secret), leftbehind.Login("secrets", ns), leftbehind.Login("secrets", "*")]
    for login in asked:
        for got in t.logins.get(login, ()):
            if got.since is None or e.at >= got.since - slack:
                return login, got
    return None


def _took_token(i: Incident, pod: str) -> bool:
    """Whether an alert shows that the token of a pod was read there."""
    return any(
        _name(a.pod) == pod and re.search(r"serviceaccount|\btoken\b", f"{a.line} {a.touched}") for a in i.alerts
    )


def _reaches(t: leftbehind.Trail, root: Incident, one: Incident, log: Log) -> tuple[str, bool] | None:
    """Why an incident comes from a trail, and whether that is sure."""
    if one.kind == "login":
        for e in one.went:
            if (his := _his(t, e)) is None:
                continue
            login, got = his
            how = f", which {got.by} got: it {got.how}" if got.by else ""
            sure = got.sure
            if not sure and login.kind == "pod" and e.of:
                # Whoever was in a pod could use its token. That he did is shown where he read it and it did nothing
                # before.
                sure = (
                    _took_token(root, login.what) and got.since is not None and log.acted[e.of] >= got.since - _BEFORE
                )
            return f"{_name(e.pod)} was entered with {login}{how}", sure
        return None
    past = one.kind == "entered"  # somebody went into it on its node, and that may be anybody
    if one.made:
        # What a login made before it went in somewhere is told apart from this.
        if (his := _his(t, one.made, timedelta())) is None:
            return None
        return f"{one.made.who} {one.made.what} {_name(one.made.pod)}", his[1].sure and not past
    for a in one.alerts:  # a pod whose workload got its name from the API server
        for login in leftbehind._Names(t.logins).of(*a.pod) if a.pod else ():
            got = t.logins[login][0]
            if got.since and a.born and a.born >= got.since - _BEFORE:
                return f"pod {_name(a.pod)} is of {login.what}, which {got.by} made", got.sure and not past
    return None


@dataclass
class Found:
    """The incidents, the first one first; the log; and how many were not followed."""

    incidents: list[Incident]
    log: Log
    left: int = 0


def join(alerts: Alerts, lines: Iterable[str] | None) -> Found:
    log = read_log(lines) if lines is not None else Log()
    held = _by_way_in(alerts, log)
    alike: dict[tuple[Any, ...], Incident] = {}
    out: list[Incident] = []
    for i in held:  # what each pod of a workload does by itself
        what = tuple(sorted({_signature(a) for a in i.alerts}))
        alone = i.kind in ("inside", "unknown") and i.pod and not i.beside
        same = alike.setdefault((i.kind, i.made and (i.made.user, i.made.source), what), i) if alone else i
        if same is i:
            out.append(i)
        else:
            _join(same, i, f"{_name(i.pod)} is another pod of it and does the same")
    out.sort(key=lambda i: i.first.timestamp() if i.first else float("inf"))
    left = followed = 0
    gone: set[int] = set()
    begun = time.monotonic()
    for n, i in enumerate(out):
        # Of a pod whose token did nothing that leads on, nothing can come.
        if id(i) in gone or not log.lines or (i.kind != "login" and not log.acted.keys() & set(i.pods)):
            continue
        if followed >= MAX_FOLLOWED or time.monotonic() - begun > _FOLLOWS:
            left += 1
            continue
        followed += 1
        trail = _trail(i, log)
        for one in out[n + 1 :] if trail else ():
            found = _reaches(trail, i, one, log) if trail and id(one) not in gone else None
            if found is None:
                continue
            why, sure = found
            if sure:
                gone.add(id(one))
                i.on = True
                _join(i, one, why)
            else:
                i.perhaps(f"{why}, and somebody else may use that too")
    kept = [i for i in out if id(i) not in gone]
    by = {e.login: i for i in kept for e in i.went}
    for i in kept:  # somebody who made a pod first, and went into another one then
        if i.made and (his := by.get(i.made.login)) and his is not i:
            his.perhaps(
                f"he {i.made.what} {_name(i.made.pod)} before, {leftbehind._said(i.made.at)}, which has alerts too"
            )
    return Found(kept, log, left)


# ------------------------------------------------------------------------------------------------------ the report

_LIMITS = [
    "It joins what a sensor told. Where no rule fired, there is no alert to join: see posture left-behind for all that "
    "a login did.",
    "What went past the API server, such as a shell on the node or a connection from pod to pod, joins nothing here.",
    "Whether the program of a container was taken over or does this by itself is not told apart.",
]


def _title(i: Incident, log: Log) -> str:
    where = _workload(i.alerts[0])
    if i.kind == "login":
        return f"{i.went[0].who} went into {_name(i.went[0].pod)}"
    if i.kind == "entered" and i.unclear:
        return f"somebody went into {_name(i.pod)}, and it may have been more than one"
    if i.kind == "entered":
        return f"somebody went into {_name(i.pod)}, and no request that is given says who"
    made = f", which {i.made.who} {i.made.what}," if i.made else ""
    if i.on:
        return f"it began in {where}{made} and went on from there"
    if i.kind == "habit":
        return f"{where}{made} does this since it was started"
    if i.kind == "inside":
        return f"the program of {where}{made} does this"
    return f"alerts in {where}{made} that do not say how it came to them"


def _story(i: Incident, log: Log) -> list[Obj]:
    out: list[tuple[float, Obj]] = []
    held: dict[tuple[Any, ...], Obj] = {}
    for one in (i, *i.parts):
        for e in one.went:
            out.append((e.at.timestamp(), {"time": leftbehind._said(e.at), "what": f"{e.who} {e.did}"}))
        if one.made:
            said = f"{one.made.who} {one.made.what} {_name(one.made.pod)}"
            out.append((one.made.at.timestamp(), {"time": leftbehind._said(one.made.at), "what": said}))
    for a in i.alerts:
        key = a.rule, a.pod, a.name, a.line, a.touched
        if key not in held:
            of = f" ({a.touched[:_TEXT]})" if a.touched else ""
            where = _name(a.pod) if a.pod else _workload(a)
            held[key] = {"time": leftbehind._said(a.at), "count": 0,
                         "what": f"{a.rule} in {where}: {a.line[:_TEXT]}{of}"}  # fmt: skip
            out.append((a.at.timestamp() if a.at else 0.0, held[key]))
        held[key]["count"] += 1
    return [x for _, x in sorted(out, key=lambda x: x[0])]


def _key(i: Incident, log: Log) -> str:
    """What is accepted. Of somebody who went in, or may have, it is each time and each thing, so that another time or
    another thing comes up. Of a program it is each thing that it does and touches and who made it so, each with a part
    of its own: a day on which it does less of it is no other."""
    made = i.made.user if i.made else ""
    # What the runtime started in a container may be somebody's command, where the sensor does not say.
    lasting = i.kind in ("habit", "inside") or (i.kind == "unknown" and all(a.entry is None for a in i.alerts))
    if lasting and not i.on and not i.maybe and not i.beside:
        does = sorted({_part(made, *_signature(a)) for a in i.alerts})
        return f"does={','.join(does)}" if len(does) <= 20 else f"does={_part(*does)}"
    parts = {str((*_signature(a), str(a.at), _name(a.pod))) for a in i.alerts} | set(i.perhapses)
    parts |= {str((e.at, e.user, e.source, e.pod, e.what, e.command)) for one in (i, *i.parts) for e in one.went}
    return f"incident={_digest(i.kind, made, *sorted(parts))}"


def _part(*what: str) -> str:
    """Long enough that nobody finds another thing that has the same."""
    return hashlib.sha256(json.dumps(what).encode()).hexdigest()[:24]


def _taken(findings: Iterable[Obj], accepted: Iterable[str]) -> list[str]:
    """What is accepted of what is there. A program is accepted when each thing is that it does. One that did nothing
    today and a visit that is in no file any more are no mistake."""
    asked = {str(x) for x in accepted}
    does = {part for x in asked if x.startswith("does=") for part in x.removeprefix("does=").split(",")}
    here = {f["acceptAs"] for f in findings}
    out = {k for k in here if k.startswith("does=") and set(k.removeprefix("does=").split(",")) <= does}
    return sorted(out | {x for x in asked if x in here or not x.startswith(("does=", "incident="))})


def _covered(times: Sequence[datetime], log: accounts._Log) -> int:
    """How many of these times the log does not reach."""
    held = log.stretches()
    return sum(not any(start - _EDGE <= t <= end + _EDGE for start, end in held) for t in times)


def report(alerts: Alerts, found: Found, accepted: Iterable[str] = ()) -> Obj:
    findings: list[Obj] = []
    opened: list[Obj] = []
    log = found.log
    for i in found.incidents:
        worst = min((_ORDER.index(a.level) for a in i.alerts), default=2)
        severity = _ORDER[worst]
        if i.on or i.kind == "entered" or len(i.pods) > 1 < len(i.went) or any(e.of for e in i.went):
            severity = "high"
        elif i.kind == "habit":  # what is new here has somebody who made it
            severity = "medium" if i.made else "low"
        last = max((a.at for a in i.alerts if a.at), default=None)
        who = i.went[0].credential or i.went[0].user if i.kind == "login" else ""
        many = f" in {_count(len(i.pods), 'pod')}" if len(i.pods) > 1 else ""
        findings.append({
            "id": "incident", "severity": severity,
            "title": f"{_title(i, log)}: {_count(len(i.alerts), 'alert')}{many}",
            "objects": [_name(p) for p in i.pods], "from": leftbehind._said(i.first), "to": leftbehind._said(last),
            "alerts": len(i.alerts), "way": i.kind, "why": list(dict.fromkeys(i.joined)),
            "maybe": i.perhapses[:_BESIDE], "more": max(0, len(i.perhapses) - _BESIDE), "story": _story(i, log),
            "next": f"kube-noob posture left-behind --who {shlex.quote(who)} --audit-log ..." if who else "",
            "acceptAs": _key(i, log)})  # fmt: skip
    if not alerts.held:
        opened.append({"what": "the files hold no alert: that is no quiet sensor"})
    if alerts.unread:
        n = len(alerts.unread)
        opened.append({"what": f"{_count(n, 'line')} of the alerts cannot be read as Falco's or Tetragon's",
                       "acceptAs": f"lines={_digest(*sorted(alerts.unread))}"})  # fmt: skip
    if alerts.more:
        opened.append({"what": f"{alerts.more} alerts after the first {MAX_ALERTS} are not looked at"})
    if alerts.lost:
        opened.append({"what": f"the sensor lost events: {'; '.join(alerts.lost[:3])}",
                       "acceptAs": f"lost={_digest(*alerts.lost)}"})  # fmt: skip
    if none := [a for a in alerts.held if a.pod is None]:
        opened.append({"what": f"{_count(len(none), 'alert')} of no pod: on a node itself, or its sensor did not say",
                       "acceptAs": f"no-pod={_digest(*(f'{a.at} {a.node} {a.line}' for a in none))}"})  # fmt: skip
    if late := [a for a in alerts.held if a.at is None]:
        opened.append({"what": f"{_count(len(late), 'alert')} without a time: who was there then is not known",
                       "acceptAs": f"no-time={_digest(*(f'{a.pod} {a.rule} {a.line}' for a in late))}"})  # fmt: skip
    held = log.held
    if held is None:
        opened.append({"what": "who went into which pod is not known: give the API server's log with --audit-log"})
    elif not held.events:
        opened.append({"what": "the audit log holds no event"})
    else:
        if held.unread:
            opened.append({"what": f"{_count(held.unread, 'line')} of the audit log cannot be read",
                           "acceptAs": f"audit-lines={held.unread}"})  # fmt: skip
        times = [a.at for a in alerts.held if a.at]
        if n := _covered(times, held):
            opened.append({"what": f"the audit log does not reach {_count(n, 'alert')}: it has nothing from that time",
                           "acceptAs": f"not-covered={_digest(n, *map(str, times))}"})  # fmt: skip
        if not log.went and any(a.entered is not False for a in alerts.held):
            opened.append({"what": "the audit log has nobody who went into a pod: does the policy keep pods/exec?",
                           "acceptAs": "nobody-went-in"})  # fmt: skip
    if found.left:
        opened.append({"what": f"{found.left} of the incidents were not followed through the log, for the time it "
                       "takes: some of them may belong together"})  # fmt: skip
    return _answer(findings, opened, _taken(findings, accepted), {"alerts": len(alerts.held), "limits": _LIMITS})


def text(r: Obj) -> str:
    n = len(r["findings"])
    lines = [f"kube-noob posture incidents: {r['verdict']}",
             f"  {_count(r['alerts'], 'alert')}, {_count(n, 'incident')}"]  # fmt: skip
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        if f["accepted"]:
            continue
        lines.append(f"    from {f['from']} to {f['to']}")
        for x in f["story"][:_SHOWN]:
            again = f" ({x['count']} times)" if x.get("count", 1) > 1 else ""
            lines.append(f"    {x['time']} {x['what']}{again}")
        lines += [f"    and {len(f['story']) - _SHOWN} more, in --format json"] if len(f["story"]) > _SHOWN else []
        lines += [f"  one incident, because {w}" for w in f["why"][:_SHOWN]]
        lines += [f"  maybe: {w}" for w in f["maybe"][:_SHOWN]]
        more = len(f["maybe"]) - _SHOWN + f["more"]
        lines += [f"  and {more} more that are only likely, in --format json"] if more > 0 else []
        lines += [f"  what else was done with it: {f['next']}"] if f["next"] else []
        lines.append(f"  looked into and fine? --accept {f['acceptAs']}")
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {x['acceptAs']}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
