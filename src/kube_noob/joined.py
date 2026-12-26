"""``kube-noob posture incidents``: which alerts of a sensor are one incident, and who began it (G687).

A sensor writes a line for each process, and one intruder makes twenty of them in four pods. What joins them is not in
the sensor's file: it knows processes, and not who had them started. The API server's audit log knows that. So each
alert is followed to its way in: the request that started its process, or the program of the container itself. Then
the audit log is followed from there (as `posture left-behind` does): with the login that began it, the tokens it
could read and the pods it made. Alerts at the end of one such trail are one incident.

Nothing is dropped and nothing is guessed by time alone: what is only likely is said to be, and an alert that nothing
joins stays an incident of its own.
"""

from __future__ import annotations

import re
import shlex
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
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
#: How long after a command in a pod an alert there may still be of it, where the sensor does not say
_STAYS = timedelta(minutes=30)
_RUNTIMES = re.compile(r"(?:runc|crun|conmon|containerd-shim.*|dockerd|docker-containe.*|crio.*)")
_PRIORITIES = {"emergency": "high", "alert": "high", "critical": "high", "error": "high", "warning": "medium"}
_KINDS = ("process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm", "process_usdt")
MAX_ALERTS, MAX_FOLLOWED = 200_000, 40
_SHOWN, _TEXT = 8, 300
_ACCOUNT = "system:serviceaccount:"


@dataclass
class Process:
    """A process as Tetragon tells of it."""

    at: datetime | None
    pod: Pod | None
    container: str
    line: tuple[str, str]
    parent: str
    #: False: the runtime put it into a container that was there already, as `kubectl exec` has it done
    first: bool | None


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
    #: Whether somebody had it started in a running container: yes, no, or not known
    entered: bool | None = None
    workload: str = ""
    #: When its container was started
    start: datetime | None = None


@dataclass
class Alerts:
    held: list[Alert] = field(default_factory=list)
    unread: int = 0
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
    return Process(runtime._time(p.get("start_time")), _pod(p), _str(_pick(p, "pod", "container", "id")),
                   (_str(p.get("binary")), _str(p.get("arguments"))), _str(p.get("parent_exec_id")),
                   first if isinstance(first, bool) else None)  # fmt: skip


def _top(number: str, known: dict[str, Process]) -> Process | None:
    """The first process of this one's line that is in the container: what the runtime started there."""
    here = known.get(number)
    seen = set()
    while here is not None and here.parent not in seen:
        seen.add(here.parent)
        above = known.get(here.parent)
        if above is None or above.container != here.container or not above.container or _is_init(above):
            return here
        here = above
    return here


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
        if not isinstance(body, dict):
            out.unread += 1
            continue
        kind = next((k for k in ("process_exec", *_KINDS) if isinstance(body.get(k), dict)), "")
        alert, number = None, ""
        if kind:
            event = body[kind]
            for p in (event.get("parent"), event.get("process")):
                if isinstance(p, dict) and (n := _str(p.get("exec_id"))):
                    known.setdefault(n, _process(p))
            p = event.get("process")
            if kind == "process_exec":
                continue
            if not isinstance(p, dict):
                out.unread += 1
                continue
            rule = _str(event.get("policy_name")) or _str(event.get("function_name")) or kind
            alert = Alert(runtime._time(body.get("time")), rule, "medium", _pod(p),
                          _str(_pick(p, "pod", "container", "id")), _str(body.get("node_name")),
                          f"{_str(p.get('binary'))} {_str(p.get('arguments'))}".strip())  # fmt: skip
            alert.workload = _str(_pick(p, "pod", "workload"))
            alert.start = runtime._time(_pick(p, "pod", "container", "start_time"))
            number = _str(p.get("exec_id"))
        elif isinstance(fields := body.get("output_fields"), dict) and isinstance(body.get("rule"), str):
            alert = _falco(body, fields, out)
            if alert is None:
                continue
        elif any(k in body for k in ("process_exit", "process_loader", "rate_limit_info", "process_throttle", "test")):
            continue
        else:
            out.unread += 1
            continue
        if len(out.held) >= MAX_ALERTS:
            out.more += 1
            continue
        out.held.append(alert)
        if number:
            late.append((alert, number))
    for alert, number in late:
        if (top := _top(number, known)) is not None:
            alert.entry, alert.began = top.line, top.at
            alert.entered = None if top.first is None else not top.first
    where = {a.container: (a.pod, a.workload) for a in out.held if a.container and a.pod}
    for a in out.held:
        if a.pod is None and a.container in where:
            a.pod, a.workload = where[a.container]
    out.held.sort(key=lambda a: (a.at is None, a.at.timestamp() if a.at else 0.0))
    return out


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
    a = Alert(runtime._time(body.get("time")), rule, _PRIORITIES.get(_str(body.get("priority")).lower(), "low"),
              (ns, pod) if ns and pod and "<NA>" not in (ns, pod) else None, _str(fields.get("container.id")),
              _str(body.get("hostname")), line)  # fmt: skip
    a.began = a.at
    if parent and _RUNTIMES.fullmatch(parent):  # it is what the runtime started: a command, or the container's own
        first, _, rest = line.partition(" ")
        a.entry = first, rest
    return a


# ------------------------------------------------------------------------------------------------------ the way in


@dataclass
class Entry:
    """A command that somebody had run in a pod, through the API server."""

    at: datetime
    pod: Pod
    command: str
    user: str
    source: str
    credential: str
    #: The pod whose token it was, if it was one
    of: Pod | None
    what: str

    @property
    def login(self) -> leftbehind.Login:
        if self.credential:
            return leftbehind.Login("token", self.credential)
        return leftbehind.Login("user", self.user, self.source)

    @property
    def who(self) -> str:
        whose = f" with the token of pod {'/'.join(self.of)}" if self.of else ""
        return f"{self.user}{whose}" + (f" from {self.source}" if self.source else "")


def entries(lines: Iterable[str]) -> tuple[list[Entry], dict[Pod, datetime], set[Pod], accounts._Log]:
    """Who went into which pod, when each pod was made, and with whose token something was done that leads on."""
    out: dict[tuple[str, str], Entry] = {}
    born: dict[Pod, datetime] = {}
    acted: set[Pod] = set()

    def each(e: runtime.Event, item: Obj) -> None:
        when = leftbehind._when(e, item)
        if e.token[1] and (e.sub or e.resource == "secrets" or e.verb not in ("get", "list", "watch")):
            acted.add(((e.authenticated or e.user).removeprefix(_ACCOUNT).partition(":")[0], e.token[1]))
        if (e.group, e.resource) != ("", "pods") or not when or e.refused or item.get("stage") == "RequestReceived":
            return
        name = leftbehind._name(e, item)
        if e.verb == "create" and e.sub in ("", "binding") and name:
            born[e.ns, name] = min(when, born.get((e.ns, name), when))
        if e.sub not in ("exec", "attach", "ephemeralcontainers") or not name:
            return
        words = [v for k, v in parse_qsl(e.uri.partition("?")[2]) if k == "command"] if e.sub == "exec" else []
        who = e.authenticated or e.user
        ns = who.removeprefix(_ACCOUNT).partition(":")[0]
        out.setdefault(e.request, Entry(
            when, (e.ns, name), _command(" ".join(words)), who, e.source, leftbehind._token(item),
            (ns, e.token[1]) if e.token[1] and who.startswith(_ACCOUNT) else None, e.sub))  # fmt: skip

    log = accounts.read_log(limits.timed_lines(lines, "reading who went into which pod"), each)
    return sorted(out.values(), key=lambda x: x.at), born, acted, log


def _matches(a: Alert, e: Entry) -> bool:
    """Whether a process is the command of a request: the same words, started right after it."""
    if a.entry is None or a.began is None or e.what != "exec" or a.pod != e.pod:
        return False
    if not e.at - _BEFORE <= a.began <= e.at + _AFTER:
        return False
    first, _, rest = e.command.partition(" ")
    return first.rpartition("/")[2] == a.entry[0].rpartition("/")[2] and rest == _command(a.entry[1])


# --------------------------------------------------------------------------------------------------- the incidents


@dataclass
class Incident:
    """The alerts of one way in, and after they are joined those of everything that came from it."""

    kind: str  # login: somebody went in. entered: somebody did, and no request says who. inside: the program there
    alerts: list[Alert]
    entry: Entry | None = None
    pod: Pod | None = None
    #: Every command that somebody had run there, and what it started
    went: dict[str, Entry] = field(default_factory=dict)
    #: Why others are in it
    joined: list[str] = field(default_factory=list)
    maybe: list[str] = field(default_factory=list)
    parts: list[Incident] = field(default_factory=list)

    @property
    def first(self) -> datetime | None:
        times = [t for a in self.alerts for t in (a.at,) if t] + ([self.entry.at] if self.entry else [])
        return min(times, default=None)

    @property
    def pods(self) -> list[Pod]:
        return list(dict.fromkeys(a.pod for a in self.alerts if a.pod))


def _by_way_in(alerts: Sequence[Alert], went: Sequence[Entry]) -> list[Incident]:
    """One for each login that went in, and for each pod where nobody did."""
    into: dict[Pod, list[Entry]] = defaultdict(list)
    for e in went:
        into[e.pod].append(e)
    logins: dict[leftbehind.Login, Incident] = {}
    others: dict[tuple[str, Any], Incident] = {}
    for a in alerts:
        found = [e for e in into.get(a.pod, ()) if _matches(a, e)] if a.pod and a.entered is not False else []
        who = {e.login for e in found}
        if len(who) == 1:
            one = logins.setdefault(found[-1].login, Incident("login", [], found[-1], a.pod))
            one.alerts.append(a)
            one.went[f"{found[-1].at} {found[-1].pod} {found[-1].command}"] = found[-1]
            continue
        kind = "entered" if a.entered or who else "inside" if a.entered is False or a.entry else "unknown"
        held = others.setdefault((kind, a.pod or a.container or a.node), Incident(kind, [], None, a.pod))
        held.alerts.append(a)
        near = [e for e in into[a.pod] if a.at and e.at - _BEFORE <= a.at] if kind != "inside" and a.pod in into else []
        for e in {x.login: x for x in near}.values():
            said = f"{e.who} went into {'/'.join(e.pod)} at {leftbehind._said(e.at)}, and the alert does not say more"
            if said not in held.maybe and len(held.maybe) < _SHOWN:
                held.maybe.append(said)
    return [*logins.values(), *others.values()]


def _workload(a: Alert) -> str:
    if a.pod is None:
        return a.node or a.container[:12]
    name = a.workload or re.sub(
        r"(-[bcdfghjklmnpqrstvwxz2456789]{8,10})?-[bcdfghjklmnpqrstvwxz2456789]{5}$", "", a.pod[1]
    )
    return f"{a.pod[0]}/{name}"


def _on(i: Incident) -> bool:
    """Whether somebody went in from here."""
    return any(p.kind != "inside" for p in i.parts)


def _has_way_in(i: Incident) -> bool:
    return i.kind != "inside" or _on(i)


def _signature(i: Incident) -> tuple[Any, ...]:
    """What a workload does by itself: the same in each of its pods."""
    return i.kind, *sorted({(_workload(a), a.rule, a.line, a.entry) for a in i.alerts}, key=str)


def _join(into: Incident, one: Incident, why: str) -> None:
    into.parts += [one, *one.parts]
    into.alerts += one.alerts
    into.joined.append(why)
    into.joined += one.joined
    into.maybe += one.maybe


def _name(pod: Pod | None) -> str:
    return "/".join(pod) if pod else "no pod that it names"


def _trail(i: Incident, lines: Callable[[], Iterable[str]]) -> leftbehind.Trail | None:
    first = i.first
    if first is None or (i.kind != "login" and i.pod is None):
        return None
    login = i.entry.login if i.entry else leftbehind.Login("pod", _name(i.pod))
    # Both of a login's times are the API server's, and what it made before has nothing to do with this.
    return leftbehind.follow([login], lines, i.entry.at if i.entry else first - _BEFORE)


def _his(t: leftbehind.Trail, e: Entry) -> tuple[leftbehind.Login, leftbehind._Got] | None:
    """The login of a trail with which somebody went into a pod."""
    asked = [e.login, leftbehind.Login("user", e.user, e.source), leftbehind.Login("user", e.user)]
    if e.of:
        asked += [leftbehind.Login("pod", _name(e.of)), *leftbehind._Names(t.logins).of(*e.of)]
    for login in asked:
        for got in t.logins.get(login, ()):
            if got.since is None or e.at >= got.since - _BEFORE:
                return login, got
    return None


def _reaches(t: leftbehind.Trail, one: Incident, born: dict[Pod, datetime]) -> tuple[str, bool] | None:
    """Why an incident comes from a trail, and whether that is sure."""
    if one.entry:
        if (his := _his(t, one.entry)) is None:
            return None
        login, got = his
        how = f", which {got.by} got: it {got.how}" if got.by else ""
        # Whoever ran a command in a pod had its token, and a program seldom goes into other pods with it.
        return f"{_name(one.entry.pod)} was entered with {login}{how}", got.sure or login.kind in ("pod", "pods")
    if one.kind == "unknown":  # the alert does not say how it came to it, and he was in there
        for a in one.alerts:
            deed = t.entered.get(a.pod) if a.pod else None
            if deed is None or not (a.at and deed.when and deed.last):
                return None
            if not deed.when - _BEFORE <= a.at <= deed.last + _STAYS:
                return None
        return f"the alerts come after {_name(one.pod)} was entered with {t.entered[one.pod or ('', '')].by}", True
    past = one.kind == "entered"  # somebody went into it on its node, and that may be anybody
    for pod in one.pods:
        thing = t.things.get(("", "pods", *pod))
        if thing is not None and thing.made:
            return f"pod {_name(pod)} was made with {thing.by}", thing.sure and not past
        for login in leftbehind._Names(t.logins).of(*pod):
            got = t.logins[login][0]
            if got.since and pod in born and born[pod] >= got.since - _BEFORE:
                return f"pod {_name(pod)} is of {login.what}, which {got.by} made", got.sure and not past
    return None


@dataclass
class Found:
    """The incidents, the first one first; when each pod was made; the log; and how many were not followed."""

    incidents: list[Incident]
    born: dict[Pod, datetime]
    log: accounts._Log | None
    left: int = 0


def join(alerts: Alerts, lines: Callable[[], Iterable[str]] | None) -> Found:
    went, born, acted, log = entries(lines()) if lines else ([], {}, set(), None)
    held = _by_way_in(alerts.held, went)
    alike: dict[tuple[Any, ...], Incident] = {}
    out: list[Incident] = []
    for i in held:  # what each pod of a workload does by itself
        same = alike.setdefault(_signature(i), i) if i.kind == "inside" and i.pod else i
        if same is i:
            out.append(i)
        else:
            _join(same, i, f"{_name(i.pod)} is another pod of it and does the same")
    out.sort(key=lambda i: i.first.timestamp() if i.first else float("inf"))
    left = followed = 0
    gone: set[int] = set()
    for n, i in enumerate(out):
        if id(i) in gone or not lines:
            continue
        others = [x for x in out[n + 1 :] if id(x) not in gone]
        # Of a pod whose token did nothing that leads on, nothing can come.
        if not others or (i.kind != "login" and i.pod not in acted):
            continue
        if followed >= MAX_FOLLOWED:
            left += 1
            continue
        followed += 1
        trail = _trail(i, lines)
        for one in others if trail else ():
            found = _reaches(trail, one, born) if trail else None
            if found is None:
                continue
            why, sure = found
            if sure:
                gone.add(id(one))
                _join(i, one, why)
            else:
                i.maybe.append(f"{why}, and somebody else may use that too")
    return Found([i for i in out if id(i) not in gone], born, log, left)


def _own_habit(i: Incident, born: dict[Pod, datetime]) -> bool:
    """Something that the program of a container does since it was started."""
    if i.kind != "inside" or not i.pod:
        return False
    first: dict[Pod, Alert] = {}
    for a in i.alerts:
        if a.pod and a.at:
            first.setdefault(a.pod, a)
    return bool(first) and all(
        a.at - a.start <= _START
        if a.at and a.start
        else a.at is not None and p in born and a.at - born[p] <= _POD_START
        for p, a in first.items()
    )


# ------------------------------------------------------------------------------------------------------ the report

_LIMITS = [
    "It joins what a sensor told. Where no rule fired, there is no alert to join: see posture left-behind for all that "
    "a login did.",
    "What went past the API server, such as a shell on the node or a connection from pod to pod, joins nothing here.",
    "Whether the program of a container was taken over or does this by itself is not told apart, unless it does it "
    "since it was started.",
]


def _title(i: Incident, habit: bool) -> str:
    where = _workload(i.alerts[0]) if i.kind == "inside" else _name(i.pod)
    if i.kind == "login" and i.entry:
        return f"{i.entry.who} went into {_name(i.entry.pod)}"
    if i.kind == "entered":
        return f"somebody went into {where}, and no request that is given says who"
    if i.kind == "inside" and _on(i):
        return f"it began in the program of {where} and went on from there"
    if i.kind == "inside":
        return f"the program of {where} does this" + (" since it was started" if habit else " by itself")
    return f"alerts in {where}, and they do not say how it came to them"


def _story(i: Incident) -> list[Obj]:
    out: list[tuple[float, Obj]] = []
    held: dict[tuple[Any, ...], Obj] = {}
    for one in (i, *i.parts):
        for e in one.went.values():
            said = f"{e.who} runs in {_name(e.pod)}: {e.command[:_TEXT]}"
            out.append((e.at.timestamp(), {"time": leftbehind._said(e.at), "what": said}))
    for a in i.alerts:
        key = a.rule, a.pod, a.line
        if key not in held:
            held[key] = {"time": leftbehind._said(a.at), "what": f"{a.rule} in {_name(a.pod)}: {a.line[:_TEXT]}",
                         "count": 0}  # fmt: skip
            out.append((a.at.timestamp() if a.at else 0.0, held[key]))
        held[key]["count"] += 1
    return [x for _, x in sorted(out, key=lambda x: x[0])]


def report(alerts: Alerts, found: Found, accepted: Iterable[str] = ()) -> Obj:
    findings: list[Obj] = []
    opened: list[Obj] = []
    log = found.log
    for i in found.incidents:
        habit = _own_habit(i, found.born)
        worst = min((("high", "medium", "low").index(a.level) for a in i.alerts), default=2)
        wide = i.kind != "inside" and (len(i.pods) > 1 or (i.entry and i.entry.of))
        severity = "low" if habit else ("high", "medium", "low")[worst]
        if wide or i.kind == "entered" or _on(i):
            severity = "high"
        # What a workload does by itself is accepted for good, and what somebody did only for that one time.
        same = _signature(i) if not _has_way_in(i) else (
            i.kind, str(i.first), _name(i.pod), sorted(map(str, i.pods)))  # fmt: skip
        last = max((a.at for a in i.alerts if a.at), default=None)
        who = i.entry.credential if i.entry and i.entry.credential else i.entry.user if i.entry else ""
        findings.append({
            "id": "incident", "severity": severity, "title": f"{_title(i, habit)}: {_count(len(i.alerts), 'alert')}"
            + (f" in {_count(len(i.pods), 'pod')}" if len(i.pods) > 1 else ""),
            "objects": [_name(p) for p in i.pods], "from": leftbehind._said(i.first), "to": leftbehind._said(last),
            "alerts": len(i.alerts), "way": i.kind, "why": list(dict.fromkeys(i.joined)),
            "maybe": list(dict.fromkeys(i.maybe)), "story": _story(i),
            "next": f"kube-noob posture left-behind --who {shlex.quote(who)} --audit-log ..." if who else "",
            "acceptAs": f"incident={_digest(*same)}"})  # fmt: skip
    if not alerts.held:
        opened.append({"what": "the files hold no alert: that is no quiet sensor"})
    if alerts.unread:
        opened.append({"what": f"{_count(alerts.unread, 'line')} of the alerts cannot be read as Falco's or Tetragon's",
                       "acceptAs": f"lines={alerts.unread}"})  # fmt: skip
    if alerts.more:
        opened.append({"what": f"{alerts.more} alerts after the first {MAX_ALERTS} are not looked at"})
    if alerts.lost:
        opened.append({"what": f"the sensor lost events: {'; '.join(alerts.lost[:3])}",
                       "acceptAs": f"lost={_digest(*alerts.lost)}"})  # fmt: skip
    if n := sum(a.pod is None for a in alerts.held):
        opened.append({"what": f"{_count(n, 'alert')} of no pod: on a node itself, or its sensor did not say",
                       "acceptAs": f"no-pod={n}"})  # fmt: skip
    if log is None:
        opened.append({"what": "who went into which pod is not known: give the API server's log with --audit-log"})
    elif not log.events:
        opened.append({"what": "the audit log holds no event"})
    elif log.unread:
        opened.append({"what": f"{_count(log.unread, 'line')} of the audit log cannot be read",
                       "acceptAs": f"audit-lines={log.unread}"})  # fmt: skip
    if found.left:
        opened.append({"what": f"{found.left} of the incidents were not followed through the log: only the first "
                       f"{MAX_FOLLOWED} are"})  # fmt: skip
    out = _answer(findings, opened, accepted, {"alerts": len(alerts.held), "limits": _LIMITS})
    return out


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
