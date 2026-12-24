"""Changes an account made that no command of the agent accounts for (G627).

The hooks of `hook install --prove` write down each command an agent runs that can change a cluster: when it began and
ended, its tool and verb, and the objects it names. The API server's audit log says what the account really asked for.
This joins the two. A write with no command around it came from somewhere else: another terminal, a process left
running, an agent without the hook.

A write belongs to a command only when the command names that very object, asks that of it, once, with its own client,
and is known to have run to its end. Anything less fits it by its tool and time and settles nothing.

The audit log names a credential and not who holds it. With an account that people use too, the honest reading of
"nobody's command" is "somebody with this credential", so an agent needs an account of its own.
"""

from __future__ import annotations

import bisect
import datetime as dt
import heapq
import itertools
import os
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.errors import ConfigError
from kube_noob.receipt import canonical

Obj = dict[str, Any]
Key = tuple[str, str, str, str, str, str]  # group, resource, subresource, namespace, name, verb

BEGAN, ENDED = "began", "ended"
COMMANDS = "commands.jsonl"
#: What a name in Kubernetes can look like, those of RBAC included. Nothing else is written down as one.
PLAIN = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.:_-]{0,251}[A-Za-z0-9])?\Z")
WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
#: Asked with `create`, and nothing is stored.
_QUESTIONS = frozenset({
    "selfsubjectaccessreviews", "subjectaccessreviews", "localsubjectaccessreviews", "selfsubjectrulesreviews",
    "selfsubjectreviews", "tokenreviews",
})  # fmt: skip
#: Going into a container, or past the API server to a node. A client may open these with `get`.
_ENTERS = frozenset({"exec", "attach", "portforward"})
#: Where the API server listens to `dryRun` in the address. A delete with a body and the subresources that connect or
#: mint a token do not, so for them it says nothing.
_DRY = frozenset({"create", "update", "patch"})
_NEVER_DRY = _ENTERS | {"proxy", "token"}
_KUBECTL = re.compile(r"kubectl[-_.]?v?[\d.]*\Z")
#: The groups a component reports its events in. Another API may have a resource of that name.
_EVENTS = frozenset({"", "events.k8s.io"})
#: Commands that ask for nothing when the object is already as they want it.
_MAY_ASK_NOTHING = frozenset({"kubectl apply", "kubectl set"})
#: How long a command whose end was never written down may have run.
UNENDED = dt.timedelta(hours=2)
#: How far from a command that names the object a write still says that the two clocks disagree.
NEAR = dt.timedelta(minutes=10)
MAX_ROWS = 50


# -- what the hooks write down --------------------------------------------------------------------------------------


def write_down(folder: Path, said: Obj) -> None:
    """One line at the end of a file of its own, readable by its owner. It is not read here, so it stays quick however
    long it gets, and two sessions can write at once."""
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(folder / COMMANDS, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        # A newline before it too: a line that was cut off, by a full disk say, must not take this one with it.
        os.write(fd, ("\n" + canonical(said) + "\n").encode())
    finally:
        os.close(fd)


@dataclass
class Command:
    """One command of an agent, as the hooks wrote it down."""

    began: dt.datetime
    ended: dt.datetime | None
    kind: str  # its tool and verb, or "" when it is not one that says what it changes
    names: set[Key]
    cluster: str = ""
    failed: bool = False
    found: int = 0  # writes that are of this command

    @property
    def tools(self) -> set[str]:
        return {k.split(" ")[0].lower() for k in self.kind.split(", ") if k}

    @property
    def until(self) -> dt.datetime:
        return self.ended or self.began + UNENDED


class Record(list[Command]):
    """The commands that were written down, and how many lines were not readable as one."""

    unread: int = 0


def commands(folder: Path) -> Record:
    try:
        text = (folder / COMMANDS).read_text(encoding="utf-8")
    except FileNotFoundError:
        return Record()
    except (OSError, UnicodeError) as exc:
        raise ConfigError("what the hooks wrote down could not be read") from exc
    return parse(text)


def parse(text: str) -> Record:
    """The commands of a record. A line that is not an entry is counted, and nothing is a pass while there is one."""
    running: dict[str, Command] = {}
    done: list[Command] = []
    unread = 0
    for line in filter(str.strip, text.split("\n")):
        try:
            e = sanitize.loads_bounded(line, 16)
            at = _when(e["at"])
            mark = e["call"] or e["line"]
            if not isinstance(mark, str) or e["what"] not in {BEGAN, ENDED}:
                raise ValueError
            if e["what"] == BEGAN:
                if mark in running:
                    done.append(running.pop(mark))
                if not isinstance(e["kind"], str) or not isinstance(e["cluster"], str):
                    raise ValueError
                running[mark] = Command(at, None, e["kind"], set(_keys(e["names"])), e["cluster"])
            elif (c := running.pop(mark, None)) is not None:
                c.ended, c.failed = max(at, c.began), e["failed"] is True
                done.append(c)
        except (ValueError, KeyError, TypeError, OverflowError):
            unread += 1
    out = Record(sorted([*done, *running.values()], key=lambda c: c.began))
    out.unread = unread
    return out


def _keys(names: list[Obj]) -> Iterable[Key]:
    for n in names:
        parts = [n["group"], n["resource"], n["namespace"], n["name"]]
        for sub, verb in n["asks"]:
            if not all(isinstance(x, str) for x in (*parts, sub, verb)):
                raise ValueError
            yield parts[0], parts[1], sub, parts[2], parts[3], verb


def _when(value: Any) -> dt.datetime:
    when = dt.datetime.fromisoformat(value)
    if when.tzinfo is None or not 1971 < when.year < 9000:
        raise ValueError
    return when.astimezone(dt.UTC)


def plural(kind: str) -> str:
    """The resource of a kind, as the API names them: Ingress, ingresses; NetworkPolicy, networkpolicies."""
    k = kind.lower()
    if k.endswith(("s", "x", "ch")):
        return k if k == "endpoints" else f"{k}es"
    return f"{k[:-1]}ies" if k.endswith("y") and k[-2:-1] not in "aeiou" else f"{k}s"


# -- the audit log --------------------------------------------------------------------------------------------------


@dataclass
class Write:
    """One request that changed something, or tried to."""

    when: dt.datetime
    verb: str
    group: str
    resource: str
    sub: str
    ns: str
    name: str
    users: frozenset[str]  # who asked, and whom it was done as
    agent: str  # the client, by the first word of its user agent
    refused: bool

    @property
    def what(self) -> str:
        where = "/".join(x for x in (self.ns, self.name) if x)
        kind = self.resource + (f"/{self.sub}" if self.sub else "")
        return f"{self.verb} {kind} {where}".strip()

    @property
    def key(self) -> Key:
        return self.group, self.resource, self.sub, self.ns, self.name, self.verb

    @property
    def tool(self) -> str:
        """kubectl names itself by the file it was started from: kubectl.exe, kubectl1.35."""
        name = self.agent.lower().removesuffix(".exe")
        return "kubectl" if _KUBECTL.match(name) else name


@dataclass
class Log:
    writes: list[Write] = field(default_factory=list)
    unanswered: Counter[str] = field(default_factory=Counter)  # changes asked for whose answer is not there, by user
    first: dt.datetime | None = None
    last: dt.datetime | None = None
    events: int = 0
    unread: int = 0

    @property
    def users(self) -> Counter[str]:
        return Counter(u for w in self.writes for u in w.users)


def _changes(e: Any) -> bool:
    if e.resource in _QUESTIONS or (e.resource == "events" and e.group in _EVENTS and e.verb in _DRY):
        return False
    if e.dry_run and e.verb in _DRY and e.sub not in _NEVER_DRY:
        return False
    if e.sub in _ENTERS or (e.resource == "nodes" and e.sub == "proxy"):
        return True
    return e.verb in WRITES


def read(lines: Iterable[str]) -> Log:
    """Every write in an audit log, one event a line, in any of the wrappings `posture contain` reads."""
    from kube_noob.containment import runtime

    log = Log()
    seen: set[Any] = set()
    asked_for: dict[Any, frozenset[str]] = {}
    answered: set[Any] = set()
    for line in lines:
        text = line.strip()
        if not text:
            continue
        start = text.find("{")
        try:
            body = sanitize.loads_bounded(text[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            body = None
        for item in runtime._unwrapped(body):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str) or "auditID" not in item:
                log.unread += 1
                continue
            e = runtime._event(item)
            log.events += 1
            # When it came in, and not when it was answered: an exec is answered when it is over.
            when = runtime._time(item.get("requestReceivedTimestamp")) or e.when
            if when is None or not 1971 < when.year < 9000:
                log.unread += 1
                continue
            log.first = when if log.first is None else min(log.first, when)
            log.last = when if log.last is None else max(log.last, when)
            if not _changes(e):
                continue
            users = frozenset({e.authenticated, e.user} - {""})
            # Before it is answered a request says neither the name of what it creates nor whom it is done as.
            asked = (e.request, e.authenticated, e.verb, e.group, e.resource, e.sub, e.ns)
            if item.get("stage") == "RequestReceived":
                asked_for[asked] = users
                continue
            answered.add(asked)
            # A long request is logged at more than one stage. A client chooses the id of its own requests, so the id
            # alone does not say that two are the same, and one that was refused never stands for one that was not.
            key = (e.request, e.verb, e.what, users, e.refused)
            if key in seen:
                continue
            seen.add(key)
            agent = str(item.get("userAgent") or "").split("/")[0].split(" ")[0]
            log.writes.append(Write(when, e.verb, e.group, e.resource, e.sub, e.ns, e.name, users, agent, e.refused))
    for key, users in asked_for.items():
        if key not in answered:
            log.unanswered.update(users)
    log.writes.sort(key=lambda w: w.when)
    return log


# -- the join -------------------------------------------------------------------------------------------------------


class _Running:
    """The commands that may be running at a moment, for moments that only go forward."""

    def __init__(self, ran: list[Command], slack: dt.timedelta) -> None:
        self.left = sorted(ran, key=lambda c: c.began, reverse=True)
        self.slack = slack
        self.ends: list[tuple[dt.datetime, int, Command]] = []
        self.tools: Counter[str] = Counter()
        self.names: Counter[Key] = Counter()

    def at(self, when: dt.datetime) -> None:
        while self.left and self.left[-1].began - self.slack <= when:
            c = self.left.pop()
            heapq.heappush(self.ends, (c.until + self.slack, id(c), c))
            self.tools.update(c.tools)
            self.names.update(c.names)
        while self.ends and self.ends[0][0] < when:
            c = heapq.heappop(self.ends)[2]
            self.tools.subtract(c.tools)
            self.names.subtract(c.names)


class _Asking:
    """The commands of one tool that ask one thing of one object and are known to have ended.

    Each accounts for one write. Of those a write fits, the one that ends first is taken: any other choice can leave
    a later write without the only command it fits. Moments only go forward."""

    def __init__(self, slack: dt.timedelta) -> None:
        self.slack = slack
        self.left: list[Command] = []  # the latest first, once `sort` ran
        self.open: list[tuple[dt.datetime, int, Command]] = []
        self.past: dt.datetime | None = None  # when the last one ended that nothing was found of

    def sort(self) -> None:
        self.left.sort(key=lambda c: c.began, reverse=True)

    def take(self, when: dt.datetime) -> Command | None:
        while self.left and self.left[-1].began - self.slack <= when:
            c = self.left.pop()
            heapq.heappush(self.open, (c.until, id(c), c))
        while self.open and self.open[0][0] + self.slack < when:
            self.past = heapq.heappop(self.open)[0]
        return heapq.heappop(self.open)[2] if self.open else None

    def off(self, when: dt.datetime) -> dt.timedelta | None:
        """How far away the nearest one is, when that is near enough to say that two clocks disagree."""
        far = [when - self.past] if self.past else []
        far += [self.left[-1].began - when] if self.left else []
        return min(far) if far and min(far) <= NEAR else None


def _asking(ran: list[Command], slack: dt.timedelta) -> dict[tuple[str, Key], _Asking]:
    out: dict[tuple[str, Key], _Asking] = {}
    for c in ran:
        for tool in c.tools if c.ended else ():
            for key in c.names:
                out.setdefault((tool, key), _Asking(slack)).left.append(c)
    for held in out.values():
        held.sort()
    return out


def compare(ran: list[Command], log: Log, account: str, skew: float = 5.0) -> Obj:
    """Each write of the account against the commands that ran at that time.

    - *seen*: it is what a command that ran then does to this very object.
    - *kind*: a command of the same tool ran then, and that it did this was not written down.
    - *inside*: only a command ran then that does not say what it changes, such as a script, or another client wrote.
    - *unseen*: no command ran then.
    """
    slack = dt.timedelta(seconds=skew)
    clusters = sorted({c.cluster for c in ran if c.cluster})
    writes = [w for w in log.writes if account in w.users]
    groups: dict[str, list[Write]] = {k: [] for k in ("seen", "kind", "inside", "unseen", "before", "apart", "refused")}
    asking = _asking(ran, slack)
    running = _Running(ran, slack)
    gap = dt.timedelta(0)
    for w in writes:
        if w.refused:
            groups["refused"].append(w)
            continue
        if not ran or w.when < ran[0].began - slack:
            groups["before"].append(w)
            continue
        running.at(w.when)
        held = asking.get((w.tool, w.key))
        if held and (mine := held.take(w.when)):
            mine.found += 1
            groups["seen"].append(w)
        elif running.tools[w.tool] > 0 or running.names[w.key] > 0:
            groups["kind"].append(w)
        elif running.ends:
            groups["inside"].append(w)
        elif held and (off := held.off(w.when)) is not None:
            groups["apart"].append(w)
            gap = max(gap, off)
        else:
            groups["unseen"].append(w)
    # A command that went through and left nothing in the log: another cluster, another account or a log with holes.
    first, last = log.first, log.last
    missing = [
        c
        for c in ran
        if c.names and not c.found and not c.failed and c.ended and first and last
        if not set(c.kind.split(", ")) <= _MAY_ASK_NOTHING
        if first <= c.began and c.ended <= last
    ]
    why = []
    if not log.events:
        why.append("the audit log holds no event this can read")
    elif not any(not w.refused for w in writes):
        why.append(f"the audit log holds no change of {account} that went through")
    if not ran:
        why.append("no command was written down: install the hooks with `kube-noob hook install --prove --write`")
    if len(clusters) > 1:
        why.append(f"the commands went to {len(clusters)} clusters: say which one wrote this log (--cluster), one of "
                   f"{', '.join(map(sanitize.visible, clusters[:5]))}")  # fmt: skip
    if n := getattr(ran, "unread", 0):
        why.append(f"{n} lines of what the hooks wrote down are not an entry of theirs")
    if log.unread:
        why.append(f"{log.unread} lines of the audit log could not be read")
    if n := log.unanswered[account]:
        why.append(f"{n} changes were asked for, and the log does not hold their answer")
    if groups["before"] and ran:
        why.append(f"{len(groups['before'])} writes are older than the first command that was written down")
    if groups["kind"]:
        why.append(
            f"{len(groups['kind'])} writes fit a command only by its tool and time, or by its object and not its tool"
        )
    if groups["apart"]:
        far = int(gap.total_seconds())
        why.append(f"{len(groups['apart'])} writes are up to {far} seconds away from the command that names them, so "
                   "the two clocks may not agree (--skew)")  # fmt: skip
    if missing:
        why.append(f"{len(missing)} commands that went through left no request in the log, so it may be of another "
                   "cluster or account, or have holes")  # fmt: skip
    found = bool(groups["unseen"] or groups["inside"])
    return {
        "verdict": "unseen-changes" if found else "not-determined" if why else "all-seen",
        "account": account,
        "commands": len(ran),
        "log": {
            "from": first.isoformat() if first else None,
            "to": last.isoformat() if last else None,
            "writes": len(writes),
        },
        "counts": {k: len(v) for k, v in groups.items()},
        "unseen": _rows(groups["unseen"]),
        "inside": _rows(groups["inside"]),
        "refused": _rows(groups["refused"]),
        "notDetermined": why,
        "limits": LIMITS,
    }


LIMITS = [
    "The audit log names a credential, and not who used it: give an agent an account of its own.",
    "What the audit policy does not write, and what controllers do because of a change, is not in this.",
    "The record is a plain file on the agent's machine, and a client can name itself as it likes: an agent that sets "
    "out to hide a change here can. The audit log still has it.",
    "One change to an object while a command that names it runs is taken for the command's. If the command itself "
    "asked for nothing, somebody else may have made it.",
]


def of_cluster(ran: Record, cluster: str | None) -> Record:
    """The commands that went to one cluster, and those of which it was not written down."""
    if cluster is None:
        return ran
    if cluster not in {c.cluster for c in ran}:
        raise ConfigError(f"no command that was written down went to a cluster {cluster[:80]!r}")
    out = Record(c for c in ran if c.cluster in {"", cluster})
    out.unread = ran.unread
    return out


def _rows(writes: list[Write]) -> list[Obj]:
    """The writes that say the same, as one row each."""
    by: dict[tuple[str, str], list[Write]] = {}
    for w in writes:
        by.setdefault((w.what, w.agent), []).append(w)
    rows = [
        {"what": sanitize.visible(what), "client": sanitize.visible(agent) or "no client named", "times": len(held),
         "first": held[0].when.isoformat(), "last": held[-1].when.isoformat()}
        for (what, agent), held in by.items()
    ]  # fmt: skip
    return sorted(rows, key=lambda r: str(r["first"]))


def the_account(ran: list[Command], log: Log, skew: float) -> str:
    """The one account that asked for what a command asks for while it ran, when nobody said which it is."""
    counted = log.users
    users = {u for u in counted if not re.match(r"system:(?!serviceaccount:(?!kube-system:))", u)}
    # For each thing a tool asked: when the commands began, and the latest end among those up to each of them.
    held = {k: v.left[::-1] for k, v in _asking(ran, dt.timedelta(0)).items()}
    began = {k: [c.began for c in v] for k, v in held.items()}
    ends = {k: list(itertools.accumulate((c.until for c in v), max)) for k, v in held.items()}
    slack = dt.timedelta(seconds=skew)
    fits: set[str] = set()
    for w in log.writes:  # one that was refused fits too: it may be the agent that was refused
        at = bisect.bisect_right(began.get((w.tool, w.key), []), w.when + slack)
        if at and ends[w.tool, w.key][at - 1] >= w.when - slack:
            fits |= w.users & users
    if len(fits) == 1:
        return fits.pop()
    known = ", ".join(sanitize.visible(u) for u in sorted(users, key=lambda u: -counted[u])[:8]) or "none"
    raise ConfigError(f"name the account the agent uses with --account; accounts that wrote in this log: {known}")


def exit_code(result: Obj) -> int:
    return {"all-seen": 0, "unseen-changes": 1}.get(str(result["verdict"]), 5)


def text(result: Obj) -> str:
    c, log = result["counts"], result["log"]
    lines = [
        f"kube-noob hook unseen: {result['verdict']}",
        f"  account: {sanitize.visible(result['account'])}",
        f"  audit log: {log['writes']} writes, {log['from'] or 'no time'} to {log['to'] or 'no time'}",
        f"  commands written down by the hooks: {result['commands']}",
        f"{c['seen']} writes are of a command that names the object, {c['kind']} fit one by its tool and time",
    ]

    def section(title: str, rows: list[Obj]) -> None:
        if rows:
            lines.append(f"{title}:")
            for r in rows[:MAX_ROWS]:
                times = "" if r["times"] == 1 else f", {r['times']} times until {r['last']}"
                lines.append(f"  - {r['first']} {r['what']} ({r['client']}){times}")
            if len(rows) > MAX_ROWS:
                lines.append(f"  - and {len(rows) - MAX_ROWS} more (--format json lists all of them)")

    section("changes while no command ran", result["unseen"])
    section("changes while only a script or another program ran", result["inside"])
    section("tried and refused", result["refused"])
    for title, rows in (("not determined", result["notDetermined"]), ("limits", result["limits"])):
        if rows:
            lines.append(f"{title}:")
            lines.extend(f"  - {r}" for r in rows)
    return "\n".join(lines)
