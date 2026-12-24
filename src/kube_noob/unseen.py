"""Changes an account made that no command of the agent accounts for (G627).

The hooks of `hook install --prove` write down each command an agent runs that can change a cluster: when it began and
ended, its tool and verb, and the objects it names. The API server's audit log says what the account really asked for.
This joins the two. A write with no command around it came from somewhere else: another terminal, a process left
running, an agent without the hook.

The audit log names a credential and not who holds it. With an account that people use too, the honest reading of
"nobody's command" is "somebody with this credential", so an agent needs an account of its own.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from kube_noob import proof, sanitize
from kube_noob.containment import runtime
from kube_noob.errors import ConfigError

Obj = dict[str, Any]

WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
#: Asked with `create`, and nothing is stored.
_QUESTIONS = frozenset({
    "selfsubjectaccessreviews", "subjectaccessreviews", "localsubjectaccessreviews", "selfsubjectrulesreviews",
    "selfsubjectreviews", "tokenreviews",
})  # fmt: skip
#: Going into a container. A client may open these with `get`.
_ENTERS = frozenset({"exec", "attach"})
#: How long a command whose end was never written down may have run.
UNENDED = dt.timedelta(hours=2)
#: How far from a command that names the object a write still says that the two clocks disagree.
NEAR = dt.timedelta(minutes=10)
MAX_ROWS = 50


@dataclass
class Write:
    """One request of the account that changed something, or tried to."""

    when: dt.datetime
    verb: str
    resource: str
    ns: str
    name: str
    agent: str  # the client, by the first word of its user agent
    refused: bool

    @property
    def what(self) -> str:
        where = "/".join(x for x in (self.ns, self.name) if x)
        return f"{self.verb} {self.resource} {where}".strip()


@dataclass
class Log:
    writes: list[Write] = field(default_factory=list)
    users: dict[str, int] = field(default_factory=dict)  # who wrote, and how often
    first: dt.datetime | None = None
    last: dt.datetime | None = None
    events: int = 0
    unread: int = 0


def _changes(e: runtime.Event) -> bool:
    if e.dry_run or e.resource in _QUESTIONS or (e.resource == "events" and not e.sub):
        return False
    return e.verb in WRITES or (e.sub in _ENTERS and e.verb in {"get", "connect"})


def read(lines: Iterable[str], account: str) -> Log:
    """The writes of one account in an audit log, one event a line, in any of the wrappings `posture contain` reads.
    Without an account only who wrote is counted."""
    log = Log()
    seen: set[tuple[str, str, str]] = set()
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
            if item.get("stage") == "RequestReceived":
                continue
            e = runtime._event(item)
            log.events += 1
            if e.when is None:
                log.unread += 1
                continue
            log.first = e.when if log.first is None else min(log.first, e.when)
            log.last = e.when if log.last is None else max(log.last, e.when)
            if not _changes(e):
                continue
            for user in {e.authenticated, e.user} - {""}:
                log.users[user] = log.users.get(user, 0) + 1
            if account not in {e.authenticated, e.user}:
                continue
            # When it came in, and not when it was answered: a watch or an exec is answered long after.
            asked = runtime._time(item.get("requestReceivedTimestamp")) or e.when
            key = (str(item["auditID"]), e.verb, e.what)
            if key in seen:
                continue  # a long request is logged at more than one stage
            seen.add(key)
            agent = str(item.get("userAgent") or "").split("/")[0].split(" ")[0]
            resource = e.resource + (f"/{e.sub}" if e.sub else "")
            log.writes.append(Write(asked, e.verb, resource, e.ns, e.name, agent, e.refused))
    log.writes.sort(key=lambda w: w.when)
    return log


# -- the commands ---------------------------------------------------------------------------------------------------


@dataclass
class Command:
    """One command of an agent, as the hooks wrote it down."""

    began: dt.datetime
    ended: dt.datetime | None
    kind: str  # its tool and verb, or "" when it is not one that says what it changes
    names: list[Obj]
    failed: bool = False
    found: int = 0  # writes that name its objects


def commands(entries: list[Obj]) -> list[Command]:
    out: dict[str, Command] = {}
    done: list[Command] = []
    for e in entries:
        about = e["touches"]
        mark = str(about.get("call") or about.get("line") or "")
        at = dt.datetime.fromisoformat(e["at"])
        if e["outcome"] == proof.BEGAN:
            since = about.get("since")
            began = dt.datetime.fromisoformat(since) if isinstance(since, str) else at
            names = [n for n in about.get("names") or [] if isinstance(n, dict)]
            if (earlier := out.pop(mark, None)) is not None:
                done.append(earlier)
            out[mark] = Command(began, None, e["command"], names)
        elif e["outcome"] == proof.ENDED and (c := out.pop(mark, None)) is not None:
            c.ended, c.failed = at, bool(about.get("failed"))
            done.append(c)
    return sorted([*done, *out.values()], key=lambda c: c.began)


def plural(kind: str) -> str:
    """The resource of a kind, as the API names them: Ingress, ingresses; NetworkPolicy, networkpolicies."""
    k = kind.lower()
    if k.endswith("s") or k.endswith("x") or k.endswith("ch"):
        return k if k == "endpoints" else f"{k}es"
    return f"{k[:-1]}ies" if k.endswith("y") and k[-2:-1] not in "aeiou" else f"{k}s"


def _names(c: Command, w: Write) -> bool:
    """Whether the command names what was written, and does that to it."""
    resource = w.resource.split("/")[0]
    for n in c.names:
        if n.get("resource") != resource or n.get("namespace", "") != w.ns or n.get("name") not in {w.name, "*"}:
            continue
        verbs = n.get("verbs") or []
        if w.verb in verbs:
            return True
    return False


def _same_tool(c: Command, w: Write) -> bool:
    tool = c.kind.split(" ")[0].lower()
    return bool(tool) and w.agent.lower() in {tool, f"{tool}.exe"}


# -- the join -------------------------------------------------------------------------------------------------------


def compare(entries: list[Obj], log: Log, account: str, skew: float = 5.0) -> Obj:
    """Each write of the account against the commands that ran at that time.

    - *seen*: a command that names this very object ran then.
    - *kind*: a command of the same tool ran then, and which objects it names was not written down.
    - *inside*: only a command ran then that does not say what it changes, such as a script.
    - *unseen*: no command ran then.
    """
    ran = commands(entries)
    slack = dt.timedelta(seconds=skew)
    groups: dict[str, list[Write]] = {k: [] for k in ("seen", "kind", "inside", "unseen", "before", "apart", "refused")}
    gap: dt.timedelta | None = None
    for w in log.writes:
        if w.refused:
            groups["refused"].append(w)
            continue
        if not ran or w.when < ran[0].began - slack:
            groups["before"].append(w)
            continue
        there = [c for c in ran if c.began - slack <= w.when <= (c.ended or c.began + UNENDED) + slack]
        named = [c for c in there if _names(c, w)]
        if named:
            named[0].found += 1
            groups["seen"].append(w)
        elif any(_same_tool(c, w) for c in there):
            groups["kind"].append(w)
        elif there:
            groups["inside"].append(w)
        elif near := [c for c in ran if _names(c, w) and _off(c, w) <= NEAR]:
            groups["apart"].append(w)
            off = min(_off(c, w) for c in near)
            gap = off if gap is None else max(gap, off)
        else:
            groups["unseen"].append(w)
    # A command that went through and left nothing in the log: another cluster, another account or a log with holes.
    span = (log.first, log.last)
    missing = [
        c for c in ran
        if c.names and not c.found and not c.failed and c.ended and span[0] and span[1]
        and span[0] <= c.began and c.ended <= span[1]
    ]  # fmt: skip
    why = []
    if not log.events:
        why.append("the audit log holds no event this can read")
    elif not log.writes:
        why.append(f"the audit log holds no write of {account}")
    if not ran:
        why.append("no command was written down: install the hooks with `kube-noob hook install --prove --write`")
    if log.unread:
        why.append(f"{log.unread} lines of the audit log could not be read")
    if groups["before"] and ran:
        why.append(f"{len(groups['before'])} writes are older than the first command that was written down")
    if groups["kind"]:
        why.append(f"{len(groups['kind'])} writes fit a command only by its tool and its time")
    if gap is not None:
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
            "from": log.first.isoformat() if log.first else None,
            "to": log.last.isoformat() if log.last else None,
            "writes": len(log.writes),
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
    "The record is kept on the agent's machine. An agent that can write there can also change it from its start.",
]


def _off(c: Command, w: Write) -> dt.timedelta:
    return c.began - w.when if w.when < c.began else w.when - (c.ended or c.began)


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


def the_account(entries: list[Obj], text: list[str], skew: float) -> str:
    """The one account whose writes fit the commands that name their objects, when nobody said which it is."""
    users = read(text, "").users
    fits = [u for u in sorted(users) if compare(entries, read(text, u), u, skew)["counts"]["seen"]]
    if len(fits) == 1:
        return fits[0]
    known = ", ".join(sanitize.visible(u) for u in sorted(users, key=lambda u: -users[u])[:8]) or "none"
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
