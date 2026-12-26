"""``kube-noob posture detections --follow``: the rules over an audit log while it is written (G686).

It reads a file as it grows, or what a pipe brings, and says what fires as it comes. There is no service and nothing is
kept: whoever wants the lines somewhere else pipes them there.

What makes it worth watching is what it says of itself. A log that stops looks like a quiet cluster, so silence is said.
So is what cannot be judged: an object that the audit policy does not keep, an event that was cut, a line that is no
event, and a reader that has fallen behind.

One account that does one thing again and again is told once and then counted, and what was counted is told with its
names at the end of each window, up to fifty of them and then their number. So an attacker who makes noise first is told
of late, and a rule that he did not fire yet is told at once whatever else goes on.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kube_noob import detections as sigma
from kube_noob import sanitize
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
#: How many accounts and deeds of one rule are told one by one in a window, before the rest is told together
BURST = 20
_NAMES = 50
_LATE, _CAUGHT_UP = 60.0, 30.0
#: No event is longer: the API server cuts those that are
_LONGEST = 16_000_000


@dataclass
class _Again:
    """What a thing that was told already did since, until the window ends."""

    until: float
    count: int = 0
    names: dict[str, None] = field(default_factory=dict)
    others: int = 0  # how many of them no name is kept for
    last: Obj = field(default_factory=dict)


class Follower:
    """Holds the rules to one line after the other. ``clock`` counts seconds, and ``wall`` says what time it is."""

    def __init__(self, held: Sequence[sigma.Rule], say: Callable[[Obj], None], clock: Callable[[], float],
                 wall: Callable[[], datetime], window: float = 300, silence: float = 300) -> None:  # fmt: skip
        self.rules = [r for r in held if not r.unread]
        self.out, self.clock, self.wall, self.window, self.silence = say, clock, wall, window, silence
        self.events = self.lines = self.unread = 0
        self.fired: dict[str, int] = {}
        self.blind: dict[tuple[str, str], int] = {}
        self.again: dict[tuple[str, ...], _Again] = {}
        self.said: OrderedDict[tuple[str, str], None] = OrderedDict()
        self.told: set[tuple[str, str]] = set()
        self.heard = self.unread_told = clock()
        self.unread_new = 0
        self.silent = self.late = self.was_silent = False

    def say(self, x: Obj) -> None:
        self.out({**x, "at": self.wall().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})

    # what comes in

    def line(self, text: str) -> None:
        from kube_noob.containment import runtime

        text = text.strip()
        if not text:
            return
        self.lines += 1
        start = text.find("{")
        try:
            body = sanitize.loads_bounded(text[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            body = None
        for item in runtime._unwrapped(body):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str) or "auditID" not in item:
                self.not_read()
                continue
            self.events += 1
            self.hear(item)
            self.judge(item)

    def not_read(self, what: str = "a line is no audit event") -> None:
        self.unread += 1
        self.unread_new += 1
        if self.unread == 1:
            self.say({"kind": "unread", "count": 1, "what": what})
            self.unread_new, self.unread_told = 0, self.clock()

    def hear(self, item: Obj) -> None:
        """The log goes on. How old the event is says whether this keeps up with it."""
        from kube_noob.containment import runtime

        now = self.clock()
        if self.silent:
            self.say({"kind": "back", "after": round(now - self.heard)})
        self.silent, self.heard = False, now
        when = runtime._time(item.get("stageTimestamp")) or runtime._time(item.get("requestReceivedTimestamp"))
        if when is None:
            return
        behind = (self.wall() - when).total_seconds()
        if behind > _LATE and not self.late:
            self.late = True
            self.say({"kind": "late", "by": round(behind)})
        elif behind < _CAUGHT_UP and self.late:
            self.late = False
            self.say({"kind": "caught-up"})

    def judge(self, item: Obj) -> None:
        line = sigma._Line(item)
        for r in self.rules:
            ran = not r.unread
            said = r.on(line)
            if ran and r.unread:
                self.say({"kind": "stopped", "rule": r.name, "title": r.title, "what": r.unread})
            elif said:
                self.fire(r, item)
            elif said is None:
                why = ("the API server took the object out of the event, which was too large" if line.cut
                       else "the audit policy does not keep the object of the request")  # fmt: skip
                self.blind[r.name, why] = self.blind.get((r.name, why), 0) + 1
                if (r.name, why) not in self.told:
                    self.told.add((r.name, why))
                    one = sigma._shown(item)
                    self.say({"kind": "blind", "rule": r.name, "title": r.title, "what": why,
                              "such": f"{one['verb']} {one['what']} by {one['user']}"})  # fmt: skip

    def fire(self, r: sigma.Rule, item: Obj) -> None:
        one = sigma._shown(item)
        once = (r.name, one["auditID"])  # an exec is written when it starts and when it ends
        if one["auditID"] and once in self.said:
            return
        self.said[once] = None
        if len(self.said) > 20_000:
            self.said.popitem(last=False)
        self.fired[r.name] = self.fired.get(r.name, 0) + 1
        ref = item.get("objectRef")
        of = one["of"] if isinstance(ref, dict) and ref.get("resource") else "a path"
        key: tuple[str, ...] = (r.name, one["user"], one["verb"], of)
        ips = item.get("sourceIPs")
        code = item.get("responseStatus")
        event = {"kind": "fired", "time": one["time"], "level": r.level or "none", "rule": r.name, "title": r.title,
                 "user": one["user"], "actingAs": one["actingAs"], "verb": one["verb"], "what": one["what"],
                 "from": [str(x) for x in ips][:5] if isinstance(ips, list) else [],
                 "code": code.get("code") if isinstance(code, dict) else None, "auditID": one["auditID"]}  # fmt: skip
        now = self.clock()
        if key not in self.again and sum(k[0] == r.name and len(k) > 1 for k in self.again) >= BURST:
            key = (r.name,)  # an attacker who comes under many names is told of together
            if key not in self.again:
                self.say({"kind": "many", "rule": r.name, "title": r.title, "count": BURST, "every": self.window})
                self.again[key] = _Again(now + self.window)
        held = self.again.get(key)
        if held is None:
            self.again[key] = _Again(now + self.window, last=event)
            self.say(event)
            return
        held.count += 1
        held.last = event
        name = f"{one['user']}: {one['verb']} {one['what']}" if len(key) == 1 else one["what"]
        if len(held.names) < _NAMES:
            held.names[name] = None
        elif name not in held.names:
            held.others += 1

    # what time brings

    def tick(self) -> None:
        now = self.clock()
        for key in [k for k, x in self.again.items() if x.until <= now]:
            self.told_again(key)
        if self.unread_new and now - self.unread_told >= self.window:
            self.say({"kind": "unread", "count": self.unread_new, "what": "lines are no audit events"})
            self.unread_new, self.unread_told = 0, now
        if self.silence and not self.silent and now - self.heard >= self.silence:
            self.silent = self.was_silent = True
            self.say({"kind": "silent", "for": round(now - self.heard)})

    def told_again(self, key: tuple[str, ...]) -> None:
        """What was counted in a window that ends. A thing that goes on begins another one, and one that does not is
        told in full when it comes again."""
        held = self.again.pop(key)
        if held.count:
            self.say({"kind": "again", "count": held.count, "names": list(held.names), "others": held.others,
                      "user": "" if len(key) == 1 else held.last.get("user"),
                      **{k: held.last.get(k) for k in ("time", "level", "rule", "title")}})  # fmt: skip
            self.again[key] = _Again(self.clock() + self.window, last=held.last)

    def end(self) -> int:
        for key in list(self.again):
            self.told_again(key)
        blind: dict[str, int] = {}
        for (name, _), n in self.blind.items():
            blind[name] = blind.get(name, 0) + n
        self.say({"kind": "end", "events": self.events, "unread": self.unread,
                  "fired": self._each(self.fired), "blind": self._each(blind)})  # fmt: skip
        if self.fired:
            return 1
        whole = self.events and not self.unread and not self.blind and not self.was_silent and not self.silent
        return 0 if whole and all(not r.unread for r in self.rules) else 5

    def _each(self, counts: dict[str, int]) -> list[Obj]:
        return [{"rule": r.name, "title": r.title, "count": counts[r.name]} for r in self.rules if r.name in counts]


# ------------------------------------------------------------------------------------------------- where it is read


class Source:
    """A log that goes on, read beside the rules so that silence can be told from work. A mark in the queue that is no
    text says what happened to the file."""

    def __init__(self, path: str, poll: float = 0.25) -> None:
        self.path, self.poll = path, poll
        self.queue: queue.Queue[str | tuple[str, str] | None] = queue.Queue(maxsize=50_000)
        self.stop = threading.Event()
        self.at = 0
        if path != "-":
            where = Path(path)
            if not where.is_file():
                raise ConfigError(f"{path} is no file that is there")
            self.file = where.open("rb")
            self.at = self.file.seek(0, os.SEEK_END)
        self.thread = threading.Thread(target=self._pipe if path == "-" else self._file, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def put(self, x: str | tuple[str, str] | None) -> None:
        while not self.stop.is_set():
            try:
                self.queue.put(x, timeout=0.5)
                return
            except queue.Full:
                continue

    def _pipe(self) -> None:
        """Straight from the system: a thread that waits inside Python's own standard input keeps its lock, and the
        program could not end."""
        part = bytearray()
        try:
            number = sys.stdin.fileno()
            while not self.stop.is_set() and (piece := os.read(number, 1 << 20)):
                part += piece
                if b"\n" in piece or len(part) >= _LONGEST:
                    *whole, rest = bytes(part).split(b"\n")
                    if len(rest) >= _LONGEST:
                        whole, rest = [*whole, rest], b""
                    for line in whole:
                        self.put(line.decode("utf-8", "replace"))
                    part = bytearray(rest)
        except (OSError, ValueError) as exc:
            self.put(("broken", f"the log cannot be read any more: {exc}"))
        if part:
            self.put(part.decode("utf-8", "replace"))
        self.put(None)

    def _file(self) -> None:
        """Reads what is added, and goes over to the new file when the log is changed for another one. The old one is
        read to its end first, since the API server writes into it until the moment that it is renamed."""
        part = b""
        file = self.file
        while not self.stop.is_set():
            try:
                there: os.stat_result | None = os.stat(self.path)
            except OSError:
                there = None  # between the old file and the new one
            while piece := file.readline(_LONGEST):
                part += piece
                if part.endswith(b"\n") or len(part) >= _LONGEST:
                    self.put(part.decode("utf-8", "replace"))
                    part = b""
                if self.stop.is_set():
                    return
            mine = os.fstat(file.fileno())
            if there is not None and (there.st_ino, there.st_dev) != (mine.st_ino, mine.st_dev):
                try:
                    new = open(self.path, "rb")  # noqa: SIM115 -- it is read until the next one comes
                except OSError:
                    continue
                if part:
                    self.put(part.decode("utf-8", "replace"))
                file.close()
                file, part = new, b""
                self.put(("changed", "the log goes on in a new file"))
                continue
            if there is not None and there.st_size < file.tell():
                file.seek(0)
                part = b""
                self.put(("emptied", "the file was emptied, and what was written just before may be lost"))
                continue
            self.stop.wait(self.poll)
        file.close()


def run(follower: Follower, source: Source) -> int:
    """Until the log ends, or somebody ends it."""
    source.start()
    ticked = follower.clock()
    try:
        while True:
            try:
                x = source.queue.get(timeout=0.5)
            except queue.Empty:
                follower.tick()
                continue
            if x is None:
                break
            if isinstance(x, tuple):
                follower.say({"kind": x[0], "what": x[1]})
                follower.unread += x[0] != "changed"
            else:
                follower.line(x)
            if follower.clock() - ticked >= 1:
                ticked = follower.clock()
                follower.tick()
    except KeyboardInterrupt:
        pass
    finally:
        source.stop.set()
    return follower.end()


# ------------------------------------------------------------------------------------------------- what is said


def begin(held: Sequence[sigma.Rule], source: Source) -> Obj:
    """The first line: which rules run, which do not, and which of the recorded attacks the ones that run would see."""
    tapes = [t for t in sigma.recordings()[1] if t.attack]
    unseen = [t.title for t in tapes
              if not any(r.on(sigma._Line(x)) for x in t.lines if x.get("auditID") in t.attack
                         for r in held if not r.unread)]  # fmt: skip
    return {"kind": "begin", "log": "standard input" if source.path == "-" else source.path,
            "from": source.at, "rules": sum(not r.unread for r in held),
            "notRun": [f"{r.title}: {r.unread}" for r in held if r.unread],
            "attacks": len(tapes), "unseen": unseen}  # fmt: skip


def _for(seconds: float) -> str:
    n = round(seconds)
    if n < 120:
        return f"{n} seconds"
    return f"{n // 60} minutes" if n < 7200 else f"{n // 3600} hours"


def text(x: Obj) -> str:
    """One thing as one line."""
    kind, now = x["kind"], x["at"]
    if kind == "begin":
        at = f", from its end ({x['from']} bytes before are not looked at)" if x["from"] else ""
        seen = f"they see {x['attacks'] - len(x['unseen'])} of the {x['attacks']} recorded attacks"
        lines = [f"{sigma._count(x['rules'], 'rule')} over {x['log']}{at}; {seen}",
                 *(f"no rule sees: {t}" for t in x["unseen"]), *(f"not run: {r}" for r in x["notRun"])]  # fmt: skip
        return "\n".join(f"{now} {sanitize.visible(line)}" for line in lines)
    if kind == "fired":
        now = f"{x['time'][:19]}Z" if x["time"] else now
        return sanitize.visible(f"{now} {x['level'].upper()} {_fired(x)}")
    return sanitize.visible(f"{now} {_rest(kind, x)}")


def _fired(x: Obj) -> str:
    out = f"{x['title']}: {x['user']}" + (f" acting as {x['actingAs']}" if x["actingAs"] else "")
    out += f" {x['verb']} {x['what'][:300]}" + (f" from {', '.join(x['from'])}" if x["from"] else "")
    return out + (f", refused with {x['code']}" if isinstance(x["code"], int) and x["code"] >= 400 else "")


def _rest(kind: str, x: Obj) -> str:
    if kind == "again":
        names = ", ".join(n[:200] for n in x["names"]) + (f" and {x['others']} others" if x["others"] else "")
        return f"{str(x['level']).upper()} {x['title']}: {x['user'] or 'many accounts'}, {x['count']} more: {names}"
    if kind == "silent":
        return f"SILENT no event for {_for(x['for'])}: the log has stopped, or it no longer gets here"
    if kind == "back":
        return f"the log goes on, after {_for(x['after'])}"
    if kind == "late":
        return f"BEHIND by {_for(x['by'])}: what is told now happened then"
    if kind == "blind":
        return f"NOT JUDGED {x['title']}: {x['what']}, such as {x['such'][:300]}"
    if kind == "stopped":
        return f"NOT RUN any more {x['title']}: {x['what']}"
    if kind == "many":
        return (f"{x['title']}: more than {x['count']} accounts and deeds at once, and the rest is told together every "
                f"{_for(x['every'])}")  # fmt: skip
    if kind == "unread":
        return f"NOT READ {sigma._count(x['count'], 'line')}: {x['what']}"
    if kind == "end":
        fired = "; ".join(f"{r['title']}: {r['count']}" for r in x["fired"]) or "nothing fired"
        blind = "; ".join(f"{r['title']}: {r['count']}" for r in x["blind"])
        return (f"end: {sigma._count(x['events'], 'event')}, {fired}" + (f"; not judged: {blind}" if blind else "")
                + (f"; {sigma._count(x['unread'], 'line')} not read" if x["unread"] else ""))  # fmt: skip
    return "no longer behind" if kind == "caught-up" else str(x["what"])
