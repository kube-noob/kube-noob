"""``kube-noob posture detections --follow``: the rules over an audit log while it is written (G686).

It reads a file as it grows, or what a pipe brings, and says what fires as it comes. There is no service and nothing is
kept: whoever wants the lines somewhere else pipes them there.

What makes it worth watching is what it says of itself. A log that stops looks like a quiet cluster, so silence is said.
So is what cannot be judged: an object that the audit policy does not keep, an event that was cut, a line that is no
event, a file that came and went between two looks, and a reader that has fallen behind.

One account that does one thing again and again is told once and then counted, and what was counted is told with its
names at the end of each window, up to fifty of them and then their number. So an attacker who makes noise first is told
of late, and a rule that he did not fire yet is told at once whatever else goes on.

What the client chooses is never trusted to tell two requests apart: the number of an event (auditID) is one of these.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
import os
import queue
import re
import select
import signal
import stat
import sys
import threading
import time
import zlib
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kube_noob import accounts, sanitize
from kube_noob import detections as sigma
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
#: How many accounts and deeds of one rule are told one by one in a window, before the rest is told together
BURST = 20
_NAMES, _OTHERS = 50, 1000
_LATE, _CAUGHT_UP = 60.0, 30.0
_LONGEST = 64_000_000
#: How long what is already written is still read after somebody ends it
_DRAIN = 10.0
#: How much of what was read is held against the file, to see that it is still the same
_MARK = 256
#: How much of a file tells it from another one: enough for the times in its first events, which no client chooses
_HEAD = 1 << 16
_REFUSED = 400


def _short(text: str, most: int) -> str:
    return text if len(text) <= most else f"{text[:most]}... ({len(text)} characters)"


@dataclass
class _Again:
    """What a thing that was told already did since, until the window ends."""

    until: float
    event: Obj
    count: int = 0
    names: dict[str, None] = field(default_factory=dict)
    others: set[bytes] = field(default_factory=set)


class Follower:
    """Holds the rules to one line after the other. ``clock`` counts seconds, and ``wall`` says what time it is."""

    def __init__(self, held: Sequence[sigma.Rule], say: Callable[[Obj], None], clock: Callable[[], float],
                 wall: Callable[[], datetime], window: float = 300, silence: float = 300,
                 given: Mapping[str, str] | None = None) -> None:  # fmt: skip
        self.held, self.given = held, given or {}
        self.there: set[str] = set()  # the fields that the events have, since a shipper can add some
        #: Requests of which only the first line came, and when
        self.waits: OrderedDict[bytes, float] = OrderedDict()
        self.answers = 0
        self.rules = [r for r in held if not r.unread]
        #: The first line about a request holds neither its object nor its answer, and another one follows it
        self.early = {r.name for r in held if '"stage' in json.dumps(r.detection, default=str)}
        self.out, self.clock, self.wall, self.window, self.silence = say, clock, wall, window, silence
        self.events = self.unread = 0
        self.fired: dict[str, int] = {}
        self.blind: dict[str, int] = {}
        self.again: dict[tuple[str, ...], _Again] = {}
        self.seen: OrderedDict[bytes, None] = OrderedDict()
        self.notes: set[str] = set()
        self.heard = self.unread_told = clock()
        self.unread_new: list[str] = []
        self.unread_more = 0
        self.silent = self.late = self.was_silent = False

    def say(self, x: Obj) -> None:
        self.out({**x, "at": self.wall().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")})

    # what comes in

    def line(self, text: str) -> None:
        text = text.strip()
        if not text:
            return
        notes: set[str] = set()
        for item, bad in accounts.events(text, notes):
            if item is None:
                self.not_read("a line that is no audit event")
                continue
            if bad:
                one = sigma._shown(item)
                self.not_read(f"the object of {_short(one['user'], 200)} {one['verb']} {_short(one['what'], 200)}")
            self.events += 1
            if len(self.there) < 1000:
                self.there.update(item)
            self.hear(item)
            self.pair(item)
            self.judge(item)
        for note in notes - self.notes:
            self.notes.add(note)
            if note != "page":
                self.say({"kind": "part", "what": f"the log is AKS's {note}, which leaves out every get and list: "
                          "export kube-audit"})  # fmt: skip

    def not_read(self, what: str, count: int = 1) -> None:
        """It is said at once, and what follows within the window at its end."""
        first = not self.unread
        self.unread += count
        self.unread_more += count
        if len(self.unread_new) < _NAMES and what not in self.unread_new:
            self.unread_new.append(what)
        if first or self.clock() - self.unread_told >= self.window:
            self.tell_unread()

    def tell_unread(self) -> None:
        if self.unread_more:
            self.say({"kind": "unread", "count": self.unread_more, "what": self.unread_new})
        self.unread_new, self.unread_more, self.unread_told = [], 0, self.clock()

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

    def pair(self, item: Obj) -> None:
        """A request is judged by the line that has its answer. A policy that leaves those out leaves nothing to
        judge. The first line lacks the name of what is made and whom somebody acts as, so neither tells them apart."""
        one, uri = sigma._shown(item), sigma._plain(item.get("requestURI"))
        same = _digest(json.dumps([one["auditID"], one["user"], one["verb"], uri, one["time"]]))
        if item.get("stage") == "RequestReceived":
            if one["verb"] == "watch" or re.search(r"/(?:exec|attach|portforward|proxy|log)\b", uri):
                return  # its last line comes when it ends, and that may be tomorrow
            self.waits[same] = self.clock()
            if len(self.waits) > 10_000:
                self.waits.popitem(last=False)
        else:
            self.answers += 1
            self.waits.pop(same, None)

    def unanswered(self, now: float) -> None:
        first = next(iter(self.waits.values()), now)
        if "unanswered" not in self.notes and (now - first > 2 * _LATE or (self.waits and not self.answers)):
            self.notes.add("unanswered")
            self.say({"kind": "part", "what": "the log has requests without what became of them, which are not judged: "
                      "the audit policy leaves out the stage ResponseComplete"})  # fmt: skip

    def judge(self, item: Obj) -> None:
        line = sigma._Line(item)
        early = item.get("stage") == "RequestReceived"
        for r in self.rules:
            if early and r.name not in self.early:
                continue
            part = r.part
            said = r.on(line)
            if r.unread:  # one long value of an attacker does not end a rule
                why, r.part, r.unread = r.unread, part, ""
                self.tell("blind", r, item, why)
            elif said:
                self.tell("fired", r, item)
            elif said is None:
                self.tell("blind", r, item, sigma.OBJECT_GONE if line.cut else sigma.NO_OBJECT)

    def tell(self, kind: str, r: sigma.Rule, item: Obj, why: str = "") -> None:
        one = sigma._shown(item)
        same = (kind, r.name, one["auditID"], one["user"], one["actingAs"], one["verb"], one["time"],
                sigma._plain(item.get("requestURI")))  # fmt: skip
        once = _digest(json.dumps(same))
        if once in self.seen:  # an exec is written when it starts and when it ends
            return
        self.seen[once] = None
        if len(self.seen) > 200_000:
            self.seen.popitem(last=False)
        counted = self.fired if kind == "fired" else self.blind
        counted[r.name] = counted.get(r.name, 0) + 1
        ref, ips, answer = item.get("objectRef"), item.get("sourceIPs"), item.get("responseStatus")
        code = answer.get("code") if isinstance(answer, dict) else None
        code = code if isinstance(code, int) and not isinstance(code, bool) else None
        user, acts, what = (_short(one[k], 1000) for k in ("user", "actingAs", "what"))
        # The last address is the one that the API server saw. Those before it are what the client said.
        froms = [_short(str(x), 100) for x in ips] if isinstance(ips, list) else []
        event = {"kind": kind, "time": _short(one["time"], 40), "level": r.level or "none", "rule": r.name,
                 "title": r.title, "user": user, "actingAs": acts, "verb": _short(one["verb"], 40), "what": what,
                 "from": froms[-1] if froms else "", "claimed": froms[:-1][:5], "code": code,
                 "auditID": _short(one["auditID"], 100), **({"why": why} if why else {})}  # fmt: skip
        if kind == "blind":
            key: tuple[str, ...] = (kind, r.name, why)
        else:
            of = one["of"] if isinstance(ref, dict) and ref.get("resource") else "a path"
            refused = "refused" if code is not None and code >= _REFUSED else "done"
            key = (kind, r.name, _short(one["user"], 1000), acts, one["verb"][:40], of[:200], refused)
        now = self.clock()
        if key not in self.again and sum(k[:2] == key[:2] and len(k) > 2 for k in self.again) >= BURST:
            key = key[:2]  # an attacker who comes under many names is told of together
            if key not in self.again:
                self.say({"kind": "many", "rule": r.name, "title": r.title, "count": BURST, "every": self.window})
                self.again[key] = _Again(now + self.window, event)
        held = self.again.get(key)
        if held is None:
            self.again[key] = _Again(now + self.window, event)
            self.say(event)
            return
        held.count += 1
        held.event = event
        name = _named(what) if len(key) > 3 else f"{_who(event)} {event['verb']} {_named(what)}{_answer(code)}"
        name = _short(name, 300)
        if len(held.names) < _NAMES:
            held.names[name] = None
        elif name not in held.names and len(held.others) < _OTHERS:
            held.others.add(_digest(name))

    # what time brings

    def tick(self) -> None:
        now = self.clock()
        for key in [k for k, x in self.again.items() if x.until <= now]:
            self.told_again(key)
        if self.unread_more and now - self.unread_told >= self.window:
            self.tell_unread()
        if self.waits and now - next(iter(self.waits.values())) > 2 * _LATE:
            self.unanswered(now)
        if self.silence and not self.silent and now - self.heard >= self.silence:
            self.silent = self.was_silent = True
            self.say({"kind": "silent", "for": round(now - self.heard)})

    def told_again(self, key: tuple[str, ...]) -> None:
        """What was counted in a window that ends. A thing that goes on begins another one, and one that does not is
        told in full when it comes again."""
        held = self.again.pop(key)
        if held.count:
            x = held.event
            one = {k: x[k] for k in ("user", "actingAs", "verb", "code")} if len(key) > 3 else {}
            self.say({"kind": "again" if x["kind"] == "fired" else "blind-again", "count": held.count,
                      "names": list(held.names), "others": len(held.others), "level": x["level"], "rule": x["rule"],
                      "title": x["title"], "time": x["time"], **one,
                      **({"why": x["why"]} if len(key) == 3 else {})})  # fmt: skip
            self.again[key] = _Again(self.clock() + self.window, x)

    def end(self) -> int:
        for key in list(self.again):
            self.told_again(key)
        self.tell_unread()
        self.unanswered(self.clock())
        self.say({"kind": "end", "events": self.events, "unread": self.unread, "fired": self._each(self.fired),
                  "blind": self._each(self.blind), "late": self.late, "silent": self.was_silent})  # fmt: skip
        if self.fired:
            return 1
        known = not (self.unread or self.blind or self.late or self.was_silent or self.notes)
        dead = any(r.unread or sigma._dead(r, self.given, self.there) for r in self.held)
        return 0 if known and self.events and not dead else 5

    def _each(self, counts: dict[str, int]) -> list[Obj]:
        return [{"rule": r.name, "title": r.title, "count": counts[r.name]} for r in self.rules if r.name in counts]


def not_run(held: Iterable[sigma.Rule]) -> list[str]:
    out = [f"{r.title}: {r.unread}" for r in held if r.unread]
    return out + [f"{r.title} can never fire, unless your log has more fields: {'; '.join(r.dead[:3])}"
                  for r in held if not r.unread and r.dead]  # fmt: skip


# ------------------------------------------------------------------------------------------------- where it is read


class Source:
    """A log that goes on, read beside the rules so that silence can be told from work. A mark in the queue that is no
    text says what happened to the file. After ``stop`` it reads what is there and ends; after ``quit`` it ends."""

    def __init__(self, path: str, poll: float = 0.25) -> None:
        self.path, self.poll = path, poll
        self.queue: queue.Queue[str | tuple[str, str] | None] = queue.Queue(maxsize=50_000)
        self.stop, self.quit = threading.Event(), threading.Event()
        self.at = self.left = 0
        self.past: set[tuple[int, int, int]] = set()
        self.heads: set[bytes] = set()
        if path != "-":
            where = Path(path)
            if not where.is_file():
                raise ConfigError(f"{path} is no file that is there")
            try:
                self.fd = os.open(path, os.O_RDONLY)
            except OSError as exc:
                raise ConfigError(f"{path} cannot be read: {exc.strerror}") from exc
            self.at = _line_start(self.fd)
            self.mark = os.pread(self.fd, min(_MARK, self.at), self.at - min(_MARK, self.at))
            with contextlib.suppress(OSError):  # who may read the log and not its folder is told when it changes
                self.past = {_mark(s) for _, s in self._others()}
        self.thread = threading.Thread(target=self._pipe if path == "-" else self._file, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def put(self, x: str | tuple[str, str] | None) -> None:
        while not self.quit.is_set():
            try:
                self.queue.put(x, timeout=0.5)
                return
            except queue.Full:
                continue
        self.left += isinstance(x, str)

    def lines(self, part: bytearray, piece: bytes) -> None:
        """Gives on what is whole, and keeps the rest."""
        part += piece
        if b"\n" in piece or len(part) >= _LONGEST:
            *whole, rest = bytes(part).split(b"\n")
            if len(rest) >= _LONGEST:
                whole, rest = [*whole, rest], b""
            part[:] = rest
            for line in whole:
                self.put(line.decode("utf-8", "replace"))

    def rest(self, part: bytearray) -> None:
        if part:
            self.put(part.decode("utf-8", "replace"))
        part.clear()

    def _pipe(self) -> None:
        """Straight from the system: a thread that waits inside Python's own standard input keeps its lock, and the
        program could not end."""
        part, after = bytearray(), 0
        try:
            number = sys.stdin.fileno()
            file = stat.S_ISREG(os.fstat(number).st_mode)
            while not self.quit.is_set() and (file or after < 1 << 20):  # no pipe holds more, unless root says so
                if not select.select([number], [], [], self.poll)[0]:
                    if self.stop.is_set():
                        part.clear()
                        break
                    continue
                piece = os.read(number, 1 << 20)
                if not piece:
                    break
                after += len(piece) if self.stop.is_set() else 0
                self.lines(part, piece)
            else:
                part.clear()  # it was ended in the middle of a line that is being written
        except (OSError, ValueError) as exc:
            self.put(("broken", f"the log cannot be read any more: {exc}"))
        self.rest(part)
        self.put(None)

    def _file(self) -> None:
        try:
            self._files()
        except OSError as exc:
            self.put(("broken", f"the log cannot be read any more: {exc.strerror}"))
        self.put(None)

    def _files(self) -> None:
        """Reads what is added, and goes over to the new file when the log is changed for another one. The old one is
        read to its end first, since the API server writes into it until the moment that it is renamed."""
        part, told = bytearray(), False
        fd, at, mark = self.fd, self.at, self.mark
        while not self.quit.is_set():
            until = os.fstat(fd).st_size if self.stop.is_set() else None  # what comes after that is not waited for
            try:
                there: os.stat_result | None = os.stat(self.path)
            except OSError:
                there = None  # between the old file and the new one
            while not self.quit.is_set() and (until is None or at < until):
                # with the end of what was read before, which tells whether it is still the same file
                piece = os.pread(fd, len(mark) + (1 << 20), at - len(mark))
                if not piece.startswith(mark):
                    self.put(("emptied", "the file was emptied, and what was written just before may be lost"))
                    part.clear()
                    at, mark = 0, b""
                    continue
                if len(piece) == len(mark):
                    break
                if until is None and self.stop.is_set():
                    until = os.fstat(fd).st_size
                at += len(piece) - len(mark)
                self.lines(part, piece[len(mark) :])
                mark = piece[-_MARK:]
            mine = os.fstat(fd)
            if there is not None and (there.st_ino, there.st_dev) != (mine.st_ino, mine.st_dev):
                new = -1
                try:
                    new = os.open(self.path, os.O_RDONLY)
                    between, lost = self._between(mine, os.fstat(new), os.pread(fd, _HEAD, 0))
                except OSError as exc:
                    if new >= 0:
                        os.close(new)
                    if not told:
                        self.put(("broken", f"the new file cannot be read: {exc.strerror}"))
                    told = True
                else:
                    if between is None:  # it was changed again while this looked
                        os.close(new)
                        continue
                    told = False
                    self.rest(part)
                    os.close(fd)
                    self.past.add(_mark(mine))
                    self.put(("changed", "the log goes on in a new file"))
                    for held in between:
                        self._whole(held)
                    for what in lost:
                        self.put(("broken", what))
                    fd, at, mark = new, 0, b""
                    continue
            if until is not None:
                break
            self.stop.wait(self.poll)
        if self.quit.is_set():
            self.left += os.fstat(fd).st_size > at
        os.close(fd)

    def _between(self, old: os.stat_result, new: os.stat_result, head: bytes) -> tuple[list[Any] | None, list[str]]:
        """The files that were begun and filled since the last look, open and in their order, and what is lost. None
        where the log changed once more meanwhile. ``head`` is how the file that was just read to its end begins."""
        found: list[tuple[int, str, Any]] = []
        lost, packed = [], False
        try:
            around = list(self._others())
        except OSError as exc:
            around = []
            lost.append(f"its folder cannot be listed ({exc.strerror}), so a file that came and went is not seen")
        now = os.stat(self.path)
        if (now.st_ino, now.st_dev) != (new.st_ino, new.st_dev):
            return None, []
        plain = {x.name for x, _ in around}
        self.heads.add(
            _digest(head)
        )  # each begins with an event of its own, and its name may be another one's tomorrow
        for x, s in around:
            if (s.st_ino, s.st_dev) in ((old.st_ino, old.st_dev), (new.st_ino, new.st_dev)):
                continue
            if s.st_mtime_ns < old.st_mtime_ns or _mark(s) in self.past:
                continue
            is_packed = x.suffix in (".gz", ".zst", ".bz2", ".xz")
            if is_packed and x.stem in plain:
                continue  # it is being packed, and the plain file is read
            try:
                if x.suffix == ".gz":
                    with gzip.open(x) as f:
                        begins = f.read(_HEAD)
                    packed = packed or begins == head
                    if _digest(begins) in self.heads:
                        continue
                    found.append((s.st_mtime_ns, x.name, gzip.open(x)))  # noqa: SIM115 -- `_whole` closes it
                elif is_packed:
                    raise OSError("this reads no such file")
                else:
                    found.append((s.st_mtime_ns, x.name, x.open("rb")))
            except (OSError, EOFError, zlib.error) as exc:
                lost.append(f"{x.name} was filled and is gone or packed before it was read: {exc}")
            self.past.add(_mark(s))
        if not old.st_nlink and not packed:
            lost.append("the old file was deleted, and another one may have come and gone after it")
        return [f for _, _, f in sorted(found, key=lambda x: x[:2])], lost

    def _others(self) -> Iterable[tuple[Path, os.stat_result]]:
        """The files that were this log once, as the API server and logrotate name them."""
        log = Path(self.path)
        kind = re.compile(rf"{re.escape(log.stem)}(?:-\d.*|{re.escape(log.suffix)}[.-]\d.*)", re.DOTALL)
        for x in log.parent.iterdir():
            if kind.fullmatch(x.name):
                with contextlib.suppress(OSError):  # an old one that is taken away
                    yield x, x.stat()

    def _whole(self, f: Any) -> None:
        part = bytearray()
        try:
            self.heads.add(_digest(f.read(_HEAD)))
            f.seek(0)
            while not self.quit.is_set() and (piece := f.read(1 << 20)):
                self.lines(part, piece)
            self.left += bool(self.quit.is_set() and f.read(1))
        except (OSError, EOFError, zlib.error) as exc:
            self.put(("broken", f"a file of the log cannot be read to its end: {exc}"))
        finally:
            f.close()
        self.rest(part)


def _digest(what: str | bytes) -> bytes:
    return hashlib.sha256(what if isinstance(what, bytes) else what.encode("utf-8", "replace")).digest()[:16]


def _mark(s: os.stat_result) -> tuple[int, int, int]:
    """A file that is written no more. Its inode alone may be another file's later."""
    return s.st_dev, s.st_ino, s.st_mtime_ns


def _line_start(fd: int) -> int:
    """Where the last line of a file begins that is still being written."""
    at = end = os.fstat(fd).st_size
    while at and end - at < _LONGEST:
        size = min(at, 1 << 16)
        found = os.pread(fd, size, at - size).rfind(b"\n")
        if found >= 0:
            return at - size + found + 1
        at -= size
    return at


class Ending:
    """Somebody asks it to end: it reads what is already written, tells it and ends. Asked again it stops where it
    is, also where it waits for whoever reads its lines. Some ask the group and the program, so twice at once."""

    def __init__(self) -> None:
        self.asked: float | None = None
        for n in (signal.SIGTERM, signal.SIGINT):
            signal.signal(n, self.hear)

    def hear(self, number: int, _: Any) -> None:
        now = time.monotonic()
        if self.asked is None:
            self.asked = now
        elif now - self.asked > 1:
            signal.signal(number, signal.SIG_DFL)
            os.kill(os.getpid(), number)


def run(follower: Follower, source: Source, ending: Ending) -> int:
    """Until the log ends, or somebody ends it."""
    source.start()
    ticked = follower.clock()
    whole = False
    while not (ending.asked is not None and time.monotonic() - ending.asked > _DRAIN):
        if ending.asked is not None:
            source.stop.set()
        try:
            x = source.queue.get(timeout=0.2)
        except queue.Empty:
            follower.tick()
            continue
        if x is None:
            whole = True
            break
        if isinstance(x, tuple):
            follower.say({"kind": x[0], "what": x[1]})
            follower.unread += x[0] != "changed"
        else:
            follower.line(x)
        if follower.clock() - ticked >= 1:
            ticked = follower.clock()
            follower.tick()
    source.stop.set()
    source.quit.set()
    if not whole:
        source.thread.join(timeout=2)
    left = source.queue.qsize() + source.left
    if left:
        follower.not_read("what was written and not read before it was ended", left)
    return follower.end()


# ------------------------------------------------------------------------------------------------- what is said


def begin(held: Sequence[sigma.Rule], source: Source, unused: Iterable[str] = ()) -> Obj:
    """The first line: which rules run, which do not, and which of the recorded attacks the ones that run would see."""
    tapes = [t for t in sigma.recordings()[1] if t.attack]
    unseen = [t.title for t in tapes
              if not any(r.on(sigma._Line(x)) for x in t.lines if x.get("auditID") in t.attack
                         for r in held if not r.unread)]  # fmt: skip
    return {"kind": "begin", "log": "standard input" if source.path == "-" else source.path,
            "from": source.at, "rules": sum(not r.unread and not r.dead for r in held),
            "notRun": [*not_run(held), *(f"--map {x} is asked for by no rule" for x in sorted(unused))],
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
    else:
        now = f"{x['time'][:19]}Z" if kind == "fired" and x["time"] else now
        lines = [_rest(kind, x)]
    return "\n".join(sanitize.defuse_service_messages(sanitize.visible(f"{now} {line}")) for line in lines)


def _quoted(name: str) -> str:
    """A name that could pass for more of the line is told apart from it."""
    return json.dumps(name, ensure_ascii=False) if re.search(r'[\s",]', name) else name


def _who(x: Obj) -> str:
    return _quoted(x["user"]) + (f" acting as {_quoted(x['actingAs'])}" if x["actingAs"] else "")


def _answer(code: int | None) -> str:
    return f", refused with {code}" if code is not None and code >= _REFUSED else ""


def _named(what: str) -> str:
    of, _, name = what.partition(" ")
    return f"{of} {_quoted(name)}" if name else of


def _deed(x: Obj) -> str:
    what = _short(_named(x["what"]), 300)
    return f"{_who(x)} {x['verb']} {what}" + (f" from {x['from']}" if x["from"] else "") + _answer(x["code"])


def _rest(kind: str, x: Obj) -> str:
    if kind == "fired":
        return f"{x['level'].upper()} {x['title']}: {_deed(x)}"
    if kind == "blind":
        return f"NOT JUDGED {x['title']}: {_deed(x)}: {x['why']}"
    if kind in ("again", "blind-again"):
        others = f"more than {x['others']}" if x["others"] >= _OTHERS else x["others"]
        names = ", ".join(x["names"]) + (f" and {others} others" if x["others"] else "")
        if kind == "blind-again":
            return f"NOT JUDGED {x['title']}: {x['count']} more: {names}"
        who = f"{_who(x)} {x['verb']}{_answer(x['code'])}" if "user" in x else "many accounts"
        return f"{x['level'].upper()} {x['title']}: {who}, {x['count']} more: {names}"
    if kind == "silent":
        return f"SILENT no event for {_for(x['for'])}: the log has stopped, or it no longer gets here"
    if kind == "back":
        return f"the log goes on, after {_for(x['after'])}"
    if kind == "late":
        return f"BEHIND by {_for(x['by'])}: what is told now happened then"
    if kind == "many":
        return (f"{x['title']}: more than {x['count']} accounts and deeds at once, and the rest is told together every "
                f"{_for(x['every'])}")  # fmt: skip
    if kind == "unread":
        return f"NOT READ {x['count']}: {', '.join(x['what'])}"
    if kind in ("broken", "part", "emptied"):
        return f"NOT WHOLE {x['what']}"
    if kind == "end":
        fired = "; ".join(f"{r['title']}: {r['count']}" for r in x["fired"]) or "nothing fired"
        blind = "; ".join(f"{r['title']}: {r['count']}" for r in x["blind"])
        return (f"end: {sigma._count(x['events'], 'event')}, {fired}" + (f"; not judged: {blind}" if blind else "")
                + (f"; not read: {x['unread']}" if x["unread"] else "")
                + ("; it was behind to the end" if x["late"] else ""))  # fmt: skip
    return "no longer behind" if kind == "caught-up" else str(x["what"])
