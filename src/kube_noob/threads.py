"""``kube-noob posture threads``: code that runs in a container and came from no file of its image (G706).

A sensor hears of programs that are started. Whoever puts code into a program that already runs starts nothing, and a
scanner of images never sees it. What he leaves is in the kernel's own lists: a part of memory that can run and has no
file, a library that is no longer what the file says, a thread that has rights the others have not. A short script
reads those lists on the node (``--script`` prints it), and this judges them offline.

What it is careful of:

- a program that makes its own code (Java, Node, .NET and others) has such memory by design. It is told as explained
  and NOT looked into, and never as clean: whoever hides there is not found by this.
- the copies of one workload are held against each other. What all of them have is how the program is; what one has
  and the others have not is told first. With one copy there is nothing to hold it against, and that is said.
- a program is known by the libraries it has mapped, and a name can be borrowed. The limits say so.
- a list that could not be read is a gap and no empty list.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from kube_noob import applied, limits
from kube_noob.sanitize import many, one_line

Obj = dict[str, Any]
FORMAT = "kube-noob-node-threads\t1"
MAX_BYTES = 256 * 1024 * 1024
_ID = re.compile(r"[0-9a-f]{64}")
_LEVELS = {"high": 0, "medium": 1, "look": 2}
_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/var/run/")  # noqa: S108 -- where to look; nothing is written
_KERNELS_OWN = ("[vdso]", "[vsyscall]", "[uprobes]", "[sigpage]", "[vectors]")
#: Libraries and programs that make code while they run, by the end of the path that is mapped.
_MAKERS = (
    (re.compile(r"/libjvm\.so\Z"), "Java"),
    (re.compile(r"/libcoreclr\.so\Z|/libclrjit\.so\Z"), ".NET"),
    (re.compile(r"/libmono[\w.-]*\.so[\d.]*\Z"), "Mono"),
    (re.compile(r"/(node|nodejs|deno|bun|chrome|chromium|electron)\Z|/lib(node|v8[\w-]*)\.so[\d.]*\Z"), "V8"),
    (re.compile(r"/beam\.smp\Z"), "Erlang"),
    (re.compile(r"/libluajit[\w.-]*\.so[\d.]*\Z|/luajit[\w.-]*\Z"), "LuaJIT"),
    (re.compile(r"/libpcre2?[\w-]*\.so[\d.]*\Z"), "PCRE"),
    (re.compile(r"/libffi\.so[\d.]*\Z|/_cffi_backend[\w.-]*\.so\Z"), "libffi"),
    (re.compile(r"/opcache\.so\Z"), "PHP"),
    (re.compile(r"/libLLVM[\w.-]*\.so[\w.]*\Z|/llvmjit\.so\Z"), "LLVM"),
    (re.compile(r"/libwasm(time|er|edge)[\w.-]*\.so[\d.]*\Z"), "WebAssembly"),
    (re.compile(r"/libruby[\w.-]*\.so[\d.]*\Z"), "Ruby"),
    (re.compile(r"/pypy3?[\w.-]*\Z|/libpypy[\w.-]*\.so\Z"), "PyPy"),
)  # fmt: skip
_KERNEL = re.compile(
    r"\A(\[.+\]|k(worker|softirqd|threadd|swapd|devtmpfs|auditd|compactd|blockd|integrityd)\b.*|migration/\d+|rcu_\w+)\Z"
)

LIMITS = [
    "It is what the node said at one moment. A program that had ended, or that began a second later, is not in it, and "
    "whoever holds the node's kernel can make it say anything.",
    "It says that there is memory that can run, and not what is in it: the script does not read memory.",
    "In a program that makes its own code (Java, Node, .NET), code that was put there looks the same. It is found only "
    "while one of its threads waits in a call that it made from there.",
    "A program that makes code is known by the name of a library it has loaded, and a name can be borrowed.",
]


class NotEvidence(ValueError):
    """The text is not what the script prints."""


@dataclass
class Map:
    where: str
    may: str
    inode: str
    own: int  # KiB that are no longer the file's
    path: str


@dataclass
class Thread:
    tid: int
    uid: str
    cap: int
    seccomp: str
    nnp: str
    at: int | None
    name: str


@dataclass
class Process:
    pid: int
    group: str
    exe: str = ""
    status: dict[str, str] = field(default_factory=dict)
    tracer: tuple[str, str, str] | None = None
    maps: list[Map] = field(default_factory=list)
    lines: int | None = None
    threads: list[Thread] = field(default_factory=list)
    rings: int = 0
    whole: bool = False

    @property
    def name(self) -> str:
        return self.status.get("Name", "")


@dataclass
class Node:
    where: str
    host: str = ""
    processes: list[Process] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def script() -> str:
    return resources.files("kube_noob").joinpath("data", "node-threads.sh").read_text(encoding="utf-8")


def read(where: str, text: str) -> Node:
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != FORMAT:
        raise NotEvidence(f"{where}: not what `kube-noob posture threads --script` prints on a node")
    node, now, done = Node(where), None, False
    for line in lines[1:]:
        kind, _, rest = line.partition("\t")
        if not line:
            continue
        try:
            if done:
                raise ValueError
            if kind == "process":
                pid, group = rest.split("\t", 1)
                now = Process(int(pid), group)
                node.processes.append(now)
            elif kind == "node":
                node.host = rest.partition("\t")[2]
            elif kind == "done":
                done = True
                if int(rest) != len(node.processes):
                    node.gaps.append(f"{where}: it counts {rest} processes and has {len(node.processes)}")
            elif now is None:
                raise ValueError
            elif kind == "exe":
                now.exe = rest
            elif kind == "status":
                key, value = rest.split("\t", 1)
                now.status[key] = value
            elif kind == "tracer":
                pid, exe, group = rest.split("\t", 2)
                now.tracer = pid, exe, group
            elif kind == "map":
                place, may, inode, own, path = rest.split("\t", 4)
                now.maps.append(Map(place, may, inode, int(own), path))
            elif kind == "maps":
                now.lines = int(rest)
            elif kind == "thread":
                tid, uid, cap, seccomp, nnp, at, name = rest.split("\t", 6)
                called = int(at, 16) if at.startswith("0x") else None
                now.threads.append(Thread(int(tid), uid, int(cap, 16), seccomp, nnp, called, name))
            elif kind == "rings":
                now.rings = int(rest)
            elif kind == "end":
                now.whole = int(rest) == now.pid
                now = None
            else:
                raise ValueError
        except (ValueError, IndexError):
            node.gaps.append(f"{where}: a line that the script does not write: {one_line(line)[:80]}")
            if len(node.gaps) > 20:
                raise NotEvidence(f"{where}: too much of it is not what the script writes") from None
    if not done:
        node.gaps.append(f"{where}: it ends before the script was done, so more may be missing")
    return node


# -- one process -------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Sign:
    """One thing about a process. ``key`` is the same in each copy of a workload that has it."""

    key: str
    level: str
    title: str
    text: str
    do: str


def makers(p: Process) -> list[str]:
    return sorted(
        {
            name
            for m in p.maps
            for look, name in _MAKERS
            if look.search(m.path.removesuffix(" (deleted)")) and m.inode != "0"
        }
    )


def _inside(p: Process, held: Sequence[Map]) -> int:
    spans = [tuple(int(x, 16) for x in m.where.split("-")) for m in held]
    return sum(t.at is not None and any(a <= t.at < b for a, b in spans) for t in p.threads)


def signs(p: Process) -> tuple[list[Sign], list[str]]:
    """What is odd about it, and what is explained but was not looked into."""
    out, said = list[Sign](), list[str]()
    who = one_line(p.exe or p.name)[:120]
    kept = "keep the pod for looking at and cut it off (kube-noob respond), and make a new one from the image"
    if p.exe.startswith("/memfd:"):
        runtime = p.name.startswith(("runc:[", "runc", "crun")) or "runc_cloned" in p.exe
        out.append(
            Sign(
                "memfd-program", "look" if runtime else "high", "a program runs from memory and from no file",
                f"{who} (process {p.pid}) has no file anywhere"
                + ("; the container runtime does so for a moment at each start, so look again" if runtime else ""),
                kept,
            )
        )  # fmt: skip
    elif p.exe.endswith(" (deleted)"):
        out.append(
            Sign(
                f"deleted-program:{p.exe}", "medium", "the file of a running program is gone",
                f"{who} (process {p.pid}) runs, and its file was deleted or replaced after it started",
                "an image is not changed while it runs: find out who replaced it",
            )
        )  # fmt: skip
    if _KERNEL.match(p.name) and p.exe:
        out.append(
            Sign(
                f"kernel-name:{p.name}", "high", "a program calls itself a part of the kernel",
                f"process {p.pid} is named {one_line(p.name)[:40]}, and it is {who}", kept,
            )
        )  # fmt: skip
    if p.tracer:
        pid, exe, group = p.tracer
        same = _ident(group) == _ident(p.group)
        out.append(
            Sign(
                f"traced:{exe}", "medium", "another process holds this one and can change it",
                f"{who} (process {p.pid}) is traced by {one_line(exe)[:120] or 'process ' + pid}, "
                + ("in the same container" if same else "in another container" if group else "on the node itself"),
                "a debugger does this; if nobody debugs here, treat it as an attack",
            )
        )  # fmt: skip
    makes = makers(p)
    sizes, writable = Counter[str](), set[str]()
    for m in p.maps:
        if m.own and m.inode != "0" and not m.path.startswith("/memfd:"):
            sizes[m.path] += m.own
            writable |= {m.path} if "w" in m.may else set()
    for path, size in sorted(sizes.items()):
        out.append(
            Sign(
                f"changed-code:{path}", "medium", "code in memory is not what the file says",
                f"{size} KiB of {one_line(path)[:120]} were changed in process {p.pid} after it was loaded"
                + (", and it can still be written to while it can run" if path in writable else ""),
                "a tracer that puts its hooks there does this, and so does somebody who puts his own code there: find "
                "out which tracer runs on this node",
            )
        )  # fmt: skip
    bare = [m for m in p.maps if m.inode == "0" and not m.path.startswith(_KERNELS_OWN)]
    loose = [m for m in p.maps if m.inode != "0" and (m.path.startswith("/memfd:") or m.path.endswith(" (deleted)"))]
    loose = [m for m in loose if m.path != p.exe]
    for held, key, title, what in (
        (bare, "code-without-file", "memory that can run comes from no file", "belong to no file"),
        (loose, "code-of-lost-file", "a library that is loaded has no file any more", "come from a file that is gone"),
    ):  # fmt: skip
        if not held:
            continue
        # A thread that waits in the kernel shows where it called from. What Java or V8 write calls the kernel through
        # a library and never by itself, so a call that came from such memory is odd in them too.
        busy, open_ = _inside(p, held), sum("w" in m.may for m in held)
        if makes and not busy:
            parts = many(len(held), "part")
            said.append(
                f"{who} (process {p.pid}): {parts} of memory that can run {what}; {', '.join(makes)} makes such"
            )
            continue
        names = sorted({one_line(m.path)[:80] for m in held if m.path})
        out.append(
            Sign(
                key, "high" if busy else "medium", title,
                f"{many(len(held), 'part')} of process {p.pid} ({who}) {what}"
                + (f": {', '.join(names[:3])}" if names else "")
                + (f"; {open_} can be written too" if open_ else "")
                + (f"; {many(busy, 'thread')} called the kernel from there" if busy else "")
                + (
                    f". {', '.join(makes)} makes such memory, but calls the kernel through its libraries"
                    if makes
                    else ". Nothing that makes its own code is loaded in it"
                ),
                kept if busy else "find out what in this program makes code; if nothing does, treat it as an attack",
            )
        )  # fmt: skip
    for path in sorted({m.path for m in p.maps if m.path.startswith(_WRITABLE) and not m.path.endswith(" (deleted)")}):
        out.append(
            Sign(
                f"code-from:{re.sub(r'[0-9a-f]{6,}|[0-9]{3,}', '*', path)}", "look" if makes else "medium",
                "code was loaded from a folder that anybody can write to",
                f"{one_line(path)[:120]} is loaded in process {p.pid} ({who})"
                + (f"; {', '.join(makes)} unpacks its libraries so" if makes else ""),
                "put it into the image, and make the root file system read-only",
            )
        )  # fmt: skip
    if p.threads:
        first = next((t for t in p.threads if t.tid == p.pid), p.threads[0])
        more = [t for t in p.threads if (first.seccomp == "2" and t.seccomp == "0") or t.cap & ~first.cap]
        if more:
            what = "no seccomp filter" if first.seccomp == "2" and more[0].seccomp == "0" else "more capabilities"
            tail = " and the first thread has one" if "filter" in what else " than the first"
            out.append(
                Sign(
                    f"thread-rights:{what}", "medium", "some threads may do what the program itself may not",
                    f"{many(len(more), 'thread')} of process {p.pid} ({who}), such as {one_line(more[0].name)[:32]}, "
                    f"{'has' if len(more) == 1 else 'have'} {what}{tail}",
                    "the program gave up its rights after it had started threads, so the fence has a hole: whoever "
                    "takes one of these threads is not held by it",
                )
            )  # fmt: skip
    if p.rings:
        out.append(
            Sign(
                "io_uring", "look", "it uses io_uring",
                f"process {p.pid} ({who}) has {p.rings}: what it reads, writes and sends through them passes "
                "sensors that watch system calls",
                "refuse io_uring_setup in its seccomp profile when it does not need it (RuntimeDefault does)",
            )
        )  # fmt: skip
    return out, said


def _ident(group: str) -> str:
    held = _ID.findall(group)
    return held[-1] if held else ""


# -- all of them -------------------------------------------------------------------------------------------------------


def report(nodes: Iterable[tuple[str, str]], objects: Iterable[Obj] = (), accept: Sequence[str] = ()) -> Obj:
    held = [read(where, text) for where, text in nodes]
    docs = [o for o in objects if isinstance(o, dict)]
    boxes = {c.ident: c for c in applied.containers(docs) if c.ident}
    gaps = [g for n in held for g in n.gaps]
    #: workload and container -> its copies -> what each has
    copies: dict[tuple[str, str], dict[str, dict[str, Sign]]] = defaultdict(lambda: defaultdict(dict))
    explained: dict[tuple[str, str], list[str]] = defaultdict(list)
    names: dict[str, str] = {}
    seen, processes = set[str](), 0
    unread = set[str]()  # workloads of which not all was read
    for n in held:
        for p in n.processes:
            limits.check_time("reading the processes", evidence=True)
            ident = _ident(p.group)
            seen.add(ident)
            processes += 1
            box = boxes.get(ident)
            at = f"container {ident[:12]} on {n.host or n.where}"
            work, inner = (f"{box.namespace}/{box.owner}", box.name) if box else (at, "")
            names[ident] = f"{box.namespace}/{box.pod}/{box.name}" if box else at
            found, said = signs(p)
            mine = copies[work, inner][ident]
            for s in found:
                old = mine.get(s.key)
                if old is None or _LEVELS[s.level] < _LEVELS[old.level]:
                    mine[s.key] = s
            explained[work, inner] += [f"{names[ident]}: {x}" for x in said]
            if p.status.get("State", "").startswith("Z"):
                continue
            if not p.whole or not p.threads:
                gaps.append(f"process {p.pid} of {names[ident]} was gone before all of it was read")
                unread.add(work)
            elif p.lines == 0 or p.lines is None or not p.exe:
                gaps.append(f"the memory of process {p.pid} of {names[ident]} could not be read (run it as root)")
                unread.add(work)
    if docs:
        there = {n.host for n in held}
        for c in boxes.values():
            if c.ident not in seen and (c.node in there or not c.node):
                what = f"{c.namespace}/{c.pod}/{c.name} runs on {c.node or 'a node'} by its status"
                gaps.append(f"{what}, and the node shows no process of it")
        lost = sorted(names[i] for i in seen if i not in boxes)
        if lost:
            are = "is" if len(lost) == 1 else "are"
            gaps.append(
                f"{many(len(lost), 'container')} on the nodes {are} in no pod that was given, such as {lost[0]}"
            )
    rows, used = [], set()
    for (work, inner), whole in copies.items():
        count = Counter(k for s in whole.values() for k in s)
        for key, n_ in count.items():
            have = sorted(i for i, s in whole.items() if key in s)
            sign = min((whole[i][key] for i in have), key=lambda s: _LEVELS[s.level])
            level, odd = sign.level, 0 < n_ < len(whole) and n_ <= len(whole) / 2
            if len(whole) == 1:
                beside = "there is no other copy of it here to hold it against"
            elif odd:
                beside = f"{n_} of its {len(whole)} copies {'has' if n_ == 1 else 'have'} this and the others do not"
                level = {"medium": "high"}.get(level, level)
            elif n_ == len(whole):
                beside = f"all {n_} copies have it, so it is how this program is or a tool that is on every node"
                if level == "medium" and key.startswith(("changed-code", "code-without-file", "code-of-lost-file")):
                    level = "look"
            else:
                beside = f"{n_} of its {len(whole)} copies have it"
            ident = hashlib.sha256(f"{work}|{inner}|{key}".encode()).hexdigest()[:10]
            used.add(ident)
            rows.append(
                {
                    "id": ident, "level": level, "what": sign.title, "workload": work, "container": inner,
                    "in": [names[i] for i in have], "why": sign.text, "copies": beside, "do": sign.do,
                    "accepted": ident in accept,
                }
            )  # fmt: skip
    rows.sort(key=lambda x: (_LEVELS[str(x["level"])], x["workload"], x["container"], x["what"], x["id"]))
    return {
        "schema": "kube-noob/threads v1",
        "command": "posture threads",
        "nodes": [n.host or n.where for n in held],
        "containers": len(seen),
        "processes": processes,
        "threads": sum(len(p.threads) for n in held for p in n.processes),
        "findings": rows,
        #: Workloads of which every process that was there was read
        "looked": {
            w: len(by) for (w, _), by in sorted(copies.items()) if w not in unread and not w.startswith("container ")
        },
        "explainedNotLookedInto": sorted(x for v in explained.values() for x in v),
        "notDetermined": gaps,
        "unused": sorted(set(accept) - used),
        "limits": LIMITS,
    }


def exit_code(r: Obj) -> int:
    if any(x["level"] != "look" and not x["accepted"] for x in r["findings"]):
        return 1
    return 5 if r["notDetermined"] or r["unused"] or not r["processes"] else 0


def text(r: Obj, most: int = 10) -> str:
    bad = [x for x in r["findings"] if x["level"] != "look" and not x["accepted"]]
    size = f"{many(r['threads'], 'thread')} of {many(r['processes'], 'process', 'processes')} in "
    size += many(r["containers"], "container")
    if not r["processes"]:
        out = ["No process of a container is in it, so nothing is known."]
    else:
        out = [
            f"{many(len(bad), 'thing')} to act on in {size}" if bad else f"Nothing to act on in {size}, at that moment."
        ]
    for x in r["findings"]:
        if x["accepted"]:
            continue
        where = x["workload"] + (f"/{x['container']}" if x["container"] else "")
        out += ["", f"{x['level'].upper():8} {x['what']}  [{x['id']}]", f"         {where}: {', '.join(x['in'][:3])}"]
        out += [f"         {x['why']}", f"         {x['copies']}", f"         Do: {x['do']}"]
    if any(x["accepted"] for x in r["findings"]):
        out += ["", "Accepted: " + ", ".join(x["id"] for x in r["findings"] if x["accepted"])]
    for title, key in (
        ("Explained, and not looked into:", "explainedNotLookedInto"),
        ("Not determined:", "notDetermined"),
    ):
        if r[key]:
            out += ["", title, *(f"  - {x}" for x in r[key][:most])]
            if len(r[key]) > most:
                out.append(f"  and {len(r[key]) - most} more, all in --format json")
    if r["unused"]:
        out += ["", "--accept names what is not here: " + ", ".join(r["unused"])]
    return "\n".join([*out, "", *(f"Limit: {x}" for x in r["limits"])])
