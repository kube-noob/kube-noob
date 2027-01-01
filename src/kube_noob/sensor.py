"""``kube-noob posture sensor``: which programs start in a node's containers, without eBPF, and what it stops (G708).

It is optional, runs nowhere unless somebody puts it there, and has no way to the API server. It asks the kernel's
fanotify to tell of each program that is opened to be run on the file systems of the containers, and writes what it
hears in the form of Tetragon's export. So ``posture lookout``, ``posture investigate``, ``rhacs runtime`` and
``posture contain`` read it as they read Tetragon's, and so does whatever else reads that.

What it does not see is written down, because each of these is a way past it:

- a script handed to a shell (``sh script.sh``) is a start of the shell, and a program handed to the loader
  (``ld.so ./program``) is a start of the loader. Both are told with their arguments, when those could be read.
- a program that is in no file (memfd) raises no event. A sweep over /proc finds it when it is still there.
- what ran in a container before this looked at it is found by the sweep too, and is marked as found late.
- it knows programs, and not files that are read, connections or system calls.

``--refuse NAMESPACE`` refuses to start what was written into a container after it began: a tool that was fetched, a
program that was changed. That needs no list and no learning. How it is kept from stopping a node:

- without it no event waits for an answer, so nothing can be held up.
- it is only asked about the containers of the namespaces that are named, and about their own file systems. One that
  shares the node's is left out and named, so the kubelet, the runtime and a login are never asked about.
- the answer is given from what is in memory and before anything is written. A second process, started before the
  first asks the kernel for anything, kills it when it gives no sign for two seconds. The kernel then lets all that
  waits go on. It starts again without refusing, and says so.
- whatever is not certain is let through and told. It fails open on purpose.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import json
import os
import queue
import re
import resource
import select
import signal
import stat
import struct
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from kube_noob.sanitize import one_line

Obj = dict[str, Any]
_ID = re.compile(r"[0-9a-f]{64}")
_LOG = re.compile(r"(?P<pod>[a-z0-9.-]+)_(?P<ns>[a-z0-9-]+)_(?P<name>[a-z0-9-]+)-(?P<id>[0-9a-f]{64})\.log\Z")
_LOADER = re.compile(rb"/[\x21-\x7e]{0,200}/?(ld[\w.-]*\.so[\w.-]*)\x00")
# include/uapi/linux/fanotify.h
_CLOEXEC, _NONBLOCK, _CONTENT = 1, 2, 4
_ADD, _MOUNT, _FILESYSTEM = 1, 0x10, 0x100
_EXEC, _EXEC_PERM, _OVERFLOW = 0x1000, 0x40000, 0x4000
_ALLOW, _DENY = 1, 2
_EVENT = struct.Struct("=IBBHQii")
_NO_PROGRAMS = {
    "proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "devtmpfs", "securityfs", "debugfs", "tracefs", "bpf",
    "pstore", "configfs", "fusectl", "hugetlbfs", "binfmt_misc", "nsfs", "efivarfs",
}  # fmt: skip
_MANY = {"busybox", "toybox", "coreutils"}
_HASHED = 256 * 1024 * 1024
_HUNG = 2.0
_SWEEP = 10.0
_LOOK = 1.0
_BEAT = 30.0
_WAITING = 4096
_AT_ONCE = 128
_HALF = re.compile("[\ud800-\udfff]")  # a byte of a name that is no letter, as Python holds it


class SensorError(RuntimeError):
    """The kernel does not let it, and why."""


class SensorDied(RuntimeError):
    """A part of it has ended, so it cannot go on."""


def _room() -> int:
    most = resource.getrlimit(resource.RLIMIT_NOFILE)
    with contextlib.suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_NOFILE, (most[1], most[1]))
        most = resource.getrlimit(resource.RLIMIT_NOFILE)
    # One read of the kernel's list opens as many files as it has events.
    return _WAITING if most[0] == resource.RLIM_INFINITY else max(16, min(_WAITING, (most[0] - _AT_ONCE) // 2))


def _z(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _read(path: str, most: int = 65536) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(most)
    except OSError:
        return b""


# -- the kernel --------------------------------------------------------------------------------------------------------


class Kernel:
    """fanotify, through the C library. Nothing here knows of containers."""

    def __init__(self, ask: bool) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        self.ask = ask
        self.fd = self.libc.fanotify_init(_CLOEXEC | _NONBLOCK | (_CONTENT if ask else 0), os.O_RDONLY | os.O_CLOEXEC)
        if self.fd < 0:
            code = ctypes.get_errno()
            why = {
                1: "it needs CAP_SYS_ADMIN",
                38: "this kernel has no fanotify",
                22: "this kernel cannot ask",
            }
            raise SensorError(f"fanotify: {why.get(code, os.strerror(code))}")

    def mark(self, path: str, how: int) -> str:
        """Nothing when it is watched, else why not."""
        mask = _EXEC_PERM if self.ask else _EXEC
        if self.libc.fanotify_mark(self.fd, _ADD | how, mask, -100, os.fsencode(path)) == 0:
            return ""
        return os.strerror(ctypes.get_errno())

    def events(self) -> Iterable[tuple[int, int, int]]:
        try:
            data = os.read(self.fd, _AT_ONCE * _EVENT.size)
        except BlockingIOError:
            return
        at = 0
        while at + _EVENT.size <= len(data):
            size, version, _, _, mask, fd, pid = _EVENT.unpack_from(data, at)
            if version != 3 or size < _EVENT.size:
                raise SensorError("this kernel speaks another version of fanotify")
            yield mask, fd, pid
            at += size

    def answer(self, fd: int, word: int) -> None:
        with contextlib.suppress(OSError):  # the process is gone already
            os.write(self.fd, struct.pack("=iI", fd, word))


# -- the node ----------------------------------------------------------------------------------------------------------


@dataclass
class Box:
    """A container that was found on the node."""

    id: str
    began: float
    namespace: str = ""
    pod: str = ""
    name: str = ""
    unwatched: list[str] = field(default_factory=list)


@dataclass
class Known:
    number: str
    binary: str
    args: str
    uid: int
    began: float
    box: Box | None
    parent: str
    inode: tuple[int, int] | None = None
    script: bool = False


class Node:
    def __init__(self, proc: str = "/proc", logs: str = "/var/log/containers") -> None:
        self.proc, self.logs = proc, logs
        self.name = _read(f"{proc}/sys/kernel/hostname").decode("utf-8", "replace").strip()
        self.ticks = os.sysconf("SC_CLK_TCK")
        self.names: dict[str, tuple[str, str, str]] = {}

    def box_of(self, pid: int) -> str:
        for line in _read(f"{self.proc}/{pid}/cgroup").decode("utf-8", "replace").splitlines():
            if "crio-conmon-" not in line and (found := _ID.findall(line)):
                return str(found[-1])
        return ""

    def began(self, pid: int) -> tuple[float, int]:
        """When a process began, and what started it. By how long it is up, since the boot's own time is in seconds."""
        fields = _read(f"{self.proc}/{pid}/stat").rpartition(b")")[2].split()
        up = _read(f"{self.proc}/uptime").split()
        if len(fields) < 20 or not up:
            return 0.0, 0
        return time.time() - float(up[0]) + int(fields[19]) / self.ticks, int(fields[1])

    def pids(self) -> list[int]:
        return [int(x) for x in os.listdir(self.proc) if x.isdigit()]

    def called(self, ident: str) -> tuple[str, str, str]:
        """Namespace, pod and container, from the names of the kubelet's log files. No question to the API server."""
        if ident not in self.names:
            try:
                files = os.listdir(self.logs)
            except OSError:
                files = []
            for f in files:
                if m := _LOG.match(f):
                    self.names[m["id"]] = m["ns"], m["pod"], m["name"]
        return self.names.get(ident, ("", "", ""))

    def mounts(self, pid: int) -> list[tuple[str, str, str]]:
        out = []
        for line in _read(f"{self.proc}/{pid}/mountinfo", 4 << 20).decode("utf-8", "surrogateescape").splitlines():
            left, _, right = line.partition(" - ")
            a, b = left.split(" "), right.split(" ")
            if len(a) > 5 and b[0]:
                point = re.sub(r"\\(\d{3})", lambda m: chr(int(m[1], 8)), a[4])
                out.append((point, a[5], b[0]))
        return out


# -- the one that listens ----------------------------------------------------------------------------------------------


class Worker:
    """The first thread asks, answers and gives a sign. The second reads, sums and writes, and may be slow."""

    def __init__(
        self, node: Node, out: IO[str], tell: Callable[[str], None], refuse: Sequence[str] = (), beat: int = -1
    ) -> None:
        self.node, self.out, self.tell, self.refuse, self.beat = node, out, tell, frozenset(refuse), beat
        self.kernel = Kernel(False)
        #: The one that has to be answered. It is only asked for containers where something is to be refused
        self.strict = Kernel(True) if refuse else None
        self.boxes: dict[str, Box] = {}
        self.known: OrderedDict[int, Known] = OrderedDict()
        # Each one that waits holds a file open, and a node that starts much must not run this out of them: then it
        # could not even answer. So the queue ends before the files do, and what does not fit is counted as lost.
        self.work: queue.Queue[tuple[float, int, int, bool, str]] = queue.Queue(_room())
        self.lost = self.refused = self.told = 0
        self.stop = threading.Event()
        self.sums: OrderedDict[tuple[int, ...], str] = OrderedDict()
        self.skip: tuple[int, str] = (0, "")
        self.why = ""
        self.own = {os.stat("/").st_dev}
        with contextlib.suppress(OSError):
            self.own.add(os.stat(f"{node.proc}/1/root/").st_dev)

    # which containers there are

    def look(self) -> None:
        there: dict[str, list[int]] = {}
        for pid in self.node.pids():
            if ident := self.node.box_of(pid):
                there.setdefault(ident, []).append(pid)
        for ident in [i for i in self.boxes if i not in there]:
            del self.boxes[ident]
        for ident, pids in there.items():
            old = self.boxes.get(ident)
            if old is not None:
                # The kubelet writes the name of a new container a moment after it began.
                if old.pod or not (named := self.node.called(ident))[1]:
                    continue
                old.namespace, old.pod, old.name = named
                if old.namespace in self.refuse:
                    self._watch(old, min(pids))
                continue
            times = [t for t, _ in map(self.node.began, pids) if t]
            if not times:
                continue
            box = Box(ident, min(times), *self.node.called(ident))
            self._watch(box, min(pids))
            self.boxes[ident] = box
            for why in box.unwatched:
                self.tell(f"NOT WATCHED {self._shown(box)}: {why}")

    @staticmethod
    def _shown(box: Box) -> str:
        return f"{box.namespace}/{box.pod}/{box.name}" if box.pod else f"container {box.id[:12]}"

    def _watch(self, box: Box, pid: int) -> None:
        root = f"{self.node.proc}/{pid}/root"
        kernel = self.strict if self.strict is not None and box.namespace in self.refuse else self.kernel
        box.unwatched.clear()
        try:
            if os.stat(f"{root}/").st_dev in self.own:
                box.unwatched.append("its root is on the node's own file system, which is never asked about")
            elif why := kernel.mark(f"{root}/", _FILESYSTEM):
                box.unwatched.append(f"its root: {why}")
        except OSError as exc:
            box.unwatched.append(f"its root: {exc.strerror}")
        for point, options, kind in self.node.mounts(pid):
            if point == "/" or kind in _NO_PROGRAMS or "noexec" in options.split(","):
                continue
            try:
                if not stat.S_ISDIR(os.stat(root + point).st_mode):
                    continue
            except OSError:
                continue
            # Only this mount and not the file system under it: a volume is a folder on the node's disk.
            if why := kernel.mark(root + point, _MOUNT):
                box.unwatched.append(f"its volume at {point}: {why}")

    # the first thread

    def listen(self, until: float | None = None) -> None:
        poll, last = select.poll(), 0.0
        kernels = [k for k in (self.strict, self.kernel) if k is not None]
        for k in kernels:
            poll.register(k.fd, select.POLLIN)
        writer = threading.Thread(target=self._write_all, daemon=True)
        self.look()
        writer.start()
        while not self.stop.is_set() and (until is None or time.monotonic() < until):
            if not writer.is_alive():
                raise SensorDied("the part that writes has ended")
            if self.beat >= 0:
                os.write(self.beat, b".")
            poll.poll(200)
            for k in kernels:
                for mask, fd, pid in k.events():
                    self._one(k, mask, fd, pid)
            if time.monotonic() - last > _LOOK:
                last = time.monotonic()
                self.look()
        for k in kernels:
            os.close(k.fd)
        self.stop.set()
        writer.join(5)

    def _one(self, kernel: Kernel, mask: int, fd: int, pid: int) -> None:
        if fd < 0:
            self.lost += bool(mask & _OVERFLOW)
            return
        ident, no = "", False
        try:
            ident = self.node.box_of(pid)
            if mask & _EXEC_PERM:
                no = self._is_late(fd, ident)
        finally:
            if mask & _EXEC_PERM:
                kernel.answer(fd, _DENY if no else _ALLOW)
        self.refused += no
        try:
            self.work.put_nowait((time.time(), fd, pid, no, ident))
        except queue.Full:
            os.close(fd)
            self.lost += 1

    def _is_late(self, fd: int, ident: str) -> bool:
        """Whether the file was written, or anything of it changed, after the container began. The kernel sets that time
        itself, and nobody in the container can turn it back."""
        box = self.boxes.get(ident)
        return box is not None and box.namespace in self.refuse and os.fstat(fd).st_ctime > box.began

    # the second thread

    def _write_all(self) -> None:
        swept, beat, gone = 0.0, time.monotonic(), 0
        while not (self.stop.is_set() and self.work.empty()):
            try:
                at, fd, pid, no, ident = self.work.get(timeout=0.2)
            except queue.Empty:
                pass
            else:
                try:
                    self._started(at, fd, pid, no, ident)
                except Exception as exc:  # noqa: BLE001 -- one that cannot be told must not end the telling
                    self._failed(exc)
                finally:
                    os.close(fd)
            now = time.monotonic()
            try:
                if now - swept > _SWEEP and self.work.empty():
                    swept = now
                    self._sweep()
                if self.lost > gone:
                    self._line(
                        {"rate_limit_info": {"number_of_dropped_process_events": str(self.lost - gone)}}, time.time()
                    )
                    gone = self.lost
                if now - beat > _BEAT:
                    # So that a quiet node and a dead sensor are not the same to who reads this.
                    beat = now
                    self._line({"test": {"arg0": str(self.told)}}, time.time())
            except Exception as exc:  # noqa: BLE001 -- the same
                self._failed(exc, count=self.lost == gone)

    def _failed(self, exc: Exception, *, count: bool = True) -> None:
        self.lost += count
        if (why := f"{type(exc).__name__}: {exc}") != self.why:
            self.why = why
            self.tell(f"NOT TOLD: {why}")

    def _line(self, body: Obj, at: float) -> None:
        line = json.dumps({**body, "node_name": self.node.name, "time": _z(at)}, ensure_ascii=False)
        # A name on Linux is bytes and need not be text. What is no letter is written as its number.
        self.out.write(_HALF.sub(lambda m: f"\\\\x{ord(m[0]) & 0xFF:02x}", line) + "\n")
        self.out.flush()

    def _started(self, at: float, fd: int, pid: int, no: bool, ident: str) -> None:
        held = os.fstat(fd)
        binary = os.readlink(f"/proc/self/fd/{fd}")
        head = os.pread(fd, 4096, 0)
        box = self.boxes.get(ident) or (Box(ident, 0.0, *self.node.called(ident)) if ident else None)
        # The loader, or the shell of a script, of the start that was just told. It is left out only when it is known
        # to be of the image: what somebody brought along is told, whatever it was started by.
        image = box is None or (box.began > 0 and held.st_ctime <= box.began)
        follows = self.skip == (pid, binary.rpartition("/")[2]) and image and not no
        script = head[:2] == b"#!"
        if script:
            words = head[2:].split(b"\n")[0].split()
            self.skip = pid, os.fsdecode(words[0].rpartition(b"/")[2]) if words else ""
        else:
            loader = _LOADER.search(head)
            self.skip = pid, os.fsdecode(loader[1]) if loader else ""
        if follows:
            return
        args, sure = "", False
        inode = (held.st_dev, held.st_ino)
        if not no:
            args, sure = self._args(pid, binary, None if script else inode)
        more: Obj = {"sha256": self._sum(fd, held), "argumentsRead": sure}
        if box and box.began:
            more["writtenAfterStart"] = held.st_ctime > box.began
        if no:
            more["refused"] = True
            self.tell(f"REFUSED {self._shown(box) if box else ident}: {binary} was written after the container began")
        self._tell(at, pid, binary, args, box, "execve clone", more, inode, script)

    def _args(self, pid: int, binary: str, inode: tuple[int, int] | None) -> tuple[str, bool]:
        """The arguments, when they are of this program: the event comes before the program is there."""
        for _ in range(25):
            try:
                now = os.stat(f"{self.node.proc}/{pid}/exe")
            except OSError:
                return "", False
            if inode is None or (now.st_dev, now.st_ino) == inode:
                return self._words(pid, binary), inode is not None
            time.sleep(0.002)
        return "", False

    def _words(self, pid: int, binary: str) -> str:
        words = _read(f"{self.node.proc}/{pid}/cmdline", 8192).split(b"\0")
        words = words[:-1] if words[-1] == b"" else words  # each word ends with one, the last too
        first = os.fsdecode(words[0].rpartition(b"/")[2]).lstrip("-") if words else ""
        # One program that is many, by the name it is called with: `id` is `busybox id`.
        many = binary.rpartition("/")[2] in _MANY and first not in ("", binary.rpartition("/")[2])
        words = [os.fsencode(first), *words[1:]] if many else words[1:]
        return " ".join(f'"{w}"' if " " in w else w for w in (x.decode("utf-8", "replace") for x in words))[:4096]

    def _sum(self, fd: int, held: os.stat_result) -> str:
        key = (held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns, held.st_ctime_ns)
        if key not in self.sums:
            if held.st_size > _HASHED or not stat.S_ISREG(held.st_mode):
                return ""
            if self.work.qsize() > self.work.maxsize // 2:
                return ""  # with this many waiting, that it was started matters more than its sum
            h, at = hashlib.sha256(), 0
            while part := os.pread(fd, 1 << 20, at):
                h.update(part)
                at += len(part)
            self.sums[key] = h.hexdigest()
            while len(self.sums) > 10_000:
                self.sums.popitem(last=False)
        return self.sums[key]

    def _tell(
        self, at: float, pid: int, binary: str, args: str, box: Box | None, flags: str, more: Obj,
        inode: tuple[int, int] | None, script: bool = False,
    ) -> None:  # fmt: skip
        began, above = self.node.began(pid)
        parent = self._parent(above) if above else None
        try:
            uid = os.stat(f"{self.node.proc}/{pid}").st_uid
        except OSError:
            uid = -1
        number = base64.b64encode(f"{self.node.name}:{int((began or at) * 1e9)}:{pid}:{self.told}".encode()).decode()
        one = Known(number, binary, args, uid, began or at, box, parent.number if parent else "", inode, script)
        self.known[pid] = one
        self.known.move_to_end(pid)
        while len(self.known) > 100_000:
            self.known.popitem(last=False)
        self.told += 1
        body = {"process": {**self._shape(one, pid), "flags": flags}}
        if binary.startswith("/memfd:"):
            body["process"]["binary_properties"] = {"file": {"path": binary, "inode": {"links": 0}}}
        if parent:
            body["parent"] = self._shape(parent, above)
        self._line({"process_exec": body, "kube_noob": more}, at)

    def _parent(self, pid: int) -> Known | None:
        began, above = self.node.began(pid)
        old = self.known.get(pid)
        if old is not None and abs(old.began - began) < 0.1:
            return old
        if not began:
            return None
        try:
            binary = os.readlink(f"{self.node.proc}/{pid}/exe")
        except OSError:
            binary = ""
        ident = self.node.box_of(pid)
        number = base64.b64encode(f"{self.node.name}:{int(began * 1e9)}:{pid}".encode()).decode()
        return Known(number, binary, self._words(pid, binary), -1, began, self.boxes.get(ident), str(above))

    @staticmethod
    def _shape(k: Known, pid: int) -> Obj:
        out: Obj = {
            "exec_id": k.number,
            "pid": pid,
            "binary": k.binary,
            "start_time": _z(k.began),
            "parent_exec_id": k.parent,
        }
        if k.uid >= 0:
            out["uid"] = k.uid
        if k.args:
            out["arguments"] = k.args
        if k.box:
            out["docker"] = k.box.id[:31]
            if k.box.pod:
                box: Obj = {"id": f"containerd://{k.box.id}", "name": k.box.name}
                if k.box.began:
                    box["start_time"] = _z(k.box.began)
                out["pod"] = {"namespace": k.box.namespace, "name": k.box.pod, "container": box}
        return out

    def _sweep(self) -> None:
        """What runs and was never told: it was there before, or it came past."""
        for pid in self.node.pids():
            ident = self.node.box_of(pid)
            box = self.boxes.get(ident)
            if box is None:
                continue
            try:
                exe, now = os.readlink(f"{self.node.proc}/{pid}/exe"), os.stat(f"{self.node.proc}/{pid}/exe")
            except OSError:
                continue
            old = self.known.get(pid)
            began, above = self.node.began(pid)
            same = old is not None and abs(old.began - began) < 0.1
            if same and old is not None and (old.script or old.inode in (None, (now.st_dev, now.st_ino))):
                continue
            if not same and (up := self._forked(above, (now.st_dev, now.st_ino))):
                # It was started by being copied from a program that was told, and is no other program.
                self.known[pid] = Known(
                    up.number, up.binary, up.args, up.uid, began, box, up.parent, up.inode, up.script
                )
                continue
            more = {"foundLate": True, "argumentsRead": True, "why": "it was there before this looked, or came past it"}
            self._tell(time.time(), pid, exe, self._words(pid, exe), box, "procFS", more, (now.st_dev, now.st_ino))

    def _forked(self, pid: int, inode: tuple[int, int]) -> Known | None:
        up = self.known.get(pid)
        return up if up is not None and (up.inode == inode or up.script) else None


# -- the one that watches it -------------------------------------------------------------------------------------------


def run(
    out: Path | None, *, refuse: Sequence[str] = (), seconds: float | None = None, proc: str = "/proc",
    logs: str = "/var/log/containers",
) -> int:  # fmt: skip
    """Two processes: this one watches, and the one that it starts listens. 1 when something was refused, 5 when
    something was not seen, else 0."""

    def tell(text: str) -> None:
        print(one_line(text), file=sys.stderr, flush=True)

    until = None if seconds is None else time.monotonic() + seconds
    asked, bad, no = list[int](), False, False
    refusing = tuple(refuse)

    def ask(*_: Any) -> None:
        asked.append(1)

    before = {s: signal.signal(s, ask) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        while not asked and (until is None or time.monotonic() < until):
            hear, beat = os.pipe()
            # Before anything is asked of the kernel, so that this process holds no part of it.
            child = os.fork()
            if child == 0:
                os.close(hear)
                os._exit(_child(out, tell, refusing, beat, until, proc, logs))
            os.close(beat)
            code = _watch(child, hear, asked, bool(refusing))
            os.close(hear)
            if code < 0 and not asked:
                bad = True
                if refusing:
                    tell("STOPPED REFUSING: it gave no sign, so it was ended and what waited was let through")
                    refusing = ()
                else:
                    tell("IT WAS ENDED, and what was started in between is found late or not at all")
                time.sleep(0.5)
            elif code == 2:
                return 2
            else:
                bad |= bool(code & 4)
                no |= bool(code & 1)
                break
    finally:
        for s, how in before.items():
            signal.signal(s, how)
    return 1 if no else 5 if bad else 0


def _child(
    out: Path | None,
    tell: Callable[[str], None],
    refuse: Sequence[str],
    beat: int,
    until: float | None,
    proc: str,
    logs: str,
) -> int:
    try:
        # It must not go on alone when the one that watches it is gone.
        ctypes.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)
        with contextlib.ExitStack() as held:
            stream: IO[str] = sys.stdout if out is None else held.enter_context(_File(out))  # type: ignore[arg-type]
            worker = Worker(Node(proc, logs), stream, tell, refuse, beat)
            for s in (signal.SIGTERM, signal.SIGINT):
                signal.signal(s, lambda *_: worker.stop.set())
            worker.listen(until)
            unseen = worker.lost or any(b.unwatched for b in worker.boxes.values())
            return (1 if worker.refused else 0) | (4 if unseen else 0)
    except SensorError as exc:
        tell(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 -- whatever it is, the other process has to know
        tell(f"it failed: {type(exc).__name__}: {exc}")
        os.kill(os.getpid(), signal.SIGKILL)
        return 3


def _watch(child: int, hear: int, asked: list[int], strict: bool) -> int:
    """Until the child ends. -1 when it was ended because it gave no sign, or by somebody else."""
    ended = False
    while True:
        if asked and not ended:
            os.kill(child, signal.SIGTERM)
            ended = True
        try:
            heard = select.select([hear], [], [], _HUNG if strict else 30)[0]
        except InterruptedError:
            continue
        if heard and os.read(hear, 65536):
            continue
        if not heard:
            os.kill(child, signal.SIGKILL)
        _, how = os.waitpid(child, 0)
        return os.waitstatus_to_exitcode(how) if heard else -1


class _File:
    """A file that begins anew at 64 MiB and keeps the one before, so that a node's disk does not fill."""

    def __init__(self, path: Path, most: int = 64 << 20) -> None:
        self.path, self.most, self.f = path, most, path.open("a", encoding="utf-8")

    def __enter__(self) -> _File:
        return self

    def __exit__(self, *_: Any) -> None:
        self.f.close()

    def write(self, text: str) -> None:
        if self.f.tell() + len(text) > self.most:
            self.f.close()
            os.replace(self.path, self.path.with_name(self.path.name + ".1"))
            self.f = self.path.open("a", encoding="utf-8")
        self.f.write(text)

    def flush(self) -> None:
        self.f.flush()


def manifests(image: str, refuse: Sequence[str] = (), namespace: str = "kube-noob") -> list[Obj]:
    """The sensor beside the program that judges what it writes. The first has rights over the node and can reach
    nothing. The second reads one file and has no rights at all."""
    labels = {"app.kubernetes.io/name": "kube-noob-sensor"}
    shut = {
        "runAsUser": 0, "runAsNonRoot": False, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }  # fmt: skip
    asks = [x for ns in refuse for x in ("--refuse", ns)]
    sensor = {
        "name": "sensor",
        "image": image,
        "args": ["posture", "sensor", "--out", "/events/programs.log", *asks],
        "resources": {"requests": {"cpu": "50m", "memory": "96Mi"}, "limits": {"memory": "256Mi"}},
        "securityContext": {
            **shut,
            # SYS_ADMIN for fanotify, SYS_PTRACE for the roots of other processes, DAC_READ_SEARCH for their files.
            "capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH"]},
            "appArmorProfile": {"type": "Unconfined"},
        },
        "volumeMounts": [
            {"name": "events", "mountPath": "/events"},
            {"name": "names", "mountPath": "/var/log/containers", "readOnly": True},
        ],
    }
    judge = {
        "name": "lookout",
        "image": image,
        "args": ["posture", "lookout", "--events", "/events/programs.log", "--state", "/keep/state.json", "--keep",
                 "/keep/evidence", "--format", "json"],
        "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
        "securityContext": {**shut, "capabilities": {"drop": ["ALL"]}},
        "volumeMounts": [
            {"name": "events", "mountPath": "/events", "readOnly": True},
            {"name": "keep", "mountPath": "/keep"},
        ],
    }  # fmt: skip
    pod = {
        "hostPID": True,
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "tolerations": [{"operator": "Exists"}],
        "containers": [sensor, judge],
        "volumes": [
            {"name": "events", "emptyDir": {"sizeLimit": "256Mi"}},
            {"name": "names", "hostPath": {"path": "/var/log/containers", "type": "Directory"}},
            {"name": "keep", "hostPath": {"path": "/var/lib/kube-noob/sensor", "type": "DirectoryOrCreate"}},
        ],
    }
    level = {"pod-security.kubernetes.io/enforce": "privileged"}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace, "labels": level}},
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "kube-noob-sensor", "namespace": namespace},
            "spec": {"podSelector": {"matchLabels": labels}, "policyTypes": ["Ingress", "Egress"]},
        },
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": "kube-noob-sensor", "namespace": namespace, "labels": labels},
            "spec": {
                "selector": {"matchLabels": labels},
                "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
                "template": {"metadata": {"labels": labels}, "spec": pod},
            },
        },
    ]
