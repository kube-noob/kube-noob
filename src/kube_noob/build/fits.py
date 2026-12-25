"""``kube-noob build fits``: whether an image has what a pod asks it to run (G650).

A manifest and an image are written by different people, and nothing holds one to the other before a node does. Then the
container does not start, or its health check fails for ever, and the message is ``no such file or directory``. This
reads the image from an OCI layout on disk, the pods from manifests, and says for every container that uses the image:

- whether the program its command names is there, as runc looks for it (``exec.LookPath`` in the container's own PATH
  and working directory), and may be run by the container's user;
- whether what that program needs to start is there: the interpreter of a script's first line, a binary's dynamic
  loader, and a binary for the node's processor;
- whether the container may hold every capability that the program's file asks for (G652): the kernel does not start
  one that asks for more;
- the same for the programs of its exec probes and lifecycle hooks, and for the one program that a ``sh -c`` line runs;
- whether the user it runs as exists, and whether ``runAsNonRoot`` can be shown for it as the kubelet asks;
- whether its mounts and the image go together, and what they hide (G668, ``mounts.py``).

A program can also come from a volume, so nothing is said to be missing where one is mounted that nobody knows. Nothing
is run.
"""

from __future__ import annotations

import hashlib
import io
import re
import shlex
import struct
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from kube_noob.build import filecaps, mounts, oci

Obj = dict[str, Any]

#: What runc's PATH is when neither the image nor the pod sets one: containerd's (oci.WithDefaultPathEnv)
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_USERS, _GROUPS = "etc/passwd", "etc/group"
_HEAD, _LINE = 4096, 256  # what is read of a file, and what the kernel reads of a script's first line
_FAR = 16 << 20  # how far into a program the name of its loader is looked for
_MOST_ACCOUNTS = 1 << 20
_NESTED = 5  # interpreters that are scripts themselves, one after the other; the kernel follows no more
_INT32 = 2**31 - 1
_SHELLS = {"sh", "bash", "ash", "dash", "zsh", "busybox"}
#: What a shell does itself, so that no file has to be there
_BUILTIN = {
    ".", ":", "[", "alias", "bg", "break", "case", "cd", "command", "continue", "echo", "eval", "exec", "exit",
    "export", "false", "fg", "fi", "for", "function", "getopts", "hash", "if", "jobs", "kill", "let", "local",
    "printf", "pwd", "read", "readonly", "return", "select", "set", "shift", "source", "test", "time", "times",
    "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset", "until", "wait", "while", "declare",
    "builtin", "caller", "dirs", "disown", "enable", "help", "history", "mapfile", "popd", "pushd", "shopt",
    "suspend", "{", "}", "!", "then", "else", "elif", "do", "done", "esac",
}  # fmt: skip
#: An ELF file's machine and byte order -> the processor as an image names it
_MACHINES = {
    (62, "little"): "amd64", (183, "little"): "arm64", (3, "little"): "386", (40, "little"): "arm",
    (21, "little"): "ppc64le", (21, "big"): "ppc64", (22, "big"): "s390x", (243, "little"): "riscv64",
    (258, "little"): "loong64", (8, "little"): "mips64le", (8, "big"): "mips64",
}  # fmt: skip
#: The usual end of a health check's line, what makes a line more than one plain command, and the name it starts with
_OR_EXIT = re.compile(r"\|\|\s*(?:exit|false)(?:\s+[0-9]+)?\s*;?\s*\Z")
_MORE = re.compile(r"[;|&<>()`\n\\]")
_FIRST = re.compile(r"\s*(?:exec\s+)?([\w./+][\w./+-]*)(?=\s|\Z)")
_ORDER = ("high", "medium")
#: What the image's config shows without its layers
_BY_CONFIG = ("user-not-shown", "user-root", "no-command")

_LIMITS = [
    "It says whether the programs can start, and not whether they do their work.",
    "A ConfigMap or Secret that is taken whole with envFrom is held to set no PATH, unless it is in the files.",
    "Of a volume it knows what a ConfigMap or Secret of the files holds, and that an emptyDir is empty when the only "
    "container that has it starts. A program that another volume may bring is not determined.",
    "How a runtime mounts was tried with runc 1.5 and crun 1.14, and other versions may differ. The order of the "
    "mounts is containerd's; that of CRI-O was not tried.",
    "An admission webhook or OpenShift's SCC can change the pod. OpenShift gives it a user of its own and may drop its "
    "capabilities, and what is said of them here then does not hold.",
    "Only the first program of a sh -c line is looked for, and only where the line is one plain command.",
    "What a start script runs is not read. A program with capabilities that the arguments name is taken for one it "
    "may start.",
    "The files' rights are read from the image. Access lists and SELinux are not, nor whether the node starts programs "
    "for another processor by an emulator.",
]


@dataclass
class _User:
    """Who the container runs as, as far as the files say."""

    uid: int | None = None
    groups: frozenset[int] = frozenset()
    #: Root with the capability to pass over a file's rights, and with the one to read and to go through directories
    powerful: bool = False
    reads: bool = False
    #: Whether these are all its groups
    sure: bool = True


@dataclass
class _Box:
    """One container that uses the image."""

    where: str
    spec: Obj
    pod: Obj
    space: str
    given: mounts.Given  # what each ConfigMap and Secret of the files holds
    volumes: mounts.Volumes
    init: bool = False
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _facts(file: IO[bytes]) -> bytes:
    """What the kernel looks at first, small enough to keep of every file of an image: a script's first line, or of an
    ELF binary its processor, byte order, width and type and the loader it asks for ("?" where it is not found)."""
    head = file.read(_HEAD)
    if head[:4] != b"\x7fELF":
        return head[:_LINE] if head[:2] == b"#!" else head[:4]
    if len(head) < 64 or head[4] not in (1, 2) or head[5] not in (1, 2):
        return b"\x7fELF"
    end, wide = "<" if head[5] == 1 else ">", head[4] == 2
    kind, machine = struct.unpack_from(f"{end}HH", head, 16)
    loader: str | None = ""
    if row := _interp(head, end, wide):
        start, length = row
        # Some programs keep the name far into the file.
        if 0 < length <= 4096 and start + length <= _FAR:
            head += file.read(max(0, start + length - len(head)))
        named = head[start : start + length]
        loader = named.split(b"\0")[0].decode("utf-8", "replace") if 0 < length == len(named) else None
    elif row is None:
        loader = None
    said = "?" if loader is None else loader
    return f"\x7fELF {machine} {'little' if end == '<' else 'big'} {64 if wide else 32} {kind} {said}".encode()


def _interp(head: bytes, end: str, wide: bool) -> tuple[int, int] | tuple[()] | None:
    """Where an ELF file names its loader and how long the name is, () for none, None where the head does not say."""
    try:
        at = struct.unpack_from(f"{end}Q", head, 32)[0] if wide else struct.unpack_from(f"{end}I", head, 28)[0]
        size, many = struct.unpack_from(f"{end}HH", head, 54 if wide else 42)
        for i in range(many):
            row = at + i * size
            if struct.unpack_from(f"{end}I", head, row)[0] == 3:  # PT_INTERP
                start = struct.unpack_from(f"{end}Q" if wide else f"{end}I", head, row + (8 if wide else 4))[0]
                return start, struct.unpack_from(f"{end}Q" if wide else f"{end}I", head, row + (32 if wide else 16))[0]
    except struct.error:
        return None
    return ()


def _keep(path: str) -> bool | Callable[[IO[bytes]], bytes]:
    return (lambda f: f.read(_MOST_ACCOUNTS + 1)) if path in (_USERS, _GROUPS) else _facts


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _list(v: object) -> list[Any]:
    return v if isinstance(v, list) else []


def _name_of(image: object) -> str:
    """An image's name with the registry and the tag that are left out filled in, as the node does."""
    text = str(image or "").strip()
    name, at, digest = text.partition("@")
    host, slash, _ = name.partition("/")
    if not slash or not (host == "localhost" or "." in host or ":" in host):
        name = "docker.io/" + (name if slash else f"library/{name}")
    if at:
        return f"{name}@{digest}"
    return name if ":" in name.rpartition("/")[2] else f"{name}:latest"


# -- finding a program ------------------------------------------------------------------------------------------------


@dataclass
class _Look:
    """What became of looking for one path: "there", "gone", "denied" (this user may not run it), "covered" (a volume is
    mounted on the way, and nobody knows what it holds) or "dot" (PATH leads to it by a relative directory), the file
    it came to, and the volume that hides the one of the image."""

    how: str
    file: str = ""
    by: str = ""


@dataclass
class _Account:
    name: str
    uid: int
    gid: int


class _Image:
    """What every container that uses the image shares: its directories and its accounts, read once."""

    def __init__(self, fs: oci.ImageFiles) -> None:
        self.fs, self.names = fs, sorted(fs.files)
        self.work = [mounts.MOST_STEPS]
        #: Every directory, those that no layer names included
        self.tree = {p[:i] for held in (fs.files, fs.links, fs.dirs) for p in held for i in _slashes(p)} | set(fs.dirs)
        self.users, self.odd = self._users()
        self.groups, self.sure = self._groups()

    def _rows(self, path: str) -> list[list[str]] | None:
        """The rows of passwd or group, None where the file was not read. A file that is not there has none."""
        found = self.fs.resolve(path)
        if found is None or found not in self.fs.files:
            return [] if self.fs.complete else None
        raw = self.fs.kept.get(found)
        if raw is None or found not in (_USERS, _GROUPS) or len(raw) > _MOST_ACCOUNTS:
            return None
        lines = (line.strip() for line in raw.decode("utf-8", "replace").split("\n"))
        return [line.split(":") for line in lines if line and not line.startswith("#")]

    def _users(self) -> tuple[list[_Account] | None, set[str]]:
        """The users, and the names of rows without a number: runtimes differ on whether such a user exists."""
        rows = self._rows(_USERS)
        if rows is None:
            return None, set()
        good = [x for x in rows if len(x) > 3 and x[2].isdecimal() and x[3].isdecimal()]
        bad = {x[0] for x in rows if x not in good}
        return [_Account(x[0], int(x[2][:12]), int(x[3][:12])) for x in good], bad

    def _groups(self) -> tuple[dict[str, set[int]], bool]:
        """A user's name -> the groups that list it. containerd leaves out one with the user's name."""
        out: dict[str, set[int]] = {}
        rows = self._rows(_GROUPS)
        for x in rows or []:
            if len(x) > 3 and x[2].isdecimal():
                for name in {n.strip() for n in x[3].split(",")} - {"", x[0]}:
                    out.setdefault(name, set()).add(int(x[2][:12]))
        return out, rows is not None


def _slashes(path: str) -> list[int]:
    return [i for i, c in enumerate(path) if c == "/"]


class _Files:
    """The image as one container sees it."""

    def __init__(self, image: _Image, view: mounts.View, user: _User) -> None:
        self.image, self.fs, self.view, self.user = image, image.fs, view, user

    def may(self, path: str, bit: int) -> bool:
        """Whether the user may run (1) or read (4) a file, or go through a directory (1). Unknown counts as yes."""
        brought = self.view.file(path)
        if brought is None and self.view.top(path) is not None:
            return True  # a directory of a volume, or one nobody knows
        uid = self.user.uid
        held = (brought.mode, 0, brought.group) if brought else self.fs.meta.get(path, (None,))[:3]
        if len(held) != 3 or uid is None:
            return True
        mode, owner, group = held
        folder = brought is None and path in self.image.tree
        if self.user.powerful or (self.user.reads and (bit == 4 or folder)):
            return bit == 4 or folder or bool(mode & 0o111)
        if owner != uid and uid and not self.user.sure and group not in self.user.groups:
            return bool(mode & mode >> 3 & bit)  # it may be in the file's group, and then only that group's bits count
        return bool(mode >> (6 if owner == uid else 3 if group in self.user.groups else 0) & bit)

    def runs(self, path: str) -> bool:
        """Whether anybody may run a file."""
        brought = self.view.file(path)
        return bool(brought.mode & 0o111) if brought else bool(self.fs.files.get(path))

    def facts(self, path: str) -> bytes | None:
        brought = self.view.file(path)
        return brought.facts if brought else self.fs.kept.get(path)

    def capabilities(self, path: str) -> tuple[bool, bytes | None]:
        """Whether a file has capabilities, and what is written there. A volume's file made by the kubelet has none."""
        if self.view.file(path) or path not in self.fs.caps:
            return False, None
        return True, self.fs.caps[path]

    def _gone(self, path: str, here: str, file: str = "") -> _Look:
        """Nothing is there; and whether it is only hidden."""
        m = self.view.top(here)
        hidden = m is not None and not m.own and self.fs.resolve(path) in self.fs.files
        return _Look("gone", file, m.name if m and hidden else "")

    def look(self, path: str) -> _Look:
        """Follow ``path`` as the kernel does, link by link."""
        if len(path) >= mounts.PATH_MAX:
            return _Look("gone")
        parts = [p for p in path.split("/") if p not in ("", ".")]
        folder = path.endswith(("/", "/."))
        done: list[str] = []
        hops, denied, what = 0, False, "dir"
        while parts:
            self.view.pay(done, parts)
            part = parts.pop(0)
            if part == "..":
                done, what = done[:-1], "dir"
                continue
            here = "/".join([*done, part])
            what = self.view.what(here)
            if what == "unknown":
                return _Look("covered")
            if what == "link":
                target = self.fs.links[here]
                hops += 1
                if hops > oci.MAX_HOPS:
                    return _Look("gone")
                done = [] if target.startswith("/") else done
                parts = [p for p in target.split("/") if p not in ("", ".")] + parts
                what = "dir"
                continue
            done.append(part)
            if not parts:
                break
            if what != "dir":
                return self._gone(path, here)
            denied |= not self.may(here, 1)
        found = "/".join(done)
        if what != "file" or folder:
            return self._gone(path, found, found)
        m = self.view.top(found)
        if m is not None and self.view.known(m) is None:
            return _Look("covered")
        return _Look("denied" if denied or not self.runs(found) or not self.may(found, 1) else "there", found)

    def search(self, name: str, path: str, cwd: str, shell: bool = False) -> _Look:
        """A program by the name a command gives it, as Go's exec.LookPath finds it, or as a shell does."""
        if "/" in name:
            return self.look(name if name.startswith("/") else f"{cwd}/{name}")
        best, by = _Look("gone"), ""
        for folder in path.split(":") if path or shell else []:
            got = self.look(f"{folder}/{name}" if folder.startswith("/") else f"{cwd}/{folder}/{name}")
            if got.how == "there":
                return got if shell or folder.startswith("/") else _Look("dot", got.file)
            by = by or got.by
            if got.how == "covered" or (got.how == "denied" and best.how == "gone"):
                best = got if best.how != "covered" else best
        return _Look("gone", "", by) if best.how == "gone" else best


def _interpreter(line: bytes) -> tuple[str, str] | None:
    """(the interpreter, its one argument) of a script's first bytes, None where the kernel finds none
    (fs/binfmt_script.c)."""
    buf = line[:_LINE].ljust(_LINE, b"\0")
    end = buf.find(b"\n")
    if end < 0:
        name = buf[2:-1].lstrip(b" \t")
        if not name or not any(end_ in name for end_ in (b" ", b"\t", b"\0")):
            return None
        end = _LINE - 1
    held = buf[2:end].strip(b" \t")
    name, *more = re.split(rb"[ \t]+", held.split(b"\0")[0], maxsplit=1)
    if not name:
        return None
    return name.decode("utf-8", "replace"), (more[0] if more else b"").decode("utf-8", "replace")


def _arch(platform: str) -> str:
    return platform.split("/")[1] if "/" in platform else ""


# -- one container -----------------------------------------------------------------------------------------------------


def _number(v: object) -> int | None:
    return int(v) if isinstance(v, int) and not isinstance(v, bool) else None


class _Judge:
    """Everything one container asks of the image."""

    def __init__(self, box: _Box, image: _Image) -> None:
        self.box, self.image, self.fs = box, image, image.fs
        self.env = _list(box.spec.get("env"))
        #: The capabilities it may ever have on containerd, and on CRI-O
        self.bounds = filecaps.bounding(box.spec), filecaps.bounding(box.spec, True)
        self.user = _User()
        self._who()
        self.files = _Files(image, mounts.View(self.fs, image.tree, image.names, image.work), self.user)
        cwd = box.spec.get("workingDir") or self.fs.cwd or "/"
        self.cwd = str(cwd) if str(cwd).startswith("/") else f"/{cwd}"
        self.path, self.path_known = self._path()

    def find(self, id_: str, severity: str, title: str, detail: str, fix: str) -> None:
        if not self.fs.complete and id_ not in _BY_CONFIG:
            self.open(id_, f"{title}: not settled, because a layer that was not read can change it")
            return
        self.box.findings.append({"id": id_, "severity": severity, "title": title, "detail": detail, "fix": fix})

    def open(self, id_: str, why: str) -> None:
        self.box.unsettled.append({"id": id_, "what": why})

    def _asks(self, key: str) -> Any:
        """A setting of the container, or else of its pod."""
        own = _dict(self.box.spec.get("securityContext")).get(key)
        return own if own is not None else _dict(self.box.pod.get("securityContext")).get(key)

    def _path(self) -> tuple[str, bool]:
        """The PATH of the container, and whether the files settle it."""
        given = [e for e in self.env if isinstance(e, dict) and e.get("name") == "PATH"]
        if given:
            value = given[-1].get("value")
            if given[-1].get("valueFrom") is not None or (isinstance(value, str) and "$(" in value):
                return "", False
            return str(value or ""), True
        if any(sets for _, sets in self._taken_whole()):
            return "", False
        return self.fs.path if self.fs.path_set else _PATH, True

    def _whole(self) -> str:
        """The ConfigMaps and Secrets that are taken whole, could set PATH, and are not in the files."""
        if any(isinstance(e, dict) and e.get("name") == "PATH" for e in self.env):
            return ""
        return ", ".join(name for name, sets in self._taken_whole() if sets is None)

    def _taken_whole(self) -> list[tuple[str, bool | None]]:
        """Each ConfigMap and Secret of envFrom, and whether it sets PATH: None for one that is not in the files."""
        out: list[tuple[str, bool | None]] = []
        for e in (_dict(x) for x in _list(self.box.spec.get("envFrom"))):
            prefix = str(e.get("prefix") or "")
            if "PATH".startswith(prefix):
                kind = "ConfigMap" if "configMapRef" in e else "Secret"
                name = str(_dict(e.get("configMapRef") or e.get("secretRef")).get("name"))
                held = self.box.given.get((kind, self.box.space, name))
                key = "PATH"[len(prefix) :]
                sure = held is not None and (held.whole or key in held.keys)
                out.append((f"{kind} {name}", held is not None and key in held.keys if sure else None))
        return out

    def _who(self) -> None:
        """The user, and what a node says of it before it starts anything."""
        asked, users = _number(self._asks("runAsUser")), self.image.users
        said = self.fs.user.partition(":")[0]  # the kubelet takes the user of the image, and leaves out its group
        number: int | None = None if said else 0
        if re.fullmatch(r"[+-]?[0-9]{1,19}", said) and abs(int(said)) < 2**63:
            number = int(said)
        fits = number is not None and 0 <= number <= _INT32
        if self._asks("runAsNonRoot") is True:
            if asked is None and not fits:
                self.find(
                    "user-not-shown", "high",
                    f"it asks for runAsNonRoot, and the image gives its user as {said}",
                    "The kubelet takes only a number from 0 to 2147483647 as proof that it is not root, and does not "
                    "start the container.",
                    "Set runAsUser to the user's number, or give USER a number in the image.",
                )  # fmt: skip
            elif (asked if asked is not None else number) == 0:
                self.find(
                    "user-root", "high", "it asks for runAsNonRoot, and would run as root",
                    "runAsUser is 0." if asked is not None else
                    ("The image sets USER 0." if said else "The image sets no USER, and the pod no runAsUser."),
                    "Set runAsUser to a number other than 0, or give the image a USER.",
                )  # fmt: skip
        row: _Account | None
        if asked is None and not fits:
            name = said if number is None else str(number)
            row = next((u for u in users or [] if u.name == name), None)
            if row is None:
                if users is None or name in self.image.odd:
                    why = "was not read" if users is None else "has a line for it that not every runtime takes"
                    self.open("user", f"whether the image has the user {name}: its /etc/passwd {why}")
                else:
                    self.find(
                        "user-missing", "high", f"the image runs as {name}, and its /etc/passwd has no such user",
                        "The runtime looks the name up in the image, and does not make the container.",
                        "Add the user to the image, give USER a number, or set runAsUser.",
                    )  # fmt: skip
                return
            uid = row.uid
        else:
            uid = asked if asked is not None else int(number or 0)
            row = next((u for u in users or [] if u.uid == uid), None)
            if row is None and uid and users is not None:
                self.box.notes.append(
                    f"user {uid} has no line in the image's /etc/passwd: some programs refuse to work so"
                )
        pod = _dict(self.box.pod.get("securityContext"))
        group = _number(self._asks("runAsGroup"))
        first = group if group is not None else row.gid if row else 0 if users is not None else None
        held = set() if first is None else {first}
        held |= {g for g in (_number(x) for x in _list(pod.get("supplementalGroups"))) if g is not None}
        held |= {g for g in [_number(pod.get("fsGroup"))] if g is not None}
        sure = group is not None or users is not None
        if pod.get("supplementalGroupsPolicy") != "Strict":
            held |= self.image.groups.get(row.name, set()) if row is not None else set()
            sure &= users is not None and self.image.sure
        root = uid == 0
        self.user = _User(uid, frozenset(held), root and self._has("DAC_OVERRIDE"),
                          root and self._has("DAC_READ_SEARCH"), sure)  # fmt: skip

    def _has(self, cap: str) -> bool:
        """Whether root has a capability on both runtimes."""
        return cap in self.bounds[0] & self.bounds[1]

    def _root_differs(self, what: str, file: str) -> bool:
        """Whether root may pass over a file's rights on one runtime and not on the other: then nothing is settled."""
        rights = {"DAC_OVERRIDE", "DAC_READ_SEARCH"}
        if self.user.uid != 0 or self.bounds[0] & rights == self.bounds[1] & rights:
            return False
        self.open(what, f"{what}: whether root may run /{file}: one runtime gives it the capability to, one does not")
        return True

    def _prefixed(self) -> None:
        own = _dict(self.box.spec.get("securityContext"))
        held = _dict(own.get("capabilities"))
        names = [str(c) for k in ("add", "drop") for c in _list(held.get(k)) if str(c).upper().startswith("CAP_")]
        if names and own.get("privileged") is not True:
            self.box.notes.append(
                f"containerd does not know {', '.join(names[:5])}: under capabilities a name goes without CAP_, and "
                "with it nothing is added or dropped there"
            )

    def _mounts(self) -> None:
        box = self.box
        laid, told = mounts.of(box.spec, box.volumes, self.fs.volumes, box.init)
        mounts.lay(self.files.view, laid, told)
        for row in told.findings:
            self.find(*row)
        for id_, why in told.open:
            self.open(id_, why)
        box.notes += told.told()

    # -- its programs --

    def programs(self) -> None:
        if not self.fs.complete:
            why = "a layer was not read, and it can replace, add or delete any file"
            self.open("image", f"whether the image is as it is said to be here: {why}")
        self._prefixed()
        self._mounts()
        command, args = self.box.spec.get("command"), self.box.spec.get("args")
        words = [str(w) for w in _list(command)]
        if not words:
            words = list(self.fs.entrypoint) if self.fs.entrypoint != ("",) else []
            words += [str(w) for w in _list(args)] or list(self.fs.cmd)
        else:
            words += [str(w) for w in _list(args)]
        if not words:
            if self.fs.complete:
                self.find(
                    "no-command", "high", "neither the pod nor the image says what to run",
                    "The runtime refuses a container without a command.", "Set command in the pod or CMD in the image.",
                )  # fmt: skip
            else:
                self.open("command", "what it runs: the image was not read whole")
            return
        self.program("command", "it never starts", "high", words)
        for probe, then in (
            ("startupProbe", "it is restarted again and again"),
            ("livenessProbe", "it is restarted again and again"),
            ("readinessProbe", "it never gets traffic"),
        ):
            if run := _list(_dict(_dict(self.box.spec.get(probe)).get("exec")).get("command")):
                self.program(probe, then, "high", [str(w) for w in run])
        hooks = _dict(self.box.spec.get("lifecycle"))
        for hook, then, severity in (
            ("postStart", "it is killed right after it starts", "high"),
            ("preStop", "it is stopped without it", "medium"),
        ):
            if run := _list(_dict(_dict(hooks.get(hook)).get("exec")).get("command")):
                self.program(hook, then, severity, [str(w) for w in run])
        refused = {f["id"].partition("-")[0] for f in self.box.findings if f["id"].endswith("-capability")}
        self.box.unsettled = [u for u in self.box.unsettled if u["id"] not in {f"{r}-later" for r in refused}]

    def program(self, what: str, then: str, severity: str, words: list[str]) -> None:
        """One program that is started without a shell."""
        self.passed: set[tuple[str, str]] = set()
        self.files.view.first = what == "command"
        name = words[0]
        self._later(what, words[1:])
        if "$" in name:
            self.open(what, f"{what}: {name} holds a variable")
            return
        if not self._one(what, then, severity, name, f"its {what} is {name}"):
            return
        base = name.rpartition("/")[2]
        rest = words[1:]
        if base == "busybox":
            base, rest = (rest[0], rest[1:]) if rest else ("", [])
        if base not in _SHELLS:
            return
        line, plain = _shell_line(rest)
        plain &= base != "zsh"  # which reads zshenv whatever it is told
        if line is None:
            return
        line = _OR_EXIT.sub("", line)
        first = None if _MORE.search(line) else _FIRST.match(line)
        if first and first[1] not in _BUILTIN:
            self._one(what, then, severity, first[1], f"its {what} runs {first[1]} in a shell", True, plain)

    def _one(
        self, what: str, then: str, severity: str, name: str, said: str, shell: bool = False, plain: bool = True
    ) -> bool:
        """Whether one program is there and may be run. ``plain`` is a shell that reads no file before its line."""
        got = self.files.search(name, self.path, self.cwd, shell) if "/" in name or self.path_known else _Look("path")
        whole = "" if "/" in name else self._whole()
        if whole and got.how == "there":
            self.box.notes.append(f"{name} is looked for in the image's PATH, and {whole} could set another one")
        plain = plain and self.path_known and not whole and self._keeps_path(shell)
        if got.how != "there" and "/" not in name and not plain:
            self.open(
                what,
                f"{what}: whether {name} is found, because its PATH is not known: a ConfigMap, a variable or a file "
                "that a shell reads can set it",
            )
        elif got.how == "covered":
            self.open(what, f"{what}: whether {name} is there, because a volume is mounted where it would be")
        elif got.how != "there" and not self.fs.complete:
            self.open(what, f"{what}: whether {name} is there, because the image was not read whole")
        elif got.how == "gone" and got.by:
            self._hidden(what, then, severity, said, got.by)
        elif got.how == "gone":
            where = "" if "/" in name else f" in any directory of PATH ({self.path or 'which is empty'})"
            self.find(
                f"{what}-missing", severity, f"{said}, and the image has no such file: {then}",
                f"There is no {name}{where}.{f' It starts in {self.cwd}.' if '/' in name and name[0] != '/' else ''}",
                "Name a program that is in the image, or put it there.",
            )  # fmt: skip
        elif got.how == "dot":
            self.find(
                f"{what}-relative", severity, f"{said}, and PATH leads to it by a relative directory: {then}",
                f"PATH is {self.path}. The runtime refuses a program that it finds that way.",
                "Give PATH only directories that begin with /.",
            )  # fmt: skip
        elif got.how == "denied":
            self._refuses(what, then, severity, got.file, said)
        else:
            self._starts(what, then, severity, got.file, said, shell, 0)
            return True
        return False

    def _keeps_path(self, shell: bool) -> bool:
        """Whether nothing gives a shell a file to read before its line."""
        names = {e.get("name") for e in self.env if isinstance(e, dict)} | self.fs.env
        return not shell or not names & {"BASH_ENV", "ENV"}

    def _hidden(self, what: str, then: str, severity: str, said: str, by: str) -> None:
        self.find(
            f"{what}-hidden", severity, f"{said}, and {by} is mounted over it: {then}",
            "The image has the file, and the volume hides the directory it is in and has no such file itself.",
            "Mount the volume at a directory of its own, or have an init container copy the files into it.",
        )  # fmt: skip

    def _refuses(self, what: str, then: str, severity: str, file: str, said: str) -> None:
        if self.user.uid and not self.user.sure:
            why = "because the image's accounts were not read, and one of its groups may"
            self.open(what, f"{what}: whether user {self.user.uid} may run /{file}, {why}")
            return
        if self.files.runs(file) and self._root_differs(what, file):
            return
        whom = f"user {self.user.uid} may not run it" if self.files.runs(file) else "nobody may run it"
        volume = self.files.view.top(file)
        if volume is not None and (brought := self.files.view.file(file)):
            self.find(
                f"{what}-denied", severity, f"{said}, a file of {volume.name}, and {whom}: {then}",
                f"The volume gives /{file} the mode {brought.mode:04o}: permission denied.",
                "Set defaultMode: 0755 on the volume, or start the interpreter with the file as its argument.",
            )  # fmt: skip
            return
        self.find(
            f"{what}-denied", severity, f"{said}, and {whom}: {then}",
            f"/{file}, or a directory on the way to it, gives no right to run it.",
            "Give the file and its directories the right to be run (chmod a+rx) in the image.",
        )  # fmt: skip

    def _starts(self, what: str, then: str, severity: str, file: str, said: str, shell: bool, depth: int) -> None:
        """Whether the kernel can start a file that is there. A shell reads what the kernel does not know itself."""
        facts = self.files.facts(file)
        if facts is None:
            self.open(what, f"{what}: what /{file} needs to start, because it was not read")
        elif facts[:4] == b"\x7fELF":
            self._binary(what, then, severity, file, said, facts.decode("utf-8", "replace").split(" ", 5))
        elif found := _interpreter(facts) if facts[:2] == b"#!" else None:
            self._script(what, then, severity, file, said, found, depth)
        elif not shell:
            self.find(
                f"{what}-no-program", severity, f"{said}, and that is neither a program nor a script: {then}",
                f"/{file} "
                + ("is empty" if not facts else "names no interpreter after #!" if facts[:2] == b"#!" else
                   "does not start with #!") + ": exec format error.",
                "Give a script its first line, such as #!/bin/sh.",
            )  # fmt: skip

    def _binary(self, what: str, then: str, severity: str, file: str, said: str, facts: list[str]) -> None:
        if len(facts) != 6:
            self.open(
                what, f"{what}: whether /{file} can start, because its first bytes are not those of a whole program"
            )
            return
        _, number, order, width, kind, loader = facts
        machine, node = _MACHINES.get((int(number), order), f"processor {number}"), _arch(self.fs.platform)
        if node not in _MACHINES.values():
            node = ""  # nothing is known of its programs
        if kind not in ("2", "3"):
            self.find(
                f"{what}-no-program", severity, f"{said}, and that is no program that can be started: {then}",
                f"/{file} is an ELF file of another kind: exec format error.", "Link it into a program.",
            )  # fmt: skip
        elif (machine, node) in (("386", "amd64"), ("arm", "arm64")):
            if machine == "arm":
                self.open(what, f"{what}: whether /{file} runs, a 32-bit Arm program that not every arm64 node takes")
        elif node and machine != node:
            self.find(
                f"{what}-other-machine", severity, f"{said}, a program for {machine} and not {node}: {then}",
                f"/{file} cannot run there: exec format error.", "Build it for the image's platform.",
            )  # fmt: skip
            return
        if machine == "amd64" and width == "32":
            self.open(what, f"{what}: whether /{file} runs, a program for x32, which few kernels take")
        if loader == "?":
            self.open(what, f"{what}: which loader /{file} asks for, because the file does not show it")
        elif loader:
            self._needs(what, then, severity, said, file, loader, "is linked against", "another libc")
        self._capabilities(what, then, severity, file, said)

    def _lacks(self, caps: frozenset[str]) -> tuple[frozenset[str], frozenset[str]]:
        """What of these the container has not on containerd, and on CRI-O."""
        return caps - self.bounds[0], caps - self.bounds[1]

    def _later(self, what: str, words: list[str]) -> None:
        """A program that another one is given to start, as tini and many start scripts do, and that cannot start."""
        if not self.fs.caps:
            return
        given = {str(e.get("name")): e.get("value") for e in self.env if isinstance(e, dict)}
        words = [re.sub(r"\$\(([\w.-]{1,200})\)", lambda m: str(given.get(m[1]) or m[0]), w) for w in words]
        for name in dict.fromkeys(w for word in words for w in re.split(r"[\s;|&()<>`\"'{}]+", word) if w):
            got = self.files.search(name, self.path, self.cwd, True)
            caps = filecaps.decode(self.files.capabilities(got.file)[1] or b"") if got.how == "there" else None
            if caps is None or caps.root or not caps.effective:
                continue
            here, there = self._lacks(caps.permitted)
            if here or there:
                where = "" if here and there else f" on {'containerd' if here else 'CRI-O'}"
                self.open(
                    f"{what}-later",
                    f"{what}: whether it starts /{got.file}, which it names: the file asks for "
                    f"{filecaps.named(here or there)}, the container has it not{where}, and the kernel would refuse it",
                )

    def _capabilities(self, what: str, then: str, severity: str, file: str, said: str) -> None:
        """Whether the kernel starts a program whose file has capabilities (``bprm_caps_from_vfs_caps``)."""
        has, raw = self.files.capabilities(file)
        if not has:
            return
        caps = filecaps.decode(raw) if raw is not None else None
        if caps is None or (caps.root and self.box.pod.get("hostUsers") is False):
            why = (
                "in a form that not every node takes" if raw is not None and caps is None else
                "which a second name of the file may have cost it" if caps is None else
                "which are for one user namespace")  # fmt: skip
            self.open(what, f"{what}: whether /{file} starts, because its file has capabilities, {why}")
            return
        if caps.root:
            return  # for another user namespace than any container here has: the kernel passes over them
        lacks, on_crio = self._lacks(caps.permitted)
        own = _dict(self.box.spec.get("securityContext"))
        if caps.effective and lacks and on_crio:
            names = filecaps.named(lacks)
            port = " A program that needs it only for a port below 1024 can listen on a higher one instead." * (
                "NET_BIND_SERVICE" in lacks
            )
            self.find(
                f"{what}-capability", severity, f"{said}, which needs {names}, and the container has it not: {then}",
                f"The file /{file} has the capabilities {filecaps.named(caps.permitted)} and asks for them from its "
                "start. The kernel does not start it without them: operation not permitted.",
                f"Put {names} under capabilities.add, or take it off the file in the image (setcap -r /{file}).{port}",
            )  # fmt: skip
        elif caps.effective and (lacks or on_crio):
            gives, not_ = ("CRI-O", "containerd") if lacks else ("containerd", "CRI-O")
            self.open(
                what,
                f"{what}: whether /{file} starts: its file asks for {filecaps.named(lacks or on_crio)}, which this "
                f"container has on {gives} and not on {not_}",
            )
        elif own.get("allowPrivilegeEscalation") is False and self.user.uid and caps.permitted:
            self.box.notes.append(
                f"/{file} starts without the capabilities of its file ({filecaps.named(caps.permitted)}), because "
                "allowPrivilegeEscalation is false"
            )

    def _script(
        self, what: str, then: str, severity: str, file: str, said: str, found: tuple[str, str], depth: int
    ) -> None:
        name, argument = found
        if not self.files.may(file, 4):
            if self._root_differs(what, file):
                return
            self.find(
                f"{what}-denied", severity, f"{said}, a script that user {self.user.uid} may not read: {then}",
                f"The interpreter runs as the same user and has to read /{file}.", "Make it readable (chmod a+rx).",
            )  # fmt: skip
        elif name.endswith("\r"):
            self.find(
                f"{what}-line-ends", severity, f"{said}, a script with the line ends of Windows: {then}",
                f"The first line of /{file} ends in a carriage return, and no interpreter has that in its name.",
                "Save it with the line ends of Unix.",
            )  # fmt: skip
        elif depth >= _NESTED:
            self.find(
                f"{what}-needs", severity, f"{said}, a script whose interpreter is a script again and again: {then}",
                "The kernel follows five of them.", "Name a program after #!.",
            )  # fmt: skip
        elif got := self._needs(what, then, severity, said, file, name, "is a script for", "another interpreter"):
            self._starts(what, then, severity, got, f"{said}, which needs {name}", False, depth + 1)
            if name.rpartition("/")[2] == "env" and argument:
                self._env(what, then, severity, said, file, argument)

    def _needs(self, what: str, then: str, severity: str, said: str, file: str, path: str, how: str, other: str) -> str:
        """The interpreter or the loader of a file, "" where it is not there or may not be run."""
        got = self.files.look(path if path.startswith("/") else f"{self.cwd}/{path}")
        if got.how == "there":
            return got.file
        if got.how == "covered" or not self.fs.complete:
            self.open(what, f"{what}: whether {path}, which /{file} needs, is there")
        elif got.how == "gone" and got.by:
            self._hidden(what, then, severity, f"{said}, which needs {path}", got.by)
        elif got.how == "gone":
            self.find(
                f"{what}-needs", severity, f"{said}, which needs {path}, and the image has none: {then}",
                f"/{file} {how} {path}. The message is about /{file} itself: no such file or directory.",
                f"Add {path} to the image, or build for {other}.",
            )  # fmt: skip
        else:
            self._refuses(what, then, severity, got.file, f"{said}, which needs {path}")
        return ""

    def _env(self, what: str, then: str, severity: str, said: str, file: str, argument: str) -> None:
        """``#!/usr/bin/env NAME``: the kernel gives env the rest of the line as one word."""
        name = argument
        if split := re.match(r"(?:-S|--split-string=)\s*(.*)", argument):
            words = [w for w in split[1].split() if "=" not in w]
            name = words[0] if words else ""
        name = name.rstrip("\r")
        if not name or name.startswith("-") or "=" in name or "$" in name:
            self.open(what, f"{what}: what env starts for /{file}")
            return
        got = self.files.search(name, self.path, self.cwd, True) if "/" in name or self.path_known else _Look("path")
        if got.how == "there":
            # A new start, so the kernel counts from one again.
            if (file, got.file) in self.passed:
                self.open(what, f"{what}: whether /{file} ever starts a program, because env leads back to it")
                return
            self.passed.add((file, got.file))
            self._starts(what, then, severity, got.file, f"{said}, which needs {name}", True, 0)
        elif got.how in ("path", "covered") or not self.fs.complete or ("/" not in name and self._whole()):
            self.open(what, f"{what}: whether {name}, which /{file} needs, is there")
        elif got.how == "denied":
            self._refuses(what, then, severity, got.file, f"{said}, which needs {name}")
        elif got.by:
            self._hidden(what, then, severity, f"{said}, which needs {name}", got.by)
        else:
            one = " env takes the whole line as one name." if " " in name else ""
            self.find(
                f"{what}-needs", severity, f"{said}, which needs {name}, and the image has none on its PATH: {then}",
                f"The first line of /{file} asks env for it.{one}", f"Add {name} to the image, or name another one.",
            )  # fmt: skip


def _shell_line(words: list[str]) -> tuple[str | None, bool]:
    """The line of ``sh -c LINE``, None without one, and whether the shell reads no file before it."""
    line, plain, i = False, True, 0
    while i < len(words) and len(words[i]) > 1 and words[i][0] in "-+":
        word = words[i]
        i += 1
        if word == "--":
            break
        if word.startswith("--"):
            plain &= word not in ("--login", "--rcfile", "--init-file")
            i += word in ("--rcfile", "--init-file")
            continue
        line |= "c" in word and word[0] == "-"
        plain &= not set("li") & set(word)
        i += len(set("oO") & set(word))  # each takes a name of its own
    return (words[i] if line and i < len(words) else None), plain


# -- the report --------------------------------------------------------------------------------------------------------


def _boxes(objects: Sequence[Obj], left_out: list[str]) -> Iterator[_Box]:
    from kube_noob.attack_paths import _pod_spec

    given: mounts.Given = {}
    for o in objects:
        if o.get("kind") in ("ConfigMap", "Secret"):
            mounts.add(given, o, lambda data: _facts(io.BytesIO(data)))
    for o in objects:
        spec = _pod_spec(o)
        if o.get("kind") == "PodTemplate":
            spec = _dict(_dict(o.get("template")).get("spec")) or None
        if spec is None:
            continue
        meta = _dict(o.get("metadata"))
        name = meta.get("name") or meta.get("generateName") or "?"
        space = str(meta.get("namespace") or "default")
        who = f"{o.get('kind')} {space}/{name}"
        volumes = mounts.Volumes(spec, space, given)
        for kind in ("initContainers", "containers", "ephemeralContainers"):
            for c in _list(spec.get(kind)):
                if isinstance(c, dict):
                    if _dict(spec.get("os")).get("name") == "windows":
                        left_out.append(who)
                        continue
                    init = kind == "initContainers"
                    yield _Box(f"{who} container {c.get('name')}", c, spec, space, given, volumes, init)


def report(
    layout: Path,
    objects: Sequence[Obj],
    names: Sequence[str] = (),
    platform: str | None = None,
    accepted: Iterable[str] = (),
) -> Obj:
    """``names`` are the image's names in the manifests; a container that names it by digest needs none."""
    from kube_noob.sanitize import visible

    absent: list[str] = []
    asked = {str(a) for a in accepted}
    wanted = {_name_of(n) for n in names}
    rows: list[Obj] = []
    skipped: dict[str, int] = {}
    seen = 0
    images = [_Image(fs) for fs in oci.each(layout, _keep, platform, absent)]
    windows: list[str] = []
    for box in _boxes(objects, windows):
        image = str(box.spec.get("image") or "")
        name = _name_of(image)
        if name in wanted:
            mine = images
        else:
            digest = name.partition("@")[2]
            mine = [i for i in images if digest and digest in i.fs.digests]
        if not mine:
            skipped[image] = skipped.get(image, 0) + 1
            continue
        seen += 1
        for held in mine:
            one = _Box(box.where, box.spec, box.pod, box.space, box.given, box.volumes, box.init)
            _Judge(one, held).programs()
            rows.append(
                {"container": box.where, "image": image, "platform": held.fs.platform, "box": one, "fs": held.fs}
            )
    if not seen:
        raise oci.LayoutError(
            "no container of the manifests uses this image. Name it as they do with --image"
            + (f": they use {', '.join(sorted(skipped)[:5])}" if skipped else "")
        )
    out, keys, counted, left = [], set(), 0, 0
    for row in rows:
        one, fs = row.pop("box"), row.pop("fs")
        shown = []
        for x in (*one.findings, *one.unsettled):
            text = "\0".join(
                [row["container"], fs.manifest, str(x.get("title") or x.get("what")), str(x.get("detail"))]
            )
            digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]
            key = visible(f"{row['container'].replace(' ', '/')}:{x['id']}@{digest}")
            keys.add(key)
            shown.append({**x, "acceptAs": key, "accepted": key in asked})
        found = [x for x in shown if "severity" in x]
        opened = [x for x in shown if "severity" not in x]
        counted += sum(not x["accepted"] for x in found)
        left += sum(not x["accepted"] for x in opened)
        found.sort(key=lambda x: (x["accepted"], _ORDER.index(x["severity"])))
        out.append({**row, "findings": found, "notDetermined": opened, "notes": one.notes})
    unread = sorted({f"{fs.platform or fs.manifest[:19]}: {w}" for fs in (i.fs for i in images) for w in fs.not_read})
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(asked - keys)]
    notes = [f"{n} container(s) use {i or 'no image'} and were not looked at" for i, n in sorted(skipped.items())]
    notes += [f"{w} is for Windows and was not looked at" for w in sorted(set(windows))]
    notes += [f"the layout does not hold the image for {a}" for a in absent]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean(
        {
            "verdict": "does-not-fit" if counted else "not-determined" if left or strays else "fits",
            "containers": out,
            "imageNotRead": unread[:20],
            "notAccepted": strays,
            "notes": notes,
            "limits": _LIMITS,
        }
    )
    return answer


def exit_code(r: Obj) -> int:
    return {"fits": 0, "does-not-fit": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    lines = [f"kube-noob build fits: {r['verdict']}"]
    for c in r["containers"]:
        lines.append(f"{c['container']}" + (f" ({c['platform']})" if c["platform"] else "") + ":")
        for f in c["findings"]:
            lines.append(f"  {'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
            lines.append(f"    {f['detail']}")
            if f["accepted"]:
                lines.append("    accepted with --accept: not counted")
            else:
                lines += [f"    fix: {f['fix']}", f"    meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
        for u in c["notDetermined"]:
            lines.append(f"  not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
            if not u["accepted"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
        lines += [f"  worth knowing: {n}" for n in c["notes"]]
        if not c["findings"] and not c["notDetermined"]:
            lines.append("  the image has what it runs")
    lines += [f"not read: {x}" for x in r["imageNotRead"]]
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    lines += [f"worth knowing: {x}" for x in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
