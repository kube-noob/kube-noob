"""``kube-noob build fits``: whether an image has what a pod asks it to run (G647).

A manifest and an image are written by different people, and nothing holds one to the other before a node does. Then the
container does not start, or its health check fails for ever, and the message is ``no such file or directory``. This
reads the image from an OCI layout on disk, the pods from manifests, and says for every container that uses the image:

- whether the program its command names is there, as runc looks for it (``exec.LookPath`` in the container's own PATH
  and working directory), and may be run by the container's user;
- whether what that program needs to start is there: the interpreter of a script's first line, a binary's dynamic
  loader, and a binary for the node's processor;
- the same for the programs of its exec probes and lifecycle hooks, and for the one program that a ``sh -c`` line runs;
- whether the user it runs as exists, and whether ``runAsNonRoot`` can be shown for it as the kubelet asks.

A program can also come from a volume, so nothing is said to be missing where one is mounted. Nothing is run.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import struct
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob.build import oci

Obj = dict[str, Any]

#: What runc's PATH is when neither the image nor the pod sets one: containerd's (oci.WithDefaultPathEnv)
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_USERS, _GROUPS = "etc/passwd", "etc/group"
_HEAD = 4096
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
_MACHINES = {62: "amd64", 183: "arm64", 3: "386", 40: "arm", 21: "ppc64le", 22: "s390x", 243: "riscv64"}
#: The processors whose kernel also runs another's programs
_ALSO = {"amd64": {"386"}, "arm64": {"arm"}}
#: The usual end of a health check's line, what makes a line more than one plain command, and the name it starts with
_OR_EXIT = re.compile(r"\|\|\s*(?:exit|false)(?:\s+[0-9]+)?\s*;?\s*\Z")
_MORE = re.compile(r"[;|&<>()`\n\\]")
_FIRST = re.compile(r"\s*(?:exec\s+)?([\w./+-]+)(?=\s|\Z)")
_ORDER = ("high", "medium")

_LIMITS = [
    "It says whether the programs can start, and not whether they do their work.",
    "A program that a volume brings is not seen: where one is mounted over the place, the answer is not determined.",
    "An admission webhook or OpenShift's SCC can change the pod. OpenShift gives it a user of its own, and what is "
    "said of the user here then does not hold.",
    "Only the first program of a sh -c line is looked for, and only where the line is one plain command.",
    "The files' rights are read from the image. Access lists and SELinux are not.",
]


@dataclass
class _User:
    """Who the container runs as, as far as the files say."""

    uid: int | None = None
    groups: frozenset[int] = frozenset()


@dataclass
class _Box:
    """One container that uses the image."""

    where: str
    spec: Obj
    pod: Obj
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _keep(path: str) -> bool | int:
    """The accounts whole, and the head of what lies where programs do."""
    if path in (_USERS, _GROUPS) or path.endswith(("/passwd", "/group")):
        return True
    parent = path.rpartition("/")[0].rpartition("/")[2]
    return _HEAD if parent in ("bin", "sbin", "libexec") or "/" not in path or path.endswith(".sh") else False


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
    """What became of looking for one path: "there", "gone", "denied" (nobody lets this user run it) or "covered" (a
    volume is mounted on the way), and the file it came to."""

    how: str
    file: str = ""


class _Files:
    """The image as one container sees it."""

    def __init__(self, fs: oci.ImageFiles, mounts: list[str], user: _User) -> None:
        self.fs, self.user = fs, user
        self.mounts = [m.strip("/") for m in mounts]

    def _covered(self, path: str) -> bool:
        return any(path == m or path.startswith(f"{m}/") or not m for m in self.mounts)

    def _may(self, path: str) -> bool:
        """Whether the user may run a file, or go through a directory. Unknown counts as yes."""
        uid, held = self.user.uid, self.fs.meta.get(path)
        if held is None:
            return True
        mode, owner, group, _ = held
        if not uid:
            return uid is None or path in self.fs.dirs or bool(mode & 0o111)
        return bool(mode >> (6 if owner == uid else 3 if group in self.user.groups else 0) & 1)

    def look(self, path: str) -> _Look:
        """Follow ``path`` as the kernel does, link by link."""
        parts = [p for p in path.split("/") if p not in ("", ".")]
        done: list[str] = []
        hops, denied = 0, False
        while parts:
            part = parts.pop(0)
            if part == "..":
                done = done[:-1]
                continue
            here = "/".join([*done, part])
            if self._covered(here):
                return _Look("covered")
            target = self.fs.links.get(here)
            if target is not None:
                hops += 1
                if hops > oci.MAX_HOPS:
                    return _Look("gone")
                done = [] if target.startswith("/") else done
                parts = [p for p in target.split("/") if p not in ("", ".")] + parts
                continue
            done.append(part)
            denied |= bool(parts) and not self._may(here)
        found = "/".join(done)
        if found not in self.fs.files:
            return _Look("gone", found)
        return _Look("denied" if denied or not self.fs.files[found] or not self._may(found) else "there", found)

    def search(self, name: str, path: str, cwd: str) -> _Look:
        """A program by the name a command gives it, as Go's exec.LookPath finds it."""
        if "/" in name:
            return self.look(name if name.startswith("/") else f"{cwd}/{name}")
        best = _Look("gone")
        for folder in path.split(":"):
            if not folder.startswith("/"):
                continue  # Go refuses a program out of a relative directory
            got = self.look(f"{folder}/{name}")
            if got.how == "there":
                return got
            if got.how == "covered" or (got.how == "denied" and best.how == "gone"):
                best = got if best.how != "covered" else best
        return best


def _loader(head: bytes) -> str | None:
    """The dynamic loader an ELF binary asks for, "" for none, None where the head does not show it."""
    if len(head) < 64 or head[4] not in (1, 2) or head[5] not in (1, 2):
        return None
    end, wide = "<" if head[5] == 1 else ">", head[4] == 2
    try:
        at = struct.unpack_from(f"{end}Q", head, 32)[0] if wide else struct.unpack_from(f"{end}I", head, 28)[0]
        size, many = struct.unpack_from(f"{end}HH", head, 54 if wide else 42)
        for i in range(many):
            row = at + i * size
            if struct.unpack_from(f"{end}I", head, row)[0] != 3:  # PT_INTERP
                continue
            start = struct.unpack_from(f"{end}Q" if wide else f"{end}I", head, row + (8 if wide else 4))[0]
            length = struct.unpack_from(f"{end}Q" if wide else f"{end}I", head, row + (32 if wide else 16))[0]
            if start + length > len(head):
                return None
            return head[start : start + length].split(b"\0")[0].decode("utf-8", "replace")
    except struct.error:
        return None
    return ""


def _arch(platform: str) -> str:
    return platform.split("/")[1] if "/" in platform else ""


# -- one container -----------------------------------------------------------------------------------------------------


def _accounts(fs: oci.ImageFiles, path: str) -> list[list[str]] | None:
    """The rows of passwd or group, None where the file cannot be read. A missing file is one without rows."""
    found = fs.resolve(path)
    if found is None or found not in fs.files:
        return []
    raw = fs.kept.get(found)
    return None if raw is None else [r.split(":") for r in raw.decode("utf-8", "replace").splitlines() if r.strip()]


def _number(v: object) -> int | None:
    return int(v) if isinstance(v, int) and not isinstance(v, bool) else None


class _Judge:
    """Everything one container asks of the image."""

    def __init__(self, box: _Box, fs: oci.ImageFiles) -> None:
        self.box, self.fs = box, fs
        self.env = _list(box.spec.get("env"))
        mounts = [m.get("mountPath") for m in _list(box.spec.get("volumeMounts")) if isinstance(m, dict)]
        self.user = _User()
        self._who()
        self.files = _Files(fs, [m for m in mounts if isinstance(m, str)], self.user)
        cwd = box.spec.get("workingDir") or fs.cwd or "/"
        self.cwd = str(cwd) if str(cwd).startswith("/") else f"/{cwd}"
        self.path, self.path_known = self._path()

    def find(self, id_: str, severity: str, title: str, detail: str, fix: str) -> None:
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
        # A ConfigMap or a Secret that is taken whole can hold one.
        return self.fs.path or _PATH, not _list(self.box.spec.get("envFrom"))

    def _who(self) -> None:
        """The user, and what a node says of it before it starts anything."""
        users, groups = _accounts(self.fs, _USERS), _accounts(self.fs, _GROUPS)
        asked, group = _number(self._asks("runAsUser")), _number(self._asks("runAsGroup"))
        image = self.fs.user.partition(":")[0]  # the kubelet takes the user of the image, and leaves out its group
        named = asked is None and image != "" and not re.fullmatch(r"[+-]?[0-9]+", image)
        uid = asked if asked is not None else None if named else int(image or 0)
        rows = users or []
        row = next((r for r in rows if len(r) > 3 and (r[0] == image if named else r[2] == str(uid))), None)
        if self._asks("runAsNonRoot") is True:
            if named:
                self.find(
                    "user-not-shown", "high", f"it asks for runAsNonRoot, and the image names its user: {image}",
                    "The kubelet cannot tell from a name that it is not root, and does not start the container.",
                    "Set runAsUser to the user's number, or give USER a number in the image.",
                )  # fmt: skip
            elif uid == 0:
                self.find(
                    "user-root", "high", "it asks for runAsNonRoot, and would run as root",
                    "runAsUser is 0." if asked is not None else
                    ("The image sets USER 0." if image else "The image sets no USER, and the pod no runAsUser."),
                    "Set runAsUser to a number other than 0, or give the image a USER.",
                )  # fmt: skip
        if named and row is None:
            if users is None or not self.fs.complete:
                self.open("user", f"whether the image has the user {image}: its /etc/passwd was not read")
            else:
                self.find(
                    "user-missing", "high", f"the image runs as {image}, and its /etc/passwd has no such user",
                    "The runtime looks the name up in the image, and does not make the container.",
                    "Add the user to the image, give USER a number, or set runAsUser.",
                )  # fmt: skip
            return
        if row is None and uid and users is not None:
            self.box.notes.append(f"user {uid} has no line in the image's /etc/passwd: some programs refuse to work so")
        number = row[2] if row is not None and named else str(uid)
        if not number.isdigit():
            return
        first = row[3] if row is not None and row[3].isdigit() else "0"
        held = {group if group is not None else int(first)}
        held |= {g for g in _list(_dict(self.box.pod.get("securityContext")).get("supplementalGroups")) if _number(g)}
        held |= {g for g in [_number(_dict(self.box.pod.get("securityContext")).get("fsGroup"))] if g is not None}
        if row is not None:
            held |= {int(g[2]) for g in groups or [] if len(g) > 3 and g[2].isdigit() and row[0] in g[3].split(",")}
        self.user = _User(int(number), frozenset(held))

    # -- its programs --

    def programs(self) -> None:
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

    def program(self, what: str, then: str, severity: str, words: list[str]) -> None:
        """One program that is started without a shell."""
        name = words[0]
        if "$(" in name:
            self.open(what, f"{what}: {name} holds a variable")
            return
        file = self._one(what, then, severity, name, f"its {what} is {name}")
        if file is None or name.rpartition("/")[2] not in _SHELLS:
            return
        rest = words[1:]
        if name.rpartition("/")[2] == "busybox":
            rest = rest[1:] if rest and rest[0] in _SHELLS else []
        # The words of `sh -c`, `sh -ec` and the like. What comes after the line is not run.
        at = next((i for i, w in enumerate(rest) if re.fullmatch(r"-[a-zA-Z]*c", w)), None)
        if at is None or at + 1 >= len(rest) or not all(w.startswith("-") for w in rest[:at]):
            return
        line = _OR_EXIT.sub("", rest[at + 1])
        first = None if _MORE.search(line) else _FIRST.match(line)
        if first and first[1] not in _BUILTIN:
            self._one(what, then, severity, first[1], f"its {what} runs {first[1]} in a shell")

    def _one(self, what: str, then: str, severity: str, name: str, said: str) -> str | None:
        """Whether one program can start. The file where it is there."""
        if "/" not in name and not self.path_known:
            self.open(what, f"{what}: whether {name} is found, because a variable or a whole ConfigMap can set PATH")
            return None
        got = self.files.search(name, self.path, self.cwd)
        if got.how == "covered":
            self.open(what, f"{what}: whether {name} is there, because a volume is mounted where it would be")
            return None
        if got.how != "there" and not self.fs.complete:
            self.open(what, f"{what}: whether {name} is there, because the image was not read whole")
            return None
        where = "" if "/" in name else f" in any directory of PATH ({self.path or 'which is empty'})"
        if got.how == "gone":
            self.find(
                f"{what}-missing", severity, f"{said}, and the image has no such file: {then}",
                f"There is no {name}{where}." + (f" It starts in {self.cwd}." if "/" in name and name[0] != "/" else ""),
                "Name a program that is in the image, or put it there.",
            )  # fmt: skip
            return None
        if got.how == "denied":
            who = "nobody" if not self.fs.files.get(got.file) else f"user {self.user.uid}"
            self.find(
                f"{what}-denied", severity, f"{said}, and {who} may not run it: {then}",
                f"/{got.file}, or a directory on the way to it, gives no right to run it.",
                "Give the file and its directories the right to be run (chmod a+rx) in the image.",
            )  # fmt: skip
            return None
        self._starts(what, then, severity, got.file, said)
        return got.file

    def _starts(self, what: str, then: str, severity: str, file: str, said: str) -> None:
        """Whether the kernel can start a file that is there."""
        head = self.fs.kept.get(file)
        if head is None:
            self.box.notes.append(
                f"/{file} is not in a directory for programs, and what it needs to start was not read"
            )
            return
        if head[:4] == b"\x7fELF":
            machine = _MACHINES.get(
                struct.unpack_from("<H" if head[5:6] == b"\1" else ">H", head.ljust(20, b"\0"), 18)[0]
            )
            node = _arch(self.fs.platform)
            if machine and node and machine != node and machine not in _ALSO.get(node, ()):
                self.find(
                    f"{what}-other-machine", severity, f"{said}, a program for {machine} and not {node}: {then}",
                    f"/{file} cannot run there: exec format error.", "Build it for the image's platform.",
                )  # fmt: skip
                return
            loader = _loader(head)
            if loader is None:
                self.box.notes.append(f"which loader /{file} asks for was not read")
            elif loader:
                self._needs(what, then, severity, said, file, loader, "is linked against", "a loader of another libc")
            return
        if head[:2] != b"#!":
            self.find(
                f"{what}-no-program", severity, f"{said}, and that is neither a program nor a script: {then}",
                f"/{file} " + ("is empty" if not head else "does not start with #!") + ": exec format error.",
                "Give a script its first line, such as #!/bin/sh.",
            )  # fmt: skip
            return
        line = head[2:].split(b"\n")[0].decode("utf-8", "replace").strip(" \t")
        words = line.split(None, 1) if not line.endswith("\r") else [line.split(" ")[0]]
        if not words:
            self.box.notes.append(f"/{file} names no interpreter after #!")
            return
        if words[0].endswith("\r"):
            self.find(
                f"{what}-line-ends", severity, f"{said}, a script with the line ends of Windows: {then}",
                f"The first line of /{file} ends in a carriage return, and no interpreter has that in its name.",
                "Save it with the line ends of Unix.",
            )  # fmt: skip
            return
        if self._needs(what, then, severity, said, file, words[0], "is a script for", "another interpreter"):
            more = words[1].split() if len(words) > 1 else []
            if words[0].endswith("/env") and more and not more[0].startswith("-") and "=" not in more[0]:
                self._env(what, then, severity, said, file, more[0].rstrip("\r"))

    def _needs(
        self, what: str, then: str, severity: str, said: str, file: str, path: str, how: str, other: str
    ) -> bool:
        got = self.files.look(path if path.startswith("/") else f"{self.cwd}/{path}")
        if got.how == "there":
            return True
        if got.how == "covered" or not self.fs.complete:
            self.open(what, f"{what}: whether {path}, which /{file} needs, is there")
        elif got.how == "gone":
            self.find(
                f"{what}-needs", severity, f"{said}, which needs {path}, and the image has none: {then}",
                f"/{file} {how} {path}. The message is about /{file} itself: no such file or directory.",
                f"Add {path} to the image, or build for {other}.",
            )  # fmt: skip
        return False

    def _env(self, what: str, then: str, severity: str, said: str, file: str, name: str) -> None:
        got = self.files.search(name, self.path, self.cwd)
        if not self.path_known or got.how == "covered" or (got.how != "there" and not self.fs.complete):
            self.open(what, f"{what}: whether {name}, which /{file} needs, is there")
        elif got.how != "there":
            self.find(
                f"{what}-needs", severity, f"{said}, which needs {name}, and the image has none on its PATH: {then}",
                f"The first line of /{file} asks env for {name}.", f"Add {name} to the image, or name another one.",
            )  # fmt: skip


# -- the report --------------------------------------------------------------------------------------------------------


def _boxes(objects: Iterable[Obj]) -> Iterator[_Box]:
    from kube_noob.attack_paths import _pod_spec

    for o in objects:
        spec = _pod_spec(o)
        if spec is None:
            continue
        meta = _dict(o.get("metadata"))
        name = meta.get("name") or meta.get("generateName") or "?"
        who = f"{o.get('kind')} {meta.get('namespace') or 'default'}/{name}"
        for kind in ("initContainers", "containers"):
            for c in _list(spec.get(kind)):
                if isinstance(c, dict):
                    yield _Box(f"{who} container {c.get('name')}", c, spec)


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
    images = list(oci.each(layout, _keep, platform, absent))
    for box in _boxes(objects):
        image = str(box.spec.get("image") or "")
        name = _name_of(image)
        if name in wanted:
            mine = images
        else:
            digest = name.partition("@")[2]
            mine = [fs for fs in images if digest and digest in fs.digests]
        if not mine:
            skipped[image] = skipped.get(image, 0) + 1
            continue
        seen += 1
        for fs in mine:
            one = _Box(box.where, box.spec, box.pod)
            judge = _Judge(one, fs)
            judge.programs()
            rows.append({"container": box.where, "image": image, "platform": fs.platform, "box": one, "fs": fs})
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
    unread = sorted({f"{fs.platform or fs.manifest[:19]}: {w}" for fs in images for w in fs.not_read})
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(asked - keys)]
    notes = [f"{n} container(s) use {i or 'no image'} and were not looked at" for i, n in sorted(skipped.items())]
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
