"""What a pod's mounts do to its image, for ``build fits`` (G668).

A mount path is only a wish. The runtime follows the links that the image has on the way, so a volume can come to lie
somewhere else than the manifest says; it hides what the image has there; and where the two do not go together the
container does not start, with a message such as ``not a directory`` or ``read-only file system``.

This lays the mounts of one container over the image in the order containerd takes: by how many parts their path has,
and as in the manifest among equals. What is said of a start was tried with runc, which containerd uses, and with crun,
which CRI-O mostly does. Where the two differ nothing is settled.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import posixpath
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.build import oci

Obj = dict[str, Any]

PATH_MAX = 4096  # the longest path the kernel takes
MOST_STEPS = 20_000_000  # what following paths may cost for all the containers of one image
#: The kinds of volume that a node mounts read-only whatever the pod says
_FIXED = {"configMap", "secret", "projected", "downwardAPI", "image"}
_FILE_TYPES = {"File", "FileOrCreate", "Socket", "CharDevice", "BlockDevice"}
_TOKEN = "var/run/secrets/kubernetes.io/serviceaccount"  # noqa: S105 - where it is, not what it is
#: What the node mounts into every container after the pod's own, unless the pod has one at the same path
_NODES = ("etc/hosts", "etc/hostname", "etc/resolv.conf")
_ENDS = "dev/termination-log"
_TOKEN_TYPE = "kubernetes.io/service-account-token"  # noqa: S105 - the name of a type
#: What stands in the name of a label or annotation when a controller fills a ConfigMap or Secret
_FILLED = ("inject", "cert-manager.io/", "replicate", "reflect")
_MOST_SOURCES = 100  # of a projected volume, that are looked at
_MOST_PARTS = 100  # of the path of an item
#: The files of /proc that runc lets a volume cover (checkProcMount)
_PROC = {
    "proc/cpuinfo", "proc/diskstats", "proc/meminfo", "proc/stat", "proc/swaps", "proc/uptime", "proc/loadavg",
    "proc/slabinfo", "proc/sys/kernel/ns_last_pid", "proc/sys/crypto/fips_enabled", "proc/net/dev",
}  # fmt: skip
#: What is there in /sys on every node
_SYSFS = {"sys", "sys/fs", "sys/fs/cgroup", "sys/kernel"}
#: Directories no program does without
_SYSTEM = {"etc", "usr", "bin", "sbin", "lib", "lib64", "usr/bin", "usr/sbin", "usr/lib", "usr/lib64"}


@dataclass
class File:
    """One file that a volume brings: its rights, its group, and what the kernel looks at first."""

    mode: int
    group: int
    facts: bytes | None


@dataclass
class Mount:
    """One volume, or a part of one, as a container has it."""

    name: str
    path: str  # as it is written, without the first slash
    folder: bool | None  # whether it is a directory; None where the files do not say
    files: Held | None = None  # what it holds, "" for a mount that is a file; None for nobody knows
    fixed: bool = False  # it is mounted read-only
    fresh: bool = False  # an emptyDir that no other container has: empty until this one has started
    source: str | None = None  # the node's path, of a hostPath
    written: bool = True  # whether the node can make something in it, though the container cannot
    own: bool = False  # the node's, and not the pod's
    maybe: bool = False  # the pod's account may switch it off
    declared: bool = False  # a VOLUME of the image
    at: str = ""  # where it came to lie


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _list(v: object) -> list[Any]:
    return v if isinstance(v, list) else []


# -- what the volumes hold ---------------------------------------------------------------------------------------------


@dataclass
class Source:
    """A ConfigMap or Secret of the files: what the kernel looks at first of each key, and whether these are all."""

    keys: dict[str, bytes | None]
    whole: bool = True


Given = dict[tuple[str, str, str], Source]


def contents(o: Obj, facts: Callable[[bytes], bytes]) -> Source:
    """What the files say of a ConfigMap or Secret, None for a key whose text cannot be read. What a Secret holds is
    never looked at, so that nothing of it can come into a report. Some are filled in by a controller, as OpenShift does
    with its certificates; then a key that is not here may still be there."""
    out: dict[str, bytes | None] = {}
    if o.get("kind") != "ConfigMap":
        out = {str(k): None for part in ("data", "stringData") for k in _dict(o.get(part))}
    else:
        for key, value in _dict(o.get("binaryData")).items():
            try:
                out[str(key)] = facts(base64.b64decode(str(value), validate=True))
            except (binascii.Error, ValueError):
                out[str(key)] = None
        for key, value in _dict(o.get("data")).items():
            out[str(key)] = facts(value.encode("utf-8", "surrogatepass")) if isinstance(value, str) else None
    meta = _dict(o.get("metadata"))
    marks = [str(k) for part in ("labels", "annotations") for k in _dict(meta.get(part))]
    filled = any(word in mark for mark in marks for word in _FILLED) or o.get("type") == _TOKEN_TYPE
    return Source(out, bool(out) and not filled)


def add(given: Given, o: Obj, facts: Callable[[bytes], bytes]) -> None:
    """Two of one name, as from two overlays, leave only what both say."""
    meta = _dict(o.get("metadata"))
    where = str(o.get("kind")), str(meta.get("namespace") or "default"), str(meta.get("name"))
    new, old = contents(o, facts), given.get(where)
    if old is not None and old != new:
        same = {k: v for k, v in new.keys.items() if k in old.keys and old.keys[k] == v}
        new = Source(same, whole=False)
    given[where] = new


@dataclass
class _Part:
    """One source of a volume: its files, their rights, and whether these are all."""

    keys: dict[str, bytes | None]
    mode: int
    group: int
    whole: bool = True
    modes: dict[str, int] = field(default_factory=dict)
    folders: set[str] = field(default_factory=set)


class Held:
    """What a volume holds. The kubelet writes the files into a directory of its own, ``..data``, and links to it by the
    first part of each name. ``made`` are directories it makes for what is mounted inside the volume: where one of them
    has that name there is no link, and the files behind it are only in ``..data``."""

    def __init__(self, parts: list[_Part], under: str = "", made: frozenset[str] = frozenset()) -> None:
        self.parts, self.under, self.made = parts, under, made
        self._whole = all(p.whole for p in parts)

    def _name(self, path: str) -> tuple[str, bool]:
        """The name of a file in the volume, and whether a directory of the kubelet's is in its place."""
        path = f"{self.under}/{path}".strip("/")
        if path == "..data" or path.startswith("..data/"):
            return path[7:], False
        return path, path.partition("/")[0] in self.made

    def get(self, path: str) -> File | None:
        name, instead = self._name(path)
        for p in () if instead else reversed(self.parts):
            if name in p.keys:
                return File(p.modes.get(name, p.mode), p.group, p.keys[name])
        return None

    def folder(self, path: str) -> bool:
        name, instead = self._name(path)
        return name in self.made if instead else not name or any(name in p.folders for p in self.parts)

    def replaced(self, path: str) -> bool:
        """Whether a file of that name is there and a directory of the kubelet's is in its place."""
        name, instead = self._name(path)
        return instead and any(name in p.keys for p in self.parts)

    def whole(self, path: str) -> bool:
        """Whether what is not known to be at a place is not there."""
        return self._whole or self._name(path)[1]

    def below(self, path: str) -> Held:
        return Held(self.parts, f"{self.under}/{path}".strip("/"), self.made)


def _clean(path: object) -> str:
    """The path of an item. One no kernel takes is no path at all."""
    text = str(path)
    return posixpath.normpath(text).strip("/") if len(text) < PATH_MAX else ""


@dataclass
class _Known:
    """What was found out about one volume."""

    held: Held | None = None
    odd: list[str] = field(default_factory=list)  # sources with a mode that is no plain number
    lacks: list[tuple[str, str]] = field(default_factory=list)  # (source, a key that is not there)
    guesses: list[tuple[str, str]] = field(default_factory=list)  # (source, a key that may be there)
    replaced: list[str] = field(default_factory=list)  # names that a directory of the kubelet's has taken


class Volumes:
    """The volumes of one pod, for all of its containers."""

    def __init__(self, pod: Obj, space: str, given: Given) -> None:
        self.pod, self.space, self.given = pod, space, given
        self.named = {str(v.get("name")): v for v in _list(pod.get("volumes")) if isinstance(v, dict)}
        group = _dict(pod.get("securityContext")).get("fsGroup")
        self.group = group if isinstance(group, int) and not isinstance(group, bool) else None
        self.known: dict[str, _Known] = {}
        self.now = _Known()
        #: The kubelet makes a directory in the volume of a ConfigMap, a Secret and the like for each volume that a
        #: container mounts inside it (MakeNestedMountpoints)
        self.made: dict[str, set[str]] = {}
        self.users: dict[str, int] = {}
        self.filled: set[str] = set()  # those an init container has
        for part in ("initContainers", "containers", "ephemeralContainers"):
            for c in _list(pod.get(part)):
                mounts = _list(c.get("volumeMounts")) if isinstance(c, dict) else []
                for name in {str(m.get("name")) for m in mounts if isinstance(m, dict)}:
                    self.users[name] = self.users.get(name, 0) + 1
                    self.filled |= {name} if part == "initContainers" else set()
                self._nested(mounts)

    def _nested(self, mounts: list[Any]) -> None:
        """The kubelet compares the paths as they are written, so one without its first slash is in no other."""
        rows = [m for m in mounts if isinstance(m, dict) and isinstance(m.get("mountPath"), str)]
        for slash in (True, False):
            at: dict[str, list[str]] = {}
            for m in rows:
                if m["mountPath"].startswith("/") is slash:
                    at.setdefault(_clean(m["mountPath"]), []).append(str(m.get("name")))
            if slash and self.pod.get("automountServiceAccountToken") is not False:
                at.setdefault(_TOKEN, [])
            for path in at:
                above = path
                while "/" in above and path.count("/") <= _MOST_PARTS:
                    above = above.rpartition("/")[0]
                    if above in at:
                        for name in at[above]:
                            self.made.setdefault(name, set()).add(path[len(above) + 1 :])
                        break

    def held(self, name: str, kind: str, spec: Obj) -> _Known:
        """What a volume holds, and what there is to say of its sources."""
        if name not in self.known:
            self.now = self.known[name] = _Known()
            parts = self._parts(kind, spec, _mode(spec.get("defaultMode"), 0o644))
            made = self.made.get(name, set()) if kind != "image" else set()
            folders = {p[:n] for p in made for n in [*(i for i, c in enumerate(p) if c == "/"), len(p)]}
            self.now.held = Held(parts, made=frozenset(folders))
            firsts = {k.partition("/")[0] for p in parts for k in p.keys} if folders else set()
            self.now.replaced = sorted(firsts & folders)
        return self.known[name]

    def _parts(self, kind: str, spec: Obj, mode: int | None) -> list[_Part]:
        if kind == "configMap":
            return [self._keys("ConfigMap", spec, str(spec.get("name")), mode)]
        if kind == "secret":
            return [self._keys("Secret", spec, str(spec.get("secretName") or spec.get("name")), mode)]
        if kind == "downwardAPI":
            return [self._items([(i, None) for i in _items(spec)], "downwardAPI", mode)]
        if kind != "projected":
            return [self._unknown()]
        out: list[_Part] = []
        seen: list[Obj] = []
        for source in (_dict(s) for s in _list(spec.get("sources"))[:_MOST_SOURCES]):
            if source in seen:
                continue
            seen.append(source)
            [(sort, one)] = source.items() if len(source) == 1 else [("", None)]
            one = _dict(one)
            if sort in ("serviceAccountToken", "clusterTrustBundle"):
                out.append(self._items([(one, None)], sort, mode))
            else:
                out += self._parts(sort if sort != "projected" else "", one, mode)
        if len(_list(spec.get("sources"))) > _MOST_SOURCES:
            out.append(self._unknown())
        return out

    def _unknown(self) -> _Part:
        return _Part({}, 0, 0, whole=False)

    def _keys(self, kind: str, spec: Obj, name: str, mode: int | None) -> _Part:
        """The files of a ConfigMap or Secret: all of its keys, or those of ``items`` under the names given there."""
        have, items = self.given.get((kind, self.space, name)), _items(spec)
        optional = spec.get("optional") is True
        if have is None and (optional or not items):
            return self._unknown()
        if not items and have is not None:
            if mode is None:
                self.now.odd.append(f"{kind} {name}")
                return self._unknown()
            return _Part(have.keys, self._right(mode), self.group or 0, have.whole)
        there: list[tuple[Obj, bytes | None]] = []
        whole = True
        for i in items:
            key = str(i.get("key"))
            if have is None or key in have.keys:
                there.append((i, have.keys[key] if have else None))
            elif not have.whole:
                self.now.guesses.append((f"{kind} {name}", key))
                whole = False
            elif not optional:
                self.now.lacks.append((f"{kind} {name}", key))
                whole = False
        out = self._items(there, f"{kind} {name}", mode)
        out.whole &= whole
        return out

    def _items(self, items: list[tuple[Obj, bytes | None]], what: str, mode: int | None) -> _Part:
        out = _Part({}, 0, self.group or 0)
        for i, facts in items:
            path, own = _clean(i.get("path")), _mode(i.get("mode"), mode)
            if own is None:
                self.now.odd.append(what)
            if own is None or not path or path.count("/") > _MOST_PARTS:
                out.whole = False
                continue
            out.keys[path], out.modes[path] = facts, self._right(own)
            out.folders |= {path[:n] for n, c in enumerate(path) if c == "/"}
        return out

    def _right(self, mode: int) -> int:
        """fsGroup gives the group the right to read, and no right to run."""
        return mode | (0o440 if self.group is not None else 0)

    def mount(self, asked: Obj, init: bool, told: Told) -> Mount:
        """One volumeMount, and what is to be said of the part of the volume it names."""
        name, path = str(asked.get("name")), posixpath.normpath("/" + str(asked["mountPath"])).strip("/")
        volume = self.named.get(name, {})
        kind = next((k for k, v in volume.items() if k != "name" and v is not None), "emptyDir" if volume else "")
        spec = _dict(volume.get(kind)) if kind else {}
        said = {"configMap": f"ConfigMap {spec.get('name')}", "secret": f"Secret {spec.get('secretName')}"}
        fixed = kind in _FIXED or asked.get("readOnly") is True or spec.get("readOnly") is True
        out = Mount(said.get(kind, f"volume {name}"), path, True, fixed=fixed)
        lacks: list[tuple[str, str]] = []
        if kind == "emptyDir":
            out.fresh = self.users.get(name, 0) < 2
            out.files = Held([]) if out.fresh else None
        elif kind in _FIXED:
            known = self.held(name, kind, spec)
            out.files, lacks = known.held, known.lacks
            told.odd |= dict.fromkeys(known.odd)
            told.lacks |= dict.fromkeys(lacks)
            for what, key in known.guesses:
                told.guess(f"{what} is held to have a key that the files do not show", key)
            for key in known.replaced:
                told.guess(
                    f"{out.name} does not show what it has under a name at which a container of the pod mounts a "
                    "volume, because the kubelet makes a directory there", key,
                )  # fmt: skip
        elif kind == "hostPath":
            sort = spec.get("type")
            out.folder = False if sort in _FILE_TYPES else True if sort else None
            out.source = posixpath.normpath(str(spec.get("path"))).strip("/")
        else:
            out.written = asked.get("readOnly") is True and spec.get("readOnly") is not True
        part = asked.get("subPath")
        if asked.get("subPathExpr"):
            out.folder, out.files, out.fresh, out.source = None, None, False, None
            return out
        part = posixpath.normpath(str(part)) if part else "."
        if part == ".":
            return out
        if out.source is not None:
            out.source = f"{out.source}/{part}".strip("/")
        if kind == "emptyDir" and out.fresh:
            return out  # the kubelet makes a directory of that name
        if out.files is None:
            out.folder = None
            if kind == "emptyDir" and name in self.filled and not init:
                told.guess(f"{out.name} is held to have what is mounted of it, from an init container", part)
            return out
        if kind in _FIXED and out.files.replaced(part):
            out.files = out.files.below(part)
            told.findings.append((
                "mount-part-missing", "medium",
                f"{out.name} is mounted at /{path} for its {part}, and the container gets a directory there without it",
                "A container of the pod mounts a volume at that name inside this volume, and the kubelet makes a "
                "directory there in place of the file.", "Mount only one of them, or give the file another name.",
            ))  # fmt: skip
        elif out.files.get(part):
            out.folder, out.files = False, out.files.below(part)
        elif out.files.folder(part):
            out.files = out.files.below(part)
        elif above := next((a for a in _above(part) if out.files.get(a)), ""):
            told.findings.append((
                "mount-part-missing", "high",
                f"{out.name} has no {part}, because its {above} is a file: the container never starts",
                "The kubelet cannot make a directory below a file.", "Name a key that the volume has in subPath.",
            ))  # fmt: skip
        elif out.files.whole(part):
            out.files = Held([])
            told.findings.append((
                "mount-part-missing", "medium",
                f"{out.name} has no {part}: the container gets an empty directory at /{path}",
                "The kubelet makes a directory where subPath names nothing.",
                "Name a key that the volume has in subPath.",
            ))  # fmt: skip
        else:
            out.folder, out.files = None, None
            if not lacks:
                told.guess(f"{out.name} is held to have what is mounted of it, which the files do not say", part)
        return out


def _above(path: str) -> list[str]:
    return [path[:i] for i, c in enumerate(path) if c == "/"][:_MOST_PARTS]


def _items(spec: Obj) -> list[Obj]:
    return [_dict(i) for i in _list(spec.get("items"))]


def _mode(v: object, other: int | None) -> int | None:
    """A mode, None for one that not everything reads alike: the API takes only a number up to 0777, and 0o755 is one
    for some readers of YAML and a text for others."""
    if v is None:
        return other
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 0o777 else None


# -- laying them over the image ----------------------------------------------------------------------------------------


@dataclass
class Way:
    """Where a path leads: "dir", "file", "none" (nothing is there yet), "blocked" (a file is on the way), "loop" or
    "unknown" (a volume is there, and nobody knows what it holds)."""

    how: str
    at: str = ""
    links: tuple[str, ...] = ()
    loose: bool = False  # one of the links leads to nothing
    inside: bool = False  # and the path goes on from there
    last: str = ""  # what the last of the links holds


class View:
    """The files of one container: the image, and the mounts that lie over it so far."""

    def __init__(
        self, fs: oci.ImageFiles, tree: set[str], sorted_files: Sequence[str], work: list[int] | None = None
    ) -> None:
        self.fs, self.tree, self.names = fs, tree, sorted_files
        self.work = work if work is not None else [MOST_STEPS]
        #: The mounts that can be seen, by where they lie, and how many lie below each directory
        self.placed: dict[str, Mount] = {}
        self.above: dict[str, int] = {}
        #: Whether the container has not started yet, so that nobody has written to its emptyDirs
        self.first = True
        for p in ("proc", "sys", "dev"):
            self.put(Mount("", p, True, at=fs.resolve(p) or p, own=True))

    def pay(self, done: Sequence[str], left: Sequence[object]) -> None:
        """One more step along a path. A small file can hold paths that take hours."""
        self.work[0] -= 2 + len(done) + len(left) // 8
        if self.work[0] < 0:
            raise oci.LayoutError("its paths and links take too long to follow")

    def top(self, path: str) -> Mount | None:
        """The mount that a path is in. What a later one hid is gone, so it is the one that lies the deepest."""
        at = path
        while at not in self.placed:
            if not at:
                return None
            at = at.rpartition("/")[0]
        return self.placed[at]

    def made(self, path: str) -> bool:
        """Whether a place is a directory of the kubelet's in a volume."""
        m = self.top(path)
        return bool(m and m.files and m.at != path and m.files.folder(path[len(m.at) + 1 :]))

    def below(self, path: str) -> list[Mount]:
        """The mounts at a place and below it."""
        here = [self.placed[path]] if path in self.placed else []
        if not self.above.get(path):
            return here
        return here + [m for at, m in self.placed.items() if at.startswith(f"{path}/")]

    def known(self, m: Mount) -> Held | None:
        return None if m.fresh and not self.first else m.files

    def file(self, path: str) -> File | None:
        """What a volume has at a path."""
        m = self.top(path)
        held = self.known(m) if m else None
        return held.get(path[len(m.at) + 1 :]) if m and held is not None else None

    def what(self, path: str) -> str:
        m = self.top(path)
        if self.above.get(path):
            return "dir"
        if m is None:
            if path in self.fs.links:
                return "link"
            return "file" if path in self.fs.files else "dir" if path in self.tree or not path else "none"
        rest = path[len(m.at) + 1 :]
        if not rest:
            return "unknown" if m.folder is None else "dir" if m.folder else "file"
        held = self.known(m)
        if m.folder is False:
            return "none"
        if held is None:
            return "unknown"
        return "file" if held.get(rest) else "dir" if held.folder(rest) else "none" if held.whole(rest) else "unknown"

    def walk(self, path: str) -> Way:
        parts = [(p, False) for p in path.split("/") if p not in ("", ".")]
        done: list[str] = []
        links: list[str] = []
        how, loose, inside, last = "dir", False, False, ""
        while parts:
            self.pay(done, parts)
            part, by_link = parts.pop(0)
            if part == "..":
                done = done[:-1]
                how = "dir"
                continue
            if how == "file":
                return Way("blocked", "/".join(done), tuple(links))
            here = "/".join([*done, part])
            how = self.what(here) if how != "unknown" else how
            if how == "link":
                links.append(here)
                if len(links) > oci.MAX_HOPS:
                    return Way("loop", here, tuple(links))
                last = target = self.fs.links[here]
                done = [] if target.startswith("/") else done
                parts = [(p, True) for p in target.split("/") if p not in ("", ".")] + parts
                how = "dir"
                continue
            inside |= loose and not by_link
            # A volume lies at its own place, whatever its kind; only what is below it is unknown.
            loose |= how in ("none", "unknown") and by_link and here not in self.placed
            done.append(part)
        return Way(how, "/".join(done), tuple(links), loose, inside, last)

    def put(self, m: Mount) -> None:
        """Lay one more over the rest. What it hides will not be seen again."""
        for x in self.below(m.at):
            del self.placed[x.at]
            self._count(x.at, -1)
        self.placed[m.at] = m
        self._count(m.at, 1)

    def _count(self, at: str, more: int) -> None:
        for i, c in enumerate(at):
            if c == "/":
                self.above[at[:i]] = self.above.get(at[:i], 0) + more

    def hides(self, folder: str) -> tuple[int, list[str]]:
        """How many files of the image a mount over this directory hides, and some of them."""
        if not folder:
            return 0, []
        a = bisect.bisect_left(self.names, f"{folder}/")
        b = bisect.bisect_left(self.names, f"{folder}0")  # the character after the slash
        return b - a, list(self.names[a : min(b, a + 3)])


class Told:
    """What there is to say of the mounts."""

    def __init__(self) -> None:
        self.findings: list[tuple[str, str, str, str, str]] = []
        self.open: list[tuple[str, str]] = []
        self.notes: list[str] = []
        #: Volumes with a mode that is no plain number, and (volume, key) for a key that is not there
        self.odd: dict[str, None] = {}
        self.lacks: dict[tuple[str, str], None] = {}
        self.guesses: dict[str, dict[str, None]] = {}

    def guess(self, what: str, where: str) -> None:
        """Something that is taken to be so and told: once, with all the places it is about."""
        self.guesses.setdefault(what, {})[where] = None

    def told(self) -> list[str]:
        out = list(self.notes)
        for what, places in self.guesses.items():
            more = f" and {len(places) - 5} more" if len(places) > 5 else ""
            out.append(f"{what}: {', '.join(list(places)[:5])}{more}")
        return out


def _parts(m: Mount) -> int:
    return m.path.count("/")


def of(spec: Obj, volumes: Volumes, declared: Sequence[str] = (), init: bool = False) -> tuple[list[Mount], Told]:
    """The mounts of one container in the order containerd takes, and what is wrong with the parts they name.
    ``declared`` are the VOLUMEs of the image."""
    pod, told, out = volumes.pod, Told(), []
    for asked in _list(spec.get("volumeMounts")):
        if not isinstance(asked, dict) or not isinstance(asked.get("mountPath"), str) or not asked["mountPath"]:
            continue
        if len(asked["mountPath"]) >= PATH_MAX:
            told.open.append(("mount-path", f"{asked.get('name')}: its mountPath is longer than a path can be"))
            continue
        m = volumes.mount(asked, init, told)
        if ".." in asked["mountPath"].split("/"):
            told.open.append(("mount-path", f"where {m.name} is mounted: its path {asked['mountPath']} goes up again"))
        out.append(m)
    for what, key in told.lacks:
        told.findings.append((
            "mount-no-such-key", "high", f"a volume asks for the key {key}, which {what} does not have: the pod never "
            "starts", "The kubelet makes no volume of a key that is not there, and waits.",
            "Name a key that is there under items, or set optional: true.",
        ))  # fmt: skip
    for what in told.odd:
        told.open.append((
            "mount-mode", f"the mode of the files of {what}: it is no plain number from 0 to 0777. Write it as 0755",
        ))  # fmt: skip
    ends = spec.get("terminationMessagePath")
    ends = posixpath.normpath("/" + (ends if isinstance(ends, str) and ends else _ENDS)).strip("/")
    taken = {m.path for m in out}
    if pod.get("automountServiceAccountToken") is not False and _TOKEN not in taken:
        sure = pod.get("automountServiceAccountToken") is True
        out.append(Mount("the account's token", _TOKEN, True, fixed=True, own=True, maybe=not sure))
    if _NODES[0] not in taken:
        out.append(Mount(f"the node's /{_NODES[0]}", _NODES[0], False, own=True))
    if len(ends) < PATH_MAX:
        out.append(Mount("the file for its last words (terminationMessagePath)", ends, False, own=True))
    for path in _NODES[1:]:
        if path not in taken:
            out.append(Mount(f"the node's /{path}", path, False, own=True))
    for path in dict.fromkeys(posixpath.normpath(f"/{v}").strip("/") for v in declared):
        if path not in taken and len(path) < PATH_MAX:
            out.append(Mount(f"the image's VOLUME /{path}", path, True, own=True, declared=True))
    return sorted(out, key=_parts), told


_BOTH = "runc, which containerd uses, does not start the container{0}. crun, which CRI-O mostly uses, does"


_HELD = "{0} is held to be a directory, which the files do not say, because of what is there or mounted in it"


def lay(view: View, mounts: list[Mount], told: Told) -> None:
    """Put every mount where a runtime would, and say what comes of it."""
    never = "the container never starts"
    for place, what in (("proc", "proc"), ("sys", "sysfs"), ("dev", "a tmpfs")):
        if place in view.fs.files or (place in view.fs.links and place != "dev"):
            held = "a link" if place in view.fs.links else "a file"
            told.findings.append((
                f"image-{place}", "high", f"the image has {held} at /{place}: {never}",
                f"A runtime mounts {what} on a directory only."
                + " A link there is also how an image got around the protection of /proc in older versions of runc "
                "(CVE-2019-19921, CVE-2023-27561)." * (place == "proc" and place in view.fs.links),
                f"Make /{place} a directory in the image, or leave it out. If you did not build it, find out why it is "
                "so.",
            ))  # fmt: skip
    if "dev" in view.fs.links:
        told.open.append(("image-dev", "whether it starts: the image has a link at /dev, and runtimes differ on that"))
    for m in mounts:
        before = len(told.findings)
        if m.declared:
            _declared(view, m, told)
            continue
        _place(view, m, told)
        if m.maybe and before < len(told.findings):
            told.open += [(f[0], f"{f[2]}, unless its account gets no token") for f in told.findings[before:]]
            del told.findings[before:]


def _declared(view: View, m: Mount, told: Told) -> None:
    """A VOLUME of the image. containerd mounts a directory of its own there, with a copy of what the image has, and
    CRI-O only makes the directory. That changes nothing until it meets a volume of the pod, or cannot be done."""
    way = view.walk(m.path)
    under = view.top(way.at)
    seen = f"/{m.path}" + (f" (/{way.at} in the image)" if way.links and way.how != "loop" else "")
    stops = (
        "is a file" if way.how == "file" else "is below a file" if way.how == "blocked" else
        "is a link that leads in a circle" if way.how == "loop" else "is the root" if not way.at else
        "is in /proc" if way.at.split("/")[0] == "proc" else
        "is in /sys, where nothing can be made"
        if way.at.split("/")[0] == "sys" and under and under.own and way.at not in _SYSFS else ""
    )  # fmt: skip
    unless = f", unless the node has /{way.at}" if "/sys" in stops else ""
    if stops:
        told.open.append((
            "image-volume",
            f"whether it starts: the image has a VOLUME at {seen}, and that {stops}. containerd wants to mount a "
            f"directory there and does not start the container{unless}. What CRI-O does was not tried",
        ))  # fmt: skip
        return
    hidden = [x for x in view.below(way.at) if x.name]
    if hidden:
        names = ", ".join(x.name for x in hidden[:3])
        told.open.append((
            "image-volume",
            f"whether {names} can be seen: the image has a VOLUME at {seen}, and containerd mounts a directory of its "
            "own over it. CRI-O mounts nothing there",
        ))  # fmt: skip
    elif under is None or under.own:
        return
    elif under.fixed and way.how in ("none", "unknown"):
        told.open.append((
            "image-volume",
            f"whether it starts: containerd mounts a directory of its own at {seen}, because the image has a VOLUME "
            f"there. That is inside {under.name}, which is read-only: without a directory there the container does not "
            "start. CRI-O mounts nothing there",
        ))  # fmt: skip
    elif under.fresh:
        told.notes.append(f"containerd mounts a directory of its own at {seen}, a VOLUME of the image in {under.name}")
    else:
        told.open.append((
            "image-volume",
            f"whether what the program writes to {seen} goes to {under.name}: the image has a VOLUME there, and "
            "containerd mounts a directory of its own at it, which is gone with the container. CRI-O mounts nothing "
            "there. Mount the volume at that path itself",
        ))  # fmt: skip
    m.at = way.at
    view.put(m)


def _place(view: View, m: Mount, told: Told) -> None:
    never = "the container never starts"
    way = view.walk(m.path)
    shown = f"/{m.path}"
    there = f"{shown}, which is /{way.at} in the image" if way.links else shown
    if way.how == "loop":
        told.findings.append((
            "mount-loop", "high", f"{m.name} is mounted at {shown}, where links lead in a circle: {never}",
            f"/{way.links[0]} is a link in the image that leads back to itself.", "Mount it at another path.",
        ))  # fmt: skip
        return
    if not way.at:
        told.findings.append((
            "mount-root", "high", f"{m.name} is mounted at {there if way.links else '/'}, over everything: {never}",
            "No runtime mounts a volume over the root of the container.", "Mount it at a directory of its own.",
        ))  # fmt: skip
        return
    if way.how == "blocked":
        told.findings.append((
            "mount-blocked", "high", f"{m.name} is mounted at {shown}, and /{way.at} is a file: {never}",
            "The runtime cannot make a directory where a file is: not a directory.", "Mount it at another path.",
        ))  # fmt: skip
        return
    if way.at == "proc" or way.at.startswith("proc/"):
        _in_proc(m, way, there, told)
        m.at = way.at
        view.put(m)
        return
    if way.how in ("file", "dir") and m.folder is not None and m.folder is not (way.how == "dir"):
        a, b = ("a directory", "a file") if m.folder else ("a file", "a directory")
        told.findings.append((
            "mount-kind", "high", f"{m.name} is mounted at {there} as {a}, where there is {b}: {never}",
            "The runtime mounts a file on a file and a directory on a directory: not a directory."
            + " In the volume of a ConfigMap or Secret the kubelet makes a directory for whatever is mounted inside it."
            * bool(view.made(way.at))
            + " For one file of a ConfigMap or Secret, subPath names its key." * bool(m.folder),
            f"Mount {'one file of it with subPath' if m.folder else 'the whole volume'}, or use another path.",
        ))  # fmt: skip
        return
    if way.how == "file" and m.folder is None:
        told.open.append((
            "mount-kind", f"whether it starts: {m.name} is mounted at {there}, where there is a file, and the "
            "files do not say whether what is mounted is one too",
        ))  # fmt: skip
    elif way.how == "dir" and m.folder is None and view.made(way.at):
        told.open.append((
            "mount-kind", f"whether it starts: {m.name} is mounted at {there}, inside the volume of a ConfigMap, a "
            "Secret or the like. The kubelet makes a directory there, and the files do not say whether what is mounted "
            "is a file: then it never starts",
        ))  # fmt: skip
    elif way.how == "dir" and m.folder is None:
        told.guess(_HELD.format(m.name), there)
    _over(view, m, way, there, told)
    m.at = way.at
    view.put(m)


def _source_of(under: Mount, path: str) -> str | None:
    """The node's path of a place in a hostPath, or in /sys, which is the node's too."""
    base = "sys" if under.own and under.path == "sys" else under.source
    return None if base is None else (base + path[len(under.at) :]).strip("/")


def _in_proc(m: Mount, way: Way, there: str, told: Told) -> None:
    if way.at == "proc" and m.source is not None and m.source.split("/")[0] == "proc":
        return
    if way.at in _PROC:
        if m.folder:
            told.findings.append((
                "mount-kind", "high",
                f"{m.name} is mounted at {there} as a directory, where there is a file: the container never starts",
                "The runtime mounts a file on a file and a directory on a directory: not a directory.",
                "Mount one file there.",
            ))  # fmt: skip
        return
    how = _BOTH.format(": it cannot be mounted because it is inside /proc")
    told.open.append((
        "mount-proc",
        f"whether it starts: {m.name} is mounted at {there}. {how} where the node's /proc has that path, and hides it",
    ))  # fmt: skip


def _over(view: View, m: Mount, way: Way, there: str, told: Told) -> None:
    """What a mount that works does to what was there."""
    under = view.top(way.at)
    if under and under.folder is None and under.at != way.at:
        told.guess(_HELD.format(under.name), f"/{under.at}")
    # The volume is the node's own directory of that place, so it is there.
    same = bool(under and m.source is not None and m.source == _source_of(under, way.at))
    if under and not same and not under.own and way.how == "unknown" and not m.own and under.at != way.at:
        kind = {True: "no file", False: "no directory", None: "nothing of another kind"}[m.folder]
        told.guess(f"{under.name} is held to have {kind} where another volume is mounted in it", f"/{way.at}")
    if same:
        pass
    elif under and under.own and under.path == "sys" and way.at != under.at:
        told.open.append((
            "mount-in-sys",
            f"whether it starts: {m.name} is mounted at {there}, and nothing can be made in /sys. The container never "
            f"starts, unless the node has /{way.at}",
        ))  # fmt: skip
    elif way.how in ("none", "unknown") and under and under.fixed and under.at != way.at:
        unless = f", unless it has {way.at[len(under.at) :]}" * (way.how == "unknown")
        how = _BOTH.format(f"{unless}: read-only file system")
        how += "" if under.written else ", where the node can write to it"
        told.open.append((
            "mount-in-read-only",
            f"whether it starts: {m.name} is mounted at {there}, inside {under.name}, which is read-only and has "
            f"nothing there to mount it on. {how}",
        ))  # fmt: skip
    # crun makes a file at the end of a link as if the link were in the root
    straight = len(way.links) == 1 and posixpath.normpath(f"/{way.last}").strip("/") == way.at
    if way.loose and (way.inside or m.folder is not False or not straight):
        unless = f", unless {under.name or 'the node'} has it" if way.how == "unknown" and under else ""
        sort = " if it is a directory" if m.folder is None and straight and not way.inside else ""
        told.open.append((
            "mount-loose",
            f"whether it starts: {m.name} is mounted at /{m.path}, and /{way.links[-1]} is a link to a place that is "
            f"not there{unless}. runc, which containerd uses, makes it. crun, which CRI-O mostly uses, does not start "
            f"the container{sort}",
        ))  # fmt: skip
    if any(x == way.at or x.startswith(f"{way.at}/") for x in way.links):
        told.findings.append((
            "mount-hides-its-link", "high",
            f"{m.name} is mounted at {there}, over the link itself: nothing is at /{m.path} any more",
            f"/{way.links[-1]} is a link in the image and leads to a directory it is in.",
            "Mount it at a path that is no link, or change the image.",
        ))  # fmt: skip
    if way.at == "dev" and way.links and m.fixed:
        how = _BOTH.format(": it cannot make its devices there")
        told.open.append(("mount-dev", f"whether it starts: {m.name} is mounted read-only at {there}. {how}"))
    for x in view.below(way.at):
        if x.name:
            told.findings.append((
                "mount-hidden", "high" if not x.own or x.path != _NODES[1] else "medium",
                f"{m.name}, mounted at {there}, hides {x.name}, which is mounted at /{x.path} before it",
                "A runtime mounts the path with fewer parts first, and does not look where links lead."
                if m.path != x.path else "Both are at the same path, and the later one wins.",
                "Mount both at the paths where they come to lie, or change the link in the image.",
            ))  # fmt: skip
    many, some = view.hides(way.at) if m.folder is not False and under is None else (0, [])
    if m.own:
        return
    if way.links and way.at in _SYSTEM and m.path not in _SYSTEM:
        told.findings.append((
            "mount-moved", "medium", f"{m.name} is mounted at {there}, and takes the place of /{way.at}",
            f"/{way.links[-1]} is a link in the image. The runtime follows it, and {many} file(s) of /{way.at} are "
            "hidden.", "Mount it at a path that is no link, or change the image.",
        ))  # fmt: skip
        return
    if way.links:
        told.notes.append(f"{m.name}, mounted at /{m.path}, comes to lie at /{way.at}: the image has a link there")
    if many:
        names = ", ".join(f"/{n}" for n in some)
        told.notes.append(
            f"{m.name}, mounted at {there}, hides {many} file(s) of the image, such as {names}: unlike Docker, "
            "Kubernetes copies nothing into the volume"
        )
