"""``kube-noob build contents``: what is in an image, and whether a scanner could have seen it (G620).

A vulnerability scanner looks up the packages an image says it has. When the records are gone, a smaller image and a
clean report are the same thing, and nothing says which it is. This reads the final filesystem of an image from an OCI
layout on disk and says:

- whether the operating system's package records are there: dpkg (``var/lib/dpkg/status``, and distroless's
  ``status.d``), apk (``lib/apk/db/installed``) and rpm (``Packages``, ``Packages.db`` or ``rpmdb.sqlite`` in any of the
  places Syft documents), of the kind this system keeps, and naming the packages whose files are there;
- whether that operating system still gets security updates (`os_support`, or the image's own ``SUPPORT_END``);
- which programs run with more rights than whoever starts them (setuid and setgid) and belong to no package;
- which programs, and directories on PATH, anybody in the container may rewrite;
- whether it carries something the node's runtime acts on: a label in the names containerd keeps for itself, or the
  annotation of a checkpoint (G641);
- which programs carry capabilities, what its variables load into every program, and what the build left behind, in the
  layers under the last one too (G652, `baked`).

It is not a vulnerability scanner and names no CVE. Nothing is extracted, and nothing in the image is run.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import IO, Any

from kube_noob.build import oci, rpmdb
from kube_noob.build.os_support import ROLLING, SOURCES, SUPPORT, release

_DPKG, _DPKG_D, _DPKG_LISTS = "var/lib/dpkg/status", "var/lib/dpkg/status.d/", "var/lib/dpkg/info/"
_DIVERSIONS = "var/lib/dpkg/diversions"
_APK = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
_RPM = tuple(
    f"{d}/{f}"
    for d in ("var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm")
    for f in ("rpmdb.sqlite", "Packages.db", "Packages")
)
_OS_RELEASE = ("etc/os-release", "usr/lib/os-release")
#: os-release ID (or one in ID_LIKE) -> the package records it keeps.
_FAMILY = {
    **dict.fromkeys(("debian", "ubuntu"), "dpkg"),
    **dict.fromkeys(("alpine", "wolfi", "chainguard"), "apk"),
    **dict.fromkeys(
        ("rhel", "fedora", "centos", "rocky", "almalinux", "amzn", "ol", "sles", "suse", "opensuse"), "rpm"
    ),
}
_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_TOOLS = {
    "a shell": ("sh", "bash", "dash", "ash", "zsh", "busybox"),
    "an interpreter": ("python3", "python", "perl", "ruby", "node", "php", "lua"),
    "a download tool": ("curl", "wget", "nc", "ncat", "socat"),
    "a package manager": ("apt-get", "apk", "dnf", "microdnf", "yum", "rpm", "dpkg", "pip", "pip3", "npm"),
    "a compiler": ("gcc", "cc", "go", "rustc", "make"),
}
_PIPED = re.compile(r"\b(?:curl|wget)\b[^|;&\n]{0,500}\|\s{0,20}(?:sudo\s{1,20})?(?:[\w/]{0,40}/)?(?:ba|da|a|z)?sh\b")

#: containerd copied an image's labels onto the container until the fix for CVE-2026-53488, and reads the ones in these
#: names as its own (pkg/labels/validate.go, IsReserved, containerd 2.3.2).
_RESERVED = ("containerd.io/", "io.cri-containerd")
#: The restart monitor acts on containers with the first label, and sends their output where one of the others says:
#: `binary://` runs a program of the node, and `file://`, or the path of the last one, which containerd takes up to 1.7,
#: writes to its disk.
_RESTART, _LOGS = "containerd.io/restart.status", ("containerd.io/restart.loguri", "containerd.io/restart.logpath")
#: What a label and its name may hold together: containerd leaves out one that is longer (pkg/labels, Validate).
_LONGEST = 4096
#: What containerd and CRI-O take a checkpoint by, instead of an image.
_CHECKPOINT = ("org.criu.checkpoint.container.name", "io.kubernetes.cri-o.annotations.checkpoint.name")
_LABEL_DOC = "https://github.com/containerd/containerd/security/advisories/GHSA-xhf5-7wjv-pqxp"
_CHECKPOINT_DOC = "https://github.com/containerd/containerd/security/advisories/GHSA-p7v4-vr35-mj6f"

_ORDER = ("critical", "high", "medium")
#: Paths told one by one; more than this are told as a number.
_MANY = 20

_LIMITS = [
    "It names no vulnerability: run a scanner for that. This says whether one had anything to read.",
    "Programs without a package, such as a compiled application, are not judged, and neither are language packages.",
    "An rpm database in an older format than SQLite (RHEL 8 and before) is found and not read.",
    "A repository is looked for by the name .git or NAME.git of its directory.",
    "Records that were cut together with every other trace of a package are not noticed.",
    "What the image says of itself in os-release is believed, except a support date later than the published one.",
]


@dataclass
class _Report:
    findings: list[dict[str, Any]] = field(default_factory=list)
    unsettled: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def find(self, key: str, severity: str, title: str, detail: str, fix: str) -> None:
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": key, "what": what})


def _wanted(path: str) -> bool | Callable[[IO[bytes]], bytes]:
    from kube_noob.build.baked import reader

    return reader(path) or (
        path in {_DPKG, _DIVERSIONS, "etc/passwd", *_APK, *_RPM, *_OS_RELEASE}
        or path.startswith(_DPKG_D)
        or (path.startswith(_DPKG_LISTS) and path.endswith(".list"))
    )


def _bytes(fs: oci.ImageFiles, path: str) -> bytes | None:
    """What a file of the final image holds, links followed; None when it is not there."""
    at = fs.resolve(path)
    return fs.kept.get(at) if at is not None and at in fs.files else None


def _read(fs: oci.ImageFiles, path: str) -> str | None:
    held = _bytes(fs, path)
    return None if held is None else held.decode("utf-8", "replace")


def _os(fs: oci.ImageFiles) -> dict[str, str]:
    text = next((t for p in _OS_RELEASE if (t := _read(fs, p)) is not None), "")
    out = {}
    for line in text.splitlines()[:200]:
        key, given, value = line.strip().partition("=")
        if given and re.fullmatch(r"[A-Z_]{1,40}", key):
            out[key] = value.strip().strip("\"'")
    return out


# -- the package records --------------------------------------------------------------------------------------------


@dataclass
class _Records:
    kind: str  # dpkg | apk | rpm
    count: int | None  # None: there, and not counted
    #: Paths its packages own, None when the records do not say.
    owned: set[str] | None = None
    #: Packages whose files are in the image and that the records do not name.
    unnamed: list[str] = field(default_factory=list)
    #: The same by a weaker sign: a licence file in the package's own folder.
    doubtful: list[str] = field(default_factory=list)
    #: Why they were found and not read.
    unread: str = ""


def _dpkg(fs: oci.ImageFiles) -> _Records | None:
    status = _read(fs, _DPKG)
    # distroless keeps one file per package, and beside some of them one with the packages' checksums
    parts = [p for p in fs.kept if p.startswith(_DPKG_D) and p in fs.files and not p.endswith(".md5sums")]
    lists = {p for p in fs.kept if p.startswith(_DPKG_LISTS) and p in fs.files}
    if status is None and not parts and not lists:
        return None
    named, installed = set(), 0
    for stanza in (status or "").split("\n\n"):
        name = re.search(r"(?m)^Package: *(\S+)", stanza)
        if name:
            named.add(name[1])
            state = re.search(r"(?m)^Status: *(.+)$", stanza)
            installed += bool(state and state[1].split()[-1:] == ["installed"])
    for p in parts:
        name = re.search(r"(?m)^Package: *(\S+)", fs.kept[p].decode("utf-8", "replace"))
        if name:
            named.add(name[1])
            installed += 1
    unnamed, owned = [], set()
    for p in lists:
        theirs = _real(fs, fs.kept[p].decode("utf-8", "replace").splitlines())
        owned |= theirs
        package = p[len(_DPKG_LISTS) : -len(".list")].partition(":")[0]
        if package not in named and not theirs.isdisjoint(fs.files):
            unnamed.append(package)
    moved = (_read(fs, _DIVERSIONS) or "").splitlines()
    pairs = zip(moved[::3], moved[1::3], strict=False)
    owned |= _real(fs, [there for here, there in pairs if _real(fs, [here]) & owned])
    licences = {p.split("/")[3] for p in fs.files if p.startswith("usr/share/doc/") and p.endswith("/copyright")}
    doubtful = sorted(licences - named - set(unnamed))
    return _Records("dpkg", installed, owned if lists else None, sorted(unnamed), doubtful)


def _apk(fs: oci.ImageFiles) -> _Records | None:
    text = next((t for p in _APK if (t := _read(fs, p)) is not None), None)
    if text is None:
        return None
    count, folder, owned = 0, "", set()
    for line in text.splitlines():
        if line.startswith("P:"):
            count += 1
        elif line.startswith("F:"):
            folder = line[2:]
        elif line.startswith("R:"):
            owned.add(f"/{folder}/{line[2:]}")
    return _Records("apk", count, _real(fs, owned))


def _rpm(fs: oci.ImageFiles) -> _Records | None:
    """The first rpm database there that is one: a file with the name and without the format is not."""
    for p in _RPM:
        held = _bytes(fs, p)
        if held is None or len(held) < 4096:
            continue
        if held.startswith(b"SQLite format 3\x00"):
            log = _bytes_size(fs, f"{p}-wal")
            read = None if log else rpmdb.packages(held)
            if read is None:
                why = "has unwritten changes beside it" if log else "is damaged"
                return _Records("rpm", None, unread=f"/{p} {why}")
            return _Records("rpm", len(read), _real(fs, [f for files in read for f in files]))
        # Packages.db (NDB) starts with its name, Packages (Berkeley DB, hash) has its number at byte 12.
        if held.startswith(b"RpmP") or held[12:16] in (b"\x61\x15\x06\x00", b"\x00\x06\x15\x61"):
            return _Records("rpm", None, unread=f"/{p} is in rpm's older format, which this does not read")
    return None


def _bytes_size(fs: oci.ImageFiles, path: str) -> int:
    at = fs.resolve(path)
    return fs.meta[at][3] if at is not None and at in fs.files and at in fs.meta else 0


def _real(fs: oci.ImageFiles, paths: Iterable[str]) -> set[str]:
    """Each path with the links in its directory followed: a package says /bin/su where the image has /usr/bin/su."""
    folders: dict[str, str | None] = {}
    out = set()
    for p in paths:
        folder, _, name = p.strip("/").rpartition("/")
        if folder not in folders:
            folders[folder] = fs.resolve(folder)
        at = folders[folder]
        if at is not None and name and name != ".":
            out.add(f"{at}/{name}".lstrip("/"))
    return out


_READERS = {"dpkg": _dpkg, "apk": _apk, "rpm": _rpm}


def _some(names: list[str], most: int = 5) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _named(names: list[str]) -> str:
    """A list as part of a key: whole when it is short, else its first names and a digest of them all."""
    if len(names) <= 3:
        return ", ".join(names)
    held = "\n".join(names).encode("utf-8", "surrogatepass")
    return f"{names[0]} and {len(names) - 1} more ({hashlib.sha256(held).hexdigest()[:8]})"


def _family(system: dict[str, str]) -> str:
    ids = [system.get("ID", ""), *system.get("ID_LIKE", "").split()]
    return next((_FAMILY[i] for i in ids if i in _FAMILY), "")


def _judge_records(fs: oci.ImageFiles, system: dict[str, str], out: _Report) -> _Records | None:
    """The records a scanner would read for this operating system, and what is wrong with them."""
    family = _family(system)
    name = system.get("PRETTY_NAME") or system.get("ID") or ""
    subject = f"{system.get('ID', '')}-{system.get('VERSION_ID', '')}".strip("-")
    there = {k: r for k, read in _READERS.items() if (r := read(fs)) and r.count != 0}
    held = there.get(family) if family else next(iter(there.values()), None)
    hidden = [p for p in (_DPKG, *_APK, *_RPM) if (at := fs.resolve(p)) in fs.files and at not in fs.kept]
    if held is None and hidden:
        out.open(f"records-elsewhere:/{hidden[0]}", f"/{hidden[0]} is a link to a file this did not read")
    elif held is None and family:
        was = sorted(p for p in fs.kept if p not in fs.files and p.startswith((_DPKG, *_APK, *_RPM)))
        other = f" What it holds is a record of {', '.join(there)}, which is another system's." if there else ""
        out.find(
            f"no-records:{subject}",
            "high",
            "the image keeps no package records, so a scanner that calls it clean has seen nothing",
            f"It is {name} and holds no {family} package"
            + (f": /{was[0]} is in a lower layer and a later one removes it." if was else " database.")
            + f"{other} Its libraries are still there, with whatever holes they have.",
            "Keep the package database in the image, or build on a base that does.",
        )
    elif held is None and system:
        out.open(f"records:{subject}", f"it is {name}, and which package records that keeps is not known here")
    elif held is None:
        out.open(
            "no-system",
            "it names no operating system and keeps no package records. A package scanner has nothing to look up, "
            "which is not a clean result: ask how each program in it was built",
        )
    if held is None:
        return None
    if held.unread:
        out.open(
            f"records-unread:{subject}: {held.unread}",
            f"{held.unread}: how many packages it names is not known, so neither is whether a scanner sees them all",
        )
    if held.unnamed:
        out.find(
            f"records-incomplete:{_named(held.unnamed)}",
            "high",
            f"the package records leave out {len(held.unnamed)} installed packages",
            f"Files of {_some(held.unnamed)} are in the image and the dpkg status does not name them. A scanner does "
            "not look those up, and says nothing about them.",
            "Do not edit /var/lib/dpkg/status in the build.",
        )
    if held.doubtful:
        out.open(
            f"records-doubtful:{_named(held.doubtful)}",
            f"/usr/share/doc has the licence of {_some(held.doubtful)}, and the package records do not name "
            f"{'it' if len(held.doubtful) == 1 else 'them'}: either it came without a package, or the records were cut",
        )
    if held.owned is None and held.kind == "dpkg" and fs.has_file(_DPKG):
        out.open(
            "records-without-files",
            "the dpkg records name packages and do not list their files (there is no info/*.list), so whether the "
            "records are whole, and which programs belong to a package, is not known",
        )
    return held


def _judge_support(system: dict[str, str], held: _Records | None, out: _Report, today: date) -> None:
    if not system:
        if held:
            out.open("system", "it has package records and no os-release, so a scanner has to guess whose they are")
        return
    family, version = system.get("ID", ""), system.get("VERSION_ID", "")
    name = system.get("PRETTY_NAME") or f"{family} {version}"
    if family in ROLLING:
        return
    if family == "centos" and system.get("NAME") == "CentOS Linux" and version == "8":
        family = "centos-linux"
    known = SUPPORT.get((family, release(family, version)))
    own = _day(system.get("SUPPORT_END", ""))
    key = f":{family}-{version}".rstrip("-")
    if own and known and own > known.free:
        out.open(
            f"support-end{key}",
            f"{name} says of itself that it is supported until {own}, and {SOURCES[family]} says {known.free}",
        )
        return
    until = own or (known.free if known else None)
    if until is None:
        what = f"until when {name} gets security updates is not known here (ID={family}, VERSION_ID={version})"
        out.open(f"support{key}", what)
        return
    if today <= until:
        if known and until > known.until and today > known.until:
            out.notes.append(f"{name} is past its regular support, and {known.extension} covers it until {until}")
        return
    longer = known if known and known.extended and known.free != known.extended and today <= known.extended else None
    more = f" {longer.extension}, goes on until {longer.extended}: if you have it, accept this." if longer else ""
    out.find(
        f"support-ended{key}",
        "high",
        f"{name} gets no more security updates",
        f"They ended on {until}, so a hole found since is not fixed in it.{more} "
        f"Source: {'the image itself (SUPPORT_END)' if own else SOURCES[family]}",
        "Build on a release that is still supported.",
    )


def _day(text: str) -> date | None:
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


# -- the files -------------------------------------------------------------------------------------


def _folders(fs: oci.ImageFiles) -> list[str]:
    seen = [fs.resolve(p) for p in (fs.path or _PATH).split(":") if p.startswith("/")]
    return list(dict.fromkeys(p for p in seen if p))


def _starts(fs: oci.ImageFiles, folders: list[str]) -> list[str]:
    """The files the image starts: the program, and each argument that is a file, such as a script."""
    argv = (*fs.entrypoint, *fs.cmd)
    out = [fs.resolve(a) for a in argv if a.startswith("/")]
    if argv and "/" not in argv[0]:
        out.insert(0, next((p for d in folders if (p := fs.resolve(f"{d}/{argv[0]}")) in fs.files), None))
    return list(dict.fromkeys(p for p in out if p is not None and p in fs.files))


def _mode(fs: oci.ImageFiles, path: str) -> int:
    return fs.meta[path][0] if path in fs.meta else 0


def _uid(fs: oci.ImageFiles) -> str:
    """The number of the user the image runs as; "" when its name is not in /etc/passwd."""
    user = fs.user.partition(":")[0]
    if user.isdigit():
        return user
    rows = [line.split(":") for line in (_read(fs, "etc/passwd") or "").splitlines()]
    return next((r[2] for r in rows if len(r) > 2 and r[0] == user), "")


def _group(out: _Report, key: str, rows: list[str], severity: str, title: str, detail: str, fix: str) -> None:
    """One finding per path, or one for all when there are many."""
    if len(rows) > _MANY:
        shown = f"{_some([f'/{p}' for p in rows])}"
        out.find(f"{key}:{_named(rows)}", severity, title.format(p=f"{len(rows)} files"), f"{shown}. {detail}", fix)
        return
    for p in rows:
        out.find(f"{key}:/{p}", severity, title.format(p=f"/{p}"), detail, f"{fix}: /{p}")


def _judge_files(fs: oci.ImageFiles, held: _Records | None, out: _Report) -> None:
    raised = sorted(p for p, runs in fs.files.items() if runs and _mode(fs, p) & 0o6000)
    if held and held.owned is not None:
        owned = held.owned
        _group(
            out,
            "raised",
            [p for p in raised if p not in owned],
            "high",
            "{p}: setuid or setgid, and no package owns it",
            "It runs with its owner's or group's rights whoever starts it. A pod with allowPrivilegeEscalation: false "
            "turns that off.",
            "Take the bit away with RUN chmod a-s, or leave the file out",
        )
    if raised:
        out.notes.append(f"{len(raised)} setuid or setgid program(s): {_some([f'/{p}' for p in raised], 8)}")
        if held and held.owned is None:
            out.notes.append("which of those belong to a package is not known: the records do not say")
    folders = _folders(fs)
    starts = _starts(fs, folders)
    loose = {p for p, runs in fs.files.items() if (runs or p in starts) and _mode(fs, p) & 0o002}
    why = "Whoever gets a foothold in the container can put their own program in its place."
    fix = "RUN chmod o-w"
    _group(
        out, "writable", sorted(loose & set(starts)), "high", "anybody may rewrite {p}, which it starts with", why, fix
    )
    _group(out, "writable", sorted(loose - set(starts)), "medium", "anybody may rewrite {p}", why, fix)
    above = {d.rsplit("/", n)[0] for d in folders for n in range(d.count("/") + 1)} & fs.dirs
    open_ = sorted(d for d in above if _mode(fs, d) & 0o002)
    title = "anybody may put programs of their own on PATH through {p}/"
    why = "A program of theirs with a known name is then the one that runs."
    _group(out, "path", [d for d in open_ if not _mode(fs, d) & 0o1000], "medium", title, why, fix)
    for d in [d for d in open_ if _mode(fs, d) & 0o1000 and d in folders]:
        out.notes.append(f"anybody may add a program to /{d}, which is on PATH; the ones there are safe from others")
    for p in starts:
        mode, uid, gid = fs.meta[p][:3] if p in fs.meta else (0, 0, 0)
        if mode & 0o020 and gid == 0:
            out.notes.append(f"/{p}, which it starts, may be rewritten by group 0, the group OpenShift runs pods in")
        elif mode & 0o200 and uid and _uid(fs) == str(uid):
            out.notes.append(f"/{p}, which it starts, belongs to the user it runs as, who may rewrite it")


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:20]


def _cut(text: str, most: int = 200) -> str:
    """The start and the end: what is cut out is told, since the end is where a path goes."""
    if len(text) <= most:
        return repr(text)
    return f"{text[: most // 2]!r} ... {text[-most // 2 :]!r} ({len(text)} characters)"


def _judge_runtime(fs: oci.ImageFiles, out: _Report) -> None:
    """What in the image is meant for the runtime of the node and not for the program in it."""
    reserved = sorted((k for k in fs.labels if k.startswith(_RESERVED)), key=lambda k: (k not in _LOGS, k))
    for k in reserved[:_MANY]:
        value = fs.labels[k]
        copied = len(k.encode("utf-8", "replace")) + len(value.encode("utf-8", "replace")) <= _LONGEST
        runs = k in _LOGS and copied and _RESTART in fs.labels
        what = f"Its value is {_cut(value)}"
        if runs:
            what += ": a program containerd runs on the node, or a file there it writes to. "
        elif k in _LOGS:
            what += f", which containerd uses only beside {_RESTART}. "
        else:
            what += ". "
        what += (
            "containerd before 1.7.33, 2.0.10, 2.1.9, 2.2.5 and 2.3.2 copies it from the image to the container, where "
            "its own parts look for such names (CVE-2026-53488), and later ones leave it out. "
            if copied
            else "It is too long for containerd to copy it to the container. "
        )
        known = k if re.fullmatch(r"[\w./-]{1,100}", k, re.ASCII) else _short(k)
        out.find(
            f"runtime-label:{known}@{_short(value)}",
            "critical" if runs else "high",
            f"it carries the label {k if len(k) <= 100 else _cut(k, 100)}, a name containerd keeps for itself",
            f"{what}No image needs it. Source: {_LABEL_DOC}",
            "Do not run the image before you know who put the label there. `kube-noob posture nodes` names the nodes "
            "whose containerd has no fix.",
        )
    if rest := reserved[_MANY:]:
        out.find(
            f"runtime-label:more@{_short(''.join(f'{k}={fs.labels[k]};' for k in rest))}",
            "high",
            f"it carries {len(rest)} more labels of that kind",
            "Only the first are told one by one.",
            "See the ones above.",
        )
    if named := next((k for k in _CHECKPOINT if k in fs.annotations), ""):
        out.find(
            "checkpoint",
            "high",
            "it is a checkpoint, a saved running container, and not an image",
            f"It has the annotation {named}, on its manifest or on an index before it. A runtime that restores it "
            "brings back the user, capabilities and seccomp filter of the saved process, whatever the pod says "
            f"(CVE-2026-95837 in containerd, CVE-2026-92574 in CRI-O). Source: {_CHECKPOINT_DOC}",
            "Run it only if you made it. `kube-noob posture nodes` names the nodes without the fixes.",
        )


def _tools(fs: oci.ImageFiles) -> list[str]:
    folders = _folders(fs)
    out = []
    for what, names in _TOOLS.items():
        there = [n for n in names if [d for d in folders if fs.has_file(f"{d}/{n}")]]
        if there:
            out.append(f"{what} ({', '.join(there[:4])})")
    return out


# -- the report ------------------------------------------------------------------------------------


def report(
    layout: Path,
    platform: str | None = None,
    accepted: Iterable[str] = (),
    today: date | None = None,
    packages: bool = False,
) -> dict[str, Any]:
    """Every image a pod could run from this layout, or the one of ``platform``. ``accepted`` is what somebody looked
    into, exactly as the report prints it."""
    from kube_noob.build.baked import VARIABLES, followed
    from kube_noob.sanitize import visible

    today = today or datetime.now(UTC).date()
    absent: list[str] = []
    others: list[str] = []
    rows = []
    for fs in oci.each(layout, _wanted, platform, absent, others, VARIABLES, followed):
        out = _Report()
        facts = _examine(fs, out, today)
        if packages:
            facts["inventory"] = _inventory(fs)
        rows.append((fs.manifest, fs.platform, out, facts))
    several = len(rows) > 1
    twice = {p for n, (_, p, _, _) in enumerate(rows) if p in [q for _, q, _, _ in rows[:n]]}
    for manifest, where, out, _ in rows:
        # Each image is accepted on its own: two of one platform are told apart by their digest.
        mark = f"{where if where and where not in twice else manifest[7:19]}:" if several else ""
        for x in (*out.findings, *out.unsettled):
            x["key"] = mark + x["key"]
    take = {str(a) for a in accepted}
    keys = {str(x["key"]) for _, _, out, _ in rows for x in (*out.findings, *out.unsettled)}
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(take - keys)]
    counted = [f for _, _, out, _ in rows for f in out.findings if f["key"] not in take]
    left = [u for _, _, out, _ in rows for u in out.unsettled if u["key"] not in take]
    held = {
        "verdict": "at-risk" if counted else "not-determined" if left or strays else "ok",
        "images": [
            {
                "manifest": manifest,
                "platform": where,
                **facts,
                "findings": [
                    {**{("acceptAs" if k == "key" else k): v for k, v in f.items()}, "accepted": f["key"] in take}
                    for f in sorted(
                        out.findings, key=lambda f: (f["key"] in take, _ORDER.index(f["severity"]), f["key"])
                    )
                ],
                "notDetermined": [
                    {"what": u["what"], "acceptAs": u["key"], "accepted": u["key"] in take} for u in out.unsettled
                ],
                "notes": out.notes,
            }
            for manifest, where, out, facts in rows
        ],
        "notInTheLayout": absent,
        "notForLinux": others,
        "notAccepted": strays,
        "limits": _LIMITS,
    }

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: dict[str, Any] = clean(held)
    return answer


def _examine(fs: oci.ImageFiles, out: _Report, today: date) -> dict[str, Any]:
    from kube_noob.build import baked

    system = _os(fs)
    held = None
    if fs.not_read:
        # A layer that was not read may hold the records, or remove them.
        for why in fs.not_read:
            out.open(f"not-read:{why.partition(':')[0]}", f"part of the image was not read: {why}")
    else:
        held = _judge_records(fs, system, out)
    _judge_support(system, held, out, today)
    _judge_files(fs, held, out)
    _judge_runtime(fs, out)
    baked.judge(fs, held.owned if held else None, out)
    if tools := _tools(fs):
        out.notes.append(f"ready for whoever gets in: {'; '.join(tools)}")
    steps = [str(n) for n, h in enumerate(fs.history, 1) if _PIPED.search(h)]
    if steps:
        some = _some(steps)
        out.notes.append(f"history step {some} pipes a download into a shell: what it ran is not recorded")
    name = system.get("PRETTY_NAME") or " ".join(x for x in (system.get("ID"), system.get("VERSION_ID")) if x)
    packages = {"records": held.kind if held else "", "count": held.count if held else None}
    return {"system": name, "packages": packages, "files": len(fs.files)}


def _inventory(fs: oci.ImageFiles) -> list[dict[str, str]] | None:
    """Each package with its version, None when the records cannot be read."""
    from kube_noob.build import inventory

    held = inventory.read(fs) if not fs.not_read else None
    if held is None:
        return None
    rows = {(p.name, p.version, p.arch, p.source) for p in held.packages}
    return [{"name": n, "version": v, "arch": a, "source": s} for n, v, a, s in sorted(rows)]


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: dict[str, Any]) -> str:
    lines = [f"kube-noob build contents: {r['verdict']}"]
    for i in r["images"]:
        held = i["packages"]
        packages = "no package records" if not held["records"] else f"{held['records']} records"
        packages += f" of {held['count']} packages" if held["count"] is not None else ""
        where = f" ({i['platform']})" if i["platform"] else ""
        lines.append(
            f"{i['manifest'][:19]}{where}: {i['system'] or 'no operating system named'}, {packages}, {i['files']} files"
        )
        for f in i["findings"]:
            lines.append(f"  {'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
            lines.append(f"    {f['detail']}")
            if f["accepted"]:
                lines.append("    accepted with --accept: not counted")
            else:
                lines += [f"    fix: {f['fix']}", f"    looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
        for u in i["notDetermined"]:
            lines.append(f"  not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
            if not u["accepted"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
        lines += [f"  worth knowing: {n}" for n in i["notes"]]
        if "inventory" in i:
            held_ = i["inventory"]
            lines.append("  packages:" if held_ is not None else "  packages: there are no records this can read")
            lines += [f"    {p['name']} {p['version']} {p['arch']}".rstrip() for p in held_ or []]
    lines += [f"not in the layout, so not read: {x}" for x in r["notInTheLayout"]]
    lines += [f"not judged, because its platform is not Linux: {x}" for x in r["notForLinux"]]
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
