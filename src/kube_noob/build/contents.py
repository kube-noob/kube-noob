"""``kube-noob build contents``: what is in an image, and whether a scanner could have seen it (G620).

A vulnerability scanner looks up the packages an image says it has. When the records are gone, a smaller image and a
clean report are the same thing, and nothing says which it is. This reads the final filesystem of an image from an OCI
layout on disk and says:

- whether the operating system's package records are there: dpkg (``var/lib/dpkg/status``, and distroless's
  ``status.d``), apk (``lib/apk/db/installed``) and rpm (``Packages``, ``Packages.db`` or ``rpmdb.sqlite`` in any of the
  places Syft documents);
- whether that operating system still gets security updates (`os_support`, or the image's own ``SUPPORT_END``);
- which programs run with more rights than whoever starts them (setuid and setgid) and belong to no package;
- which programs, and directories on PATH, anybody in the container may rewrite.

It is not a vulnerability scanner and names no CVE. Nothing is extracted, and nothing in the image is run.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from kube_noob.build import oci
from kube_noob.build.os_support import ROLLING, SOURCES, SUPPORT, release

_DPKG, _DPKG_D, _DPKG_LISTS = "var/lib/dpkg/status", "var/lib/dpkg/status.d/", "var/lib/dpkg/info/"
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
_PIPED = re.compile(r"\b(?:curl|wget)\b[^|;&\n]{0,2000}\|\s{0,20}(?:sudo\s{1,20})?(?:[\w/]{0,40}/)?(?:ba|da|a|z)?sh\b")

_LIMITS = [
    "It names no vulnerability: run a scanner for that. This says whether one had anything to read.",
    "Programs without a package, such as a compiled application, are not judged, and neither are language packages.",
    "Which files an rpm package owns is not read, so setuid programs of rpm images are listed and not judged.",
]


@dataclass
class _Report:
    prefix: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    unsettled: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def find(self, key: str, severity: str, title: str, detail: str, fix: str) -> None:
        held = {"key": self.prefix + key, "severity": severity, "title": title, "detail": detail, "fix": fix}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": self.prefix + key, "what": what})


def _wanted(path: str) -> bool:
    return (
        path in {_DPKG, *_APK, *_OS_RELEASE}
        or path.startswith(_DPKG_D)
        or (path.startswith(_DPKG_LISTS) and path.endswith(".list"))
    )


def _read(fs: oci.ImageFiles, path: str) -> str | None:
    """The text of a file in the final image, links followed; None when it is not there."""
    at = fs.resolve(path)
    if at is None or at not in fs.files or at not in fs.kept:
        return None
    return fs.kept[at].decode("utf-8", "replace")


def _os(fs: oci.ImageFiles) -> dict[str, str]:
    text = next((t for p in _OS_RELEASE if (t := _read(fs, p)) is not None), "")
    out = {}
    for line in text.splitlines()[:200]:
        key, given, value = line.strip().partition("=")
        if given and re.fullmatch(r"[A-Z_]{1,40}", key):
            out[key] = value.strip().strip("\"'")
    return out


# -- the package records ---------------------------------------------------------------------------


@dataclass
class _Records:
    kind: str = ""  # dpkg | apk | rpm | ""
    count: int | None = None  # None: there, and not counted
    #: Paths its packages own, None when that was not read.
    owned: set[str] | None = None
    #: Packages whose files are there and that the records no longer name.
    unnamed: list[str] = field(default_factory=list)


def _dpkg(fs: oci.ImageFiles) -> _Records | None:
    status = _read(fs, _DPKG)
    named, installed = set(), 0
    for stanza in (status or "").split("\n\n"):
        name = re.search(r"(?m)^Package: *(\S+)", stanza)
        if name:
            named.add(name[1])
            state = re.search(r"(?m)^Status: *(.+)$", stanza)
            installed += bool(state and state[1].split()[-1:] == ["installed"])
    # distroless keeps one file per package, and beside some of them one with the packages' checksums
    parts = [p for p in fs.kept if p.startswith(_DPKG_D) and p in fs.files and not p.endswith(".md5sums")]
    installed += len([p for p in parts if b"Package:" in fs.kept[p]])
    lists = {p for p in fs.kept if p.startswith(_DPKG_LISTS) and p in fs.files}
    if status is None and not parts and not lists:
        return None
    owned = {line.strip() for p in lists for line in fs.kept[p].decode("utf-8", "replace").splitlines()}
    ours = {p[len(_DPKG_LISTS) : -len(".list")].partition(":")[0] for p in lists}
    return _Records("dpkg", installed, _real(fs, owned) if lists else None, sorted(ours - named))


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


def _real(fs: oci.ImageFiles, paths: Iterable[str]) -> set[str]:
    """Each path with the links in its directory followed: a package says /bin/su where the image has /usr/bin/su."""
    folders: dict[str, str | None] = {}
    out = set()
    for p in paths:
        folder, _, name = p.strip("/").rpartition("/")
        if folder not in folders:
            folders[folder] = fs.resolve(folder)
        at = folders[folder]
        if at is not None and name:
            out.add(f"{at}/{name}".lstrip("/"))
    return out


def _records(fs: oci.ImageFiles) -> _Records:
    found = _dpkg(fs) or _apk(fs)
    if found and found.count:
        return found
    if [p for p in _RPM if fs.has_file(p)]:
        return _Records("rpm")
    return found or _Records()


def _judge_records(fs: oci.ImageFiles, system: dict[str, str], held: _Records, out: _Report) -> None:
    ids = [system.get("ID", ""), *system.get("ID_LIKE", "").split()]
    family = next((_FAMILY[i] for i in ids if i in _FAMILY), "")
    name = system.get("PRETTY_NAME") or system.get("ID") or ""
    if held.count and held.unnamed:
        some = ", ".join(held.unnamed[:5]) + (f" and {len(held.unnamed) - 5} more" if len(held.unnamed) > 5 else "")
        out.find(
            "records-incomplete",
            "high",
            f"the package records leave out {len(held.unnamed)} installed packages",
            f"Files of {some} are in the image and the dpkg status does not name them. A scanner does not look those "
            "up, and says nothing about them.",
            "Do not edit /var/lib/dpkg/status in the build.",
        )
    if held.kind and (held.count or held.kind == "rpm"):
        return
    was = sorted(p for p in fs.kept if p not in fs.files and (p in {_DPKG, *_APK} or p.startswith(_DPKG_D)))
    if family:
        out.find(
            "no-records",
            "high",
            "the image keeps no package records, so a scanner that calls it clean has seen nothing",
            f"It is {name} and holds no {family} package"
            + (f": /{was[0]} is in a lower layer and a later one removes it." if was else " database.")
            + " Its libraries are still there, with whatever holes they have.",
            "Keep the package database in the image, or build on a base that does.",
        )
    elif system:
        out.open("records", f"it is {name}, and which package records that keeps is not known here")
    else:
        out.open(
            "no-system",
            "it names no operating system and keeps no package records. A package scanner has nothing to look up, "
            "which is not a clean result: ask how each program in it was built",
        )


def _judge_support(system: dict[str, str], held: _Records, out: _Report, today: date) -> None:
    if not system:
        if held.kind:
            out.open("system", "it has package records and no os-release, so a scanner has to guess whose they are")
        return
    family, version = system.get("ID", ""), system.get("VERSION_ID", "")
    name = system.get("PRETTY_NAME") or f"{family} {version}"
    if family in ROLLING:
        return
    known = SUPPORT.get((family, release(family, version)))
    own = _day(system.get("SUPPORT_END", ""))
    until = own or (known.until if known else None)
    if until is None:
        out.open(
            "support", f"until when {name} gets security updates is not known here (ID={family}, VERSION_ID={version})"
        )
        return
    if today <= until:
        return
    longer = known.extended if known else None
    if longer and today <= longer and known:
        if known.extension == "Debian LTS":
            out.notes.append(f"{name} is past its regular support, and {known.extension} covers it until {longer}")
            return
        more = f" {known.extension}, goes on until {longer}: if you have it, accept this."
    else:
        more = ""
    out.find(
        "support-ended",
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


def _starts(fs: oci.ImageFiles, folders: list[str]) -> str | None:
    """The file the image starts."""
    argv = fs.entrypoint or fs.cmd
    if not argv:
        return None
    if "/" in argv[0]:
        at = fs.resolve(argv[0])
        return at if at in fs.files else None
    return next((p for d in folders if (p := fs.resolve(f"{d}/{argv[0]}")) in fs.files), None)


def _judge_files(fs: oci.ImageFiles, held: _Records, out: _Report) -> None:
    raised = sorted(p for p, runs in fs.files.items() if runs and fs.meta.get(p, (0, 0, 0))[0] & 0o6000)
    for p in raised:
        if held.owned is not None and p not in held.owned:
            mode, uid, gid = fs.meta[p]
            who = f"user {uid}" if mode & 0o4000 else f"group {gid}"
            out.find(
                f"raised:/{p}",
                "high",
                f"/{p} runs as {who} whoever starts it, and no package owns it",
                "A setuid or setgid program somebody added is a way to more rights inside the container. A pod with "
                "allowPrivilegeEscalation: false turns that off.",
                f"RUN chmod a-s /{p}, or leave the file out.",
            )
    if raised:
        some = ", ".join(f"/{p}" for p in raised[:8]) + (f" and {len(raised) - 8} more" if len(raised) > 8 else "")
        out.notes.append(f"{len(raised)} setuid or setgid program(s): {some}")
    folders = _folders(fs)
    start = _starts(fs, folders)
    for p in sorted(p for p, runs in fs.files.items() if (runs or p == start) and fs.meta.get(p, (0,))[0] & 0o002):
        out.find(
            f"writable:/{p}",
            "high" if p == start else "medium",
            f"anybody in the container may rewrite /{p}" + (", the program it starts" if p == start else ""),
            "Whoever gets a foothold in the container can put their own program in its place.",
            f"RUN chmod o-w /{p}",
        )
    for d in folders:
        mode = fs.meta.get(d, (0,))[0]
        if mode & 0o002 and not mode & 0o1000:
            out.find(
                f"writable:/{d}/",
                "medium",
                f"anybody in the container may add programs to /{d}, which is on PATH",
                "A program of theirs with a known name is then the one that runs.",
                f"RUN chmod o-w /{d}",
            )
    mode, uid, gid = fs.meta.get(start or "", (0, 0, 0))
    if start and mode & 0o020 and gid == 0:
        out.notes.append(
            f"/{start}, the program it starts, may be rewritten by group 0, which is the group OpenShift runs pods in"
        )
    elif start and mode & 0o200 and uid and fs.user.partition(":")[0] == str(uid):
        out.notes.append(f"/{start}, the program it starts, belongs to the user it runs as, who may rewrite it")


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
    layout: Path, platform: str | None = None, accepted: Iterable[str] = (), today: date | None = None
) -> dict[str, Any]:
    """Every image a pod could run from this layout, or the one of ``platform``. ``accepted`` is what somebody looked
    into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    today = today or datetime.now(UTC).date()
    images = oci.filesystems(layout, keep=_wanted)
    if platform:
        images = [i for i in images if i.platform in ("", platform) or i.platform.startswith(f"{platform}/")]
        if not images:
            raise oci.LayoutError(f"{layout} holds no image for {platform}")
    rows = []
    for fs in images:
        out = _Report(f"{fs.platform}:" if len(images) > 1 else "")
        rows.append((fs, out, _examine(fs, out, today)))
    take = {str(a) for a in accepted}
    keys = {str(x["key"]) for _, out, _ in rows for x in (*out.findings, *out.unsettled)}
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(take - keys)]
    counted = [f for _, out, _ in rows for f in out.findings if f["key"] not in take]
    left = [u for _, out, _ in rows for u in out.unsettled if u["key"] not in take]
    held = {
        "verdict": "at-risk" if counted else "not-determined" if left or strays else "ok",
        "images": [
            {
                "manifest": fs.manifest,
                "platform": fs.platform,
                **facts,
                "findings": [
                    {**{("acceptAs" if k == "key" else k): v for k, v in f.items()}, "accepted": f["key"] in take}
                    for f in sorted(out.findings, key=lambda f: (f["key"] in take, f["severity"] != "high", f["key"]))
                ],
                "notDetermined": [
                    {"what": u["what"], "acceptAs": u["key"], "accepted": u["key"] in take} for u in out.unsettled
                ],
                "notes": out.notes,
            }
            for fs, out, facts in rows
        ],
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
    system, held = _os(fs), _records(fs)
    if fs.not_read:
        # A layer that was not read may hold the records, or remove them.
        out.open("not-read", f"part of the image was not read: {'; '.join(fs.not_read[:3])}")
    else:
        _judge_records(fs, system, held, out)
    _judge_support(system, held, out, today)
    _judge_files(fs, held, out)
    if tools := _tools(fs):
        out.notes.append(f"ready for whoever gets in: {'; '.join(tools)}")
    steps = [str(n) for n, h in enumerate(fs.history, 1) if _PIPED.search(h)]
    if steps:
        out.notes.append(
            f"history step {', '.join(steps[:5])} pipes a download into a shell: what it ran is not recorded"
        )
    name = system.get("PRETTY_NAME") or " ".join(x for x in (system.get("ID"), system.get("VERSION_ID")) if x)
    return {"system": name, "packages": {"records": held.kind, "count": held.count}, "files": len(fs.files)}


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
                lines += [f"    fix: {f['fix']}", f"    looked into and fine? --accept '{f['acceptAs']}'"]
        for u in i["notDetermined"]:
            lines.append(f"  not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
            if not u["accepted"]:
                lines.append(f"    looked into and fine? --accept '{u['acceptAs']}'")
        lines += [f"  worth knowing: {n}" for n in i["notes"]]
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
