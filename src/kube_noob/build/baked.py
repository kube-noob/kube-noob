"""What was put into an image besides the application, on purpose or not (G652): capabilities on programs, libraries and
directories that its variables bring into every program, and what the build left behind.

A layer is never changed. What a later one deletes or replaces is still in the image, and whoever pulls it can read it,
so what was left behind is looked for in every layer and not only in the last view. Credentials there are the matter of
``build audit --image-layout``; this names the places that hold them without looking like one.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from typing import IO, TYPE_CHECKING

from kube_noob.build import filecaps, oci
from kube_noob.build.filecaps import CONTAINERD_CAPS, POWER, FileCaps, named

if TYPE_CHECKING:
    from kube_noob.build.contents import _Report

PRELOAD = "etc/ld.so.preload"
VARIABLES = ("PATH", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH")
#: Programs that a package installs with such rights (shadow, httpd, sssd)
_PACKAGED = {
    "newuidmap": {"SETUID"}, "newgidmap": {"SETGID"}, "suexec": {"SETUID", "SETGID"},
    "krb5_child": {"SETUID", "SETGID"}, "selinux_child": {"SETUID", "SETGID"},
}  # fmt: skip
_GIT = re.compile(
    r"(.*?(?:^|/)\.git)/(?:HEAD\Z|(?:.*/)?config\Z|(?:modules/.+/)?objects/(?:pack/[^/]+\.pack|[0-9a-f]{2}/))"
)
_STATE = re.compile(r"\.tfstate(?:\.backup|\.[0-9]{1,20}\.backup)?\Z")
_HISTORY = re.compile(r"(?:^|/)\.(?:bash|ash|sh|zsh|python|mysql|psql|node_repl|rediscli)_history\Z")
_TESTS = re.compile(r"(?:^|/)(?:testdata|tests?|test-fixtures|fixtures|examples?)/")
#: A repository's own settings with a way in: a password or a token in the address, or the header that GitHub's checkout
#: action writes there
_WAY_IN = re.compile(
    rb"(?i)\burl\s{0,9}=\s{0,9}[\"']?https?://(?:[^\s/@:]{0,200}:[^\s/@]{1,500}|[^\s/@:]{20,500})@|"
    rb"\bextraheader\s{0,9}=\s{0,9}[\"']?authorization\s{0,9}:"
)
_RESOURCES = re.compile(rb'"resources"\s{0,99}:\s{0,99}[\[{]\s{0,999}[^\s\]}]')
_MOST = 4 << 20
_MANY = 20
#: The longest path Linux takes
_LONGEST = 4096


def _way_in(file: IO[bytes]) -> bytes:
    """Only whether there is one: the settings themselves are not kept."""
    return b"yes" if _WAY_IN.search(file.read(_MOST)) else b""


def _state(file: IO[bytes]) -> bytes:
    held = file.read(_MOST)
    return b"yes" if b'"lineage"' in held and b'"encrypted_data"' not in held and _RESOURCES.search(held) else b""


def reader(path: str) -> Callable[[IO[bytes]], bytes] | None:
    if len(path) > _LONGEST:
        return None
    if path.endswith("/config") and _GIT.match(path):
        return _way_in
    return _state if _STATE.search(path) and not _TESTS.search(path) else None


def followed(path: str) -> bool:
    return len(path) <= _LONGEST and bool(_GIT.match(path) or reader(path) or _HISTORY.search(path))


def judge(fs: oci.ImageFiles, owned: set[str] | None, out: _Report) -> None:
    _capabilities(fs, owned, out)
    _variables(fs, owned, out)
    _left_behind(fs, out)


def _some(rows: list[str]) -> str:
    more = len(rows) - 8
    return ", ".join(rows[:8]) + (f" and {more} more" if more > 0 else "")


def _rest(out: _Report, key: str, severity: str, title: str, rows: list[str]) -> None:
    """The ones after the first, as one finding whose key holds every one of them."""
    if more := rows[_MANY:]:
        digest = hashlib.sha256("\n".join(more).encode("utf-8", "surrogatepass")).hexdigest()[:20]
        out.find(
            f"{key}:more@{digest}", severity, f"{len(more)} more: {title}", f"{_some(more)}.", "See the ones above."
        )


# -- capabilities ------------------------------------------------------------------------------------------------------


def _capabilities(fs: oci.ImageFiles, owned: set[str] | None, out: _Report) -> None:
    carried: list[tuple[str, FileCaps]] = []
    odd, other = [], []
    for path in sorted(p for p in fs.caps if fs.files.get(p)):
        raw = fs.caps[path]
        caps = filecaps.decode(raw) if raw is not None else None
        if caps is None:
            odd.append(f"/{path}")
        elif caps.root:
            other.append(f"/{path}")
        elif caps.permitted:
            carried.append((path, caps))
    if odd:
        why = "a second name of the file has none, or the kernel does not know their form"
        out.notes.append(f"a node may not take the capabilities of {_some(odd)}: {why}")
    if other:
        out.notes.append(f"for one user namespace, and passed over in others: the capabilities of {_some(other)}")
    beyond_all, plain, strong = [], [], []
    for path, caps in carried:
        power = sorted(caps.permitted & POWER.keys())
        beyond = caps.permitted - CONTAINERD_CAPS
        if caps.effective and beyond:
            beyond_all.append(f"/{path} ({named(beyond)})")
        elif not power or (owned is not None and path in owned and _packaged(path, power)):
            plain.append(f"/{path} ({named(caps.permitted)})")
        else:
            strong.append(f"/{path}@{'+'.join(power)}")
            if len(strong) > _MANY:
                continue
            whose = (
                "Whether a package brought it is not known." if owned is None else
                "A package owns the file, and nothing here says that it gave it this." if path in owned else
                "No package owns it.")  # fmt: skip
            out.find(
                f"file-caps:{strong[-1]}", "high",
                f"whoever starts /{path} may {' and '.join(POWER[c] for c in power)}",
                f"Its file has the capabilities {named(caps.permitted)}, which a container has unless it drops them. "
                f"{whose} allowPrivilegeEscalation: false in the pod turns this off.",
                f"RUN setcap -r /{path}, or leave the file out.",
            )  # fmt: skip
    _rest(out, "file-caps", "high", "programs with such capabilities", strong)
    if beyond_all:
        out.notes.append(f"runs only in a pod that adds what it asks for from its start: {_some(beyond_all)}")
    if plain:
        out.notes.append(f"{len(plain)} program(s) with capabilities of their own: {_some(plain)}")


def _packaged(path: str, power: list[str]) -> bool:
    return set(power) <= _PACKAGED.get(path.rpartition("/")[2], set())


# -- variables ---------------------------------------------------------------------------------------------------------


def _open(fs: oci.ImageFiles, path: str) -> bool:
    """Whether anybody may write to a path of the image."""
    return path in fs.meta and bool(fs.meta[path][0] & 0o002)


def _variables(fs: oci.ImageFiles, owned: set[str] | None, out: _Report) -> None:
    musl = any(re.match(r"(?:usr/)?lib/ld-musl-", p) for p in (*fs.files, *fs.links))
    for name in ("PATH", "LD_LIBRARY_PATH"):
        value = fs.values.get(name)
        if not value or (musl and name != "PATH"):
            continue  # musl takes an empty place for the root directory, and an empty variable names no place
        cwd = fs.cwd if fs.cwd.startswith("/") else f"/{fs.cwd}"
        relative = [p for p in value.split(":") if not p.startswith("/")]
        spots = {fs.resolve(f"{cwd}/{p}") for p in relative} - {None}
        what = "programs" if name == "PATH" else "libraries"
        if loose := sorted(p for p in spots if p is not None and _open(fs, p)):
            out.find(
                f"relative:{name}", "medium",
                f"its {name} looks for {what} in the current directory, and anybody may write to /{loose[0]}",
                f"{name} is {value!r}: an empty place, and one without a / at its start, is the directory a program is "
                f"started in, here {cwd}. One of theirs with a known name is then taken.",
                f"Give {name} only directories that start with /, and no : at its start or end.",
            )  # fmt: skip
        elif relative:
            out.notes.append(f"its {name} ({value!r}) looks for {what} in whatever directory a program is started in")
        if name != "PATH":
            places = [fs.resolve(p) for p in value.split(":") if p.startswith("/")]
            for spot in dict.fromkeys(p for p in places if p and _open(fs, p)):
                out.find(
                    f"library-path:/{spot}", "medium", f"anybody may put libraries into /{spot}, a place of {name}",
                    "A library of theirs with a known name is then loaded into other programs.",
                    f"RUN chmod o-w /{spot}",
                )  # fmt: skip
    text = fs.kept.get(PRELOAD, b"") if PRELOAD in fs.files else b""
    lines = [line.partition("#")[0] for line in text.decode("utf-8", "replace").splitlines()]
    in_file = [w for line in lines for w in re.split(r"[\s:]+", line) if w]
    if in_file and musl:
        out.notes.append(f"it has a /{PRELOAD}, which its libc does not read")
        in_file = []
    loads = [(f"/{PRELOAD}", w, "high") for w in in_file]
    for name in ("LD_PRELOAD", "LD_AUDIT"):
        loads += [(name, w, "medium") for w in re.split(r"[\s:]+", fs.values.get(name, "")) if w]
    for where, library, severity in loads:
        _loaded(fs, owned, out, where, library, severity)


def _loaded(fs: oci.ImageFiles, owned: set[str] | None, out: _Report, where: str, library: str, severity: str) -> None:
    said = f"{where} loads {library} into every program"
    path = fs.resolve(library) if library.startswith("/") and "$" not in library else None
    if path is None:
        out.notes.append(f"{said}: which file that is depends on the program")
    elif path not in fs.files:
        if fs.complete:
            out.notes.append(f"{where} names {library}, which is not in the image: every program complains of it")
    elif _open(fs, path) or _open(fs, path.rpartition("/")[0]):
        out.find(
            f"loaded:{library}", "high", f"{said}, and anybody may put another file there",
            "What they put there then runs in every program that is started, with its rights.",
            f"RUN chmod o-w /{path} and its directory",
        )  # fmt: skip
    elif owned is None or path in owned:
        whose = "whether a package owns it is not known" if owned is None else "a package owns it"
        out.notes.append(f"{said}: {whose}")
    else:
        out.find(
            f"loaded:{library}", severity, f"{said}, and no package owns it",
            "It sees and can change everything they do. Other memory allocators are brought in like this, and so are "
            "programs that hide themselves.",
            f"Find out who put /{path} there. If it is yours, accept it.",
        )  # fmt: skip


# -- what the build left behind ----------------------------------------------------------------------------------------


def _left_behind(fs: oci.ImageFiles, out: _Report) -> None:
    def still(paths: list[str]) -> str:
        if any(p in fs.files and (fs.was[p][-1][2] or "/objects/" in p) for p in paths):
            return ""
        return " A later layer deletes or replaces it, and whoever pulls the image can still read it."

    repositories: dict[str, list[str]] = {}
    for path in fs.was:
        if git := _GIT.match(path):
            repositories.setdefault(git[1], []).append(path)
    states = [p for p, rows in fs.was.items() if _STATE.search(p) and any(held for _, _, held in rows)]
    logins, whole = {}, {}
    for folder, paths in sorted(repositories.items()):
        if ways := [p for p in paths if p.endswith("/config") and any(held for _, _, held in fs.was[p])]:
            logins[folder] = sorted(ways)
        if objects := [p for p in paths if "/objects/" in p and any(size for _, size, _ in fs.was[p])]:
            whole[folder] = objects
    for folder in list(logins)[:_MANY]:
        out.find(
            f"git-login:/{folder}", "high", f"/{folder} holds the login to where the repository came from",
            f"/{logins[folder][0]} has a password or token in an address or a header.{still(logins[folder])} A CI "
            "job's checkout writes one there.",
            "Take that login back, and leave .git out with .dockerignore.",
        )  # fmt: skip
    _rest(out, "git-login", "high", "logins like these", [f"/{f}" for f in logins])
    for folder in list(whole)[:_MANY]:
        out.find(
            f"git:/{folder}", "medium", f"it holds a repository with its history: /{folder}",
            f"Every version of every file committed there is in it, deleted ones too.{still(whole[folder])}",
            "Leave .git out with .dockerignore, or copy what is needed from a build stage.",
        )  # fmt: skip
    _rest(out, "git", "medium", "repositories with their history", [f"/{f}" for f in whole])
    for path in sorted(states)[:_MANY]:
        out.find(
            f"state:/{path}", "high", f"it holds the state of Terraform or OpenTofu: /{path}",
            f"The state has every value of every resource in plain text, passwords and keys too.{still([path])}",
            "Change the credentials in it, and keep the state in a remote backend and out of the build.",
        )  # fmt: skip
    _rest(out, "state", "high", "states like these", [f"/{p}" for p in sorted(states)])
    typed = sorted(p for p, rows in fs.was.items() if _HISTORY.search(p) and any(size for _, size, _ in rows))
    if typed:
        out.notes.append(f"what somebody typed is in it: {_some([f'/{p}' for p in typed])}")
