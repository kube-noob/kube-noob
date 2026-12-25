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
_OBJECT = re.compile(r"(?:\A|/)objects/(?:pack/[^/]+\.pack|[0-9a-f]{2}/[^/]+)\Z")
_STATE = re.compile(r"\.tfstate(?:\.backup|\.[0-9]{1,20}\.backup)?\Z")
_HISTORY = re.compile(r"(?:\A|/)\.(?:bash|ash|sh|zsh|python|mysql|psql|node_repl|rediscli)_history\Z")
_TESTS = re.compile(r"(?:\A|/)(?:testdata|test-fixtures|fixtures)/")
#: A repository's own settings with a way in: a password or a token in an address, or the header that GitHub's checkout
#: action writes there
_WAY_IN = re.compile(
    rb"(?i)\bhttps?://(?:[^\s/@:\"']{0,200}:[^\s/@\"']{1,500}|(?:gh[opsur]_|github_pat_|glpat-)[\w-]{10,500}|"
    rb"(?=[a-z_]{0,99}[0-9])(\w{32,500}))@|"
    rb"\bextraheader\s{0,9}=\s{0,9}[\"']?authorization\s{0,9}:"
)
_ELSEWHERE = re.compile(rb"(?i)pushurl|insteadof|\[include")
_REMOTE = re.compile(rb"(?i)\burl[ \t]{0,9}=[ \t]{0,9}(\S{1,2000})")
#: Tools that are installed by cloning them: their history is public already
_TOOLS = re.compile(
    rb"(?i)(?:https?://|git://|git@)github\.com[/:](?:nvm-sh/nvm|ohmyzsh/ohmyzsh|robbyrussell/oh-my-zsh|zsh-users/[\w.-]+|"
    rb"romkatv/powerlevel10k|pyenv/[\w.-]+|rbenv/[\w.-]+|nodenv/[\w.-]+|asdf-vm/[\w.-]+|junegunn/fzf|homebrew/[\w.-]+|"
    rb"rust-lang/crates\.io-index|flutter/flutter|emscripten-core/emsdk|microsoft/vcpkg)(?:\.git)?/?"
)
_RESOURCES = re.compile(rb'"resources"\s{0,99}:\s{0,99}[\[{]\s{0,999}[^\s\]}]')
_MOST = 4 << 20
_MANY = 20
#: The longest path Linux takes
_LONGEST = 4096


def _repository(path: str) -> tuple[str, str] | None:
    """(the .git directory, the rest of the path) of a file in one."""
    at = 0 if path.startswith(".git/") else path.find("/.git/") + 1 or path.find(".git/")  # or a bare NAME.git
    return (path[: at + 4], path[at + 5 :]) if at >= 0 else None


def _settings(file: IO[bytes]) -> bytes:
    """What a repository's settings show, and not the settings: "login", "tool" for a clone of a public one, or ""."""
    held = file.read(_MOST)
    remotes = _REMOTE.findall(held)
    for found in _WAY_IN.finditer(held):
        # Azure DevOps puts the organisation there: https://ORGANISATION@dev.azure.com/ORGANISATION/...
        after = held[found.end() : found.end() + 1000].split(b"/", 2)
        if not found[1] or len(after) < 3 or after[1].lower() != found[1].lower():
            return b"login"
    return b"tool" if remotes and not _ELSEWHERE.search(held) and all(_TOOLS.fullmatch(r) for r in remotes) else b""


def _state(file: IO[bytes]) -> bytes:
    """A digest of a state that has a resource, "" for any other file. OpenTofu's encrypted ones show none."""
    held = file.read(_MOST)
    return hashlib.sha256(held).hexdigest()[:20].encode() if b'"lineage"' in held and _RESOURCES.search(held) else b""


def reader(path: str) -> Callable[[IO[bytes]], bytes] | None:
    if path == PRELOAD:
        return lambda f: f.read(_LONGEST * 4 + 1)
    if len(path) > _LONGEST:
        return None
    if path.endswith("/config") and (git := _repository(path)) and re.match(r"(?:modules|worktrees)/|config\Z", git[1]):
        return _settings
    return _state if _STATE.search(path) and not _TESTS.search(path) else None


def followed(path: str) -> bool:
    if len(path) > _LONGEST:
        return False
    git = _repository(path)
    return bool((git and _OBJECT.search(git[1])) or (path != PRELOAD and reader(path)) or _HISTORY.search(path))


def judge(fs: oci.ImageFiles, owned: set[str] | None, out: _Report) -> None:
    _capabilities(fs, owned, out)
    _variables(fs, owned, out)
    _left_behind(fs, out)


def _some(rows: list[str]) -> str:
    more = len(rows) - 8
    return ", ".join(rows[:8]) + (f" and {more} more" if more > 0 else "")


def _cut(text: str) -> str:
    return repr(text) if len(text) <= 200 else f"{text[:100]!r} ... {text[-100:]!r} ({len(text)} characters)"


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
    # The owner of a file can give it the right to be run, and it keeps its capabilities.
    for path in sorted(p for p in fs.caps if p in fs.files and (fs.files[p] or fs.meta[p][1])):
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
        elif not power or ((owned is None or path in owned) and _packaged(path, power)):
            plain.append(f"/{path} ({named(caps.permitted)})")
        else:
            strong.append(f"/{path}@{'+'.join(sorted(caps.permitted))}={'ep' if caps.effective else 'p'}")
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


def _musl_only(fs: oci.ImageFiles) -> bool:
    """Whether musl is the only libc: glibc is where its libc.so.6 is, and other libcs bring a loader of its name."""
    paths = (*fs.files, *fs.links)
    if not any(re.match(r"(?:usr/)?lib/ld-musl-", p) for p in paths):
        return False
    return not any("musl" not in (fs.resolve(p) or "") for p in paths if p.rpartition("/")[2] == "libc.so.6")


def _variables(fs: oci.ImageFiles, owned: set[str] | None, out: _Report) -> None:
    musl = _musl_only(fs)
    cwd = fs.cwd if fs.cwd.startswith("/") else f"/{fs.cwd}"
    libraries = re.split("[:;]", fs.values.get("LD_LIBRARY_PATH", ""))
    for name, places in (("PATH", fs.values.get("PATH", "").split(":")), ("LD_LIBRARY_PATH", libraries)):
        value = fs.values.get(name)
        if not value or (musl and name != "PATH"):
            continue  # musl takes an empty place for the root directory, and an empty variable names no place
        # $ORIGIN is the directory of the program that is started.
        relative = [p for p in places if not p.startswith("/") and (name == "PATH" or not p.startswith("$"))]
        spots = {fs.resolve(f"{cwd}/{p}") for p in relative} - {None}
        what = "programs" if name == "PATH" else "libraries"
        if loose := sorted(p for p in spots if p is not None and _open(fs, p)):
            digest = hashlib.sha256(f"{value}\n{cwd}".encode("utf-8", "surrogatepass")).hexdigest()[:20]
            out.find(
                f"relative:{name}@{digest}", "medium",
                f"its {name} looks for {what} in the current directory, and anybody may write to /{loose[0]}",
                f"{name} is {_cut(value)}: an empty place, and one without a / at its start, is the directory a "
                f"program is started in, here {cwd}. One of theirs with a known name is then taken.",
                f"Give {name} only directories that start with /, and no : at its start or end.",
            )  # fmt: skip
        elif relative:
            out.notes.append(
                f"its {name} ({_cut(value)}) looks for {what} in whatever directory a program is started in"
            )
        if name != "PATH":
            spots = {fs.resolve(p) for p in places if p.startswith("/")}
            rows = sorted(p for p in spots if p and _open(fs, p))
            for spot in rows[:_MANY]:
                out.find(
                    f"library-path:/{spot}", "medium", f"anybody may put libraries into /{spot}, a place of {name}",
                    "A library of theirs with a known name is then loaded into other programs.",
                    f"RUN chmod o-w /{spot}",
                )  # fmt: skip
            _rest(out, "library-path", "medium", "places like these", [f"/{p}" for p in rows])
    loads = [] if musl else [(f"/{PRELOAD}", w, "high") for w in _preloaded(fs, out)]
    if musl and fs.resolve(PRELOAD) in fs.files:
        out.notes.append(f"it has a /{PRELOAD}, which its libc does not read")
    for name in ("LD_PRELOAD", "LD_AUDIT"):
        loads += [(name, w, "medium") for w in re.split(r"[\s:]+", fs.values.get(name, "")) if w]
    loads = list(dict.fromkeys(loads))
    dirs = [d for p in libraries if (d := fs.resolve(p if p.startswith("/") else f"{cwd}/{p}")) is not None]
    for where, library, severity in loads[:_MANY]:
        _loaded(fs, owned, out, where, library, severity, dirs if libraries != [""] else [], cwd)
    if more := loads[_MANY:]:
        digest = hashlib.sha256("\n".join(x[1] for x in more).encode("utf-8", "surrogatepass")).hexdigest()[:20]
        out.open(f"loaded:more@{digest}", f"{len(more)} more libraries that are loaded into every program")


def _preloaded(fs: oci.ImageFiles, out: _Report) -> list[str]:
    """The libraries /etc/ld.so.preload names, as glibc reads it (elf/rtld.c)."""
    path = fs.resolve(PRELOAD)
    if path not in fs.files:
        return []
    text = fs.kept.get(path, b"") if path == PRELOAD else None
    if text is None or len(text) > _LONGEST * 4:
        out.open(
            "preload", f"what /{PRELOAD} loads into every program: it {'is a link' if text is None else 'is large'}"
        )
        return []
    lines = [line.partition("#")[0] for line in text.decode("utf-8", "replace").split("\n")]
    return [w for line in lines for w in re.split(r"[ \t:]+", line) if w]


#: Where glibc looks for a library that is named without a directory
_USUAL = re.compile(r"(?:usr/(?:local/)?)?lib(?:32|64)?(?:/[\w]{1,20}-linux-gnu\w{0,10})?\Z")


def _library(fs: oci.ImageFiles, name: str, dirs: list[str], cwd: str) -> str | None:
    """The file a name to load stands for, None where it cannot be told."""
    if "$" in name:
        return None
    if "/" in name:
        return fs.resolve(name if name.startswith("/") else f"{cwd}/{name}")
    usual = sorted(p.rpartition("/")[0] for p in (*fs.files, *fs.links) if p.endswith(f"/{name}"))
    for d in (*dirs, *(u for u in usual if _USUAL.match(u))):
        if (path := fs.resolve(f"{d}/{name}")) in fs.files:
            return path
    return None


def _loaded(
    fs: oci.ImageFiles, owned: set[str] | None, out: _Report, where: str, library: str, severity: str,
    dirs: list[str], cwd: str,
) -> None:  # fmt: skip
    shown = library if len(library) <= 200 else _cut(library)
    said = f"{where} loads {shown} into every program"
    path = _library(fs, library, dirs, cwd)
    key = f"{shown}@{where}" + (f"=/{path}" if path != library[1:] else "")
    if path is None and ("$" in library or "/" not in library):
        out.open(f"loaded:{shown}@{where}", f"{said}, and which file that is was not found")
    elif path is None or path not in fs.files:
        if fs.complete:
            out.notes.append(f"{where} names {shown}, which is not in the image: every program complains of it")
    elif _open(fs, path) or _open(fs, path.rpartition("/")[0]):
        out.find(
            f"loaded-open:{key}", "high", f"{said}, and anybody may put another file there",
            "What they put there then runs in every program that is started, with its rights.",
            f"RUN chmod o-w /{path} and its directory",
        )  # fmt: skip
    elif owned is None or path in owned:
        whose = "whether a package owns it is not known" if owned is None else "a package owns it"
        out.notes.append(f"{said}: {whose}")
    else:
        out.find(
            f"loaded:{key}", severity, f"{said}, and no package owns it",
            "It sees and can change everything they do. Other memory allocators are brought in like this, and so are "
            "programs that hide themselves.",
            f"Find out who put /{path} there. If it is yours, accept it.",
        )  # fmt: skip


# -- what the build left behind ----------------------------------------------------------------------------------------


def _left_behind(fs: oci.ImageFiles, out: _Report) -> None:
    def still(paths: list[str]) -> str:
        if any(p in fs.files and (fs.was[p][-1][2] not in (b"", b"tool") or "/objects/" in p) for p in paths):
            return ""
        return " A later layer deletes or replaces it, and whoever pulls the image can still read it."

    repositories: dict[str, list[str]] = {}
    for path in fs.was:
        if git := _repository(path):
            repositories.setdefault(git[0], []).append(path)
    states = {
        f"/{p}@{hashlib.sha256(b'+'.join(held for _, _, held in rows if held)).hexdigest()[:20]}": p
        for p, rows in sorted(fs.was.items())
        if _STATE.search(p) and any(held for _, _, held in rows)
    }
    logins, whole, tools = {}, {}, []
    for folder, paths in sorted(repositories.items()):
        settings = {p: [held for _, _, held in fs.was[p]] for p in paths if p.endswith("/config")}
        if ways := sorted(p for p, rows in settings.items() if b"login" in rows):
            logins[folder] = ways
        if objects := [p for p in paths if "/objects/" in p and any(size for _, size, _ in fs.was[p])]:
            if settings and all(held == b"tool" for rows in settings.values() for held in rows):
                tools.append(f"/{folder}")
            else:
                whole[folder] = objects
    if tools:
        out.notes.append(f"tools that were installed by cloning their public repository: {_some(tools)}")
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
    for key, path in list(states.items())[:_MANY]:
        out.find(
            f"state:{key}", "high", f"it holds the state of Terraform or OpenTofu: /{path}",
            f"The state has every value of every resource in plain text, passwords and keys too.{still([path])}",
            "Change the credentials in it, and keep the state in a remote backend and out of the build.",
        )  # fmt: skip
    _rest(out, "state", "high", "states like these", list(states))
    typed = sorted(p for p, rows in fs.was.items() if _HISTORY.search(p) and any(size for _, size, _ in rows))
    if typed:
        out.notes.append(f"what somebody typed is in it: {_some([f'/{p}' for p in typed])}")
