"""Which files were touched, for the policies of StackRox that name a path (G728).

StackRox's agent tells of a file that was opened to write, made, renamed, removed, or whose owner, rights or
attributes changed, and asks a policy about four paths at once: where the file is for the container and where it is on
the node, before a rename and after it. Here the events are Tetragon's, of a tracing policy on the kernel's own file
hooks (:func:`tracing_policies` writes one for the paths of the policies). Such an event names the path that the process
saw. Where that is on the node is known from the workload's hostPath mounts.
"""

from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from kube_noob import doublestar
from kube_noob import rhacs_engine as eng

Obj = dict[str, Any]

_ARCH = re.compile(r"^__(?:x64|arm64|ia32|s390x)_")
#: What a hook of the kernel tells of, in the words of StackRox's policies
_SAYS = {
    "path_chmod": "PERMISSION_CHANGE", "path_chown": "OWNERSHIP_CHANGE", "path_unlink": "UNLINK",
    "path_rename": "RENAME", "path_mknod": "CREATE", "path_truncate": "OPEN", "file_permission": "OPEN",
    "file_truncate": "OPEN", "file_open": "OPEN", "mmap_file": "OPEN", "inode_setxattr": "XATTR_CHANGE",
    "inode_removexattr": "XATTR_CHANGE", "inode_set_acl": "PERMISSION_CHANGE",
}  # fmt: skip
#: Those that name a directory and then an entry of it
_IN_FOLDER = frozenset({"path_unlink", "path_mknod", "path_rename"})
#: Those that name an entry alone, by its path within its own mount
_ENTRY = frozenset({"inode_setxattr", "inode_removexattr", "inode_set_acl"})
_WRITE = 2  # MAY_WRITE, in the mask of security_file_permission, and PROT_WRITE in the rights of a mapping
_SHARED = 1  # MAP_SHARED: what is written to the memory goes to the file, which has to be open to write
_HALF = eng.Unseen("the whole path of the file: the hook tells it within its own mount")


@dataclass(frozen=True)
class Touch:
    """One thing that was done to one file, as the process saw it."""

    operation: str
    paths: tuple[str, ...]
    #: Whether the paths are whole
    whole: bool = True
    #: The hook does not say whether the file was opened to write, and StackRox leaves out one that was only read
    perhaps: bool = False


def _path(a: Any) -> str | None:
    for key in ("path_arg", "file_arg"):
        held = a.get(key) if isinstance(a, dict) else None
        at = held.get("path") if isinstance(held, dict) else None
        if isinstance(at, str) and at:
            return posixpath.normpath("/" + at.lstrip("/"))
    return None


def _entry(a: Any) -> str | None:
    """The argument of type dentry, which Tetragon exports as a path or as a text."""
    held = a.get("string_arg") if isinstance(a, dict) else None
    if isinstance(held, str) and held:
        return posixpath.normpath("/" + held.lstrip("/"))
    return _path(a)


def hook_of(event: Obj) -> str:
    """The name of the kernel's file hook that the event is of, without how it was attached, or nothing."""
    name = event.get("function_name")
    name = _ARCH.sub("", name) if isinstance(name, str) else ""
    name = name.removeprefix("bpf_lsm_").removeprefix("security_")
    return name if name in _SAYS else ""


def touch(event: Obj) -> Touch | bool | None:
    """What an event of a kernel hook says was done. None where the hook is about no file or about a read, False where
    it is about a file and cannot be read."""
    hook = hook_of(event)
    if not hook:
        return None
    given = event.get("args")
    args = [a for a in given if isinstance(a, dict)] if isinstance(given, list) else []
    says = _SAYS[hook]
    if hook in _IN_FOLDER:
        found = []
        for at in (0, 2) if hook == "path_rename" else (0,):
            folder = _path(args[at]) if len(args) > at + 1 else None
            entry = _entry(args[at + 1]) if len(args) > at + 1 else None
            if folder is None or entry is None:
                return False
            if (
                hook == "path_mknod"
            ):  # The file is not there yet, and the kernel writes that as it writes one that is gone
                entry = entry.removesuffix(" (deleted)")
            found.append(posixpath.join(folder, posixpath.basename(entry)))
        return Touch(says, tuple(found))
    if hook in _ENTRY:
        entry = next((p for a in args if (p := _entry(a)) is not None), None)
        return False if entry is None else Touch(says, (entry,), whole=False)
    path = next((p for a in args if (p := _path(a)) is not None), None)
    if path is None:
        return False
    if hook == "file_permission":
        masks = [a["int_arg"] for a in args if isinstance(a.get("int_arg"), int) and not isinstance(a["int_arg"], bool)]
        if not masks:
            return Touch(says, (path,), perhaps=True)
        return Touch(says, (path,)) if masks[0] & _WRITE else None
    if hook == "mmap_file":  # With the right to write, which a private copy of a file that is only read has as well
        rights, how = ([a[k] for a in args for k in ("uint_arg", "int_arg") if isinstance(a.get(k), int)] + [None] * 2)[
            :2
        ]
        if rights is not None and not rights & _WRITE:
            return None
        return Touch(says, (path,), perhaps=rights is None or how is None or not how & _SHARED)
    return Touch(says, (path,), perhaps=hook == "file_open")


def on_node(path: str, mounts: Iterable[Mapping[str, Any]]) -> str | eng.Unseen:
    """Where a path of a container is on the node, when a hostPath is mounted there, and nothing otherwise."""
    best = ""
    where: str | eng.Unseen = ""
    for m in mounts:
        at = posixpath.normpath("/" + str(m["Destination"]).lstrip("/"))
        if (path == at or path.startswith(at.rstrip("/") + "/")) and len(at) > len(best):
            best, where = at, ""
            if m["Type"] == "HostPath":
                within = m.get("Within", "")
                where = within if isinstance(within, eng.Unseen) else posixpath.normpath(
                    posixpath.join(m["Source"], within, posixpath.relpath(path, at)))  # fmt: skip
    return where


def access(t: Touch, process: Obj, mounts: Sequence[Mapping[str, Any]] | None) -> Obj:
    """``ConstructFileAccess``. ``mounts`` is None for a process of the node itself, whose paths are the node's."""
    paths: list[Any] = []
    for p in t.paths:
        paths += [p] if mounts is None else [p, on_node(p, mounts)]
    if not t.whole:
        paths.append(_HALF)
    says: Any = eng.Unseen("whether the file was opened to write") if t.perhaps else t.operation
    return {"FilePath": {"Path": [p for p in paths if p]}, "Operation": {"Operation": says}, "Process": process}


# -- a tracing policy for what the policies ask ------------------------------------------------------------------------


@dataclass(frozen=True)
class _Hook:
    call: str
    args: tuple[tuple[int, str], ...]
    #: Which bits of which argument have to be there
    bits: tuple[tuple[int, int], ...] = ()


#: The hooks a policy needs for each word of StackRox, with their arguments, of which the first is a path. Each is a
#: function of the kernel's security layer (include/linux/security.h). Those on paths need CONFIG_SECURITY_PATH.
_HOOKS: dict[str, tuple[_Hook, ...]] = {
    "OPEN": (
        _Hook("security_file_permission", ((0, "file"), (1, "int")), ((1, _WRITE),)),
        _Hook("security_path_truncate", ((0, "path"),)),
        _Hook("security_mmap_file", ((0, "file"), (1, "uint32"), (2, "uint32")), ((1, _WRITE), (2, _SHARED))),
    ),
    "CREATE": (_Hook("security_path_mknod", ((0, "path"), (1, "dentry"))),),
    "UNLINK": (_Hook("security_path_unlink", ((0, "path"), (1, "dentry"))),),
    "RENAME": (_Hook("security_path_rename", ((0, "path"), (1, "dentry"), (2, "path"), (3, "dentry"))),),
    "PERMISSION_CHANGE": (_Hook("security_path_chmod", ((0, "path"),)),),
    "OWNERSHIP_CHANGE": (_Hook("security_path_chown", ((0, "path"),)),),
}
_SPECIAL = re.compile(r"[*?\[\]{}\\]")
#: How many values one filter is given here, which Tetragon keeps in a map, and how many filters one hook can have
_VALUES, _SELECTORS = 64, 5


def _plain(pattern: str) -> tuple[str, str]:
    """The widest filter of Tetragon that lets everything through that the pattern matches: an operator and a path.

    A whole path is asked for by its last name. The kernel sees the path that the process does, and a container that
    mounts a folder of the node has the node's file by another one."""
    m = _SPECIAL.search(pattern)
    return ("Postfix", "/" + posixpath.basename(pattern)) if m is None else ("Prefix", pattern[: m.start()])


def _heads(pattern: str) -> list[str]:
    """The letters of each way to write the pattern, up to its first star."""
    try:
        return [x[: m.start()] if (m := _SPECIAL.search(x)) else x for x in doublestar.expanded(pattern)]
    except doublestar.TooMany:
        return ["/"]


def asked(policies: Iterable[eng.Policy]) -> tuple[dict[str, set[str]], list[str]]:
    """The paths that the policies ask for by each operation, and what no hook here tells of."""
    want: dict[str, set[str]] = {}
    gaps: list[str] = []
    for p in policies:
        for s in p.sections:
            paths = [v.removeprefix("g/") for q in s.queries if q.name == "File Path" for v in q.values]
            if not paths:
                continue
            said = [q for q in s.queries if q.name == "File Operation"]
            words = {v.upper() for q in said for v in q.values}
            every = {*_HOOKS, "XATTR_CHANGE"}
            words = (every - words if said[0].negate else words) if words else every
            for word in sorted(words):
                if word not in _HOOKS:
                    gaps.append(f"{p.name}: {word}: no hook of the kernel tells the whole path of such a file")
                    continue
                want.setdefault(word, set()).update(paths)
    return want, list(dict.fromkeys(gaps))


#: How many filters of one operator Tetragon loads for one policy (STRING_MAPS_OUTER_MAX_ENTRIES in bpf/process)
_MAPS = 8


def _filters(hook: Obj) -> Counter[str]:
    return Counter(x["operator"] for s in hook["selectors"] for x in s["matchArgs"])


def _packed(hooks: Sequence[Obj]) -> list[list[Obj]]:
    """The hooks in as few policies as Tetragon can load them in."""
    out: list[list[Obj]] = []
    held: Counter[str] = Counter()
    for hook in hooks:
        mine = _filters(hook)
        if not out or any(held[o] + n > _MAPS for o, n in mine.items() if o != "Mask"):
            out.append([])
            held = Counter()
        out[-1].append(hook)
        held += mine
    return out


def tracing_policies(
    policies: Sequence[eng.Policy], name: str = "kube-noob-rhacs-files"
) -> tuple[list[Obj], list[str]]:
    """TracingPolicies that export an event for each file that the policies ask about, and what they leave out.

    A filter of the kernel knows equal and begins with, and no stars. So it is as wide as the letters before the first
    star, and the policies are asked about what comes through."""
    want, gaps = asked(policies)
    hooks = []
    for word, patterns in sorted(want.items()):
        try:
            plain = sorted({_plain(x) for p in patterns for x in doublestar.expanded(p)})
        except doublestar.TooMany:
            plain = [("Prefix", "/")]
        folder = word in ("CREATE", "UNLINK", "RENAME")
        if folder:  # The hook has the folder, and the name of the entry beside it
            plain = sorted({("Prefix", posixpath.dirname(x) or "/") for p in patterns for x in _heads(p)})
        plain = [x for x in plain if not any(
            o == "Prefix" == x[0] and x != (o, v) and x[1].startswith(v) for o, v in plain)]  # fmt: skip
        if any(o == "Prefix" and v != "/" for o, v in plain):
            gaps.append(f"{word}: a file of the node that a container has under another folder comes through only "
                        "where the policy names it whole" + (", and not for this" if folder else ""))  # fmt: skip
        by: dict[str, list[str]] = {}
        for operator, value in plain:
            by.setdefault(operator, []).append(value)
        chosen = [(o, v[i : i + _VALUES]) for o, v in sorted(by.items()) for i in range(0, len(v), _VALUES)]
        places = (0, 2) if word == "RENAME" else (0,)
        if len(chosen) * len(places) > _SELECTORS:
            shared = "/" if "Postfix" in by else posixpath.commonpath([v for _, vs in chosen for v in vs]) or "/"
            chosen = [("Prefix", [shared])]
            gaps.append(f"{word}: too many paths for the filter of one hook, so it lets everything under {shared} "
                        "through")  # fmt: skip
        for hook in _HOOKS[word]:
            selectors = [{"matchArgs": [
                {"index": place, "operator": operator, "values": values},
                *({"index": i, "operator": "Mask", "values": [str(bit)]} for i, bit in hook.bits),
            ]} for place in places for operator, values in chosen]  # fmt: skip
            hooks.append({"call": hook.call, "syscall": False,
                          "args": [{"index": i, "type": t} for i, t in hook.args], "selectors": selectors})  # fmt: skip
    return [{
        "apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
        "metadata": {"name": f"{name}-{i}", "labels": {"app.kubernetes.io/managed-by": "kube-noob"}},
        "spec": {"kprobes": part},
    } for i, part in enumerate(_packed(hooks), 1)], gaps  # fmt: skip
