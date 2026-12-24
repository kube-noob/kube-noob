"""``kube-noob posture seccomp``: what a seccomp profile really lets through (G643).

A pod names a profile with ``seccompProfile: {type: Localhost}``, and nobody says what is in it. Three things make one
read stricter than it is, and each was taken from the runtimes' own code:

- **One file means two things.** CRI-O reads the format of Docker's profile: a rule can be for a capability
  (``includes``, ``excludes``), and the architectures can be a map (containers/common, seccomp_linux.go). containerd
  reads the plain format of the OCI runtime specification and drops what it does not know (contrib/seccomp/seccomp.go,
  v2.3.2). So Docker's own ``default.json``, given to a pod on containerd, lets every container mount, load a kernel
  module and make a user namespace: the rules meant for CAP_SYS_ADMIN are read as rules for all.
- **The order of rules is not what decides.** Where a call has a rule without conditions, the first of those wins over
  every rule with conditions, whatever comes last (runc's ``matchCall`` and libseccomp 2.5; the tests hold this module
  to libseccomp itself).
- **A name nobody knows is skipped**, so a rule that refuses a misspelled call refuses nothing.

It compares the result with what the runtime's own default profile allows a container without extra capabilities
(`containment/seccomp_default.json`). It reads files and applies nothing.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import cache
from pathlib import PurePath
from typing import Any

from kube_noob import gojson, sanitize

Obj = dict[str, Any]
Args = tuple[int, ...]
CONTAINERD, CRIO = "containerd", "CRI-O"
RUNTIMES = (CONTAINERD, CRIO)

_ACTIONS = {
    "SCMP_ACT_KILL": "deny",
    "SCMP_ACT_KILL_THREAD": "deny",
    "SCMP_ACT_KILL_PROCESS": "deny",
    "SCMP_ACT_TRAP": "deny",
    "SCMP_ACT_ERRNO": "deny",
    "SCMP_ACT_TRACE": "deny",  # no runtime traces a container, and without a tracer the call fails
    "SCMP_ACT_ALLOW": "allow",
    "SCMP_ACT_LOG": "log",
    "SCMP_ACT_NOTIFY": "ask",
}
_OPERATORS = ("NE", "LT", "LE", "EQ", "GE", "GT", "MASKED_EQ")
_EPERM, _ENOSYS = 1, 38
_FULL, _HALF = 2**64 - 1, 2**32 - 1
#: The capabilities containerd and CRI-O give a container that asks for none, as far as a profile can ask for them
_CAPABILITIES = {
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID",
    "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}  # fmt: skip
#: The node's architecture -> how the table of `containment.syscalls` names it
_ARCHES = {"amd64": "x64", "arm64": "arm64"}
_X86, _ARM, _OTHER = "X86 X86_64 X32", "ARM AARCH64", "PPC PPC64 PPC64LE RISCV64 S390 S390X"
_MIPS = "MIPS MIPS64 MIPS64N32 MIPSEL MIPSEL64 MIPSEL64N32"
_SCMP_ARCHES = {f"SCMP_ARCH_{a}" for a in " ".join((_X86, _ARM, _MIPS, _OTHER)).split()}

_USER_NAMESPACE = 0x10000000
_SIGCHLD = 17
_AF_ALG, _AF_VSOCK = 38, 40
#: A bit the filter compares and the kernel does not look at, where a call takes a number of 32 bits
_ABOVE = 2**32
#: Calls whose arguments decide -> what is asked for, and one or more ways to ask for it
_ASKED: dict[str, tuple[str, tuple[Args, ...]]] = {
    "clone (user namespace)": ("clone", ((_USER_NAMESPACE | _SIGCHLD,), (_USER_NAMESPACE,))),
    "socket (AF_ALG)": ("socket", ((_AF_ALG, 5, 0), (_AF_ALG, 0x80005, 0))),
    "socket (AF_VSOCK)": ("socket", ((_AF_VSOCK, 1, 0), (_AF_VSOCK, 0x80001, 0))),
    "personality (no address randomisation)": ("personality", ((0x0040000,),)),
}


@dataclass(frozen=True)
class _Group:
    id: str
    severity: str
    does: str
    calls: tuple[str, ...]


_GROUPS = (
    _Group(
        "namespaces",
        "high",
        "make a user namespace, in which a process holds every capability and reaches far more of the kernel",
        ("unshare", "clone (user namespace)", "clone3"),
    ),
    _Group(
        "io-uring",
        "high",
        "hand work to the kernel that this filter then does not see: a file opened that way is no open",
        ("io_uring_setup", "io_uring_enter", "io_uring_register"),
    ),
    _Group(
        "kernel",
        "medium",
        "put code into the kernel or read what it does, with the capability or on a node that lets anybody",
        ("bpf", "perf_event_open", "init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load"),
    ),
    _Group(
        "mounts",
        "medium",
        "change what is mounted, or join another namespace, with the capability or in its own user namespace",
        ("mount", "umount", "umount2", "move_mount", "open_tree", "fsopen", "fsconfig", "fsmount", "fspick",
         "mount_setattr", "pivot_root", "setns"),
    ),
    _Group(
        "handles",
        "medium",
        "open a file of the node by its handle, past the container's own root, for a process with CAP_DAC_READ_SEARCH",
        ("open_by_handle_at",),
    ),
    _Group(
        "keys", "medium", "reach the kernel's keys, which containers of one user share",
        ("add_key", "keyctl", "request_key"),
    ),
    _Group(
        "sockets",
        "medium",
        "reach the kernel's own cryptography (AF_ALG), or the machine below past the pod network (AF_VSOCK)",
        ("socket (AF_ALG)", "socket (AF_VSOCK)"),
    ),
    _Group(
        "machine",
        "medium",
        "change the node itself, for a process with the capability",
        ("reboot", "swapon", "swapoff", "settimeofday", "clock_settime", "clock_settime64", "stime", "iopl", "ioperm",
         "acct", "quotactl", "quotactl_fd", "syslog", "sethostname", "setdomainname", "vhangup"),
    ),
    _Group(
        "rare",
        "medium",
        "do what few programs need and many kernel exploits use",
        ("userfaultfd", "personality (no address randomisation)", "lookup_dcookie", "nfsservctl", "uselib", "ustat",
         "sysfs", "_sysctl", "create_module", "get_kernel_syms", "query_module"),
    ),
)  # fmt: skip
_ORDER = ("high", "medium", "low")

_LIMITS = [
    "It says what the profile lets through, and not which pod uses it, whether the file is on the node, or whether the "
    "node has another barrier, such as a setting that keeps user namespaces from everybody.",
    "It compares with containerd's default for a container without extra capabilities. CRI-O's differs in some calls.",
    "Rules are judged for 64-bit x86 and Arm nodes, and as runc hands them to libseccomp.",
]


class _Refused(Exception):
    """The runtime does not start a container with it, and why."""


@dataclass(frozen=True)
class _Rule:
    action: str
    errno: int | None
    args: tuple[tuple[int, int, int, str], ...]  # (which argument, value, second value, operator)


@dataclass
class _Profile:
    """A profile as one runtime hands it to libseccomp."""

    default: str
    errno: int | None
    rules: dict[str, list[_Rule]] = field(default_factory=dict)

    def verdict(self, name: str, args: Args | None = None) -> tuple[str, int | None]:
        """("allow" | "deny" | "log" | "ask" | "some" | "unclear", the error number of a deny). Without ``args`` "some"
        is a call that some arguments get through."""
        mine = self.rules.get(name, [])
        if always := next((r for r in mine if not r.args), None):
            return _ACTIONS[always.action], always.errno
        if not mine:
            return _ACTIONS[self.default], self.errno
        if args is None:
            can = {_ACTIONS[r.action] for r in mine} | {_ACTIONS[self.default]}
            return ("some" if can & {"allow", "log", "ask"} else "deny"), None
        fit = {(r.action, r.errno) for r in mine if all(_holds(c, args) for c in r.args)}
        if len(fit) > 1 or not _as_written(mine):
            return "unclear", None
        action, errno = fit.pop() if fit else (self.default, self.errno)
        return _ACTIONS[action], errno


def _as_written(rules: list[_Rule]) -> bool:
    """Whether libseccomp's filter does what the rules with conditions say. Held to the library on random rules, it does
    for one rule, and for several that each ask one thing of the same argument. With conditions on several arguments, or
    numbers at or past the end of 32 bits, version 2.5.5 at times lets through what no rule allows, and the other way
    round."""
    small = all(
        value <= _HALF and second <= _HALF and (value < _HALF or op in ("EQ", "MASKED_EQ"))
        for r in rules
        for _, value, second, op in r.args
    )
    alike = len({r.args[0][0] for r in rules}) == 1 and all(len(r.args) == 1 for r in rules)
    return small and (len(rules) == 1 or alike)


def _holds(cond: tuple[int, int, int, str], args: Args) -> bool:
    at, value, second, op = cond
    have = args[at] if at < len(args) else 0
    if op == "MASKED_EQ":
        return have & value == second & value
    return {
        "NE": have != value,
        "LT": have < value,
        "LE": have <= value,
        "EQ": have == value,
        "GE": have >= value,
        "GT": have > value,
    }[op]


# -- reading a profile as a runtime does ------------------------------------------------------------------------------


def _is(v: object, kind: type | tuple[type, ...], what: str) -> Any:
    """The value where Go would decode it, None where it is left out. Anything else stops the container."""
    if v is None:
        return None
    if not isinstance(v, kind) or isinstance(v, bool):
        raise _Refused(f"{what} is not what the format takes")
    return v


def _number(v: object, what: str, most: int = _FULL) -> int:
    n = _is(v, int, what) or 0
    if not 0 <= n <= most:
        raise _Refused(f"{what} is out of range")
    return int(n)


def _strings(v: object, what: str) -> list[str]:
    held = _is(v, list, what) or []
    return [_is(x, str, what) or "" for x in held]


def _action(v: object, what: str) -> str:
    if v not in _ACTIONS:
        raise _Refused(f"{what} {str(v)[:40]!r} is no action")
    return str(v)


def _errno(action: str, given: object, what: str) -> int | None:
    if action != "SCMP_ACT_ERRNO":
        return None
    return _EPERM if given is None else _number(given, what, 2**32 - 1) & 0xFFFF


def _named_errno(o: Obj, number: str, name: str) -> object:
    """CRI-O also takes an error by its name."""
    said = _is(o.get(name), str, name)
    if not said:
        return o.get(number)
    if said.isdigit():
        return int(said)
    if said not in ("EPERM", "ENOSYS"):
        return _EPERM  # another error is an error too
    return _EPERM if said == "EPERM" else _ENOSYS


def _applies(rule: Obj, arch: str) -> bool:
    """Whether CRI-O takes a rule for a container without extra capabilities on a node of ``arch``."""
    out = _is(rule.get("excludes"), dict, "excludes") or {}
    need = _is(rule.get("includes"), dict, "includes") or {}
    if arch in _strings(out.get("arches"), "excludes.arches"):
        return False
    if _CAPABILITIES & set(_strings(out.get("caps"), "excludes.caps")):
        return False
    arches = _strings(need.get("arches"), "includes.arches")
    if arches and arch not in arches:
        return False
    return set(_strings(need.get("caps"), "includes.caps")) <= _CAPABILITIES


def _conditions(rule: Obj) -> list[tuple[tuple[int, int, int, str], ...]]:
    """The rules one entry becomes: runc makes one of each condition when two are about the same argument."""
    conds = []
    for given in _is(rule.get("args"), list, "args") or []:
        a = _is(given, dict, "args")
        if a is None:
            raise _Refused("args holds nothing")
        op = str(a.get("op"))
        if op.removeprefix("SCMP_CMP_") not in _OPERATORS or not op.startswith("SCMP_CMP_"):
            raise _Refused(f"{op[:40]!r} is no comparison")
        at = _number(a.get("index"), "index", 5)
        value, second = _number(a.get("value"), "value"), _number(a.get("valueTwo"), "valueTwo")
        conds.append((at, value, second, op.removeprefix("SCMP_CMP_")))
    groups = [[c] for c in conds] if len({c[0] for c in conds}) < len(conds) else [conds]
    # An empty mask fits every number, and libseccomp then makes a rule without that condition.
    return [tuple(c for c in g if not (c[3] == "MASKED_EQ" and c[1] == 0)) for g in groups]


def _read(o: Obj, runtime: str, arch: str) -> _Profile | None:
    """The profile as ``runtime`` takes it, None when it runs the container without any filter."""
    docker = runtime == CRIO
    entries = _is(o.get("syscalls"), list, "syscalls") or []
    default = _is(o.get("defaultAction"), str, "defaultAction") or ""
    if not default and not entries:
        return None
    _action(default, "defaultAction")
    if default == "SCMP_ACT_NOTIFY":
        raise _Refused("SCMP_ACT_NOTIFY cannot be the default")
    held, mapped = _strings(o.get("architectures"), "architectures"), o.get("archMap") if docker else None
    if held and mapped:
        raise _Refused("it has both architectures and archMap")
    if bad := [a for a in held if a not in _SCMP_ARCHES]:
        raise _Refused(f"{bad[0][:40]!r} is no architecture")
    given = _named_errno(o, "defaultErrnoRet", "defaultErrno") if docker else o.get("defaultErrnoRet")
    out = _Profile(default, _errno(default, given, "defaultErrnoRet"))
    for entry in entries:
        rule = _is(entry, dict, "syscalls") or {}
        if docker and not _applies(rule, arch):
            continue
        names = _strings(rule.get("names"), "names")
        one = _is(rule.get("name"), str, "name") if docker else None
        if one and names:
            raise _Refused("a rule has both name and names")
        names = [one] if one else names
        if docker and not names:
            continue
        action = _action(rule.get("action"), "action")
        given = _named_errno(rule, "errnoRet", "errno") if docker else rule.get("errnoRet")
        errno = _errno(action, given, "errnoRet")
        conds = _conditions(rule)
        for name in names:
            if not name:
                raise _Refused("a rule names an empty call")
            if name == "write" and action == "SCMP_ACT_NOTIFY":
                raise _Refused("SCMP_ACT_NOTIFY cannot be used for write")
            if (action, errno) != (out.default, out.errno):  # the same as the default is left out
                out.rules.setdefault(name, []).extend(_Rule(action, errno, c) for c in conds)
    return out


# -- what it lets through ----------------------------------------------------------------------------------------------


@cache
def _default() -> frozenset[str]:
    """What the runtime's own profile gives a container that asks for nothing."""
    from importlib import resources

    text = resources.files("kube_noob.containment").joinpath("seccomp_default.json").read_text(encoding="utf-8")
    held = sanitize.loads_bounded(text)
    more = [c for cap in _CAPABILITIES for c in held["withCapability"].get(cap, ())]
    return frozenset([*held["always"], *more])


@cache
def _known(arch: str) -> frozenset[str]:
    from kube_noob.containment import syscalls

    return syscalls.names(_ARCHES[arch])


def _lets(p: _Profile, what: str) -> str:
    """What is let through of a call or of one of `_ASKED`: "yes", "above" (with a bit set that the kernel ignores),
    "some" (for some arguments), "ask", "unclear" or ""."""
    if what not in _ASKED:
        got = {p.verdict(what)[0]}
        above = False
    else:
        name, ways = _ASKED[what]
        got = {p.verdict(name, w)[0] for w in ways}
        # clone takes a number of 64 bits, and the kernel looks at all it knows of them.
        above = name != "clone" and p.verdict(name, (ways[0][0] | _ABOVE, *ways[0][1:]))[0] in ("allow", "log")
    if got & {"allow", "log"}:
        return "yes"
    return next((x for x in ("unclear", "ask", "some") if x in got), "above" if above else "")


@dataclass
class _Lets:
    """What one runtime makes of the file."""

    refused: str = ""
    off: bool = False
    default: str = ""
    calls: dict[str, str] = field(default_factory=dict)
    clone3: tuple[str, int | None] = ("", None)


def _judge(o: Obj, runtime: str) -> _Lets:
    out = _Lets()
    grouped = [c for g in _GROUPS for c in g.calls]
    for arch in _ARCHES:
        known = _known(arch)
        try:
            p = _read(o, runtime, arch)
        except _Refused as exc:
            out.refused = str(exc)
            return out
        if p is None:
            out.off = True
            return out
        out.default, out.clone3 = p.default, p.verdict("clone3")
        others = sorted(known - _default() - {"clone", "socket", "personality"} - set(grouped))
        for c in [*grouped, *others]:
            name = _ASKED[c][0] if c in _ASKED else c
            if name in known and (got := _lets(p, c)):
                out.calls[c] = got if out.calls.get(c) != "yes" else "yes"
    return out


def _entries(o: Obj) -> list[Obj]:
    held = o.get("syscalls")
    return [r for r in held if isinstance(r, dict)] if isinstance(held, list) else []


def _names(o: Obj) -> set[str]:
    out: set[str] = set()
    for r in _entries(o):
        names = r.get("names")
        held = [*(names if isinstance(names, list) else []), r.get("name")]
        out |= {n for n in held if isinstance(n, str) and n}
    return out


def _odd(o: Obj) -> list[str]:
    fields = ("defaultAction", "defaultErrnoRet", "architectures", "archMap", "syscalls", "defaultErrno")
    bad = gojson.odd(o, fields)
    for r in _entries(o):
        bad += gojson.odd(r, ("names", "name", "action", "args", "errnoRet", "errno", "includes", "excludes"))
        for part in ("includes", "excludes"):
            bad += gojson.odd(r.get(part), ("caps", "arches"))
        args = r.get("args")
        for a in args if isinstance(args, list) else []:
            bad += gojson.odd(a, ("index", "value", "valueTwo", "op"))
    return sorted(set(bad))


# -- the report --------------------------------------------------------------------------------------------------------


def _some(names: Iterable[str], most: int = 8) -> str:
    held = list(names)
    return ", ".join(held[:most]) + (f" and {len(held) - most} more" if len(held) > most else "")


def _one(file: str, o: Any, runtimes: Sequence[str]) -> tuple[Obj, list[Obj], list[tuple[str, str]], list[str]]:
    """(the facts, the findings, what is not settled, the notes) of one file."""
    findings: list[Obj] = []
    unsettled: list[tuple[str, str]] = []
    notes: list[str] = []

    def find(id_: str, severity: str, title: str, detail: str, fix: str, *what: str) -> None:
        digest = hashlib.sha256("\0".join([title, detail, *what]).encode("utf-8", "surrogatepass")).hexdigest()[:12]
        key = f"{PurePath(file).name}:{id_}@{digest}"
        findings.append(
            {"id": id_, "severity": severity, "title": title, "detail": detail, "fix": fix, "acceptAs": key}
        )

    if isinstance(o, dict) and o.get("kind") == "SeccompProfile":  # the Security Profiles Operator writes the file
        o = o.get("spec")
        if isinstance(o, dict) and o.get("baseProfileName"):
            unsettled.append(("base", f"it builds on the profile {str(o['baseProfileName'])[:80]}, which is not read"))
    if not isinstance(o, dict) or not ({"defaultAction", "syscalls"} & set(o) or not o):
        unsettled.append(("shape", "it is no seccomp profile: it has neither defaultAction nor syscalls"))
        return {"file": file}, findings, unsettled, notes
    if odd := _odd(o):
        why = f"it writes {_some(odd)} twice or in another spelling, and a runtime reads both"
        unsettled.append(("spelling", why))
    seen = {r: _judge(o, r) for r in runtimes}
    for r, got in seen.items():
        if got.off:
            find(
                "off", "high", f"on {r} it turns the filter off",
                "It names neither a default action nor a call, and the container then runs without a filter.",
                "Give it a defaultAction of SCMP_ACT_ERRNO and the calls the program needs, or use RuntimeDefault.",
            )  # fmt: skip
        if got.refused:
            find(
                "refused", "low", f"{r} does not start a container with it",
                f"{got.refused[:1].upper()}{got.refused[1:]}, and the pod stays in CreateContainerError.",
                "Correct the file.",
            )  # fmt: skip
    judged = {r: got for r, got in seen.items() if not got.off and not got.refused}
    _differs(o, judged, find)
    defaults = {got.default for got in judged.values()}
    if "SCMP_ACT_LOG" in defaults:
        find(
            "only-logs", "high", "it refuses nothing it does not name, and only writes the rest to the node's log",
            "SCMP_ACT_LOG lets the call through. It is for finding out what a program needs.",
            "Put the calls the program made in the file and set defaultAction to SCMP_ACT_ERRNO.",
        )  # fmt: skip
    elif "SCMP_ACT_ALLOW" in defaults:
        find(
            "default-allows", "medium", "it lets through every call it does not name",
            "A newer kernel adds calls, and this file lets each of them through before anybody has looked at it.",
            "Name what is allowed and set defaultAction to SCMP_ACT_ERRNO, or use RuntimeDefault.",
        )  # fmt: skip
    if "SCMP_ACT_LOG" not in defaults:
        for g in _GROUPS:
            _wider(g, judged, find, unsettled)
        above = [c for c in _ASKED if any(got.calls.get(c) == "above" for got in judged.values())]
        if above:
            find(
                "upper-half", "medium", f"it refuses {_some(above)} only while the upper half of the number is empty",
                "The filter compares 64 bits of an argument and the kernel takes the lower 32 of this one. A process "
                "sets a bit above them, no comparison fits, and the call goes through. containerd's own default does "
                "this with socket up to 2.4.1 at least.",
                "Allow the values the program needs with SCMP_CMP_EQ. A comparison by SCMP_CMP_NE, GT or GE lets the "
                "rest through.",
                *above,
            )  # fmt: skip
    listed = {c for g in _GROUPS for c in g.calls}
    more = sorted({c for got in judged.values() for c, how in got.calls.items() if c not in listed and how == "yes"})
    if more and not defaults & {"SCMP_ACT_LOG", "SCMP_ACT_ALLOW"}:
        notes.append(f"it also lets through {len(more)} call(s) the runtime's default refuses: {_some(more)}")
    _more_notes(o, judged, notes)
    return {"file": file, "default": sorted(defaults)}, findings, unsettled, notes


def _differs(o: Obj, judged: dict[str, _Lets], find: Any) -> None:
    """The parts containerd does not know, and what becomes of the profile without them."""
    entries = _entries(o)
    parts = [p for p in ("includes", "excludes", "name", "errno") if any(r.get(p) for r in entries)]
    parts += [p for p in ("archMap", "defaultErrno") if o.get(p)]
    if not parts or CONTAINERD not in judged:
        return
    try:
        plain = _judge(o, CRIO)
    except RecursionError:  # pragma: no cover -- the depth is bounded where the file is read
        return
    here = {c for c, how in judged[CONTAINERD].calls.items() if how == "yes"}
    there = set() if plain.refused or plain.off else {c for c, how in plain.calls.items() if how == "yes"}
    order = [c for g in _GROUPS for c in g.calls]
    extra = sorted(here - there, key=lambda c: (order.index(c) if c in order else len(order), c))
    if extra:
        find(
            "containerd-reads-more", "high",
            f"on containerd it lets through {len(extra)} call(s) that it is written to refuse: {_some(extra)}",
            f"It is written in Docker's format. containerd does not know {_some(parts)} and leaves that out, so "
            "a rule meant for a container with a capability is a rule for every container.",
            "On nodes with containerd use RuntimeDefault, or a file in the runtime specification's own format: only "
            "names, action, errnoRet and args in a rule, and architectures as a list.",
            *extra,
        )  # fmt: skip


def _wider(g: _Group, judged: dict[str, _Lets], find: Any, unsettled: list[tuple[str, str]]) -> None:
    by = {r: [c for c in g.calls if got.calls.get(c) == "yes"] for r, got in judged.items()}
    every = [c for c in g.calls if any(c in held for held in by.values())]
    if every:
        only = [r for r, held in by.items() if held]
        where = f"on {only[0]} " if len(judged) > 1 and len(only) == 1 else ""
        find(
            f"lets-{g.id}", g.severity, f"{where}it lets through {_some(every, 12)}",
            f"With that a process can {g.does}. The runtime's default refuses it to a container without extra "
            "capabilities.",
            "Take them out of the file, unless the program needs them.",
            *every,
        )  # fmt: skip
    for how, why in (
        ("some", "for some arguments"),
        ("unclear", "two rules with conditions fit, and which one wins is not known"),
        ("ask", "a program on the node decides (SCMP_ACT_NOTIFY)"),
    ):
        open_ = [c for c in g.calls if c not in every and any(got.calls.get(c) == how for got in judged.values())]
        if open_:
            unsettled.append((f"{how}-{g.id}", f"whether it lets through {_some(open_)}: {why}"))


def _more_notes(o: Obj, judged: dict[str, _Lets], notes: list[str]) -> None:
    known = _known("amd64") | _known("arm64") | _default() | {c for g in _GROUPS for c in g.calls}
    strange = sorted(n for n in _names(o) if n not in known and n not in ("clone", "socket", "personality"))
    if strange:
        notes.append(
            f"{_some(strange)}: no call of 64-bit x86 or Arm has this name, so a rule for it does nothing there"
        )
    if any(got.clone3[0] == "deny" and got.clone3[1] not in (None, _ENOSYS) for got in judged.values()):
        notes.append(
            "it refuses clone3 with another error than ENOSYS (38): glibc 2.34 and later then fails to start a thread "
            "instead of using clone"
        )


def report(files: Sequence[tuple[str, Any]], accepted: Iterable[str] = (), runtime: str = "") -> Obj:
    """``files`` is (its name, the parsed file, or an exception's text for one that is no JSON). ``runtime`` is the one
    the nodes run, "" for both. ``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    runtimes = (runtime,) if runtime else RUNTIMES
    rows = []
    keys: set[str] = set()
    facts: Obj
    found: list[Obj]
    notes: list[str]
    asked = {str(a) for a in accepted}
    for name, o in files:
        if isinstance(o, Exception):
            facts, found, unsettled, notes = {"file": name}, [], [("json", f"it is not JSON: {o}"[:200])], []
        else:
            facts, found, unsettled, notes = _one(name, o, runtimes)
        opened = [{"what": why, "acceptAs": f"{PurePath(name).name}:{key}"} for key, why in unsettled]
        keys |= {visible(x["acceptAs"]) for x in (*found, *opened)}
        rows.append((facts, found, opened, notes))
    counted, left = 0, 0
    out = []
    for facts, found, opened, notes in rows:
        for x in (*found, *opened):
            x["accepted"] = visible(x["acceptAs"]) in asked
        counted += sum(not f["accepted"] for f in found)
        left += sum(not u["accepted"] for u in opened)
        found.sort(key=lambda f: (f["accepted"], _ORDER.index(f["severity"])))
        out.append({**facts, "findings": found, "notDetermined": opened, "notes": notes})
    strays = [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in sorted(asked - keys)]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean(
        {
            "verdict": "at-risk" if counted else "not-determined" if left or strays or not files else "ok",
            "runtimes": list(runtimes),
            "profiles": out,
            "notAccepted": strays,
            "limits": _LIMITS,
        }
    )
    return answer


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    import shlex

    lines = [f"kube-noob posture seccomp: {r['verdict']}", f"as {' and '.join(r['runtimes'])} would read it"]
    for p in r["profiles"]:
        lines.append(f"{p['file']}:")
        for f in p["findings"]:
            lines.append(f"  {'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
            lines.append(f"    {f['detail']}")
            if f["accepted"]:
                lines.append("    accepted with --accept: not counted")
            else:
                lines += [f"    fix: {f['fix']}", f"    meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
        for u in p["notDetermined"]:
            lines.append(f"  not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
            if not u["accepted"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
        lines += [f"  worth knowing: {n}" for n in p["notes"]]
        if not p["findings"] and not p["notDetermined"]:
            lines.append("  it lets through nothing dangerous that the runtime's default refuses")
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
