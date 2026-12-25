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

It compares the result with what containerd's own default profile allows a container without extra capabilities
(`containment/seccomp_default.json`). It reads files and applies nothing.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from kube_noob import gojson, sanitize

Obj = dict[str, Any]
Args = tuple[int, ...]
CONTAINERD, CRIO = "containerd", "CRI-O"
RUNTIMES = (CONTAINERD, CRIO)
MOST_BYTES = 8 * 2**20  # a profile has some thousand lines at most

_ACTIONS = {
    "SCMP_ACT_KILL": "deny",
    "SCMP_ACT_KILL_THREAD": "deny",
    "SCMP_ACT_KILL_PROCESS": "deny",
    "SCMP_ACT_TRAP": "deny",
    "SCMP_ACT_ERRNO": "deny",
    "SCMP_ACT_TRACE": "allow",  # refused only while nobody traces the caller, and a process may trace its own child
    "SCMP_ACT_ALLOW": "allow",
    "SCMP_ACT_LOG": "allow",
    "SCMP_ACT_NOTIFY": "ask",
}
_OPERATORS = ("NE", "LT", "LE", "EQ", "GE", "GT", "MASKED_EQ")
_EPERM, _ENOSYS = 1, 38
_FULL, _HALF = 2**64 - 1, 2**32 - 1
#: The capabilities containerd gives a container that asks for none, as far as a profile can ask for them
_CAPABILITIES = {
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID",
    "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}  # fmt: skip
#: CRI-O gives fewer (internal/config/capabilities/capabilities_linux.go)
_CRIO_CAPABILITIES = _CAPABILITIES - {
    "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETFCAP", "CAP_SYS_CHROOT", "CAP_AUDIT_WRITE",
}  # fmt: skip
#: The node's architecture -> how the table of `containment.syscalls` names it
_ARCHES = {"amd64": "x64", "arm64": "arm64"}
#: The node's architecture -> its own name in a profile, and that of the 32-bit programs it can run
_NATIVE = {"amd64": ("SCMP_ARCH_X86_64", "SCMP_ARCH_X86"), "arm64": ("SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM")}
_FLAGS = {f"SECCOMP_FILTER_FLAG_{f}" for f in ("TSYNC", "LOG", "SPEC_ALLOW", "WAIT_KILLABLE_RECV")}
_X86, _ARM, _OTHER = "X86 X86_64 X32", "ARM AARCH64", "PPC PPC64 PPC64LE RISCV64 S390 S390X"
_MIPS = "MIPS MIPS64 MIPS64N32 MIPSEL MIPSEL64 MIPSEL64N32"
_SCMP_ARCHES = {f"SCMP_ARCH_{a}" for a in " ".join((_X86, _ARM, _MIPS, _OTHER)).split()}

_USER_NAMESPACE = 0x10000000
_AF_ALG, _AF_VSOCK = 38, 40
#: A set of arguments: which bits of an argument are fixed, and to what. What is not named can be any number.
_Cube = dict[int, tuple[int, int]]
_SOCKET_FLAGS = (0, 0x800, 0x80000, 0x80800)  # SOCK_NONBLOCK, SOCK_CLOEXEC
_NO_RANDOM = 0x0040000


def _sockets(family: int, kinds: Iterable[int], protocols: Iterable[int]) -> tuple[_Cube, ...]:
    ways = ((k | f, p) for k in kinds for f in _SOCKET_FLAGS for p in protocols)
    return tuple({0: (_HALF, family), 1: (_HALF, how), 2: (_HALF, p)} for how, p in ways)


#: Calls whose arguments decide -> the call, and the arguments that ask for it. The kernel takes the lower 32 bits of
#: every argument here: also of clone's flags (kernel/fork.c), whose upper half only clone3 can give.
_ASKED: dict[str, tuple[str, tuple[_Cube, ...]]] = {
    "clone (user namespace)": ("clone", ({0: (_USER_NAMESPACE, _USER_NAMESPACE)},)),
    "socket (AF_ALG)": ("socket", _sockets(_AF_ALG, (5,), (0,))),
    "socket (AF_VSOCK)": ("socket", _sockets(_AF_VSOCK, (1, 2, 5), (0, _AF_VSOCK))),
    # Every number with the bit but 0xffffffff, which only asks for the present setting
    "personality (no address randomisation)": (
        "personality",
        tuple({0: (_NO_RANDOM | 1 << bit, _NO_RANDOM)} for bit in range(32) if 1 << bit != _NO_RANDOM),
    ),
}
_MOST_RULES = 32  # with conditions for one call; past it the answer is open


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
         "mount_setattr", "open_tree_attr", "pivot_root", "setns"),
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
         "sysfs", "_sysctl", "create_module", "get_kernel_syms", "query_module", "vm86", "vm86old"),
    ),
)  # fmt: skip
_ORDER = ("high", "medium", "low")

_LIMITS = [
    "It says what the profile lets through, and not which pod uses it, whether the file is on the node, or whether the "
    "node has another barrier, such as a setting that keeps user namespaces from everybody.",
    "It compares with containerd's default for a container without extra capabilities. CRI-O's differs in some calls.",
    "Rules are judged for 64-bit x86 and Arm nodes, with their 32-bit programs where the file lists that architecture, "
    "and as runc hands them to libseccomp.",
    "A call outside the groups it knows as dangerous is a note, even where containerd's default refuses it.",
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
    arches: frozenset[str] = frozenset()

    def always(self, name: str) -> _Rule | None:
        """What decides whatever the arguments are: the first rule without conditions, or the default."""
        mine = self.rules.get(name, [])
        return next((r for r in mine if not r.args), None if mine else _Rule(self.default, self.errno, ()))

    def verdict(self, name: str, args: Args) -> str:
        """ "allow", "deny", "ask" or "unclear" for a call with these arguments."""
        if one := self.always(name):
            return _kind(one)
        mine = self.rules[name]
        fit = {_kind(r) for r in mine if all(_holds(c, args) for c in r.args)} or {_ACTIONS[self.default]}
        return fit.pop() if len(fit) == 1 and _as_written(mine) else "unclear"


def _kind(r: _Rule) -> str:
    return _ACTIONS[r.action]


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


def _ends(cond: tuple[int, int, int, str], cube: _Cube) -> tuple[int, int, int]:
    """The fixed bits of the argument a condition is about, the least number that has them and the greatest."""
    mask, low = cube.get(cond[0], (0, 0))
    return mask, low, low | (~mask & _FULL)


def _covers(cond: tuple[int, int, int, str], cube: _Cube) -> bool:
    """Whether a condition holds for all of these arguments."""
    _, value, second, op = cond
    mask, low, high = _ends(cond, cube)
    if op in ("EQ", "MASKED_EQ"):
        bits, want = (_FULL, value) if op == "EQ" else (value, second & value)
        return not bits & ~mask and low & bits == want
    if op == "NE":
        return value & mask != low
    return {"LT": high < value, "LE": high <= value, "GE": low >= value, "GT": low > value}[op]


def _fits(cond: tuple[int, int, int, str], cube: _Cube) -> bool:
    """Whether it holds for any of them."""
    _, value, second, op = cond
    mask, low, high = _ends(cond, cube)
    if op in ("EQ", "MASKED_EQ"):
        bits, want = (_FULL, value) if op == "EQ" else (value, second & value)
        return (low ^ want) & bits & mask == 0
    if op == "NE":
        return not low == high == value
    return {"LT": low < value, "LE": low <= value, "GE": high >= value, "GT": high > value}[op]


def _tries(rules: list[_Rule], cube: _Cube) -> Iterable[Args]:
    """Arguments out of ``cube`` worth asking about: each rule's own, those beside its numbers, and the ends."""
    conds = [c for r in rules for c in r.args]
    held: dict[int, list[int]] = {}
    for at in range(6):
        mask, low = cube.get(at, (0, 0))
        free = ~mask & _FULL
        near = [n for i, v, second, op in conds if i == at for n in (v - 1, v, v + 1, second & v)]
        numbers = [low, *(low | (n & free) for n in near if n >= 0), low | free]
        if any(i == at for i, *_ in conds):
            numbers += [low ^ (1 << bit) for bit in range(64) if free >> bit & 1]
        held[at] = list(dict.fromkeys(numbers))
    first = tuple(held[at][0] for at in range(6))
    for r in rules:  # what fits all conditions of one rule, as far as one number per argument tells
        chosen = list(first)
        for c in r.args:
            chosen[c[0]] = next((n for n in held[c[0]] if _holds(c, (0,) * c[0] + (n,))), chosen[c[0]])
        yield tuple(chosen)
        for at in {c[0] for c in r.args}:
            yield from ((*chosen[:at], n, *chosen[at + 1 :]) for n in held[at])


def _reach(p: _Profile, name: str, cube: _Cube) -> str:
    """Whether the filter lets through the call with any arguments out of ``cube``: "yes", "ask", "unclear", or "" where
    it was shown that it does not."""
    if one := p.always(name):
        return {"allow": "yes", "ask": "ask"}.get(_kind(one), "")
    mine = p.rules[name]
    if len(mine) > _MOST_RULES:
        only = _ACTIONS[p.default] == "deny" and all(_kind(r) == "deny" for r in mine)
        return "" if only else "unclear"
    refuses = [r for r in mine if _kind(r) == "deny"]
    others = [r for r in mine if _kind(r) != "deny" and all(_fits(c, cube) for c in r.args)]
    if _ACTIONS[p.default] == "deny":
        if len(refuses) == len(mine):
            return ""
        if _as_written(mine) and not others:
            return ""
    elif _as_written(mine) and not others and any(all(_covers(c, cube) for c in r.args) for r in refuses):
        return ""
    if not _as_written(mine):
        return "unclear"
    got = set()
    for args in _tries(mine, cube):
        got.add(p.verdict(name, args))
        if "allow" in got:
            return "yes"
    return "ask" if "ask" in got and "unclear" not in got else "unclear"


def _whatever(p: _Profile, name: str) -> bool:
    """Whether a call that some arguments get through is let through with any."""
    mine = p.rules.get(name, [])
    if any(_kind(r) != "allow" and all(_fits(c, {}) for c in r.args) for r in mine):
        return False
    return _ACTIONS[p.default] == "allow" or any(all(_covers(c, {}) for c in r.args) for r in mine)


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
    said = _is(v, str, what) or ""
    if said not in _ACTIONS:
        raise _Refused(f"{what} {said[:40]!r} is no action")
    return str(said)


def _same(action: str, errno: int | None) -> tuple[str, int | None]:
    """An action as libseccomp has it: runc leaves out a rule only where this is the default's."""
    return ("SCMP_ACT_KILL_THREAD" if action == "SCMP_ACT_KILL" else action), errno


def _errno(action: str, given: object, what: str) -> int | None:
    number = _number(given, what, 2**32 - 1) if given is not None else _EPERM
    return number & 0xFFFF if action in ("SCMP_ACT_ERRNO", "SCMP_ACT_TRACE") else None


def _named_errno(o: Obj, number: str, name: str) -> object:
    """CRI-O also takes an error by its name."""
    said = _is(o.get(name), str, name)
    if not said:
        return o.get(number)
    if said.isascii() and said.isdigit():
        return int(said[:20])
    if said not in _held()["errnos"]:
        raise _Refused(f"{said[:40]!r} is no error")
    return _held()["errnos"][said]


def _applies(rule: Obj, arch: str) -> bool:
    """Whether CRI-O takes a rule for a container without extra capabilities on a node of ``arch``."""
    out = _is(rule.get("excludes"), dict, "excludes") or {}
    need = _is(rule.get("includes"), dict, "includes") or {}
    if arch in _strings(out.get("arches"), "excludes.arches"):
        return False
    if _CRIO_CAPABILITIES & set(_strings(out.get("caps"), "excludes.caps")):
        return False
    arches = _strings(need.get("arches"), "includes.arches")
    if arches and arch not in arches:
        return False
    return set(_strings(need.get("caps"), "includes.caps")) <= _CRIO_CAPABILITIES


def _c(name: str) -> str:
    """The name as libseccomp gets it: a C string, which ends at the first NUL."""
    return name.partition("\0")[0]


def _conditions(rule: Obj) -> list[tuple[tuple[int, int, int, str], ...]]:
    """The rules one entry becomes: runc makes one of each condition when two are about the same argument."""
    conds = []
    for given in _is(rule.get("args"), list, "args") or []:
        a = _is(given, dict, "args")
        if a is None:
            raise _Refused("args holds nothing")
        op = _is(a.get("op"), str, "op") or ""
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
    if docker:  # it drops what is not for this container first, and what is left may be nothing
        rules = [_is(e, dict, "syscalls") or {} for e in entries]
        entries = [e for e in rules if (e.get("name") or e.get("names")) and _applies(e, arch)]
    if not default and not entries:
        return None
    _action(default, "defaultAction")
    if default == "SCMP_ACT_NOTIFY":
        raise _Refused("SCMP_ACT_NOTIFY cannot be the default")
    held = _strings(o.get("architectures"), "architectures")
    if docker and (mapped := _is(o.get("archMap"), list, "archMap")):
        if held:
            raise _Refused("it has both architectures and archMap")
        maps = [_is(m, dict, "archMap") or {} for m in mapped]
        mine = next((m for m in maps if m.get("architecture") == _NATIVE[arch][0]), {})
        held = _strings(mine.get("subArchitectures"), "subArchitectures")
    if bad := [a for a in held if a not in _SCMP_ARCHES]:
        raise _Refused(f"{bad[0][:40]!r} is no architecture")
    if bad := [f for f in _strings(o.get("flags"), "flags") if f not in _FLAGS]:
        raise _Refused(f"{bad[0][:60]!r} is no flag")
    for part in ("listenerPath", "listenerMetadata"):
        _is(o.get(part), str, part)
    given = _named_errno(o, "defaultErrnoRet", "defaultErrno") if docker else o.get("defaultErrnoRet")
    out = _Profile(default, _errno(default, given, "defaultErrnoRet"), arches=frozenset(held))
    for entry in entries:
        rule = _is(entry, dict, "syscalls") or {}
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
            if _same(action, errno) != _same(out.default, out.errno):  # the same as the default is left out
                out.rules.setdefault(_c(name), []).extend(_Rule(action, errno, c) for c in conds)
    return out


# -- what it lets through ----------------------------------------------------------------------------------------------


@cache
def _held() -> Obj:
    from importlib import resources

    text = resources.files("kube_noob.containment").joinpath("seccomp_default.json").read_text(encoding="utf-8")
    held: Obj = sanitize.loads_bounded(text)
    return held


@cache
def _default() -> frozenset[str]:
    """What the runtime's own profile gives a container that asks for nothing."""
    more = [c for cap in _CAPABILITIES for c in _held()["withCapability"].get(cap, ())]
    return frozenset([*_held()["always"], *more])


@cache
def _calls_of(arch: str, small: bool) -> frozenset[str]:
    """The calls of a node, with those of its 32-bit programs when ``small``."""
    from kube_noob.containment import syscalls

    held = syscalls.names(_ARCHES[arch]) | set(_held()["newer"])
    return held | set(_held()["only32"][_NATIVE[arch][1]]) if small else held


def _lets(p: _Profile, what: str) -> str:
    """What is let through of a call or of one of `_ASKED`: "yes", "above" (with a bit set that the kernel ignores),
    "some" (for some arguments), "ask", "unclear" or ""."""
    if what not in _ASKED:
        got = _reach(p, what, {})
        return "some" if got == "yes" and not p.always(what) and not _whatever(p, what) else got
    name, cubes = _ASKED[what]
    if p.always(name):
        return _reach(p, name, {})
    plain = {_reach(p, name, {at: (m | _FULL ^ _HALF, v) for at, (m, v) in cube.items()}) for cube in cubes}
    if plain == {""}:
        plain = {{"yes": "above"}.get(x, x) for x in (_reach(p, name, cube) for cube in cubes)}
    return next((x for x in ("yes", "above", "unclear", "ask") if x in plain), "")


@dataclass
class _Lets:
    """What one runtime makes of the file."""

    refused: str = ""
    off: bool = False
    default: str = ""
    calls: dict[str, str] = field(default_factory=dict)
    clone3: int | None = None  # the error it is refused with
    small: set[str] = field(default_factory=set)  # nodes whose 32-bit calls it opens
    traces: bool = False


def _judge(o: Obj, runtime: str) -> _Lets:
    out = _Lets()
    grouped = [c for g in _GROUPS for c in g.calls]
    for arch in _ARCHES:
        try:
            p = _read(o, runtime, arch)
        except _Refused as exc:
            out.refused = str(exc)
            return out
        if p is None:
            out.off = True
            return out
        small = _NATIVE[arch][1] in p.arches
        out.small |= {arch} if small else set()
        out.traces |= "SCMP_ACT_TRACE" in {p.default, *(r.action for held in p.rules.values() for r in held)}
        out.default = p.default
        if (one := p.always("clone3")) and _kind(one) == "deny" and out.clone3 is None:
            out.clone3 = one.errno
        known = _calls_of(arch, small)
        others = sorted(known - _default() - {"clone", "socket", "personality"} - set(grouped))
        for c in [*grouped, *others]:
            name = _ASKED[c][0] if c in _ASKED else c
            if name in known and (got := _lets(p, c)):
                out.calls[c] = got if out.calls.get(c) != "yes" else "yes"
        if small and arch == "amd64" and _socketcall(p):
            out.calls["socketcall"] = "yes"
    return out


def _socketcall(p: _Profile) -> bool:
    """Whether a 32-bit x86 program gets a socket of any family. libseccomp makes a rule for socket one for socketcall
    too, and there it can only ask that a socket is wanted: the family is behind a pointer."""
    if p.rules.get("socketcall"):
        return _lets(p, "socketcall") in ("yes", "some")
    kinds = {_kind(r) for r in p.rules.get("socket", [])}
    return "deny" not in kinds if _ACTIONS[p.default] == "allow" else "allow" in kinds


def _plain(o: Obj) -> tuple[Obj, list[str]]:
    """The file with every field under its own name, as Go takes it in any spelling, and which are there twice."""
    top = ("defaultAction", "defaultErrnoRet", "defaultErrno", "architectures", "archMap", "syscalls", "flags",
           "listenerPath", "listenerMetadata")  # fmt: skip
    parts = ("names", "name", "action", "args", "errnoRet", "errno", "includes", "excludes")
    out, twice = gojson.fields(o, top)

    def each(held: object, names: Sequence[str]) -> Any:
        if isinstance(held, list):
            return [each(x, names) for x in held]
        if not isinstance(held, dict):
            return held
        got, more = gojson.fields(held, names)
        twice.extend(more)
        return got

    for key, names in (("archMap", ("architecture", "subArchitectures")), ("syscalls", parts)):
        if key in out:
            out[key] = each(out[key], names)
    for rule in _entries(out):
        for key, inner in (
            ("args", ("index", "value", "valueTwo", "op")),
            ("includes", ("caps", "arches")),
            ("excludes", ("caps", "arches")),
        ):
            if key in rule:
                rule[key] = each(rule[key], inner)
    return out, sorted(set(twice))


def _entries(o: Obj) -> list[Obj]:
    held = o.get("syscalls")
    return [r for r in held if isinstance(r, dict)] if isinstance(held, list) else []


def _names(o: Obj) -> set[str]:
    out: set[str] = set()
    for r in _entries(o):
        names = r.get("names")
        held = [*(names if isinstance(names, list) else []), r.get("name")]
        out |= {_c(n) for n in held if isinstance(n, str) and _c(n)}
    return out


# -- the report --------------------------------------------------------------------------------------------------------


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _some(names: Iterable[str], most: int = 8) -> str:
    held = list(names)
    return ", ".join(held[:most]) + (f" and {len(held) - most} more" if len(held) > most else "")


def _one(file: str, o: Any, runtimes: Sequence[str]) -> tuple[Obj, list[Obj], list[tuple[str, str]], list[str]]:
    """(the facts, the findings, what is not settled, the notes) of one file."""
    findings: list[Obj] = []
    unsettled: list[tuple[str, str]] = []
    notes: list[str] = []

    def find(id_: str, severity: str, title: str, detail: str, fix: str, *what: str) -> None:
        digest = _digest("\0".join([title, detail, *what]))
        key = f"{file}:{id_}@{digest}"
        findings.append(
            {"id": id_, "severity": severity, "title": title, "detail": detail, "fix": fix, "acceptAs": key}
        )

    if o is not None and not isinstance(o, dict):
        find(
            "refused", "low", "no runtime starts a container with it",
            "It holds no JSON object.", "Correct the file.",
        )  # fmt: skip
        return {"file": file}, findings, unsettled, notes
    if o and "spec" in o and o.get("kind") == "SeccompProfile":
        notes.append(
            "it is an object of the Security Profiles Operator, and a runtime reads nothing of its spec: give the file "
            "the operator writes on the node"
        )
    o, twice = _plain(o or {})
    if twice:
        unsettled.append(("twice", f"it writes {_some(twice)} more than once, and a runtime joins the copies"))
    seen = {r: _judge(o, r) for r in runtimes}
    for r, got in seen.items():
        if got.off:
            find(
                "off", "high", f"on {r} it turns the filter off",
                "It takes neither a default action nor a call from the file, and a container that names it runs "
                "without a filter.",
                "Give it a defaultAction of SCMP_ACT_ERRNO and the calls the program needs, or use RuntimeDefault.",
            )  # fmt: skip
        if got.refused:
            find(
                "refused", "low", f"{r} does not start a container with it",
                f"{got.refused[:1].upper()}{got.refused[1:]}. The container fails to start.",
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
    elif defaults & {"SCMP_ACT_ALLOW", "SCMP_ACT_TRACE"}:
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
    listed = {c for g in _GROUPS for c in g.calls} | {"socketcall"}
    more = sorted({c for got in judged.values() for c, how in got.calls.items() if c not in listed and how == "yes"})
    if more and not defaults & {"SCMP_ACT_LOG", "SCMP_ACT_ALLOW", "SCMP_ACT_TRACE"}:
        notes.append(f"it also lets through {len(more)} call(s) containerd's default refuses: {_some(more)}")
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
            f"With that a process can {g.does}. containerd's default refuses it to a container without extra "
            "capabilities.",
            "Take them out of the file, unless the program needs them.",
            *every,
        )  # fmt: skip
    for how, why in (
        ("some", "for some arguments"),
        ("unclear", "its rules with conditions meet in a way whose result was not seen to hold"),
        ("ask", "a program on the node decides (SCMP_ACT_NOTIFY)"),
    ):
        open_ = [c for c in g.calls if c not in every and any(got.calls.get(c) == how for got in judged.values())]
        if open_:
            unsettled.append((f"{how}-{g.id}", f"whether it lets through {_some(open_)}: {why}"))


def _more_notes(o: Obj, judged: dict[str, _Lets], notes: list[str]) -> None:
    known = _default() | _calls_of("amd64", True) | _calls_of("arm64", True) | {c for g in _GROUPS for c in g.calls}
    if strange := sorted(_names(o) - known):
        notes.append(
            f"{_some(strange)}: no call of x86 or Arm up to Linux 7.1 has this name. A misspelled one does nothing, "
            "and a newer one is not judged here"
        )
    if any(got.clone3 not in (None, _ENOSYS) for got in judged.values()):
        notes.append(
            "it refuses clone3 with another error than ENOSYS (38): glibc 2.34 and later then fails to start a thread "
            "instead of using clone"
        )
    if any(got.traces for got in judged.values()):
        notes.append(
            "SCMP_ACT_TRACE refuses a call only while nobody traces the caller, and a process may trace its own child: "
            "such a call counts as let through"
        )
    if any("socketcall" in got.calls for got in judged.values()):
        notes.append(
            "it opens the calls of 32-bit programs, and socketcall among them makes a socket of any family, also where "
            "socket is allowed for some only: no filter sees which. containerd's default does the same"
        )


def report(files: Sequence[tuple[str, str | Exception]], accepted: Iterable[str] = (), runtime: str = "") -> Obj:
    """``files`` is (its name, the text, or why it could not be read). ``runtime`` is the one the nodes run, "" for
    both. ``accepted`` is what somebody looked into, exactly as the report prints it."""
    from kube_noob.sanitize import visible

    runtimes = (runtime,) if runtime else RUNTIMES
    rows = []
    keys: set[str] = set()
    facts: Obj
    found: list[Obj]
    notes: list[str]
    asked = {str(a) for a in accepted}
    for name, given in files:
        o: Any = given
        try:
            o = given if isinstance(given, Exception) else gojson.loads(given)
        except (ValueError, RecursionError) as exc:
            o = ValueError(f"it is not JSON: {exc}")
        if isinstance(o, Exception):
            facts, found, unsettled, notes = {"file": name}, [], [("unread", str(o)[:200])], []
        else:
            facts, found, unsettled, notes = _one(name, o, runtimes)
        # What is open is accepted for this very file: nothing says which part of it was looked into.
        # A file that was not read has nothing to be known by, and cannot be accepted.
        digest = "" if isinstance(given, Exception) else _digest(given)
        opened = [{"what": why, "acceptAs": f"{name}:{key}@{digest}" if digest else ""} for key, why in unsettled]
        keys |= {visible(x["acceptAs"]) for x in (*found, *opened) if x["acceptAs"]}
        rows.append((facts, found, opened, notes))
    counted, left = 0, 0
    out = []
    for facts, found, opened, notes in rows:
        for x in (*found, *opened):
            x["accepted"] = visible(x["acceptAs"]) in asked & keys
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
            if u["acceptAs"] and not u["accepted"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
        lines += [f"  worth knowing: {n}" for n in p["notes"]]
        if not p["findings"] and not p["notDetermined"]:
            lines.append("  it lets through nothing dangerous that containerd's default refuses")
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
