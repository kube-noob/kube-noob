"""What the machine under the pods leaves open: `kube-noob posture host` (G664).

Two things no manifest shows. The kernel's command line can switch off what keeps one pod from reading another's memory,
and SELinux or AppArmor with it; an OpenShift MachineConfig can ask for that on every node of a pool. And a kubelet that
sets nothing aside lets the pods use up the node's memory and process numbers, so that the node itself stops.

It reads files that somebody saved, and says "not determined" where they do not settle a question.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from kube_noob import kubelet, nodes
from kube_noob.audit.quantity import parse_quantity
from kube_noob.node_runtime import NotRead, _Report, settled
from kube_noob.sanitize import visible
from kube_noob.yamlio import Document

Obj = dict[str, Any]

_ARGS = "https://docs.kernel.org/admin-guide/kernel-parameters.html"
_HOLES = "https://docs.kernel.org/admin-guide/hw-vuln/index.html"
_RESERVE = "https://kubernetes.io/docs/tasks/administer-cluster/reserve-compute-resources/"
_PIDS = "https://kubernetes.io/docs/concepts/policy/pid-limiting/"
_EVICT = "https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/"
_LARGEST = 100_000  # a kernel's own limit is far below: 2048 or 4096 characters on most

_LIMITS = [
    "It says what the files given say. That they are from the node, and all from its last start, is up to you.",
    "Of the kernel's command line it judges the switches for holes of the processor, SELinux, AppArmor, auditing, "
    "address randomization, write protection of the kernel, SMEP and SMAP. Any other argument is not judged.",
    "What a MachineConfig asks for is not what a node does: a node may have arguments of its own from its "
    "installation, and the ones of a pool count after the node was started again.",
    "Whether an amount set aside is enough is not judged, only that there is one.",
    "Holes of the processor that matter only to virtual machines on the node (VMScape, iTLB multihit, the part of L1TF "
    "that l1tf=off is about) are left out.",
]

#: The switches for holes of the processor: the argument -> (the values that switch something off, the files under
#: /sys/devices/system/cpu/vulnerabilities that say so). With `None` the argument alone does it.
_SWITCHES: dict[str, tuple[tuple[str, ...] | None, tuple[str, ...]]] = {
    "nopti": (None, ("meltdown",)), "pti": (("off",), ("meltdown",)),
    "nospectre_v1": (None, ("spectre_v1",)),
    "nospectre_v2": (None, ("spectre_v2", "indirect_target_selection")),
    "nospectre_bhb": (None, ("spectre_v2",)),
    "spectre_v2": (("off", "retpoline,lfence", "eibrs,lfence"), ("spectre_v2", "indirect_target_selection")),
    "spectre_v2_user": (("off",), ("spectre_v2",)), "spectre_bhi": (("off", "vmexit"), ("spectre_v2",)),
    "nospec_store_bypass_disable": (None, ("spec_store_bypass",)),
    "spec_store_bypass_disable": (("off",), ("spec_store_bypass",)), "ssbd": (("force-off",), ("spec_store_bypass",)),
    "mds": (("off",), ("mds",)), "tsx_async_abort": (("off",), ("tsx_async_abort",)),
    "mmio_stale_data": (("off",), ("mmio_stale_data",)), "retbleed": (("off",), ("retbleed",)),
    "reg_file_data_sampling": (("off",), ("reg_file_data_sampling",)),
    "gather_data_sampling": (("off",), ("gather_data_sampling",)), "srbds": (("off",), ("srbds",)),
    "indirect_target_selection": (("off", "vmexit"), ("indirect_target_selection",)), "tsa": (("off", "vm"), ("tsa",)),
    "spec_rstack_overflow": (("off", "microcode", "ibpb-vmexit"), ("spec_rstack_overflow",)),
    # PowerPC and s390
    "no_rfi_flush": (None, ("meltdown",)), "no_stf_barrier": (None, ("spec_store_bypass",)),
    "no_entry_flush": (None, ()), "no_uaccess_flush": (None, ()), "nospec": (None, ("spectre_v1", "spectre_v2")),
    "nobp": (("0",), ("spectre_v2",)),
}  # fmt: skip
#: What x86 looks for itself, word by word over the whole line: neither quotes nor `--` stop that
#: (cmdline_find_option in arch/x86/lib/cmdline.c)
_ANYWHERE = {
    "nokaslr", "clearcpuid", "nospectre_v2", "spectre_v2", "spectre_v2_user", "spec_store_bypass_disable",
    "nospec_store_bypass_disable", "nopti", "pti",
}  # fmt: skip
#: The values with which each of them switches its protection on again after an earlier one switched it off. The kernel
#: passes over any other value. `mitigations=auto` does not take `mitigations=off` back from Linux 6.17 on.
_FULL = ("full", "full,nosmt")
_ON: dict[str, tuple[str, ...]] = {
    "pti": ("on", "auto"), "mds": _FULL, "tsx_async_abort": _FULL, "mmio_stale_data": _FULL,
    "reg_file_data_sampling": ("on",), "gather_data_sampling": ("force",), "srbds": ("on",),
    "retbleed": ("auto", "auto,nosmt", "unret", "unret,nosmt", "ibpb", "ibpb,nosmt", "stuff"),
    "indirect_target_selection": ("on", "force", "stuff"), "tsa": ("on", "user"),
    "spec_rstack_overflow": ("safe-ret", "ibpb"), "spectre_bhi": ("on",), "nobp": ("1",),
    "spectre_v2": ("on", "auto", "retpoline", "retpoline,generic", "eibrs", "eibrs,retpoline", "ibrs"),
    "spectre_v2_user": ("on", "auto", "prctl", "prctl,ibpb", "seccomp", "seccomp,ibpb"),
    "spec_store_bypass_disable": ("on", "auto", "prctl", "seccomp"), "ssbd": ("force-on", "kernel"),
}  # fmt: skip
_ONLY_FOR_GUESTS = {"vmscape", "itlb_multihit"}
_SINCE_THE_FIRST = {"meltdown", "spectre_v1", "spectre_v2"}  # every kernel that has the directory has these
_ALWAYS_SO = "Mitigation: __user pointer sanitization"  # what arm64 says of Spectre v1, whatever it was started with
#: What the kernel says where a switch left something open without calling it vulnerable
_HALF = re.compile(r"IBPB: disabled|but not BHB|on VMEXIT only")

Args = list[tuple[str, str | None]]
_BLANKS = dict.fromkeys(range(32), " ")  # to that search every character up to the space ends a word


@dataclass
class Sources:
    """What was given, each as (its name, its content)."""

    cmdline: tuple[str, str] | None = None
    holes: tuple[str, str] | None = None
    modules: tuple[str, str] | None = None
    enforce: tuple[str, str] | None = None
    kubelet: kubelet.Sources | None = None
    machine_configs: Sequence[tuple[str, Sequence[Document]]] = ()


# -- the kernel's command line -----------------------------------------------------------------------------------------


def words(text: str) -> Args:
    """(name, value) of every argument for the kernel, as its parse_args splits them: a space in double quotes does not
    count, ``-`` and ``_`` in a name are the same, and what comes after ``--`` is for the first program."""
    # The kernel looks at bytes: 0xA0 is a space to it, and no other space of Unicode is one.
    line = text.encode("utf-8", "surrogateescape").decode("latin-1")

    def written(value: str) -> str:
        return value.encode("latin-1").decode("utf-8", "replace")

    out: Args = []
    for found in re.finditer(r'(?:"[^"]*(?:"|\Z)|[^ \t-\r\xa0"])+', line):
        word = found.group()
        if word == "--":
            break
        name, given, value = word.partition("=")
        out.append((name.replace("-", "_").strip('"'), written(value.strip('"')) if given else None))
    # And some it looks for itself, before and apart from that
    for word in line.translate(_BLANKS).split(" "):
        name, given, value = word.partition("=")
        one = (name, written(value) if given else None)
        if name in _ANYWHERE and one not in out:
            # Not every kernel looks there: such a one may switch something off, and takes nothing back.
            out.insert(0 if one[1] in _ON.get(name, ()) else len(out), one)
    return out


def _number(value: str | None) -> int | None:
    """As the kernel's kstrtoul with base 0 reads it: None for what it refuses."""
    if value is None or not re.fullmatch(r"\+?(0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})", value, re.ASCII):
        return None
    value = value.lstrip("+")
    if value[:2] in ("0x", "0X"):
        return int(value, 16)
    if value.startswith("0"):
        return int(value, 8) if re.fullmatch(r"[0-7]+", value, re.ASCII) else None
    return int(value)


def _yes(value: str | None) -> int | None:
    """As the kernel's kstrtobool reads it: None for what it refuses. An argument without a value is a yes."""
    if value is None or re.match(r"[yYtTeE1]|[oO][nN]", value):
        return 1
    return 0 if re.match(r"[nNfFdD0]|[oO][fF]", value) else None


def _last(args: Args, *names: tuple[str, Callable[[str | None], int | None]]) -> tuple[int | None, str]:
    """(the value a setting ends with, the argument that gave it). One the kernel cannot read leaves it as it was."""
    held: tuple[int | None, str] = (None, "")
    for name, value in args:
        for wanted, read in names:
            if name == wanted and (number := read(value)) is not None:
                held = (number, _shown(name, value))
    return held


def _holes(name: str, text: str) -> dict[str, str]:
    """What the kernel says of each hole, from `grep -H . /sys/devices/system/cpu/vulnerabilities/*`."""
    held: dict[str, str] = {}
    for line in text.replace("\r\n", "\n").split("\n"):
        path, there, value = line.partition(":")
        key = path.rpartition("/")[2]
        if not line.strip():
            continue
        if not there or "/vulnerabilities/" not in f"/{path}" or not re.fullmatch(r"[a-z0-9_]{1,60}", key, re.ASCII):
            raise NotRead(f"{name} is not what `grep -H . /sys/devices/system/cpu/vulnerabilities/*` prints")
        if held.get(key, value.strip()) != value.strip():
            raise NotRead(f"{name} says two things of {key}: is it from two nodes?")
        held[key] = value.strip()
    if not held.keys() >= _SINCE_THE_FIRST:
        raise NotRead(f"{name} is not whole: every kernel that says anything there says it of Meltdown and Spectre")
    return held


def _open_parts(value: str) -> list[str]:
    """The parts of what the kernel says of a hole that call it open to a program. `SMT vulnerable` is another matter,
    and so is what a virtual machine on the node may do."""
    parts = (p.strip() for p in re.split(r";|, (?=KVM: )", value))
    return [
        p for p in parts if re.search(r"\bvulnerable\b", p, re.IGNORECASE)
        and not re.match(r"SMT |VMX: |KVM: ", p)
    ]  # fmt: skip


def _shown(name: str, value: str | None) -> str:
    return name if value is None else f"{name}={value}"


def _switched_off(args: Args) -> list[tuple[str, tuple[str, ...] | None, bool]]:
    """(the argument as written, the holes it leaves open or None for all of them, whether a later one takes it back)"""
    out: dict[str, tuple[tuple[str, ...] | None, bool]] = {}
    on_again: set[str] = set()
    for name, value in reversed(args):
        files: tuple[str, ...] | None
        if value in _ON.get(name, ()) or (name == "kpti" and _yes(value)):
            on_again.add(name)
        if name == "mitigations":
            parts = (value or "").split(",")
            if parts[0].startswith("off") or {"no_user_kernel", "no_user_user"} & set(parts):
                files = None
            elif "no_guest_host" in parts:  # with it goes what keeps a program from the branch history of the kernel
                files = ("spectre_v2",)
            else:
                continue
        elif name == "kpti":  # a yes or no of its own on arm64
            if _yes(value) != 0:
                continue
            files = ("meltdown",)
        elif name in _SWITCHES:
            off, files = _SWITCHES[name]
            if off is not None and value not in off and "off" not in (value or "").split(","):
                continue
        else:
            continue
        out.setdefault(_shown(name, value), (files, name in on_again))
    return [(word, files, back) for word, (files, back) in reversed(out.items())]


def _for_guests(word: str) -> bool:
    """Whether an argument gives up only what keeps virtual machines apart, as far as its own text goes."""
    parts = set(word.partition("=")[2].split(","))
    return word.startswith("mitigations=auto") and not {"no_user_kernel", "no_user_user"} & parts


def _processor(st: _Report, args: Args | None, holes: dict[str, str] | None, key: str) -> None:
    """The switches for holes of the processor, held to what the kernel says of each hole where that is given."""
    explained: set[str] = set()
    vulnerable = {k for k, v in (holes or {}).items() if k not in _ONLY_FOR_GUESTS and _open_parts(v)}
    for word, files, back in _switched_off(args or []):
        reached: set[str] = set()
        if holes is not None:
            about = {k: v for k, v in holes.items() if k not in _ONLY_FOR_GUESTS and (files is None or k in files)}
            reached = {k for k, v in about.items() if k in vulnerable or (files is not None and _HALF.search(v))}
            unclear = [v for v in about.values() if v not in ("Not affected", _ALWAYS_SO)]
            if not reached and files != () and (not unclear or back or _for_guests(word)):
                st.notes.append(f"{word} is on the kernel's command line and leaves nothing open here: " + (
                    "a later argument takes it back" if back else
                    "it is about virtual machines, and the kernel calls nothing else open" if _for_guests(word) else
                    "this kernel does not know that hole" if not about else
                    "the kernel says that this processor does not have the hole, or that it is closed in any case. On "
                    "another processor it can"))  # fmt: skip
                continue
            if not reached and files != ():
                said = "; ".join(f"{k}: {v}" for k, v in sorted(about.items()) if v != "Not affected")
                st.open(
                    f"{key}:{word}@{kubelet._digest(said)}",
                    f"what {word} leaves open: the kernel calls nothing vulnerable that it is about "
                    f"({said[:300]}). "
                    "Are both files from the same start of the node? If so, look up what the kernel's documentation "
                    "says that value leaves out",
                )
                continue
        elif _for_guests(word):
            st.open(
                f"{key}:{word}",
                f"what {word} leaves open to a program in a pod: on some processors that is Spectre v2 by the branch "
                "history (BHI), and only /sys/devices/system/cpu/vulnerabilities on the node says so",
            )
            continue
        elif back:
            st.notes.append(f"{word} is on the kernel's command line, and a later argument takes it back")
            continue
        explained |= reached
        named = f"The kernel says it is open to: {', '.join(sorted(reached))}. " if reached else (
            "Whether the processor has these holes is not known here. ")  # fmt: skip
        st.find(
            f"{key}:{word}", "high", f"{word} switches off protection against holes of the processor",
            f"{named}A program in one pod can then read memory of the kernel or of other pods, without any right.",
            f"Take {word} out of the kernel's arguments, and start the node again.", _HOLES,
        )  # fmt: skip
    for name, value in args or []:
        if name == "l1tf" and "off" in (value or "").split(","):
            st.notes.append(f"{_shown(name, value)} matters only to virtual machines that run on this node")
    if holes is None:
        return
    if rest := sorted(vulnerable - explained):
        said = "; ".join(f"{k}: {', '.join(_open_parts(holes[k]))}" for k in rest)
        st.find(
            f"{key}:open:{'+'.join(rest)}", "low", f"the kernel has no full protection against {', '.join(rest)}",
            f"It says so itself ({said[:600]}), and none of the arguments that are known here explains it. Mostly the "
            "processor's microcode, the kernel, or the host of a virtual machine is too old for it.",
            "Update the kernel and the microcode. On a virtual machine ask who runs the host, and accept it if it is "
            "theirs to mend.", _HOLES,
        )  # fmt: skip
    if smt := sorted(k for k, v in holes.items() if re.search(r"\bSMT vulnerable\b", v)):
        st.notes.append(
            f"two pods that share a core can still learn from each other ({', '.join(smt)}: SMT vulnerable): only "
            "without hyper-threading they cannot, which mitigations=auto,nosmt asks for"
        )
    if unknown := sorted(k for k, v in holes.items() if v.startswith("Unknown")):
        st.notes.append(f"the kernel cannot tell whether it is open to {', '.join(unknown)}: the host it runs on knows")


_WITHOUT = "What a container that gets out of its own file system may touch on the node is then only up to its user."


def _against_guards(args: Args) -> tuple[list[str], list[str]]:
    """(the arguments that take SELinux away, those that take AppArmor away). ``lsm=`` names every module that starts,
    and ``security=`` switches off the others of SELinux, AppArmor, Smack and TOMOYO."""
    out: dict[str, list[str]] = {"selinux": [], "apparmor": []}
    for number, word in (
        _last(args, ("selinux", lambda v: None if v is None else _number(v))),
        _last(args, ("enforcing", lambda v: None if v is None else _number(v))),
    ):
        if number == 0:
            out["selinux"].append(word)
    number, word = _last(args, ("apparmor", lambda v: None if v is None else _number(v)), ("apparmor.enabled", _yes))
    if number == 0:
        out["apparmor"].append(word)
    weak = {"complain": 0, "unconfined": 0, "enforce": 1, "kill": 1, "user": 1}
    number, word = _last(args, ("apparmor.mode", lambda v: weak.get(v or "")))
    if number == 0:
        out["apparmor"].append(word)
    last = {k: v for k, v in args if v is not None}
    for guard, words_ in out.items():
        if (order := last.get("lsm")) is not None and guard not in order.split(","):
            words_.append(_shown("lsm", order))
        if (major := last.get("security")) is not None and major != guard:
            words_.append(_shown("security", major))
    return out["selinux"], out["apparmor"]


def _modules(name: str, text: str) -> set[str]:
    held = text.strip().split(",")
    if "capability" not in held or not all(re.fullmatch(r"[a-z0-9_]{1,40}", x, re.ASCII) for x in held):
        raise NotRead(f"{name} is not what /sys/kernel/security/lsm says")
    return set(held)


def _enforce(name: str, text: str) -> bool:
    if text.strip() not in ("0", "1"):
        raise NotRead(f"{name} is not what /sys/fs/selinux/enforce says, which is 0 or 1")
    return text.strip() == "1"


def _guards(st: _Report, args: Args, running: set[str] | None, enforces: bool | None) -> None:
    """Whether SELinux or AppArmor is left of what the command line says, held to the modules that run and to whether
    SELinux enforces now."""
    selinux, apparmor = _against_guards(args)
    named = list(dict.fromkeys([*selinux, *apparmor]))
    shown, key = " and ".join(named), "+".join(named)
    fix = f"Take {shown} out of the kernel's arguments, and start the node again."
    if running is None and enforces is not None:
        running = {"selinux"}  # the file is there only where SELinux runs
    if running is None:
        if selinux and apparmor:
            st.find(f"kernel:{key}", "high", f"neither SELinux nor AppArmor holds the containers ({shown})", _WITHOUT,
                    fix, _ARGS)  # fmt: skip
        elif named:
            other = "AppArmor" if selinux else "SELinux"
            st.open(f"kernel:{key}", f"whether {other} runs instead of what {shown} takes away: give what `cat "
                    "/sys/kernel/security/lsm` prints with --security-modules")  # fmt: skip
        return
    if "apparmor" in running and not any(w.startswith("apparmor") for w in apparmor):
        if named:
            st.notes.append(f"{shown} is on the kernel's command line, and AppArmor runs")
        return
    if "selinux" in running and enforces:
        if selinux:
            st.notes.append(f"{shown} is on the kernel's command line, and SELinux enforces now")
        return
    if "selinux" in running and enforces is None and not selinux:
        st.open("kernel:selinux-enforces", "whether SELinux enforces a policy: give what `cat /sys/fs/selinux/enforce` "
                "prints with --selinux-enforce. Where the node has no such file, it has no policy")  # fmt: skip
        return
    st.find(
        f"kernel:{key or 'no-guard'}", "high" if named else "medium",
        f"neither SELinux nor AppArmor holds the containers{f' ({shown})' if named else ''}",
        f"{_WITHOUT} The modules that run are: {', '.join(sorted(running))}."
        + (" SELinux only writes down what it would refuse." if "selinux" in running else ""),
        fix if named else "Switch on the one the node's system is made for.", _ARGS,
    )  # fmt: skip


def _others(st: _Report, args: Args) -> None:
    def find(word: str, severity: str, title: str, detail: str) -> None:
        fix = f"Take {word} out of the kernel's arguments, and start the node again."
        st.find(f"kernel:{word}", severity, title, detail, fix, _ARGS)

    def writable(value: str | None) -> int | None:
        if re.match(r"[nN0]|[oO][fF]", value or ""):  # as kernels up to 5.x read it, by its first letters
            return 0
        return 1 if re.match(r"[yY1]|[oO][nN]|full|noalias", value or "") else None

    number, word = _last(args, ("rodata", writable))
    if number == 0:
        newer = "" if word == "rodata=off" else " Newer kernels take only off for that, and pass over this value."
        find(word, "medium" if newer else "high", "the kernel's own code can be overwritten",
             f"Memory of the kernel that is meant to be read only is not protected.{newer}")  # fmt: skip
    for name, value in dict.fromkeys(args):
        word = _shown(name, value)
        setting = name[7:].replace("/", ".") if name.startswith(("sysctl.", "sysctl/")) else ""
        if name == "audit" and (value or "").lower() in ("0", "off"):
            find(word, "low", "the kernel's audit is switched off until the next start",
                 "What SELinux, AppArmor and seccomp refuse is then not in the audit log, and a tool that reads it "
                 "sees nothing. A later audit=1 does not take that back.")  # fmt: skip
        elif name == "nokaslr" and value is None:
            find(word, "medium", "the kernel lies at the same address on every start",
                 "An attack on a hole of the kernel then needs no second one to find its way.")  # fmt: skip
        elif name.startswith("norandmaps") or (setting == "kernel.randomize_va_space" and _number(value) == 0):
            find(word, "medium", "programs lie at the same addresses on every start",
                 "An attack on a hole of a program then needs no second one to find its way.")  # fmt: skip
        elif name in ("nosmep", "nosmap"):
            find(word, "medium", f"{word} switches off {name[2:].upper()}",
                 "The kernel may then be made to run code or use data of a program. Newer kernels on x86 pass over the "
                 "word; on those it does nothing.")  # fmt: skip
        elif name == "clearcpuid" and value:
            cleared = {str(int(x)) if re.fullmatch(r"[0-9]{1,9}", x, re.ASCII) else x for x in value.split(",")}
            named = {"295": "SMEP", "308": "SMAP"}
            if known := cleared & {"smep", "smap", *named}:
                find(word, "medium", "a protection of the processor is hidden from the kernel",
                     f"clearcpuid takes away {' and '.join(sorted({named.get(x, x.upper()) for x in known}))}. "
                     "The kernel may then be made to run code or use data of a program.")  # fmt: skip
            else:
                st.open(f"kernel:{word}", f"what {word} takes away: it hides features of the processor from the "
                        "kernel, and some of them are protections")  # fmt: skip


def _line(name: str, text: str) -> Args:
    line = text.strip("\n\r")
    if len(line) > _LARGEST or "\0" in line or "\n" in line:
        raise NotRead(f"{name} is not the kernel's command line, which is one line: cat /proc/cmdline")
    args = words(line)
    if not args:
        raise NotRead(f"{name} is empty: the kernel's command line is in /proc/cmdline")
    if (first := args[0][0].rpartition("/")[2]) in ("kubelet", "containerd", "crio"):
        raise NotRead(f"{name} is the command line of {first}, and not the kernel's: cat /proc/cmdline")
    return args


def _kernel(st: _Report, given: Sources) -> None:
    def read(what: str, held: tuple[str, str] | None, reader: Callable[[str, str], Any], ask: str) -> Any:
        if held is None:
            st.open(f"kernel:no-{what}", ask)
            return None
        try:
            return reader(*held)
        except NotRead as exc:
            st.open(f"kernel:{what}@{kubelet._digest(held[1])}", visible(str(exc)))
            return None

    args = read("command-line", given.cmdline, _line, "what the kernel was started with: give what `cat /proc/cmdline` "
                "prints with --kernel-cmdline")  # fmt: skip
    holes = read("holes", given.holes, _holes, "whether the kernel protects against every hole of the processor: give "
                 "what `grep -H . /sys/devices/system/cpu/vulnerabilities/*` prints with "
                 "--vulnerabilities")  # fmt: skip
    running = None
    if given.modules is not None:
        running = read("modules", given.modules, _modules, "")
    enforces = read("enforce", given.enforce, _enforce, "") if given.enforce is not None else None
    if args is not None or running is not None:
        _guards(st, args or [], running, enforces)
    _others(st, args or [])
    _processor(st, args, holes, "kernel")


# -- what a MachineConfig asks for -------------------------------------------------------------------------------------


def machine_configs(files: Sequence[tuple[str, Sequence[Document]]]) -> list[tuple[str, Obj, bool]]:
    """(its name, the object, whether it writes a key twice) of every MachineConfig."""
    out = []
    for _, docs in files:
        for d in docs:
            items = d.data.get("items") if isinstance(d.data, dict) else None
            for o in items if isinstance(items, list) else [d.data]:
                if not isinstance(o, dict) or o.get("kind") != "MachineConfig":
                    continue
                if str(o.get("apiVersion", "")).split("/")[0] != "machineconfiguration.openshift.io":
                    continue
                meta = o.get("metadata")
                name = str(meta.get("name")) if isinstance(meta, dict) else "without a name"
                out.append((name, o, bool(d.duplicate_keys)))
    return out


def _declared(st: _Report, files: Sequence[tuple[str, Sequence[Document]]]) -> None:
    """Each MachineConfig by itself, so that what is accepted for one is not for another. Its nodes run Red Hat's
    CoreOS, which has SELinux and no AppArmor."""
    for name, o, twice in machine_configs(files):
        spec = o.get("spec")
        held = spec.get("kernelArguments") if isinstance(spec, dict) else None
        if twice or not isinstance(spec, dict) or not (held is None or isinstance(held, list)) or not all(
            isinstance(x, str) for x in held or []
        ) or sum(map(len, held or [])) > _LARGEST:  # fmt: skip
            st.open(f"declared:{name}@{kubelet._digest(held)}", f"what kernel arguments MachineConfig {name} asks for: "
                    "it is not in the form the API server gives it out, or too long for a kernel")  # fmt: skip
            continue
        args = words(" ".join(held or []))
        own = _Report()
        if selinux := _against_guards(args)[0]:
            shown = " and ".join(selinux)
            own.find(f"kernel:{'+'.join(selinux)}", "high", f"SELinux does not hold the containers ({shown})",
                     _WITHOUT, f"Take {shown} out of the kernel's arguments, and start the node again.",
                     _ARGS)  # fmt: skip
        _others(own, args)
        _processor(own, args, None, "kernel")
        for f in own.findings:
            fix = f["fix"].replace("the kernel's arguments, and start the node again", "its spec.kernelArguments")
            detail = f"MachineConfig {name} asks for that on every node of its pool. {f['detail']}"
            st.find(
                f"declared:{name}{f['key'].removeprefix('kernel')}", f["severity"], f["title"], detail, fix, f["source"]
            )
        for u in own.unsettled:
            st.open(f"declared:{name}{u['key'].removeprefix('kernel')}", f"MachineConfig {name}: {u['what']}")
        st.notes += [f"MachineConfig {name}: {n}" for n in own.notes]


# -- what is set aside for the node itself -----------------------------------------------------------------------------


def _amount(held: Any, key: str, what: str) -> bool:
    """Whether some of it is set aside: an absent one, and one of 0, is none."""
    if held is None:
        return False
    if not isinstance(held, dict):
        raise NotRead(f"{what} is no list of amounts")
    if (value := held.get(key)) is None:
        return False
    try:
        return parse_quantity(value) > 0
    except (ValueError, TypeError, ArithmeticError) as exc:
        raise NotRead(f"{what}.{key} is {str(value)[:40]!r}, which is no amount") from exc


def _gone(value: Any, signal: str) -> bool:
    """Whether the kubelet does not evict at this value: an absent one, and 0% or 100%."""
    if value is None or value in ("0%", "100%"):
        return True
    if not isinstance(value, str | int):
        raise NotRead(f"evictionHard has a value for {signal} that is no amount")
    if percent := re.fullmatch(r"([0-9]*\.?[0-9]*)%", str(value), re.ASCII):
        try:
            return float(percent[1]) == 0
        except ValueError as exc:
            raise NotRead(f"evictionHard has a value for {signal} that is no amount") from exc
    return not _amount({signal: value}, signal, "evictionHard")


def _reserve(st: _Report, given: kubelet.Sources) -> None:
    try:
        get, when = _kubelet_settings(given)
    except NotRead as exc:
        st.open(f"node:kubelet@{_whole(given)}", f"whether the pods can starve the node: {visible(str(exc))}")
        return
    pods = "The kubelet, the runtime and sshd then compete with the pods"

    def limited() -> bool:
        enforced = get("enforceNodeAllocatable")
        if enforced is not None and not isinstance(enforced, list):
            raise NotRead("enforceNodeAllocatable is no list")
        return (enforced is None or "pods" in enforced) and get("cgroupsPerQOS") is not False

    def reserved(key: str) -> bool:
        return any([_amount(get(n), key, n) for n in ("systemReserved", "kubeReserved")])  # noqa: C419  # both are read

    def memory() -> None:
        if not limited():
            st.find(
                "node:no-limit", "medium", "nothing limits what all pods together take of the node",
                f"enforceNodeAllocatable does not name pods, or cgroupsPerQOS is false{when}. {pods} for memory and "
                "process numbers, and what is set aside for the node is only a number the scheduler counts with.",
                "Leave enforceNodeAllocatable at [pods], and cgroupsPerQOS at true.", _RESERVE,
            )  # fmt: skip
        elif not reserved("memory"):
            st.find(
                "node:memory", "medium", "no memory is set aside for the node itself",
                f"Neither systemReserved nor kubeReserved names memory{when}. {pods}, and the node can stop answering "
                "before the kubelet has evicted anything.",
                "Set memory in systemReserved or kubeReserved.", _RESERVE,
            )  # fmt: skip

    def eviction() -> None:
        hard = get("evictionHard")
        if hard is not None and not isinstance(hard, dict):
            raise NotRead("evictionHard is no list of amounts")
        if hard is None:
            return
        merged = get("mergeDefaultEvictionSettings") is True
        off = [s for s in ("memory.available", "nodefs.available")
               if not (merged and s not in hard) and _gone(hard.get(s), s)]  # fmt: skip
        if off:
            st.find(
                f"node:evict:{'+'.join(off)}", "medium", f"the kubelet does not evict when {' or '.join(off)} is low",
                f"evictionHard leaves it out or sets it to 0%{when}. A list that names some signals switches the "
                "others off, unless mergeDefaultEvictionSettings is true.",
                "Name memory.available and nodefs.available in evictionHard, or leave it out.", _EVICT,
            )  # fmt: skip

    def processes() -> None:
        limit = get("podPidsLimit")
        if isinstance(limit, bool) or not (limit is None or isinstance(limit, int)):
            raise NotRead("podPidsLimit is no number")
        if limit is not None and limit > 0:
            return
        if limited() and reserved("pid"):
            st.notes.append("podPidsLimit is not set: one pod can take the process numbers of all other pods, and not "
                            "those set aside for the node")  # fmt: skip
            return
        st.find(
            "node:processes", "medium", "one pod can take every process number of the node",
            f"podPidsLimit is not set and no pid is set aside{when}. A pod that starts processes without end stops all "
            "others, and nobody can sign in to the node any more.",
            "Set podPidsLimit (OpenShift uses 4096), and pid in systemReserved or kubeReserved.", _PIDS,
        )  # fmt: skip

    # Each by itself: one that is not known does not hide the others.
    for key, what, judge in (
        ("memory", "whether memory is set aside for the node", memory),
        ("evict", "whether the kubelet evicts in time", eviction),
        ("processes", "whether one pod can take every process number", processes),
    ):
        try:
            judge()
        except NotRead as exc:
            st.open(f"node:{key}@{_whole(given)}", f"{what}: {visible(str(exc))}")


def _whole(given: kubelet.Sources) -> str:
    """A digest of all that was given of the kubelet: what is accepted as unknown is accepted for these files only."""
    held = [given.cmdline, *([d.data for d in s[1]] for s in (given.config, given.running) if s)]
    return kubelet._digest([*held, [(n, docs and [d.data for d in docs]) for n, docs in given.dropins or ()]])


def _kubelet_settings(given: kubelet.Sources) -> tuple[Callable[[str], Any], str]:
    """(how to look one up, where they are from): from the running kubelet where that is given."""
    if given.running is not None:
        try:
            o, live = nodes._settings(given.running[1])
        except nodes._Unreadable as exc:
            raise NotRead(str(exc)) from exc
        if not live:
            raise NotRead(f"{given.running[0]} is not the answer of /configz, which starts with kubeletconfig")
        # Its answer has every default in it and leaves out what is empty: a list that is not there is an empty one.
        empty: Obj = {"enforceNodeAllocatable": [], "evictionHard": {}}
        return (lambda name: empty.get(name) if o.get(name) is None else o[name]), " in the running kubelet"
    held, whole, why = kubelet.added_up(given)

    def look(name: str) -> Any:
        found = held.get((name,))
        # Where a source is missing or was not read, only a flag settles a setting: it comes last.
        if not (whole and (found is None or found.known)) and not (
            found is not None and found.known and found.source.startswith("--")
        ):
            raise NotRead(f"{name} is not known: {'; '.join(why)[:600]}")
        return found.value if found is not None else None

    return look, ", by the kubelet's files and flags"


# -- the report --------------------------------------------------------------------------------------------------------


def report(given: Sources, accepted: Iterable[str] = ()) -> Obj:
    st = _Report()
    if given.cmdline is not None or given.holes is not None or given.modules is not None or given.enforce:
        _kernel(st, given)
    elif not given.machine_configs:
        st.notes.append("not looked at, as no file for it was given: the kernel's command line and the processor's "
                        "holes")  # fmt: skip
    if given.kubelet is not None:
        _reserve(st, given.kubelet)
    elif not given.machine_configs:
        st.notes.append("not looked at, as no file for it was given: whether the pods can starve the node")
    _declared(st, given.machine_configs)
    return settled(st, accepted, _LIMITS)
