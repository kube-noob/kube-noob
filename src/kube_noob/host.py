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
    "It says what the files given say. That they are from the node, and from its last start, is up to you.",
    "Of the kernel's command line it judges the switches for holes of the processor, SELinux, AppArmor, auditing, "
    "address randomization, write protection of the kernel, SMEP and SMAP. Any other argument is not judged.",
    "What a MachineConfig asks for is not what a node does: a node may have arguments of its own from its "
    "installation, and the ones of a pool count after the node was started again.",
    "Whether an amount set aside is enough is not judged, only that there is one.",
    "Holes of the processor that matter only to virtual machines (VMScape, iTLB multihit) are left out.",
]

#: The switches for holes of the processor: the argument -> (what it switches off, the files under
#: /sys/devices/system/cpu/vulnerabilities that say so). With `None` the argument alone does it, otherwise one of its
#: values does.
_SWITCHES: dict[str, tuple[str | None, tuple[str, ...]]] = {
    "nopti": (None, ("meltdown",)), "pti": ("off", ("meltdown",)),
    "nospectre_v1": (None, ("spectre_v1",)), "nospectre_v2": (None, ("spectre_v2",)),
    "nospectre_bhb": (None, ("spectre_v2",)), "spectre_v2": ("off", ("spectre_v2",)),
    "spectre_v2_user": ("off", ("spectre_v2",)), "spectre_bhi": ("off", ("spectre_v2",)),
    "nospec_store_bypass_disable": (None, ("spec_store_bypass",)),
    "spec_store_bypass_disable": ("off", ("spec_store_bypass",)), "ssbd": ("force-off", ("spec_store_bypass",)),
    "l1tf": ("off", ("l1tf",)), "mds": ("off", ("mds",)), "tsx_async_abort": ("off", ("tsx_async_abort",)),
    "mmio_stale_data": ("off", ("mmio_stale_data",)), "retbleed": ("off", ("retbleed",)),
    "reg_file_data_sampling": ("off", ("reg_file_data_sampling",)),
    "gather_data_sampling": ("off", ("gather_data_sampling",)), "srbds": ("off", ("srbds",)),
    "indirect_target_selection": ("off", ("indirect_target_selection",)), "tsa": ("off", ("tsa",)),
    "spec_rstack_overflow": ("off", ("spec_rstack_overflow",)),
}  # fmt: skip
_ONLY_FOR_GUESTS = {"vmscape", "itlb_multihit"}
_SINCE_THE_FIRST = {"meltdown", "spectre_v1", "spectre_v2"}  # every kernel that has the directory has these
#: One part of what the kernel says of a hole, when that part is open. "SMT vulnerable" is another matter: a note.
_OPEN = re.compile(r"(?:[A-Za-z0-9 _-]{1,40}: )?Vulnerable\b")


@dataclass
class Sources:
    """What was given, each as (its name, its content)."""

    cmdline: tuple[str, str] | None = None
    holes: tuple[str, str] | None = None
    kubelet: kubelet.Sources | None = None
    machine_configs: Sequence[tuple[str, Sequence[Document]]] = ()


# -- the kernel's command line -----------------------------------------------------------------------------------------


def words(text: str) -> list[tuple[str, str | None]]:
    """(name, value) of every argument for the kernel, as its parse_args splits them: a space in double quotes does not
    count, ``-`` and ``_`` in a name are the same, and what comes after ``--`` is for the first program."""
    out: list[tuple[str, str | None]] = []
    for found in re.finditer(r'(?:"[^"]*(?:"|\Z)|[^\s"])+', text):
        word = found.group()
        if word == "--":
            break
        name, given, value = word.partition("=")
        out.append((name.replace("-", "_").strip('"'), value.strip('"') if given else None))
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
    return [p.strip() for p in value.split(";") if _OPEN.match(p.strip())]


def _shown(name: str, value: str | None) -> str:
    return name if value is None else f"{name}={value}"


def _switched_off(args: Sequence[tuple[str, str | None]]) -> list[tuple[str, tuple[str, ...] | None]]:
    """(the argument as written, the holes it leaves open; None for all of them). Of one that is there twice the last
    counts."""
    last = dict(args)
    out: list[tuple[str, tuple[str, ...] | None]] = []
    # `kpti` is a yes or no of its own on arm64
    if (value := last.get("kpti")) is not None and re.match(r"[nN0]|[oO][fF]", value):
        out.append((_shown("kpti", value), ("meltdown",)))
    if value := last.get("mitigations"):
        parts = value.split(",")
        if parts[0] == "off" or {"no_user_kernel", "no_user_user"} & set(parts):
            out.append((_shown("mitigations", value), None))
    for name, (off, files) in _SWITCHES.items():
        if name in last and (off is None or off in (last[name] or "").split(",")):
            out.append((_shown(name, last[name]), files))
    return out


def _processor(
    st: _Report, args: Sequence[tuple[str, str | None]] | None, holes: dict[str, str] | None, key: str, where: str
) -> None:
    """The switches for holes of the processor, held to what the kernel says of each hole where that is given."""
    explained: set[str] = set()
    vulnerable = {k for k, v in (holes or {}).items() if k not in _ONLY_FOR_GUESTS and _open_parts(v)}
    for word, files in _switched_off(args or ()):
        reached = vulnerable if files is None else vulnerable & set(files)
        if holes is not None and not reached:
            known = files is None or set(files) & holes.keys()
            st.notes.append(
                f"{word} is on the kernel's command line and leaves nothing open here: "
                + ("the kernel says so of this processor. " if known else "this kernel does not know that hole. ")
                + "On another processor, or with another kernel, it can"
            )
            continue
        explained |= reached
        named = f"The kernel says it is open to: {', '.join(sorted(reached))}. " if reached else (
            "Whether the processor has these holes is not known here (--vulnerabilities says). ")  # fmt: skip
        st.find(
            f"{key}:{word}", "high", f"{word} switches off protection against holes of the processor{where}",
            f"{named}A program in one pod can then read memory of the kernel or of other pods, without any right.",
            f"Take {word} out of the kernel's arguments, and start the node again.", _HOLES,
        )  # fmt: skip
    if holes is None:
        return
    if rest := sorted(vulnerable - explained):
        said = "; ".join(f"{k}: {', '.join(_open_parts(holes[k]))}" for k in rest)
        st.find(
            f"{key}:open:{'+'.join(rest)}", "low", f"the kernel has no full protection against {', '.join(rest)}",
            f"It says so itself ({said[:600]}), and " + (
                "nothing on its command line asks for that. " if args is not None else
                "whether something on its command line asks for that is not known here. ")
            + "The processor's microcode or the host of a virtual machine is then too old for it, or the kernel is.",
            "Update the kernel and the microcode. On a virtual machine ask who runs the host.", _HOLES,
        )  # fmt: skip
    if smt := sorted(k for k, v in holes.items() if re.search(r"\bSMT vulnerable\b", v)):
        st.notes.append(
            f"two pods that share a core can still learn from each other ({', '.join(smt)}: SMT vulnerable): only "
            "without hyper-threading they cannot, which mitigations=auto,nosmt asks for"
        )
    if unknown := sorted(k for k, v in holes.items() if v.startswith("Unknown")):
        st.notes.append(f"the kernel cannot tell whether it is open to {', '.join(unknown)}: the host it runs on knows")


def _guards(st: _Report, args: Sequence[tuple[str, str | None]], key: str, where: str) -> None:
    last = dict(args)

    def find(word: str, severity: str, title: str, detail: str) -> None:
        fix = f"Take {word} out of the kernel's arguments, and start the node again."
        st.find(f"{key}:{word}", severity, f"{title}{where}", detail, fix, _ARGS)

    order = last.get("lsm")
    modules = {m.strip() for m in order.split(",")} if order is not None else None
    major = last.get("security") if modules is None else None
    selinux_off = _number(last.get("selinux")) == 0
    apparmor_off = _number(last.get("apparmor")) == 0
    # The arguments themselves say that the other one is on
    selinux_on = not selinux_off and (_number(last.get("selinux")) == 1 or major == "selinux" or
                                      "selinux" in (modules or ()))  # fmt: skip
    apparmor_on = not apparmor_off and (_number(last.get("apparmor")) == 1 or major == "apparmor" or
                                        "apparmor" in (modules or ()))  # fmt: skip
    without = "What a container that gets out of its own file system may touch on the node is then only up to its user."
    if selinux_off and not apparmor_on:
        find(_shown("selinux", last["selinux"]), "high", "SELinux is switched off", without)
    elif (_number(last.get("enforcing")) == 0) and not selinux_off and not apparmor_on:
        find(
            _shown("enforcing", last["enforcing"]), "high", "SELinux only writes down what it would refuse",
            f"The node starts permissive, whatever /etc/selinux/config says. {without} `getenforce` says how it is "
            "now.",
        )  # fmt: skip
    if apparmor_off and not selinux_on:
        find(_shown("apparmor", last["apparmor"]), "medium", "AppArmor is switched off",
             f"The runtime's own profile and the ones pods ask for do nothing. {without}")  # fmt: skip
    if modules is not None and not modules & {"selinux", "apparmor"}:
        find(_shown("lsm", order), "high", "neither SELinux nor AppArmor is started",
             f"lsm= names every security module that starts, and neither of them is in it. {without}")  # fmt: skip
    if major == "none":
        find("security=none", "high", "neither SELinux nor AppArmor is started", without)
    if (audit := (last.get("audit") or "").lower()) in ("0", "off"):
        find(_shown("audit", last["audit"]), "low", "the kernel's audit is switched off until the next start",
             f"audit={audit}: what SELinux, AppArmor and seccomp refuse is then not in the audit log, and a tool that "
             "reads it sees nothing.")  # fmt: skip
    if "nokaslr" in last:
        find("nokaslr", "medium", "the kernel lies at the same address on every start",
             "An attack on a hole of the kernel then needs no second one to find its way.")  # fmt: skip
    if "norandmaps" in last:
        find("norandmaps", "medium", "programs lie at the same addresses on every start",
             "An attack on a hole of a program then needs no second one to find its way.")  # fmt: skip
    if last.get("rodata") == "off":
        find("rodata=off", "high", "the kernel's own code can be overwritten",
             "Memory of the kernel that is meant to be read only is not protected.")  # fmt: skip
    cleared = {x.strip().lower() for v in [last.get("clearcpuid")] if v for x in v.split(",")}
    for word, bits, what in (
        ("nosmep", {"smep", "295"}, "SMEP: the kernel may be made to run code of a program"),
        ("nosmap", {"smap", "308"}, "SMAP: the kernel may be made to use data of a program"),
    ):
        if word in last:
            find(word, "medium", f"{word} switches off {word[2:].upper()}",
                 f"Without {what}. Newer kernels on x86 pass over the word; on those it does nothing.")  # fmt: skip
        if cleared & bits:
            find(f"clearcpuid={last['clearcpuid']}", "medium", f"clearcpuid switches off {word[2:].upper()}",
                 f"Without {what}.")  # fmt: skip


def _kernel(st: _Report, given: Sources) -> None:
    args: list[tuple[str, str | None]] | None = None
    if given.cmdline is not None:
        name, text = given.cmdline
        line = text.strip("\n\r")
        if len(line) > _LARGEST or "\0" in line or "\n" in line:
            raise NotRead(f"{name} is not the kernel's command line, which is one line: cat /proc/cmdline")
        args = words(line)
        first = args[0][0].rpartition("/")[2] if args else ""
        if not args:
            raise NotRead(f"{name} is empty: the kernel's command line is in /proc/cmdline")
        if first in ("kubelet", "containerd", "crio"):
            raise NotRead(f"{name} is the command line of {first}, and not the kernel's: cat /proc/cmdline")
    if given.holes is not None:
        try:
            holes = _holes(*given.holes)
        except NotRead:
            if args is not None:  # the arguments are judged all the same
                _guards(st, args, "kernel", "")
                _processor(st, args, None, "kernel", "")
            raise
    else:
        holes = None
    if args is not None:
        _guards(st, args, "kernel", "")
    _processor(st, args, holes, "kernel", "")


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
    rows: dict[str, tuple[Obj, list[str]]] = {}
    for name, o, twice in machine_configs(files):
        spec = o.get("spec")
        held = spec.get("kernelArguments") if isinstance(spec, dict) else None
        if twice or not isinstance(spec, dict) or not (held is None or isinstance(held, list)):
            st.open(f"declared:shape:{name}", f"what kernel arguments MachineConfig {name} asks for: it is not in the "
                    "form the API server gives it out")  # fmt: skip
            continue
        if not all(isinstance(x, str) for x in held or []):
            st.open(f"declared:shape:{name}", f"what kernel arguments MachineConfig {name} asks for: one is no text")
            continue
        args = words(" ".join(held or []))
        own = _Report()
        _guards(own, args, "declared", "")
        _processor(own, args, None, "declared", "")
        for f in own.findings:
            rows.setdefault(f["key"], (f, []))[1].append(name)
    for f, names in rows.values():
        who = f"MachineConfig {', '.join(sorted(set(names))[:5])}" + (" and more" if len(set(names)) > 5 else "")
        fix = f["fix"].replace("the kernel's arguments, and start the node again", "its spec.kernelArguments")
        detail = f"{who} asks for that on every node of its pool. {f['detail']}"
        st.find(f["key"], f["severity"], f["title"], detail, fix, f["source"])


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


def _reserve(st: _Report, given: kubelet.Sources) -> None:
    held, when = _kubelet_settings(given)

    def get(name: str) -> Any:
        return held((name,))

    enforced = get("enforceNodeAllocatable")
    if enforced is not None and not isinstance(enforced, list):
        raise NotRead("enforceNodeAllocatable is no list")
    limited = (enforced is None or "pods" in enforced) and get("cgroupsPerQOS") is not False
    both = {n: get(n) for n in ("systemReserved", "kubeReserved")}
    memory = any(_amount(v, "memory", n) for n, v in both.items())
    numbers = any(_amount(v, "pid", n) for n, v in both.items())
    evict = get("evictionHard")
    if evict is not None and not isinstance(evict, dict):
        raise NotRead("evictionHard is no list of amounts")
    whole_default = evict is None or get("mergeDefaultEvictionSettings") is True
    off = [
        s for s in ("memory.available", "nodefs.available")
        if (evict or {}).get(s, None if not whole_default else "default") in (None, "", "0%", "100%")
    ]  # fmt: skip
    pods = "The kubelet, the runtime and sshd then compete with the pods"
    if not limited:
        st.find(
            "host:no-limit", "medium", "nothing limits what all pods together take of the node",
            f"enforceNodeAllocatable does not name pods, or cgroupsPerQOS is false{when}. {pods} for memory and "
            "process numbers, and what is set aside for the node is only a number the scheduler counts with.",
            "Leave enforceNodeAllocatable at [pods], and cgroupsPerQOS at true.", _RESERVE,
        )  # fmt: skip
    elif not memory:
        st.find(
            "host:memory", "medium", "no memory is set aside for the node itself",
            f"Neither systemReserved nor kubeReserved names memory{when}. {pods}, and the node can stop answering "
            "before the kubelet has evicted anything.",
            "Set memory in systemReserved or kubeReserved.", _RESERVE,
        )  # fmt: skip
    if off:
        st.find(
            f"host:evict:{'+'.join(off)}", "medium", f"the kubelet does not evict when {' or '.join(off)} is low",
            f"evictionHard leaves it out or sets it to 0%{when}. A list that names some signals switches the "
            "others off, unless mergeDefaultEvictionSettings is true.",
            "Name memory.available and nodefs.available in evictionHard, or leave it out.", _EVICT,
        )  # fmt: skip
    limit = get("podPidsLimit")
    if isinstance(limit, bool) or not (limit is None or isinstance(limit, int)):
        raise NotRead("podPidsLimit is no number")
    if limit is None or limit <= 0:
        if numbers and limited:
            st.notes.append("podPidsLimit is not set: one pod can take the process numbers of all other pods, and not "
                            "those set aside for the node")  # fmt: skip
        else:
            st.find(
                "host:processes", "medium", "one pod can take every process number of the node",
                f"podPidsLimit is not set and no pid is set aside{when}. A pod that starts processes without end "
                "stops all others, and nobody can sign in to the node any more.",
                "Set podPidsLimit (OpenShift uses 4096), and pid in systemReserved or kubeReserved.", _PIDS,
            )  # fmt: skip


def _kubelet_settings(given: kubelet.Sources) -> tuple[Callable[[tuple[str, ...]], Any], str]:
    """(how to look one up, where they are from): from the running kubelet where that is given."""
    if given.running is not None:
        try:
            o, live = nodes._settings(given.running[1])
        except nodes._Unreadable as exc:
            raise NotRead(str(exc)) from exc
        if not live:
            raise NotRead(f"{given.running[0]} is not the answer of /configz, which starts with kubeletconfig")
        return (lambda path: kubelet._at(o, *path)), " in the running kubelet"
    held, whole, why = kubelet.added_up(given)

    def look(path: tuple[str, ...]) -> Any:
        found = held.get(path)
        if not (found.known if found is not None else whole):
            raise NotRead(f"{path[0]} is not known: {'; '.join(why)[:600]}")
        return found.value if found is not None else None

    return look, ", by the kubelet's files and flags"


# -- the report --------------------------------------------------------------------------------------------------------


def report(given: Sources, accepted: Iterable[str] = ()) -> Obj:
    st = _Report()
    parts: list[tuple[str, bool, Callable[[], None], str]] = [
        ("kernel", given.cmdline is not None or given.holes is not None, lambda: _kernel(st, given),
         "the kernel's command line and the processor's holes"),
        ("reserve", given.kubelet is not None, lambda: _reserve(st, given.kubelet or kubelet.Sources()),
         "whether the pods can starve the node"),
    ]  # fmt: skip
    for key, there, judge, what in parts:
        if not there:
            if not given.machine_configs:
                st.notes.append(f"not looked at, as no file for it was given: {what}")
            continue
        try:
            judge()
        except NotRead as exc:
            st.open(f"{key}:{kubelet._digest(str(exc))}", f"{what}: {visible(str(exc))}")
    if given.cmdline is None and given.holes is not None:
        st.notes.append("the kernel's command line was not given: --kernel-cmdline")
    if given.cmdline is not None and given.holes is None:
        st.open("kernel:holes", "whether the kernel protects against every hole of the processor: give what `grep -H . "
                "/sys/devices/system/cpu/vulnerabilities/*` prints with --vulnerabilities")  # fmt: skip
    _declared(st, given.machine_configs)
    return settled(st, accepted, _LIMITS)
