"""``kube-noob posture applied``: what a manifest asks for, against what the kernel applies (G634).

A manifest is a request. Between it and a running process are the kubelet, the container runtime, its configuration, a
hook or two and the kernel of that node, and each may give less, or more, without an error anywhere. A scanner reads
the request. This reads the other end: what the kernel holds for each process of each container, collected on the node
by a short script that only reads (``--script`` prints it), and compares the two container by container.

Containers are matched by the runtime's id, which is in the pod's status and in the path of the process's cgroup. No
name is guessed. What was collected is data from a machine that may be somebody else's by now: a node whose kernel was
taken can print what it likes, and the limits say so.

The rules that decide, each a fact of the kernel (capabilities(7), seccomp(2), prctl(2) PR_SET_NO_NEW_PRIVS):

- a seccomp filter, no_new_privs and a bounding set are inherited, and can be made stricter and never laxer. The
  runtime starts every process of a container (``kubectl exec`` and probes too) with the settings of its spec. So a
  process with less than the spec gives was not started by the container. The first process is no measure by itself: a
  program may make itself stricter after it started others.
- a process that is not root holds a capability only where it is ambient or the program's file grants it. Kubernetes
  sets no ambient ones, so ``capabilities.add`` alone gives a non-root process nothing.
- in a user namespace of its own a process holds every capability, over that namespace only. Those are left out.
"""

from __future__ import annotations

import re
import shlex
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from importlib import resources
from typing import Any

from kube_noob.audit.quantity import parse_quantity
from kube_noob.yamlio import Document

Obj = dict[str, Any]
FORMAT = "kube-noob-node-evidence\t1"
MAX_BYTES = 64 * 1024 * 1024
#: capabilities(7), in the kernel's order: include/uapi/linux/capability.h
CAPS = str.split(
    "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE "
    "NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN "
    "SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE "
    "MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE"
)
#: What containerd gives a container that asks for nothing (pkg/oci/spec.go, v2.2.0). CRI-O gives nine of these.
DEFAULT_CAPS = frozenset(
    str.split(
        "CHOWN DAC_OVERRIDE FSETID FOWNER MKNOD NET_RAW SETGID SETUID SETFCAP SETPCAP NET_BIND_SERVICE SYS_CHROOT KILL "
        "AUDIT_WRITE"
    )
)
_ID = re.compile(r"[0-9a-f]{64}")
_CONTAINER_ID = re.compile(r"[a-z0-9.-]{1,40}://([0-9a-f]{64})\Z")
_NUMBER = re.compile(r"\d{1,20}\Z", re.ASCII)
_HEX = re.compile(r"[0-9a-f]{1,16}\Z")
_SPACES = ("mnt", "pid", "net", "ipc", "uts", "user")
#: The runtime's own program for the moment between joining a container and becoming the one it was asked to start.
_STARTING = ("runc", "crun", "youki", "conmon", "containerd-shim")
#: Handlers of a RuntimeClass whose containers are processes of the node's own kernel.
_ON_THE_NODE = {"runc", "crun", "nvidia", "nvidia-cdi", "nvidia-legacy", "youki"}
_PODS = "kubepods"  # in the cgroup of every pod, whichever of the two drivers the kubelet uses
_APPARMOR = "container.apparmor.security.beta.kubernetes.io/"
_PAGES = (4096, 65536)  # the kernel rounds a limit down to whole pages

_LIMITS = [
    "It is what the node said when the script ran. Whoever holds the node's kernel can make it say anything: this "
    "finds settings that did not arrive and processes that do not belong, and does not prove that a node is clean.",
    "It says that a seccomp filter or a profile is on, and not what is in it.",
    "A container that was not running then is not in it, init containers that are done among them.",
]


# -- what the node said ------------------------------------------------------------------------------------------


@dataclass
class Process:
    pid: int
    path: str
    name: str = ""
    started: int = 0
    uid: tuple[int, ...] = ()
    gid: tuple[int, ...] = ()
    groups: frozenset[int] = frozenset()
    inner: int = 0
    caps: dict[str, int] = field(default_factory=dict)
    no_new_privs: int | None = None
    seccomp: int | None = None
    label: str = ""
    spaces: dict[str, str] = field(default_factory=dict)

    @property
    def whole(self) -> bool:
        return bool(self.uid and self.gid and self.spaces and {"Prm", "Eff", "Bnd"} <= set(self.caps))


@dataclass
class Evidence:
    where: str
    facts: dict[str, str] = field(default_factory=dict)
    spaces: dict[str, str] = field(default_factory=dict)
    processes: list[Process] = field(default_factory=list)
    #: user namespace -> (inside, outside, how many)
    maps: dict[str, list[tuple[int, int, int]]] = field(default_factory=lambda: defaultdict(list))
    #: mount namespace -> mount point -> options; the last mount on a point is the one that is seen
    mounts: dict[str, dict[str, frozenset[str]]] = field(default_factory=lambda: defaultdict(dict))
    #: container id -> file -> value
    limits: dict[str, dict[str, str]] = field(default_factory=lambda: defaultdict(dict))
    broken: list[str] = field(default_factory=list)


class NotEvidence(ValueError):
    """The text is not what the script prints."""


def script() -> str:
    return resources.files("kube_noob").joinpath("data", "node-evidence.sh").read_text(encoding="utf-8")


def _numbers(text: str) -> tuple[int, ...]:
    parts = text.split()
    return tuple(int(p) for p in parts) if all(_NUMBER.match(p) for p in parts) else ()


def _unescaped(point: str) -> str:
    """A mount point as the kernel writes it: a space, a tab, a new line and a backslash are octal."""
    return re.sub(r"\\(011|012|040|134)", lambda m: chr(int(m.group(1), 8)), point)


def read(where: str, text: str) -> Evidence:
    """One node's evidence. What is cut short or damaged is said, and a process that ended half way is left out."""
    if len(text) > MAX_BYTES:
        raise NotEvidence(f"{where} is larger than {MAX_BYTES // 1024 // 1024} MiB")
    if not text.strip():
        raise NotEvidence(f"{where} is empty: the script did not run, or its output did not arrive")
    lines = text.replace("\r\n", "\n").split("\n")
    # `kubectl debug` and `oc debug` may say a line of their own first.
    start = next((i for i, line in enumerate(lines[:50]) if line == FORMAT), None)
    if start is None:
        raise NotEvidence(f"{where} is not the output of this version's script (kube-noob posture applied --script)")
    out = Evidence(where)
    now: Process | None = None
    ended, said = 0, None
    for line in lines[start + 1 :]:
        kind, _, rest = line.partition("\t")
        if kind == "node":
            name, _, value = rest.partition("\t")
            if name == "namespaces":
                out.spaces = _spaces(value)
            else:
                out.facts[name] = value.strip()
        elif kind == "process":
            pid, _, path = rest.partition("\t")
            now = Process(int(pid), path) if _NUMBER.match(pid) else None
        elif kind == "end":
            ended += 1
            if now is not None and now.whole:
                out.processes.append(now)
            now = None
        elif kind == "uidmap":
            space, _, held = rest.partition("\t")
            if len(row := _numbers(held)) == 3:
                out.maps[space].append((row[0], row[1], row[2]))
        elif kind == "mount":
            parts = rest.split("\t")
            if len(parts) == 3:
                out.mounts[parts[0]][_unescaped(parts[1])] = frozenset(parts[2].split(","))
        elif kind == "limit":
            parts = rest.split("\t")
            if len(parts) == 3 and (m := _ID.search(parts[0])):
                out.limits[m.group()][parts[1]] = parts[2].strip()
        elif kind == "done":
            said = rest
        elif now is not None:
            _of_process(now, kind, rest)
    if said is None or said.strip() != str(ended):
        out.broken.append("it is cut short: its last line is missing or counts other processes")
    return out


def _spaces(text: str) -> dict[str, str]:
    parts = text.split()
    return dict(zip(_SPACES, parts, strict=True)) if len(parts) == len(_SPACES) else {}


def _of_process(p: Process, kind: str, rest: str) -> None:
    if kind == "label":
        p.label = rest.strip()
    elif kind == "started":
        p.started = int(rest) if _NUMBER.match(rest) else 0
    elif kind == "namespaces":
        p.spaces = _spaces(rest)
    elif kind == "status":
        key, _, value = rest.partition(":")
        value = value.strip()
        numbers = _numbers(value)
        if key == "Name":
            p.name = value
        elif key == "Uid":
            p.uid = numbers
        elif key == "Gid":
            p.gid = numbers
        elif key == "Groups":
            p.groups = frozenset(numbers)
        elif key == "NSpid":
            p.inner = numbers[-1] if numbers else 0
        elif key.startswith("Cap") and _HEX.match(value):
            p.caps[key[3:]] = int(value, 16)
        elif key == "NoNewPrivs":
            p.no_new_privs = numbers[0] if numbers else None
        elif key == "Seccomp":
            p.seccomp = numbers[0] if numbers else None


# -- what the manifest asked for ---------------------------------------------------------------------------------


@dataclass
class Container:
    namespace: str
    pod: str
    owner: str
    name: str
    ident: str
    node: str
    spec: Obj
    pod_spec: Obj
    status: Obj
    annotations: Obj
    resizing: bool

    def asks(self, key: str) -> Any:
        """A security setting: the container's own, else the pod's for those a pod has."""
        own = _dict(self.spec.get("securityContext")).get(key)
        if own is not None or key not in _POD_WIDE:
            return own
        return _dict(self.pod_spec.get("securityContext")).get(key)

    @property
    def privileged(self) -> bool:
        return self.asks("privileged") is True


_POD_WIDE = {"runAsUser", "runAsGroup", "runAsNonRoot", "seccompProfile", "seLinuxOptions", "appArmorProfile"}


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _list(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _owner(meta: Obj) -> str:
    """What made the pod, so that the copies of one workload are one finding."""
    for ref in _list(meta.get("ownerReferences")):
        if ref.get("controller") is True:
            name, kind = str(ref.get("name")), str(ref.get("kind"))
            tail = _dict(meta.get("labels")).get("pod-template-hash")
            if kind == "ReplicaSet" and isinstance(tail, str) and name.endswith(f"-{tail}"):
                return name[: -len(tail) - 1]
            return name if kind != "Node" else str(meta.get("name"))
    return str(meta.get("name"))


def containers(objects: Iterable[Obj]) -> Iterator[Container]:
    """Every container that runs, by the pods' own status."""
    for o in objects:
        if o.get("kind") != "Pod" or o.get("apiVersion") not in {"v1", None}:
            continue
        meta, spec, status = _dict(o.get("metadata")), _dict(o.get("spec")), _dict(o.get("status"))
        conditions = {c.get("type"): c.get("status") for c in _list(status.get("conditions"))}
        resizing = "True" in {conditions.get("PodResizePending"), conditions.get("PodResizeInProgress")}
        for held, said in (
            ("containers", "containerStatuses"),
            ("initContainers", "initContainerStatuses"),
            ("ephemeralContainers", "ephemeralContainerStatuses"),
        ):
            specs = {str(c.get("name")): c for c in _list(spec.get(held))}
            for st in _list(status.get(said)):
                if "running" not in _dict(st.get("state")) or st.get("name") not in specs:
                    continue
                m = _CONTAINER_ID.match(str(st.get("containerID") or ""))
                yield Container(
                    str(meta.get("namespace") or "default"), str(meta.get("name")), _owner(meta), str(st.get("name")),
                    m.group(1) if m else "", str(spec.get("nodeName") or ""), specs[str(st.get("name"))], spec, st,
                    _dict(meta.get("annotations")), bool(resizing or status.get("resize")),
                )  # fmt: skip


# -- the two held against each other -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Gap:
    """One thing that is not as asked."""

    check: str
    #: "open": the container has less protection, or more power, than was asked. "short": it lacks what it asked for.
    way: str
    asked: str
    applied: str
    why: str = ""


class _Compared:
    """One container, its processes and what they show."""

    def __init__(self, c: Container, ev: Evidence, processes: list[Process]) -> None:
        self.c, self.ev = c, ev
        # The first process has number 1 in a namespace of its own; where the pod shares one, it is the oldest.
        self.processes = sorted(processes, key=lambda p: (p.inner != 1, p.started, p.pid))
        self.first = self.processes[0]
        self.gaps: list[Gap] = []
        self.apart: set[int] = set()  # processes that are not the container's own
        self.unknown: list[str] = []
        self.adds: list[str] = []
        self.notes: list[str] = []
        caps = _dict(c.asks("capabilities"))
        self._add, self._drop = _names(caps.get("add")), _names(caps.get("drop"))
        self._strangers()
        for look in (
            self._seccomp, self._new_privs, self._caps, self._user, self._groups, self._root, self._mounts,
            self._apparmor, self._selinux, self._spaces, self._memory, self._cpu,
        ):  # fmt: skip
            look()

    def gap(self, check: str, way: str, asked: str, applied: str, why: str = "") -> None:
        self.gaps.append(Gap(check, way, asked, applied, why))

    def _seccomp(self) -> None:
        kind = _dict(self.c.asks("seccompProfile")).get("type")
        mode = self.first.seccomp
        if mode is None:
            self.unknown.append("the kernel does not say whether a seccomp filter is on")
        elif kind in {"RuntimeDefault", "Localhost"} and mode == 0:
            why = (
                "a runtime gives a privileged container no seccomp filter, whatever it asks"
                if self.c.privileged
                else ""
            )
            self.gap("seccomp", "open", f"seccompProfile {kind}", "no seccomp filter", why)
        elif kind is None and mode == 2 and not self.c.privileged:
            self.adds.append("a seccomp filter (seccompDefault of the kubelet, or the program's own)")

    def _new_privs(self) -> None:
        asked, value = self.c.asks("allowPrivilegeEscalation"), self.first.no_new_privs
        if value is None:
            self.unknown.append("the kernel does not say whether no_new_privs is set")
        elif asked is False and value == 0:
            self.gap("no-new-privs", "open", "allowPrivilegeEscalation: false", "no_new_privs is not set")
        elif asked is None and value == 1 and not self.c.privileged:
            self.adds.append("no_new_privs (something on the node, or the program itself)")

    def _given(self, everything: set[str]) -> set[str]:
        """The most the runtime gives by the spec: containerd's defaults hold every default of CRI-O's."""
        add, drop = self._add, self._drop
        if "ALL" in add or (self.c.privileged and not drop):
            given = set(everything)
        elif "ALL" in drop:
            given = set()
        else:
            given = set(everything if self.c.privileged else DEFAULT_CAPS)
        return (given | (add - {"ALL"})) - (drop - {"ALL"})

    def _caps(self) -> None:
        last = self.ev.facts.get("kernel/cap_last_cap", "")
        if not _NUMBER.match(last) or int(last) > 63:
            self.unknown.append("the node does not say which capabilities its kernel knows")
            return
        most = (1 << (int(last) + 1)) - 1
        add, drop, everything = self._add, self._drop, _held(most)
        holds, given = _held(self.first.caps["Bnd"] & most), self._given(everything)
        if more := holds - given:
            asked = f"capabilities.drop {_listed(sorted(drop))}" if drop else "no capability"
            asked += f" and add {_listed(sorted(add))}" if add else ""
            why = ""
            if self.c.privileged:
                why = "privileged gives every capability back, whatever is dropped"
            elif not drop:
                why = "these are not among the defaults of containerd or CRI-O: something on the node adds them"
            self.gap("capabilities", "open", asked, f"it may hold {_powers(more)} as well", why)
        if not drop and not add and not self.c.privileged and "NET_RAW" not in holds:
            self.adds.append("a set of capabilities without NET_RAW")
        wanted = everything if "ALL" in add else (add - {"ALL"} - drop) & everything
        asked = f"capabilities.add {_listed(sorted(add))}"
        if lost := wanted - holds:
            why = "something on the node, or the kernel above it, took them out, or the program gave them up"
            self.gap("capabilities-missing", "short", asked, f"it cannot hold {_powers(lost)}", why)
        elif wanted and not self.c.privileged and "ALL" not in add:
            idle = wanted - _held(self.first.caps["Eff"] | self.first.caps["Prm"])
            if idle and self._inside(self.first.uid[1]) not in {0, None}:
                end = "" if self.first.no_new_privs else ", unless a program's file grants it"
                why = "it does not run as root, and Kubernetes gives such a process no added capability"
                if "NET_BIND_SERVICE" in idle:
                    why += ". For a port below 1024 set the sysctl net.ipv4.ip_unprivileged_port_start in the pod"
                what = f"its first process does not hold {_powers(idle)}{end}"
                self.gap("capabilities-idle", "short", asked, what, why)

    def _inside(self, uid: int, space: str = "") -> int | None:
        """A user id as the container sees it, or None where the map does not say."""
        space = space or self.first.spaces["user"]
        if self.ev.spaces and space == self.ev.spaces["user"]:
            return uid
        for inside, outside, many in self.ev.maps.get(space, []):
            if outside <= uid < outside + many:
                return inside + uid - outside
        return None

    def _user(self) -> None:
        asked, has = self.c.asks("runAsUser"), self._inside(self.first.uid[0])
        # A program that starts as root and gives it up is what one hopes for.
        if isinstance(asked, int) and asked > 0:
            if has is None:
                self.unknown.append("the map of its user namespace is not in the evidence, so its user is not known")
            elif has != asked:
                why = "" if self.first.no_new_privs else "a setuid program, or the program itself, changed it"
                way = "open" if has == 0 else "short"
                self.gap("user", way, f"runAsUser {asked}", f"its first process is user {has}", why)
        if self.c.asks("runAsNonRoot") is not True:
            return
        for p in self._own():
            if 0 in {self._inside(u) for u in p.uid[:3]}:
                why = "" if p.no_new_privs else "a setuid program can, while allowPrivilegeEscalation is not false"
                self.gap("root", "open", "runAsNonRoot: true", f"{_named(p)} runs as root", why)
                return

    def _groups(self) -> None:
        """The image's /etc/group adds groups to the user of a pod, and nothing in the pod shows it (KEP-3619)."""
        wide, user = _dict(self.c.pod_spec.get("securityContext")), self.c.asks("runAsUser")
        group, listed = self.c.asks("runAsGroup"), wide.get("supplementalGroups")
        if not isinstance(group, int) and not isinstance(listed, list):
            return
        if not isinstance(user, int) or not user:
            return  # root may change its groups itself
        if self.first.spaces["user"] != self.ev.spaces.get("user"):
            return  # the ids are another namespace's, and its map of groups is not collected
        asked = {g for g in [group, wide.get("fsGroup"), *(listed or [])] if isinstance(g, int)}
        more = self.first.groups - asked - (set() if isinstance(group, int) else {self.first.gid[1]})
        if more:
            why = "the image's /etc/group adds them; supplementalGroupsPolicy: Strict leaves them out"
            had = f"it is in {_listed([str(g) for g in sorted(more)])} as well"
            self.gap("groups", "open", f"groups {_listed([str(g) for g in sorted(asked)])}", had, why)

    def _root(self) -> None:
        if self.c.asks("readOnlyRootFilesystem") is not True:
            return
        options = self.ev.mounts.get(self.first.spaces["mnt"], {}).get("/")
        if options is None:
            self.unknown.append("its mounts are not in the evidence, so whether its root is read-only is not known")
        elif "ro" not in options:
            self.gap("read-only-root", "open", "readOnlyRootFilesystem: true", "its root filesystem is writable")

    def _mounts(self) -> None:
        there = self.ev.mounts.get(self.first.spaces["mnt"], {})
        open_, unseen = [], []
        for m in _list(self.c.spec.get("volumeMounts")):
            if m.get("readOnly") is not True or not isinstance(m.get("mountPath"), str):
                continue
            point = "/" + m["mountPath"].strip("/")
            # /var/run is a link to /run in most images, and the kernel names the place and not the link.
            options = there.get(point) or (there.get(point[4:]) if point.startswith("/var/run/") else None)
            if options is None:
                unseen.append(point)
            elif "ro" not in options:
                open_.append(point)
        if open_:
            self.gap(
                "read-only-mounts", "open", "readOnly: true for its volume mounts", f"{_listed(open_)} can be written"
            )
        if unseen and there:
            self.notes.append(f"no mount at {_listed(unseen)}: the image may have a link there")

    def _apparmor(self) -> None:
        kind, name = _dict(self.c.asks("appArmorProfile")).get("type"), None
        if kind == "Localhost":
            name = _dict(self.c.asks("appArmorProfile")).get("localhostProfile")
        if kind is None:
            old = self.c.annotations.get(_APPARMOR + self.c.name)
            if old == "runtime/default":
                kind = "RuntimeDefault"
            elif isinstance(old, str) and old.startswith("localhost/"):
                kind, name = "Localhost", old[len("localhost/") :]
        if kind not in {"RuntimeDefault", "Localhost"}:
            return
        profile, _, mode = self.first.label.partition(" (")
        asked = f"AppArmor {kind}" + (f" {name}" if name else "")
        if self.ev.facts.get("apparmor/enabled") != "Y":
            self.gap("apparmor", "open", asked, "AppArmor is not on in the node's kernel")
        elif not profile:
            self.unknown.append("its AppArmor label is not in the evidence")
        elif profile == "unconfined":
            why = "a runtime gives a privileged container none" if self.c.privileged else ""
            self.gap("apparmor", "open", asked, "no profile", why)
        elif mode not in {"enforce)", "kill)"}:
            self.gap("apparmor", "open", asked, f"profile {profile} in the mode {mode.rstrip(')') or 'unknown'}")
        elif name and profile != name:
            self.gap("apparmor", "open", asked, f"profile {profile}")

    def _selinux(self) -> None:
        asked, state = _dict(self.c.asks("seLinuxOptions")), self.ev.facts.get("selinux/enforce")
        if not asked:
            return
        label = self.first.label.split(":", 3)
        if not state:
            self.notes.append("it asks for an SELinux label, and the node has no SELinux")
        elif len(label) != 4:
            self.unknown.append("its SELinux label is not in the evidence")
        else:
            held = dict(zip(("user", "role", "type", "level"), label, strict=True))
            off = [f"{k} {asked[k]}" for k in held if asked.get(k) and _level(str(asked[k])) != _level(held[k])]
            if off:
                why = "a runtime gives a privileged container the label of its own" if self.c.privileged else ""
                self.gap("selinux", "open", f"SELinux {_listed(off)}", f"its label is {self.first.label}", why)
            elif state == "0":
                self.gap("selinux", "open", "an SELinux label", "SELinux only reports on this node (permissive)")

    def _spaces(self) -> None:
        if not self.ev.spaces:
            self.unknown.append("the node's own namespaces are not in the evidence")
            return
        spec = self.c.pod_spec
        for key, space in (("hostNetwork", "net"), ("hostPID", "pid"), ("hostIPC", "ipc")):
            if spec.get(key) is not True and self.first.spaces[space] == self.ev.spaces[space]:
                self.gap(f"{space}-namespace", "open", f"no {key}", f"it is in the node's {space} namespace")
        if spec.get("hostUsers") is False and self.first.spaces["user"] == self.ev.spaces["user"]:
            self.gap("user-namespace", "open", "hostUsers: false", "it is in the node's user namespace")

    def _limit(self, what: str) -> Decimal | None:
        """The limit the kubelet says it set, else the one of the spec."""
        for held in (self.c.status.get("resources"), self.c.spec.get("resources")):
            raw = _dict(_dict(held).get("limits")).get(what)
            if raw is not None:
                try:
                    found = parse_quantity(raw)
                except (ValueError, TypeError, ArithmeticError):
                    return None
                return found if found.is_finite() and 0 < found < 2**63 else None
        return None

    def _memory(self) -> None:
        asked, held = self._limit("memory"), self.ev.limits.get(self.c.ident, {})
        has = held.get("memory.max", held.get("memory.limit_in_bytes"))
        if asked is None or has is None:
            if asked is not None:
                self.unknown.append("the memory limit of its cgroup is not in the evidence")
            return
        whole = {int(asked) // size * size for size in _PAGES}
        # cgroup v1 has no word for "none": it is the largest number of pages.
        free = has == "max" or (_NUMBER.match(has) is not None and int(has) >= 2**62)
        if not free and not _NUMBER.match(has):
            self.unknown.append("the memory limit of its cgroup cannot be read")
        elif self.c.resizing:
            self.unknown.append("its pod is being resized, so its memory limit is not compared")
        elif free or int(has) not in whole:
            more = free or int(has) > int(asked)
            self.gap("memory-limit", "open" if more else "short", f"a memory limit of {int(asked)} bytes",
                     "no memory limit" if free else f"a limit of {has} bytes")  # fmt: skip

    def _cpu(self) -> None:
        asked, held = self._limit("cpu"), self.ev.limits.get(self.c.ident, {})
        if asked is None or self.c.resizing:
            return
        quota, _, _ = held.get("cpu.max", held.get("cpu.cfs_quota_us", "")).partition(" ")
        if quota in {"max", "-1"}:
            self.notes.append(
                "its CPU limit is not enforced: the kubelet does not throttle (cpuCFSQuota: false), or it has cores of "
                "its own"
            )

    def _own(self) -> list[Process]:
        """The processes in the container's own user namespace: in one of its own, a process rules over that only."""
        space = self.first.spaces["user"]
        return [p for p in self.processes if p.spaces["user"] == space and p.pid not in self.apart]

    def _strangers(self) -> None:
        """Processes with more than the container was given, which nothing in it can have started."""
        first, c = self.first, self.c
        strange: list[tuple[Process, list[str]]] = []
        starting: list[Process] = []
        given = self._given(set(CAPS)) | _held(first.caps["Bnd"])
        filtered = _dict(c.asks("seccompProfile")).get("type") in {"RuntimeDefault", "Localhost"}
        # Who rules over the node may step into its namespaces, and some agents do so for a living.
        rules = c.privileged or c.pod_spec.get("hostPID") is True or "SYS_ADMIN" in given
        for p in self.processes[1:]:
            how = []
            if p.spaces["user"] != first.spaces["user"]:
                if p.spaces["user"] != self.ev.spaces.get("user"):
                    continue  # one of its own, made inside
                how.append("it is in the node's user namespace")
            if more := _held(p.caps["Bnd"]) - given:
                how.append(f"it may hold {_powers(more)}")
            if filtered and first.seccomp and p.seccomp == 0:
                how.append("it has no seccomp filter")
            if c.asks("allowPrivilegeEscalation") is False and first.no_new_privs and p.no_new_privs == 0:
                how.append("no_new_privs is not set for it")
            for space in () if rules or not self.ev.spaces else ("mnt", "pid", "net"):
                if p.spaces[space] == self.ev.spaces[space] != first.spaces[space]:
                    how.append(f"it is in the node's {space} namespace")
            if p.name.startswith(_STARTING) and (how or 0 in p.uid):
                starting.append(p)
                self.apart.add(p.pid)
            elif how:
                strange.append((p, how))
                self.apart.add(p.pid)
        if strange:
            p, how = strange[0]
            also = f"; and {len(strange) - 1} more" if len(strange) > 1 else ""
            why = "neither the container nor kubectl exec starts such a process: it was put there from the node, or it "
            why += "got out of its limits"
            self.gap("stranger", "open", "what its spec gives", f"{_named(p)}: {_and(how)}{also}", why)
        elif starting:
            self.unknown.append(
                f"{_named(starting[0])} looks like the runtime starting a program in it: run the script again"
            )


def _level(text: str) -> tuple[str, ...]:
    """An SELinux level with its categories in order: c26,c5 and c5,c26 are one, and the kernel writes the second."""
    head, _, categories = text.partition(":")
    return (head, *sorted(categories.split(",")))


def _names(v: Any) -> set[str]:
    """Capabilities as a manifest writes them. The runtime takes them with and without CAP_, in any case."""
    return {str(x).upper().removeprefix("CAP_") for x in v} if isinstance(v, list) else set()


def _held(bits: int) -> set[str]:
    return {CAPS[i] if i < len(CAPS) else f"number {i}" for i in range(bits.bit_length()) if bits >> i & 1}


#: The ones that lead to the node, or to its network, first: a list that is cut keeps these.
_WORST = ("SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "BPF", "DAC_READ_SEARCH", "NET_ADMIN", "NET_RAW")


def _powers(names: Iterable[str]) -> str:
    names = set(names)
    if len(names) > len(CAPS) - 4:
        return "every capability" if names >= set(CAPS) else "nearly every capability"
    return _listed(sorted(names, key=lambda n: (_WORST.index(n) if n in _WORST else len(_WORST), n)))


def _listed(names: Sequence[str], most: int = 6) -> str:
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return (", ".join(names[:most]) or "none") + more


def _and(parts: Sequence[str]) -> str:
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def _named(p: Process) -> str:
    return f"process {p.pid} of the node ({p.name or 'without a name'})"


# -- the report --------------------------------------------------------------------------------------------------

FIXES = {
    "seccomp": "Take privileged off, or look at the runtime's settings and hooks on the node",
    "no-new-privs": "Look at what stands between the kubelet and the kernel there: a runtime hook or an NRI plugin",
    "capabilities": "Drop ALL and add what it needs, and look at the runtime's default_capabilities and hooks",
    "stranger": "Treat it as an intrusion until you know who started it: keep the node, and look at the process there",
    "read-only-root": "Something remounted it, or the runtime ignored it: look at the node before you restart the pod",
    "read-only-mounts": "Look at what remounted it, on the node, before you restart the pod",
    "memory-limit": "Somebody or something wrote the cgroup after the kubelet did: look for another agent on the node",
    "no-pod": "Find out who started it, with the runtime's own list on the node: ctr -n k8s.io containers ls, podman "
    "ps or docker ps. No policy, quota or audit log of the cluster knows of it",
    "selinux-shared": "Take the level out of the specs that name it, and let OpenShift give each namespace its own",
}


def report(
    texts: Sequence[tuple[str, str]], files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()
) -> dict[str, Any]:
    """``texts`` is what the script printed, per node; ``files`` the exported objects, pods with their status."""
    from kube_noob.sanitize import visible

    unsettled: list[tuple[str, str]] = []
    objects = [d.data for _, docs in files for d in docs if isinstance(d.data, dict)]
    running = list(containers(objects))
    handlers = {
        str(_dict(o.get("metadata")).get("name")): str(o.get("handler"))
        for o in objects
        if o.get("kind") == "RuntimeClass"
    }
    by_id = {c.ident: c for c in running if c.ident}
    if not running:
        unsettled.append(("pods", "no running container is in the files: export the pods with their status "
                          "(kubectl get pods -A -o yaml)"))  # fmt: skip
    found: dict[tuple[str, str, str, Gap], list[tuple[Container | None, str]]] = defaultdict(list)
    adds: Counter[str] = Counter()
    notes: dict[str, list[str]] = defaultdict(list)
    compared: set[str] = set()
    nodes = []
    for where, text in texts:
        ev = read(where, text)
        host = ev.facts.get("kernel/hostname") or where
        unsettled += [(f"{host}:evidence", f"{host}: {b}") for b in ev.broken]
        of: dict[str, list[Process]] = defaultdict(list)
        levels: dict[str, list[Container]] = defaultdict(list)
        strange: dict[str, list[Process]] = defaultdict(list)
        for p in ev.processes:
            ids = _ID.findall(p.path)
            known = next((i for i in ids if i in by_id), None)
            if known:
                of[known].append(p)
            else:
                strange[ids[0] if ids else p.path].append(p)
        names = {by_id[i].node for i in of}
        node = _and(sorted(names)) if names else host
        # The kubelet puts every pod under one cgroup. Where it does here, a container elsewhere is not of a pod.
        under = any(_PODS in p.path for held in of.values() for p in held)
        for ident, held in strange.items():
            if under and not any(_PODS in p.path for p in held):
                name, g = _without_pod(ident, held)
                found[(node, "no pod", name, g)].append((None, node))
                strange[ident] = []
        for ident, held in of.items():
            c = by_id[ident]
            handler = c.pod_spec.get("runtimeClassName")
            if handler and handlers.get(str(handler)) not in _ON_THE_NODE:
                why = f"{_who(c)} runs through RuntimeClass {handler}, and what that does is not known: what the node "
                why += "sees may be the sandbox and not the container. Give the RuntimeClass with -f"
                unsettled.append((f"{_who(c)}:runtime", why))
                continue
            seen = _Compared(c, ev, held)
            compared.add(ident)
            if (level := _apart(seen, ev)) is not None:
                levels[level].append(c)
            for g in seen.gaps:
                found[(c.namespace, c.owner, c.name, g)].append((c, host))
            unsettled += [(f"{_who(c)}:unread", f"{_who(c)}: {u}") for u in seen.unknown]
            for x in seen.adds:
                adds[x] += 1
            for x in seen.notes:
                notes[x].append(_who(c))
        for level, held_by in levels.items():
            spaces = sorted({c.namespace for c in held_by})
            if len(spaces) > 1:
                why = "their specs name it" if all(c.asks("seLinuxOptions") for c in held_by) else ""
                g = Gap("selinux-shared", "open", "SELinux categories that keep it from other namespaces",
                        f"{level} for containers of {_listed(spaces)}, so SELinux keeps none of them from the files "
                        "and processes of another", why)  # fmt: skip
                for c in held_by:
                    found[(_and(spaces[:2]), "categories", level, g)].append((c, host))
        for c in running:
            if c.node and c.node in names and c.ident not in of:
                why = f"{_who(c)} runs on {c.node} by its status, and no process of it is in the evidence: it was "
                why += "started or stopped between the two, or runs in a sandbox"
                unsettled.append((f"{_who(c)}:not-seen", why))
        if not of:
            why = (
                f"{host}: no process of a container of these pods is in it. Was it run on the node itself, or in a pod "
            )
            unsettled.append((f"{host}:evidence", why + "with hostPID: true?"))
        nodes.append({"node": node, "containers": len(of),
                      "processes": sum(map(len, of.values())), "kernel": ev.facts.get("kernel/osrelease", ""),
                      "notInTheFiles": sum(map(bool, strange.values()))})  # fmt: skip
    rows = [_row(ns, owner, name, g, where_) for (ns, owner, name, g), where_ in found.items()]
    return _answer(rows, unsettled, nodes, len(compared), adds, notes, set(accepted), visible)


def _who(c: Container) -> str:
    return f"{c.namespace}/{c.owner}/{c.name}"


def _without_pod(ident: str, held: list[Process]) -> tuple[str, Gap]:
    """A container that runs on the node and that no kubelet started."""
    first = min(held, key=lambda p: (p.inner != 1, p.started, p.pid))
    name = ident[:12] if _ID.fullmatch(ident) else ident.rsplit("/", 1)[-1] or ident
    more = f" and {len(held) - 1} more" if len(held) > 1 else ""
    who = "root" if first.uid[1] == 0 else f"user {first.uid[1]}"
    powers = _powers(_held(first.caps["Bnd"]))
    return name, Gap("no-pod", "open", "nothing: it is outside the cgroup of all pods, so no manifest asks for it",
                     f"{_named(first)}{more} in {ident if not _ID.fullmatch(ident) else first.path}, as {who}, may "
                     f"hold {powers}")  # fmt: skip


def _apart(seen: _Compared, ev: Evidence) -> str | None:
    """The SELinux categories that should keep a container from those of other namespaces, where SELinux does that."""
    label = seen.first.label.split(":", 3)
    if ev.facts.get("selinux/enforce") != "1" or seen.c.privileged or len(label) != 4 or label[2] == "spc_t":
        return None
    level = _level(label[3])
    return f"{level[0]}:{','.join(level[1:])}" if any(level[1:]) else None


def _row(ns: str, owner: str, name: str, g: Gap, where: list[tuple[Container | None, str]]) -> dict[str, Any]:
    return {
        "id": f"{ns}/{owner}/{name}:{g.check}", "container": f"{ns}/{owner}/{name}", "check": g.check, "way": g.way,
        "asked": g.asked, "applied": g.applied, "why": g.why, "fix": FIXES.get(g.check, ""),
        "pods": sorted({c.pod for c, _ in where if c}), "nodes": sorted({(c and c.node) or host for c, host in where}),
    }  # fmt: skip


def _answer(
    rows: list[dict[str, Any]], unsettled: list[tuple[str, str]], nodes: list[dict[str, Any]], compared: int,
    adds: Counter[str], notes: dict[str, list[str]], asked: set[str], visible: Any,
) -> dict[str, Any]:  # fmt: skip
    keys = {r["id"] for r in rows} | {k for k, _ in unsettled}
    known = {visible(k): k for k in keys} | {k: k for k in keys}
    unknown = [
        ("", f"nothing here is accepted as {a}: give it exactly as the report prints it") for a in asked - set(known)
    ]
    take = {known[a] for a in asked & set(known)}
    order = {"stranger": 0, "no-pod": 0}
    rows = [{**r, "accepted": r["id"] in take} for r in rows]
    rows.sort(key=lambda r: (r["accepted"], r["way"] != "open", order.get(r["check"], 1), r["id"], r["applied"]))
    left = [*sorted(unknown), *dict.fromkeys((k, w) for k, w in unsettled if k not in take)]
    counted = [r for r in rows if not r["accepted"]]
    said = [f"{what}: {_listed(sorted(set(who)))}" for what, who in notes.items()]

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    out: dict[str, Any] = clean({
        "verdict": "not-as-asked" if counted else "not-determined" if left else "as-asked",
        "containers": compared, "nodes": nodes, "findings": rows,
        "nodeAdds": [{"what": k, "containers": n} for k, n in sorted(adds.items())],
        "notDetermined": [{"what": w, "acceptAs": k} for k, w in left],
        "acceptedUndetermined": [{"what": w, "acceptAs": k} for k, w in dict.fromkeys(unsettled) if k in take],
        "notes": said, "limits": _LIMITS,
    })  # fmt: skip
    return out


def exit_code(r: dict[str, Any]) -> int:
    return {"not-as-asked": 1, "not-determined": 5}.get(r["verdict"], 0)


def text(r: dict[str, Any]) -> str:
    count = r["containers"]
    lines = [f"kube-noob posture applied: {r['verdict']}",
             f"{count} running container{'s' if count != 1 else ''} compared with what the kernel holds for "
             f"{'them' if count != 1 else 'it'}"]  # fmt: skip
    for n in r["nodes"]:
        extra = n["notInTheFiles"]
        more = f"; {extra} more are not in the pods given (each pod has one that holds it open)" if extra else ""
        seen = f"{n['containers']} containers, {n['processes']} processes, kernel {n['kernel'] or '?'}"
        lines.append(f"  {n['node']}: {seen}{more}")
    for f in r["findings"]:
        tag = "kept" if f["accepted"] else "OPEN" if f["way"] == "open" else "SHORT"
        lines.append(f"{tag} {f['container']}: asked for {f['asked']}")
        lines.append(f"  the kernel has: {f['applied']}")
        if f["why"]:
            lines.append(f"  why: {f['why']}")
        lines.append(f"  {'in ' + _listed(f['pods'], 3) + ' ' if f['pods'] else ''}on {_listed(f['nodes'], 3)}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
            continue
        if f["fix"]:
            lines.append(f"  next: {f['fix']}")
        lines.append(f"  meant to be so? --accept {shlex.quote(f['id'])}")
    if r["nodeAdds"]:
        lines.append("in place, and not asked for in the manifest:")
        lines += [
            f"  - {a['what']}: {a['containers']} container{'s' if a['containers'] != 1 else ''}" for a in r["nodeAdds"]
        ]
    if r["notDetermined"]:
        lines.append("not determined:")
        for x in r["notDetermined"]:
            lines.append(f"  - {x['what']}")
            if x["acceptAs"]:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    for title, rows in (
        ("not determined, accepted with --accept and not counted", [x["what"] for x in r["acceptedUndetermined"]]),
        ("worth knowing, not counted", r["notes"]),
        ("limits", r["limits"]),
    ):
        if rows:
            lines.append(f"{title}:")
            lines += [f"  - {x}" for x in rows]
    return "\n".join(lines)


__all__ = ["NotEvidence", "exit_code", "report", "script", "text"]
