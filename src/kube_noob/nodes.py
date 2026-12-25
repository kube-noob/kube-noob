"""``kube-noob posture nodes``: which nodes run a version without a published fix, or a kubelet anybody can use (G618).

It also says whose operating system gets no more updates (`node_os`), which nodes wait for a configuration that does not
come (`node_rollout`), and which node to patch first (`node_rank`) (G640). Where the pods are in the files it names the
ones that use the very thing a hole takes (`node_uses`) (G666).

It reads Node objects and, where given, the kubelet's settings. It reads files only and runs nothing on a node.

What a Node object can and cannot say:

- ``status.nodeInfo`` carries the kubelet's version, the container runtime's name and version, and the operating
  system. It carries no version of runc or of the NVIDIA toolkit, so nothing here is an answer about them.
- A version below the upstream fix is not proof on a vendor's build: Red Hat, GKE, EKS and others put fixes into older
  version numbers. Where the node carries a vendor's mark, the answer is not determined, never "vulnerable" and never
  "fine". A plain upstream number is a finding, and the report says a distribution may still have patched it.

What the kubelet's settings mean depends on where they come from (kubernetes.io, "Set Kubelet Parameters Via A
Configuration File", read 2026-12-23):

- ``/configz`` answers with what the running kubelet uses, flags included. ``readOnlyPort`` is left out of it when it is
  0 (``json:"readOnlyPort,omitempty"``), so there, and only there, a missing port is a port that is off.
- a ``KubeletConfiguration`` file is what was asked for. A missing field takes the file format's default, which is the
  safe one, but a flag or a drop-in file wins over it and is not in the file.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from kube_noob import node_os, node_rank, node_rollout, node_uses
from kube_noob.node_fixes import CHECKED, FIXES, FRESH_DAYS, NEWEST, SUPPORT_SOURCE, SUPPORTED_UNTIL, Fix
from kube_noob.yamlio import Document

Obj = dict[str, Any]
Version = tuple[int, int, int, int]

_VERSION = re.compile(r"v?(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,5})([-+~].{0,100})?\Z", re.ASCII)
#: A pre-release as upstream writes it, and anything that looks like one: 2.3.4-dev may or may not hold 2.3.4's fix.
_PRE = re.compile(r"-(alpha|beta|rc)(\.?\d+)?\Z", re.ASCII)
_PRE_LIKE = re.compile(r"(?i)(?<![a-z])(alpha|beta|rc|dev|pre|snapshot|nightly)(?![a-z])")
_PLAIN = re.compile(r"[a-z0-9][a-z0-9.-]{0,40}\Z")
#: What a node's operating system calls itself when a vendor builds the kubelet and the runtime for it.
_VENDOR_OS = re.compile(r"(?i)red hat|coreos|bottlerocket|container-optimized|amazon linux|flatcar|talos|azure ?linux")
_RUNTIMES = {"containerd": "containerd", "cri-o": "cri-o"}
_ORDER = ("critical", "high", "medium", "low")
_SHOWN = 10
_KUBELET_KIND = "KubeletConfiguration"
_KUBELET_DOC = "https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/"

_LIMITS = [
    "A Node object carries no version of runc or of the NVIDIA container toolkit, and both had fixes for escapes to "
    "the node in 2025 and 2026. On the node, `runc --version` and `nvidia-ctk --version` say it.",
    "CVE-2025-1767 has no fix in any Kubernetes version: a pod with a gitRepo volume can read another pod's git "
    "repository on the same node. The pods with one are named where they are in the files. Refuse them by policy.",
    f"The list holds {len(FIXES)} published fixes, not every one there is. The node's kernel and its other packages "
    "are not judged: a system that is still supported is not a system with its updates installed.",
]


@dataclass(frozen=True)
class Read:
    """A version as a Node object states it."""

    key: Version
    shown: str
    vendor: bool


@dataclass
class Node:
    name: str
    where: str
    kubelet: Read | None = None
    runtime: str = ""  # containerd | cri-o | "" when it is another, or could not be read
    runtime_version: Read | None = None
    system: str = ""
    vendor: bool = False
    image: str = ""
    kernel: str = ""
    raw: Obj = field(default_factory=dict)
    #: Its pods that use what one of the holes in `node_uses` takes
    pods: list[node_uses.Pod] = field(default_factory=list)


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    fix: str
    source: str
    #: What `--accept` takes for it: the id, and for a CVE the version that was looked up.
    key: str = ""
    nodes: list[str] = field(default_factory=list)
    #: The pods that use what this takes, each with the node it is on
    used: list[str] = field(default_factory=list)


@dataclass
class _Report:
    findings: dict[tuple[str, ...], Finding] = field(default_factory=dict)
    #: (why, what `--accept` takes for it, or "" when nothing does) -> the nodes
    unsettled: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    notes: dict[str, list[str]] = field(default_factory=dict)
    #: (node, severity, what `--accept` takes) of a hole that is not settled
    doubts: list[tuple[str, str, str]] = field(default_factory=list)
    #: (node, what `--accept` takes) of a hole whose way in a pod there uses
    in_use: list[tuple[str, str]] = field(default_factory=list)

    def find(self, key: tuple[str, ...], node: str, make: Finding) -> None:
        self.findings.setdefault(key, make).nodes.append(node)

    def open(self, why: str, node: str, key: str = "") -> None:
        self.unsettled.setdefault((why, key), []).append(node)

    def note(self, what: str, node: str) -> None:
        self.notes.setdefault(what, []).append(node)


# -- versions -------------------------------------------------------------------------------------------------------


def _key(text: str) -> Version:
    """The order of a version from `node_fixes`: before "1.7.0" come its own release candidates."""
    if text == "0":
        return (0, 0, 0, 0)
    a, b, c = (int(x) for x in text.split("."))
    return (a, b, c, 1)


def read_version(raw: object) -> Read | None:
    """A version in a Node object, or None when it is not one this can order."""
    m = _VERSION.match(raw) if isinstance(raw, str) else None
    if m is None:
        return None
    pre = bool(m[4] and (m[4][0] == "~" or _PRE_LIKE.search(m[4])))
    return Read((int(m[1]), int(m[2]), int(m[3]), 0 if pre else 1), m[0], bool(m[4]) and not _PRE.match(m[4]))


def _within(v: Version, spans: Iterable[tuple[str, str]]) -> str | None:
    """The end of the span ``v`` is in ("" for one without an end), or None. A span starts with its candidates."""
    for start, end in spans:
        low = _key(start)
        if (low[0], low[1], low[2], 0) <= v and (not end or v < _key(end)):
            return end
    return None


def _clears(component: str, v: Version, windows: bool) -> tuple[str, bool]:
    """(the first version at or above ``v`` that no listed range holds, whether every fix is known to be in it)."""
    fixes = [f for f in FIXES if f.component == component and (windows or not f.windows_only)]
    at, shown = v, ""
    while ends := [e for f in fixes if (e := _within(at, f.affected)) is not None]:
        shown = max(ends, key=_key)  # past the version it was in, so this ends
        at = _key(shown)
    return shown, all(_within(at, f.silent) is None for f in fixes)


def _upgrade(component: str, v: Version, windows: bool, today: date) -> str:
    to, whole = _clears(component, v, windows)
    said = f"Upgrade {component} to {to} or later" + (", which has every fix listed here." if whole else ".")
    if not whole:
        said += " For another fix in this list it is not settled whether that version has it."
    until = SUPPORTED_UNTIL.get(_key(to)[1]) if component == "kubelet" else None
    if until and today > until:
        said += f" Upstream support for that line ended on {until}, so go on to a supported one."
    return said


# -- what a Node says -----------------------------------------------------------------------------------------------


def _text(v: object) -> str:
    return v if isinstance(v, str) else ""


def read_nodes(files: Sequence[tuple[str, Sequence[Document]]], out: _Report) -> list[Node]:
    found = []
    for path, docs in files:
        for doc in docs:
            o = doc.data
            if not isinstance(o, dict) or o.get("kind") != "Node":
                continue
            where = f"{path}:{doc.start_line}"
            meta = o.get("metadata")
            name = _text(meta.get("name")) if isinstance(meta, dict) else ""
            if o.get("apiVersion") != "v1":
                out.open("a Node that is not apiVersion v1, so it was not read", name or where)
                continue
            if not name:
                out.open("a Node without a name", where)
                continue
            if doc.duplicate_keys:
                out.open("a key is written twice in the Node, and which one counts depends on the reader", name)
                continue
            status = o.get("status")
            info = status.get("nodeInfo") if isinstance(status, dict) else None
            if not isinstance(info, dict):
                out.open("the Node has no status.nodeInfo: export it from the cluster, not from Git", name)
                continue
            found.append(_node(name, where, info, out))
            found[-1].raw = o
    for twice in sorted(n for n, times in Counter(n.name for n in found).items() if times > 1):
        out.open("two Nodes carry this name: give one export of one cluster", twice)
    return found


def _node(name: str, where: str, info: Obj, out: _Report) -> Node:
    n = Node(name, where)
    n.kubelet = read_version(info.get("kubeletVersion"))
    if n.kubelet is None:
        out.open("the kubelet's version is missing or is not one this can compare", name)
    raw = _text(info.get("containerRuntimeVersion"))
    kind, _, version = raw.partition("://")
    n.runtime = _RUNTIMES.get(kind, "")
    if not n.runtime:
        other = kind if version and _PLAIN.match(kind) else ""
        out.open(
            f"no fixes are listed for the container runtime {other}"
            if other
            else "the container runtime is missing or cannot be read",
            name,
            f"runtime={other}" if other else "",
        )
    else:
        n.runtime_version = read_version(version)
        if n.runtime_version is None:
            out.open(f"the version of {n.runtime} is missing or is not one this can compare", name)
    n.system = _text(info.get("operatingSystem")).lower()
    n.image, n.kernel = _text(info.get("osImage")).strip(), _text(info.get("kernelVersion"))
    marked = [r for r in (n.kubelet, n.runtime_version) if r is not None and r.vendor]
    n.vendor = bool(marked) or bool(_VENDOR_OS.search(n.image))
    return n


def _judge_versions(n: Node, out: _Report, today: date) -> None:
    for component, read in (("kubelet", n.kubelet), (n.runtime, n.runtime_version)):
        if read is None:
            continue
        for f in FIXES:
            if f.component == component:
                _judge_fix(n, f, read, out, today)
        newest = NEWEST.get(component)
        # The newest line's own pre-releases can be older than the fixes in the lines before it.
        if newest and (read.key[:2] > newest or read.key == (*newest, 0, 0)):
            out.open(
                f"{component} {read.shown} is newer than the release lines the advisories were read for, or a "
                "pre-release of the newest",
                n.name,
                f"{component}={read.shown}",
            )
    if n.kubelet is None:
        return
    major, minor = n.kubelet.key[:2]
    if major == 1 and minor in node_os.KUBELETS and node_os.is_openshift(n.image):
        return  # OpenShift's own dates hold for it, and `_judge_system` has them
    until = SUPPORTED_UNTIL.get(minor) if major == 1 else None
    if until is None and (major != 1 or minor > max(SUPPORTED_UNTIL)):
        out.open(f"Kubernetes {major}.{minor} is newer than the support dates this carries", n.name)
    elif until is None or today > until:
        ended = f"on {until}" if until else f"before {SUPPORTED_UNTIL[min(SUPPORTED_UNTIL)]}"
        if n.vendor:
            out.open(
                f"upstream support for Kubernetes 1.{minor} ended {ended}; a vendor may support its own build for "
                "longer, and this does not carry vendors' dates",
                n.name,
                f"unsupported-kubelet=1.{minor} (vendor build)",
            )
            return
        out.find(
            ("support", str(minor)),
            n.name,
            Finding(
                "unsupported-kubelet",
                "medium",
                f"kubelet 1.{minor} gets no more fixes",
                f"Upstream support ended {ended}: a hole found since then is not fixed in this version.",
                "Upgrade to a supported minor version.",
                SUPPORT_SOURCE,
                f"unsupported-kubelet=1.{minor}",
            ),
        )


def _judge_system(n: Node, out: _Report, today: date) -> None:
    """Whether the node's operating system still gets security updates."""
    minor = n.kubelet.key[1] if n.kubelet and n.kubelet.key[0] == 1 else None
    v = node_os.judge(n.image, n.kernel, n.system == "windows", minor, today)
    if v.unknown or not v.name:
        what = f"until when {v.name[:80]} gets security updates: {v.unknown}" if v.name else ""
        out.open(what or "the Node does not name its operating system", n.name, v.key)
        return
    if v.ended is None:
        return
    out.find(
        ("os", v.key),
        n.name,
        Finding(
            "os-support-ended",
            "high",
            f"{v.name} gets no more security updates",
            f"They ended {'before' if v.before else 'on'} {v.ended}, so a hole found since is not fixed on the node. "
            f"{v.longer + ' If you have it, accept this.' if v.longer else ''}".rstrip(),
            "Move the node to a release that is still supported.",
            v.source,
            v.key,
        ),
    )


def _judge_rollout(files: Sequence[tuple[str, Sequence[Document]]], nodes: list[Node], out: _Report) -> None:
    """Whether a node waits for a configuration that does not come."""
    said = node_rollout.read(files, [(n.name, n.raw, node_os.is_openshift(n.image)) for n in nodes]).said
    for s, who in said.items():
        for name in who:
            if s.severity == "note":
                out.note(s.title, name)
            elif s.severity:
                out.find(("rollout", s.key), name, Finding(s.id, s.severity, s.title, s.detail, s.fix, s.source, s.key))
            else:
                out.open(s.title, name, s.key)


def _first(
    files: Sequence[tuple[str, Sequence[Document]]],
    nodes: list[Node],
    counted: list[Finding],
    out: _Report,
    take: set[str],
) -> tuple[list[Obj], list[str]]:
    """The nodes something was found on, or could not be settled about, in the order to patch them in."""
    worst: dict[str, tuple[int, str, bool]] = {}
    known = {n.name for n in nodes}
    rows = [(who, f.severity, True) for f in counted for who in f.nodes]
    rows += [(who, severity, False) for who, severity, key in out.doubts if key not in take]
    for who, severity, settled in rows:
        at = (_ORDER.index(severity), severity, settled)
        held = worst.get(who)
        if who in known and (held is None or (at[0], not settled) < (held[0], not held[2])):
            worst[who] = at
    labels = {n.name: _dict(_dict(n.raw.get("metadata")).get("labels")) for n in nodes}
    in_use: dict[str, set[str]] = {}
    for who, key in out.in_use:
        if key not in take:
            in_use.setdefault(who, set()).add(key.partition("=")[0])
    return node_rank.rank(files, worst, labels, in_use)


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _judge_fix(n: Node, f: Fix, read: Read, out: _Report, today: date) -> None:
    # A vendor's build and upstream's can print one number, and looking up one says nothing about the other.
    key = f"{f.cve}={read.shown}" + (" (vendor build)" if n.vendor else "")
    if f.windows_only and n.system != "windows":
        if not n.system and _within(read.key, f.affected) is not None:
            out.open(f"{f.cve} is for Windows nodes, and the Node does not say its operating system", n.name, key)
        return
    end = _within(read.key, f.affected)
    used = [f"{p.ref} on {n.name} has {how}" for p in n.pods if (how := p.uses(f.cve))]
    in_use = f" In use there: {_some(used)}." if used else ""
    if used and (end is not None or _within(read.key, f.silent) is not None):
        out.in_use.append((n.name, key))
    if end is None:
        if _within(read.key, f.silent) is not None:
            out.open(
                f"{f.cve} ({f.severity}): what was read does not settle whether {f.component} {read.shown} is affected "
                f"({f.source}). {f.note}".rstrip()
                + in_use,
                n.name,
                key,
            )
        return
    if n.vendor:
        out.doubts.append((n.name, f.severity, key))
        out.open(
            f"{f.cve} ({f.severity}): {f.component} {read.shown} is below the upstream fix {end}, and this is a "
            "vendor's build, which may carry the fix under the older number. Look it up at the vendor "
            f"({f.source}){'.' * bool(in_use)}{in_use}",
            n.name,
            key,
        )
        return
    windows = n.system == "windows"
    row = (f.cve, read.shown, n.system)
    out.find(
        row,
        n.name,
        Finding(
            f.cve,
            f.severity,
            f"{f.component} {read.shown}: {f.what}",
            f"Fixed upstream in {end}. It takes {f.needs}. {f.note}".rstrip(),
            _upgrade(f.component, read.key, windows, today),
            f.source,
            key,
        ),
    )
    out.findings[row].used += used


def _some(rows: Sequence[str]) -> str:
    return "; ".join(rows[:3]) + (f"; and {len(rows) - 3} more" if len(rows) > 3 else "")


def _judge_git(n: Node, gates: dict[str, Obj], out: _Report) -> None:
    """CVE-2025-1767, which no version of the kubelet closes: only the pods say whether it is open."""
    if n.kubelet is None or n.kubelet.key[0] != 1:
        _not_judged(
            n.name, [p for p in n.pods if p.repositories], "its kubelet's version is not one this can compare", out
        )
        return
    for p in n.pods:
        if not p.repositories:
            continue
        on = node_uses.driver(n.kubelet.key, p, gates.get(n.name))
        at = p.local()
        kind = "path" if at else "unreadable" if p.unread() else "address"
        # What was looked into is this repository, and whether it was in use then.
        key = f"{node_uses.NO_FIX}={p.owner}:{kind}{':waiting' * (on is None)}@{_digest(p.repositories)}"
        if on is False:
            out.note(f"{p.owner} has a gitRepo volume, which this node's kubelet does not set up", n.name)
        elif on is None:
            out.open(
                f"{node_uses.NO_FIX} (medium): {p.owner} has a gitRepo volume, and whether this kubelet sets one up "
                "is not known: from Kubernetes 1.33 on only with the feature gate GitRepoVolumeDriver, and not "
                "from 1.36 on. The answer of its /configz says so (--kubelet-config)",
                n.name,
                key,
            )
        else:
            out.in_use.append((n.name, key))
            row = (node_uses.NO_FIX, key)
            says = {
                "path": " This one gives no address of another machine. That is why it is high here: the advisory "
                "says medium for all.",
                "unreadable": " What this one gives cannot be read.",
                "address": " This one gives an address.",
            }[kind]
            out.find(
                row,
                n.name,
                Finding(
                    node_uses.NO_FIX,
                    "high" if at else "medium",
                    f"{p.owner} clones something on the node itself: {at}" if at else f"{p.owner} has a gitRepo volume",
                    "No version of Kubernetes fixes this: whoever makes such a volume can read the git repositories of "
                    f"other pods on the node by giving a path in place of an address.{says}",
                    "Clone in an init container into an emptyDir, and refuse gitRepo volumes by policy.",
                    node_uses.SOURCE,
                    key,
                ),
            )
            out.findings[row].used.append(f"{p.ref} on {n.name} has a gitRepo volume")


def _not_judged(node: str, pods: Sequence[node_uses.Pod], why: str, out: _Report) -> None:
    for p in pods:
        what = "a gitRepo volume" if p.repositories else f"the annotation {p.systemd[0][:120]}"
        key = f"pod-not-judged={p.owner}@{_digest((node, p.repositories, p.systemd))}"
        out.open(f"{p.owner} has {what}, which holes of some versions take, and {why}", node, key)


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:10]


def _line(read: Read) -> str:
    return f"{read.key[0]}.{read.key[1]}"


# -- the kubelet's settings -----------------------------------------------------------------------------------------


class _Unreadable(Exception):
    """Settings that cannot be judged, and why."""


def _settings(docs: Sequence[Document]) -> tuple[Obj, bool]:
    """(the settings, whether they are what the running kubelet uses)."""
    held = [d for d in docs if d.data is not None]
    if len(held) != 1:
        raise _Unreadable(f"the kubelet settings file holds {len(held)} documents, not one")
    if held[0].duplicate_keys:
        raise _Unreadable("a key is written twice in the kubelet settings, and which one counts depends on the reader")
    o = held[0].data
    if isinstance(o, dict) and isinstance(o.get("kubeletconfig"), dict):
        if len(o) != 1:
            raise _Unreadable(
                "the kubelet settings file holds more than the answer of /configz, so what counts is unclear"
            )
        return o["kubeletconfig"], True
    if isinstance(o, dict) and o.get("kind") == _KUBELET_KIND:
        if o.get("apiVersion") != "kubelet.config.k8s.io/v1beta1":
            raise _Unreadable("the KubeletConfiguration is not kubelet.config.k8s.io/v1beta1, the version this reads")
        return o, False
    raise _Unreadable("the kubelet settings file is neither the answer of /configz nor a KubeletConfiguration")


def _at(o: Obj, *path: str) -> object:
    """The value at ``path``, None when it is absent; a level of another shape is not an absence."""
    at: object = o
    for i, key in enumerate(path):
        if at is None:
            return None
        if not isinstance(at, dict):
            raise _Unreadable(f"{'.'.join(path[:i])} in the kubelet settings is not a mapping")
        at = at.get(key)
    return at


def judge_settings(o: Obj, live: bool) -> tuple[list[Finding], list[str], list[str]]:
    """(findings, what is not settled, notes) for one kubelet's settings."""
    unsettled: list[str] = []
    anonymous = _at(o, "authentication", "anonymous", "enabled")
    mode = _at(o, "authorization", "mode")
    port = _at(o, "readOnlyPort")
    if live:
        port = 0 if port is None else port
    else:
        anonymous = False if anonymous is None else anonymous
        mode = "Webhook" if mode in (None, "") else mode
        port = 0 if port is None else port
    if not isinstance(anonymous, bool):
        unsettled.append("authentication.anonymous.enabled is missing or is not true or false")
    if mode not in ("Webhook", "AlwaysAllow"):
        unsettled.append("authorization.mode is missing or is neither Webhook nor AlwaysAllow")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        unsettled.append("readOnlyPort is not a port number")
        port = 0
    found = []
    if mode == "AlwaysAllow" and anonymous is True:
        found.append(
            Finding(
                "kubelet-open",
                "critical",
                "the kubelet lets anybody run commands in any pod of the node",
                "authorization.mode is AlwaysAllow and authentication.anonymous.enabled is true: whoever reaches its "
                "port can read, run and stop what is on the node.",
                "Set authentication.anonymous.enabled: false and authorization.mode: Webhook.",
                _KUBELET_DOC,
            )
        )
    elif mode == "AlwaysAllow":
        found.append(
            Finding(
                "kubelet-allows-everyone-signed-in",
                "high",
                "any account the kubelet accepts can run commands in any pod of the node",
                "authorization.mode is AlwaysAllow, so the cluster's permissions are not asked.",
                "Set authorization.mode: Webhook.",
                _KUBELET_DOC,
            )
        )
    elif anonymous is True:
        found.append(
            Finding(
                "kubelet-anonymous",
                "medium",
                "the kubelet accepts requests without a sign-in",
                "authentication.anonymous.enabled is true. What such a request may do is then only up to the "
                "permissions of system:anonymous and system:unauthenticated.",
                "Set authentication.anonymous.enabled: false.",
                _KUBELET_DOC,
            )
        )
    if port:
        inside = _at(o, "address") in ("127.0.0.1", "::1")
        found.append(
            Finding(
                "kubelet-read-only-port",
                "low" if inside else "medium",
                "the kubelet shows the node's pods without a sign-in",
                f"readOnlyPort is {port}: the names, images and environment of the node's pods are readable by "
                + ("anything on the node itself." if inside else "whoever reaches the port, pods included."),
                "Set readOnlyPort: 0.",
                _KUBELET_DOC,
            )
        )
    notes = []
    if _at(o, "seccompDefault") is not True:
        notes.append("seccompDefault is not on: a pod that names no seccomp profile runs without one")
    limit = _at(o, "podPidsLimit")
    if limit is None or (isinstance(limit, int) and limit <= 0):
        notes.append("podPidsLimit is not set: one pod can use up the node's process numbers")
    return found, unsettled, notes


# -- the report -----------------------------------------------------------------------------------------------------


def report(
    files: Sequence[tuple[str, Sequence[Document]]],
    settings: Sequence[tuple[str, Sequence[Document]]] = (),
    accepted: Iterable[str] = (),
    *,
    no_overrides: bool = False,
    today: date | None = None,
) -> dict[str, Any]:
    """``settings`` is (node name, the documents of its settings file). ``no_overrides``: the caller checked that no
    flag and no drop-in file changes what those files say. ``accepted`` is what somebody looked into, as the report
    prints it: a CVE only for the version it was looked up for, so that no other node goes with it."""
    from kube_noob.sanitize import visible

    today = today or datetime.now(UTC).date()
    out = _Report()
    nodes = read_nodes(files, out)
    placed = node_uses.read(files)
    gates = _gates(settings)
    for n in nodes:
        n.pods = placed.using.get(n.name, [])
        _judge_versions(n, out, today)
        _judge_git(n, gates, out)
        _judge_system(n, out, today)
    _judge_rollout(files, nodes, out)
    if files and not nodes:
        out.open("no Node could be read from the files", "-")
    names = {n.name for n in nodes}
    for who in sorted(set(placed.using) - names):
        _not_judged(who, placed.using[who], "the files hold no Node of that name that could be read", out)
    for who, ref in placed.twice:
        out.open(f"pod {ref} writes a key twice, and which one counts depends on the reader", who or "-")
    judged: set[str] = set()
    for name, docs in settings:
        if name in judged:
            out.open("two settings files are given for this node", name)
        judged.add(name)
        if files and name not in names:
            out.open("settings are given for a node the files do not hold", name)
        _one_kubelet(name, docs, out, no_overrides)
    if settings:
        for name in sorted(names - judged):
            out.open("no kubelet settings are given for this node", name)
    checked = min(CHECKED, node_os.CHECKED)
    age = (today - checked).days
    if nodes and not 0 <= age <= FRESH_DAYS:
        out.open(
            f"the list of fixes was last checked on {checked}: update kube-noob before relying on a node having "
            "nothing against it",
            "-",
        )
    for f in out.findings.values():
        f.key = f.key or f.id
    known = {f.key for f in out.findings.values()} | {key for _, key in out.unsettled if key}
    printed = {visible(k): k for k in known}  # a name with something invisible in it is not printed as it is
    asked = {a if a in known else printed.get(a, a) for a in map(str, accepted)}
    for a in sorted(asked - known):
        out.open(f"nothing here is accepted as {visible(a)}: give it exactly as the report prints it", "-")
    take = asked & known
    rows = sorted(
        out.findings.values(), key=lambda f: (f.key in take, _ORDER.index(f.severity), not f.used, f.id, f.title)
    )
    counted = [f for f in rows if f.key not in take]
    left = {k: who for k, who in out.unsettled.items() if k[1] not in take}
    first, unseen = _first(files, nodes, counted, out, take)
    return {
        "verdict": "at-risk" if counted else "not-determined" if left else "ok",
        "nodes": len(nodes),
        "kubeletSettings": len(judged),
        "fixesChecked": CHECKED.isoformat(),
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "title": visible(f.title),
                "detail": visible(f.detail),
                "fix": visible(f.fix),
                "source": f.source,
                "nodes": [visible(n) for n in sorted(set(f.nodes)) if n != "-"],
                "usedBy": [visible(x) for x in sorted(set(f.used))],
                "acceptAs": visible(f.key),
                "accepted": f.key in take,
            }
            for f in rows
        ],
        "notDetermined": _who(left, visible),
        "acceptedUndetermined": _who({k: who for k, who in out.unsettled.items() if k[1] in take}, visible),
        "notes": _who({(what, ""): who for what, who in out.notes.items()}, visible),
        "patchFirst": [
            {**row, "node": visible(row["node"]), "reachedPods": [visible(p) for p in row["reachedPods"]]}
            for row in first
        ],
        "patchFirstNotSeen": [visible(x) for x in unseen],
        "limits": [
            *_LIMITS,
            *([] if settings else ["The kubelet's settings are not read: give them with --kubelet-config."]),
            *(
                []
                if placed.nodes & names or not nodes
                else [
                    "No pod that runs on one of these nodes is in the files, so whether one uses what a "
                    "hole takes was not looked at."
                ]
            ),
        ],
    }


def _gates(settings: Sequence[tuple[str, Sequence[Document]]]) -> dict[str, Obj]:
    """The feature gates of each running kubelet whose settings are given. A file is not what runs."""
    held: dict[str, Obj] = {}
    times = Counter(name for name, _ in settings)
    for name, docs in settings:
        try:
            o, live = _settings(docs)
        except _Unreadable:
            continue
        gates = o.get("featureGates")
        if times[name] == 1 and live and (gates is None or isinstance(gates, dict)):
            held[name] = gates or {}
    return held


def _who(rows: dict[tuple[str, str], list[str]], visible: Any) -> list[dict[str, Any]]:
    return [
        {
            "what": visible(what),
            "nodes": [visible(n) for n in sorted(set(who)) if n != "-"],
            **({"acceptAs": visible(key)} if key else {}),
        }
        for (what, key), who in rows.items()
    ]


def _one_kubelet(name: str, docs: Sequence[Document], out: _Report, no_overrides: bool) -> None:
    try:
        o, live = _settings(docs)
        found, unsettled, notes = judge_settings(o, live)
    except _Unreadable as exc:
        out.open(str(exc), name)
        return
    for f in found:
        out.find((f.id, f.severity, f.detail), name, f)
    for why in unsettled:
        out.open(why, name)
    for what in notes:
        out.note(what, name)
    if not live and not no_overrides:
        out.open(
            "the settings come from a file, and a flag or a drop-in file of the kubelet wins over it. Give the "
            "answer of /configz, or --no-kubelet-overrides once you have checked there is neither",
            name,
        )


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def _names(nodes: list[str]) -> str:
    more = f" and {len(nodes) - 3} more" if len(nodes) > 3 else ""
    return ", ".join(nodes[:3]) + more


def text(r: dict[str, Any]) -> str:
    counts = f"{r['nodes']} node(s) read, kubelet settings of {r['kubeletSettings']}"
    lines = [f"kube-noob posture nodes: {r['verdict']}", f"{counts}; fixes as published on {r['fixesChecked']}"]
    for f in r["findings"]:
        mark = "kept" if f["accepted"] else f["severity"].upper()
        lines.append(f"{mark} {f['id']}: {f['title']}")
        if f["nodes"]:
            lines.append(f"  nodes: {_names(f['nodes'])}")
        lines.append(f"  {f['detail']}")
        if f["usedBy"]:
            lines.append(f"  in use there: {_some(f['usedBy'])}. That may be ordinary use: look at it first")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines.append(f"  fix: {f['fix']}")
            lines.append(f"  looked into and fine? --accept {shlex.quote(f['acceptAs'])}")
        lines.append(f"  source: {f['source']}")
    if r["patchFirst"]:
        lines.append("patch in this order:")
    for i, x in enumerate(r["patchFirst"][:_SHOWN], 1):
        role = "control plane, " if x["controlPlane"] else ""
        doubt = ("" if x["settled"] else ", not settled") + (
            f", in use there: {', '.join(x['inUse'])}" if x["inUse"] else ""
        )
        lines.append(
            f"  {i}. {x['node']}: {role}{x['reachable']}, worst {x['worst']}{doubt}; {x['podsReached']} of "
            f"{x['pods']} pod(s) reachable, {x['podsWithAWayOut']} with a way out of the container"
        )
    if len(r["patchFirst"]) > _SHOWN:
        lines.append(f"  and {len(r['patchFirst']) - _SHOWN} more, all in the JSON")
    lines += [f"  not seen: {x}" for x in r["patchFirstNotSeen"]]
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
        ("worth knowing, not counted", r["notes"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {x['what']}" + (f" [{_names(x['nodes'])}]" if x["nodes"] else ""))
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines.append("limits:")
    lines += [f"  - {x}" for x in r["limits"]]
    return "\n".join(lines)
