"""Which pods on a node use the very thing a hole of that node takes (G666).

A list of versions says what could be done to a node. For a few holes the way in is written in the pod itself, so the
pods that run there say whether somebody already uses it:

- CVE-2024-10220 and CVE-2025-1767 take a ``gitRepo`` volume. The second has no fix in any version, and is about a
  repository on the node: a path in place of an address. The kubelet's driver for these volumes is off by default from
  1.33 (``GitRepoVolumeDriver``) and gone after 1.35 (KEP-5040), and a pod that runs with one shows that it is on.
- CVE-2024-3154 takes an annotation of the pod that starts with ``org.systemd.property.``, on CRI-O.

Using it is no proof of an attack: both were meant for ordinary use.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.yamlio import Document

Obj = dict[str, Any]

NO_FIX = "CVE-2025-1767"
SOURCE = "https://groups.google.com/g/kubernetes-security-announce/c/19irihsKg7s"
_SYSTEMD = "org.systemd.property."
#: The first minor whose kubelet has the driver switched off, and the first without it
OFF_FROM, GONE_FROM = 33, 36


#: What git takes for the address of another machine: a scheme it fetches with, or [user@]host:path
_ADDRESS = re.compile(r"(?i)(?:https?|ssh|git|ftps?)://.|(?!file:)(?:[\w.-]{1,64}@)?[a-z0-9.-]{2,253}:[^:]")
_CUT, _NAMES = 120, 300
_SELF = re.compile(r"(?i)(?:[a-z]+://)?(?:[^/@]*@)?(?:localhost|127(?:\.[0-9]{1,3}){3}|\[::1\])(?:[:/]|\Z)")


@dataclass(frozen=True)
class Pod:
    ref: str
    #: The controller that made it, or the pod itself: many pods of one are one thing to look at
    owner: str
    #: The repositories of its gitRepo volumes, "" for one that cannot be read
    repositories: tuple[str, ...]
    systemd: tuple[str, ...]
    #: Its containers were started, so its volumes were set up
    started: bool

    def uses(self, cve: str) -> str:
        """What of the pod uses this hole's way in, or ""."""
        if cve == "CVE-2024-10220" and self.repositories:
            return "a gitRepo volume"
        if cve == "CVE-2024-3154" and self.systemd:
            return f"the annotation {self.systemd[0][:_CUT]}"
        return ""

    def local(self) -> str:
        """A repository of it that is no address of another machine: a path of the node, or something else git takes."""
        return next((x[:_CUT] for x in self.repositories if x and (_SELF.match(x) or not _ADDRESS.match(x))), "")

    def unread(self) -> bool:
        return "" in self.repositories


@dataclass
class Placed:
    """The pods of the files that run on a node."""

    #: node -> its pods that use one of these
    using: dict[str, list[Pod]] = field(default_factory=dict)
    #: The nodes any pod runs on
    nodes: set[str] = field(default_factory=set)
    #: (node, pod) of a pod that writes a key twice: which one counts depends on the reader
    twice: list[tuple[str, str]] = field(default_factory=list)


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _started(status: Obj) -> bool:
    if status.get("phase") == "Running":
        return True
    held = status.get("containerStatuses"), status.get("initContainerStatuses")
    rows = [c for some in held if isinstance(some, list) for c in some if isinstance(c, dict)]
    states = [_dict(c.get(k)) for c in rows for k in ("state", "lastState")]
    return any("running" in s or "terminated" in s for s in states)


def _owner(meta: Obj, own: str) -> str:
    refs = meta.get("ownerReferences")
    for o in refs if isinstance(refs, list) else []:
        if not isinstance(o, dict) or o.get("controller") is not True or o.get("kind") == "Node":
            continue
        if isinstance(kind := o.get("kind"), str) and isinstance(name := o.get("name"), str):
            return f"{meta.get('namespace') or 'default'}/{kind}/{name}"[:_NAMES]
    return own


def _repositories(volumes: object) -> tuple[str, ...]:
    git = [v["gitRepo"] for v in volumes if isinstance(v, dict) and v.get("gitRepo") is not None] if isinstance(
        volumes, list
    ) else []  # fmt: skip
    return tuple(x if isinstance(x := _dict(g).get("repository"), str) else "" for g in git)


def read(files: Sequence[tuple[str, Sequence[Document]]]) -> Placed:
    out = Placed()
    found: dict[str, dict[str, Pod]] = defaultdict(dict)
    for _, docs in files:
        for d in docs:
            o = _dict(d.data)
            spec, meta, status = (_dict(o.get(k)) for k in ("spec", "metadata", "status"))
            node = spec.get("nodeName")
            ref = f"{meta.get('namespace') or 'default'}/{meta.get('name')}"[:_NAMES]
            # Before anything is taken from it: the key that is there twice may be the kind, or hold the node's name.
            if d.duplicate_keys and (o.get("kind") == "Pod" or any(path == ("kind",) for path, _ in d.duplicate_keys)):
                out.twice.append((node if isinstance(node, str) else "", ref))
                continue
            if o.get("kind") != "Pod" or not isinstance(node, str) or not node:
                continue
            if status.get("phase") in ("Succeeded", "Failed"):
                continue
            out.nodes.add(node)
            repositories = _repositories(spec.get("volumes"))
            systemd = tuple(sorted(str(k) for k in _dict(meta.get("annotations")) if str(k).startswith(_SYSTEMD)))
            if not (repositories or systemd):
                continue
            pod = Pod(ref, _owner(meta, ref), repositories, systemd, _started(status))
            if was := found[node].get(ref):  # one name in two files: what either of them says counts
                pod = Pod(
                    ref, was.owner, tuple(dict.fromkeys((*was.repositories, *pod.repositories))),
                    tuple(sorted({*was.systemd, *pod.systemd})), was.started or pod.started,
                )  # fmt: skip
            found[node][ref] = pod
    out.using = {node: [pods[x] for x in sorted(pods)] for node, pods in found.items()}
    return out


def driver(version: tuple[int, int, int, int], pod: Pod, gates: Mapping[str, object] | None) -> bool | None:
    """Whether a kubelet of this version of Kubernetes 1 sets up a gitRepo volume; None when that is not known.
    ``gates`` are the feature gates of the running kubelet, where they are given."""
    _, minor, patch, final = version
    if minor < OFF_FROM:
        return True
    if minor > GONE_FROM or (minor == GONE_FROM and (patch or final)):
        return False
    if minor == GONE_FROM:
        return None  # a pre-release: whether it was taken out before or after is not known here
    if pod.started:
        return True  # it could not have started without, here or before an upgrade of the kubelet
    if gates is None or gates.get("AllAlpha") or gates.get("AllBeta"):  # these two may switch it on
        said = None if gates is None else gates.get("GitRepoVolumeDriver")
        return said if isinstance(said, bool) else None
    # When the 1.33 pre-releases switched it off is not known here.
    said = gates.get("GitRepoVolumeDriver", False if (minor, patch, final) != (OFF_FROM, 0, 0) else None)
    return said if isinstance(said, bool) else None
