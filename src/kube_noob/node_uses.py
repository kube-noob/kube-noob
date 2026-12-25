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

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from kube_noob.yamlio import Document

Obj = dict[str, Any]

NO_FIX = "CVE-2025-1767"
SOURCE = "https://groups.google.com/g/kubernetes-security-announce/c/19irihsKg7s"
_SYSTEMD = "org.systemd.property."
#: The first minor whose kubelet has the driver switched off, and the first without it
OFF_FROM, GONE_FROM = 33, 36


@dataclass(frozen=True)
class Pod:
    ref: str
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
            return f"the annotation {self.systemd[0]}"
        return ""

    def local(self) -> str:
        """A repository of it that lies on the node, or ""."""
        return next((r for r in self.repositories if r.startswith(("/", "file:"))), "")


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _started(status: Obj) -> bool:
    if status.get("phase") == "Running":
        return True
    held = status.get("containerStatuses"), status.get("initContainerStatuses")
    states = [_dict(c.get("state")) for rows in held if isinstance(rows, list) for c in rows if isinstance(c, dict)]
    return any("running" in s or "terminated" in s for s in states)


def read(files: Sequence[tuple[str, Sequence[Document]]]) -> tuple[dict[str, list[Pod]], bool]:
    """(node -> its pods that use one of these, whether the files hold any pod that runs on a node)."""
    found: dict[str, dict[str, Pod]] = defaultdict(dict)
    seen = False
    for _, docs in files:
        for d in docs:
            o = _dict(d.data)
            spec, meta, status = (_dict(o.get(k)) for k in ("spec", "metadata", "status"))
            node = spec.get("nodeName")
            if o.get("kind") != "Pod" or not isinstance(node, str) or not node:
                continue
            if status.get("phase") in ("Succeeded", "Failed"):
                continue
            seen = True
            volumes = spec.get("volumes")
            git = [v["gitRepo"] for v in volumes if isinstance(v, dict) and v.get("gitRepo") is not None] if isinstance(
                volumes, list
            ) else []  # fmt: skip
            repositories = tuple(r if isinstance(r := _dict(g).get("repository"), str) else "" for g in git)
            systemd = tuple(sorted(k for k in _dict(meta.get("annotations")) if str(k).startswith(_SYSTEMD)))
            if repositories or systemd:
                ref = f"{meta.get('namespace') or 'default'}/{meta.get('name')}"
                found[node][ref] = Pod(ref, repositories, systemd, _started(status))
    return {node: [pods[r] for r in sorted(pods)] for node, pods in found.items()}, seen


def driver(minor: int, pod: Pod, settings: Mapping[str, object] | None) -> bool | None:
    """Whether the node's kubelet sets up a gitRepo volume; None when that is not known. ``settings`` are the feature
    gates of the running kubelet, where they are given."""
    if minor < OFF_FROM:
        return True
    if minor >= GONE_FROM:
        return False
    if pod.started:
        return True  # it could not have started without, here or before an upgrade of the kubelet
    said = None if settings is None else settings.get("GitRepoVolumeDriver")
    if isinstance(said, bool):
        return said
    # The two that stand for many gates at once may switch it on.
    return None if settings is None or settings.get("AllAlpha") or settings.get("AllBeta") else False
