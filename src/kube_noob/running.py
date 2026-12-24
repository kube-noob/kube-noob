"""``kube-noob posture images``: what each container runs, beside what was asked for (G633).

A manifest names an image by a tag, and a tag is a promise somebody else keeps. What was pulled stands in the pod's
status, on the node's word, and nobody compares the two. This reads exported pods and says:

- which tags stand for more than one digest on the same kind of node, so that "we run web:1.4" is not an answer;
- which images no registry gave to the node: they were loaded or built there, past every scan and signature check;
- which containers were asked for by digest and run under it, and what to write to pin the others.

What ``status.containerStatuses[].imageID`` is worth (containerd v2.1 and CRI-O v1.34, read 2026-12-24): both give the
first repository digest their store has for the image, and only without one the image's own id. An image can have
several such digests: the one of an index and the one of a manifest in it, or two pushes with the same content. So

- the same digest is the same image, and the digest that was asked for is what was asked for;
- another digest than the one asked for may still be the same image, and is not determined;
- two digests for one tag are a finding with containerd, which keeps what the registry gave for the tag, and are not
  determined with CRI-O, which may give the index on one node and the manifest on another.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.vuln.rank import parse_ref
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_SCHEME = re.compile(r"\A[a-z][a-z-]{0,30}://")
_ID = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
#: The lists of containers in a pod, each with the one that holds their status.
_LISTS = (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses"),
          ("ephemeralContainers", "ephemeralContainerStatuses"))  # fmt: skip
_MOST = 200  # pins that are listed

_LIMITS = [
    "The status is the node's word. Somebody who controls a node can write anything into it.",
    "A digest says which image it is, not whether your pipeline built it, whether it is signed or what holes it has.",
    "Two digests can hold the same files: a second push of the same build is one. Compare them in the registry.",
]


@dataclass(frozen=True)
class Box:
    pod: str
    name: str
    asked: str  # as the pod says it
    tag: str  # registry/repository:tag
    pinned: str  # the digest asked for, or ""
    digest: str  # the repository digest it runs under, or ""
    loaded: bool  # the node has no repository digest for it
    engine: str
    arch: str


@dataclass
class _Report:
    findings: list[dict[str, Any]] = field(default_factory=list)
    unsettled: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    notes: dict[str, list[str]] = field(default_factory=dict)

    def open(self, what: str, who: str, key: str = "") -> None:
        self.unsettled.setdefault((what, key), []).append(who)

    def note(self, what: str, who: str) -> None:
        self.notes.setdefault(what, []).append(who)


def _sub(o: Any, *path: str) -> Any:
    for p in path:
        o = o.get(p) if isinstance(o, dict) else None
    return o


def _objects(files: Sequence[tuple[str, Sequence[Document]]], out: _Report) -> Iterator[Obj]:
    for name, docs in files:
        for d in docs:
            if isinstance(d.data, dict):
                yield d.data
            elif d.data is not None:
                out.open("a document that is no object is not read", name)


def _boxes(pod: Obj, who: str, arch: str, out: _Report) -> Iterator[Box]:
    spec, status = pod.get("spec"), pod.get("status")
    if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list):
        out.open("a pod without a readable list of containers", who)
        return
    if not isinstance(status, dict) or not status:
        out.open("a pod without a status says what was asked for and not what runs: export it from the cluster", who)
        return
    for asked, told in _LISTS:
        held, said = spec.get(asked), status.get(told)
        if not isinstance(held or [], list) or not isinstance(said or [], list):
            out.open(f"its {asked} or their status are not a list", who)
            continue
        by = {s.get("name"): s for s in said or [] if isinstance(s, dict)}
        for c in held or []:
            name, image = (_sub(c, "name"), _sub(c, "image"))
            if not isinstance(name, str) or not isinstance(image, str) or not image:
                out.open("a container without a name or an image", who)
                continue
            raw = _sub(by.get(name), "imageID")
            if not isinstance(raw, str) or not raw:
                out.open("a container that has not started, or whose status says no image", f"{who}[{name}]")
                continue
            box = _box(who, name, image, raw, str(_sub(by[name], "containerID") or ""), arch)
            if box is None:
                out.open("a container whose status names its image in a way this does not read", f"{who}[{name}]")
            else:
                yield box


def _box(who: str, name: str, image: str, raw: str, container: str, arch: str) -> Box | None:
    said = _SCHEME.sub("", raw.strip())
    ran, want = parse_ref(said), parse_ref(image)
    loaded = bool(_ID.match(said))
    if not want.repository or not (loaded or (ran.digest and ran.repository)):
        return None
    tag = f"{want.registry}/{want.repository}:{want.tag or 'latest'}"
    return Box(who, name, image.strip(), tag, want.digest, "" if loaded else ran.digest, loaded,
               container.partition("://")[0] if "://" in container else "", arch)  # fmt: skip


def _judge_pinned(b: Box, out: _Report) -> bool:
    """Whether it runs under the digest that was asked for."""
    if b.digest == b.pinned:
        return True
    where = "an image without a registry's digest" if b.loaded else f"the digest {b.digest}"
    out.open(
        f"{b.asked} was asked for, and the node says {where}. One image can have several digests, so this may be the "
        "same one: `crictl inspecti` on the node lists all of them",
        f"{b.pod}[{b.name}]",
        f"digest:{b.asked}",
    )
    return False


def _judge_loaded(boxes: list[Box], out: _Report) -> None:
    by: dict[str, list[Box]] = defaultdict(list)
    for b in boxes:
        if b.loaded and not b.pinned:
            by[b.tag].append(b)
    for tag, held in sorted(by.items()):
        out.findings.append(_finding(
            "loaded-on-node", "medium", f"{tag} came to the node from no registry",
            "The node has no registry's digest for it, so it was loaded or built there. No registry scan, signature or "
            "pull rule saw it, and no other node gets the same one.",
            "Push it to your registry and name it by digest.", held, f"loaded:{tag}",
        ))  # fmt: skip


def _judge_tags(boxes: list[Box], out: _Report) -> None:
    by: dict[str, list[Box]] = defaultdict(list)
    for b in boxes:
        if b.digest and not b.pinned:
            by[b.tag].append(b)
    for tag, held in sorted(by.items()):
        if len({b.digest for b in held}) < 2:
            continue
        key, who = f"tag:{tag}", [f"{b.pod}[{b.name}]" for b in held]
        same: dict[tuple[str, str], set[str]] = defaultdict(set)
        for b in held:
            same[(b.engine, b.arch)].add(b.digest)
        proven = [k for k, digests in same.items() if len(digests) > 1 and k[0] == "containerd" and k[1]]
        if proven:
            engine, arch = proven[0]
            told = [b for b in held if (b.engine, b.arch) == (engine, arch)]
            out.findings.append(_finding(
                "tag-has-several-digests", "medium", f"{tag} is {_digests(told)} digests on {arch} nodes",
                "Pods that ask for the same tag do not run under the same digest, so the tag does not say what runs: "
                + _counted(told) + ".",
                "Name the image by digest, and restart the pods that run the one you do not want.", told, key,
            ))  # fmt: skip
            continue
        why = (
            "the kind of processor of their nodes is not known: give the Node objects too"
            if [b for b in held if not b.arch]
            else "one of their nodes does not run containerd, and another runtime may give the digest of the whole "
            "image on one node and of its part for one processor on another"
            if [b for b in held if b.engine != "containerd"]
            else "their nodes have different processors, and each may have its own part of one image"
        )
        for w in who:
            out.open(f"{tag} runs under {_digests(held)} digests, and {why}", w, key)


def _digests(held: list[Box]) -> int:
    return len({b.digest for b in held})


def _counted(held: list[Box]) -> str:
    by: dict[str, set[str]] = defaultdict(set)
    for b in held:
        by[b.digest].add(b.pod)
    rows = sorted(by.items(), key=lambda x: (-len(x[1]), x[0]))
    more = f", and {len(rows) - 4} more digests" if len(rows) > 4 else ""
    return ", ".join(f"{d} in {len(p)} pod{'' if len(p) == 1 else 's'}" for d, p in rows[:4]) + more


def _finding(kind: str, severity: str, title: str, detail: str, fix: str, held: list[Box], key: str) -> dict[str, Any]:
    return {"id": kind, "severity": severity, "title": title, "detail": detail, "fix": fix,
            "containers": sorted({f"{b.pod}[{b.name}]" for b in held}), "acceptAs": key}  # fmt: skip


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    from kube_noob.sanitize import visible

    out = _Report()
    objects = list(_objects(files, out))
    arches = {}
    for o in objects:
        if o.get("kind") == "Node":
            told = _sub(o, "status", "nodeInfo", "architecture")
            arches[str(_sub(o, "metadata", "name"))] = told if isinstance(told, str) else ""
    boxes: list[Box] = []
    pods, seen = 0, set()
    for o in objects:
        if o.get("kind") != "Pod":
            continue
        who = f"{_sub(o, 'metadata', 'namespace') or 'default'}/{_sub(o, 'metadata', 'name')}"
        if who in seen:
            out.open("a pod that is in the files twice is read once", who)
            continue
        seen.add(who)
        if _sub(o, "status", "phase") in {"Succeeded", "Failed"}:
            out.note("a pod that is done is not judged", who)
            continue
        pods += 1
        boxes += _boxes(o, who, arches.get(str(_sub(o, "spec", "nodeName")), ""), out)
    if not pods:
        out.open("no running pod could be read from the files: export them with `kubectl get pods -A -o yaml`", "-")
    pinned = [b for b in boxes if b.pinned]
    proven = [b for b in pinned if _judge_pinned(b, out)]
    _judge_loaded(boxes, out)
    _judge_tags(boxes, out)
    one = defaultdict(set)
    for b in boxes:
        if b.digest and not b.pinned:
            one[b.tag].add(b.digest)
    pins = [{"asked": t, "write": f"{t.rpartition(':')[0]}@{min(d)}"} for t, d in sorted(one.items()) if len(d) == 1]

    known = {f["acceptAs"] for f in out.findings} | {key for _, key in out.unsettled if key}
    asked = {str(a) for a in accepted}
    for a in sorted(asked - known):
        out.open(f"nothing here is accepted as {a}: give it exactly as the report prints it", "-")
    take = asked & known
    left = {k: who for k, who in out.unsettled.items() if k[1] not in take}
    counted = [f for f in out.findings if f["acceptAs"] not in take]
    return {
        "verdict": "at-risk" if counted else "not-determined" if left else "ok",
        "pods": pods,
        "containers": len(boxes),
        "byDigest": len(proven),
        "byTag": len([b for b in boxes if not b.pinned]),
        "findings": [
            {k: [visible(x) for x in v] if isinstance(v, list) else visible(v) for k, v in f.items()}
            | {"accepted": f["acceptAs"] in take}
            for f in out.findings
        ],
        "notDetermined": _rows(left, visible),
        "acceptedUndetermined": _rows({k: w for k, w in out.unsettled.items() if k[1] in take}, visible),
        "pins": [{k: visible(v) for k, v in p.items()} for p in pins],
        "notes": _rows({(what, ""): who for what, who in out.notes.items()}, visible),
        "limits": _LIMITS,
    }


def _rows(rows: dict[tuple[str, str], list[str]], visible: Any) -> list[dict[str, Any]]:
    return [
        {
            "what": visible(what),
            "containers": [visible(w) for w in sorted(set(who)) if w != "-"],
            **({"acceptAs": visible(key)} if key else {}),
        }
        for (what, key), who in rows.items()
    ]


def exit_code(r: dict[str, Any]) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def _some(names: list[str]) -> str:
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")


def text(r: dict[str, Any]) -> str:
    lines = [
        f"kube-noob posture images: {r['verdict']}",
        f"{r['pods']} running pods, {r['containers']} containers read: {r['byDigest']} run under the digest they ask "
        f"for, {r['byTag']} ask for a tag",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  containers: {_some(f['containers'])}")
        lines.append(f"  {f['detail']}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept '{f['acceptAs']}'"]
    for title, rows in (
        ("not determined", r["notDetermined"]),
        ("not determined, accepted with --accept and not counted", r["acceptedUndetermined"]),
        ("worth knowing, not counted", r["notes"]),
    ):
        if rows:
            lines.append(f"{title}:")
        for x in rows:
            lines.append(f"  - {x['what']}" + (f" [{_some(x['containers'])}]" if x["containers"] else ""))
            if title == "not determined" and "acceptAs" in x:
                lines.append(f"    looked into and fine? --accept '{x['acceptAs']}'")
    if r["pins"]:
        lines.append("to run the same image next time, write:")
        lines += [f"  - {p['asked']} -> {p['write']}" for p in r["pins"][:_MOST]]
        if len(r["pins"]) > _MOST:
            lines.append(f"  - and {len(r['pins']) - _MOST} more (--format json lists all of them)")
    lines.append("limits:")
    lines += [f"  - {x}" for x in r["limits"]]
    return "\n".join(lines)
