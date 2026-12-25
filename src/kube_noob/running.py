"""``kube-noob posture images``: what each container runs, beside what was asked for (G635).

A manifest names an image by a tag, and a tag is a promise somebody else keeps. What was pulled stands in the pod's
status, on the node's word, and nobody compares the two. This reads exported pods and nodes and says:

- which tags the registry gave out as more than one digest, so that "we run web:1.4" is not an answer;
- which images the kubelet did not pull: they were loaded, built or pulled on the node by something else;
- which containers were asked for by digest and run it, and what to write to pin the others.

What the two objects are worth (kubelet v1.35, containerd v2.1 and CRI-O v1.34, read 2026-12-24):

- ``status.containerStatuses[].imageID`` is one of the repository digests the node's store has for the image, the first
  in the alphabet, and the image's own id when it has none. One image can have several: the digest of an index and of a
  manifest in it, two pushes of the same content, two repositories. So the same digest is the same image, and another
  digest may still be.
- ``status.images`` of the Node lists every name the store has for an image, digests first: at most five names for each
  of the fifty largest images, unless somebody set another number, and up to a minute late. When the kubelet pulls a
  tag, containerd writes down the digest the registry gave for it. So two nodes whose lists for the running image have
  no digest of that repository in common were given two digests, and one with none was not given any by the kubelet. A
  list that does not have the tag at all may be older than the pull, and proves neither.
- CRI-O makes such names up from every tag and every digest it has, also for an image that was loaded by hand. Nothing
  is concluded there from a digest that is missing or different.
"""

from __future__ import annotations

import re
import shlex
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob.receipt import digest_of
from kube_noob.vuln.rank import ImageRef, parse_ref
from kube_noob.yamlio import Document

Obj = dict[str, Any]
_SCHEME = re.compile(r"\A[a-z][a-z-]{0,30}://")
_ID = re.compile(r"\A(sha256:)?[0-9a-f]{64}\Z")
_NAMES = 5  # the kubelet lists no more of one image
#: The lists of containers in a pod, each with the one that holds their status.
_LISTS = (("initContainers", "initContainerStatuses"), ("containers", "containerStatuses"),
          ("ephemeralContainers", "ephemeralContainerStatuses"))  # fmt: skip
_MOST = 200  # pins that are listed

_LIMITS = [
    "The status is the node's word. Somebody who controls a node can write anything into it.",
    "A digest says which image it is, not whether your pipeline built it, whether it is signed or what holes it has.",
    "Two digests can hold the same files: a second push of the same build is one. Compare them in the registry.",
    "On nodes that run CRI-O an image that was loaded by hand looks like one that was pulled, and is not found.",
]


@dataclass(frozen=True)
class Box:
    pod: str
    name: str
    asked: str  # as the pod says it
    tag: str  # registry/repository:tag
    pinned: str  # the digest asked for, or ""
    ran: str  # the digest or id in the status
    given: frozenset[str]  # the digests of the repository asked for that the image has on this node
    listed: bool  # the node lists the image with all its names
    named: bool  # and the tag asked for is one of them
    known: bool  # the node has the tag asked for on one of its images
    engine: str
    platform: str = ""  # the node's system and processor, as in linux/arm64, where the Node object says them
    bare: bool = False  # the status has the image's own id and no digest of a repository

    @property
    def where(self) -> str:
        return f"{self.pod}[{self.name}]"


class _Node:
    """The images a node lists, each with the names it has there."""

    def __init__(self, o: Obj) -> None:
        self.images: list[tuple[list[ImageRef], bool]] = []
        arch, system = (_sub(o, "status", "nodeInfo", k) for k in ("architecture", "operatingSystem"))
        self.platform = f"{system or 'linux'}/{arch}" if isinstance(arch, str) and arch else ""
        held = _sub(o, "status", "images")
        for x in held if isinstance(held, list) else []:
            names = x.get("names") if isinstance(x, dict) else None
            told = [n for n in names if isinstance(n, str)] if isinstance(names, list) else []
            self.images.append(([parse_ref(n) for n in told], len(told) < _NAMES))

    def knows(self, tag: str) -> bool:
        return tag in {_tag(n) for names, _ in self.images for n in names if n.tag}

    def find(self, digest: str, tag: str) -> tuple[list[ImageRef], bool] | None:
        """The image with this digest. One that has none is found by the tag, when that is what it is called there."""
        for names, whole in self.images:
            if digest in {n.digest for n in names if n.digest}:
                return names, whole
        for names, whole in self.images:
            if tag in {_tag(n) for n in names if not n.digest} and not {n.digest for n in names} - {""}:
                return names, whole
        return None


def _tag(r: ImageRef) -> str:
    return f"{r.registry}/{r.repository}:{r.tag or 'latest'}"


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


def _boxes(pod: Obj, who: str, nodes: dict[str, _Node], out: _Report) -> Iterator[Box]:
    spec, status = pod.get("spec"), pod.get("status")
    if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list):
        out.open("a pod without a readable list of containers", who)
        return
    if not isinstance(status, dict) or not status:
        out.open("a pod without a status says what was asked for and not what runs: export it from the cluster", who)
        return
    node = nodes.get(str(spec.get("nodeName")))
    for asked, told in _LISTS:
        held, said = spec.get(asked), status.get(told)
        if not isinstance(held or [], list) or not isinstance(said or [], list):
            out.open(f"its {asked} or their status are not a list", who)
            continue
        by = {s["name"]: s for s in said or [] if isinstance(s, dict) and isinstance(s.get("name"), str)}
        for c in held or []:
            name, image = (_sub(c, "name"), _sub(c, "image"))
            if not isinstance(name, str) or not isinstance(image, str) or not image:
                out.open("a container without a name or an image", who)
                continue
            raw = _sub(by.get(name), "imageID")
            if not isinstance(raw, str) or not raw:
                out.open("a container that has not started, or whose status says no image", f"{who}[{name}]")
                continue
            box = _box(who, name, image, raw, str(_sub(by[name], "containerID") or ""), node)
            if box is None:
                out.open("a container whose status names its image in a way this does not read", f"{who}[{name}]")
            else:
                yield box


def _box(who: str, name: str, image: str, raw: str, container: str, node: _Node | None) -> Box | None:
    said, engine = _SCHEME.sub("", raw.strip()), container.partition("://")[0] if "://" in container else ""
    ran, want, bare = parse_ref(said), parse_ref(image), bool(_ID.match(said))
    if not want.repository or not (bare or (ran.digest and ran.repository)):
        return None
    if engine not in {"", "containerd"} and not bare and want.registry == "docker.io" and "docker.io" not in image:
        # Which registry a short name means is a setting of the node there, and the status says what came of it.
        want = replace(want, registry=ran.registry, repository=ran.repository)
    digest = said if bare else ran.digest
    names, whole = (node.find(digest, _tag(want)) if node else None) or ([], False)
    of = [n for n in ([] if bare else [ran]) + names if n.digest]
    given = {n.digest for n in of if (n.registry, n.repository) == (want.registry, want.repository)}
    tag = _tag(want)
    named, known = tag in {_tag(n) for n in names if n.tag}, node is not None and node.knows(tag)
    platform = node.platform if node else ""
    return Box(who, name, image.strip(), tag, want.digest, digest, frozenset(given), whole, named, known, engine,
               platform, bare)  # fmt: skip


def _judge_pinned(b: Box, out: _Report) -> bool:
    """Whether it runs what was asked for by digest."""
    if b.pinned in {b.ran, *b.given}:
        return True
    out.open(
        f"{b.asked} was asked for, and the node says {b.ran}. One image can have several digests, so this may be the "
        "same one: `crictl inspecti` on the node lists all of them",
        b.where,
        _key("digest", b.asked, [b]),
    )
    return False


def _judge_loaded(boxes: list[Box], out: _Report) -> None:
    by: dict[str, list[Box]] = defaultdict(list)
    for b in boxes:
        if not b.given and not b.pinned:
            by[b.tag].append(b)
    for tag, held in sorted(by.items()):
        proven = [b for b in held if _not_pulled(b)]
        if proven:
            out.findings.append(_finding(
                "not-pulled", "medium", f"{tag} was not pulled by the kubelet",
                "The image that has this name on the node has no digest of that repository. The kubelet leaves "
                "one for every image it pulls, so this one was loaded, built, renamed or pulled there by something "
                "else, and what your cluster checks at a pull did not see it.",
                "Push it to your registry, name it by digest, and find out how it got there.", proven,
                _key("not-pulled", tag, proven),
            ))  # fmt: skip
        rest = [b for b in held if not _not_pulled(b)]
        key = _key("open-not-pulled", tag, held)
        for b in rest:
            out.open(f"{tag} runs without a digest of its repository, and the files do not say why. {_why(b)}",
                     b.where, key)  # fmt: skip


def _not_pulled(b: Box) -> bool:
    """A list that is older than the pull has neither the tag nor the digest. Whoever loads an image leaves the tag."""
    return b.engine == "containerd" and b.listed and b.named


def _why(b: Box) -> str:
    if b.engine != "containerd":
        return "This is only settled for containerd"
    return (
        "Give the Node objects too, exported a minute after the pods started. A node lists its fifty largest images "
        "with at most five names each, and one that was removed there while a container still runs it is not in it"
    )


def _judge_tags(boxes: list[Box], out: _Report) -> list[dict[str, str]]:
    """Whether each tag stands for one digest. Returns what to write for those that do."""
    by: dict[str, list[Box]] = defaultdict(list)
    for b in boxes:
        if b.given and not b.pinned:
            by[b.tag].append(b)
    pins = []
    for tag, held in sorted(by.items()):
        common = frozenset.intersection(*(b.given for b in held))
        if common:  # each node was given this one, or has the image under it
            notes = ["check that the registry has it"] if [b for b in held if b.engine != "containerd"] else []
            if len(common) > 1:
                notes.append(f"one of {len(common)} digests it has there: take the one for all your processors")
            pins.append({"asked": tag, "write": f"{tag.rpartition(':')[0]}@{min(common)}", "note": "; ".join(notes)})
            continue
        key = _key("tag", tag, held)
        # Without the tag on any image the list is older than the pull, and its digests are not all there are.
        apart = _apart([b for b in held if b.listed and b.known and b.engine == "containerd"])
        if apart:
            out.findings.append(_finding(
                "tag-has-several-digests", "medium", f"{tag} stands for {len(apart)} digests",
                "The registry gave out different digests for the same tag, so the tag does not say what runs: "
                + _counted(apart) + ".",
                "Name the image by digest, and restart the pods that run the one you do not want.",
                [b for group in apart for b in group], key,
            ))  # fmt: skip
            continue
        said = f"{tag} runs under {len({b.ran for b in held})} digests, and one image can have several. "
        other = [b for b in held if b.engine != "containerd"]
        why = said + ("This is only settled for nodes that run containerd" if other else _why(held[0]))
        key = _key("open-tag", tag, held)
        for b in held:
            out.open(why, b.where, key)
    return pins


def _apart(held: list[Box]) -> list[list[Box]]:
    """The containers by the digests their nodes were given, when no two groups have one in common."""
    groups: list[tuple[set[str], list[Box]]] = []
    by: dict[frozenset[str], list[Box]] = defaultdict(list)
    for b in held:
        by[b.given].append(b)
    for given, boxes in by.items():
        near = [g for g in groups if g[0] & given]
        groups = [g for g in groups if not g[0] & given]
        groups.append(({*given, *(d for g in near for d in g[0])}, [*boxes, *(b for g in near for b in g[1])]))
    return [g[1] for g in groups] if len(groups) > 1 else []


def _key(kind: str, what: str, held: list[Box]) -> str:
    """What is accepted is what was seen: another digest later is another key."""
    return f"{kind}:{what}#{digest_of(sorted({b.ran for b in held}))[:12]}"


def _counted(groups: list[list[Box]]) -> str:
    rows = sorted(((len({b.pod for b in g}), min(b.ran for b in g)) for g in groups), key=lambda x: (-x[0], x[1]))
    more = f", and {len(rows) - 4} more digests" if len(rows) > 4 else ""
    return ", ".join(f"{d} in {n} pod{'' if n == 1 else 's'}" for n, d in rows[:4]) + more


def _finding(kind: str, severity: str, title: str, detail: str, fix: str, held: list[Box], key: str) -> dict[str, Any]:
    return {"id": kind, "severity": severity, "title": title, "detail": detail, "fix": fix,
            "containers": sorted({b.where for b in held}), "acceptAs": key}  # fmt: skip


def boxes(objects: list[Obj], out: _Report) -> tuple[list[Box], int]:
    """Every container of a running pod with the image its status names, and how many pods were read."""
    nodes: dict[str, _Node] = {}
    for o in objects:
        if o.get("kind") == "Node":
            name, node = str(_sub(o, "metadata", "name")), _Node(o)
            if name in nodes and nodes[name].platform != node.platform:
                node.platform = ""  # two nodes of one name, from two clusters: which of them is meant is not known
            nodes[name] = node
    found: list[Box] = []
    pods, seen = 0, set()
    for o in objects:
        spec = o.get("spec")
        if "kind" not in o and isinstance(spec, dict) and "containers" in spec:
            out.open(
                "an object that looks like a pod and does not say its kind is not read",
                str(_sub(o, "metadata", "name")),
            )
        if o.get("kind") != "Pod":
            continue
        who = f"{_sub(o, 'metadata', 'namespace') or 'default'}/{_sub(o, 'metadata', 'name')}"
        if who in seen:
            out.open("a pod that is in the files twice is read once", who)
            continue
        seen.add(who)
        if str(_sub(o, "status", "phase")) in {"Succeeded", "Failed"}:
            out.note("a pod that is done is not judged", who)
            continue
        pods += 1
        found += _boxes(o, who, nodes, out)
    return found, pods


def report(files: Sequence[tuple[str, Sequence[Document]]], accepted: Iterable[str] = ()) -> dict[str, Any]:
    from kube_noob.sanitize import visible

    out = _Report()
    held, pods = boxes(list(_objects(files, out)), out)
    if not pods:
        out.open("no running pod could be read from the files: export them with `kubectl get pods -A -o yaml`", "-")
    proven = [b for b in held if b.pinned and _judge_pinned(b, out)]
    _judge_loaded(held, out)
    pins = _judge_tags(held, out)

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
        "containers": len(held),
        "byDigest": len(proven),
        "byTag": len([b for b in held if not b.pinned]),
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


def _noted(note: str) -> str:
    return f" ({note})" if note else ""


def text(r: dict[str, Any]) -> str:
    lines = [
        f"kube-noob posture images: {r['verdict']}",
        f"{r['pods']} pods, {r['containers']} containers read: {r['byDigest']} run under the digest they ask "
        f"for, {r['byTag']} ask for a tag",
    ]
    for f in r["findings"]:
        lines.append(f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}")
        lines.append(f"  containers: {_some(f['containers'])}")
        lines.append(f"  {f['detail']}")
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}"]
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
                lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    if r["pins"]:
        lines.append("to run the same image next time, write:")
        lines += [f"  - {p['asked']} -> {p['write']}{_noted(p['note'])}" for p in r["pins"][:_MOST]]
        if len(r["pins"]) > _MOST:
            lines.append(f"  - and {len(r['pins']) - _MOST} more (--format json lists all of them)")
    lines.append("limits:")
    lines += [f"  - {x}" for x in r["limits"]]
    return "\n".join(lines)
