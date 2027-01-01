"""``kube-noob prove``: hold a prediction to what the cluster then did, and keep the score (G616).

``kube-noob plan --promise`` writes down what it claims in a form a cluster can answer: these pods stop, these Services
go dark, these keep answering, these volumes are deleted. After the command has run, ``kube-noob prove`` reads the
cluster again and says whether each claim held. The answer goes into a record on this machine, misses included. A tool
that asks to be trusted before a change should be able to show how often it was right, on this cluster and not on
somebody's demo.

What it does so that the score is worth something:

- It scores only a command that looks to have run: the object it names must be gone, scaled or restarted, and a
  drained node cordoned and empty. A pod that something else replaced looks the same, so a promise lapses.
- It scores only the cluster the promise was made on, told by the uid of its kube-system namespace.
- It scores only what a later reading can show. A warning that a Service is dark for a while, or that a budget is
  broken, leaves nothing to look up, so a "no" that rests on one of those is checked and not scored.
- Whether a Service answers is read from its Endpoints and not worked out again by the model that made the prediction.
- That no other Service of those namespaces stops answering is a claim too. One that does is a miss, even when
  something else may have caused it.
- What could not be read is not settled. Neither is a cluster that is still moving: only what stays otherwise than
  promised, with nothing it depends on changing for a minute, is a miss. A quarter of an hour after the first look at
  which the command had run, a pod that is still starting or stopping no longer counts as moving.
- Nothing drops out of sight. A promise goes into the record when it is made, and so does each look that settled
  nothing, so harm that somebody undid before looking is still there to see.
- Each entry carries the digest of the one before, and the last digest is kept beside the record, so taking an entry out
  shows. That does not stop someone from writing a whole new record, or from putting an older copy of both files back.

A miss can be exported (``prove --case``) as the objects the prediction was made from, reduced to the fields it reads,
with every name replaced. Replayed with ``plan -f``, it gives the same answer again, so it can become a test.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import importlib
import os
import re
import secrets
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from kube_noob import __version__, change, impact, sanitize
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.receipt import canonical, digest_of, write_text
from kube_noob.yamlio import json_document

Obj = dict[str, Any]
World = impact.World

SCHEMA = "kube-noob.promise/1"
MADE = "made"
#: An agent said that the command of a promise ran; and that one ran which changes a cluster and has no promise.
RAN, OTHER = "ran", "other-change"
PERSON, HOOK = "person", "hook"
SETTLED = frozenset({"held", "wrong"})
RECORD = "record.jsonl"
HEAD = "head.json"
LAST = "last.json"
_ID = re.compile(r"[0-9a-f]{12}\Z")
#: A cluster-wide read can hold a great many objects; a promise is a small file on a laptop.
MAX_CASE = 4_000_000
#: How long nothing may change before what is not as promised counts as a miss.
STILL = 60.0
#: After this a cluster has changed for so many other reasons that nothing is learned from it.
LAPSE = dt.timedelta(hours=2)
#: How long two readings that agree must be apart.
AGREE = 10.0
#: How long after the command is first seen to have run something on its way is waited for before what is not as
#: promised may be a miss.
MOVING = dt.timedelta(minutes=15)
CLAIMS = ("stops", "replaced", "back", "stuck", "short", "sized", "dark", "keeps", "lost", "kept")


class ProofError(KubeNoobError):
    """No promise can be made, or a stored one cannot be used."""


def _now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _uid(o: Obj) -> str:
    return str((o.get("metadata") or {}).get("uid") or "")


def _at(o: Obj) -> Obj:
    meta = o.get("metadata") or {}
    return {"namespace": str(meta.get("namespace") or ""), "name": str(meta.get("name") or ""), "uid": _uid(o)}


def _path(x: Obj) -> str:
    return f"{x['namespace']}/{x['name']}" if x["namespace"] else str(x["name"])


def cluster_id(world: World) -> str | None:
    """Which cluster this is, without its name: a digest of the uid its kube-system namespace got when it was made."""
    found = next((n for n in world.items("namespaces") or [] if impact._name(n) == "kube-system"), None)
    return digest_of(_uid(found))[:16] if found is not None and _uid(found) else None


def answering(world: World, namespace: str) -> set[str] | None:
    """The Services of a namespace that have a ready address, as the cluster itself lists them."""
    found = world.items("endpoints", namespace)
    if found is None:
        return None
    out = set()
    for e in found:
        subsets = e.get("subsets")
        if any(isinstance(s, dict) and s.get("addresses") for s in subsets or [] if isinstance(subsets, list)):
            out.add(impact._name(e))
    services = world.items("services", namespace)
    if services is None:
        return None
    # Without a selector the endpoints are written by hand, and say nothing about whether anything answers.
    # One that is being deleted may be held for a while by its load balancer; it counts as gone.
    return out & {
        impact._name(s)
        for s in services
        if impact._sub(s, "spec", "selector") and not impact._meta(s).get("deletionTimestamp")
    }


# -- the promise ----------------------------------------------------------------------------------------------------


def is_id(text: str) -> bool:
    return _ID.match(text) is not None


def promise(result: Obj, model: impact._Model | None, by: str = PERSON) -> Obj:
    """What ``plan`` claims, as facts to look up later. Raises when there is nothing that could be checked."""
    if result["blocks"]:
        raise ProofError("nothing to promise: plan says the command itself is refused or hangs")
    if result["fights"]:
        raise ProofError("nothing to promise: plan says that something else sets this back")
    if model is None or not model.effects:
        raise ProofError("nothing to promise: the command is not one plan models, or it names nothing that is there")
    if model.refused:
        raise ProofError("nothing to promise: a webhook that is down would refuse the new pods, which leaves no mark")
    if model.pending:
        raise ProofError("nothing to promise: new pods would be made and wait, and how many of them is not predicted")
    if model.crowded:
        raise ProofError("nothing to promise: some of the new pods have no room, and which ones is not predicted")
    if any(resource == "networkpolicies" for _, resource, _, _ in model.effects) and (
        result["breaks"] or result["opens"] or result["notDetermined"]
    ):
        raise ProofError(
            "nothing to promise: plan says which connections change, and the API server shows none of that"
        )
    world = model.w
    if isinstance(world, impact.FileWorld):
        raise ProofError("a promise is made about a live cluster, and these objects come from files")
    cluster = cluster_id(world)
    if cluster is None:
        raise ProofError("kube-system could not be read among the namespaces, so this cluster cannot be told apart")
    before = []
    for how, resource, o, want in model.effects:
        seen = {**_at(o), "how": how, "resource": resource, "want": want}
        # A controller makes its pod again under the same name; nothing but another command does that for the rest.
        seen["again"] = resource == "pods" and impact._controller(o) is not None
        if how == "absent" and impact._meta(o).get("deletionTimestamp"):
            raise ProofError(f"{resource} {_path(seen)} is being deleted already, so whose doing it is cannot be told")
        if how == "restarted":
            seen["was"] = _restarted_at(o)
        if how == "applied":
            # A field that is taken away may be filled in again, so only what is set can be looked for.
            seen["salt"] = secrets.token_hex(8)
            seen["want"] = [
                [path, mark]
                for path, value in want
                if value is not None
                and (mark := change.digest(value, tuple(path), seen["salt"]))
                != change.digest(impact._sub(o, "spec", *path), tuple(path), seen["salt"])
            ]
            if not seen["want"]:
                raise ProofError(f"nothing to promise: what changes of {resource} {_path(seen)} leaves no mark")
        if how == "cordoned":
            node = next((n for n in world.items("nodes") or [] if impact._name(n) == seen["name"]), None)
            if node is None:
                raise ProofError(f"{seen['name']} could not be read among the nodes, so a drain of it cannot be told")
            if impact._sub(node, "spec", "unschedulable") is True:
                raise ProofError(f"node {seen['name']} is cordoned already, so whether it is drained cannot be told")
            if not model.evicted:
                raise ProofError(f"nothing on node {seen['name']} would move, so a drain of it leaves nothing to check")
            seen["uid"] = _uid(node)
            seen["empty"] = [_at(p) for p in model.evicted]
        elif not seen["uid"]:
            raise ProofError(f"{resource} {_path(seen)} has no uid, so it cannot be told from one made later")
        before.append(seen)
    dark = {k for k, for_good in model.dark.items() if for_good}
    keeps, gaps = [], [k for k, for_good in model.dark.items() if not for_good]
    for ns in sorted(model.touched):
        up = answering(world, ns)
        if up is None:
            raise ProofError(f"the services or endpoints of {ns} could not be read, so what goes dark cannot be told")
        keeps += [(ns, n) for n in sorted(up) if (ns, n) not in dark]
    pods = {(_uid(p)): p for p in [*model.replaced.values(), *model.turned]}
    back: dict[tuple[str, str, str], int] = {}
    for p in pods.values():
        owner = _top_owner(world, p)
        if owner is not None and owner[1] != "Job":
            back[owner] = 0
    for ns in sorted({k[0] for k in back}):
        for p in world.items("pods", ns) or []:
            owner = _top_owner(world, p)
            if owner in back and impact._active(p) and impact._ready(p):
                back[owner] += (impact._ns(p), impact._name(p)) not in model.stuck
    for owner, left in model.short.items():
        if owner in back:  # what a quota refuses does not come back
            back[owner] = min(back[owner], left)
    for ns, kind, name in model.short:
        sets = {_above(o) for o in world.items("replicasets", ns) or []}
        if kind not in {"Deployment", "ReplicaSet", "StatefulSet", "DaemonSet"} and (kind, name) not in sets:
            raise ProofError(f"nothing to promise: {kind} {ns}/{name} does not say when a quota refuses its pods")
    stuck: dict[tuple[str, str, str], int] = {}
    for p in model.stuck.values():
        owner = _top_owner(world, p)
        if owner is not None:
            stuck[owner] = stuck.get(owner, 0) + 1
    claims = {
        "stops": [_at(p) for p in model.stopped.values()],
        "replaced": [_at(p) for p in pods.values()],
        "back": [{"namespace": k[0], "kind": k[1], "name": k[2], "want": n} for k, n in sorted(back.items()) if n],
        "stuck": [{"namespace": k[0], "kind": k[1], "name": k[2], "want": n} for k, n in sorted(stuck.items())],
        "short": [{"namespace": k[0], "kind": k[1], "name": k[2], "want": n} for k, n in sorted(model.short.items())],
        "sized": [
            {**_at(o), "resource": r, "kind": k, "want": want}
            for r, k, o, want in model.sized
            # In the middle of a rollout there are more pods than asked for, and how many stay is not predicted.
            if sum(map(impact._active, model.pods_of(k, o)))
            == (1 if (n := impact._sub(o, "spec", "replicas")) is None else n)
        ],
        "dark": [{"namespace": ns, "name": n} for ns, n in sorted(dark)],
        "keeps": [{"namespace": ns, "name": n} for ns, n in keeps],
        "gaps": [{"namespace": ns, "name": n} for ns, n in sorted(gaps)],
        "lost": [_at(v) for v in model.lost],
        "kept": [_at(v) for v in model.kept],
    }
    if not any(claims[k] for k in CLAIMS):
        raise ProofError("nothing to promise: no running pod, answering Service or volume is touched by it")
    # A deny is scored when some of the harm it rests on can be looked up, and an allow when anything can.
    harm = bool(
        claims["dark"] or claims["lost"] or claims["stuck"] or claims["short"] or (claims["stops"] and result["ends"])
    )
    scored = result["verdict"] == "allow" or (result["verdict"] == "deny" and harm)
    doc = {
        "schema": SCHEMA,
        "kubeNoob": __version__,
        "made": _now(),
        "by": by,
        "cluster": cluster,
        "context": result["context"],
        "command": result["command"],
        "verdict": result["verdict"],
        "scored": scored,
        "ran": before,
        "claims": claims,
        "case": _case(result, model),
    }
    return {"id": digest_of(doc)[:12], **doc}


def _top_owner(world: World, pod: Obj) -> tuple[str, str, str] | None:
    """The workload a pod belongs to, as namespace, kind and name: a Deployment for the pods of its ReplicaSets."""
    ns, above = impact._ns(pod), impact._controller(pod)
    if above is None:
        return None
    if above.get("kind") == "ReplicaSet":
        rs = next((r for r in world.items("replicasets", ns) or [] if impact._name(r) == above.get("name")), None)
        above = (impact._controller(rs) if rs is not None else None) or above
    return ns, str(above.get("kind")), str(above.get("name"))


def _above(o: Obj) -> tuple[str, str]:
    above = impact._controller(o) or {}
    return str(above.get("kind")), str(above.get("name"))


def _restarted_at(o: Obj) -> str | None:
    marks = impact._sub(o, "spec", "template", "metadata", "annotations")
    return marks.get("kubectl.kubernetes.io/restartedAt") if isinstance(marks, dict) else None


# -- the check ------------------------------------------------------------------------------------------------------


def _rolling(o: Obj) -> bool:
    """Whether the workload's own status says that a rollout is not over."""
    status, want = impact._sub(o, "status") or {}, impact._sub(o, "spec", "replicas")
    if not isinstance(status, dict):
        return False
    if any(c.get("type") == "Progressing" and c.get("status") == "False" for c in _dicts(status.get("conditions"))):
        return False  # its controller gave up on it
    if o.get("kind") == "DaemonSet" or "desiredNumberScheduled" in status:
        return (status.get("updatedNumberScheduled") or 0) != (status.get("desiredNumberScheduled") or 0)
    if "updateRevision" in status and status.get("updateRevision") != status.get("currentRevision"):
        return True
    seen = status.get("observedGeneration")
    if seen is not None and seen != impact._meta(o).get("generation"):
        return True
    return "updatedReplicas" in status and not status["updatedReplicas"] == status.get("replicas") == want


class _Look:
    """One reading of the cluster against a promise."""

    def __init__(self, doc: Obj, world: World) -> None:
        self.doc, self.w = doc, world
        self.other: list[str] = []  # not as promised, or not yet
        self.about: dict[str, str] = {}  # what each of those is about, as `_touches` names it
        self.unread: list[str] = []
        self.held: dict[str, int] = {}
        self.down: list[str] = []  # Services that stopped answering, unforeseen, and stayed so
        self.state: set[str] = set()  # what may still move: the pods of the namespaces, and whether each is ready
        self.restarts = False  # a pod a claim is about has restarted at least once
        self.moving = False  # something a claim is about is on its way
        self.seen: dict[tuple[str, str | None], dict[str, Obj] | None] = {}

    def by_uid(self, resource: str, namespace: str | None) -> dict[str, Obj] | None:
        key = (resource, namespace)
        if key not in self.seen:
            found = self.w.items(resource, namespace)
            if found is None:
                self.unread.append(f"{resource}{f' of {namespace}' if namespace else ''} could not be read")
            self.seen[key] = None if found is None else {_uid(o): o for o in found}
        return self.seen[key]

    def ran(self) -> str | None:
        """Why this does not look like a cluster the command has run on, or None."""
        for e in self.doc["ran"]:
            what = f"{e['resource']} {_path(e)}"
            found = self.by_uid(e["resource"], e["namespace"] or None)
            if found is None:
                return f"{what} could not be read"
            now = found.get(e["uid"])
            if e["how"] == "absent":
                if now is not None and not impact._meta(now).get("deletionTimestamp"):
                    return f"{what} is still there"
                if not e["again"] and any(_path(_at(o)) == _path(e) for u, o in found.items() if u != e["uid"]):
                    return f"{what} was made again since, so what it left behind cannot be seen"
            elif now is None:
                return f"{what} is gone, which this command does not do"
            elif e["how"] == "replicas" and impact._sub(now, "spec", "replicas") != e["want"]:
                return f"{what} does not ask for {e['want']} pods"
            elif e["how"] == "restarted" and _restarted_at(now) == e["was"]:
                return f"{what} was not restarted"
            elif e["how"] == "applied" and not all(
                change.digest(impact._sub(now, "spec", *path), tuple(path), e["salt"]) == mark
                for path, mark in e["want"]
            ):
                return f"{what} does not carry the change"
            elif e["how"] == "cordoned":
                if impact._sub(now, "spec", "unschedulable") is not True:
                    return f"{what} is not cordoned"
                for p in e["empty"]:
                    live = self.by_uid("pods", p["namespace"])
                    if live is None:
                        return f"the pods of {p['namespace']} could not be read"
                    if p["uid"] in live and impact._active(live[p["uid"]]):
                        return f"{what} still runs {_path(p)}, so the drain is not over"
        return None

    def unforeseen(self) -> list[str]:
        """The Services that answered before and do not now, whether or not the command went as it should."""
        c = self.doc["claims"]["keeps"]
        up = {ns: answering(self.w, ns) for ns in {s["namespace"] for s in c}}
        return [_path(s) for s in c if (now := up[s["namespace"]]) is not None and s["name"] not in now]

    def check(self) -> None:
        c = self.doc["claims"]
        for kind, says in (("stops", "was to stop and runs"), ("replaced", "was to be replaced and is the same one")):
            for p in c[kind]:
                live = self.by_uid("pods", p["namespace"])
                if live is not None:
                    now = live.get(p["uid"])
                    self.expect(kind, now is None or not impact._active(now), f"pod {_path(p)} {says}")
        for w in c["sized"]:
            self.sized(w)
        for b in c.get("stuck", ()):  # a promise made before G622 has none
            n = sum(
                1
                for p in (self.by_uid("pods", b["namespace"]) or {}).values()
                if impact._active(p)
                and not impact._sub(p, "spec", "nodeName")
                and _top_owner(self.w, p) == (b["namespace"], b["kind"], b["name"])
            )
            says = f"{b['kind']} {_path(b)} was to have {b['want']} pods no node takes and has {n}"
            self.expect("stuck", n >= b["want"], says)
        for b in c.get("short", ()):  # a promise made before G625 has none
            self.short(b)
        for b in c["back"]:
            # An autoscaler or a person may ask for fewer by now, and those are all it owes.
            asked = self.asked(b)
            want = b["want"] if asked is None else min(b["want"], asked)
            n = sum(
                1
                for p in (self.by_uid("pods", b["namespace"]) or {}).values()
                if impact._active(p)
                and impact._ready(p)
                and _top_owner(self.w, p) == (b["namespace"], b["kind"], b["name"])
            )
            says = f"{b['kind']} {_path(b)} was to have {want} ready pods again and has {n}"
            self.expect("back", n >= want, says, f"{b['kind']} {_path(b)}")
        self.motion()
        for ns in sorted({s["namespace"] for k in ("dark", "keeps") for s in c[k]}):
            up = answering(self.w, ns)
            if up is None:
                self.unread.append(f"the services or endpoints of {ns} could not be read")
                continue
            for s in c["dark"]:
                if s["namespace"] == ns:
                    self.expect("dark", s["name"] not in up, f"Service {_path(s)} was to go dark and answers")
            for s in c["keeps"]:
                if s["namespace"] == ns:
                    why = f"Service {_path(s)} answered before and does not now, unforeseen"
                    self.expect("keeps", s["name"] in up, why, f"Service {_path(s)}")
        if c["lost"] or c["kept"]:
            volumes = self.by_uid("persistentvolumes", None)
            if volumes is not None:
                self.moving |= any(v["uid"] in volumes for v in c["lost"])  # its driver takes its time
                for v in c["lost"]:
                    self.expect("lost", v["uid"] not in volumes, f"volume {v['name']} was to be deleted and is there")
                for v in c["kept"]:
                    self.expect("kept", v["uid"] in volumes, f"volume {v['name']} was to be kept and is gone", v["uid"])

    def asked(self, b: Obj) -> int | None:
        resource = {"Deployment": "deployments", "StatefulSet": "statefulsets", "ReplicaSet": "replicasets"}.get(
            b["kind"]
        )
        found = self.w.items(resource, b["namespace"]) if resource else None
        n = next((impact._sub(o, "spec", "replicas") for o in found or [] if impact._name(o) == b["name"]), None)
        return n if isinstance(n, int) else None

    def sized(self, w: Obj) -> None:
        """How many pods a workload is left with, by who owns them: a rollout on the way changes which, not how many."""
        owner = (self.by_uid(w["resource"], w["namespace"]) or {}).get(w["uid"])
        if owner is None:
            return  # ran() has said so
        model = impact._Model(self.w, impact._Args("scale"), w["namespace"])
        n = sum(1 for p in model.pods_of(w["kind"], owner) if impact._active(p))
        self.unread += model.out.missing
        self.expect("sized", n == w["want"], f"{w['kind']} {_path(w)} was to be left with {w['want']} pods and has {n}")

    def short(self, b: Obj) -> None:
        """A workload a quota keeps from its pods: so many run, none is on its way out, and it is refused more."""
        owner = (b["namespace"], b["kind"], b["name"])
        mine = [p for p in (self.by_uid("pods", b["namespace"]) or {}).values() if _top_owner(self.w, p) == owner]
        n = sum(map(impact._active, mine))
        leaving = any(impact._meta(p).get("deletionTimestamp") for p in mine)
        asked = self.asked(b)
        refused = (asked is not None and n < asked) if b["kind"] == "StatefulSet" else self.failing(b)
        self.moving |= leaving
        says = f"{b['kind']} {_path(b)} was to be left with {b['want']} pods by a quota and has {n}"
        if n == b["want"]:
            says += ", but a pod is still stopping" if leaving else ", but nothing says that a new one is refused"
        self.expect("short", n == b["want"] and refused and not leaving, says)

    def failing(self, b: Obj) -> bool:
        """Whether the workload says itself that it could not make a pod, or a ReplicaSet."""
        ns = b["namespace"]
        if b["kind"] == "DaemonSet":  # it has no condition for it: it wants more than it has
            found = [o for o in self.w.items("daemonsets", ns) or [] if impact._name(o) == b["name"]]
            return any(
                (impact._sub(o, "status", "currentNumberScheduled") or 0)
                < (impact._sub(o, "status", "desiredNumberScheduled") or 0)
                for o in found
            )
        own = [o for o in self.w.items("deployments", ns) or [] if b["kind"] == "Deployment"]
        own = [o for o in own if impact._name(o) == b["name"]]
        sets = [
            o
            for o in self.w.items("replicasets", ns) or []
            if (b["kind"], b["name"]) in {("ReplicaSet", impact._name(o)), _above(o)}
        ]
        return any(
            (c.get("type"), c.get("status")) == ("ReplicaFailure", "True") or c.get("reason") == "ReplicaSetCreateError"
            for o in [*own, *sets]
            for c in _dicts(impact._sub(o, "status", "conditions"))
        )

    def motion(self) -> None:
        """What the claims depend on and how it stands: the pods they name, the pods behind the Services they name, and
        the pods and the rollout of the workloads. Another pod of the namespace that comes and goes is no motion."""
        c = self.doc["claims"]
        named = {p["uid"] for k in ("stops", "replaced") for p in c[k]}
        owners = {
            (x["namespace"], x["kind"], x["name"]) for k in ("back", "stuck", "short", "sized") for x in c.get(k, ())
        }
        for ns in sorted(
            {
                x["namespace"]
                for k in ("dark", "keeps", "stops", "replaced", "back", "short", "sized")
                for x in c.get(k, ())
            }
        ):
            wanted = {s["name"] for k in ("dark", "keeps") for s in c[k] if s["namespace"] == ns}
            behind = [
                impact._strings(impact._sub(s, "spec", "selector")).items()
                for s in self.w.items("services", ns) or []
                if impact._name(s) in wanted and impact._sub(s, "spec", "selector")
            ]
            for uid, p in (self.by_uid("pods", ns) or {}).items():
                labels = impact._strings(impact._meta(p).get("labels")).items()
                if uid not in named and _top_owner(self.w, p) not in owners and not any(b <= labels for b in behind):
                    continue
                ready = impact._ready(p)
                again = [n.get("restartCount") or 0 for n in _dicts(impact._sub(p, "status", "containerStatuses"))]
                leaving = bool(impact._meta(p).get("deletionTimestamp"))
                self.state.add(f"{uid} {ready} {impact._active(p)} {again} {leaving}")
                # One that keeps restarting is not on its way.
                failing = any(again)
                self.restarts |= failing
                self.moving |= leaving or (impact._active(p) and ready is False and not failing)
        for e in self.doc["ran"]:
            if e["how"] in {"replicas", "restarted", "applied"}:
                o = (self.by_uid(e["resource"], e["namespace"]) or {}).get(e["uid"]) or {}
                self.moving |= _rolling(o)

    def expect(self, claim: str, held: bool, otherwise: str, about: str = "") -> None:
        """``about`` names what another change may have done; without it, nothing excuses this."""
        if held:
            self.held[claim] = self.held.get(claim, 0) + 1
        else:
            self.other.append(otherwise)
            self.about[sanitize.visible(otherwise)] = about


def settle(
    doc: Obj,
    open_world: Callable[[], World],
    wait: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    seen_running: str | None = None,
) -> Obj:
    """Read until every claim is answered or ``wait`` seconds are over. Held needs two readings that agree, so a state
    that is passing does not settle it; a miss needs ``STILL`` seconds in which nothing changed and no pod was
    starting. ``seen_running`` is when an earlier look first saw that the command had run."""
    made = dt.datetime.fromisoformat(doc["made"])
    began = dt.datetime.now(dt.UTC)
    if not dt.timedelta(minutes=-5) <= began - made <= LAPSE:
        why = f"the promise was made {doc['made']}, and since then the cluster may have changed for other reasons"
        return _outcome(doc, "not-settled", None, [why])
    start = clock()
    end = start + wait
    held_since: float | None = None
    before: Any = None
    since = start
    ran_at = dt.datetime.fromisoformat(seen_running) if seen_running else None
    dark_since: dict[str, float] = {}
    while True:
        world = open_world()
        look = _Look(doc, world)
        here = cluster_id(world)
        if here != doc["cluster"]:
            why = "kube-system could not be read among the namespaces" if here is None else "this is another cluster"
            return _outcome(doc, "not-settled", None, [why])
        missing = look.ran()
        if missing is None:
            look.check()
        now = clock()
        dark_since = {x: dark_since.get(x, now) for x in look.unforeseen()}
        look.down = [x for x, first in dark_since.items() if now - first >= AGREE]
        today = began + dt.timedelta(seconds=now - start)
        if missing is None and ran_at is None:
            ran_at = today
        moving = look.moving and ran_at is not None and today - ran_at < MOVING
        state = (missing, sorted(look.other), sorted(look.state))
        if state != before or moving:
            before, since = state, now
        if look.held and missing is None and not look.unread and not look.other:
            held_since = now if held_since is None else held_since
            # One that restarted may be up for a moment between two crashes.
            if now - held_since >= (STILL if look.restarts else AGREE):
                return _outcome(doc, "held", look, [], ran_at)
        else:
            held_since = None
            if look.other and missing is None and not look.unread and now - since >= STILL:
                return _outcome(doc, "wrong", look, look.other, ran_at)
            if now >= end:
                if missing is not None:
                    why_not = [f"the command does not look to have run, or not to its end: {missing}"]
                elif look.unread:
                    why_not = look.unread
                else:
                    why_not = [f"not as promised yet: {x}" for x in look.other]
                return _outcome(doc, "not-settled", look, why_not, ran_at)
        # A long watch reads less often once the first minute is over.
        sleep(10.0 if wait > 300 and now - start > 60 else 2.0)


def _outcome(doc: Obj, outcome: str, look: _Look | None, why: list[str], ran_at: dt.datetime | None = None) -> Obj:
    gaps = [_path(s) for s in doc["claims"]["gaps"]]
    down = look.down if look is not None and outcome != "held" else []
    return {
        "promise": doc["id"],
        "command": doc["command"],
        "verdict": doc["verdict"],
        "made": doc["made"],
        "outcome": outcome,
        "scored": bool(doc["scored"]),
        "held": dict(sorted(look.held.items())) if look is not None and outcome != "not-settled" else {},
        "why": [sanitize.visible(w) for w in dict.fromkeys(why)],
        "ran": ran_at.isoformat() if ran_at is not None else "",
        "unforeseen": [sanitize.visible(x) for x in down],
        "about": dict(look.about) if look is not None else {},
        # A Service that is back answers now: that it was dark in between is not something a later reading shows.
        "notSeen": [sanitize.visible(f"whether Service {g} was dark for a while, as plan said") for g in gaps],
    }


# -- the record -----------------------------------------------------------------------------------------------------


_TEXTS = ("after", "digest", "at", "cluster", "kubeNoob", "promise", "command", "verdict", "outcome", "ran")
_ENTRY: dict[str, type] = {
    **dict.fromkeys(_TEXTS, str),
    "scored": bool, "held": dict, "why": list,
}  # fmt: skip


def _touches(doc: Obj) -> Obj:
    """What a promise expects to be gone or fewer, for telling its effects from those of another one: the Services that
    go dark, for good or for a while, the volumes, and the workloads it scales or deletes. One it restarts, or takes a
    pod of, is expected to be back, so that explains nothing."""
    c = doc["claims"]
    effects = {f"Service {_path(s)}" for k in ("dark", "gaps") for s in c[k]} | {v["uid"] for v in c["lost"]}
    effects |= {
        f"{impact._KIND_OF[x['resource']]} {_path(x)}"
        for x in doc["ran"]
        if x["how"] in {"replicas", "absent"} and x["resource"] in impact._KIND_OF
    }
    effects |= {f"{x['kind']} {_path(x)}" for x in c.get("short", ())}
    return {"effects": sorted(effects)}


def overlapping(entries: list[Obj], ident: str) -> list[Obj]:
    """The other changes to the same cluster that ran while this promise was open, each with what it was expected to do.
    One that was only predicted, and stopped, explains nothing. A change that has no promise, because plan does not
    model it, may have been made to any cluster and may have done anything."""
    at = next((i for i, e in enumerate(entries) if e["promise"] == ident and e["outcome"] == MADE), None)
    if at is None:
        return []
    done = {e["promise"] for e in entries[:at] if e["outcome"] in SETTLED}
    ran = {e["promise"] for e in entries if e["outcome"] == RAN or e["ran"]}
    made = dt.datetime.fromisoformat(entries[at]["at"])
    # What was changed without a promise a moment before may still be on its way.
    recent, just = made - MOVING, made - dt.timedelta(seconds=2 * STILL)

    def open_then(i: int, e: Obj) -> bool:
        return i > at or (e["promise"] not in done and dt.datetime.fromisoformat(e["at"]) >= recent)

    return [
        e
        for i, e in enumerate(entries)
        if open_then(i, e)
        and (
            (e["outcome"] == OTHER and (i > at or dt.datetime.fromisoformat(e["at"]) >= just))
            or (e["outcome"] == MADE and e["promise"] in ran - {ident} and e["cluster"] == entries[at]["cluster"])
        )
    ]


def explained(about: str, others: list[Obj]) -> Obj | None:
    """The other change that may have done this."""
    if not about:
        return None
    return next((o for o in others if o["outcome"] == OTHER or about in (o["touches"].get("effects") or [])), None)


def _excused(outcome: Obj, others: list[Obj]) -> Obj:
    """A miss without what another change explains; with nothing left of it, it is not settled."""
    by = {w: explained(outcome.get("about", {}).get(w, ""), others) for w in outcome["why"]}
    left = [w for w, o in by.items() if o is None]
    said = [f"{w}, and {o['command']!r} ran at about the same time" for w, o in by.items() if o is not None]
    if left or not by:
        # What the others explain stays to be read, and is not what makes it a miss.
        return {**outcome, "why": left, "touches": {**(outcome.get("touches") or {}), "explained": said}}
    return {**outcome, "outcome": "not-settled", "held": {}, "why": said}


class Book:
    """The promises and the record of one machine, in the data directory, readable by their owner only."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "promises"

    def _open(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.dir.is_symlink():
            self.dir.chmod(0o700)

    def keep(self, doc: Obj | None, last: bool = True) -> None:
        """Keep a promise as the last one; None says that the last `plan --promise` could keep none, so that a bare
        `prove` does not settle an older one in its place. ``last=False`` leaves the last one as it is: an agent's own
        promises are not what a person's bare `prove` means."""
        self._open()
        if doc is not None:
            write_text(self.dir / f"{doc['id']}.json", json_document(doc, sort_keys=True) + "\n")
            made = {
                **{k: doc[k] for k in ("command", "verdict", "scored")},
                "promise": doc["id"],
                "outcome": MADE,
                "touches": _touches(doc),
            }
            try:
                self.add(doc, {**made, "held": {}, "why": [], "ran": ""})
            except ProofError:
                (self.dir / f"{doc['id']}.json").unlink()
                raise
        if last:
            write_text(self.dir / LAST, json_document({"id": doc["id"] if doc else None}) + "\n")

    def last(self) -> str:
        try:
            ident = sanitize.loads_bounded((self.dir / LAST).read_text(encoding="utf-8"), 8).get("id")
        except (OSError, ValueError, AttributeError):
            ident = None
        if not isinstance(ident, str):
            raise ConfigError(
                "the last `plan --promise` kept no promise, or there was none: make one with `kube-noob "
                "--cluster-enabled plan --promise COMMAND`, or name one by its id"
            )
        return ident

    def load(self, ident: str) -> Obj:
        if not _ID.match(ident):
            raise ConfigError(f"{ident[:40]!r} is not the id of a promise")
        return self._read(self.dir / f"{ident}.json")

    @staticmethod
    def _read(path: Path) -> Obj:
        try:
            doc = sanitize.loads_bounded(path.read_text(encoding="utf-8"), sanitize.MAX_JSON_DEPTH_FILE)
        except FileNotFoundError as exc:
            raise ConfigError(f"no promise {path.stem} is kept here") from exc
        except (OSError, ValueError) as exc:
            raise ProofError(f"{path.name} could not be read as a promise") from exc
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
            raise ProofError(f"{path.name} is not a promise this version reads")
        if digest_of({k: v for k, v in doc.items() if k != "id"})[:12] != doc.get("id") or doc["id"] != path.stem:
            raise ProofError(f"{path.name} was changed after it was made, so it proves nothing")
        try:
            aware = dt.datetime.fromisoformat(doc["made"]).tzinfo is not None
        except (KeyError, TypeError, ValueError):
            aware = False
        if not aware:
            raise ProofError(f"{path.name} does not say when it was made")
        return doc

    def entries(self) -> tuple[list[Obj], str | None]:
        """The record, and where its chain is broken if it is."""
        try:
            text = (self.dir / RECORD).read_text(encoding="utf-8")
        except FileNotFoundError:
            text = ""
        except (OSError, UnicodeError) as exc:
            raise ProofError("the record could not be read") from exc
        out: list[Obj] = []
        for i, line in enumerate(text.removesuffix("\n").split("\n") if text else [], 1):
            try:
                e = sanitize.loads_bounded(line, sanitize.MAX_JSON_DEPTH_FILE)
            except ValueError:
                return out, f"line {i} is not an entry"
            if not isinstance(e, dict) or any(not isinstance(e.get(k), t) for k, t in _ENTRY.items()):
                return out, f"line {i} is not an entry"
            body = {k: v for k, v in e.items() if k != "digest"}
            e.setdefault("by", PERSON)  # not in the first records
            e.setdefault("touches", {})
            if e["after"] != (out[-1]["digest"] if out else "") or digest_of(body) != e["digest"]:
                return out, f"line {i} does not follow from the one before: the record was edited"
            out.append(e)
        # The last digest is kept beside the record. One entry more than it knows is a run that was stopped in between.
        head = self._head()
        if head not in [e["digest"] for e in out[-2:]] and (out or head):
            return out, "it does not end where it ended last time: entries were taken off its end"
        return out, None

    def _head(self) -> str:
        try:
            found = sanitize.loads_bounded((self.dir / HEAD).read_text(encoding="utf-8"), 8)
        except (OSError, ValueError):
            return ""
        return str(found.get("digest") or "") if isinstance(found, dict) else ""

    def settled(self, ident: str) -> Obj | None:
        return next((e for e in self.entries()[0] if e["promise"] == ident and e["outcome"] in SETTLED), None)

    def note(self, what: str, command: str, doc: Obj | None = None) -> None:
        """That an agent's command ran: the one of a promise, or one that has none."""
        self._open()
        about = doc or {"id": "", "cluster": "", "kubeNoob": __version__, "by": HOOK, "verdict": "", "scored": False}
        said = {"promise": about["id"], "command": command, "outcome": what, "held": {}, "why": [], "ran": ""}
        self.add(about, {**said, "verdict": about["verdict"], "scored": about["scored"]})

    def first_ran(self, ident: str) -> str | None:
        """When a look first saw that the command had run."""
        return next((e["ran"] for e in self.entries()[0] if e["promise"] == ident and e["ran"]), None)

    def add(self, doc: Obj, outcome: Obj) -> Obj:
        """Write an entry down, and nothing more about a promise that is settled. One that held is then forgotten; a
        miss is kept for its case."""
        self._open()
        with self._lock():
            entries, broken = self.entries()
            if broken:
                raise ProofError(f"{self.dir / RECORD}: {broken}. Nothing was added to it; move it away to start again")
            earlier = next((e for e in entries if e["promise"] == doc["id"] and e["outcome"] in SETTLED), None)
            if earlier is not None:
                # Another process settled it first, and what is in the record is the answer.
                return earlier
            if outcome["outcome"] == "wrong":
                outcome = _excused(outcome, overlapping(entries, doc["id"]))
            body = {
                "after": entries[-1]["digest"] if entries else "",
                "at": _now(),
                "cluster": doc["cluster"],
                "kubeNoob": doc["kubeNoob"],
                "by": doc.get("by", PERSON),
                **{k: outcome[k] for k in ("promise", "command", "verdict", "scored", "outcome", "held", "why", "ran")},
                "touches": outcome.get("touches") or {},
            }
            entry = {**body, "digest": digest_of(body)}
            fd = os.open(self.dir / RECORD, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(canonical(entry) + "\n")
            write_text(self.dir / HEAD, json_document({"digest": entry["digest"]}) + "\n")
        if outcome["outcome"] == "held":
            with contextlib.suppress(OSError):
                (self.dir / f"{doc['id']}.json").unlink()
        return entry

    @contextlib.contextmanager
    def _lock(self) -> Iterator[None]:
        """One writer at a time: two that both read the same last entry would break the chain."""
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.name == "nt":
                _windows_lock(fd)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def _windows_lock(fd: int) -> None:
    locking: Any = importlib.import_module("msvcrt")
    locking.locking(fd, locking.LK_LOCK, 1)  # released when the file is closed


def track(entries: list[Obj], broken: str | None) -> Obj:
    """The score. Only what a later reading can show counts. A promise that is not settled is listed like a miss, with
    what the last look at it said, or that nobody has looked."""
    promises: dict[str, list[Obj]] = {}
    for e in entries:
        if e["outcome"] not in {RAN, OTHER}:
            promises.setdefault(e["promise"], []).append(e)
    started = {e["promise"] for e in entries if e["outcome"] == RAN}
    clusters: dict[str, Obj] = {}
    misses, open_, later, unseen = [], [], 0, 0
    keys = ("promise", "at", "cluster", "kubeNoob", "command", "verdict", "why")
    for all_ in promises.values():
        e = all_[-1]
        looks = sum(1 for x in all_ if x["outcome"] not in SETTLED | {MADE})
        row = clusters.setdefault(e["cluster"], {"cluster": e["cluster"], "scored": 0, "held": 0, "notScored": 0})
        said = {**{k: e[k] for k in keys}, "looksThatSettledNothing": looks}
        if e["outcome"] == MADE and e["by"] == HOOK and e["promise"] not in started:
            # Made before the agent's command was allowed to run, and nothing said that it did.
            unseen += 1
            continue
        if e["outcome"] == MADE:
            said["why"] = ["nobody has looked at it since it was made"]
            if e["promise"] in started:
                said["why"] = ["its command ran, and the session ended before the check did"]
        later += e["outcome"] == "held" and any(x["ran"] and x["outcome"] not in SETTLED for x in all_)
        if e["outcome"] not in SETTLED:
            open_.append(said)
        elif e["scored"] or e["outcome"] == "wrong":  # a miss counts whatever plan's answer rested on
            row["scored"] += 1
            row["held"] += e["outcome"] == "held"
        else:
            row["notScored"] += 1
        if e["outcome"] == "wrong":
            misses.append(said)
    return {
        "scored": sum(r["scored"] for r in clusters.values()),
        "held": sum(r["held"] for r in clusters.values()),
        "clusters": sorted(clusters.values(), key=lambda r: str(r["cluster"])),
        "misses": misses,
        "notSettled": open_,
        "heldOnlyLater": later,
        "agentCommandsNeverChecked": unseen,
        "broken": broken,
    }


# -- a miss as a case -----------------------------------------------------------------------------------------------

#: What a case keeps of an object: the fields plan and its webhook reading use. "text" and the keys and values of a
#: "map" are renamed, "enum" is kept only when it is a word of the Kubernetes API below, "set" says that it is there.
_SELECTOR: Obj = {"matchLabels": "map", "matchExpressions": [{"key": "text", "operator": "enum", "values": ["text"]}]}
_BACKEND: Obj = {"service": {"name": "text"}}
#: What decides on which node a pod may run (kube_noob.room).
_NODE_TERMS: Obj = {"nodeSelectorTerms": [{
    "matchExpressions": [{"key": "text", "operator": "enum", "values": ["text"]}],
    "matchFields": [{"key": "text", "operator": "enum", "values": ["text"]}],
}]}  # fmt: skip
_POD_TERMS: Obj = {"requiredDuringSchedulingIgnoredDuringExecution": [{
    "labelSelector": _SELECTOR, "topologyKey": "text", "namespaces": ["text"], "namespaceSelector": _SELECTOR,
}]}  # fmt: skip
_CONTAINER: Obj = {
    "name": "text", "restartPolicy": "enum", "resources": {"requests": "sizes", "limits": "sizes"},
    "ports": [{"hostPort": "port", "protocol": "enum", "hostIP": "text"}],
}  # fmt: skip
#: What a pod counts for in a quota (kube_noob.quota).
_POD_SIZE: Obj = {
    "containers": [_CONTAINER], "initContainers": [_CONTAINER], "overhead": "sizes", "resources": {"requests": "sizes"},
    "priorityClassName": "text", "activeDeadlineSeconds": "enum", "runtimeClassName": "text",
    "affinity": {"podAffinity": _POD_TERMS, "podAntiAffinity": _POD_TERMS},
}  # fmt: skip
_FIELDS: Obj = {
    "apiVersion": "enum",
    "kind": "enum",
    "metadata": {
        "name": "text", "namespace": "text", "labels": "map", "annotations": "marks", "deletionTimestamp": "set",
        "ownerReferences": [{"kind": "enum", "name": "text", "controller": "enum"}],
    },
    "spec": {
        "replicas": "enum", "paused": "enum", "suspend": "enum", "type": "enum", "publishNotReadyAddresses": "enum",
        "strategy": {"type": "enum", "rollingUpdate": {"maxUnavailable": "share", "maxSurge": "share"}},
        "updateStrategy": {
            "type": "enum", "rollingUpdate": {"maxUnavailable": "share", "maxSurge": "share", "partition": "enum"},
        },
        "selector": "selector", "volumeName": "text", "persistentVolumeReclaimPolicy": "enum", "nodeName": "text",
        "scaleTargetRef": {"kind": "enum", "name": "text"}, "host": "text", "hostnames": ["text"],
        "to": {"name": "text"}, "alternateBackends": [{"name": "text"}], "defaultBackend": _BACKEND,
        "rules": [{
            "host": "text", "http": {"paths": [{"backend": _BACKEND}]},
            "backendRefs": [{"name": "text", "namespace": "text", "kind": "enum"}],
        }],
        "ports": [{"port": "port"}], "template": {"metadata": {"labels": "map"}, "spec": _POD_SIZE},
        "hard": "sizes", "scopes": ["enum"],
        "scopeSelector": {"matchExpressions": [{"scopeName": "enum", "operator": "enum", "values": ["text"]}]},
        "limits": [{
            "type": "enum", "default": "sizes", "defaultRequest": "sizes", "max": "sizes", "min": "sizes",
        }],
        "priorityClassName": "text", "activeDeadlineSeconds": "enum", "ordinals": {"start": "enum"},
        "unschedulable": "enum", "taints": [{"key": "text", "value": "text", "effect": "enum"}],
        "tolerations": [{"key": "text", "operator": "enum", "value": "text", "effect": "enum"}],
        "nodeSelector": "map", "priority": "enum", "preemptionPolicy": "enum", "overhead": "sizes",
        "schedulerName": "enum", "resourceClaims": "set", "resources": {"requests": "sizes"},
        "containers": [_CONTAINER], "initContainers": [_CONTAINER],
        "nodeAffinity": {"required": _NODE_TERMS},
        "affinity": {
            "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": _NODE_TERMS},
            "podAffinity": _POD_TERMS, "podAntiAffinity": _POD_TERMS,
        },
        "topologySpreadConstraints": [{
            "maxSkew": "enum", "minDomains": "enum", "topologyKey": "text", "whenUnsatisfiable": "enum",
            "labelSelector": _SELECTOR, "matchLabelKeys": ["text"], "nodeAffinityPolicy": "enum",
            "nodeTaintsPolicy": "enum",
        }],
        "volumes": [{"persistentVolumeClaim": {"claimName": "text"}, "emptyDir": "set", "ephemeral": "set"}],
        "volumeClaimTemplates": [{
            "metadata": {"name": "text"}, "spec": {"storageClassName": "text", "resources": {"requests": "sizes"}},
        }],
        "persistentVolumeClaimRetentionPolicy": {"whenDeleted": "enum", "whenScaled": "enum"},
    },
    "status": {
        "phase": "enum", "conditions": [{"type": "enum", "status": "enum"}], "disruptionsAllowed": "enum",
        "desiredHealthy": "enum", "currentHealthy": "enum", "allocatable": "sizes", "resize": "enum",
        "hard": "sizes", "used": "sizes", "qosClass": "enum", "desiredNumberScheduled": "enum",
        "currentNumberScheduled": "enum",
    },
    "webhooks": [{
        "name": "text", "failurePolicy": "enum", "matchPolicy": "enum", "matchConditions": "set",
        "namespaceSelector": _SELECTOR, "objectSelector": _SELECTOR,
        "clientConfig": {"url": "set", "service": {"namespace": "text", "name": "text", "port": "port"}},
        "rules": [{
            "operations": ["enum"], "apiGroups": ["enum"], "apiVersions": ["enum"], "resources": ["enum"],
            "scope": "enum",
        }],
    }],
}  # fmt: skip
_API_WORDS = frozenset({
    "",
    "default", "kube-system", "kube-public", "kube-node-lease", "v1", "v1beta1", "apps/v1", "batch/v1", "policy/v1",
    "autoscaling/v2", "networking.k8s.io/v1", "route.openshift.io/v1", "gateway.networking.k8s.io/v1",
    "admissionregistration.k8s.io/v1", "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job",
    "CronJob", "Service", "Ingress", "Route", "HTTPRoute", "Namespace", "Node", "PersistentVolume",
    "PersistentVolumeClaim", "PodDisruptionBudget", "HorizontalPodAutoscaler", "ValidatingWebhookConfiguration",
    "MutatingWebhookConfiguration", "In", "NotIn", "Exists", "DoesNotExist", "True", "False", "Unknown", "ClusterIP",
    "NodePort", "LoadBalancer", "ExternalName", "RollingUpdate", "Recreate", "OnDelete", "Delete", "Retain",
    "Recycle", "Pending", "Running", "Succeeded", "Failed", "Ready", "PodScheduled", "Initialized", "ContainersReady",
    "Fail", "Ignore", "Exact", "Equivalent", "CREATE", "UPDATE", "DELETE", "CONNECT", "*", "Cluster", "Namespaced",
    "apps", "batch", "policy", "autoscaling", "networking.k8s.io", "coordination.k8s.io", "certificates.k8s.io",
    "pods", "pods/*", "*/*", "pods/binding", "pods/status", "nodes", "nodes/status", "leases", "services",
    "deployments", "statefulsets", "daemonsets", "replicasets", "jobs", "cronjobs", "namespaces", "configmaps",
    "secrets", "certificatesigningrequests", "kubernetes.io/metadata.name", "NoSchedule", "NoExecute",
    "PreferNoSchedule", "Equal", "Gt", "Lt", "Never", "PreemptLowerPriority", "Always", "default-scheduler",
    "DoNotSchedule", "ScheduleAnyway", "Honor", "TCP", "UDP", "SCTP", "PodResizePending",
    "ResourceQuota", "LimitRange", "Container", "BestEffort", "NotBestEffort", "Terminating",
    "NotTerminating", "PriorityClass", "CrossNamespacePodAffinity", "VolumeAttributesClass", "Burstable", "Guaranteed",
})  # fmt: skip
#: The annotations plan reads. Any other may hold anything, and is left out.
_MARKS = (
    "kubernetes.io/config.mirror",
    "meta.helm.sh/release-name",
    "meta.helm.sh/release-namespace",
    "helm.sh/resource-policy",
    "argocd.argoproj.io/tracking-id",
)
#: Names that are the same on every cluster. Every other name is replaced, one that is also a word of the API included.
_PUBLIC = frozenset(
    {
        "",
        "*",
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "kubernetes.io/metadata.name",
        "metadata.name",
        "node.kubernetes.io/unschedulable",
    }
)
#: Names of resources and of what a quota counts that every cluster knows.
_RESOURCES = frozenset({
    "cpu", "memory", "storage", "ephemeral-storage", "pods", "count/pods", "requests.cpu", "requests.memory",
    "requests.storage", "requests.ephemeral-storage", "limits.cpu", "limits.memory", "limits.ephemeral-storage",
    "persistentvolumeclaims", "count/persistentvolumeclaims", "count/replicasets.apps",
    "count/controllerrevisions.apps",
})  # fmt: skip
_TOKEN = re.compile(r"[^\W_]+")
_AMOUNT = re.compile(r"\d{1,20}(\.\d{1,9})?([KMGTPE]i|[numkMGTPE])?\Z")
_ORDINAL = re.compile(r"-\d{1,3}\Z")


class _Names:
    """Other names for the same things. Each run of letters and digits gets its own, so `data-db-0` still belongs to
    `db-0`. Only a short number at the very end stays, since a StatefulSet counts with it."""

    def __init__(self) -> None:
        self.known: dict[str, str] = {}
        self.ports: dict[int, int] = {}

    def text(self, value: str) -> str:
        if value in _PUBLIC:
            return value
        end = _ORDINAL.search(value)
        head = value[: end.start()] if end else value
        return _TOKEN.sub(lambda m: self._one(m[0]), head) + (end[0] if end else "")

    def _one(self, token: str) -> str:
        return self.known.setdefault(token, f"x{len(self.known) + 1}")

    def reduce(self, value: Any, shape: Any) -> Any:
        if shape == "port" and isinstance(value, int) and value != 443:  # 443 is what a webhook gets without one
            return self.ports.setdefault(value, 8001 + len(self.ports))
        if value is None or (isinstance(value, (bool, int, float)) and shape != "set"):
            return value
        if isinstance(shape, dict):
            if not isinstance(value, dict):
                return self._odd(value)
            return {k: self.reduce(value[k], s) for k, s in shape.items() if k in value}
        if isinstance(shape, list):
            return [self.reduce(v, shape[0]) for v in value] if isinstance(value, list) else self._odd(value)
        if shape == "set":
            return (
                {}
                if isinstance(value, dict)
                else [{}]
                if isinstance(value, list) and value
                else "x"
                if value
                else value
            )
        if shape == "map":
            return self._map(value)
        if shape == "sizes":
            return self._sizes(value)
        if shape == "marks":
            kept = {k: v for k, v in value.items() if k in _MARKS} if isinstance(value, dict) else {}
            return {k: v if v == "keep" else self.text(str(v)) for k, v in kept.items()}
        if shape == "selector":  # a Service has a plain map here, everything else a LabelSelector
            labelled = isinstance(value, dict) and set(value) & {"matchLabels", "matchExpressions"}
            return self.reduce(value, _SELECTOR) if labelled or value == {} else self._map(value)
        if not isinstance(value, str):
            return self._odd(value)
        if shape == "share":
            return value if re.match(r"\d{1,3}%\Z", value) else self.text(value)
        if shape == "enum" and value in _API_WORDS:
            return value
        return self.text(value)

    def _map(self, value: Any) -> Any:
        if not isinstance(value, dict):
            return self._odd(value)
        return {self.text(str(k)): self.text(str(v)) for k, v in value.items()}

    def _sizes(self, value: Any) -> Any:
        """What is asked for or there: the amounts stay, and the name of a resource only one vendor has does not."""
        if not isinstance(value, dict):
            return self._odd(value)
        return {self._resource(str(k)): v if _AMOUNT.match(str(v)) else "x" for k, v in value.items()}

    def _resource(self, name: str) -> str:
        if name in _RESOURCES or name.removeprefix("requests.").startswith("hugepages-"):
            return name
        head, by_class, what = name.partition(".storageclass.storage.k8s.io/")
        if by_class:
            return f"{self.text(head)}{by_class}{what if what in _RESOURCES else self.text(what)}"
        kind = name.removeprefix("requests.")
        return name[: len(name) - len(kind)] + self.text(kind)

    @staticmethod
    def _odd(value: Any) -> Any:
        """Of a type the field cannot have: the type is what matters to a reading, and not what it holds."""
        return {} if isinstance(value, dict) else [] if isinstance(value, list) else "x"

    def command(self, args: impact._Args, namespace: str | None) -> str:
        """The command again, from what was read of it: the kinds and the counts stay, the names do not."""
        words = {"restart": ["kubectl", "rollout", "restart"], "uninstall": ["helm", "uninstall"]}.get(
            args.verb, ["kubectl", args.verb]
        )
        by_kind = args.verb not in {"drain", "uninstall"}
        slashed = any("/" in p for p in args.positional)
        for i, p in enumerate(args.positional):
            head, slash, name = p.partition("/")
            if by_kind and (slashed or i == 0):
                words.append(head + (f"/{self.text(name)}" if slash else ""))
            elif slash and head in {"node", "nodes"}:
                words.append(f"{head}/{self.text(name)}")
            else:
                words.append(self.text(p))
        for flag, value in args.flags.items():
            if flag in _CASE_FLAGS:
                plain = value.isascii() and (value.isdigit() or value.lower() in _FLAG_WORDS)
                words.append(f"{flag}={value if plain else self.text(value)}")
        if namespace is not None:
            words.append(f"--namespace={self.text(namespace)}")
        return " ".join(words)


_FLAG_WORDS = frozenset({"true", "false", "t", "f", "background", "foreground"})
_CASE_FLAGS = frozenset(
    {
        "--replicas", "--cascade", "--force", "--all", "--selector", "--ignore-daemonsets", "--delete-emptydir-data",
        "--delete-local-data", "--disable-eviction",
    }
)  # fmt: skip


def _case(result: Obj, model: impact._Model) -> Obj:
    """The objects behind the answer, renamed and reduced, once it is seen that they give the same answer."""
    held = getattr(model.w, "_cache", None)
    if not isinstance(held, dict):
        return {"none": "the objects this was read from are not kept"}
    names, objects = _Names(), {}
    for (resource, _), found in held.items():
        kind = impact._KIND_OF.get(resource)
        for o in found or []:
            if kind is not None:
                stamped = {**o, "kind": kind, "apiVersion": o.get("apiVersion") or "v1"}
                objects[(kind, impact._ns(o), impact._name(o))] = names.reduce(stamped, _FIELDS)
    command = names.command(model.args, None if result["namespace"] is None else model.ns)
    text = json_document({"apiVersion": "v1", "kind": "List", "items": list(objects.values())}, sort_keys=True)
    if len(text) > MAX_CASE:
        return {"none": "it is too large to keep"}
    try:
        again = impact.plan(command, lambda _: (impact.FileWorld(text, complete=True), None, None))
    except KubeNoobError as exc:
        return {"none": f"renamed, it cannot be read again ({type(exc).__name__})"}
    counts = [k for k in _COUNTED if len(again[k]) != len(result[k])]
    if again["verdict"] != result["verdict"] or counts:
        return {"none": "renamed and reduced, it does not give the same answer, so it would prove nothing"}
    return {"command": command, "objects": text}


_COUNTED = ("ends", "stops", "breaks", "interrupts", "strands", "destroys", "reduces", "refuses", "fights")


def case_text(doc: Obj, entry: Obj) -> str:
    """The case of a miss as one YAML file `plan -f` reads. What went wrong is given by kind and count, not by name."""
    case = doc["case"]
    if "none" in case:
        raise ProofError(f"this miss has no case: {case['none']}")
    kinds = sorted({_unnamed(w) for w in entry["why"]})
    head = [
        f"# A prediction of kube-noob {doc['kubeNoob']} that did not hold. Names were replaced; counts, sizes of",
        "# rollouts, the number at the end of a name and the words of the Kubernetes API were not.",
        f"# predicted: {doc['verdict']}",
        *[f"# seen: {k}" for k in kinds],
        f"# replay: kube-noob plan -f THIS_FILE --complete '{case['command']}'",
    ]
    return "\n".join([*head, str(case["objects"]), ""])


def _unnamed(why: str) -> str:
    """The sentence of a miss without the object it names."""
    return re.sub(r"\A(pod|Service|volume) \S+ ", r"a \1 ", why)


# -- the text -------------------------------------------------------------------------------------------------------


_SAYS = {
    "stops": "pods stopped", "replaced": "pods replaced", "back": "workloads back to their ready pods",
    "stuck": "workloads with pods no node takes",
    "short": "workloads a quota keeps from their pods",
    "sized": "workloads at their size",
    "dark": "Services dark as said", "keeps": "Services still answering", "lost": "volumes deleted",
    "kept": "volumes kept",
}  # fmt: skip


def text(outcome: Obj) -> str:
    lines = [f"kube-noob prove: {outcome['outcome']}", f"  command: {sanitize.one_line(outcome['command'])}"]
    lines.append(f"  plan said: {sanitize.one_line(outcome['verdict'])} ({sanitize.one_line(outcome['made'])})")
    if outcome["held"]:
        lines.append(f"  held: {', '.join(f'{n} {_SAYS.get(k, k)}' for k, n in outcome['held'].items())}")
    if not outcome["scored"] and outcome["outcome"] == "held":
        lines.append("  not scored: what plan's answer rested on is not something a later reading shows")
    if outcome["why"]:
        lines.append("not as promised:" if outcome["outcome"] == "wrong" else "why not:")
        lines += [f"  - {sanitize.one_line(str(w))}" for w in outcome["why"]]
    if outcome["outcome"] == "wrong":
        lines.append("  something else may have changed the cluster in between; it is a miss all the same")
        lines.append(f"  to report it with every name replaced: kube-noob prove {outcome['promise']} --case FILE")
    if outcome["outcome"] == "not-settled":
        lines.append("  the promise is still open: run it again once the change is over")
        lines.append("  that this look settled nothing is in the record")
    lines += [f"  not seen: {n}" for n in outcome["notSeen"]]
    return "\n".join(lines)


def track_text(t: Obj) -> str:
    say = sanitize.one_line
    lines = [f"kube-noob prove --record: {t['held']} of {t['scored']} predictions held"]
    for r in t["clusters"]:
        more = f", and {r['notScored']} that no later reading can score" if r["notScored"] else ""
        lines.append(f"  cluster {say(r['cluster'])}: {r['held']} of {r['scored']}{more}")
    if t["heldOnlyLater"]:
        lines.append(f"  held only after a look that settled nothing: {t['heldOnlyLater']}")
    if t["agentCommandsNeverChecked"]:
        n = t["agentCommandsNeverChecked"]
        lines.append(f"  agent commands that were predicted and not seen to run: {n}")
    for title, rows in (("MISS", t["misses"]), ("NOT SETTLED", t["notSettled"])):
        for m in rows:
            head = f"{title} {say(m['promise'])} {say(m['at'])} {say(m['command'])}"
            lines.append(f"{head} (plan said {say(m['verdict'])})")
            lines += [f"  - {say(str(w))}" for w in m["why"]]
    if t["broken"]:
        lines.append(f"the record is broken: {t['broken']}; what is above is only what comes before that")
    return "\n".join(lines)


def exit_code(outcome: Obj) -> int:
    return {"held": 0, "wrong": 1}.get(str(outcome["outcome"]), 5)
