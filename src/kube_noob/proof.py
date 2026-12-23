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
  promised, with nothing changing for a minute, is a miss.
- Each entry carries the digest of the one before, and the last digest is kept beside the record, so taking a miss out
  shows. That does not stop someone from writing a whole new record.

A miss can be exported (``prove --case``) as the objects the prediction was made from, reduced to the fields it reads,
with every name replaced. Replayed with ``plan -f``, it gives the same answer again, so it can become a test.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from kube_noob import __version__, impact, sanitize
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.receipt import canonical, digest_of, write_text
from kube_noob.yamlio import json_document

Obj = dict[str, Any]
World = impact.World

SCHEMA = "kube-noob.promise/1"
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
CLAIMS = ("stops", "replaced", "sized", "dark", "keeps", "lost", "kept")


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
    return out & {impact._name(s) for s in services if impact._sub(s, "spec", "selector")}


# -- the promise ----------------------------------------------------------------------------------------------------


def promise(result: Obj, model: impact._Model | None) -> Obj:
    """What ``plan`` claims, as facts to look up later. Raises when there is nothing that could be checked."""
    if result["blocks"]:
        raise ProofError("nothing to promise: plan says the command itself is refused or hangs")
    if model is None or not model.effects:
        raise ProofError("nothing to promise: the command is not one plan models, or it names nothing that is there")
    if model.refused:
        raise ProofError("nothing to promise: a webhook that is down would refuse the new pods, which leaves no mark")
    world = model.w
    if isinstance(world, impact.FileWorld):
        raise ProofError("a promise is made about a live cluster, and these objects come from files")
    cluster = cluster_id(world)
    if cluster is None:
        raise ProofError("kube-system could not be read among the namespaces, so this cluster cannot be told apart")
    before = []
    for how, resource, o, want in model.effects:
        seen = {**_at(o), "how": how, "resource": resource, "want": want}
        if how == "absent" and impact._meta(o).get("deletionTimestamp"):
            raise ProofError(f"{resource} {_path(seen)} is being deleted already, so whose doing it is cannot be told")
        if how == "restarted":
            seen["was"] = _restarted_at(o)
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
    claims = {
        "stops": [_at(p) for p in model.stopped.values()],
        "replaced": [_at(p) for p in pods.values()],
        "sized": [{**_at(o), "resource": r, "kind": k, "want": want} for r, k, o, want in model.sized],
        "dark": [{"namespace": ns, "name": n} for ns, n in sorted(dark)],
        "keeps": [{"namespace": ns, "name": n} for ns, n in keeps],
        "gaps": [{"namespace": ns, "name": n} for ns, n in sorted(gaps)],
        "lost": [_at(v) for v in model.lost],
        "kept": [_at(v) for v in model.kept],
    }
    if not any(claims[k] for k in CLAIMS):
        raise ProofError("nothing to promise: no running pod, answering Service or volume is touched by it")
    # A deny is scored when some of the harm it rests on can be looked up, and an allow when anything can.
    harm = ("stops", "dark", "lost")
    asked = {"allow": CLAIMS, "deny": harm}.get(result["verdict"], ())
    doc = {
        "schema": SCHEMA,
        "kubeNoob": __version__,
        "made": _now(),
        "cluster": cluster,
        "context": result["context"],
        "command": result["command"],
        "verdict": result["verdict"],
        "scored": any(claims[k] for k in asked),
        "ran": before,
        "claims": claims,
        "case": _case(result, model),
    }
    return {"id": digest_of(doc)[:12], **doc}


def _restarted_at(o: Obj) -> str | None:
    marks = impact._sub(o, "spec", "template", "metadata", "annotations")
    return marks.get("kubectl.kubernetes.io/restartedAt") if isinstance(marks, dict) else None


# -- the check ------------------------------------------------------------------------------------------------------


class _Look:
    """One reading of the cluster against a promise."""

    def __init__(self, doc: Obj, world: World) -> None:
        self.doc, self.w = doc, world
        self.other: list[str] = []  # not as promised, or not yet
        self.unread: list[str] = []
        self.held: dict[str, int] = {}
        self.state: set[str] = set()  # what may still move: the pods of the namespaces, and whether each is ready
        self.starting = False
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
                if e["resource"] != "pods" and any(
                    _path(_at(o)) == _path(e) for u, o in found.items() if u != e["uid"]
                ):
                    return f"{what} was made again since, so what it left behind cannot be seen"
            elif now is None:
                return f"{what} is gone, which this command does not do"
            elif e["how"] == "replicas" and impact._sub(now, "spec", "replicas") != e["want"]:
                return f"{what} does not ask for {e['want']} pods"
            elif e["how"] == "restarted" and _restarted_at(now) == e["was"]:
                return f"{what} was not restarted"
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
        spaces = sorted({s["namespace"] for k in ("dark", "keeps", "stops", "replaced", "sized") for s in c[k]})
        for ns in spaces:
            self.motion(ns)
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
                    self.expect("keeps", s["name"] in up, why)
        if c["lost"] or c["kept"]:
            volumes = self.by_uid("persistentvolumes", None)
            if volumes is not None:
                for v in c["lost"]:
                    self.expect("lost", v["uid"] not in volumes, f"volume {v['name']} was to be deleted and is there")
                for v in c["kept"]:
                    self.expect("kept", v["uid"] in volumes, f"volume {v['name']} was to be kept and is gone")

    def sized(self, w: Obj) -> None:
        """How many pods a workload is left with, by who owns them: a rollout on the way changes which, not how many."""
        owner = (self.by_uid(w["resource"], w["namespace"]) or {}).get(w["uid"])
        if owner is None:
            return  # ran() has said so
        model = impact._Model(self.w, impact._Args("scale"), w["namespace"])
        n = sum(1 for p in model.pods_of(w["kind"], owner) if impact._active(p))
        self.unread += model.out.missing
        self.expect("sized", n == w["want"], f"{w['kind']} {_path(w)} was to be left with {w['want']} pods and has {n}")

    def motion(self, namespace: str) -> None:
        for uid, p in (self.by_uid("pods", namespace) or {}).items():
            ready = impact._ready(p)
            again = [c.get("restartCount") or 0 for c in _dicts(impact._sub(p, "status", "containerStatuses"))]
            self.state.add(f"{uid} {ready} {impact._active(p)} {again}")
            # A pod that never restarted and is not ready is on its way; one that keeps restarting is not.
            failing = any(again)
            self.starting |= impact._active(p) and ready is False and not failing

    def expect(self, claim: str, held: bool, otherwise: str) -> None:
        if held:
            self.held[claim] = self.held.get(claim, 0) + 1
        else:
            self.other.append(otherwise)


def settle(
    doc: Obj,
    open_world: Callable[[], World],
    wait: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Obj:
    """Read until every claim is answered or ``wait`` seconds are over. Held needs two readings that agree, so a state
    that is passing does not settle it; a miss needs ``STILL`` seconds in which nothing changed and no pod was starting.
    """
    made = dt.datetime.fromisoformat(doc["made"])
    if not dt.timedelta(minutes=-5) <= dt.datetime.now(dt.UTC) - made <= LAPSE:
        why = f"the promise was made {doc['made']}, and since then the cluster may have changed for other reasons"
        return _outcome(doc, "not-settled", None, [why])
    end = clock() + wait
    good = 0
    before: Any = None
    since = clock()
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
        state = (missing, sorted(look.other), sorted(look.state), look.starting)
        if state != before or look.starting:
            before, since = state, now
        if look.held and missing is None and not look.unread and not look.other:
            good += 1
            if good == 2:
                return _outcome(doc, "held", look, [])
        else:
            good = 0
            if look.other and missing is None and not look.unread and now - since >= STILL:
                return _outcome(doc, "wrong", look, look.other)
            if now >= end:
                if missing is not None:
                    why_not = [f"the command does not look to have run, or not to its end: {missing}"]
                elif look.unread:
                    why_not = look.unread
                else:
                    why_not = [f"not as promised yet: {x}" for x in look.other]
                return _outcome(doc, "not-settled", None, why_not)
        sleep(2.0)


def _outcome(doc: Obj, outcome: str, look: _Look | None, why: list[str]) -> Obj:
    gaps = [_path(s) for s in doc["claims"]["gaps"]]
    return {
        "promise": doc["id"],
        "command": doc["command"],
        "verdict": doc["verdict"],
        "made": doc["made"],
        "outcome": outcome,
        "scored": bool(doc["scored"]),
        "held": dict(sorted(look.held.items())) if look is not None else {},
        "why": [sanitize.visible(w) for w in dict.fromkeys(why)],
        # A Service that is back answers now: that it was dark in between is not something a later reading shows.
        "notSeen": [sanitize.visible(f"whether Service {g} was dark for a while, as plan said") for g in gaps],
    }


# -- the record -----------------------------------------------------------------------------------------------------


_ENTRY: dict[str, type] = {
    **dict.fromkeys(("after", "digest", "at", "cluster", "kubeNoob", "promise", "command", "verdict", "outcome"), str),
    "scored": bool, "held": dict, "why": list,
}  # fmt: skip


class Book:
    """The promises and the record of one machine, in the data directory, readable by their owner only."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "promises"

    def _open(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.dir.chmod(0o700)

    def keep(self, doc: Obj | None) -> None:
        """Keep a promise as the last one; None says that the last `plan --promise` could keep none, so that a bare
        `prove` does not settle an older one in its place."""
        self._open()
        if doc is not None:
            write_text(self.dir / f"{doc['id']}.json", json_document(doc, sort_keys=True) + "\n")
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

    def open_ones(self, entries: list[Obj]) -> int:
        """How many promises were never settled: a score that left them out would hide what was not looked at."""
        settled = {e["promise"] for e in entries}
        return sum(1 for p in self.dir.glob("*.json") if _ID.match(p.stem) and p.stem not in settled)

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

    def settle(self, doc: Obj, outcome: Obj) -> Obj:
        """Write the outcome down, once. A promise that held is then forgotten; a miss is kept for its case."""
        self._open()
        with self._lock():
            entries, broken = self.entries()
            if broken:
                raise ProofError(f"{self.dir / RECORD}: {broken}. Nothing was added to it; move it away to start again")
            earlier = next((e for e in entries if e["promise"] == doc["id"]), None)
            if earlier is not None:
                # Another process settled it first, and what is in the record is the answer.
                return earlier
            body = {
                "after": entries[-1]["digest"] if entries else "",
                "at": _now(),
                "cluster": doc["cluster"],
                "kubeNoob": doc["kubeNoob"],
                **{k: outcome[k] for k in ("promise", "command", "verdict", "scored", "outcome", "held", "why")},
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
        try:
            import fcntl
        except ImportError:  # Windows
            yield
            return
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def track(entries: list[Obj], broken: str | None, never_settled: int = 0) -> Obj:
    """The score. Only what a later reading can show counts; the rest is listed and not scored."""
    clusters: dict[str, Obj] = {}
    for e in entries:
        row = clusters.setdefault(e["cluster"], {"cluster": e["cluster"], "scored": 0, "held": 0, "notScored": 0})
        # A miss counts whatever plan's answer rested on.
        if e["scored"] or e["outcome"] == "wrong":
            row["scored"] += 1
            row["held"] += e["outcome"] == "held"
        else:
            row["notScored"] += 1
    keys = ("promise", "at", "cluster", "kubeNoob", "command", "verdict", "why")
    return {
        "scored": sum(r["scored"] for r in clusters.values()),
        "held": sum(r["held"] for r in clusters.values()),
        "neverSettled": never_settled,
        "clusters": sorted(clusters.values(), key=lambda r: str(r["cluster"])),
        "misses": [{k: e[k] for k in keys} for e in entries if e["outcome"] == "wrong"],
        "broken": broken,
    }


# -- a miss as a case -----------------------------------------------------------------------------------------------

#: What a case keeps of an object: the fields plan and its webhook reading use. "text" and the keys and values of a
#: "map" are renamed, "enum" is kept only when it is a word of the Kubernetes API below, "set" says that it is there.
_SELECTOR: Obj = {"matchLabels": "map", "matchExpressions": [{"key": "text", "operator": "enum", "values": ["text"]}]}
_BACKEND: Obj = {"service": {"name": "text"}}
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
        "ports": [{"port": "port"}], "template": {"metadata": {"labels": "map"}},
        "volumes": [{"persistentVolumeClaim": {"claimName": "text"}, "emptyDir": "set", "ephemeral": "set"}],
        "volumeClaimTemplates": [{"metadata": {"name": "text"}}],
        "persistentVolumeClaimRetentionPolicy": {"whenDeleted": "enum", "whenScaled": "enum"},
    },
    "status": {
        "phase": "enum", "conditions": [{"type": "enum", "status": "enum"}], "disruptionsAllowed": "enum",
        "desiredHealthy": "enum", "currentHealthy": "enum",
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
    "secrets", "certificatesigningrequests", "kubernetes.io/metadata.name",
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
    {"", "*", "default", "kube-system", "kube-public", "kube-node-lease", "kubernetes.io/metadata.name"}
)
_TOKEN = re.compile(r"[^\W_]+")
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


_COUNTED = ("ends", "stops", "breaks", "interrupts", "destroys", "reduces")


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
    "stops": "pods stopped", "replaced": "pods replaced", "sized": "workloads at their size",
    "dark": "Services dark as said", "keeps": "Services still answering", "lost": "volumes deleted",
    "kept": "volumes kept",
}  # fmt: skip


def text(outcome: Obj) -> str:
    lines = [f"kube-noob prove: {outcome['outcome']}", f"  command: {sanitize.one_line(outcome['command'])}"]
    lines.append(f"  plan said: {outcome['verdict']} ({sanitize.one_line(outcome['made'])})")
    if outcome["held"]:
        lines.append(f"  held: {', '.join(f'{n} {_SAYS[k]}' for k, n in outcome['held'].items())}")
    if not outcome["scored"] and outcome["outcome"] == "held":
        lines.append("  not scored: what plan's answer rested on is not something a later reading shows")
    if outcome["why"]:
        lines.append("not as promised:" if outcome["outcome"] == "wrong" else "why not:")
        lines += [f"  - {sanitize.one_line(str(w))}" for w in outcome["why"]]
    if outcome["outcome"] == "wrong":
        lines.append("  something else may have changed the cluster in between; it is a miss all the same")
        lines.append(f"  to report it with every name replaced: kube-noob prove {outcome['promise']} --case FILE")
    if outcome["outcome"] == "not-settled":
        lines.append("  nothing was recorded, and the promise is still open: run it again once the change is over")
    lines += [f"  not seen: {n}" for n in outcome["notSeen"]]
    return "\n".join(lines)


def track_text(t: Obj) -> str:
    say = sanitize.one_line
    lines = [f"kube-noob prove --record: {t['held']} of {t['scored']} predictions held"]
    for r in t["clusters"]:
        more = f", and {r['notScored']} that no later reading can score" if r["notScored"] else ""
        lines.append(f"  cluster {say(r['cluster'])}: {r['held']} of {r['scored']}{more}")
    if t["neverSettled"]:
        lines.append(f"  promises that were never settled: {t['neverSettled']}")
    for m in t["misses"]:
        lines.append(f"MISS {say(m['promise'])} {say(m['at'])} {say(m['command'])} (plan said {say(m['verdict'])})")
        lines += [f"  - {say(str(w))}" for w in m["why"]]
    if t["broken"]:
        lines.append(f"the record is broken: {t['broken']}; what is above is only what comes before that")
    return "\n".join(lines)


def exit_code(outcome: Obj) -> int:
    return {"held": 0, "wrong": 1}.get(str(outcome["outcome"]), 5)
