"""``kube-noob prove``: hold a prediction to what the cluster then did, and keep the score (G616).

``kube-noob plan --promise`` writes down what it claims in a form a cluster can answer: these pods stop, these Services
go dark, these keep answering, these volumes are deleted. After the command has run, ``kube-noob prove`` reads the
cluster again and says whether each claim held. The answer goes into a record on this machine, misses included. A tool
that asks to be trusted before a change should be able to show how often it was right, on this cluster and not on
somebody's demo.

What it does so that the score is worth something:

- It scores only a command that ran. The object it names must be gone, scaled, restarted or cordoned; otherwise the
  answer is "not settled" and nothing is recorded.
- It scores only the cluster the promise was made on, told by the uid of its kube-system namespace.
- Whether a Service answers is read from its Endpoints, which the cluster writes, and not worked out again by the model
  that made the prediction.
- The claim that nothing else breaks is scored too: a Service that answered before, that ``plan`` did not name and that
  no longer answers is a miss, even when something else may have caused it.
- What could not be read is not settled, and never counted as held.
- Each entry carries the digest of the one before, so taking a miss out of the record breaks it. That shows an edit; it
  does not stop someone from writing a whole new record.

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
_ID = re.compile(r"[0-9a-f]{12}\Z")
#: A cluster-wide read can hold a great many objects; a promise is a small file on a laptop.
MAX_CASE = 4_000_000
SCORED = frozenset({"allow", "deny"})


class ProofError(KubeNoobError):
    """No promise can be made, or a stored one cannot be used."""


def _now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat()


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
    return None if services is None else out & {impact._name(s) for s in services}


# -- the promise ----------------------------------------------------------------------------------------------------


def promise(result: Obj, model: impact._Model | None) -> Obj:
    """What ``plan`` claims, as facts to look up later. Raises when there is nothing that could be checked."""
    if result["blocks"]:
        raise ProofError("nothing to promise: plan says the command itself is refused or hangs")
    if model is None or not model.effects:
        raise ProofError("nothing to promise: the command is not one plan models, or it names nothing that is there")
    world = model.w
    if isinstance(world, impact.FileWorld):
        raise ProofError("a promise is made about a live cluster, and these objects come from files")
    cluster = cluster_id(world)
    if cluster is None:
        raise ProofError("kube-system could not be read among the namespaces, so this cluster cannot be told apart")
    before = []
    for how, resource, o, want in model.effects:
        seen = {**_at(o), "how": how, "resource": resource, "want": want}
        if how == "restarted":
            seen["was"] = _restarted_at(o)
        if how == "cordoned":
            node = next((n for n in world.items("nodes") or [] if impact._name(n) == seen["name"]), None)
            if node is None:
                raise ProofError(f"{seen['name']} could not be read among the nodes, so a drain of it cannot be told")
            if impact._sub(node, "spec", "unschedulable") is True:
                raise ProofError(f"node {seen['name']} is cordoned already, so whether it is drained cannot be told")
            seen["uid"] = _uid(node)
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
    shrink = [{"uids": sorted(filter(None, map(_uid, pods))), "gone": gone} for pods, gone, _ in model.less]
    pods = {(_uid(p)): p for p in [*model.replaced.values(), *model.turned]}
    claims = {
        "stops": [_at(p) for p in model.stopped.values()],
        "replaced": [_at(p) for p in pods.values()],
        "fewer": shrink,
        "dark": [{"namespace": ns, "name": n} for ns, n in sorted(dark)],
        "keeps": [{"namespace": ns, "name": n} for ns, n in keeps],
        "gaps": [{"namespace": ns, "name": n} for ns, n in sorted(gaps)],
        "lost": [_at(v) for v in model.lost],
        "kept": [_at(v) for v in model.kept],
    }
    doc = {
        "schema": SCHEMA,
        "kubeNoob": __version__,
        "made": _now(),
        "cluster": cluster,
        "context": result["context"],
        "command": result["command"],
        "verdict": result["verdict"],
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
        self.wrong: list[str] = []  # settled, and not as promised
        self.waiting: list[str] = []  # not as promised yet
        self.unread: list[str] = []
        self.held = 0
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
            elif now is None:
                return f"{what} is gone, which this command does not do"
            elif e["how"] == "replicas" and impact._sub(now, "spec", "replicas") != e["want"]:
                return f"{what} does not ask for {e['want']} pods"
            elif e["how"] == "restarted" and _restarted_at(now) == e["was"]:
                return f"{what} was not restarted"
            elif e["how"] == "cordoned" and impact._sub(now, "spec", "unschedulable") is not True:
                return f"{what} is not cordoned"
        return None

    def check(self) -> None:
        c = self.doc["claims"]
        for kind, says in (("stops", "was to stop and runs"), ("replaced", "was to be replaced and is the same one")):
            for p in c[kind]:
                live = self.by_uid("pods", p["namespace"])
                if live is not None:
                    now = live.get(p["uid"])
                    self.expect(now is None or not impact._active(now), f"pod {_path(p)} {says}")
        for group in c["fewer"]:
            self.fewer(group)
        for ns in sorted({s["namespace"] for k in ("dark", "keeps") for s in c[k]}):
            up = answering(self.w, ns)
            if up is None:
                self.unread.append(f"the services or endpoints of {ns} could not be read")
                continue
            for s in c["dark"]:
                if s["namespace"] == ns:
                    self.expect(s["name"] not in up, f"Service {_path(s)} was to go dark and answers")
            for s in c["keeps"]:
                if s["namespace"] == ns:
                    self.expect(s["name"] in up, f"Service {_path(s)} answered before and does not now, unforeseen")
        if c["lost"] or c["kept"]:
            volumes = self.by_uid("persistentvolumes", None)
            if volumes is not None:
                for v in c["lost"]:
                    self.expect(v["uid"] not in volumes, f"volume {v['name']} was to be deleted and is there")
                for v in c["kept"]:
                    if v["uid"] in volumes:
                        self.held += 1
                    else:
                        self.wrong.append(f"volume {v['name']} was to be kept and is gone")

    def fewer(self, group: Obj) -> None:
        live: set[str] = set()
        for ns in sorted({e["namespace"] for e in self.doc["ran"]}):
            pods = self.by_uid("pods", ns)
            if pods is None:
                return
            live |= {u for u, p in pods.items() if impact._active(p)}
        gone = len(group["uids"]) - len(live & set(group["uids"]))
        if gone > group["gone"]:
            self.wrong.append(f"{gone} pods stopped and {group['gone']} were to")
        else:
            self.expect(gone == group["gone"], f"{gone} pods stopped so far and {group['gone']} were to")

    def expect(self, held: bool, otherwise: str) -> None:
        if held:
            self.held += 1
        else:
            self.waiting.append(otherwise)


def settle(
    doc: Obj,
    open_world: Callable[[], World],
    wait: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Obj:
    """Read until every claim is answered or ``wait`` seconds are over. Something still not as promised then is wrong.
    A promise that held is read once more after a moment, so a state that is passing does not settle it."""
    end = clock() + wait
    good = 0
    while True:
        world = open_world()
        look = _Look(doc, world)
        here = cluster_id(world)
        if here != doc["cluster"]:
            why = "kube-system could not be read among the namespaces" if here is None else "this is another cluster"
            return _outcome(doc, "not-settled", look, [why])
        missing = look.ran()
        if missing is None:
            look.check()
        late = clock() >= end
        if missing is not None:
            if late:
                return _outcome(doc, "not-settled", look, [f"the command does not look to have run: {missing}"])
        elif look.unread:
            if late:
                return _outcome(doc, "not-settled", look, look.unread)
        elif look.wrong or (look.waiting and late):
            return _outcome(doc, "wrong", look, look.wrong + look.waiting)
        elif not look.waiting:
            good += 1
            if good == 2:
                return _outcome(doc, "held", look, [])
            sleep(2)
            continue
        good = 0
        sleep(min(2.0, max(0.1, end - clock())))


def _outcome(doc: Obj, outcome: str, look: _Look, why: list[str]) -> Obj:
    gaps = [_path(s) for s in doc["claims"]["gaps"]]
    return {
        "promise": doc["id"],
        "command": doc["command"],
        "verdict": doc["verdict"],
        "made": doc["made"],
        "outcome": outcome,
        "held": look.held if outcome != "not-settled" else 0,
        "why": [sanitize.visible(w) for w in dict.fromkeys(why)],
        # A Service that is back answers now: that it was dark in between is not something a later reading shows.
        "notSeen": [sanitize.visible(f"whether Service {g} was dark for a while, as plan said") for g in gaps],
    }


# -- the record -----------------------------------------------------------------------------------------------------


class Book:
    """The promises and the record of one machine, in the data directory, readable by their owner only."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "promises"

    def _open(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def keep(self, doc: Obj) -> Path:
        self._open()
        path = self.dir / f"{doc['id']}.json"
        write_text(path, json_document(doc, sort_keys=True) + "\n")
        return path

    def load(self, ident: str | None) -> Obj:
        """The promise with this id, or the last one that is not settled."""
        if ident is not None:
            if not _ID.match(ident):
                raise ConfigError(f"{ident[:40]!r} is not the id of a promise")
            return self._read(self.dir / f"{ident}.json")
        settled = {e["promise"] for e in self.entries()[0]}
        open_ = [d for d in map(self._read, sorted(self.dir.glob("*.json"))) if d["id"] not in settled]
        if not open_:
            raise ConfigError("no promise is open: make one with `kube-noob --cluster-enabled plan --promise COMMAND`")
        return max(open_, key=lambda d: str(d["made"]))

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
            lines = (self.dir / RECORD).read_text(encoding="utf-8").removesuffix("\n").split("\n")
        except FileNotFoundError:
            return [], None
        except (OSError, UnicodeError) as exc:
            raise ProofError("the record could not be read") from exc
        out: list[Obj] = []
        last = ""
        for i, line in enumerate(lines, 1):
            try:
                e = sanitize.loads_bounded(line, sanitize.MAX_JSON_DEPTH_FILE)
            except ValueError:
                return out, f"line {i} is not an entry"
            body = {k: v for k, v in e.items() if k != "digest"} if isinstance(e, dict) else {}
            if not isinstance(e, dict) or e.get("after") != last or digest_of(body) != e.get("digest"):
                return out, f"line {i} does not follow from the one before: the record was edited"
            last = e["digest"]
            out.append(e)
        return out, None

    def settle(self, doc: Obj, outcome: Obj) -> Obj:
        """Write the outcome down, once. A promise that held is then forgotten; a miss is kept for its case."""
        self._open()
        with self._lock():
            entries, broken = self.entries()
            if broken:
                raise ProofError(f"{self.dir / RECORD}: {broken}. Nothing was added to it; move it away to start again")
            earlier = next((e for e in entries if e["promise"] == doc["id"]), None)
            if earlier is not None:
                return earlier
            body = {
                "after": entries[-1]["digest"] if entries else "",
                "at": _now(),
                "cluster": doc["cluster"],
                "kubeNoob": doc["kubeNoob"],
                **{k: outcome[k] for k in ("promise", "command", "verdict", "outcome", "held", "why")},
            }
            entry = {**body, "digest": digest_of(body)}
            fd = os.open(self.dir / RECORD, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(canonical(entry) + "\n")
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


def track(entries: list[Obj], broken: str | None) -> Obj:
    """The score. Only a verdict plan stood behind counts: what it called not determined is listed and not scored."""
    clusters: dict[str, Obj] = {}
    for e in entries:
        row = clusters.setdefault(e["cluster"], {"cluster": e["cluster"], "scored": 0, "held": 0, "notScored": 0})
        if e["verdict"] not in SCORED:
            row["notScored"] += 1
            continue
        row["scored"] += 1
        row["held"] += e["outcome"] == "held"
    misses = [
        {k: e[k] for k in ("promise", "at", "cluster", "kubeNoob", "command", "verdict", "why")}
        for e in entries
        if e["outcome"] == "wrong"
    ]
    return {
        "scored": sum(r["scored"] for r in clusters.values()),
        "held": sum(r["held"] for r in clusters.values()),
        "clusters": sorted(clusters.values(), key=lambda r: str(r["cluster"])),
        "misses": misses,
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
        "ports": [{"port": "enum"}], "template": {"metadata": {"labels": "map"}},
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
        "clientConfig": {"url": "set", "service": {"namespace": "text", "name": "text", "port": "enum"}},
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
_MARK_WORDS = frozenset({"keep"})
_TOKEN = re.compile(r"[^\W_]+")


class _Names:
    """Other names for the same things. Each run of letters and digits gets its own, so `data-db-0` still belongs to
    `db-0`; a short number stays, since a StatefulSet counts with it."""

    def __init__(self) -> None:
        self.known: dict[str, str] = {}

    def text(self, value: str) -> str:
        if value in _API_WORDS:
            return value
        return _TOKEN.sub(lambda m: self._one(m[0]), value)

    def _one(self, token: str) -> str:
        if token.isascii() and token.isdigit() and len(token) <= 3:
            return token
        return self.known.setdefault(token, f"x{len(self.known) + 1}")

    def reduce(self, value: Any, shape: Any) -> Any:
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
            return {k: v if v in _MARK_WORDS else self.text(str(v)) for k, v in kept.items()}
        if shape == "selector":  # a Service has a plain map here, everything else a LabelSelector
            labelled = isinstance(value, dict) and set(value) & {"matchLabels", "matchExpressions"}
            return self.reduce(value, _SELECTOR) if labelled or value == {} else self._map(value)
        if not isinstance(value, str):
            return self._odd(value)
        if shape == "share":
            return value if re.match(r"\d{1,3}%\Z", value) else self.text(value)
        return self.text(value)

    def _map(self, value: Any) -> Any:
        if not isinstance(value, dict):
            return self._odd(value)
        return {self.text(str(k)): self.text(v) if isinstance(v, str) else v for k, v in value.items()}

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
            else:
                words.append(self.text(p))
        for flag, value in args.flags.items():
            if flag in _CASE_FLAGS:
                words.append(f"{flag}={self.text(value) if flag == '--selector' else value}")
        if namespace is not None:
            words.append(f"--namespace={self.text(namespace)}")
        return " ".join(words)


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
        f"# A prediction of kube-noob {doc['kubeNoob']} that did not hold. Every name in it was replaced.",
        f"# predicted: {doc['verdict']}",
        *[f"# seen: {k}" for k in kinds],
        f"# replay: kube-noob plan -f THIS_FILE --complete '{case['command']}'",
    ]
    return "\n".join([*head, str(case["objects"]), ""])


def _unnamed(why: str) -> str:
    """The sentence of a miss without the object it names."""
    return re.sub(r"\A(pod|Service|volume) \S+ ", r"a \1 ", why)


# -- the text -------------------------------------------------------------------------------------------------------


def text(outcome: Obj) -> str:
    lines = [f"kube-noob prove: {outcome['outcome']}", f"  command: {sanitize.one_line(outcome['command'])}"]
    lines.append(f"  plan said: {outcome['verdict']} ({outcome['made']})")
    if outcome["held"]:
        lines.append(f"  claims that held: {outcome['held']}")
    if outcome["why"]:
        lines.append("not as promised:" if outcome["outcome"] == "wrong" else "why not:")
        lines += [f"  - {w}" for w in outcome["why"]]
    if outcome["outcome"] == "wrong":
        lines.append("  something else may have changed the cluster in between; it is a miss all the same")
        lines.append(f"  to report it with every name replaced: kube-noob prove {outcome['promise']} --case FILE")
    if outcome["outcome"] == "not-settled":
        lines.append("  nothing was recorded, and the promise is still open")
    lines += [f"  not seen: {n}" for n in outcome["notSeen"]]
    return "\n".join(lines)


def track_text(t: Obj) -> str:
    lines = [f"kube-noob prove --record: {t['held']} of {t['scored']} predictions held"]
    for r in t["clusters"]:
        more = f", {r['notScored']} plan had not determined" if r["notScored"] else ""
        lines.append(f"  cluster {r['cluster']}: {r['held']} of {r['scored']}{more}")
    for m in t["misses"]:
        lines.append(f"MISS {m['promise']} {m['at']} {sanitize.one_line(m['command'])} (plan said {m['verdict']})")
        lines += [f"  - {sanitize.one_line(w)}" for w in m["why"]]
    if t["broken"]:
        lines.append(f"the record is broken: {t['broken']}; what is above is only what comes before that")
    return "\n".join(lines)


def exit_code(outcome: Obj) -> int:
    return {"held": 0, "wrong": 1}.get(str(outcome["outcome"]), 5)
